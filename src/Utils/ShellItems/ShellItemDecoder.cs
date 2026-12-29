using System;
using System.Globalization;

namespace IR_Collect.Utils.ShellItems
{
    /// <summary>
    /// Bounded, read-only decoder for a single Windows Shell Item (the first item in a BagMRU value).
    /// Treats all bytes as attacker-controlled: validates every offset and length, never throws,
    /// never recurses, and bounds all decoded strings to 1,024 characters.
    /// </summary>
    internal static partial class ShellItemDecoder
    {
        private const uint KnownFolderSignature = 0x23FEBBEEu;
        private const uint CdBurnSignature = 0x4D677541u;
        private const uint ControlPanelCategorySignature = 0x39DE2184u;
        private const uint UsersPropertyViewSignature = 0x23A3DFD5u;

        internal static ShellItemDecodeResult Decode(byte[] data, string userProfile = null, bool parentIsZip = false)
        {
            var result = new ShellItemDecodeResult { Kind = ShellItemKind.Unknown };
            if (data == null || data.Length < 3)
            {
                result.Note = "shell item data too short";
                return result;
            }

            ushort itemSize = ShellItemHelpers.ReadUInt16LE(data, 0);
            if (itemSize < 3 || itemSize > data.Length)
            {
                result.Note = "invalid shell item size";
                return result;
            }

            int itemEnd = itemSize;
            if (parentIsZip && TryDecodeZipContents(data, itemEnd, result))
                return result;

            byte type = data[2];

            if (type == 0x00)
            {
                DecodeVariable00(data, itemEnd, userProfile, result);
                return result;
            }
            if (type == 0x01)
            {
                DecodeControlPanelCategory(data, itemEnd, result);
                return result;
            }
            if (type == 0x1F)
            {
                DecodeRootFolder(data, itemEnd, userProfile, result);
                return result;
            }
            if (type == 0x74)
            {
                DecodeDelegate(data, itemEnd, result);
                return result;
            }

            if ((type >= 0x20 && type <= 0x7F) || type >= 0xA0)
            {
                byte typeClass = (byte)(type & 0x70);
                if (typeClass == 0x20)
                {
                    DecodeVolume(data, itemEnd, userProfile, result);
                    return result;
                }
                if (typeClass == 0x30)
                {
                    result.Kind = ShellItemKind.FileEntry;
                    DecodeFileEntryBody(data, 2, itemEnd, result);
                    return result;
                }
                if (typeClass == 0x40)
                {
                    DecodeNetworkLocation(data, itemEnd, result);
                    return result;
                }
                if (typeClass == 0x60)
                {
                    DecodeUri(data, itemEnd, result);
                    return result;
                }
                if (typeClass == 0x70)
                {
                    DecodeControlPanel(data, itemEnd, result);
                    return result;
                }
            }

            result.Kind = ShellItemKind.Unknown;
            result.Segment = null;
            result.Note = FormatUndecodedTypeNote(type);
            return result;
        }

        private static void DecodeVariable00(byte[] data, int itemEnd, string userProfile, ShellItemDecodeResult result)
        {
            if (itemEnd >= 10 && ShellItemHelpers.ReadUInt32LE(data, 6) == KnownFolderSignature)
            {
                result.Kind = ShellItemKind.RootFolder;
                Guid guid;
                if (!ShellItemHelpers.TryReadGuid(data, 14, itemEnd, out guid))
                {
                    result.Note = "known folder shell item too short";
                    return;
                }
                result.Segment = ShellItemHelpers.ResolveRootFolderName(guid, userProfile);
                return;
            }

            if (TryDecodePropertyView(data, itemEnd, result))
                return;

            if (TryDecodeCdBurnItem(data, itemEnd, result))
                return;

            result.Kind = ShellItemKind.Unknown;
            result.Segment = null;
            result.Note = FormatUndecodedTypeNote(0x00);
        }

        // CD burning staging item: signature "AugM" at +4, then an embedded file entry item (size at +20, type at +22)
        // for the folder or file waiting to be written to the disc.
        private static bool TryDecodeCdBurnItem(byte[] data, int itemEnd, ShellItemDecodeResult result)
        {
            const int innerStart = 20;
            if (itemEnd < innerStart + 3 || ShellItemHelpers.ReadUInt32LE(data, 4) != CdBurnSignature)
                return false;
            int innerSize = ShellItemHelpers.ReadUInt16LE(data, innerStart);
            if (innerSize < 3 || innerSize > itemEnd - innerStart)
                return false;
            if ((data[innerStart + 2] & 0x70) != 0x30)
                return false;
            result.Kind = ShellItemKind.FileEntry;
            DecodeFileEntryBody(data, innerStart + 2, innerStart + innerSize, result);
            return true;
        }

        private static void DecodeControlPanelCategory(byte[] data, int itemEnd, ShellItemDecodeResult result)
        {
            if (itemEnd >= 12 && ShellItemHelpers.ReadUInt32LE(data, 4) == ControlPanelCategorySignature)
            {
                uint id = ShellItemHelpers.ReadUInt32LE(data, 8);
                result.Kind = ShellItemKind.ControlPanel;
                result.Segment = ShellItemHelpers.ResolveControlPanelCategoryName(id);
                return;
            }

            result.Kind = ShellItemKind.Unknown;
            result.Segment = null;
            result.Note = FormatUndecodedTypeNote(0x01);
        }

        private static bool LooksLikeDriveAt3(byte[] data, int itemEnd)
        {
            if (itemEnd < 5)
                return false;
            byte c = data[3];
            bool isLetter = (c >= (byte)'A' && c <= (byte)'Z') || (c >= (byte)'a' && c <= (byte)'z');
            return isLetter && data[4] == (byte)':' && (itemEnd == 5 || data[5] == (byte)'\\' || data[5] == 0);
        }

        private static string FormatUndecodedTypeNote(byte type)
        {
            return string.Format(CultureInfo.InvariantCulture, "shell item type 0x{0:X2} not decoded", type);
        }

        private static void DecodeRootFolder(byte[] data, int itemEnd, string userProfile, ShellItemDecodeResult result)
        {
            // Users property view (search results, portable devices and other property-store folders): signature at +6,
            // so the bytes at +4 are no folder GUID. Only a 1SPS display name is read; otherwise the item stays unknown.
            if (itemEnd >= 10 && ShellItemHelpers.ReadUInt32LE(data, 6) == UsersPropertyViewSignature)
            {
                if (TryDecodePropertyView(data, itemEnd, result))
                    return;
                result.Kind = ShellItemKind.Unknown;
                result.Segment = null;
                result.Note = "users property view shell item 0x1F not decoded";
                return;
            }

            result.Kind = ShellItemKind.RootFolder;
            Guid guid;
            if (!ShellItemHelpers.TryReadGuid(data, 4, itemEnd, out guid))
            {
                result.Note = "root folder shell item too short";
                return;
            }
            result.Segment = ShellItemHelpers.ResolveRootFolderName(guid, userProfile);
        }

        private static void DecodeVolume(byte[] data, int itemEnd, string userProfile, ShellItemDecodeResult result)
        {
            result.Kind = ShellItemKind.Volume;
            if (itemEnd <= 3)
            {
                result.Note = "volume shell item too short";
                return;
            }

            if ((data[2] & 0x7F) == 0x2E)
            {
                bool hasHighBit = (data[3] & 0x80) != 0;
                bool hasDriveAt3 = !hasHighBit && LooksLikeDriveAt3(data, itemEnd);
                if (hasHighBit || (itemEnd >= 20 && !hasDriveAt3))
                {
                    result.Kind = ShellItemKind.RootFolder;
                    Guid rootGuid;
                    if (!ShellItemHelpers.TryReadGuid(data, 4, itemEnd, out rootGuid))
                    {
                        result.Note = "root folder shell item too short";
                        return;
                    }
                    result.Segment = ShellItemHelpers.ResolveRootFolderName(rootGuid, userProfile);
                    return;
                }
            }

            int afterTerm;
            bool foundTerm;
            bool allPrintable;
            bool hasControl;
            bool truncated;
            string drive = ShellItemHelpers.ReadAsciiString(
                data, 3, itemEnd, ShellItemHelpers.MaxSegmentChars,
                out afterTerm, out foundTerm, out allPrintable, out hasControl, out truncated);

            if (!string.IsNullOrEmpty(drive) && allPrintable)
            {
                result.Segment = drive;
                result.HasControlChar = hasControl;
                result.Truncated = truncated;
                result.FileSystemEligible = foundTerm && !truncated;
                if (!foundTerm)
                    result.Note = "volume string not null-terminated";
                else if (truncated)
                    result.Note = "volume string truncated";
                return;
            }

            Guid guid;
            if (ShellItemHelpers.TryReadGuid(data, 4, itemEnd, out guid) && guid != Guid.Empty)
            {
                result.Segment = ShellItemHelpers.ResolveRootFolderName(guid, userProfile);
                return;
            }

            if (!string.IsNullOrEmpty(drive))
            {
                result.Segment = drive;
                result.HasControlChar = hasControl;
                result.Truncated = truncated;
                result.FileSystemEligible = false;
                if (!foundTerm)
                    result.Note = "volume string not null-terminated";
                else if (truncated)
                    result.Note = "volume string truncated";
                return;
            }

            result.Note = "volume shell item has no drive or GUID";
        }

        private static void DecodeNetworkLocation(byte[] data, int itemEnd, ShellItemDecodeResult result)
        {
            result.Kind = ShellItemKind.NetworkLocation;
            if (itemEnd <= 5)
            {
                result.Note = "network location shell item too short";
                return;
            }

            int afterTerm;
            bool foundTerm;
            bool allPrintable;
            bool hasControl;
            bool truncated;
            string location = ShellItemHelpers.ReadAsciiString(
                data, 5, itemEnd, ShellItemHelpers.MaxSegmentChars,
                out afterTerm, out foundTerm, out allPrintable, out hasControl, out truncated);
            if (string.IsNullOrEmpty(location))
            {
                result.Note = "network location shell item empty";
                return;
            }

            result.Segment = location;
            result.HasControlChar = hasControl;
            result.Truncated = truncated;
            // Bytes outside printable ASCII are shown as '?': the shown text is not the real name, so no Path.
            result.FileSystemEligible = foundTerm && !truncated && allPrintable;
            if (!foundTerm)
                result.Note = "network location string not null-terminated";
            else if (truncated)
                result.Note = "network location string truncated";
        }

        private static void DecodeUri(byte[] data, int itemEnd, ShellItemDecodeResult result)
        {
            result.Kind = ShellItemKind.Uri;
            if (itemEnd <= 4)
            {
                result.Note = "URI shell item too short";
                return;
            }

            bool isUnicode = (data[3] & 0x80) != 0;
            string uri = null;
            bool foundTerm = false;
            bool hasControl = false;
            bool truncated = false;
            bool lossy = false;

            if (StartsWithUriScheme(data, 4, itemEnd, isUnicode))
            {
                uri = ReadUriString(data, 4, itemEnd, isUnicode, out foundTerm, out hasControl, out truncated, out lossy);
            }
            else if (itemEnd >= 6)
            {
                ushort dataSize = ShellItemHelpers.ReadUInt16LE(data, 4);
                if (dataSize == 0)
                {
                    int start = 6;
                    if (itemEnd >= 8 && data[6] == 0 && data[7] == 0)
                        start = 8;
                    if (start < itemEnd)
                        uri = ReadUriString(data, start, itemEnd, isUnicode, out foundTerm, out hasControl, out truncated, out lossy);
                }
                else if (dataSize <= itemEnd - 6)
                {
                    int afterData = 6 + dataSize;
                    if (afterData < itemEnd)
                        uri = ReadUriString(data, afterData, itemEnd, isUnicode, out foundTerm, out hasControl, out truncated, out lossy);
                    if (string.IsNullOrEmpty(uri) && dataSize >= 40 && afterData >= 46)
                    {
                        uint strLen = ShellItemHelpers.ReadUInt32LE(data, 42);
                        if (strLen > 0u && strLen <= (uint)(afterData - 46))
                            uri = ReadUriString(data, 46, 46 + (int)strLen, isUnicode, out foundTerm, out hasControl, out truncated, out lossy);
                    }
                }
                else
                {
                    result.Note = "URI shell item data size past end";
                    return;
                }
            }

            if (string.IsNullOrEmpty(uri))
            {
                result.Note = "URI shell item empty or undecodable";
                return;
            }

            result.Segment = uri;
            result.HasControlChar = hasControl;
            result.Truncated = truncated;
            result.FileSystemEligible = false;
            result.Unterminated = !foundTerm;
            result.Lossy = lossy;
            if (!foundTerm)
                result.Note = "URI string not null-terminated";
            else if (truncated)
                result.Note = "URI string truncated";
        }

        private static string ReadUriString(
            byte[] data, int start, int end, bool isUnicode,
            out bool foundTerm, out bool hasControl, out bool truncated, out bool lossy)
        {
            int afterTerm;
            lossy = false;
            if (isUnicode)
                return ShellItemHelpers.ReadUtf16String(
                    data, start, end, ShellItemHelpers.MaxSegmentChars,
                    out afterTerm, out foundTerm, out hasControl, out truncated);
            bool allPrintable;
            string text = ShellItemHelpers.ReadAsciiString(
                data, start, end, ShellItemHelpers.MaxSegmentChars,
                out afterTerm, out foundTerm, out allPrintable, out hasControl, out truncated);
            // Bytes outside printable ASCII are shown as '?': the shown URI is not the stored one.
            lossy = !allPrintable;
            return text;
        }

        private static bool StartsWithUriScheme(byte[] data, int start, int end, bool isUnicode)
        {
            int step = isUnicode ? 2 : 1;
            int pos = start;
            int letters = 0;
            while (pos + step <= end && letters < 16)
            {
                if (isUnicode && data[pos + 1] != 0)
                    return false;
                byte b = data[pos];
                if (b == (byte)':')
                    return letters >= 2;
                bool ok = (b >= (byte)'a' && b <= (byte)'z') || (b >= (byte)'A' && b <= (byte)'Z') ||
                    (letters > 0 && ((b >= (byte)'0' && b <= (byte)'9') || b == (byte)'+' || b == (byte)'-' || b == (byte)'.'));
                if (!ok)
                    return false;
                letters++;
                pos += step;
            }
            return false;
        }

        private static void DecodeControlPanel(byte[] data, int itemEnd, ShellItemDecodeResult result)
        {
            result.Kind = ShellItemKind.ControlPanel;
            Guid guid;
            if (!ShellItemHelpers.TryReadGuid(data, 14, itemEnd, out guid))
            {
                result.Note = "control panel shell item too short";
                return;
            }
            result.Segment = ShellItemHelpers.ResolveControlPanelItemName(guid);
        }
    }
}
