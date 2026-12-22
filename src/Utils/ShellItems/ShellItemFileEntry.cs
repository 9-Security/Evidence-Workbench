using System;
using System.Globalization;

namespace IR_Collect.Utils.ShellItems
{
    internal static partial class ShellItemDecoder
    {
        private const uint Beef0004Signature = 0xBEEF0004u;
        private const int MaxExtensionBlocks = 32;

        private static void DecodeFileEntryBody(byte[] data, int bodyStart, int bodyEnd, ShellItemDecodeResult result)
        {
            int nameStart = bodyStart + 12;
            if (nameStart >= bodyEnd)
            {
                result.Note = "file entry shell item too short";
                return;
            }

            byte type = data[bodyStart];
            int asciiAfter;
            bool asciiFound;
            bool asciiPrintable;
            bool asciiControl;
            bool asciiTruncated;
            string asciiName = ShellItemHelpers.ReadAsciiString(
                data, nameStart, bodyEnd, ShellItemHelpers.MaxSegmentChars,
                out asciiAfter, out asciiFound, out asciiPrintable, out asciiControl, out asciiTruncated);
            if (asciiFound && ((asciiAfter - bodyStart) & 1) != 0 && asciiAfter < bodyEnd)
                asciiAfter++;

            string shortName = asciiName;
            int afterName = asciiAfter;
            bool shortFoundTerm = asciiFound;
            bool shortControl = asciiControl;
            bool shortTruncated = asciiTruncated;
            // The short name must be decoded without loss: ASCII with bytes shown as '?' is not, and an item whose
            // Unicode flag (0x04) is set but whose name only parsed as ASCII has an ambiguous layout.
            bool shortLayoutOk = (type & 0x04) == 0;
            bool shortLossless = asciiPrintable && shortLayoutOk;

            if ((type & 0x04) != 0)
            {
                bool asciiLooksValid = asciiFound && asciiPrintable && asciiName.Length >= 2 &&
                    (asciiAfter == bodyEnd || HasExtensionSignatureAt(data, asciiAfter, bodyEnd));
                if (!asciiLooksValid)
                {
                    int utf16After;
                    bool utf16Found;
                    bool utf16Control;
                    bool utf16Truncated;
                    string utf16Name = ShellItemHelpers.ReadUtf16String(
                        data, nameStart, bodyEnd, ShellItemHelpers.MaxSegmentChars,
                        out utf16After, out utf16Found, out utf16Control, out utf16Truncated);
                    bool looksUtf16Prefix = nameStart + 2 <= bodyEnd && data[nameStart] != 0 && data[nameStart + 1] == 0;
                    if (utf16Found && !string.IsNullOrEmpty(utf16Name) &&
                        (utf16After == bodyEnd || HasExtensionSignatureAt(data, utf16After, bodyEnd) || looksUtf16Prefix))
                    {
                        shortName = utf16Name;
                        afterName = utf16After;
                        shortFoundTerm = true;
                        shortControl = utf16Control;
                        shortTruncated = utf16Truncated;
                        shortLossless = true;
                        shortLayoutOk = true;
                    }
                    else if (!utf16Found && !string.IsNullOrEmpty(utf16Name) &&
                        bodyEnd - nameStart >= 4 && looksUtf16Prefix &&
                        asciiAfter < bodyEnd && !HasExtensionSignatureAt(data, asciiAfter, bodyEnd))
                    {
                        shortName = utf16Name;
                        afterName = bodyEnd;
                        shortFoundTerm = false;
                        shortControl = utf16Control;
                        shortTruncated = utf16Truncated;
                    }
                }
            }

            string longName = null;
            bool longControl = false;
            bool longTruncated = false;
            bool extMalformed = false;
            string extNote = null;
            if (shortFoundTerm && afterName + 8 <= bodyEnd)
                TryFindAndDecodeBeef0004(
                    data, afterName, bodyEnd,
                    out longName, out longControl, out longTruncated, out extMalformed, result, out extNote);

            if (!string.IsNullOrEmpty(longName))
            {
                result.Segment = longName;
                result.HasControlChar = longControl;
                result.Truncated = longTruncated || shortTruncated;
                // The long name is only trusted when the short name before it had an unambiguous layout.
                result.FileSystemEligible = !longTruncated && !shortTruncated && !extMalformed && shortLayoutOk;
                if (longTruncated)
                    result.Note = extNote ?? "extension block long name truncated";
                else if (shortTruncated)
                    result.Note = "file entry short name truncated";
                return;
            }

            if (!string.IsNullOrEmpty(shortName))
            {
                result.Segment = shortName;
                result.HasControlChar = shortControl;
                result.Truncated = shortTruncated;
                result.FileSystemEligible = shortFoundTerm && !shortTruncated && !extMalformed && shortLossless;
                if (!shortFoundTerm)
                    result.Note = "file entry name not null-terminated";
                else if (shortTruncated)
                    result.Note = "file entry name truncated";
                else if (extNote != null)
                    result.Note = extNote;
                return;
            }

            result.Segment = null;
            result.Truncated = shortTruncated;
            result.FileSystemEligible = false;
            result.Note = extNote ?? (!shortFoundTerm ? "file entry name not null-terminated" : "file entry name empty");
        }

        private static bool HasExtensionSignatureAt(byte[] data, int pos, int itemEnd)
        {
            if (pos < 0 || itemEnd - pos < 8)
                return false;
            ushort blockSize = ShellItemHelpers.ReadUInt16LE(data, pos);
            if (blockSize < 8 || blockSize > itemEnd - pos)
                return false;
            return ShellItemHelpers.ReadUInt32LE(data, pos + 4) == Beef0004Signature;
        }

        private static bool TryFindAndDecodeBeef0004(
            byte[] data,
            int startPos,
            int itemEnd,
            out string longName,
            out bool longHasControl,
            out bool longTruncated,
            out bool malformed,
            ShellItemDecodeResult result,
            out string note)
        {
            longName = null;
            longHasControl = false;
            longTruncated = false;
            malformed = false;
            note = null;
            int pos = startPos;
            int blocks = 0;

            while (pos >= 0 && pos + 8 <= itemEnd && blocks < MaxExtensionBlocks)
            {
                ushort blockSize = ShellItemHelpers.ReadUInt16LE(data, pos);
                if (blockSize == 0)
                    break;
                if (blockSize < 8 || blockSize > itemEnd - pos)
                {
                    malformed = true;
                    note = "extension block size past end";
                    break;
                }

                ushort version = ShellItemHelpers.ReadUInt16LE(data, pos + 2);
                uint signature = ShellItemHelpers.ReadUInt32LE(data, pos + 4);
                int blockEnd = pos + blockSize;

                if (signature == Beef0004Signature)
                {
                    DateTime created;
                    if (ShellItemHelpers.TryDecodeFatDateTime(data, pos + 8, blockEnd, out created))
                    {
                        result.HasCreatedTime = true;
                        result.CreatedLocal = created;
                    }
                    DateTime accessed;
                    if (ShellItemHelpers.TryDecodeFatDateTime(data, pos + 12, blockEnd, out accessed))
                    {
                        result.HasAccessedTime = true;
                        result.AccessedLocal = accessed;
                    }

                    int nameRelOffset = ResolveBeef0004NameOffset(version);
                    if (nameRelOffset < 0)
                    {
                        malformed = true;
                        note = "extension block version not supported";
                        return true;
                    }
                    if (blockSize - nameRelOffset < 2)
                    {
                        malformed = true;
                        note = "extension block too short for long name";
                        return true;
                    }

                    int afterLong;
                    bool foundLongTerm;
                    bool hasControl;
                    bool truncated;
                    string decoded = ShellItemHelpers.ReadUtf16String(
                        data, pos + nameRelOffset, blockEnd, ShellItemHelpers.MaxSegmentChars,
                        out afterLong, out foundLongTerm, out hasControl, out truncated);
                    if (foundLongTerm && !string.IsNullOrEmpty(decoded))
                    {
                        longName = decoded;
                        longHasControl = hasControl;
                        longTruncated = truncated;
                        if (truncated)
                            note = "extension block long name truncated";
                    }
                    else if (!foundLongTerm)
                    {
                        malformed = true;
                        note = "extension block long name not null-terminated";
                    }
                    else
                    {
                        malformed = true;
                        note = "extension block long name empty";
                    }
                    return true;
                }

                pos = blockEnd;
                blocks++;
            }

            if (!malformed && blocks >= MaxExtensionBlocks &&
                pos >= 0 && pos + 8 <= itemEnd && ShellItemHelpers.ReadUInt16LE(data, pos) != 0)
            {
                malformed = true;
                note = "extension block limit exceeded";
            }

            return false;
        }

        private static int ResolveBeef0004NameOffset(ushort version)
        {
            if (version >= 9) return 0x2E;
            if (version == 8) return 0x2A;
            if (version == 7) return 0x26;
            if (version >= 3 && version <= 6) return 0x14;
            return -1;
        }

        private static void DecodeDelegate(byte[] data, int itemEnd, ShellItemDecodeResult result)
        {
            result.Kind = ShellItemKind.Delegate;
            if (itemEnd < 10 ||
                data[6] != (byte)'C' || data[7] != (byte)'F' ||
                data[8] != (byte)'S' || data[9] != (byte)'F')
            {
                result.Note = FormatUndecodedTypeNote(0x74);
                return;
            }

            if (itemEnd < 12)
            {
                result.Note = "delegate shell item 0x74 inner file entry too short";
                return;
            }

            ushort innerSize = ShellItemHelpers.ReadUInt16LE(data, 10);
            if (innerSize < 13 || innerSize > itemEnd - 12)
            {
                result.Note = "delegate shell item 0x74 inner file entry too short";
                return;
            }

            byte innerType = data[12];
            if ((innerType & 0x70) != 0x30)
            {
                result.Note = "delegate shell item 0x74 inner file entry not decoded";
                return;
            }

            int innerEnd = 12 + innerSize;
            DecodeFileEntryBody(data, 12, innerEnd, result);
            bool innerEligible = result.FileSystemEligible;

            int postGuidPos = innerEnd + 32;
            if (postGuidPos + 8 <= itemEnd)
            {
                string longName;
                bool longControl;
                bool longTruncated;
                bool extMalformed;
                string extNote;
                TryFindAndDecodeBeef0004(
                    data, postGuidPos, itemEnd,
                    out longName, out longControl, out longTruncated, out extMalformed, result, out extNote);
                if (!string.IsNullOrEmpty(longName))
                {
                    result.Segment = longName;
                    result.HasControlChar = longControl;
                    result.Truncated = result.Truncated || longTruncated;
                    result.FileSystemEligible = innerEligible && !longTruncated && !extMalformed;
                    if (longTruncated)
                        result.Note = extNote ?? "extension block long name truncated";
                    else if (innerEligible)
                        result.Note = null;
                }
                else if (extMalformed)
                {
                    result.FileSystemEligible = false;
                    if (string.IsNullOrEmpty(result.Note) && extNote != null)
                        result.Note = extNote;
                }
            }

            result.Kind = ShellItemKind.Delegate;
        }
    }
}
