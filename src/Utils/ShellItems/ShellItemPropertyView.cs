using System;

namespace IR_Collect.Utils.ShellItems
{
    internal static partial class ShellItemDecoder
    {
        private const int MaxPropertyBlocks = 16;
        private const int MaxPropertyRecordsPerBlock = 128;
        private const uint ItemNameDisplayPropId = 10u;
        private const ushort VtLpwstr = 0x001F;
        private const int ZipNameLenOffset = 0x54;
        private const int ZipNameStartOffset = 0x5C;

        private static readonly Guid StorageFmtid = new Guid("B725F130-47EF-101A-A5F1-02608C9EEBAC");

        private static bool TryDecodePropertyView(byte[] data, int itemEnd, ShellItemDecodeResult result)
        {
            int searchPos = 7; // Earliest '1SPS' with a 4-byte storage size starting after item header (+3).
            int blocks = 0;

            while (blocks < MaxPropertyBlocks && searchPos + 4 <= itemEnd)
            {
                int sigPos = Find1SpsSignature(data, searchPos, itemEnd);
                if (sigPos < 0)
                    break;

                blocks++;
                int blockStart = sigPos - 4;
                uint storageSize = ShellItemHelpers.ReadUInt32LE(data, blockStart);
                if (storageSize < 24u || storageSize > (uint)(itemEnd - blockStart))
                {
                    searchPos = sigPos + 4;
                    continue;
                }

                int blockEnd = blockStart + (int)storageSize;
                Guid fmtid;
                if (ShellItemHelpers.TryReadGuid(data, blockStart + 8, blockEnd, out fmtid) &&
                    fmtid == StorageFmtid)
                {
                    string name;
                    bool hasControl;
                    bool truncated;
                    if (TryReadStorageDisplayName(data, blockStart + 24, blockEnd, out name, out hasControl, out truncated))
                    {
                        result.Kind = ShellItemKind.PropertyView;
                        result.Segment = name;
                        result.HasControlChar = hasControl;
                        result.Truncated = truncated;
                        result.FileSystemEligible = !truncated;
                        result.Note = truncated ? "property view name truncated" : null;
                        return true;
                    }
                }

                searchPos = blockEnd + 4;
            }

            return false;
        }

        private static int Find1SpsSignature(byte[] data, int start, int end)
        {
            int limit = end - 4;
            for (int i = start; i <= limit; i++)
            {
                if (data[i] == (byte)'1' &&
                    data[i + 1] == (byte)'S' &&
                    data[i + 2] == (byte)'P' &&
                    data[i + 3] == (byte)'S')
                    return i;
            }
            return -1;
        }

        private static bool TryReadStorageDisplayName(
            byte[] data,
            int start,
            int blockEnd,
            out string name,
            out bool hasControl,
            out bool truncated)
        {
            name = null;
            hasControl = false;
            truncated = false;
            int recPos = start;
            int records = 0;

            while (recPos + 4 <= blockEnd && records < MaxPropertyRecordsPerBlock)
            {
                uint recSize = ShellItemHelpers.ReadUInt32LE(data, recPos);
                if (recSize == 0u)
                    break;
                if (recSize < 9u || recSize > (uint)(blockEnd - recPos))
                    break;

                int recEnd = recPos + (int)recSize;
                uint propId = ShellItemHelpers.ReadUInt32LE(data, recPos + 4);
                if (propId == ItemNameDisplayPropId && recEnd - recPos >= 17)
                {
                    ushort vtType = ShellItemHelpers.ReadUInt16LE(data, recPos + 9);
                    if (vtType == VtLpwstr)
                    {
                        uint charCount = ShellItemHelpers.ReadUInt32LE(data, recPos + 13);
                        int strStart = recPos + 17;
                        int maxCharsInRec = (recEnd - strStart) >> 1;
                        if (charCount >= 2u && charCount <= (uint)maxCharsInRec)
                        {
                            int strEnd = strStart + ((int)charCount << 1);
                            int afterTerm;
                            bool foundTerm;
                            bool ctrl;
                            bool trunc;
                            string decoded = ShellItemHelpers.ReadUtf16String(
                                data, strStart, strEnd, ShellItemHelpers.MaxSegmentChars,
                                out afterTerm, out foundTerm, out ctrl, out trunc);
                            if (foundTerm && afterTerm == strEnd && !string.IsNullOrEmpty(decoded))
                            {
                                name = decoded;
                                hasControl = ctrl;
                                truncated = trunc;
                                return true;
                            }
                        }
                    }
                }

                recPos = recEnd;
                records++;
            }

            return false;
        }

        private static bool TryDecodeZipContents(byte[] data, int itemEnd, ShellItemDecodeResult result)
        {
            if (itemEnd < ZipNameStartOffset + 2)
                return false;

            uint nameLen = ShellItemHelpers.ReadUInt32LE(data, ZipNameLenOffset);
            if (nameLen < 1u || nameLen > (uint)ShellItemHelpers.MaxSegmentChars)
                return false;

            int byteLen = (int)nameLen * 2;
            if (ZipNameStartOffset + byteLen > itemEnd)
                return false;

            int afterTerm;
            bool foundTerm;
            bool hasControl;
            bool truncated;
            string name = ShellItemHelpers.ReadUtf16String(
                data, ZipNameStartOffset, ZipNameStartOffset + byteLen, ShellItemHelpers.MaxSegmentChars,
                out afterTerm, out foundTerm, out hasControl, out truncated);
            if (string.IsNullOrEmpty(name))
                return false;

            result.Kind = ShellItemKind.ZipContents;
            result.Segment = name;
            result.HasControlChar = hasControl;
            result.Truncated = truncated;
            result.FileSystemEligible = false;
            result.Note = null;
            return true;
        }
    }
}
