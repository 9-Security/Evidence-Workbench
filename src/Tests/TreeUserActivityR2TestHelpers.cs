#if INCLUDE_TESTS
using System;
using System.IO;
using System.Text;

namespace IR_Collect.Tests
{
    internal static class TreeUserActivityR2TestHelpers
    {
        internal static readonly Guid StorageFmtid = new Guid("B725F130-47EF-101A-A5F1-02608C9EEBAC");
        internal static readonly Guid SyntheticOtherFmtid = new Guid("12345678-1234-4321-8765-123456789ABC");

        internal static byte[] Build0x2EGuidItem(Guid guid, byte flagByte = 0x80, bool withExtBlock = false)
        {
            int len = withExtBlock ? 0x3A : 0x14;
            var item = new byte[len];
            SyntheticRegfBuilder.WriteUInt16LE(item, 0, (ushort)len);
            item[2] = 0x2E;
            item[3] = flagByte;
            Buffer.BlockCopy(guid.ToByteArray(), 0, item, 4, 16);
            if (withExtBlock)
            {
                // Synthetic 0xBEEF0026-style trailing extension block (0x26 bytes starting at +20).
                SyntheticRegfBuilder.WriteUInt16LE(item, 20, 0x0026);
                SyntheticRegfBuilder.WriteUInt16LE(item, 22, 0x0001);
                SyntheticRegfBuilder.WriteUInt32LE(item, 24, 0xBEEF0026u);
            }
            return TreeUserActivityTestHelpers.AppendTerminator(item);
        }

        internal static byte[] Build0xC3NetworkItem(
            string location,
            string provider = "Microsoft Network",
            string description = "Synthetic share description")
        {
            using (var ms = new MemoryStream())
            {
                ms.Write(new byte[5], 0, 5);
                WriteAsciiZ(ms, location ?? "");
                WriteAsciiZ(ms, provider ?? "");
                WriteAsciiZ(ms, description ?? "");
                byte[] raw = ms.ToArray();
                SyntheticRegfBuilder.WriteUInt16LE(raw, 0, (ushort)raw.Length);
                raw[2] = 0xC3;
                raw[3] = 0x01;
                raw[4] = 0xC5;
                return TreeUserActivityTestHelpers.AppendTerminator(raw);
            }
        }

        internal static byte[] Build0x00KnownFolderItem(Guid guid)
        {
            var item = new byte[30];
            SyntheticRegfBuilder.WriteUInt16LE(item, 0, (ushort)item.Length);
            item[2] = 0x00;
            item[3] = 0x00;
            SyntheticRegfBuilder.WriteUInt16LE(item, 4, 0x001A);
            SyntheticRegfBuilder.WriteUInt32LE(item, 6, 0x23FEBBEEu);
            SyntheticRegfBuilder.WriteUInt32LE(item, 10, 0x00000010u);
            Buffer.BlockCopy(guid.ToByteArray(), 0, item, 14, 16);
            return TreeUserActivityTestHelpers.AppendTerminator(item);
        }

        internal static byte[] BuildLpwstrPropRecord(uint propId, string text, bool inflateCharCount = false)
        {
            string s = (text ?? "") + "\0";
            byte[] utf16 = Encoding.Unicode.GetBytes(s);
            int pad = (4 - ((17 + utf16.Length) & 3)) & 3;
            int total = 17 + utf16.Length + pad;
            var rec = new byte[total];
            SyntheticRegfBuilder.WriteUInt32LE(rec, 0, (uint)total);
            SyntheticRegfBuilder.WriteUInt32LE(rec, 4, propId);
            rec[8] = 0; // reserved
            SyntheticRegfBuilder.WriteUInt16LE(rec, 9, 0x001F); // VT_LPWSTR
            SyntheticRegfBuilder.WriteUInt16LE(rec, 11, 0x0000);
            uint charCount = inflateCharCount ? (uint)(s.Length + 50) : (uint)s.Length;
            SyntheticRegfBuilder.WriteUInt32LE(rec, 13, charCount);
            Buffer.BlockCopy(utf16, 0, rec, 17, utf16.Length);
            return rec;
        }

        internal static byte[] BuildTruncatedPropRecord(uint propId, uint claimedSize, int actualBytes)
        {
            int len = Math.Max(8, actualBytes);
            var rec = new byte[len];
            SyntheticRegfBuilder.WriteUInt32LE(rec, 0, claimedSize);
            SyntheticRegfBuilder.WriteUInt32LE(rec, 4, propId);
            return rec;
        }

        internal static byte[] Build1SpsBlock(Guid fmtid, bool appendZeroTerminator, params byte[][] records)
        {
            using (var ms = new MemoryStream())
            {
                ms.Write(new byte[4], 0, 4); // size placeholder
                ms.Write(new byte[] { (byte)'1', (byte)'S', (byte)'P', (byte)'S' }, 0, 4);
                byte[] fmtidBytes = fmtid.ToByteArray();
                ms.Write(fmtidBytes, 0, 16);
                if (records != null)
                {
                    for (int i = 0; i < records.Length; i++)
                    {
                        if (records[i] != null && records[i].Length > 0)
                            ms.Write(records[i], 0, records[i].Length);
                    }
                }
                if (appendZeroTerminator)
                    ms.Write(new byte[4], 0, 4);
                byte[] block = ms.ToArray();
                SyntheticRegfBuilder.WriteUInt32LE(block, 0, (uint)block.Length);
                return block;
            }
        }

        internal static byte[] Build0x00PropertyViewItem(params byte[][] storageBlocks)
        {
            using (var ms = new MemoryStream())
            {
                // Matches real layout: size(2) 00 00 innerSize(2) bbaf933b listSize(2) 0400 0000 0000 <1SPS blocks...>
                ms.Write(new byte[18], 0, 18);
                long listStart = ms.Position;
                if (storageBlocks != null)
                {
                    for (int i = 0; i < storageBlocks.Length; i++)
                    {
                        if (storageBlocks[i] != null && storageBlocks[i].Length > 0)
                            ms.Write(storageBlocks[i], 0, storageBlocks[i].Length);
                    }
                }
                ms.Write(new byte[4], 0, 4); // property store list terminator
                byte[] raw = ms.ToArray();
                SyntheticRegfBuilder.WriteUInt16LE(raw, 0, (ushort)raw.Length);
                raw[2] = 0x00;
                raw[3] = 0x00;
                SyntheticRegfBuilder.WriteUInt16LE(raw, 4, (ushort)(raw.Length - 6));
                SyntheticRegfBuilder.WriteUInt32LE(raw, 6, 0x3B93AFBBu);
                SyntheticRegfBuilder.WriteUInt16LE(raw, 10, (ushort)(raw.Length - listStart));
                SyntheticRegfBuilder.WriteUInt16LE(raw, 12, 0x0004);
                return TreeUserActivityTestHelpers.AppendTerminator(raw);
            }
        }

        internal static byte[] Build0x01ControlPanelCategoryItem(uint categoryId, uint signature = 0x39DE2184u)
        {
            var item = new byte[12];
            SyntheticRegfBuilder.WriteUInt16LE(item, 0, 12);
            item[2] = 0x01;
            item[3] = 0x00;
            SyntheticRegfBuilder.WriteUInt32LE(item, 4, signature);
            SyntheticRegfBuilder.WriteUInt32LE(item, 8, categoryId);
            return TreeUserActivityTestHelpers.AppendTerminator(item);
        }

        internal static byte[] BuildZipContentsItem(
            byte type,
            string name,
            uint? overrideNameLen = null,
            uint secondNameLen = 0u,
            bool appendNul = false)
        {
            string text = name ?? "";
            byte[] utf16 = Encoding.Unicode.GetBytes(appendNul ? (text + "\0") : text);
            int total = 0x5C + utf16.Length;
            var item = new byte[total];
            SyntheticRegfBuilder.WriteUInt16LE(item, 0, (ushort)total);
            item[2] = type;
            SyntheticRegfBuilder.WriteUInt32LE(item, 0x54, overrideNameLen ?? (uint)text.Length);
            SyntheticRegfBuilder.WriteUInt32LE(item, 0x58, secondNameLen);
            Buffer.BlockCopy(utf16, 0, item, 0x5C, utf16.Length);
            return TreeUserActivityTestHelpers.AppendTerminator(item);
        }

        internal static byte[] BuildMruListEx(bool includeTerminator, params uint[] slots)
        {
            int count = (slots != null ? slots.Length : 0) + (includeTerminator ? 1 : 0);
            var buf = new byte[count * 4];
            if (slots != null)
            {
                for (int i = 0; i < slots.Length; i++)
                    SyntheticRegfBuilder.WriteUInt32LE(buf, i * 4, slots[i]);
            }
            if (includeTerminator)
                SyntheticRegfBuilder.WriteUInt32LE(buf, (count - 1) * 4, 0xFFFFFFFFu);
            return buf;
        }

        private static void WriteAsciiZ(MemoryStream ms, string text)
        {
            byte[] bytes = Encoding.ASCII.GetBytes(text);
            ms.Write(bytes, 0, bytes.Length);
            ms.WriteByte(0);
        }
    }
}
#endif
