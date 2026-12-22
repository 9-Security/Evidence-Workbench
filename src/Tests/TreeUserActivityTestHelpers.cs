#if INCLUDE_TESTS
using System;
using System.IO;
using System.Text;

namespace IR_Collect.Tests
{
    internal static class TreeUserActivityTestHelpers
    {
        internal static byte[] BuildUserAssistWin7(
            int runCount,
            int focusCount,
            uint focusTimeMs,
            long fileTime,
            int totalLength = 72)
        {
            int len = Math.Max(72, totalLength);
            var buf = new byte[len];
            SyntheticRegfBuilder.WriteUInt32LE(buf, 4, unchecked((uint)runCount));
            SyntheticRegfBuilder.WriteUInt32LE(buf, 8, unchecked((uint)focusCount));
            SyntheticRegfBuilder.WriteUInt32LE(buf, 12, focusTimeMs);
            SyntheticRegfBuilder.WriteInt64LE(buf, 60, fileTime);
            return buf;
        }

        internal static byte[] BuildUserAssistWin7(
            int runCount,
            int focusCount,
            uint focusTimeMs,
            DateTime? lastRunUtc,
            int totalLength = 72)
        {
            long ft = lastRunUtc.HasValue ? ToUtcFileTime(lastRunUtc.Value) : 0L;
            return BuildUserAssistWin7(runCount, focusCount, focusTimeMs, ft, totalLength);
        }

        internal static byte[] BuildUserAssistXp(int rawRunCount, DateTime? lastRunUtc)
        {
            long ft = lastRunUtc.HasValue ? ToUtcFileTime(lastRunUtc.Value) : 0L;
            var buf = new byte[16];
            SyntheticRegfBuilder.WriteUInt32LE(buf, 4, unchecked((uint)rawRunCount));
            SyntheticRegfBuilder.WriteInt64LE(buf, 8, ft);
            return buf;
        }

        internal static long ToUtcFileTime(DateTime dt)
        {
            DateTime utc = dt.Kind == DateTimeKind.Utc ? dt : DateTime.SpecifyKind(dt, DateTimeKind.Utc);
            return utc.ToFileTimeUtc();
        }

        internal static byte[] AppendTerminator(byte[] item)
        {
            var full = new byte[item.Length + 2];
            Buffer.BlockCopy(item, 0, full, 0, item.Length);
            return full;
        }

        internal static byte[] BuildRootFolderItem(Guid guid, byte sortIndex = 0x50)
        {
            var item = new byte[20];
            SyntheticRegfBuilder.WriteUInt16LE(item, 0, (ushort)item.Length);
            item[2] = 0x1F;
            item[3] = sortIndex;
            Buffer.BlockCopy(guid.ToByteArray(), 0, item, 4, 16);
            return AppendTerminator(item);
        }

        internal static byte[] BuildVolumeItem(byte type, string asciiDrive, Guid? guid = null, byte flagByte = 0x00)
        {
            if (!string.IsNullOrEmpty(asciiDrive))
            {
                byte[] text = Encoding.ASCII.GetBytes(asciiDrive);
                int len = Math.Max(25, 3 + text.Length + 1);
                var item = new byte[len];
                SyntheticRegfBuilder.WriteUInt16LE(item, 0, (ushort)len);
                item[2] = type;
                Buffer.BlockCopy(text, 0, item, 3, text.Length);
                return AppendTerminator(item);
            }
            var guidItem = new byte[20];
            SyntheticRegfBuilder.WriteUInt16LE(guidItem, 0, 20);
            guidItem[2] = type;
            guidItem[3] = flagByte;
            if (guid.HasValue)
                Buffer.BlockCopy(guid.Value.ToByteArray(), 0, guidItem, 4, 16);
            return AppendTerminator(guidItem);
        }

        internal static byte[] BuildFileEntryItemRaw(
            byte type,
            string shortName,
            string longName = null,
            ushort extVersion = 9,
            DateTime? created = null,
            DateTime? accessed = null,
            bool utf16ShortName = false)
        {
            using (var ms = new MemoryStream())
            {
                var hdr = new byte[14];
                hdr[2] = type;
                ms.Write(hdr, 0, hdr.Length);

                if (utf16ShortName)
                {
                    byte[] nameBytes = Encoding.Unicode.GetBytes((shortName ?? "") + "\0");
                    ms.Write(nameBytes, 0, nameBytes.Length);
                }
                else
                {
                    byte[] nameBytes = Encoding.ASCII.GetBytes(shortName ?? "");
                    ms.Write(nameBytes, 0, nameBytes.Length);
                    ms.WriteByte(0);
                    if ((ms.Length & 1L) != 0L)
                        ms.WriteByte(0);
                }

                if (longName != null)
                {
                    byte[] ext = BuildBeef0004Block(extVersion, longName, created, accessed);
                    ms.Write(ext, 0, ext.Length);
                }

                byte[] raw = ms.ToArray();
                SyntheticRegfBuilder.WriteUInt16LE(raw, 0, (ushort)raw.Length);
                return raw;
            }
        }

        internal static byte[] BuildFileEntryItem(
            byte type,
            string shortName,
            string longName = null,
            ushort extVersion = 9,
            DateTime? created = null,
            DateTime? accessed = null,
            bool utf16ShortName = false)
        {
            return AppendTerminator(BuildFileEntryItemRaw(
                type, shortName, longName, extVersion, created, accessed, utf16ShortName));
        }

        internal static byte[] BuildBeef0004Block(
            ushort version,
            string longName,
            DateTime? created = null,
            DateTime? accessed = null,
            ushort v3LocalizedNameSize = 0)
        {
            // Build each BEEF0004 version from its own binary field layout (independent of decoder offsets).
            using (var ms = new MemoryStream())
            {
                var common = new byte[16]; // +0x00 size, +0x02 version, +0x04 signature, +0x08 created, +0x0C accessed
                SyntheticRegfBuilder.WriteUInt16LE(common, 2, version);
                SyntheticRegfBuilder.WriteUInt32LE(common, 4, 0xBEEF0004u);
                if (created.HasValue)
                    WriteFatDateTime(common, 8, created.Value);
                if (accessed.HasValue)
                    WriteFatDateTime(common, 12, accessed.Value);
                ms.Write(common, 0, common.Length);

                if (version >= 3 && version <= 6)
                {
                    // +0x10 uint16 unknown/id (0x0014), +0x12 uint16 localizedNameSize -> long name starts at +0x14
                    var v3Hdr = new byte[4];
                    SyntheticRegfBuilder.WriteUInt16LE(v3Hdr, 0, 0x0014);
                    SyntheticRegfBuilder.WriteUInt16LE(v3Hdr, 2, v3LocalizedNameSize);
                    ms.Write(v3Hdr, 0, v3Hdr.Length);
                }
                else
                {
                    // v7+: +0x10 uint16 unknown (2), +0x12 MFT file ref (8), +0x1A unknown2 (8),
                    //      +0x22 uint16 longStringSize (2), +0x24 unknown3 (2) -> v7 long name at +0x26
                    var v7Hdr = new byte[22];
                    SyntheticRegfBuilder.WriteUInt16LE(v7Hdr, 0, 0x002A);
                    ms.Write(v7Hdr, 0, v7Hdr.Length);
                    if (version >= 8)
                    {
                        // v8 adds 4 bytes -> long name at +0x2A
                        ms.Write(new byte[4], 0, 4);
                    }
                    if (version >= 9)
                    {
                        // v9 adds another 4 bytes -> long name at +0x2E
                        ms.Write(new byte[4], 0, 4);
                    }
                }

                byte[] utf16 = Encoding.Unicode.GetBytes((longName ?? "") + "\0");
                ms.Write(utf16, 0, utf16.Length);
                if (version >= 3 && version <= 6 && v3LocalizedNameSize > 0)
                {
                    var locBytes = new byte[v3LocalizedNameSize];
                    ms.Write(locBytes, 0, locBytes.Length);
                }

                var trailer = new byte[2];
                SyntheticRegfBuilder.WriteUInt16LE(trailer, 0, 0x0014);
                ms.Write(trailer, 0, trailer.Length);

                byte[] block = ms.ToArray();
                SyntheticRegfBuilder.WriteUInt16LE(block, 0, (ushort)block.Length);
                return block;
            }
        }

        internal static byte[] BuildNetworkLocationItem(byte type, string location, byte flags = 0)
        {
            byte[] text = Encoding.ASCII.GetBytes(location ?? "");
            var item = new byte[5 + text.Length + 1];
            SyntheticRegfBuilder.WriteUInt16LE(item, 0, (ushort)item.Length);
            item[2] = type;
            item[3] = flags;
            Buffer.BlockCopy(text, 0, item, 5, text.Length);
            return AppendTerminator(item);
        }

        internal static byte[] BuildUriItem(string uri, bool unicode, bool withSubDataHeader = false, bool compactHeader = false)
        {
            byte[] text = unicode
                ? Encoding.Unicode.GetBytes((uri ?? "") + "\0")
                : Encoding.ASCII.GetBytes((uri ?? "") + "\0");
            using (var ms = new MemoryStream())
            {
                ms.WriteByte(0);
                ms.WriteByte(0);
                ms.WriteByte(0x61);
                ms.WriteByte((byte)(unicode ? 0x80 : 0x00));
                if (!compactHeader)
                {
                    if (withSubDataHeader)
                    {
                        var subHdr = new byte[2 + 36];
                        SyntheticRegfBuilder.WriteUInt16LE(subHdr, 0, 36);
                        ms.Write(subHdr, 0, subHdr.Length);
                    }
                    else
                    {
                        ms.WriteByte(0);
                        ms.WriteByte(0);
                    }
                }
                ms.Write(text, 0, text.Length);
                byte[] raw = ms.ToArray();
                SyntheticRegfBuilder.WriteUInt16LE(raw, 0, (ushort)raw.Length);
                return AppendTerminator(raw);
            }
        }

        internal static byte[] BuildControlPanelItem(Guid guid)
        {
            var item = new byte[30];
            SyntheticRegfBuilder.WriteUInt16LE(item, 0, (ushort)item.Length);
            item[2] = 0x71;
            Buffer.BlockCopy(guid.ToByteArray(), 0, item, 14, 16);
            return AppendTerminator(item);
        }

        internal static byte[] BuildDelegateItem(
            string shortName,
            string longName = null,
            ushort extVersion = 9,
            bool postGuidExtBlock = true,
            bool includeCfsf = true,
            DateTime? created = null,
            DateTime? accessed = null,
            bool padInnerBody = true)
        {
            // Real 0x74 CFSF layout:
            // +0 size(2), +2 0x74(1), +3 0x00(1), +4 innerDataSize(2), +6 'CFSF'(4),
            // +10 innerBodySize(2, excluding its own 2 bytes), +12 innerBody (type 0x31 at +12, short name at +24),
            // +12+innerBodySize delegateGuid(16) + classGuid(16), then BEEF0004 extension block(s).
            byte[] innerBody;
            using (var innerMs = new MemoryStream())
            {
                var bodyHdr = new byte[12];
                bodyHdr[0] = 0x31; // inner file entry type
                SyntheticRegfBuilder.WriteUInt16LE(bodyHdr, 10, 0x0011); // file attributes
                innerMs.Write(bodyHdr, 0, bodyHdr.Length);

                byte[] shortBytes = Encoding.ASCII.GetBytes(shortName ?? "");
                innerMs.Write(shortBytes, 0, shortBytes.Length);
                innerMs.WriteByte(0);
                if (padInnerBody)
                {
                    if ((innerMs.Length & 1L) != 0L)
                        innerMs.WriteByte(0);
                    if (postGuidExtBlock)
                    {
                        innerMs.WriteByte(0);
                        innerMs.WriteByte(0);
                    }
                }
                if (!postGuidExtBlock && longName != null)
                {
                    if ((innerMs.Length & 1L) != 0L)
                        innerMs.WriteByte(0);
                    byte[] ext = BuildBeef0004Block(extVersion, longName, created, accessed);
                    innerMs.Write(ext, 0, ext.Length);
                }
                innerBody = innerMs.ToArray();
            }

            using (var ms = new MemoryStream())
            {
                var hdr = new byte[12];
                hdr[2] = 0x74;
                SyntheticRegfBuilder.WriteUInt16LE(hdr, 4, (ushort)(4 + 2 + innerBody.Length));
                if (includeCfsf)
                {
                    hdr[6] = (byte)'C'; hdr[7] = (byte)'F'; hdr[8] = (byte)'S'; hdr[9] = (byte)'F';
                }
                else
                {
                    hdr[6] = (byte)'N'; hdr[7] = (byte)'O'; hdr[8] = (byte)'P'; hdr[9] = (byte)'E';
                }
                SyntheticRegfBuilder.WriteUInt16LE(hdr, 10, (ushort)innerBody.Length);
                ms.Write(hdr, 0, hdr.Length);
                ms.Write(innerBody, 0, innerBody.Length);

                if (postGuidExtBlock)
                {
                    byte[] delegateGuid = new Guid("5E591A74-DF96-48D3-8D67-1733BCEE28BA").ToByteArray();
                    byte[] classGuid = new Guid("22334455-6677-4889-8AAA-BBCCDDEEFF11").ToByteArray();
                    ms.Write(delegateGuid, 0, 16);
                    ms.Write(classGuid, 0, 16);
                    if (longName != null)
                    {
                        byte[] ext = BuildBeef0004Block(extVersion, longName, created, accessed);
                        ms.Write(ext, 0, ext.Length);
                    }
                }

                byte[] raw = ms.ToArray();
                SyntheticRegfBuilder.WriteUInt16LE(raw, 0, (ushort)raw.Length);
                return AppendTerminator(raw);
            }
        }

        internal static byte[] BuildUnknownTypeItem(byte type, int bodyBytes = 6)
        {
            var item = new byte[3 + bodyBytes];
            SyntheticRegfBuilder.WriteUInt16LE(item, 0, (ushort)item.Length);
            item[2] = type;
            return AppendTerminator(item);
        }

        internal static void WriteFatDateTime(byte[] buf, int offset, DateTime dt)
        {
            ushort dosDate = (ushort)(((dt.Year - 1980) << 9) | (dt.Month << 5) | dt.Day);
            ushort dosTime = (ushort)((dt.Hour << 11) | (dt.Minute << 5) | (dt.Second / 2));
            SyntheticRegfBuilder.WriteUInt16LE(buf, offset, dosDate);
            SyntheticRegfBuilder.WriteUInt16LE(buf, offset + 2, dosTime);
        }
    }
}
#endif
