#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    internal sealed class SyntheticRegfValue
    {
        internal string Name;
        internal bool UseUtf16Name;
        internal RegfValueType Type;
        internal byte[] Data;
        internal bool ForceNonResident;
        internal uint WrittenVkOffset;
        internal uint WrittenDataOffset;

        internal static SyntheticRegfValue Sz(string name, string text, bool utf16Name = false)
        {
            return new SyntheticRegfValue { Name = name ?? "", UseUtf16Name = utf16Name, Type = RegfValueType.Sz, Data = Encoding.Unicode.GetBytes((text ?? "") + "\0") };
        }

        internal static SyntheticRegfValue ExpandSz(string name, string text, bool utf16Name = false)
        {
            return new SyntheticRegfValue { Name = name ?? "", UseUtf16Name = utf16Name, Type = RegfValueType.ExpandSz, Data = Encoding.Unicode.GetBytes((text ?? "") + "\0") };
        }

        internal static SyntheticRegfValue MultiSz(string name, params string[] items)
        {
            string joined = items == null || items.Length == 0 ? "\0" : string.Join("\0", items) + "\0\0";
            return new SyntheticRegfValue { Name = name ?? "", Type = RegfValueType.MultiSz, Data = Encoding.Unicode.GetBytes(joined) };
        }

        internal static SyntheticRegfValue Dword(string name, uint val)
        {
            return new SyntheticRegfValue { Name = name ?? "", Type = RegfValueType.Dword, Data = new[] { (byte)val, (byte)(val >> 8), (byte)(val >> 16), (byte)(val >> 24) } };
        }

        internal static SyntheticRegfValue DwordBE(string name, uint val)
        {
            return new SyntheticRegfValue { Name = name ?? "", Type = RegfValueType.DwordBigEndian, Data = new[] { (byte)(val >> 24), (byte)(val >> 16), (byte)(val >> 8), (byte)val } };
        }

        internal static SyntheticRegfValue Qword(string name, ulong val)
        {
            var data = new byte[8];
            for (int i = 0; i < 8; i++) data[i] = (byte)(val >> (i * 8));
            return new SyntheticRegfValue { Name = name ?? "", Type = RegfValueType.Qword, Data = data };
        }

        internal static SyntheticRegfValue Binary(string name, byte[] bytes)
        {
            return new SyntheticRegfValue { Name = name ?? "", Type = RegfValueType.Binary, Data = bytes ?? new byte[0] };
        }
    }

    internal sealed class SyntheticRegfKey
    {
        internal string Name;
        internal bool UseUtf16Name;
        internal DateTime LastWritten = new DateTime(2026, 6, 15, 10, 30, 0, DateTimeKind.Utc);
        internal string SubkeyListKind = "lh";
        internal readonly List<SyntheticRegfKey> Subkeys = new List<SyntheticRegfKey>();
        internal readonly List<SyntheticRegfValue> Values = new List<SyntheticRegfValue>();
        internal uint WrittenOffset;
        internal uint WrittenSubkeyListOffset;
        internal uint WrittenValueListOffset;

        internal SyntheticRegfKey(string name) { Name = name ?? ""; }

        internal SyntheticRegfKey AddSubkey(string name, bool utf16Name = false, string listKind = "lh", DateTime? lastWritten = null)
        {
            var child = new SyntheticRegfKey(name) { UseUtf16Name = utf16Name, SubkeyListKind = listKind ?? "lh" };
            if (lastWritten.HasValue) child.LastWritten = lastWritten.Value;
            Subkeys.Add(child);
            return child;
        }

        internal SyntheticRegfKey EnsurePath(string path, DateTime? leafLastWritten = null)
        {
            SyntheticRegfKey current = this;
            string[] parts = (path ?? "").Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                SyntheticRegfKey next = null;
                for (int j = 0; j < current.Subkeys.Count; j++)
                    if (string.Equals(current.Subkeys[j].Name, parts[i], StringComparison.OrdinalIgnoreCase)) { next = current.Subkeys[j]; break; }
                current = next ?? current.AddSubkey(parts[i]);
            }
            if (leafLastWritten.HasValue) current.LastWritten = leafLastWritten.Value;
            return current;
        }

        internal SyntheticRegfKey AddValue(SyntheticRegfValue value) { Values.Add(value); return this; }
    }

    internal sealed class SyntheticRegfBuilder
    {
        internal uint PrimarySequence = 1;
        internal uint SecondarySequence = 1;
        internal uint MajorVersion = 1;
        internal uint MinorVersion = 5;
        internal DateTime LastWritten = new DateTime(2026, 6, 15, 10, 0, 0, DateTimeKind.Utc);
        internal bool CorruptChecksum;
        internal readonly SyntheticRegfKey Root = new SyntheticRegfKey("ROOT");
        internal uint RootCellOffset;

        internal byte[] Build()
        {
            var hbin = new MemoryStream();
            hbin.Write(new byte[32], 0, 32);
            RootCellOffset = WriteKey(hbin, Root, RegfBinary.NilOffset);

            int rawLen = (int)hbin.Length;
            int hbinSize = Math.Max(4096, ((rawLen + 4095) / 4096) * 4096);
            if (hbinSize > rawLen)
            {
                int freeSize = hbinSize - rawLen;
                var pad = new byte[freeSize];
                WriteUInt32LE(pad, 0, (uint)freeSize);
                hbin.Write(pad, 0, pad.Length);
            }

            byte[] hbinBytes = hbin.ToArray();
            hbinBytes[0] = (byte)'h'; hbinBytes[1] = (byte)'b'; hbinBytes[2] = (byte)'i'; hbinBytes[3] = (byte)'n';
            WriteUInt32LE(hbinBytes, 0x04, 0u);
            WriteUInt32LE(hbinBytes, 0x08, (uint)hbinSize);

            var baseBlock = new byte[4096];
            baseBlock[0] = (byte)'r'; baseBlock[1] = (byte)'e'; baseBlock[2] = (byte)'g'; baseBlock[3] = (byte)'f';
            WriteUInt32LE(baseBlock, 0x04, PrimarySequence);
            WriteUInt32LE(baseBlock, 0x08, SecondarySequence);
            WriteInt64LE(baseBlock, 0x0C, ToFileTime(LastWritten));
            WriteUInt32LE(baseBlock, 0x14, MajorVersion);
            WriteUInt32LE(baseBlock, 0x18, MinorVersion);
            WriteUInt32LE(baseBlock, 0x1C, 0u);
            WriteUInt32LE(baseBlock, 0x20, 1u);
            WriteUInt32LE(baseBlock, 0x24, RootCellOffset);
            WriteUInt32LE(baseBlock, 0x28, (uint)hbinSize);
            WriteUInt32LE(baseBlock, 0x2C, 1u);

            uint checksum = RegfBinary.ComputeBaseBlockChecksum(baseBlock);
            if (CorruptChecksum) checksum ^= 0x12345678u;
            WriteUInt32LE(baseBlock, 0x1FC, checksum);

            var full = new byte[4096 + hbinBytes.Length];
            Buffer.BlockCopy(baseBlock, 0, full, 0, 4096);
            Buffer.BlockCopy(hbinBytes, 0, full, 4096, hbinBytes.Length);
            return full;
        }

        internal string WriteTo(string path)
        {
            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllBytes(path, Build());
            return path;
        }

        private uint WriteKey(MemoryStream hbin, SyntheticRegfKey key, uint parentOffset)
        {
            byte[] nameBytes = EncodeName(key.Name, key.UseUtf16Name);
            var nk = new byte[0x4C + nameBytes.Length];
            nk[0] = (byte)'n'; nk[1] = (byte)'k';
            ushort flags = (ushort)((parentOffset == RegfBinary.NilOffset ? 0x0004 : 0) | (key.UseUtf16Name ? 0 : 0x0020));
            WriteUInt16LE(nk, 0x02, flags);
            WriteInt64LE(nk, 0x04, ToFileTime(key.LastWritten));
            WriteUInt32LE(nk, 0x10, parentOffset);
            WriteUInt32LE(nk, 0x14, (uint)key.Subkeys.Count);
            WriteUInt32LE(nk, 0x1C, RegfBinary.NilOffset);
            WriteUInt32LE(nk, 0x20, RegfBinary.NilOffset);
            WriteUInt32LE(nk, 0x24, (uint)key.Values.Count);
            WriteUInt32LE(nk, 0x28, RegfBinary.NilOffset);
            WriteUInt32LE(nk, 0x2C, RegfBinary.NilOffset);
            WriteUInt32LE(nk, 0x30, RegfBinary.NilOffset);
            WriteUInt16LE(nk, 0x48, (ushort)nameBytes.Length);
            Buffer.BlockCopy(nameBytes, 0, nk, 0x4C, nameBytes.Length);

            uint nkOffset = AllocCell(hbin, nk);
            key.WrittenOffset = nkOffset;

            if (key.Values.Count > 0)
            {
                var valList = new byte[key.Values.Count * 4];
                for (int i = 0; i < key.Values.Count; i++)
                    WriteUInt32LE(valList, i * 4, WriteValue(hbin, key.Values[i]));
                uint valListOffset = AllocCell(hbin, valList);
                key.WrittenValueListOffset = valListOffset;
                PatchUInt32LE(hbin, nkOffset + 4u + 0x28u, valListOffset);
            }

            if (key.Subkeys.Count > 0)
            {
                var childOffsets = new uint[key.Subkeys.Count];
                var childNames = new string[key.Subkeys.Count];
                for (int i = 0; i < key.Subkeys.Count; i++)
                {
                    childOffsets[i] = WriteKey(hbin, key.Subkeys[i], nkOffset);
                    childNames[i] = key.Subkeys[i].Name;
                }
                uint subListOffset = WriteSubkeyList(hbin, key.SubkeyListKind, childOffsets, childNames);
                key.WrittenSubkeyListOffset = subListOffset;
                PatchUInt32LE(hbin, nkOffset + 4u + 0x1Cu, subListOffset);
            }
            return nkOffset;
        }

        private uint WriteValue(MemoryStream hbin, SyntheticRegfValue val)
        {
            byte[] nameBytes = string.IsNullOrEmpty(val.Name) ? new byte[0] : EncodeName(val.Name, val.UseUtf16Name);
            byte[] data = val.Data ?? new byte[0];
            uint dataSizeField;
            uint dataOffsetField = 0;

            if (!val.ForceNonResident && data.Length <= 4)
            {
                dataSizeField = 0x80000000u | (uint)data.Length;
                for (int i = 0; i < data.Length; i++) dataOffsetField |= ((uint)data[i]) << (i * 8);
            }
            else if (data.Length == 0)
            {
                dataSizeField = 0u;
                dataOffsetField = RegfBinary.NilOffset;
            }
            else if (MinorVersion >= 4 && data.Length > RegfValueReader.BigDataSegmentMaxBytes)
            {
                dataSizeField = (uint)data.Length;
                dataOffsetField = WriteBigData(hbin, data);
            }
            else
            {
                dataSizeField = (uint)data.Length;
                dataOffsetField = AllocCell(hbin, data);
            }

            val.WrittenDataOffset = dataOffsetField;
            var vk = new byte[0x14 + nameBytes.Length];
            vk[0] = (byte)'v'; vk[1] = (byte)'k';
            WriteUInt16LE(vk, 0x02, (ushort)nameBytes.Length);
            WriteUInt32LE(vk, 0x04, dataSizeField);
            WriteUInt32LE(vk, 0x08, dataOffsetField);
            WriteUInt32LE(vk, 0x0C, (uint)val.Type);
            WriteUInt16LE(vk, 0x10, (ushort)(nameBytes.Length > 0 && !val.UseUtf16Name ? 0x0001 : 0));
            if (nameBytes.Length > 0) Buffer.BlockCopy(nameBytes, 0, vk, 0x14, nameBytes.Length);

            uint vkOffset = AllocCell(hbin, vk);
            val.WrittenVkOffset = vkOffset;
            return vkOffset;
        }

        private static uint WriteBigData(MemoryStream hbin, byte[] data)
        {
            const int maxSeg = RegfValueReader.BigDataSegmentMaxBytes;
            int segCount = (data.Length + maxSeg - 1) / maxSeg;
            var segList = new byte[segCount * 4];
            int pos = 0;
            for (int i = 0; i < segCount; i++)
            {
                int chunk = Math.Min(data.Length - pos, maxSeg);
                var segPayload = new byte[chunk];
                Buffer.BlockCopy(data, pos, segPayload, 0, chunk);
                WriteUInt32LE(segList, i * 4, AllocCell(hbin, segPayload));
                pos += chunk;
            }
            uint segListOffset = AllocCell(hbin, segList);
            var db = new byte[8];
            db[0] = (byte)'d'; db[1] = (byte)'b';
            WriteUInt16LE(db, 2, (ushort)segCount);
            WriteUInt32LE(db, 4, segListOffset);
            return AllocCell(hbin, db);
        }

        private static uint WriteSubkeyList(MemoryStream hbin, string kind, uint[] childOffsets, string[] childNames)
        {
            if (string.Equals(kind, "ri", StringComparison.OrdinalIgnoreCase))
            {
                int split = Math.Max(1, childOffsets.Length / 2);
                var leaves = new List<uint>();
                leaves.Add(WriteLeafList(hbin, "lh", childOffsets, childNames, 0, split));
                if (split < childOffsets.Length)
                    leaves.Add(WriteLeafList(hbin, "li", childOffsets, childNames, split, childOffsets.Length - split));
                var ri = new byte[4 + leaves.Count * 4];
                ri[0] = (byte)'r'; ri[1] = (byte)'i';
                WriteUInt16LE(ri, 2, (ushort)leaves.Count);
                for (int i = 0; i < leaves.Count; i++) WriteUInt32LE(ri, 4 + i * 4, leaves[i]);
                return AllocCell(hbin, ri);
            }
            return WriteLeafList(hbin, kind ?? "lh", childOffsets, childNames, 0, childOffsets.Length);
        }

        private static uint WriteLeafList(MemoryStream hbin, string kind, uint[] offsets, string[] names, int start, int count)
        {
            if (string.Equals(kind, "li", StringComparison.OrdinalIgnoreCase))
            {
                var li = new byte[4 + count * 4];
                li[0] = (byte)'l'; li[1] = (byte)'i';
                WriteUInt16LE(li, 2, (ushort)count);
                for (int i = 0; i < count; i++) WriteUInt32LE(li, 4 + i * 4, offsets[start + i]);
                return AllocCell(hbin, li);
            }
            bool isLf = string.Equals(kind, "lf", StringComparison.OrdinalIgnoreCase);
            var list = new byte[4 + count * 8];
            list[0] = (byte)'l'; list[1] = (byte)(isLf ? 'f' : 'h');
            WriteUInt16LE(list, 2, (ushort)count);
            for (int i = 0; i < count; i++)
            {
                WriteUInt32LE(list, 4 + i * 8, offsets[start + i]);
                uint hint = isLf
                    ? RegfBinary.ComputeLfHint(names[start + i])
                    : RegfBinary.ComputeLhHash(names[start + i]);
                WriteUInt32LE(list, 8 + i * 8, hint);
            }
            return AllocCell(hbin, list);
        }

        private static uint AllocCell(MemoryStream hbin, byte[] payload)
        {
            long pos = hbin.Position;
            int totalSize = Math.Max(8, ((4 + payload.Length + 7) / 8) * 8);
            var cell = new byte[totalSize];
            WriteUInt32LE(cell, 0, unchecked((uint)(-totalSize)));
            Buffer.BlockCopy(payload, 0, cell, 4, payload.Length);
            hbin.Write(cell, 0, cell.Length);
            return (uint)pos;
        }

        private static byte[] EncodeName(string name, bool utf16)
        {
            if (string.IsNullOrEmpty(name)) return new byte[0];
            if (utf16) return Encoding.Unicode.GetBytes(name);
            var bytes = new byte[name.Length];
            for (int i = 0; i < name.Length; i++) bytes[i] = (byte)name[i];
            return bytes;
        }

        private static long ToFileTime(DateTime dt)
        {
            if (dt == DateTime.MinValue) return 0L;
            return dt.Kind == DateTimeKind.Utc ? dt.ToFileTimeUtc() : DateTime.SpecifyKind(dt, DateTimeKind.Utc).ToFileTimeUtc();
        }

        internal static void WriteUInt16LE(byte[] buf, int offset, ushort val)
        {
            buf[offset] = (byte)val;
            buf[offset + 1] = (byte)(val >> 8);
        }

        internal static void WriteUInt32LE(byte[] buf, int offset, uint val)
        {
            buf[offset] = (byte)val;
            buf[offset + 1] = (byte)(val >> 8);
            buf[offset + 2] = (byte)(val >> 16);
            buf[offset + 3] = (byte)(val >> 24);
        }

        internal static void WriteInt64LE(byte[] buf, int offset, long val)
        {
            ulong u = unchecked((ulong)val);
            for (int i = 0; i < 8; i++) buf[offset + i] = (byte)(u >> (i * 8));
        }

        private static void PatchUInt32LE(MemoryStream stream, long pos, uint val)
        {
            long saved = stream.Position;
            stream.Seek(pos, SeekOrigin.Begin);
            var b = new byte[4];
            WriteUInt32LE(b, 0, val);
            stream.Write(b, 0, 4);
            stream.Seek(saved, SeekOrigin.Begin);
        }
    }
}
#endif
