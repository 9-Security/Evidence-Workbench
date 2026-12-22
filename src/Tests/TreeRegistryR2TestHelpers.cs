#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    /// <summary>
    /// Low-level multi-hbin regf writer for round-2 hardening, cell-boundary, and attack self-tests.
    /// Allows crafting exact cell offsets, shared cells, malformed headers, and multi-hbin layouts.
    /// </summary>
    internal sealed class RawRegfWriter
    {
        private readonly List<byte[]> _hbins = new List<byte[]>();
        private MemoryStream _cur;
        private long _curBaseOffset;

        internal RawRegfWriter()
        {
            BeginHbin();
        }

        internal long CurrentOffset { get { return _curBaseOffset + _cur.Position; } }

        internal void BeginHbin()
        {
            if (_cur != null)
                FinishCurrentHbin();
            _curBaseOffset = TotalFinishedBytes();
            _cur = new MemoryStream();
            _cur.Write(new byte[32], 0, 32);
        }

        internal uint AllocCell(byte[] payload)
        {
            long rel = _cur.Position;
            int totalSize = Math.Max(8, ((4 + payload.Length + 7) / 8) * 8);
            var cell = new byte[totalSize];
            SyntheticRegfBuilder.WriteUInt32LE(cell, 0, unchecked((uint)(-totalSize)));
            if (payload.Length > 0)
                Buffer.BlockCopy(payload, 0, cell, 4, payload.Length);
            _cur.Write(cell, 0, cell.Length);
            return (uint)(_curBaseOffset + rel);
        }

        internal uint AllocNk(
            uint parentOffset,
            string name,
            bool utf16,
            uint subkeyCount,
            uint subkeyListOffset,
            uint valueCount,
            uint valueListOffset,
            DateTime? lastWritten = null)
        {
            byte[] nameBytes = EncodeName(name, utf16);
            return AllocNkRawName(parentOffset, nameBytes, !utf16, subkeyCount, subkeyListOffset, valueCount, valueListOffset, lastWritten);
        }

        internal uint AllocNkRawName(
            uint parentOffset,
            byte[] nameBytes,
            bool compressedFlag,
            uint subkeyCount,
            uint subkeyListOffset,
            uint valueCount,
            uint valueListOffset,
            DateTime? lastWritten = null,
            ushort? overrideNameLength = null)
        {
            nameBytes = nameBytes ?? new byte[0];
            var nk = new byte[0x4C + nameBytes.Length];
            nk[0] = (byte)'n';
            nk[1] = (byte)'k';
            ushort flags = (ushort)((parentOffset == RegfBinary.NilOffset ? 0x0004 : 0) | (compressedFlag ? 0x0020 : 0));
            SyntheticRegfBuilder.WriteUInt16LE(nk, 0x02, flags);
            DateTime ts = lastWritten ?? new DateTime(2026, 6, 15, 10, 30, 0, DateTimeKind.Utc);
            SyntheticRegfBuilder.WriteInt64LE(nk, 0x04, ts == DateTime.MinValue ? 0L : ts.ToFileTimeUtc());
            SyntheticRegfBuilder.WriteUInt32LE(nk, 0x10, parentOffset);
            SyntheticRegfBuilder.WriteUInt32LE(nk, 0x14, subkeyCount);
            SyntheticRegfBuilder.WriteUInt32LE(nk, 0x1C, subkeyListOffset);
            SyntheticRegfBuilder.WriteUInt32LE(nk, 0x20, RegfBinary.NilOffset);
            SyntheticRegfBuilder.WriteUInt32LE(nk, 0x24, valueCount);
            SyntheticRegfBuilder.WriteUInt32LE(nk, 0x28, valueListOffset);
            SyntheticRegfBuilder.WriteUInt32LE(nk, 0x2C, RegfBinary.NilOffset);
            SyntheticRegfBuilder.WriteUInt32LE(nk, 0x30, RegfBinary.NilOffset);
            SyntheticRegfBuilder.WriteUInt16LE(nk, 0x48, overrideNameLength ?? (ushort)nameBytes.Length);
            if (nameBytes.Length > 0)
                Buffer.BlockCopy(nameBytes, 0, nk, 0x4C, nameBytes.Length);
            return AllocCell(nk);
        }

        internal uint AllocVk(string name, bool utf16, RegfValueType type, uint rawDataSize, uint dataOffset)
        {
            byte[] nameBytes = string.IsNullOrEmpty(name) ? new byte[0] : EncodeName(name, utf16);
            return AllocVkRawName(nameBytes, nameBytes.Length > 0 && !utf16, type, rawDataSize, dataOffset);
        }

        internal uint AllocVkRawName(byte[] nameBytes, bool compressedFlag, RegfValueType type, uint rawDataSize, uint dataOffset)
        {
            nameBytes = nameBytes ?? new byte[0];
            var vk = new byte[0x14 + nameBytes.Length];
            vk[0] = (byte)'v';
            vk[1] = (byte)'k';
            SyntheticRegfBuilder.WriteUInt16LE(vk, 0x02, (ushort)nameBytes.Length);
            SyntheticRegfBuilder.WriteUInt32LE(vk, 0x04, rawDataSize);
            SyntheticRegfBuilder.WriteUInt32LE(vk, 0x08, dataOffset);
            SyntheticRegfBuilder.WriteUInt32LE(vk, 0x0C, (uint)type);
            SyntheticRegfBuilder.WriteUInt16LE(vk, 0x10, (ushort)(compressedFlag ? 0x0001 : 0));
            if (nameBytes.Length > 0)
                Buffer.BlockCopy(nameBytes, 0, vk, 0x14, nameBytes.Length);
            return AllocCell(vk);
        }

        internal uint AllocSzVk(string name, string text)
        {
            byte[] bytes = Encoding.Unicode.GetBytes((text ?? "") + "\0");
            uint dataOff = AllocCell(bytes);
            return AllocVk(name, false, RegfValueType.Sz, (uint)bytes.Length, dataOff);
        }

        internal uint AllocDwordVk(string name, uint val)
        {
            return AllocVk(name, false, RegfValueType.Dword, 0x80000004u, val);
        }

        internal uint AllocValueList(uint[] vkOffsets)
        {
            var buf = new byte[vkOffsets.Length * 4];
            for (int i = 0; i < vkOffsets.Length; i++)
                SyntheticRegfBuilder.WriteUInt32LE(buf, i * 4, vkOffsets[i]);
            return AllocCell(buf);
        }

        internal uint AllocLh(uint[] childOffsets, uint[] hashes)
        {
            var buf = new byte[4 + childOffsets.Length * 8];
            buf[0] = (byte)'l';
            buf[1] = (byte)'h';
            SyntheticRegfBuilder.WriteUInt16LE(buf, 2, (ushort)childOffsets.Length);
            for (int i = 0; i < childOffsets.Length; i++)
            {
                SyntheticRegfBuilder.WriteUInt32LE(buf, 4 + i * 8, childOffsets[i]);
                SyntheticRegfBuilder.WriteUInt32LE(buf, 8 + i * 8, hashes[i]);
            }
            return AllocCell(buf);
        }

        internal uint AllocLf(uint[] childOffsets, uint[] hints)
        {
            var buf = new byte[4 + childOffsets.Length * 8];
            buf[0] = (byte)'l';
            buf[1] = (byte)'f';
            SyntheticRegfBuilder.WriteUInt16LE(buf, 2, (ushort)childOffsets.Length);
            for (int i = 0; i < childOffsets.Length; i++)
            {
                SyntheticRegfBuilder.WriteUInt32LE(buf, 4 + i * 8, childOffsets[i]);
                SyntheticRegfBuilder.WriteUInt32LE(buf, 8 + i * 8, hints[i]);
            }
            return AllocCell(buf);
        }

        internal uint AllocRi(uint[] leafOffsets)
        {
            var buf = new byte[4 + leafOffsets.Length * 4];
            buf[0] = (byte)'r';
            buf[1] = (byte)'i';
            SyntheticRegfBuilder.WriteUInt16LE(buf, 2, (ushort)leafOffsets.Length);
            for (int i = 0; i < leafOffsets.Length; i++)
                SyntheticRegfBuilder.WriteUInt32LE(buf, 4 + i * 4, leafOffsets[i]);
            return AllocCell(buf);
        }

        internal uint AllocDb(ushort segCount, uint segListOffset)
        {
            var buf = new byte[8];
            buf[0] = (byte)'d';
            buf[1] = (byte)'b';
            SyntheticRegfBuilder.WriteUInt16LE(buf, 2, segCount);
            SyntheticRegfBuilder.WriteUInt32LE(buf, 4, segListOffset);
            return AllocCell(buf);
        }

        internal uint AllocOneMibValidDb(string prefixText)
        {
            const int totalBytes = 1024 * 1024;
            const int segSize = RegfValueReader.BigDataSegmentMaxBytes;
            int segCount = (totalBytes + segSize - 1) / segSize; // 65 segments
            var segOffsets = new uint[segCount];
            byte[] firstSeg = new byte[segSize];
            byte[] encoded = Encoding.Unicode.GetBytes((prefixText ?? @"C:\Tools\ok.exe") + "\0");
            Buffer.BlockCopy(encoded, 0, firstSeg, 0, Math.Min(encoded.Length, firstSeg.Length));
            segOffsets[0] = AllocCell(firstSeg);
            var zeroSeg = new byte[segSize];
            int written = segSize;
            for (int i = 1; i < segCount; i++)
            {
                int chunk = Math.Min(totalBytes - written, segSize);
                byte[] segBuf = chunk == segSize ? zeroSeg : new byte[chunk];
                segOffsets[i] = AllocCell(segBuf);
                written += chunk;
            }
            uint listOff = AllocValueList(segOffsets);
            return AllocDb((ushort)segCount, listOff);
        }

        internal void PatchInCurrentHbin(uint cellOffset, int relInCell, uint value)
        {
            long posInCur = (long)cellOffset - _curBaseOffset + relInCell;
            long saved = _cur.Position;
            _cur.Seek(posInCur, SeekOrigin.Begin);
            var b = new byte[4];
            SyntheticRegfBuilder.WriteUInt32LE(b, 0, value);
            _cur.Write(b, 0, 4);
            _cur.Seek(saved, SeekOrigin.Begin);
        }

        internal byte[] Build(uint rootCellOffset, uint primarySeq = 1u, uint secondarySeq = 1u)
        {
            if (_cur != null)
                FinishCurrentHbin();

            long totalBins = TotalFinishedBytes();
            var baseBlock = new byte[4096];
            baseBlock[0] = (byte)'r'; baseBlock[1] = (byte)'e'; baseBlock[2] = (byte)'g'; baseBlock[3] = (byte)'f';
            SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x04, primarySeq);
            SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x08, secondarySeq);
            SyntheticRegfBuilder.WriteInt64LE(baseBlock, 0x0C, new DateTime(2026, 6, 15, 10, 0, 0, DateTimeKind.Utc).ToFileTimeUtc());
            SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x14, 1u);
            SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x18, 5u);
            SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x1C, 0u);
            SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x20, 1u);
            SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x24, rootCellOffset);
            SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x28, (uint)totalBins);
            SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x2C, 1u);
            SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x1FC, RegfBinary.ComputeBaseBlockChecksum(baseBlock));

            var full = new byte[4096 + totalBins];
            Buffer.BlockCopy(baseBlock, 0, full, 0, 4096);
            int dst = 4096;
            for (int i = 0; i < _hbins.Count; i++)
            {
                Buffer.BlockCopy(_hbins[i], 0, full, dst, _hbins[i].Length);
                dst += _hbins[i].Length;
            }
            return full;
        }

        private void FinishCurrentHbin()
        {
            int rawLen = (int)_cur.Length;
            int hbinSize = Math.Max(4096, ((rawLen + 4095) / 4096) * 4096);
            if (hbinSize > rawLen)
            {
                int freeSize = hbinSize - rawLen;
                var pad = new byte[freeSize];
                SyntheticRegfBuilder.WriteUInt32LE(pad, 0, (uint)freeSize);
                _cur.Write(pad, 0, pad.Length);
            }
            byte[] bytes = _cur.ToArray();
            bytes[0] = (byte)'h'; bytes[1] = (byte)'b'; bytes[2] = (byte)'i'; bytes[3] = (byte)'n';
            SyntheticRegfBuilder.WriteUInt32LE(bytes, 0x04, (uint)_curBaseOffset);
            SyntheticRegfBuilder.WriteUInt32LE(bytes, 0x08, (uint)hbinSize);
            _hbins.Add(bytes);
            _cur.Dispose();
            _cur = null;
        }

        private long TotalFinishedBytes()
        {
            long sum = 0;
            for (int i = 0; i < _hbins.Count; i++) sum += _hbins[i].Length;
            return sum;
        }

        private static byte[] EncodeName(string name, bool utf16)
        {
            if (string.IsNullOrEmpty(name)) return new byte[0];
            if (utf16) return Encoding.Unicode.GetBytes(name);
            var bytes = new byte[name.Length];
            for (int i = 0; i < name.Length; i++) bytes[i] = (byte)name[i];
            return bytes;
        }
    }
}
#endif
