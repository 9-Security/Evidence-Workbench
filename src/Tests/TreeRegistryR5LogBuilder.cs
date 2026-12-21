#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    /// <summary>
    /// Synthetic Windows registry transaction log builder for round-5 replay self-tests.
    /// Produces valid new-format (<c>HvLE</c> with Marvin32 Hash-1 / Hash-2) and old-format
    /// (<c>fileType 1/2</c> / <c>DIRT</c>) logs, plus page diffs between synthetic hive snapshots.
    /// </summary>
    internal static class SyntheticRegfLogBuilder
    {
        internal sealed class DirtyPageSpec
        {
            internal uint Offset;
            internal uint Size;
            internal byte[] Data;

            internal DirtyPageSpec(uint offset, byte[] data)
            {
                Offset = offset;
                Size = (uint)(data != null ? data.Length : 0);
                Data = data ?? new byte[0];
            }

            internal DirtyPageSpec(uint offset, uint declaredSize, byte[] data)
            {
                Offset = offset;
                Size = declaredSize;
                Data = data ?? new byte[0];
            }
        }

        internal sealed class HvleEntrySpec
        {
            internal uint Sequence;
            internal uint Flags;
            internal uint HiveBinsDataSize;
            internal readonly List<DirtyPageSpec> Pages = new List<DirtyPageSpec>();
            internal bool CorruptHash1;
            internal bool CorruptHash2;
            internal uint? OverrideSize;
            internal uint? OverrideDirtyCount;
            internal string OverrideSignature;
        }

        internal static byte[] BuildLogBaseBlock(
            uint primarySeq,
            uint secondarySeq,
            uint fileType = 6u,
            uint fileFormat = 1u,
            bool corruptChecksum = false)
        {
            var block = new byte[512];
            block[0] = (byte)'r';
            block[1] = (byte)'e';
            block[2] = (byte)'g';
            block[3] = (byte)'f';
            SyntheticRegfBuilder.WriteUInt32LE(block, 0x04, primarySeq);
            SyntheticRegfBuilder.WriteUInt32LE(block, 0x08, secondarySeq);
            SyntheticRegfBuilder.WriteUInt32LE(block, 0x14, 1u);
            SyntheticRegfBuilder.WriteUInt32LE(block, 0x18, 5u);
            SyntheticRegfBuilder.WriteUInt32LE(block, 0x1C, fileType);
            SyntheticRegfBuilder.WriteUInt32LE(block, 0x20, fileFormat);
            SyntheticRegfBuilder.WriteUInt32LE(block, 0x2C, 1u);
            uint checksum = RegfBinary.ComputeBaseBlockChecksum(block);
            if (corruptChecksum) checksum ^= 0x55AA55AAu;
            SyntheticRegfBuilder.WriteUInt32LE(block, 0x1FC, checksum);
            return block;
        }

        internal static byte[] BuildHvleEntry(HvleEntrySpec spec)
        {
            int refCount = spec.Pages.Count;
            int totalData = 0;
            for (int i = 0; i < refCount; i++)
                totalData += spec.Pages[i].Data.Length;

            int rawLen = 40 + refCount * 8 + totalData;
            int paddedLen = Math.Max(512, ((rawLen + 511) / 512) * 512);
            var entry = new byte[paddedLen];

            string sig = spec.OverrideSignature ?? "HvLE";
            for (int i = 0; i < 4 && i < sig.Length; i++)
                entry[i] = (byte)sig[i];

            uint writtenSize = spec.OverrideSize.HasValue ? spec.OverrideSize.Value : (uint)paddedLen;
            uint writtenCount = spec.OverrideDirtyCount.HasValue ? spec.OverrideDirtyCount.Value : (uint)refCount;

            SyntheticRegfBuilder.WriteUInt32LE(entry, 0x04, writtenSize);
            SyntheticRegfBuilder.WriteUInt32LE(entry, 0x08, spec.Flags);
            SyntheticRegfBuilder.WriteUInt32LE(entry, 0x0C, spec.Sequence);
            SyntheticRegfBuilder.WriteUInt32LE(entry, 0x10, spec.HiveBinsDataSize);
            SyntheticRegfBuilder.WriteUInt32LE(entry, 0x14, writtenCount);

            int refPos = 40;
            for (int i = 0; i < refCount; i++)
            {
                SyntheticRegfBuilder.WriteUInt32LE(entry, refPos, spec.Pages[i].Offset);
                SyntheticRegfBuilder.WriteUInt32LE(entry, refPos + 4, spec.Pages[i].Size);
                refPos += 8;
            }

            int dataPos = 40 + refCount * 8;
            for (int i = 0; i < refCount; i++)
            {
                byte[] data = spec.Pages[i].Data;
                if (data.Length > 0)
                {
                    Buffer.BlockCopy(data, 0, entry, dataPos, data.Length);
                    dataPos += data.Length;
                }
            }

            ulong hash1 = RegfMarvin32.Compute(entry, 0x28, paddedLen - 40, RegfMarvin32.RegistrySeed);
            if (spec.CorruptHash1) hash1 ^= 1UL;
            WriteUInt64LE(entry, 0x18, hash1);

            ulong hash2 = RegfMarvin32.Compute(entry, 0x00, 32, RegfMarvin32.RegistrySeed);
            if (spec.CorruptHash2) hash2 ^= 1UL;
            WriteUInt64LE(entry, 0x20, hash2);

            return entry;
        }

        internal static byte[] BuildNewFormatLog(uint baseSeq, params HvleEntrySpec[] entries)
        {
            return BuildNewFormatLog(baseSeq, baseSeq, 0, entries);
        }

        internal static byte[] BuildNewFormatLog(uint primarySeq, uint secondarySeq, int trailingZeroBytes, params HvleEntrySpec[] entries)
        {
            using (var ms = new MemoryStream())
            {
                byte[] header = BuildLogBaseBlock(primarySeq, secondarySeq, 6u, 1u, false);
                ms.Write(header, 0, header.Length);
                if (entries != null)
                {
                    for (int i = 0; i < entries.Length; i++)
                    {
                        byte[] encoded = BuildHvleEntry(entries[i]);
                        ms.Write(encoded, 0, encoded.Length);
                    }
                }
                if (trailingZeroBytes > 0)
                {
                    var pad = new byte[trailingZeroBytes];
                    ms.Write(pad, 0, pad.Length);
                }
                return ms.ToArray();
            }
        }

        internal static byte[] BuildOldFormatLog(uint seq, uint fileType, bool includeDirtVector)
        {
            using (var ms = new MemoryStream())
            {
                byte[] header = BuildLogBaseBlock(seq, seq, fileType, 1u, false);
                ms.Write(header, 0, header.Length);
                var body = new byte[4096];
                if (includeDirtVector)
                {
                    body[0] = (byte)'D';
                    body[1] = (byte)'I';
                    body[2] = (byte)'R';
                    body[3] = (byte)'T';
                }
                ms.Write(body, 0, body.Length);
                return ms.ToArray();
            }
        }

        /// <summary>
        /// Builds an <c>HvLE</c> entry containing every 4096-byte hive-bins page where
        /// <paramref name="afterHive"/> differs from <paramref name="beforeHive"/> (including new trailing pages).
        /// </summary>
        internal static HvleEntrySpec DiffHivesToEntry(uint sequence, byte[] beforeHive, byte[] afterHive)
        {
            int beforeBins = beforeHive.Length - 4096;
            int afterBins = afterHive.Length - 4096;
            var spec = new HvleEntrySpec
            {
                Sequence = sequence,
                HiveBinsDataSize = (uint)afterBins
            };
            for (int off = 0; off < afterBins; off += 4096)
            {
                bool differs = off + 4096 > beforeBins;
                if (!differs)
                {
                    for (int j = 0; j < 4096; j++)
                    {
                        if (beforeHive[4096 + off + j] != afterHive[4096 + off + j])
                        {
                            differs = true;
                            break;
                        }
                    }
                }
                if (differs)
                {
                    var page = new byte[4096];
                    Buffer.BlockCopy(afterHive, 4096 + off, page, 0, 4096);
                    spec.Pages.Add(new DirtyPageSpec((uint)off, page));
                }
            }
            return spec;
        }

        internal static string ComputeFileSha256Hex(string path)
        {
            using (var sha = SHA256.Create())
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                byte[] hash = sha.ComputeHash(fs);
                return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
            }
        }

        internal static void WriteUInt64LE(byte[] buf, int offset, ulong val)
        {
            for (int i = 0; i < 8; i++)
                buf[offset + i] = (byte)(val >> (i * 8));
        }
    }
}
#endif
