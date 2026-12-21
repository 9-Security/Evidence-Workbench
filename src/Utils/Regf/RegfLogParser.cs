using System;
using System.Collections.Generic;
using System.IO;

namespace IR_Collect.Utils.Regf
{
    internal enum RegfLogScanOutcome
    {
        Missing = 0,
        Empty = 1,
        ValidWithEntries = 2,
        OldFormat = 3,
        Invalid = 4,
        LimitExceeded = 5,
        Stale = 6
    }

    internal struct RegfLogDirtyPageRef
    {
        internal readonly uint Offset;
        internal readonly uint Size;

        internal RegfLogDirtyPageRef(uint offset, uint size)
        {
            Offset = offset;
            Size = size;
        }
    }

    internal sealed class RegfLogEntryInfo
    {
        internal readonly long EntryFileOffset;
        internal readonly uint SequenceNumber;
        internal readonly uint HiveBinsDataSize;
        internal readonly long DataFileOffset;
        internal readonly RegfLogDirtyPageRef[] Refs;

        internal RegfLogEntryInfo(
            long entryFileOffset,
            uint sequenceNumber,
            uint hiveBinsDataSize,
            long dataFileOffset,
            RegfLogDirtyPageRef[] refs)
        {
            EntryFileOffset = entryFileOffset;
            SequenceNumber = sequenceNumber;
            HiveBinsDataSize = hiveBinsDataSize;
            DataFileOffset = dataFileOffset;
            Refs = refs;
        }
    }

    internal sealed class RegfLogReplayResult
    {
        internal bool Applied;
        internal bool Partial;
        internal Dictionary<long, byte[]> PageOverlay;
        internal long EffectiveBinsDataSize;
        internal int AppliedEntryCount;
        internal long WorkUnitsConsumed;
        internal long BytesRead;
        internal string FailureReason;

        internal static RegfLogReplayResult Failed(string reason)
        {
            return new RegfLogReplayResult { Applied = false, Partial = false, FailureReason = reason };
        }

        internal static RegfLogReplayResult Succeeded(
            Dictionary<long, byte[]> pageOverlay,
            long effectiveBinsDataSize,
            int appliedEntryCount,
            long workUnitsConsumed,
            long bytesRead)
        {
            return new RegfLogReplayResult
            {
                Applied = true,
                Partial = false,
                PageOverlay = pageOverlay,
                EffectiveBinsDataSize = effectiveBinsDataSize,
                AppliedEntryCount = appliedEntryCount,
                WorkUnitsConsumed = workUnitsConsumed,
                BytesRead = bytesRead
            };
        }

        internal static RegfLogReplayResult PartiallySucceeded(
            Dictionary<long, byte[]> pageOverlay,
            long effectiveBinsDataSize,
            int appliedEntryCount,
            long workUnitsConsumed,
            long bytesRead,
            string reason)
        {
            return new RegfLogReplayResult
            {
                Applied = true,
                Partial = true,
                PageOverlay = pageOverlay,
                EffectiveBinsDataSize = effectiveBinsDataSize,
                AppliedEntryCount = appliedEntryCount,
                WorkUnitsConsumed = workUnitsConsumed,
                BytesRead = bytesRead,
                FailureReason = reason
            };
        }
    }

    internal sealed class RegfParsedLog : IDisposable
    {
        internal RegfLogScanOutcome Outcome;
        internal bool HasValidBaseBlock;
        internal uint BaseSequence;
        internal string StopReason;
        internal FileStream Stream;
        internal readonly List<RegfLogEntryInfo> Entries = new List<RegfLogEntryInfo>();

        public void Dispose()
        {
            if (Stream != null)
            {
                try { Stream.Dispose(); } catch { }
                Stream = null;
            }
        }
    }

    /// <summary>
    /// Validates new-format Windows 8.1+ registry transaction log base blocks (requiring equal
    /// primary/secondary sequence numbers) and streams consecutive <c>HvLE</c> entries with
    /// wrap-aware sequence checks, Marvin32 Hash-2 / Hash-1 verification, non-zero page counts,
    /// and overflow-safe dirty-page checks.
    /// </summary>
    internal static class RegfLogParser
    {
        internal const int LogBaseBlockSize = 512;
        internal const int HvleHeaderSize = 40;
        private const int ReadChunkSize = 65536; // Must be a multiple of 8 for reference-table streaming.

        internal static int CompareSequence(uint a, uint b)
        {
            int diff = unchecked((int)(a - b));
            if (diff < 0) return -1;
            if (diff > 0) return 1;
            return 0;
        }

        internal static uint NextSequence(uint seq)
        {
            return unchecked(seq + 1u);
        }

        internal static void ScanOpenedLog(
            RegfParsedLog parsed,
            long fileLength,
            uint primarySecondarySeq,
            long maxTotalReadBytes,
            int maxEntries,
            long maxWorkUnits,
            ref long totalReadBytes,
            ref int totalEntries,
            ref long workUnits)
        {
            if (parsed == null || parsed.Stream == null)
                return;

            if (fileLength == 0L)
            {
                parsed.Outcome = RegfLogScanOutcome.Empty;
                return;
            }
            if (fileLength < LogBaseBlockSize)
            {
                parsed.Outcome = RegfLogScanOutcome.Invalid;
                return;
            }
            if (totalReadBytes > maxTotalReadBytes - LogBaseBlockSize)
            {
                parsed.Outcome = RegfLogScanOutcome.LimitExceeded;
                return;
            }

            var baseBlock = new byte[LogBaseBlockSize];
            // Reads are charged before they are attempted, so a read that fails part way is still counted.
            totalReadBytes += LogBaseBlockSize;
            if (!TryReadExact(parsed.Stream, baseBlock, 0, LogBaseBlockSize))
            {
                parsed.Outcome = RegfLogScanOutcome.Invalid;
                return;
            }

            if (IsAllZero(baseBlock, 0, LogBaseBlockSize))
            {
                parsed.Outcome = RegfLogScanOutcome.Empty;
                return;
            }

            if (baseBlock[0] != (byte)'r' || baseBlock[1] != (byte)'e' ||
                baseBlock[2] != (byte)'g' || baseBlock[3] != (byte)'f')
            {
                parsed.Outcome = RegfLogScanOutcome.Invalid;
                return;
            }

            uint basePrimarySeq = RegfBinary.ReadUInt32LE(baseBlock, 0x04);
            uint baseSecondarySeq = RegfBinary.ReadUInt32LE(baseBlock, 0x08);
            uint fileType = RegfBinary.ReadUInt32LE(baseBlock, 0x1C);
            uint fileFormat = RegfBinary.ReadUInt32LE(baseBlock, 0x20);
            uint storedChecksum = RegfBinary.ReadUInt32LE(baseBlock, 0x1FC);
            uint expectedChecksum = RegfBinary.ComputeBaseBlockChecksum(baseBlock);

            if (fileFormat != 1u || storedChecksum != expectedChecksum)
            {
                parsed.Outcome = RegfLogScanOutcome.Invalid;
                return;
            }
            if (fileType == 1u || fileType == 2u)
            {
                parsed.Outcome = RegfLogScanOutcome.OldFormat;
                return;
            }
            if (fileType != 6u || basePrimarySeq != baseSecondarySeq)
            {
                parsed.Outcome = RegfLogScanOutcome.Invalid;
                return;
            }

            parsed.HasValidBaseBlock = true;
            parsed.BaseSequence = basePrimarySeq;

            if (CompareSequence(basePrimarySeq, primarySecondarySeq) < 0)
            {
                parsed.Outcome = RegfLogScanOutcome.Stale;
                return;
            }

            var headerBuf = new byte[HvleHeaderSize];
            var chunkBuf = new byte[ReadChunkSize];
            long pos = LogBaseBlockSize;
            uint expectedEntrySeq = basePrimarySeq;

            while (fileLength - pos >= HvleHeaderSize)
            {
                if (totalReadBytes > maxTotalReadBytes - HvleHeaderSize)
                {
                    parsed.Outcome = RegfLogScanOutcome.LimitExceeded;
                    return;
                }
                totalReadBytes += HvleHeaderSize;
                if (!TrySeek(parsed.Stream, pos) || !TryReadExact(parsed.Stream, headerBuf, 0, HvleHeaderSize))
                {
                    SetInvalidStop(parsed);
                    break;
                }

                if (pos == LogBaseBlockSize &&
                    headerBuf[0] == (byte)'D' && headerBuf[1] == (byte)'I' &&
                    headerBuf[2] == (byte)'R' && headerBuf[3] == (byte)'T')
                {
                    parsed.Outcome = RegfLogScanOutcome.OldFormat;
                    return;
                }

                if (headerBuf[0] != (byte)'H' || headerBuf[1] != (byte)'v' ||
                    headerBuf[2] != (byte)'L' || headerBuf[3] != (byte)'E')
                {
                    // Not an entry: the normal end of the log. Windows reuses log files, so after the last entry of
                    // the current cycle there are zeros, older entries or leftover bytes of a longer earlier entry
                    // (seen after 15 of 49 real logs). Treating that as damage would mark most real hives as partly
                    // replayed, so it ends the log without a stop reason, as Windows and RECmd do.
                    if (parsed.Entries.Count == 0 && IsAllZero(headerBuf, 0, HvleHeaderSize))
                    {
                        parsed.Outcome = RegfLogScanOutcome.Empty;
                        return;
                    }
                    break;
                }

                uint entrySize = RegfBinary.ReadUInt32LE(headerBuf, 0x04);
                uint sequenceNumber = RegfBinary.ReadUInt32LE(headerBuf, 0x0C);
                uint hiveBinsDataSize = RegfBinary.ReadUInt32LE(headerBuf, 0x10);
                uint dirtyPagesCount = RegfBinary.ReadUInt32LE(headerBuf, 0x14);
                ulong storedHash1 = RegfBinary.ReadUInt64LE(headerBuf, 0x18);
                ulong storedHash2 = RegfBinary.ReadUInt64LE(headerBuf, 0x20);
                bool hash2Ok = RegfMarvin32.Compute(headerBuf, 0, 32, RegfMarvin32.RegistrySeed) == storedHash2;

                if (sequenceNumber != expectedEntrySeq)
                {
                    if (parsed.Entries.Count > 0)
                    {
                        if (hash2Ok && CompareSequence(sequenceNumber, expectedEntrySeq) < 0)
                        {
                            // Normal Windows circular log tail: intact older HvLE entry from an earlier cycle.
                        }
                        else if (hash2Ok && CompareSequence(sequenceNumber, expectedEntrySeq) > 0)
                        {
                            parsed.StopReason = RegfLogReplay.ReasonLogSequenceGap;
                        }
                        else
                        {
                            parsed.StopReason = RegfLogReplay.ReasonInvalidLog;
                        }
                    }
                    break;
                }

                if (!hash2Ok ||
                    entrySize < LogBaseBlockSize || (entrySize & 511u) != 0u ||
                    (long)entrySize > fileLength - pos ||
                    hiveBinsDataSize == 0u || (hiveBinsDataSize & 4095u) != 0u ||
                    dirtyPagesCount == 0u)
                {
                    SetInvalidStop(parsed);
                    break;
                }

                long bodySize = (long)entrySize - HvleHeaderSize;
                long refTableBytes = (long)dirtyPagesCount * 8L;
                if (refTableBytes > bodySize)
                {
                    SetInvalidStop(parsed);
                    break;
                }

                if (totalEntries >= maxEntries ||
                    totalReadBytes > maxTotalReadBytes - bodySize)
                {
                    parsed.Outcome = RegfLogScanOutcome.LimitExceeded;
                    return;
                }
                long scanWork = 1L + (long)dirtyPagesCount;
                if (workUnits > maxWorkUnits - scanWork)
                {
                    parsed.Outcome = RegfLogScanOutcome.LimitExceeded;
                    return;
                }
                workUnits += scanWork;

                long availableDataBytes = bodySize - refTableBytes;
                RegfMarvin32 hash1State = RegfMarvin32.Create(RegfMarvin32.RegistrySeed);
                var refs = new List<RegfLogDirtyPageRef>((int)Math.Min(dirtyPagesCount, 256u));

                long refsRemaining = refTableBytes;
                long totalPageDataBytes = 0L;
                bool refsValid = true;
                while (refsRemaining > 0L)
                {
                    int want = (int)Math.Min(refsRemaining, (long)chunkBuf.Length);
                    totalReadBytes += want;
                    if (!TryReadExact(parsed.Stream, chunkBuf, 0, want))
                    {
                        refsValid = false;
                        break;
                    }
                    hash1State.Update(chunkBuf, 0, want);

                    for (int off = 0; off < want; off += 8)
                    {
                        uint refOffset = RegfBinary.ReadUInt32LE(chunkBuf, off);
                        uint refSize = RegfBinary.ReadUInt32LE(chunkBuf, off + 4);
                        if ((refOffset & 4095u) != 0u || refSize == 0u || (refSize & 4095u) != 0u)
                        {
                            refsValid = false;
                            break;
                        }
                        long endOffset = (long)refOffset + (long)refSize;
                        if (endOffset > (long)hiveBinsDataSize)
                        {
                            refsValid = false;
                            break;
                        }
                        totalPageDataBytes += (long)refSize;
                        if (totalPageDataBytes > availableDataBytes)
                        {
                            refsValid = false;
                            break;
                        }
                        refs.Add(new RegfLogDirtyPageRef(refOffset, refSize));
                    }
                    if (!refsValid)
                        break;
                    refsRemaining -= want;
                }
                if (!refsValid || refs.Count != (int)dirtyPagesCount)
                {
                    SetInvalidStop(parsed);
                    break;
                }

                long dataRemaining = availableDataBytes;
                bool dataReadOk = true;
                while (dataRemaining > 0L)
                {
                    int want = (int)Math.Min(dataRemaining, (long)chunkBuf.Length);
                    totalReadBytes += want;
                    if (!TryReadExact(parsed.Stream, chunkBuf, 0, want))
                    {
                        dataReadOk = false;
                        break;
                    }
                    hash1State.Update(chunkBuf, 0, want);
                    dataRemaining -= want;
                }
                if (!dataReadOk || hash1State.Finish() != storedHash1)
                {
                    SetInvalidStop(parsed);
                    break;
                }

                parsed.Entries.Add(new RegfLogEntryInfo(
                    pos,
                    sequenceNumber,
                    hiveBinsDataSize,
                    pos + HvleHeaderSize + refTableBytes,
                    refs.ToArray()));
                totalEntries++;
                expectedEntrySeq = NextSequence(sequenceNumber);
                pos += (long)entrySize;
            }

            // A tail too short for a header that still starts with "HvLE" is a cut-off entry, not leftover bytes:
            // real logs are 512-byte aligned, so only a truncated copy leaves 4..39 bytes after the last entry.
            long tail = fileLength - pos;
            if (parsed.StopReason == null && tail >= 4L && tail < HvleHeaderSize &&
                totalReadBytes <= maxTotalReadBytes - 4L)
            {
                totalReadBytes += 4L;
                var sig = new byte[4];
                if (!TrySeek(parsed.Stream, pos) || !TryReadExact(parsed.Stream, sig, 0, 4) ||
                    (sig[0] == (byte)'H' && sig[1] == (byte)'v' && sig[2] == (byte)'L' && sig[3] == (byte)'E'))
                    SetInvalidStop(parsed);
            }

            parsed.Outcome = parsed.Entries.Count > 0
                ? RegfLogScanOutcome.ValidWithEntries
                : RegfLogScanOutcome.Invalid;
        }

        private static void SetInvalidStop(RegfParsedLog parsed)
        {
            if (parsed.Entries.Count > 0)
                parsed.StopReason = RegfLogReplay.ReasonInvalidLog;
        }

        private static bool IsAllZero(byte[] buffer, int offset, int count)
        {
            for (int i = 0; i < count; i++)
            {
                if (buffer[offset + i] != 0)
                    return false;
            }
            return true;
        }

        internal static bool TrySeek(FileStream stream, long offset)
        {
            try
            {
                stream.Seek(offset, SeekOrigin.Begin);
                return true;
            }
            catch (IOException) { return false; }
            catch (ObjectDisposedException) { return false; }
            catch (NotSupportedException) { return false; }
        }

        internal static bool TryReadExact(FileStream stream, byte[] buffer, int offset, int count)
        {
            try
            {
                int total = 0;
                while (total < count)
                {
                    int read = stream.Read(buffer, offset + total, count - total);
                    if (read <= 0) return false;
                    total += read;
                }
                return true;
            }
            catch (IOException) { return false; }
            catch (ObjectDisposedException) { return false; }
            catch (NotSupportedException) { return false; }
        }
    }
}
