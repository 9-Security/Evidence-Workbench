using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Microsoft.Win32.SafeHandles;
using IR_Collect.Collectors;
using IR_Collect.MFT;

namespace IR_Collect.Utils.Regf
{
    /// <summary>
    /// Discovers and replays Windows 8.1+ (<c>HvLE</c>) registry transaction logs (<c>.LOG1</c> / <c>.LOG2</c>)
    /// beside a dirty primary hive strictly in memory, never writing to evidence files.
    /// </summary>
    internal static partial class RegfLogReplay
    {
        internal const long MaxSingleLogBytes = 256L * 1024L * 1024L;
        internal const long MaxTotalLogReadBytes = 512L * 1024L * 1024L;
        internal const long MaxOverlayBytes = 512L * 1024L * 1024L;
        internal const int MaxLogEntries = 100000;

        internal const string ReasonNoLogs = "no logs";
        internal const string ReasonOldLogFormat = "old log format";
        internal const string ReasonInvalidLog = "invalid log";
        internal const string ReasonLogSequenceGap = "log sequence gap";
        internal const string ReasonLogLimit = "log limit";

        private static readonly string[] LogSuffixes = { ".LOG1", ".LOG2" };

#if INCLUDE_TESTS
        internal static long? MaxSingleLogBytesForTest;
        internal static long? MaxTotalLogReadBytesForTest;
        internal static long? MaxOverlayBytesForTest;
        internal static int? MaxLogEntriesForTest;
        internal static long? MaxWorkUnitsForTest;
#endif

        private enum ApplyEntryStatus { Ok = 0, LimitExceeded = 1, InvalidEntry = 2, IoError = 3 }

        private static void GetEffectiveLimits(
            out long maxSingle, out long maxTotalRead, out long maxOverlay, out int maxEntries, out long maxWorkUnits)
        {
            maxSingle = MaxSingleLogBytes;
            maxTotalRead = MaxTotalLogReadBytes;
            maxOverlay = MaxOverlayBytes;
            maxEntries = MaxLogEntries;
            maxWorkUnits = RegfStorage.MaxCellReadsPerHive;
#if INCLUDE_TESTS
            if (MaxSingleLogBytesForTest.HasValue) maxSingle = MaxSingleLogBytesForTest.Value;
            if (MaxTotalLogReadBytesForTest.HasValue) maxTotalRead = MaxTotalLogReadBytesForTest.Value;
            if (MaxOverlayBytesForTest.HasValue) maxOverlay = MaxOverlayBytesForTest.Value;
            if (MaxLogEntriesForTest.HasValue) maxEntries = MaxLogEntriesForTest.Value;
            if (MaxWorkUnitsForTest.HasValue) maxWorkUnits = MaxWorkUnitsForTest.Value;
#endif
        }

        internal static RegfLogReplayResult TryReplay(
            string primaryHivePath,
            SafeFileHandle primaryHandle,
            long primaryFileLength,
            uint primarySecondarySeq,
            uint primaryBinsDataSize)
        {
            if (string.IsNullOrWhiteSpace(primaryHivePath) || primaryHandle == null || primaryHandle.IsInvalid)
                return RegfLogReplayResult.Failed(ReasonNoLogs);

            long primaryBackedBinsSize =
                Math.Max(0L, primaryFileLength - (long)RegfBinary.BaseBlockSize) & ~((long)RegfBinary.PageSize - 1L);
            if ((long)primaryBinsDataSize > primaryBackedBinsSize)
                return RegfLogReplayResult.Failed(ReasonInvalidLog);

            string fullHivePath;
            try { fullHivePath = Path.GetFullPath(primaryHivePath); }
            catch { return RegfLogReplayResult.Failed(ReasonNoLogs); }

            // Use logs only when the hive passes the same no-reparse open as the cache fingerprint, so the cache
            // inputs always list every log replay can read (a symlinked hive would otherwise replay unlisted logs).
            if (!PrimaryPassesFingerprintOpen(fullHivePath))
                return RegfLogReplayResult.Failed(ReasonNoLogs);

            string primaryVolume;
            if (!TryGetNtVolumePrefix(primaryHandle, out primaryVolume))
                return RegfLogReplayResult.Failed(ReasonNoLogs);

            long maxSingle, maxTotalRead, maxOverlay, maxWorkUnits;
            int maxEntries;
            GetEffectiveLimits(out maxSingle, out maxTotalRead, out maxOverlay, out maxEntries, out maxWorkUnits);

            long totalReadBytes = 0L;
            int totalEntries = 0;
            long workUnits = 0L;

            using (var log1 = OpenAndScanLog(fullHivePath + ".LOG1", primaryVolume, primarySecondarySeq,
                maxSingle, maxTotalRead, maxEntries, maxWorkUnits, ref totalReadBytes, ref totalEntries, ref workUnits))
            using (var log2 = OpenAndScanLog(fullHivePath + ".LOG2", primaryVolume, primarySecondarySeq,
                maxSingle, maxTotalRead, maxEntries, maxWorkUnits, ref totalReadBytes, ref totalEntries, ref workUnits))
            {
                if (log1.Outcome == RegfLogScanOutcome.LimitExceeded || log2.Outcome == RegfLogScanOutcome.LimitExceeded)
                    return RegfLogReplayResult.Failed(ReasonLogLimit);

                RegfParsedLog firstLog, secondLog;
                SelectLogOrder(log1, log2, out firstLog, out secondLog);
                if (firstLog == null)
                    return RegfLogReplayResult.Failed(ClassifyNoAppliedEntriesReason(log1, log2));

                var overlay = new Dictionary<long, byte[]>();
                long overlayBytes = 0L;
                long effectiveBinsSize = (long)primaryBinsDataSize;
                int appliedCount = 0;
                uint lastAppliedSeq = 0u;

                ApplyEntryStatus st1 = ApplyLogEntries(
                    firstLog, primarySecondarySeq, overlay, ref overlayBytes, ref totalReadBytes, ref workUnits,
                    maxTotalRead, maxOverlay, maxWorkUnits, ref effectiveBinsSize, ref appliedCount, ref lastAppliedSeq);
                if (st1 == ApplyEntryStatus.LimitExceeded)
                    return RegfLogReplayResult.Failed(ReasonLogLimit);
                if (st1 != ApplyEntryStatus.Ok)
                {
                    return appliedCount > 0
                        ? RegfLogReplayResult.PartiallySucceeded(overlay, effectiveBinsSize, appliedCount, workUnits, totalReadBytes, ReasonInvalidLog)
                        : RegfLogReplayResult.Failed(ReasonInvalidLog);
                }
                if (appliedCount <= 0)
                    return RegfLogReplayResult.Failed(ClassifyNoAppliedEntriesReason(log1, log2));
                if (!string.IsNullOrEmpty(firstLog.StopReason))
                {
                    return RegfLogReplayResult.PartiallySucceeded(
                        overlay, effectiveBinsSize, appliedCount, workUnits, totalReadBytes, firstLog.StopReason);
                }

                if (secondLog != null)
                {
                    if (secondLog.Outcome == RegfLogScanOutcome.ValidWithEntries)
                    {
                        uint nextExpectedSeq = RegfLogParser.NextSequence(lastAppliedSeq);
                        if (secondLog.BaseSequence != nextExpectedSeq)
                        {
                            return RegfLogReplayResult.PartiallySucceeded(
                                overlay, effectiveBinsSize, appliedCount, workUnits, totalReadBytes, ReasonLogSequenceGap);
                        }

                        ApplyEntryStatus st2 = ApplyLogEntries(
                            secondLog, primarySecondarySeq, overlay, ref overlayBytes, ref totalReadBytes, ref workUnits,
                            maxTotalRead, maxOverlay, maxWorkUnits, ref effectiveBinsSize, ref appliedCount, ref lastAppliedSeq);
                        if (st2 == ApplyEntryStatus.LimitExceeded)
                            return RegfLogReplayResult.Failed(ReasonLogLimit);
                        if (st2 != ApplyEntryStatus.Ok)
                        {
                            return RegfLogReplayResult.PartiallySucceeded(
                                overlay, effectiveBinsSize, appliedCount, workUnits, totalReadBytes, ReasonInvalidLog);
                        }
                        if (!string.IsNullOrEmpty(secondLog.StopReason))
                        {
                            return RegfLogReplayResult.PartiallySucceeded(
                                overlay, effectiveBinsSize, appliedCount, workUnits, totalReadBytes, secondLog.StopReason);
                        }
                    }
                    else if (secondLog.Outcome == RegfLogScanOutcome.OldFormat)
                    {
                        return RegfLogReplayResult.PartiallySucceeded(
                            overlay, effectiveBinsSize, appliedCount, workUnits, totalReadBytes, ReasonOldLogFormat);
                    }
                    else if (secondLog.Outcome == RegfLogScanOutcome.Invalid)
                    {
                        return RegfLogReplayResult.PartiallySucceeded(
                            overlay, effectiveBinsSize, appliedCount, workUnits, totalReadBytes, ReasonInvalidLog);
                    }
                }

                return RegfLogReplayResult.Succeeded(overlay, effectiveBinsSize, appliedCount, workUnits, totalReadBytes);
            }
        }

        private static RegfParsedLog OpenAndScanLog(
            string logPath, string primaryVolume, uint primarySecondarySeq,
            long maxSingleLogBytes, long maxTotalReadBytes, int maxEntries, long maxWorkUnits,
            ref long totalReadBytes, ref int totalEntries, ref long workUnits)
        {
            var parsed = new RegfParsedLog();
            try
            {
                if (SystemCollector.ModulePathReadStatus(logPath) != null)
                {
                    parsed.Outcome = RegfLogScanOutcome.Invalid;
                    return parsed;
                }

                string openStatus;
                SafeFileHandle handle = SystemCollector.OpenModuleFile(logPath, out openStatus, true);
                if (handle == null)
                {
                    parsed.Outcome = string.Equals(openStatus, "Missing", StringComparison.Ordinal)
                        ? RegfLogScanOutcome.Missing
                        : RegfLogScanOutcome.Invalid;
                    return parsed;
                }

                string logVolume;
                long fileLength;
                if (!TryGetNtVolumePrefix(handle, out logVolume) ||
                    !string.Equals(primaryVolume, logVolume, StringComparison.OrdinalIgnoreCase) ||
                    !NativeMethods.GetFileSizeEx(handle, out fileLength) || fileLength < 0L)
                {
                    handle.Dispose();
                    parsed.Outcome = RegfLogScanOutcome.Invalid;
                    return parsed;
                }

                if (fileLength > maxSingleLogBytes)
                {
                    handle.Dispose();
                    parsed.Outcome = RegfLogScanOutcome.LimitExceeded;
                    return parsed;
                }

                parsed.Stream = new FileStream(handle, FileAccess.Read);
                RegfLogParser.ScanOpenedLog(
                    parsed, fileLength, primarySecondarySeq, maxTotalReadBytes, maxEntries, maxWorkUnits,
                    ref totalReadBytes, ref totalEntries, ref workUnits);
            }
            catch (Exception)
            {
                parsed.Dispose();
                parsed.Outcome = RegfLogScanOutcome.Invalid;
            }
            return parsed;
        }

        private static void SelectLogOrder(
            RegfParsedLog log1, RegfParsedLog log2, out RegfParsedLog firstLog, out RegfParsedLog secondLog)
        {
            firstLog = null;
            secondLog = null;
            bool ok1 = log1.Outcome == RegfLogScanOutcome.ValidWithEntries;
            bool ok2 = log2.Outcome == RegfLogScanOutcome.ValidWithEntries;
            if (ok1 && ok2)
            {
                bool pick1 = RegfLogParser.CompareSequence(log1.BaseSequence, log2.BaseSequence) <= 0;
                firstLog = pick1 ? log1 : log2;
                secondLog = pick1 ? log2 : log1;
            }
            else if (ok1) { firstLog = log1; secondLog = log2; }
            else if (ok2) { firstLog = log2; secondLog = log1; }
        }

        private static bool PrimaryPassesFingerprintOpen(string fullHivePath)
        {
            try
            {
                if (SystemCollector.ModulePathReadStatus(fullHivePath) != null)
                    return false;
                string metaStatus;
                using (SafeFileHandle handle = SystemCollector.OpenModuleMetadata(fullHivePath, out metaStatus))
                    return handle != null && !handle.IsInvalid;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static ApplyEntryStatus ApplyLogEntries(
            RegfParsedLog log, uint primarySecondarySeq, Dictionary<long, byte[]> overlay,
            ref long overlayBytes, ref long totalReadBytes, ref long workUnits,
            long maxTotalReadBytes, long maxOverlayBytes, long maxWorkUnits,
            ref long effectiveBinsSize, ref int appliedCount, ref uint lastAppliedSeq)
        {
            bool appliedFromThisLog = false;
            for (int i = 0; i < log.Entries.Count; i++)
            {
                RegfLogEntryInfo entry = log.Entries[i];
                if (RegfLogParser.CompareSequence(entry.SequenceNumber, primarySecondarySeq) < 0)
                {
                    // Only leading entries can be older than the hive. After an applied entry this can only come
                    // from a sequence wrap that a real log does not make, so it ends replay as partial.
                    if (appliedFromThisLog)
                        return ApplyEntryStatus.InvalidEntry;
                    continue;
                }

                long newSize = (long)entry.HiveBinsDataSize;
                if (newSize <= 0L || (newSize & 4095L) != 0L)
                    return ApplyEntryStatus.InvalidEntry;
                // Growth must be supplied by this entry itself. Overlay pages above the current size can only be
                // left over from before an earlier shrink, so they never count; they are not removed either (reads
                // stay inside the effective size, and a regrowing entry overwrites them), which keeps every step
                // linear in the entry and free of dictionary scans.
                if (newSize > effectiveBinsSize &&
                    !AreGrowthPagesCovered(effectiveBinsSize, newSize, entry.Refs, null))
                    return ApplyEntryStatus.InvalidEntry;

                ApplyEntryStatus status = ApplyEntry(
                    log.Stream, entry, overlay, overlayBytes,
                    ref totalReadBytes, ref workUnits, maxTotalReadBytes, maxOverlayBytes, maxWorkUnits);
                if (status != ApplyEntryStatus.Ok)
                    return status;

                overlayBytes = (long)overlay.Count * (long)RegfBinary.PageSize;
                effectiveBinsSize = newSize;
                appliedCount++;
                appliedFromThisLog = true;
                lastAppliedSeq = entry.SequenceNumber;
            }
            return ApplyEntryStatus.Ok;
        }

        private static ApplyEntryStatus ApplyEntry(
            FileStream stream, RegfLogEntryInfo entry, Dictionary<long, byte[]> overlay,
            long baseOverlayBytes, ref long totalReadBytes, ref long workUnits,
            long maxTotalReadBytes, long maxOverlayBytes, long maxWorkUnits)
        {
            if (entry.Refs == null || entry.Refs.Length == 0)
                return ApplyEntryStatus.InvalidEntry;
            if (!RegfLogParser.TrySeek(stream, entry.DataFileOffset))
                return ApplyEntryStatus.IoError;

            var staged = new Dictionary<long, byte[]>();
            long projectedOverlayBytes = baseOverlayBytes;

            for (int r = 0; r < entry.Refs.Length; r++)
            {
                RegfLogDirtyPageRef pageRef = entry.Refs[r];
                if ((pageRef.Offset & 4095u) != 0u || pageRef.Size == 0u || (pageRef.Size & 4095u) != 0u ||
                    (long)pageRef.Offset + (long)pageRef.Size > (long)entry.HiveBinsDataSize)
                    return ApplyEntryStatus.InvalidEntry;

                int pageCount = (int)(pageRef.Size / (uint)RegfBinary.PageSize);
                for (int p = 0; p < pageCount; p++)
                {
                    if (workUnits >= maxWorkUnits ||
                        totalReadBytes > maxTotalReadBytes - (long)RegfBinary.PageSize)
                        return ApplyEntryStatus.LimitExceeded;

                    long pageOffset = (long)pageRef.Offset + (long)p * (long)RegfBinary.PageSize;
                    byte[] page;
                    if (!staged.TryGetValue(pageOffset, out page))
                    {
                        if (!overlay.ContainsKey(pageOffset))
                        {
                            if (projectedOverlayBytes > maxOverlayBytes - (long)RegfBinary.PageSize)
                                return ApplyEntryStatus.LimitExceeded;
                            projectedOverlayBytes += (long)RegfBinary.PageSize;
                        }
                        page = new byte[RegfBinary.PageSize];
                        staged[pageOffset] = page;
                    }

                    workUnits++;
                    totalReadBytes += (long)RegfBinary.PageSize;
                    if (!RegfLogParser.TryReadExact(stream, page, 0, RegfBinary.PageSize))
                        return ApplyEntryStatus.IoError;
                }
            }

            foreach (KeyValuePair<long, byte[]> kvp in staged)
                overlay[kvp.Key] = kvp.Value;
            return ApplyEntryStatus.Ok;
        }

        private static bool AreGrowthPagesCovered(
            long fromOffset, long toOffset, RegfLogDirtyPageRef[] refs, Dictionary<long, byte[]> overlay)
        {
            if (toOffset <= fromOffset)
                return true;

            long pageSize = (long)RegfBinary.PageSize;
            long totalRefPages = 0L;
            int matchingCount = 0;
            if (refs != null)
            {
                for (int i = 0; i < refs.Length; i++)
                {
                    long start = (long)refs[i].Offset;
                    long end = start + (long)refs[i].Size;
                    if (end > fromOffset && start < toOffset)
                    {
                        long clampedStart = start < fromOffset ? fromOffset : start;
                        long clampedEnd = end > toOffset ? toOffset : end;
                        totalRefPages += (clampedEnd - clampedStart) / pageSize;
                        matchingCount++;
                    }
                }
            }

            long pagesNeeded = (toOffset - fromOffset) / pageSize;
            long overlayCount = overlay != null ? (long)overlay.Count : 0L;
            if (pagesNeeded > totalRefPages + overlayCount)
                return false;

            if (matchingCount == 0)
            {
                for (long p = fromOffset; p < toOffset; p += pageSize)
                    if (overlay == null || !overlay.ContainsKey(p)) return false;
                return true;
            }

            var starts = new long[matchingCount];
            var ends = new long[matchingCount];
            int idx = 0;
            for (int i = 0; i < refs.Length; i++)
            {
                long start = (long)refs[i].Offset;
                long end = start + (long)refs[i].Size;
                if (end > fromOffset && start < toOffset)
                {
                    starts[idx] = start < fromOffset ? fromOffset : start;
                    ends[idx] = end > toOffset ? toOffset : end;
                    idx++;
                }
            }
            Array.Sort(starts, ends);

            long cursor = fromOffset;
            for (int i = 0; i < idx; i++)
            {
                if (starts[i] > cursor)
                {
                    for (long p = cursor; p < starts[i]; p += pageSize)
                        if (overlay == null || !overlay.ContainsKey(p)) return false;
                }
                if (ends[i] > cursor)
                    cursor = ends[i];
            }
            for (long p = cursor; p < toOffset; p += pageSize)
                if (overlay == null || !overlay.ContainsKey(p)) return false;
            return true;
        }

        private static string ClassifyNoAppliedEntriesReason(RegfParsedLog log1, RegfParsedLog log2)
        {
            if (log1.Outcome == RegfLogScanOutcome.OldFormat || log2.Outcome == RegfLogScanOutcome.OldFormat)
                return ReasonOldLogFormat;
            if (log1.Outcome == RegfLogScanOutcome.Invalid || log2.Outcome == RegfLogScanOutcome.Invalid)
                return ReasonInvalidLog;
            if (log1.Outcome == RegfLogScanOutcome.Stale || log2.Outcome == RegfLogScanOutcome.Stale)
                return ReasonLogSequenceGap;
            if (log1.Outcome == RegfLogScanOutcome.Empty || log2.Outcome == RegfLogScanOutcome.Empty)
                return ReasonInvalidLog;
            return ReasonNoLogs;
        }

        private static bool TryGetNtVolumePrefix(SafeFileHandle handle, out string volumePrefix)
        {
            volumePrefix = null;
            if (handle == null || handle.IsInvalid)
                return false;
            var sb = new StringBuilder(32768);
            uint n = NativeMethods.GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 2);
            if (n == 0 || n >= sb.Capacity)
                return false;
            string finalPath = sb.ToString();
            if (!SystemCollector.ValidModuleFinalPath(finalPath))
                return false;
            int thirdSlash = finalPath.IndexOf('\\', 8);
            if (thirdSlash <= 8)
                return false;
            volumePrefix = finalPath.Substring(0, thirdSlash + 1);
            return true;
        }
    }
}
