using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32.SafeHandles;
using IR_Collect.Collectors;
using IR_Collect.MFT;

namespace IR_Collect.Utils.Regf
{
    internal sealed class RegfLogFingerprintCandidate
    {
        internal readonly string Path;
        internal readonly bool CanHash;
        internal readonly long Size;
        internal readonly string MtimeUtc;
        internal readonly string StatusToken;

        internal RegfLogFingerprintCandidate(string path, bool canHash, long size, string mtimeUtc, string statusToken)
        {
            Path = path;
            CanHash = canHash;
            Size = size;
            MtimeUtc = mtimeUtc ?? "";
            StatusToken = statusToken ?? "";
        }
    }

    internal static partial class RegfLogReplay
    {
#if INCLUDE_TESTS
        internal static Action<string> OnBeforeProbeLogCandidateForTest;
#endif

        /// <summary>
        /// Returns sibling <c>.LOG1</c>/<c>.LOG2</c> candidate paths beside <paramref name="hivePath"/>
        /// that can affect replay results (including oversized, invalid, or unreadable candidates).
        /// </summary>
        internal static IEnumerable<string> EnumerateCandidateLogPathsForFingerprint(string hivePath, bool includeLegacy = false)
        {
            foreach (RegfLogFingerprintCandidate cand in EnumerateCandidateLogsForFingerprint(hivePath, includeLegacy))
                yield return cand.Path;
        }

        /// <summary>
        /// Enumerates sibling <c>.LOG1</c>/<c>.LOG2</c> candidates beside <paramref name="hivePath"/>
        /// with bounded metadata and status tokens so oversized, invalid, or unreadable logs invalidate
        /// the Fact Store cache without hashing oversized files or following reparse points. Each
        /// candidate is isolated in try/catch so a metadata error skips only that candidate.
        /// </summary>
        internal static IEnumerable<RegfLogFingerprintCandidate> EnumerateCandidateLogsForFingerprint(string hivePath, bool includeLegacy = false)
        {
            if (string.IsNullOrWhiteSpace(hivePath))
                yield break;

            string fullHivePath;
            try { fullHivePath = Path.GetFullPath(hivePath); }
            catch { yield break; }

            if (SystemCollector.ModulePathReadStatus(fullHivePath) != null)
                yield break;

            string primaryVolume = null;
            try
            {
                string metaStatus;
                using (SafeFileHandle primaryHandle = SystemCollector.OpenModuleMetadata(fullHivePath, out metaStatus))
                {
                    if (primaryHandle == null || !TryGetNtVolumePrefix(primaryHandle, out primaryVolume))
                        yield break;
                }
            }
            catch (Exception)
            {
                yield break;
            }

            long maxSingle, maxTotalRead, maxOverlay, maxWorkUnits;
            int maxEntries;
            GetEffectiveLimits(out maxSingle, out maxTotalRead, out maxOverlay, out maxEntries, out maxWorkUnits);

            for (int i = 0; i < LogSuffixes.Length + (includeLegacy ? 1 : 0); i++)
            {
                string candidate = fullHivePath + (i == LogSuffixes.Length ? ".LOG" : LogSuffixes[i]);
                RegfLogFingerprintCandidate item = null;
                try
                {
#if INCLUDE_TESTS
                    if (OnBeforeProbeLogCandidateForTest != null)
                        OnBeforeProbeLogCandidateForTest(candidate);
#endif
                    item = ProbeLogCandidateForFingerprint(candidate, primaryVolume, maxSingle);
                }
                catch (Exception)
                {
                    // A probe that fails for a present candidate still changes the fingerprint; only a missing one
                    // is left out (File.Exists and Directory.Exists never throw).
                    item = File.Exists(candidate) || Directory.Exists(candidate)
                        ? new RegfLogFingerprintCandidate(candidate, false, -1L, "", "UNREADABLE:ProbeError|")
                        : null;
                }
                if (item != null)
                    yield return item;
            }
        }

        /// <summary>
        /// Hashes a bounded, regular, non-reparse log candidate via a held handle, refusing oversized files.
        /// </summary>
        internal static bool TryHashBoundedLogCandidate(
            string path,
            out string sha256,
            out long size,
            out string mtimeUtc,
            out bool isOversized)
        {
            sha256 = "";
            size = -1L;
            mtimeUtc = "";
            isOversized = false;
            try
            {
                if (string.IsNullOrWhiteSpace(path) || SystemCollector.ModulePathReadStatus(path) != null)
                    return false;

                long maxSingle, maxTotalRead, maxOverlay, maxWorkUnits;
                int maxEntries;
                GetEffectiveLimits(out maxSingle, out maxTotalRead, out maxOverlay, out maxEntries, out maxWorkUnits);

                string openStatus;
                SafeFileHandle handle = SystemCollector.OpenModuleFile(path, out openStatus, true);
                if (handle == null)
                    return false;

                FileStream stream = null;
                try
                {
                    DateTime writeUtc;
                    if (!SystemCollector.TryGetModuleHandleMetadata(handle, out size, out writeUtc))
                        return false;

                    mtimeUtc = writeUtc > DateTime.MinValue ? writeUtc.ToString("o") : "";
                    if (size < 0L || size > maxSingle)
                    {
                        isOversized = size > maxSingle;
                        return false;
                    }

                    stream = new FileStream(handle, FileAccess.Read);
                    handle = null;
                    sha256 = SystemCollector.HashModuleStream(stream, size) ?? "";
                    return sha256.Length > 0;
                }
                finally
                {
                    if (stream != null) stream.Dispose();
                    else if (handle != null) handle.Dispose();
                }
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static RegfLogFingerprintCandidate ProbeLogCandidateForFingerprint(
            string candidate, string primaryVolume, long maxSingle)
        {
            string pathStatus = SystemCollector.ModulePathReadStatus(candidate);
            if (pathStatus != null)
                return new RegfLogFingerprintCandidate(candidate, false, -1L, "", "REJECTED:" + pathStatus);

            string openStatus;
            using (SafeFileHandle handle = SystemCollector.OpenModuleFile(candidate, out openStatus, true))
            {
                if (handle != null)
                {
                    long length;
                    DateTime writeUtc;
                    if (!SystemCollector.TryGetModuleHandleMetadata(handle, out length, out writeUtc))
                    {
                        if (!NativeMethods.GetFileSizeEx(handle, out length) || length < 0L)
                            return new RegfLogFingerprintCandidate(
                                candidate, false, -1L, "", "UNREADABLE:Metadata|");
                        writeUtc = DateTime.MinValue;
                    }
                    string mtimeStr = writeUtc > DateTime.MinValue ? writeUtc.ToString("o") : "";

                    string logVolume;
                    if (!TryGetNtVolumePrefix(handle, out logVolume) ||
                        !string.Equals(primaryVolume, logVolume, StringComparison.OrdinalIgnoreCase))
                    {
                        return new RegfLogFingerprintCandidate(
                            candidate, false, length, mtimeStr, "INVALID:DifferentVolume|" + mtimeStr);
                    }
                    if (length > maxSingle)
                    {
                        return new RegfLogFingerprintCandidate(
                            candidate, false, length, mtimeStr, "OVERSIZED|" + mtimeStr);
                    }
                    return new RegfLogFingerprintCandidate(candidate, true, length, mtimeStr, "");
                }
            }

            if (string.Equals(openStatus, "Missing", StringComparison.Ordinal))
                return null;

            long fallbackSize = -1L;
            string fallbackMtime = "";
            string kind = string.IsNullOrEmpty(openStatus) ? "Invalid" : openStatus;

            bool isDir = false, isReparse = false;
            try
            {
                FileAttributes attrs = File.GetAttributes(candidate);
                isDir = (attrs & FileAttributes.Directory) != 0;
                isReparse = (attrs & FileAttributes.ReparsePoint) != 0;
                if (isReparse) kind = "ReparsePoint";
                else if (isDir) kind = "Directory";

                DateTime fallbackWrite = File.GetLastWriteTimeUtc(candidate);
                if (fallbackWrite > DateTime.MinValue)
                    fallbackMtime = fallbackWrite.ToString("o");
                if (!isDir && !isReparse)
                {
                    var info = new FileInfo(candidate);
                    fallbackSize = info.Length;
                }
            }
            catch (Exception)
            {
                // The candidate is present but its metadata cannot be read: keep it in the fingerprint as such.
                kind = kind + "+Metadata";
            }
            string prefix = isDir || isReparse ? "INVALID:" : "UNREADABLE:";
            return new RegfLogFingerprintCandidate(
                candidate, false, fallbackSize, fallbackMtime, prefix + kind + "|" + fallbackMtime);
        }
    }
}
