using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32.SafeHandles;
using IR_Collect.Collectors;

namespace IR_Collect.Utils
{
    internal sealed class SrumFingerprintCandidate
    {
        internal readonly string Path;
        internal readonly bool CanHash;
        internal readonly long Size;
        internal readonly string MtimeUtc;
        internal readonly string Sha256OrToken;
        internal readonly bool IsSelectionToken;

        internal SrumFingerprintCandidate(
            string path,
            bool canHash,
            long size,
            string mtimeUtc,
            string sha256OrToken,
            bool isSelectionToken = false)
        {
            Path = path;
            CanHash = canHash;
            Size = size;
            MtimeUtc = mtimeUtc ?? "";
            Sha256OrToken = sha256OrToken ?? "";
            IsSelectionToken = isSelectionToken;
        }
    }

    internal static partial class TreeSrumRecovery
    {
        internal const long MaxFingerprintHashBytes = 256L * 1024L * 1024L;
        internal const string SelectionTokenLeaf = "#srum_selection";
        internal const string SelectionNormalizerName = "SRUM:Selection";

#if INCLUDE_TESTS
        internal static long? MaxFingerprintHashBytesForTest;
        internal static Action<string> OnHashFingerprintFileForTest;
#endif

        /// <summary>
        /// Enumerates bounded sibling SRU log/checkpoint/jrs/jfm file paths beside
        /// <paramref name="dbPath"/> for freshness checks (excludes the virtual selection token).
        /// </summary>
        internal static IEnumerable<string> EnumerateCandidateLogPathsForFingerprint(string dbPath)
        {
            var paths = new List<string>();
            if (string.IsNullOrWhiteSpace(dbPath))
                return paths;

            string fullDbPath;
            try { fullDbPath = Path.GetFullPath(dbPath); }
            catch { return paths; }

            foreach (SrumFingerprintCandidate cand in EnumerateCandidateInputsForFingerprint(dbPath, false))
            {
                if (cand == null || cand.IsSelectionToken || string.IsNullOrEmpty(cand.Path))
                    continue;
                if (string.Equals(cand.Path, fullDbPath, StringComparison.OrdinalIgnoreCase))
                    continue;
                paths.Add(cand.Path);
            }
            return paths;
        }

        /// <summary>
        /// Produces the Fact Store fingerprint entries for a tree SRUM folder using the exact
        /// same selection routine as private-copy recovery. Emits a selection eligibility token
        /// (<c>eligible</c>, <c>rejected:&lt;reason&gt;</c>, or <c>incomplete:&lt;reason&gt;</c>)
        /// plus bounded per-file entries. Only files of an eligible set within recovery limits
        /// (total &lt;= 2 GiB, single file &lt;= 256 MiB) are hashed; rejected sets contribute
        /// their token and per-file size/mtime only.
        /// </summary>
        internal static IEnumerable<SrumFingerprintCandidate> EnumerateCandidateInputsForFingerprint(
            string dbPath, bool includeDatabaseAndHash = true)
        {
            var results = new List<SrumFingerprintCandidate>();
            if (string.IsNullOrWhiteSpace(dbPath))
                return results;

            using (SrumSelectionResult selection = SelectSrumRecoverySet(dbPath, false))
            {
                if (selection == null || selection.DatabaseMissing)
                    return results;

                string sruDir = selection.SruDir;
                if (!string.IsNullOrEmpty(sruDir))
                {
                    string selectionPath = Path.Combine(sruDir, SelectionTokenLeaf);
                    long selectionSize = selection.Status == SrumSelectionStatus.Eligible
                        ? selection.TotalBytes
                        : (long)selection.MatchedLogJrsCount;
                    results.Add(new SrumFingerprintCandidate(
                        selectionPath,
                        false,
                        selectionSize,
                        "",
                        selection.EligibilityToken ?? "rejected:unknown",
                        true));
                }

                if (selection.Status == SrumSelectionStatus.Incomplete)
                {
                    if (includeDatabaseAndHash && selection.Database != null)
                        results.Add(BuildMetadataOnlyFingerprint(selection.Database, selection.EligibilityToken));
                    return results;
                }

                bool eligibleAndHash = includeDatabaseAndHash && selection.Status == SrumSelectionStatus.Eligible;
                long maxHashBytes = GetEffectiveMaxFingerprintHashBytes();
                long remainingHashBudget = GetEffectiveMaxTotalCopyBytes();

                if (includeDatabaseAndHash && selection.Database != null)
                {
                    results.Add(eligibleAndHash
                        ? HashEligibleFileCandidate(selection.Database, null, maxHashBytes, ref remainingHashBudget)
                        : BuildMetadataOnlyFingerprint(selection.Database, selection.EligibilityToken));
                }

                string expectedVolume = selection.Database != null ? selection.Database.NtVolume : null;
                for (int i = 0; i < selection.Sidecars.Count; i++)
                {
                    SelectedSruFile side = selection.Sidecars[i];
                    if (side == null || string.IsNullOrEmpty(side.FullPath))
                        continue;

                    if (eligibleAndHash)
                    {
                        results.Add(HashEligibleFileCandidate(side, expectedVolume, maxHashBytes, ref remainingHashBudget));
                    }
                    else
                    {
                        results.Add(BuildMetadataOnlyFingerprint(side, selection.EligibilityToken));
                    }
                }
            }

            return results;
        }

        private static SrumFingerprintCandidate BuildMetadataOnlyFingerprint(SelectedSruFile item, string selectionToken)
        {
            string mtimeStr = item.WriteUtc > DateTime.MinValue ? item.WriteUtc.ToString("o") : "";
            string token;
            if (item.IsUnreadable)
            {
                string kind = string.IsNullOrEmpty(item.ProbeStatus) ? "Unreadable" : item.ProbeStatus;
                token = "UNREADABLE:" + kind + "|" + mtimeStr;
            }
            else if (!string.IsNullOrEmpty(item.ProbeStatus))
            {
                token = "INVALID:" + item.ProbeStatus + "|" + mtimeStr;
            }
            else
            {
                token = (selectionToken ?? "rejected") + "|" + mtimeStr;
            }
            return new SrumFingerprintCandidate(item.FullPath, false, item.Size, mtimeStr, token, false);
        }

        private static SrumFingerprintCandidate HashEligibleFileCandidate(
            SelectedSruFile item,
            string expectedVolume,
            long maxHashBytes,
            ref long remainingHashBudget)
        {
            string mtimeStr = item.WriteUtc > DateTime.MinValue ? item.WriteUtc.ToString("o") : "";
            if (item.Size < 0L)
                return new SrumFingerprintCandidate(item.FullPath, false, -1L, mtimeStr, "UNREADABLE:Metadata|" + mtimeStr, false);

            if (item.Size > maxHashBytes || item.Size > remainingHashBudget)
                return new SrumFingerprintCandidate(item.FullPath, false, item.Size, mtimeStr, "OVERSIZED|" + mtimeStr, false);

            SafeFileHandle handle = null;
            FileStream stream = null;
            try
            {
                long size;
                DateTime writeUtc;
                string vol;
                string failureStatus;
                if (!TryOpenRegularReadOnly(item.FullPath, out handle, out size, out writeUtc, out vol, out failureStatus))
                {
                    if (IsTransientOrUnreadableStatus(failureStatus))
                        return new SrumFingerprintCandidate(item.FullPath, false, item.Size, mtimeStr, "UNREADABLE:" + (failureStatus ?? "Unreadable") + "|" + mtimeStr, false);
                    return new SrumFingerprintCandidate(item.FullPath, false, -1L, mtimeStr, "INVALID:" + (failureStatus ?? "Invalid") + "|" + mtimeStr, false);
                }

                string liveMtime = writeUtc > DateTime.MinValue ? writeUtc.ToString("o") : mtimeStr;
                if (expectedVolume != null && !string.Equals(expectedVolume, vol, StringComparison.OrdinalIgnoreCase))
                    return new SrumFingerprintCandidate(item.FullPath, false, size, liveMtime, "INVALID:DifferentVolume|" + liveMtime, false);

                if (size > maxHashBytes || size > remainingHashBudget)
                    return new SrumFingerprintCandidate(item.FullPath, false, size, liveMtime, "OVERSIZED|" + liveMtime, false);

#if INCLUDE_TESTS
                if (OnHashFingerprintFileForTest != null)
                    OnHashFingerprintFileForTest(item.FullPath);
#endif
                stream = new FileStream(handle, FileAccess.Read);
                handle = null;
                string sha = SystemCollector.HashModuleStream(stream, size) ?? "";
                if (sha.Length == 0)
                    return new SrumFingerprintCandidate(item.FullPath, false, size, liveMtime, "UNREADABLE:HashFailed|" + liveMtime, false);

                remainingHashBudget -= size;
                return new SrumFingerprintCandidate(item.FullPath, true, size, liveMtime, sha, false);
            }
            catch (Exception)
            {
                return new SrumFingerprintCandidate(item.FullPath, false, item.Size, mtimeStr, "UNREADABLE:HashFailed|" + mtimeStr, false);
            }
            finally
            {
                if (stream != null) stream.Dispose();
                else if (handle != null) handle.Dispose();
            }
        }

        private static long GetEffectiveMaxFingerprintHashBytes()
        {
#if INCLUDE_TESTS
            if (MaxFingerprintHashBytesForTest.HasValue) return MaxFingerprintHashBytesForTest.Value;
#endif
            return MaxFingerprintHashBytes;
        }
    }
}
