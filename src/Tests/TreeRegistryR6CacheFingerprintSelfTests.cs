#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeRegistry_R6_CacheFingerprintAndEnumerator(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR6Cache_");
            try
            {
                return VerifyR6_OversizedLog2FingerprintInvalidationAndRevision(root, log) &&
                    VerifyR6_EnumeratorSurvivesMetadataError(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR6_OversizedLog2FingerprintInvalidationAndRevision(string root, StringBuilder log)
        {
            string treeDir = Path.Combine(root, "cache_oversized_log2");
            string cacheRoot = Path.Combine(root, "cache_oversized_store");
            string cfgDir = Path.Combine(treeDir, "C", "Windows", "System32", "config");
            Directory.CreateDirectory(cfgDir);

            byte[] s0 = BuildRunStateHive(12u, 10u, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] s1 = BuildRunStateHive(12u, 11u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe")
            });

            string swPath = Path.Combine(cfgDir, "SOFTWARE");
            string log1Path = swPath + ".LOG1";
            string log2Path = swPath + ".LOG2";
            File.WriteAllBytes(swPath, s0);
            File.WriteAllBytes(log1Path, SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1)));

            CaseData c1 = BuildTreeCaseForCache(treeDir, swPath);
            if (string.Equals(FactStoreBuildCoordinator.BuildConfigFingerprint(c1, 10),
                FactStoreBuildCoordinator.BuildConfigFingerprint(c1), StringComparison.Ordinal))
                return LogFailCheck(log, "VerifyR6_OversizedLog2FingerprintInvalidationAndRevision", "WindowsRulesRevision not bumped from 10");

            // 1. Cold build without LOG2 -> LOG1 replayed (2 Autoruns), cached.
            FactStoreBuildResult b1 = FactStoreBuildCoordinator.Build(c1, true, true, cacheRoot);
            if (b1.BuildMode != "Full" || !b1.CacheWritten || b1.Store.Facts.Count(f => f.Source == "Autorun") != 2)
                return LogFailCheck(log, "VerifyR6_OversizedLog2FingerprintInvalidationAndRevision", "cold build failed");

            // 2. Warm build without LOG2 -> Reused.
            FactStoreBuildResult b2 = FactStoreBuildCoordinator.Build(BuildTreeCaseForCache(treeDir, swPath), true, true, cacheRoot);
            if (b2.BuildMode != "Reused" || b2.Store.Facts.Count(f => f.Source == "Autorun") != 2)
                return LogFailCheck(log, "VerifyR6_OversizedLog2FingerprintInvalidationAndRevision", "warm build failed");

            // 3. Add a REAL oversized (> 256 MiB) sparse SOFTWARE.LOG2: must NOT be hashed, must invalidate cache -> Full + "log limit".
            long oversizedLen = RegfLogReplay.MaxSingleLogBytes + 512L;
            using (var fs = new FileStream(log2Path, FileMode.Create, FileAccess.Write, FileShare.None))
                fs.SetLength(oversizedLen);

            CaseData c3 = BuildTreeCaseForCache(treeDir, swPath);
            FactStoreBuildResult b3 = FactStoreBuildCoordinator.Build(c3, true, true, cacheRoot);
            FactStoreInputFingerprint log2Fp = b3.Inputs.FirstOrDefault(x =>
                (x.RelativePath ?? "").EndsWith("SOFTWARE.LOG2", StringComparison.OrdinalIgnoreCase));
            bool b3Ok = b3.BuildMode == "Full" && b3.CacheWritten &&
                b3.Store.Facts.Count(f => f.Source == "Autorun") == 1 &&
                HasDirtyReason(c3, "log limit") &&
                log2Fp != null && log2Fp.Size == oversizedLen &&
                !string.IsNullOrEmpty(log2Fp.MtimeUtc) &&
                (log2Fp.Sha256 ?? "").StartsWith("OVERSIZED|", StringComparison.Ordinal);
            if (!b3Ok)
                return LogFailCheck(log, "VerifyR6_OversizedLog2FingerprintInvalidationAndRevision",
                    "adding oversized LOG2 failed: mode=" + b3.BuildMode + ", fp=" + (log2Fp != null ? log2Fp.Sha256 : "null") +
                    ", warnings=" + string.Join(" | ", c3.LoadWarnings.ToArray()));

            // 4. Warm build with same oversized LOG2 -> Reused.
            CaseData c4 = BuildTreeCaseForCache(treeDir, swPath);
            FactStoreBuildResult b4 = FactStoreBuildCoordinator.Build(c4, true, true, cacheRoot);
            if (b4.BuildMode != "Reused" || b4.Store.Facts.Count(f => f.Source == "Autorun") != 1 || !HasDirtyReason(c4, "log limit"))
                return LogFailCheck(log, "VerifyR6_OversizedLog2FingerprintInvalidationAndRevision", "oversized LOG2 cache reuse failed");

            // 5. Remove oversized LOG2 -> must invalidate cache -> Full, 2 Autoruns replayed again.
            File.Delete(log2Path);
            CaseData c5 = BuildTreeCaseForCache(treeDir, swPath);
            FactStoreBuildResult b5 = FactStoreBuildCoordinator.Build(c5, true, true, cacheRoot);
            if (b5.BuildMode != "Full" || b5.Store.Facts.Count(f => f.Source == "Autorun") != 2 ||
                !c5.LoadWarnings.Contains("Transaction logs were applied in memory to 1 registry hive(s): C/Windows/System32/config/SOFTWARE."))
                return LogFailCheck(log, "VerifyR6_OversizedLog2FingerprintInvalidationAndRevision",
                    "removing oversized LOG2 did not rebuild: mode=" + b5.BuildMode + ", count=" + b5.Store.Facts.Count(f => f.Source == "Autorun"));

            // 6. Persisted cache stamped with old windows_rules=10 is NOT reused.
            string json;
            using (var fs = new FileStream(b5.CachePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var gz = new GZipStream(fs, CompressionMode.Decompress))
            using (var sr = new StreamReader(gz, Encoding.UTF8))
                json = sr.ReadToEnd();
            string oldFp = FactStoreBuildCoordinator.BuildConfigFingerprint(c5, 10);
            string curFp = FactStoreBuildCoordinator.BuildConfigFingerprint(c5);
            using (var fs = new FileStream(b5.CachePath, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var gz = new GZipStream(fs, CompressionMode.Compress))
            using (var swOut = new StreamWriter(gz, new UTF8Encoding(false)))
                swOut.Write(json.Replace(curFp, oldFp));
            FactStoreBuildResult b6 = FactStoreBuildCoordinator.Build(BuildTreeCaseForCache(treeDir, swPath), true, true, cacheRoot);
            if (b6.BuildMode != "Full")
                return LogFailCheck(log, "VerifyR6_OversizedLog2FingerprintInvalidationAndRevision", "rev 10 cache was reused");

            // 7. Unreadable (exclusively locked) LOG2 also contributes to fingerprint without throwing.
            File.WriteAllBytes(log2Path, new byte[512]);
            using (new FileStream(log2Path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                CaseData cLocked = BuildTreeCaseForCache(treeDir, swPath);
                FactStoreBuildResult bLocked = FactStoreBuildCoordinator.Build(cLocked, true, true, cacheRoot);
                FactStoreInputFingerprint lockedFp = bLocked.Inputs.FirstOrDefault(x =>
                    (x.RelativePath ?? "").EndsWith("SOFTWARE.LOG2", StringComparison.OrdinalIgnoreCase));
                if (bLocked.BuildMode != "Full" || lockedFp == null || lockedFp.Size != 512L ||
                    !(lockedFp.Sha256 ?? "").StartsWith("UNREADABLE:", StringComparison.Ordinal))
                    return LogFailCheck(log, "VerifyR6_OversizedLog2FingerprintInvalidationAndRevision",
                        "locked LOG2 fingerprint failed: mode=" + bLocked.BuildMode + ", sha=" + (lockedFp != null ? lockedFp.Sha256 : "null"));

                // An unreadable log never matches, so a second build with the same unreadable log is not reused.
                FactStoreBuildResult bLockedAgain = FactStoreBuildCoordinator.Build(
                    BuildTreeCaseForCache(treeDir, swPath), true, true, cacheRoot);
                if (bLockedAgain.BuildMode == "Reused")
                    return LogFailCheck(log, "VerifyR6_OversizedLog2FingerprintInvalidationAndRevision",
                        "cache reused while LOG2 was unreadable");
            }
            return true;
        }

        private static bool VerifyR6_EnumeratorSurvivesMetadataError(string root, StringBuilder log)
        {
            string treeDir = Path.Combine(root, "enum_metadata_error");
            string cacheRoot = Path.Combine(root, "enum_metadata_cache");
            string cfgDir = Path.Combine(treeDir, "C", "Windows", "System32", "config");
            Directory.CreateDirectory(cfgDir);

            byte[] s0 = BuildRunStateHive(12u, 10u, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] s1 = BuildRunStateHive(12u, 11u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe")
            });
            string swPath = Path.Combine(cfgDir, "SOFTWARE");
            File.WriteAllBytes(swPath, s0);
            File.WriteAllBytes(swPath + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1)));
            File.WriteAllBytes(swPath + ".LOG2", new byte[4096]);

            RegfLogReplay.OnBeforeProbeLogCandidateForTest = delegate(string candidate)
            {
                if (candidate != null && candidate.EndsWith(".LOG1", StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Simulated metadata read error on LOG1");
            };
            try
            {
                List<RegfLogFingerprintCandidate> candidates =
                    RegfLogReplay.EnumerateCandidateLogsForFingerprint(swPath).ToList();
                List<string> paths =
                    RegfLogReplay.EnumerateCandidateLogPathsForFingerprint(swPath).ToList();

                CaseData c = BuildTreeCaseForCache(treeDir, swPath);
                FactStoreBuildResult built = FactStoreBuildCoordinator.Build(c, true, true, cacheRoot);
                // A present candidate whose probe throws stays in the fingerprint as unreadable, so a later change
                // of that log still invalidates the cache; the other candidate is probed independently.
                RegfLogFingerprintCandidate log1 = candidates.FirstOrDefault(
                    x => x.Path.EndsWith(".LOG1", StringComparison.OrdinalIgnoreCase));
                FactStoreInputFingerprint log1Input = built.Inputs.FirstOrDefault(
                    x => (x.RelativePath ?? "").EndsWith("SOFTWARE.LOG1", StringComparison.OrdinalIgnoreCase));
                bool ok = candidates.Count == 2 &&
                    log1 != null && !log1.CanHash &&
                    log1.StatusToken.StartsWith("UNREADABLE:ProbeError", StringComparison.Ordinal) &&
                    candidates.Any(x => x.Path.EndsWith(".LOG2", StringComparison.OrdinalIgnoreCase)) &&
                    paths.Count == 2 &&
                    built.Store != null &&
                    built.Store.Facts.Count(f => f.Source == "Autorun") == 2 &&
                    built.Inputs.Any(x => (x.RelativePath ?? "").EndsWith("SOFTWARE.LOG2", StringComparison.OrdinalIgnoreCase)) &&
                    log1Input != null && (log1Input.Sha256 ?? "").StartsWith("UNREADABLE:ProbeError", StringComparison.Ordinal);
                if (!ok)
                    return LogFailCheck(log, "VerifyR6_EnumeratorSurvivesMetadataError",
                        "candidates=" + candidates.Count + ", paths=" + paths.Count);
                return true;
            }
            finally
            {
                RegfLogReplay.OnBeforeProbeLogCandidateForTest = null;
            }
        }

        private static CaseData BuildTreeCaseForCache(string treeDir, string swPath)
        {
            return new CaseData
            {
                ExtractPath = treeDir,
                EvidencePath = treeDir,
                WindowsTree = new WindowsTree
                {
                    SoftwareHivePath = swPath,
                    SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                }
            };
        }
    }
}
#endif
