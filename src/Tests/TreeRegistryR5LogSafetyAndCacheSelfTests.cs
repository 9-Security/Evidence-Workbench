#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Diagnostics;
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
        private static bool TreeRegistry_R5_LogSafetyLimitsAndCache(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR5Safe_");
            try
            {
                return VerifyR5_DirectoryMissingOversizedAndReparseLog(root, log) &&
                    VerifyR5_LogLimitsAbortWithNoPartialReplay(root, log) &&
                    VerifyR5_CacheWarningsAndLogChangeInvalidation(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR5_DirectoryMissingOversizedAndReparseLog(string root, StringBuilder log)
        {
            byte[] s0 = BuildRunStateHive(8u, 7u, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] s1 = BuildRunStateHive(8u, 8u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe")
            });

            // 1. Missing logs -> "no logs"
            string missDir = Path.Combine(root, "log_missing");
            Directory.CreateDirectory(missDir);
            string missSw = Path.Combine(missDir, "SOFTWARE");
            File.WriteAllBytes(missSw, s0);
            var dMiss = BuildSingleSoftwareCase(missDir, missSw);
            if (FactStore.BuildFromCase(dMiss).Facts.Count(f => f.Source == "Autorun") != 1 || !HasDirtyReason(dMiss, "no logs"))
                return LogFailCheck(log, "VerifyR5_DirectoryMissingOversizedAndReparseLog", "missing check failed");

            // 2. Directory named SOFTWARE.LOG1 -> not read, hive read as stored with "invalid log"
            string dirLogDir = Path.Combine(root, "log_is_dir");
            Directory.CreateDirectory(dirLogDir);
            string dirLogSw = Path.Combine(dirLogDir, "SOFTWARE");
            File.WriteAllBytes(dirLogSw, s0);
            Directory.CreateDirectory(dirLogSw + ".LOG1");
            var dDir = BuildSingleSoftwareCase(dirLogDir, dirLogSw);
            if (FactStore.BuildFromCase(dDir).Facts.Count(f => f.Source == "Autorun") != 1 || !HasDirtyReason(dDir, "invalid log"))
                return LogFailCheck(log, "VerifyR5_DirectoryMissingOversizedAndReparseLog", "directory check failed");

            // 3. Oversized log (> 256 MiB via SetLength) -> not read, hive read as stored with "log limit"
            string bigDir = Path.Combine(root, "log_oversized");
            Directory.CreateDirectory(bigDir);
            string bigSw = Path.Combine(bigDir, "SOFTWARE");
            File.WriteAllBytes(bigSw, s0);
            using (var fs = new FileStream(bigSw + ".LOG1", FileMode.Create, FileAccess.Write, FileShare.None))
                fs.SetLength(RegfLogReplay.MaxSingleLogBytes + 512L);
            var dBig = BuildSingleSoftwareCase(bigDir, bigSw);
            if (FactStore.BuildFromCase(dBig).Facts.Count(f => f.Source == "Autorun") != 1 || !HasDirtyReason(dBig, "log limit"))
                return LogFailCheck(log, "VerifyR5_DirectoryMissingOversizedAndReparseLog",
                    "oversized check failed: " + string.Join(" | ", dBig.LoadWarnings.ToArray()));

            // 4. Reparse point: try file symlink first; if unprivileged, fall back to directory junction; else skip.
            string repDir = Path.Combine(root, "log_reparse");
            string repTargetDir = Path.Combine(root, "log_reparse_target");
            Directory.CreateDirectory(repDir);
            Directory.CreateDirectory(repTargetDir);
            string repSw = Path.Combine(repDir, "SOFTWARE");
            string repLogLink = repSw + ".LOG1";
            string realTargetLog = Path.Combine(repTargetDir, "REAL.LOG1");
            File.WriteAllBytes(repSw, s0);
            File.WriteAllBytes(realTargetLog, SyntheticRegfLogBuilder.BuildNewFormatLog(
                7u, SyntheticRegfLogBuilder.DiffHivesToEntry(7u, s0, s1)));

            bool linkCreated = TryRunMklink("\"" + repLogLink + "\" \"" + realTargetLog + "\"");
            bool isJunction = false;
            if (!linkCreated)
            {
                linkCreated = TryRunMklink("/J \"" + repLogLink + "\" \"" + repTargetDir + "\"");
                isJunction = linkCreated;
            }
            try
            {
                if (linkCreated)
                {
                    var dRep = BuildSingleSoftwareCase(repDir, repSw);
                    int count = FactStore.BuildFromCase(dRep).Facts.Count(f => f.Source == "Autorun");
                    if (count != 1 || !HasDirtyReason(dRep, "invalid log"))
                        return LogFailCheck(log, "VerifyR5_DirectoryMissingOversizedAndReparseLog",
                            "reparse check failed (junction=" + isJunction + "): count=" + count +
                            ", warnings=" + string.Join(" | ", dRep.LoadWarnings.ToArray()));
                }
            }
            finally
            {
                if (isJunction && Directory.Exists(repLogLink))
                {
                    try { Directory.Delete(repLogLink, false); } catch { }
                }
                else if (File.Exists(repLogLink))
                {
                    try { File.Delete(repLogLink); } catch { }
                }
            }
            return true;
        }

        private static bool VerifyR5_LogLimitsAbortWithNoPartialReplay(string root, StringBuilder log)
        {
            string dir = Path.Combine(root, "log_limits");
            Directory.CreateDirectory(dir);
            byte[] s0 = BuildRunStateHive(15u, 10u, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] s1 = BuildRunStateHive(15u, 11u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe")
            });
            byte[] s2 = BuildRunStateHive(15u, 12u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe")
            });

            string sw = Path.Combine(dir, "SOFTWARE");
            File.WriteAllBytes(sw, s0);
            File.WriteAllBytes(sw + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u,
                SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1),
                SyntheticRegfLogBuilder.DiffHivesToEntry(11u, s1, s2)));

            try
            {
                RegfLogReplay.MaxLogEntriesForTest = 1;
                var dEnt = BuildSingleSoftwareCase(dir, sw);
                int count = FactStore.BuildFromCase(dEnt).Facts.Count(f => f.Source == "Autorun");
                if (count != 1 || !HasDirtyReason(dEnt, "log limit"))
                    return LogFailCheck(log, "VerifyR5_LogLimitsAbortWithNoPartialReplay", "entry limit failed: count=" + count);
            }
            finally { RegfLogReplay.MaxLogEntriesForTest = null; }

            try
            {
                RegfLogReplay.MaxOverlayBytesForTest = 0L;
                var dOv = BuildSingleSoftwareCase(dir, sw);
                int count = FactStore.BuildFromCase(dOv).Facts.Count(f => f.Source == "Autorun");
                if (count != 1 || !HasDirtyReason(dOv, "log limit"))
                    return LogFailCheck(log, "VerifyR5_LogLimitsAbortWithNoPartialReplay", "overlay limit failed: count=" + count);
            }
            finally { RegfLogReplay.MaxOverlayBytesForTest = null; }

            try
            {
                RegfLogReplay.MaxTotalLogReadBytesForTest = 2048L;
                var dRd = BuildSingleSoftwareCase(dir, sw);
                int count = FactStore.BuildFromCase(dRd).Facts.Count(f => f.Source == "Autorun");
                if (count != 1 || !HasDirtyReason(dRd, "log limit"))
                    return LogFailCheck(log, "VerifyR5_LogLimitsAbortWithNoPartialReplay", "read limit failed: count=" + count);
            }
            finally { RegfLogReplay.MaxTotalLogReadBytesForTest = null; }

            try
            {
                RegfLogReplay.MaxWorkUnitsForTest = 2L;
                var dWk = BuildSingleSoftwareCase(dir, sw);
                int count = FactStore.BuildFromCase(dWk).Facts.Count(f => f.Source == "Autorun");
                if (count != 1 || !HasDirtyReason(dWk, "log limit"))
                    return LogFailCheck(log, "VerifyR5_LogLimitsAbortWithNoPartialReplay", "work limit failed: count=" + count);
            }
            finally { RegfLogReplay.MaxWorkUnitsForTest = null; }

            return true;
        }

        private static bool VerifyR5_CacheWarningsAndLogChangeInvalidation(string root, StringBuilder log)
        {
            string treeDir = Path.Combine(root, "cache_log_tree");
            string cacheRoot = Path.Combine(root, "cache_log_store");
            Directory.CreateDirectory(Path.Combine(treeDir, "C", "Windows", "Prefetch"));
            File.WriteAllBytes(Path.Combine(treeDir, "C", "Windows", "Prefetch", "A.EXE-1.pf"), new byte[] { 1, 2, 3, 4 });

            byte[] s0 = BuildRunStateHive(12u, 10u, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] s1 = BuildRunStateHive(12u, 11u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe")
            });
            byte[] s2 = BuildRunStateHive(12u, 12u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe")
            });

            string cfgDir = Path.Combine(treeDir, "C", "Windows", "System32", "config");
            Directory.CreateDirectory(cfgDir);
            string swPath = Path.Combine(cfgDir, "SOFTWARE");
            string swLog1Path = swPath + ".LOG1";
            File.WriteAllBytes(swPath, s0);
            File.WriteAllBytes(swLog1Path, SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1)));

            CaseData c1 = null, c2 = null, c3 = null, c4 = null;
            try
            {
                c1 = CaseManager.LoadCaseFromFolder(treeDir);
                if (string.Equals(FactStoreBuildCoordinator.BuildConfigFingerprint(c1, 9),
                    FactStoreBuildCoordinator.BuildConfigFingerprint(c1), StringComparison.Ordinal))
                    return LogFailCheck(log, "VerifyR5_CacheWarningsAndLogChangeInvalidation", "WindowsRulesRevision not bumped from 9");

                FactStoreBuildResult b1 = FactStoreBuildCoordinator.Build(c1, true, true, cacheRoot);
                bool b1Ok = b1.BuildMode == "Full" && b1.CacheWritten &&
                    b1.Store.Facts.Count(f => f.Source == "Autorun") == 2 &&
                    b1.Inputs.Any(x => (x.RelativePath ?? "").EndsWith("SOFTWARE.LOG1", StringComparison.OrdinalIgnoreCase)) &&
                    c1.LoadWarnings.Contains("Transaction logs were applied in memory to 1 registry hive(s): Windows/System32/config/SOFTWARE.");
                if (!b1Ok)
                    return LogFailCheck(log, "VerifyR5_CacheWarningsAndLogChangeInvalidation",
                        "cold build failed: mode=" + b1.BuildMode + ", ar=" + b1.Store.Facts.Count(f => f.Source == "Autorun") +
                        ", written=" + b1.CacheWritten + ", inputs=" + string.Join(";", b1.Inputs.Select(x => x.RelativePath).ToArray()) +
                        ", warnings=" + string.Join(" | ", c1.LoadWarnings.ToArray()));

                c2 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b2 = FactStoreBuildCoordinator.Build(c2, true, true, cacheRoot);
                if (b2.BuildMode != "Reused" || b2.Store.Facts.Count(f => f.Source == "Autorun") != 2 ||
                    !c2.LoadWarnings.Contains("Transaction logs were applied in memory to 1 registry hive(s): Windows/System32/config/SOFTWARE."))
                    return LogFailCheck(log, "VerifyR5_CacheWarningsAndLogChangeInvalidation",
                        "cache hit failed: mode=" + b2.BuildMode + ", warnings=" + string.Join(" | ", c2.LoadWarnings.ToArray()));

                var synthCase = new CaseData();
                FactStoreBuildCoordinator.ApplyNormalizationWarnings(
                    synthCase,
                    new[]
                    {
                        "Transaction logs were applied in memory to 1 registry hive(s).",
                        TreeScheduledTaskFacts.SkipsWarningPrefix + "corrupt 1."
                    },
                    new[] { new FactStoreInputFingerprint { RelativePath = "evidence/C/Windows/System32/config/SOFTWARE.LOG1", NormalizerName = "SOFTWARE.LOG1" } });
                if (synthCase.LoadWarnings.Any(TreeRegistryFacts.IsLoaderWarning) ||
                    !synthCase.LoadWarnings.Any(w => w.StartsWith(TreeScheduledTaskFacts.SkipsWarningPrefix, StringComparison.Ordinal)))
                    return LogFailCheck(log, "VerifyR5_CacheWarningsAndLogChangeInvalidation", "ApplyNormalizationWarnings did not drop registry warning on LOG1 change");

                File.WriteAllBytes(swLog1Path, SyntheticRegfLogBuilder.BuildNewFormatLog(
                    10u,
                    SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1),
                    SyntheticRegfLogBuilder.DiffHivesToEntry(11u, s1, s2)));
                c3 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b3 = FactStoreBuildCoordinator.Build(c3, true, true, cacheRoot);
                if (b3.BuildMode != "Full" || b3.Store.Facts.Count(f => f.Source == "Autorun") != 3 ||
                    !b3.Store.Facts.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v2.exe"))
                    return LogFailCheck(log, "VerifyR5_CacheWarningsAndLogChangeInvalidation",
                        "changed LOG1 did not rebuild: mode=" + b3.BuildMode + ", ar=" + b3.Store.Facts.Count(f => f.Source == "Autorun"));

                string json;
                using (var fs = new FileStream(b3.CachePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var gz = new GZipStream(fs, CompressionMode.Decompress))
                using (var sr = new StreamReader(gz, Encoding.UTF8))
                    json = sr.ReadToEnd();
                string oldFp = FactStoreBuildCoordinator.BuildConfigFingerprint(c3, 9);
                string curFp = FactStoreBuildCoordinator.BuildConfigFingerprint(c3);
                using (var fs = new FileStream(b3.CachePath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var gz = new GZipStream(fs, CompressionMode.Compress))
                using (var sw = new StreamWriter(gz, new UTF8Encoding(false)))
                    sw.Write(json.Replace(curFp, oldFp));

                c4 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b4 = FactStoreBuildCoordinator.Build(c4, true, true, cacheRoot);
                if (b4.BuildMode != "Full")
                    return LogFailCheck(log, "VerifyR5_CacheWarningsAndLogChangeInvalidation", "rev 9 cache was reused");
                return true;
            }
            finally
            {
                if (c1 != null) CaseManager.RemoveCase(c1);
                if (c2 != null) CaseManager.RemoveCase(c2);
                if (c3 != null) CaseManager.RemoveCase(c3);
                if (c4 != null) CaseManager.RemoveCase(c4);
            }
        }

        private static CaseData BuildSingleSoftwareCase(string dir, string swPath)
        {
            return new CaseData
            {
                ExtractPath = dir,
                WindowsTree = new WindowsTree
                {
                    SoftwareHivePath = swPath,
                    SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                }
            };
        }

        private static bool HasDirtyReason(CaseData data, string reason)
        {
            return data.LoadWarnings.Any(w =>
                w.Contains(TreeRegistryFacts.DirtyHiveWarningMarker) &&
                w.Contains("(" + reason + " for ") &&
                w.EndsWith("); changes still in the logs are not read.", StringComparison.Ordinal));
        }

        private static bool HasPartialDirtyReason(CaseData data, string reason)
        {
            return data.LoadWarnings.Any(w =>
                w.Contains(TreeRegistryFacts.DirtyHiveWarningMarker) &&
                w.Contains(reason + " for ") &&
                w.Contains("partly completed in memory; changes still in the logs are not read."));
        }

        private static bool TryRunMklink(string args)
        {
            try
            {
                var psi = new ProcessStartInfo("cmd.exe", "/c mklink " + args)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process p = Process.Start(psi))
                {
                    if (p == null) return false;
                    p.StandardOutput.ReadToEnd();
                    p.StandardError.ReadToEnd();
                    p.WaitForExit(10000);
                    return p.ExitCode == 0;
                }
            }
            catch { return false; }
        }
    }
}
#endif
