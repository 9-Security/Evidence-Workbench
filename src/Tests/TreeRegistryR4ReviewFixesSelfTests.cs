#if INCLUDE_TESTS
using System;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeRegistry_R4_CacheRecoveryAndBaseBlockStatus(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR4Cache_");
            try
            {
                return VerifyR4_IncompleteNormalizationNotCachedAndRecovers(root, log) &&
                    VerifyR4_BaseBlockIoExceptionIsReadErrorOpenFailureIsUnreadable(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR4_IncompleteNormalizationNotCachedAndRecovers(string root, StringBuilder log)
        {
            string treeDir = Path.Combine(root, "r4_cache_tree");
            string cacheRootIo = Path.Combine(root, "r4_cache_io");
            string cacheRootEx = Path.Combine(root, "r4_cache_ex");
            Directory.CreateDirectory(Path.Combine(treeDir, "C", "Windows", "Prefetch"));
            File.WriteAllBytes(Path.Combine(treeDir, "C", "Windows", "Prefetch", "A.EXE-1.pf"), new byte[] { 1, 2, 3, 4 });

            var sysB = new SyntheticRegfBuilder();
            sysB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            sysB.Root.EnsurePath(@"ControlSet001\Services\SvcOne")
                .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\svc1.exe"));
            sysB.Root.EnsurePath(@"ControlSet001\Services\SvcTwo")
                .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\svc2.exe"));
            sysB.WriteTo(Path.Combine(treeDir, "C", "Windows", "System32", "config", "SYSTEM"));

            var swB = new SyntheticRegfBuilder();
            SyntheticRegfKey run = swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run");
            var val1 = SyntheticRegfValue.Sz("RunOne", @"C:\Tools\run1.exe");
            var val2 = SyntheticRegfValue.Sz("RunTwo", @"C:\Tools\run2.exe");
            run.AddValue(val1).AddValue(val2);
            string swDiskPath = swB.WriteTo(Path.Combine(treeDir, "C", "Windows", "System32", "config", "SOFTWARE"));
            string swFull = Path.GetFullPath(swDiskPath);
            long failDataFileOffset = 4096L + (long)val2.WrittenDataOffset + 4L;

            CaseData c1 = null, c2 = null, c3 = null, cu1 = null, cu2 = null;
            try
            {
                // Part A: injected I/O failure produces partial facts and MUST NOT publish a reusable cache.
                c1 = CaseManager.LoadCaseFromFolder(treeDir);
                RegfStorage.OnBeforeReadRawForTest = delegate(string p, long fileOffset, int count)
                {
                    if (string.Equals(Path.GetFullPath(p), swFull, StringComparison.OrdinalIgnoreCase) &&
                        fileOffset == failDataFileOffset)
                        throw new IOException("Simulated transient read error");
                };
                FactStoreBuildResult b1;
                try
                {
                    b1 = FactStoreBuildCoordinator.Build(c1, true, true, cacheRootIo);
                }
                finally
                {
                    RegfStorage.OnBeforeReadRawForTest = null;
                }

                bool failBuildOk = b1.BuildMode == "Full" && !b1.CacheWritten &&
                    !File.Exists(b1.CachePath) && b1.Store != null && b1.Store.NormalizationIncomplete &&
                    b1.Store.Facts.Count(f => f.Source == "Autorun") == 1 &&
                    b1.Store.Facts.Count(f => f.Source == "Service") == 2 &&
                    c1.LoadWarnings.Any(w => w.Contains("read error 1 hive"));
                if (!failBuildOk)
                    return LogFailCheck(log, "VerifyR4_IncompleteNormalizationNotCachedAndRecovers",
                        "io-fail build mode=" + b1.BuildMode + ", written=" + b1.CacheWritten +
                        ", incomplete=" + (b1.Store != null && b1.Store.NormalizationIncomplete) +
                        ", autoruns=" + (b1.Store != null ? b1.Store.Facts.Count(f => f.Source == "Autorun") : -1));

                // Remove failure and rebuild with unchanged inputs: must re-read hive, get all facts, and now cache.
                c2 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b2 = FactStoreBuildCoordinator.Build(c2, true, true, cacheRootIo);
                bool recoveredOk = b2.BuildMode == "Full" && b2.CacheWritten && File.Exists(b2.CachePath) &&
                    b2.Store != null && !b2.Store.NormalizationIncomplete &&
                    b2.Store.Facts.Count(f => f.Source == "Autorun") == 2 &&
                    b2.Store.Facts.Count(f => f.Source == "Service") == 2 &&
                    !c2.LoadWarnings.Any(w => w.Contains("read error"));
                if (!recoveredOk)
                    return LogFailCheck(log, "VerifyR4_IncompleteNormalizationNotCachedAndRecovers",
                        "recovery build mode=" + b2.BuildMode + ", written=" + b2.CacheWritten +
                        ", autoruns=" + (b2.Store != null ? b2.Store.Facts.Count(f => f.Source == "Autorun") : -1));

                // Third build with unchanged inputs now reuses the complete cache.
                c3 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b3 = FactStoreBuildCoordinator.Build(c3, true, true, cacheRootIo);
                if (b3.BuildMode != "Reused" || b3.Store.Facts.Count(f => f.Source == "Autorun") != 2 ||
                    b3.Store.Facts.Count(f => f.Source == "Service") != 2)
                    return LogFailCheck(log, "VerifyR4_IncompleteNormalizationNotCachedAndRecovers",
                        "reuse after recovery failed: mode=" + b3.BuildMode);

                // Part B: unexpected hive exception also prevents cache publication and recovers on next build.
                cu1 = CaseManager.LoadCaseFromFolder(treeDir);
                TreeRegistryFacts.OnBeforeLoadHiveForTest = delegate(string origPath)
                {
                    if (origPath != null && origPath.EndsWith("SOFTWARE", StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("Simulated unexpected hive failure");
                };
                FactStoreBuildResult u1;
                try
                {
                    u1 = FactStoreBuildCoordinator.Build(cu1, true, true, cacheRootEx);
                }
                finally
                {
                    TreeRegistryFacts.OnBeforeLoadHiveForTest = null;
                }
                if (u1.CacheWritten || File.Exists(u1.CachePath) || !u1.Store.NormalizationIncomplete ||
                    !cu1.LoadWarnings.Any(w => w.Contains("unexpected error 1 hive")))
                    return LogFailCheck(log, "VerifyR4_IncompleteNormalizationNotCachedAndRecovers",
                        "unexpected-error build cached or missing flag: written=" + u1.CacheWritten);

                cu2 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult u2 = FactStoreBuildCoordinator.Build(cu2, true, true, cacheRootEx);
                if (u2.BuildMode != "Full" || !u2.CacheWritten || u2.Store.NormalizationIncomplete ||
                    u2.Store.Facts.Count(f => f.Source == "Autorun") != 2)
                    return LogFailCheck(log, "VerifyR4_IncompleteNormalizationNotCachedAndRecovers",
                        "unexpected-error recovery failed: mode=" + u2.BuildMode);
                return true;
            }
            finally
            {
                RegfStorage.OnBeforeReadRawForTest = null;
                TreeRegistryFacts.OnBeforeLoadHiveForTest = null;
                if (c1 != null) CaseManager.RemoveCase(c1);
                if (c2 != null) CaseManager.RemoveCase(c2);
                if (c3 != null) CaseManager.RemoveCase(c3);
                if (cu1 != null) CaseManager.RemoveCase(cu1);
                if (cu2 != null) CaseManager.RemoveCase(cu2);
            }
        }

        private static bool VerifyR4_BaseBlockIoExceptionIsReadErrorOpenFailureIsUnreadable(string root, StringBuilder log)
        {
            var swB = new SyntheticRegfBuilder();
            swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("SwApp", @"C:\Tools\sw.exe"));
            string swPath = swB.WriteTo(Path.Combine(root, "bb_SOFTWARE"));
            string swFull = Path.GetFullPath(swPath);

            var uB = new SyntheticRegfBuilder();
            uB.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("UserApp", @"C:\Tools\user.exe"));
            string userPath = uB.WriteTo(Path.Combine(root, "bb_NTUSER.DAT"));

            // Base-block IOException after open must classify as ReadError (and mark store incomplete).
            RegfStorage.OnBeforeReadRawForTest = delegate(string p, long fileOffset, int count)
            {
                if (string.Equals(Path.GetFullPath(p), swFull, StringComparison.OrdinalIgnoreCase) && fileOffset == 0L)
                    throw new IOException("Simulated base block I/O failure");
            };
            try
            {
                RegfHive h;
                RegfOpenStatus st;
                string err;
                bool okOpen = RegfHive.TryOpen(swPath, out h, out st, out err);
                if (h != null) h.Dispose();
                if (okOpen || st != RegfOpenStatus.ReadError)
                    return LogFailCheck(log, "VerifyR4_BaseBlockIoExceptionIsReadErrorOpenFailureIsUnreadable",
                        "base block status=" + st + ", ok=" + okOpen);

                var tree = new WindowsTree
                {
                    SoftwareHivePath = swPath,
                    SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                };
                tree.UserHives.Add(new TreeUserHive { FilePath = userPath, OriginalPath = "C/Users/alice/NTUSER.DAT", ProfileName = "alice" });
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                FactStore store = FactStore.BuildFromCase(data);
                string warn = data.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
                if (!store.NormalizationIncomplete || store.Facts.Count(f => f.Source == "Autorun") != 1 ||
                    !warn.Contains("read error 1 hive") || warn.Contains("unreadable") || warn.Contains("corrupt hive"))
                    return LogFailCheck(log, "VerifyR4_BaseBlockIoExceptionIsReadErrorOpenFailureIsUnreadable",
                        "base block warn=" + warn + ", incomplete=" + store.NormalizationIncomplete);
            }
            finally
            {
                RegfStorage.OnBeforeReadRawForTest = null;
            }

            // Failing to open (missing file or exclusive lock sharing violation) must remain Unreadable.
            RegfHive missingHive;
            RegfOpenStatus missingStatus;
            string missingErr;
            if (RegfHive.TryOpen(Path.Combine(root, "missing_SOFTWARE"), out missingHive, out missingStatus, out missingErr) ||
                missingStatus != RegfOpenStatus.Unreadable)
            {
                if (missingHive != null) missingHive.Dispose();
                return LogFailCheck(log, "VerifyR4_BaseBlockIoExceptionIsReadErrorOpenFailureIsUnreadable",
                    "missing open status=" + missingStatus);
            }

            using (new FileStream(swPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                RegfHive lockedHive;
                RegfOpenStatus lockedStatus;
                string lockedErr;
                bool okLocked = RegfHive.TryOpen(swPath, out lockedHive, out lockedStatus, out lockedErr);
                if (lockedHive != null) lockedHive.Dispose();
                if (okLocked || lockedStatus != RegfOpenStatus.Unreadable)
                    return LogFailCheck(log, "VerifyR4_BaseBlockIoExceptionIsReadErrorOpenFailureIsUnreadable",
                        "locked open status=" + lockedStatus);

                var dataLocked = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        SoftwareHivePath = swPath,
                        SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                    }
                };
                FactStore storeLocked = FactStore.BuildFromCase(dataLocked);
                string warnLocked = dataLocked.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
                if (storeLocked.NormalizationIncomplete || !warnLocked.Contains("unreadable 1 hive") || warnLocked.Contains("read error"))
                    return LogFailCheck(log, "VerifyR4_BaseBlockIoExceptionIsReadErrorOpenFailureIsUnreadable",
                        "locked warn=" + warnLocked + ", incomplete=" + storeLocked.NormalizationIncomplete);
            }
            return true;
        }
    }
}
#endif
