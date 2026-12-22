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
        private static bool TreeUserActivity_OneOpenReplayAndCache(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectUaReplayCache_");
            try
            {
                return VerifyOneOpenPerUserHiveAndOrder(root, log) &&
                    VerifyDirtyUsrClassReplayAndPartial(root, log) &&
                    VerifyUsrClassCacheInvalidationAndRev12(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyOneOpenPerUserHiveAndOrder(string root, StringBuilder log)
        {
            var sysB = new SyntheticRegfBuilder();
            sysB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            sysB.Root.EnsurePath(@"ControlSet001\Services\S1").AddValue(SyntheticRegfValue.Dword("Type", 0x10u)).AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\s1.exe"));
            var swB = new SyntheticRegfBuilder();
            swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run").AddValue(SyntheticRegfValue.Sz("Sw1", @"C:\Tools\sw1.exe"));

            var ntB = new SyntheticRegfBuilder();
            ntB.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run").AddValue(SyntheticRegfValue.Sz("U1", @"C:\Tools\u1.exe"));
            ntB.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count")
                .AddValue(SyntheticRegfValue.Binary("P:\\Gbbyf\\hn.rkr", TreeUserActivityTestHelpers.BuildUserAssistWin7(2, 1, 50u, new DateTime(2026, 6, 1, 0, 0, 0, DateTimeKind.Utc))));
            ntB.Root.EnsurePath(@"Software\Microsoft\Windows\Shell\BagMRU")
                .AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"E:\")));

            var ucB = new SyntheticRegfBuilder();
            ucB.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU")
                .AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"F:\")));

            string sysP = sysB.WriteTo(Path.Combine(root, "ord_SYSTEM"));
            string swP = swB.WriteTo(Path.Combine(root, "ord_SOFTWARE"));
            string nt1P = ntB.WriteTo(Path.Combine(root, "ord_u1_NTUSER.DAT"));
            string nt2P = ntB.WriteTo(Path.Combine(root, "ord_u2_NTUSER.DAT"));
            string uc1P = ucB.WriteTo(Path.Combine(root, "ord_u1_UsrClass.dat"));
            string uc2P = ucB.WriteTo(Path.Combine(root, "ord_u2_UsrClass.dat"));

            var tree = new WindowsTree
            {
                SystemHivePath = sysP,
                SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                SoftwareHivePath = swP,
                SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
            };
            tree.UserHives.Add(new TreeUserHive { FilePath = nt1P, OriginalPath = "C/Users/u1/NTUSER.DAT", ProfileName = "u1" });
            tree.UserHives.Add(new TreeUserHive { FilePath = nt2P, OriginalPath = "C/Users/u2/NTUSER.DAT", ProfileName = "u2" });
            tree.UserClassHives.Add(new TreeUserHive { FilePath = uc1P, OriginalPath = "C/Users/u1/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "u1" });
            tree.UserClassHives.Add(new TreeUserHive { FilePath = uc2P, OriginalPath = "C/Users/u2/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "u2" });

            var opened = new List<string>();
            RegfHive.OnTryOpenForTest = delegate(string p) { opened.Add(p); };
            FactStore store;
            try
            {
                store = FactStore.BuildFromCase(new CaseData { ExtractPath = root, WindowsTree = tree });
            }
            finally { RegfHive.OnTryOpenForTest = null; }

            bool orderOk = opened.Count == 6 &&
                opened[0] == sysP && opened[1] == swP &&
                opened[2] == nt1P && opened[3] == nt2P &&
                opened[4] == uc1P && opened[5] == uc2P &&
                store.Facts.Count(f => f.Source == "Service") == 1 &&
                store.Facts.Count(f => f.Source == "Autorun") == 3 &&
                store.Facts.Count(f => f.Source == "UserAssist") == 2 &&
                store.Facts.Count(f => f.Source == "ShellBags") == 4;
            if (!orderOk)
                return LogFailCheck(log, "VerifyOneOpenPerUserHiveAndOrder", "opens=" + opened.Count + ", facts=" + store.Facts.Count);
            return true;
        }

        private static bool VerifyDirtyUsrClassReplayAndPartial(string root, StringBuilder log)
        {
            byte[] s0 = BuildUsrClassBagState(11u, 10u, @"C:\", "BaseDir", null);
            byte[] s1 = BuildUsrClassBagState(11u, 11u, @"C:\", "BaseDir", "ReplayedDir");

            string fullDir = Path.Combine(root, "uc_replay_full");
            Directory.CreateDirectory(fullDir);
            string ucPath = Path.Combine(fullDir, "UsrClass.dat");
            File.WriteAllBytes(ucPath, s0);
            File.WriteAllBytes(ucPath + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1)));
            string hashBefore = SyntheticRegfLogBuilder.ComputeFileSha256Hex(ucPath);

            var tree = new WindowsTree();
            tree.UserClassHives.Add(new TreeUserHive { FilePath = ucPath, OriginalPath = "C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "alice" });
            var data = new CaseData { ExtractPath = fullDir, WindowsTree = tree };
            List<Fact> bags = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "ShellBags").ToList();
            bool fullOk = bags.Any(f => TaskEntity(f, "Path") == @"C:\ReplayedDir") &&
                hashBefore == SyntheticRegfLogBuilder.ComputeFileSha256Hex(ucPath) &&
                data.LoadWarnings.Contains("Transaction logs were applied in memory to 1 registry hive(s): C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat.");
            if (!fullOk)
                return LogFailCheck(log, "VerifyDirtyUsrClassReplayFull", "warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));

            // Partial replay: seq 10 valid + seq 11 corrupt hash -> partial dirty warning.
            string partDir = Path.Combine(root, "uc_replay_partial");
            Directory.CreateDirectory(partDir);
            string ucPart = Path.Combine(partDir, "UsrClass.dat");
            byte[] sPart0 = BuildUsrClassBagState(12u, 10u, @"C:\", "BaseDir", null);
            byte[] sPart1 = BuildUsrClassBagState(12u, 11u, @"C:\", "BaseDir", "PartialDir");
            SyntheticRegfLogBuilder.HvleEntrySpec badNext = SyntheticRegfLogBuilder.DiffHivesToEntry(11u, sPart1, sPart0);
            badNext.CorruptHash1 = true;
            File.WriteAllBytes(ucPart, sPart0);
            File.WriteAllBytes(ucPart + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, sPart0, sPart1), badNext));

            var partTree = new WindowsTree();
            partTree.UserClassHives.Add(new TreeUserHive { FilePath = ucPart, OriginalPath = "C/Users/bob/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "bob" });
            var partData = new CaseData { ExtractPath = partDir, WindowsTree = partTree };
            List<Fact> partBags = FactStore.BuildFromCase(partData).Facts.Where(f => f.Source == "ShellBags").ToList();
            if (!partBags.Any(f => TaskEntity(f, "Path") == @"C:\PartialDir") ||
                !HasPartialDirtyReason(partData, "invalid log") ||
                !partData.LoadWarnings.Any(w => w.Contains("C/Users/bob/AppData/Local/Microsoft/Windows/UsrClass.dat")))
                return LogFailCheck(log, "VerifyDirtyUsrClassReplayPartial", "warnings=" + string.Join(" | ", partData.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyUsrClassCacheInvalidationAndRev12(string root, StringBuilder log)
        {
            string treeDir = Path.Combine(root, "uc_cache_tree");
            string cacheRoot = Path.Combine(root, "uc_cache_store");
            Directory.CreateDirectory(Path.Combine(treeDir, "C", "Windows", "Prefetch"));
            File.WriteAllBytes(Path.Combine(treeDir, "C", "Windows", "Prefetch", "A.EXE-1.pf"), new byte[] { 1, 2, 3, 4 });
            string ucDir = Path.Combine(treeDir, "C", "Users", "alice", "AppData", "Local", "Microsoft", "Windows");
            Directory.CreateDirectory(ucDir);

            byte[] s0 = BuildUsrClassBagState(12u, 10u, @"C:\", "DirA", null);
            byte[] s1 = BuildUsrClassBagState(12u, 11u, @"C:\", "DirA", "DirB");
            byte[] s2 = BuildUsrClassBagState(12u, 12u, @"C:\", "DirA", "DirC");
            string ucPath = Path.Combine(ucDir, "UsrClass.dat");
            string log1Path = ucPath + ".LOG1";
            File.WriteAllBytes(ucPath, s0);
            File.WriteAllBytes(log1Path, SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1)));

            CaseData c1 = null, c2 = null, c3 = null, c4 = null, c5 = null;
            try
            {
                c1 = CaseManager.LoadCaseFromFolder(treeDir);
                if (FactStoreBuildCoordinator.WindowsRulesRevision != 12 ||
                    string.Equals(FactStoreBuildCoordinator.BuildConfigFingerprint(c1, 11),
                        FactStoreBuildCoordinator.BuildConfigFingerprint(c1), StringComparison.Ordinal))
                    return LogFailCheck(log, "VerifyUsrClassCache", "WindowsRulesRevision != 12");

                FactStoreBuildResult b1 = FactStoreBuildCoordinator.Build(c1, true, true, cacheRoot);
                if (b1.BuildMode != "Full" || !b1.CacheWritten || !b1.Store.Facts.Any(f => TaskEntity(f, "Path") == @"C:\DirB"))
                    return LogFailCheck(log, "VerifyUsrClassCache", "cold build failed");

                c2 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b2 = FactStoreBuildCoordinator.Build(c2, true, true, cacheRoot);
                if (b2.BuildMode != "Reused" || !b2.Store.Facts.Any(f => TaskEntity(f, "Path") == @"C:\DirB"))
                    return LogFailCheck(log, "VerifyUsrClassCache", "warm build not reused");

                // Changing UsrClass.dat.LOG1 invalidates cache.
                File.WriteAllBytes(log1Path, SyntheticRegfLogBuilder.BuildNewFormatLog(
                    10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s2)));
                c3 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b3 = FactStoreBuildCoordinator.Build(c3, true, true, cacheRoot);
                if (b3.BuildMode != "Full" || !b3.Store.Facts.Any(f => TaskEntity(f, "Path") == @"C:\DirC"))
                    return LogFailCheck(log, "VerifyUsrClassCache", "changed UsrClass.dat.LOG1 did not invalidate cache");

                // Changing UsrClass.dat directly invalidates cache.
                File.WriteAllBytes(ucPath, BuildUsrClassBagState(12u, 12u, @"C:\", "DirDirect", null));
                c4 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b4 = FactStoreBuildCoordinator.Build(c4, true, true, cacheRoot);
                if (b4.BuildMode != "Full" || !b4.Store.Facts.Any(f => TaskEntity(f, "Path") == @"C:\DirDirect"))
                    return LogFailCheck(log, "VerifyUsrClassCache", "changed UsrClass.dat did not invalidate cache");

                // Persisted cache with rev 11 fingerprint is NOT reused.
                string json;
                using (var fs = new FileStream(b4.CachePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var gz = new GZipStream(fs, CompressionMode.Decompress))
                using (var sr = new StreamReader(gz, Encoding.UTF8))
                    json = sr.ReadToEnd();
                string oldFp = FactStoreBuildCoordinator.BuildConfigFingerprint(c4, 11);
                string curFp = FactStoreBuildCoordinator.BuildConfigFingerprint(c4);
                using (var fs = new FileStream(b4.CachePath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var gz = new GZipStream(fs, CompressionMode.Compress))
                using (var swOut = new StreamWriter(gz, new UTF8Encoding(false)))
                    swOut.Write(json.Replace(curFp, oldFp));
                c5 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b5 = FactStoreBuildCoordinator.Build(c5, true, true, cacheRoot);
                if (b5.BuildMode != "Full")
                    return LogFailCheck(log, "VerifyUsrClassCache", "rev 11 cache was reused");

                var synthCase = new CaseData();
                FactStoreBuildCoordinator.ApplyNormalizationWarnings(
                    synthCase,
                    new[] { "Transaction logs were applied in memory to 1 registry hive(s): C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat." },
                    new[] { new FactStoreInputFingerprint { RelativePath = "evidence/C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat.LOG1", NormalizerName = "UsrClass.dat.LOG1" } });
                if (synthCase.LoadWarnings.Any(TreeRegistryFacts.IsLoaderWarning))
                    return LogFailCheck(log, "VerifyUsrClassCache", "ApplyNormalizationWarnings kept stale UsrClass warning");
                return true;
            }
            finally
            {
                if (c1 != null) CaseManager.RemoveCase(c1);
                if (c2 != null) CaseManager.RemoveCase(c2);
                if (c3 != null) CaseManager.RemoveCase(c3);
                if (c4 != null) CaseManager.RemoveCase(c4);
                if (c5 != null) CaseManager.RemoveCase(c5);
            }
        }

        private static byte[] BuildUsrClassBagState(uint pri, uint sec, string drive, string folderA, string folderB)
        {
            var b = new SyntheticRegfBuilder { PrimarySequence = pri, SecondarySequence = sec };
            SyntheticRegfKey root = b.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU");
            root.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, drive)));
            SyntheticRegfKey drv = root.AddSubkey("0");
            drv.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, folderA)));
            if (!string.IsNullOrEmpty(folderB))
                drv.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, folderB)));
            return b.Build();
        }
    }
}
#endif
