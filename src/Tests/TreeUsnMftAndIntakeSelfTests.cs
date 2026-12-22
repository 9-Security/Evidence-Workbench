#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeUsn_MftPathResolutionAndErrors(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeUsnMft_");
            try
            {
                string mftPath = BuildSyntheticUsnMft(Path.Combine(root, "$MFT"), 1024);
                DateTime ts = new DateTime(2026, 6, 1, 8, 0, 0, DateTimeKind.Utc);

                string journalPath = Path.Combine(root, "$J");
                using (var ms = new MemoryStream())
                {
                    // 1. Valid three-level chain: root(5,5) -> a(10,1) -> b(20,2) -> file.txt (with USA fixup on b!)
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(100UL, 1), TreeUsnTestHelpers.MakeFrn(20UL, 2),
                        100L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "file.txt"));
                    // 2. Direct child of root(5,5)
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(101UL, 1), TreeUsnTestHelpers.MakeFrn(5UL, 5),
                        200L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "rootfile.txt"));
                    // 3. Sequence mismatch on parent (rec 20 has seq 2, FRN asks for seq 1)
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(102UL, 1), TreeUsnTestHelpers.MakeFrn(20UL, 1),
                        300L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "reused.txt"));
                    // 4. Deleted (not in use) parent (rec 30, seq 3)
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(103UL, 1), TreeUsnTestHelpers.MakeFrn(30UL, 3),
                        400L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "deleted_parent.txt"));
                    // 5. Loop in parent chain (rec 40 <-> rec 41)
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(104UL, 1), TreeUsnTestHelpers.MakeFrn(40UL, 4),
                        500L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "loop.txt"));
                    // 6. Missing parent record (past EOF)
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(105UL, 1), TreeUsnTestHelpers.MakeFrn(999UL, 1),
                        600L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "missing_parent.txt"));
                    // 7. Non-directory parent (rec 50 has InUse only, no Directory flag)
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(106UL, 1), TreeUsnTestHelpers.MakeFrn(50UL, 5),
                        700L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "nondir_parent.txt"));
                    TreeUsnTestHelpers.PadToPageBoundary(ms);
                    File.WriteAllBytes(journalPath, ms.ToArray());
                }

                // With $MFT on drive C:
                var data = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        MftPath = mftPath,
                        UsnJournalPath = journalPath,
                        UsnJournalOriginalPath = "C/$Extend/$J",
                        DriveLetter = "C"
                    }
                };
                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                if (facts.Count != 7 || data.LoadWarnings.Count != 0)
                    return LogFailCheck(log, "TreeUsn_MftPaths", "count=" + facts.Count + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));

                bool pathsOk =
                    TaskEntity(facts[0], "Path") == @"C:\a\b\file.txt" &&
                    TaskEntity(facts[0], "FileName") == "file.txt" &&
                    !facts[0].Details.Contains("ParentPath=<unknown>") &&
                    TaskEntity(facts[1], "Path") == @"C:\rootfile.txt" &&
                    TaskEntity(facts[2], "Path") == null && TaskEntity(facts[2], "FileName") == "reused.txt" &&
                    facts[2].Details.Contains("ParentPath=<unknown>") &&
                    TaskEntity(facts[3], "Path") == null && TaskEntity(facts[3], "FileName") == "deleted_parent.txt" &&
                    facts[3].Details.Contains("ParentPath=<unknown>") &&
                    TaskEntity(facts[4], "Path") == null && TaskEntity(facts[4], "FileName") == "loop.txt" &&
                    facts[4].Details.Contains("ParentPath=<unknown>") &&
                    TaskEntity(facts[5], "Path") == null && TaskEntity(facts[5], "FileName") == "missing_parent.txt" &&
                    facts[5].Details.Contains("ParentPath=<unknown>") &&
                    TaskEntity(facts[6], "Path") == null && TaskEntity(facts[6], "FileName") == "nondir_parent.txt" &&
                    facts[6].Details.Contains("ParentPath=<unknown>");
                if (!pathsOk)
                    return LogFailCheck(log, "TreeUsn_MftPaths",
                        "f0=" + (TaskEntity(facts[0], "Path") ?? "<null>") + ", f2=" + facts[2].Details);

                // Drive letter respected (D:\a\b\file.txt)
                var dataD = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        MftPath = mftPath,
                        UsnJournalPath = journalPath,
                        UsnJournalOriginalPath = "D/$Extend/$J",
                        DriveLetter = "D"
                    }
                };
                Fact firstD = FactStore.BuildFromCase(dataD).Facts.First(f => f.Source == UsnNormalizer.SourceName);
                if (TaskEntity(firstD, "Path") != @"D:\a\b\file.txt")
                    return LogFailCheck(log, "TreeUsn_MftDriveD", "got=" + (TaskEntity(firstD, "Path") ?? "<null>"));

                // Without $MFT: FileName only, no Path entity.
                var dataNoMft = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        UsnJournalPath = journalPath,
                        UsnJournalOriginalPath = "C/$Extend/$J",
                        DriveLetter = "C"
                    }
                };
                List<Fact> noMftFacts = FactStore.BuildFromCase(dataNoMft).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                if (noMftFacts.Count != 7 || noMftFacts.Any(f => TaskEntity(f, "Path") != null) ||
                    TaskEntity(noMftFacts[0], "FileName") != "file.txt")
                    return LogFailCheck(log, "TreeUsn_NoMft", "expected FileName only");

                // MFT read budget cap stops resolving with one notice, facts still emitted without Path.
                TreeUsnMftPathResolver.MaxMftRecordReadsForTest = 1;
                try
                {
                    var dataCap = new CaseData
                    {
                        ExtractPath = root,
                        WindowsTree = new WindowsTree
                        {
                            MftPath = mftPath,
                            UsnJournalPath = journalPath,
                            UsnJournalOriginalPath = "C/$Extend/$J",
                            DriveLetter = "C"
                        }
                    };
                    List<Fact> capFacts = FactStore.BuildFromCase(dataCap).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                    if (capFacts.Count != 7 || TaskEntity(capFacts[0], "Path") != null ||
                        !capFacts[0].Details.Contains("ParentPath=<unknown>") ||
                        !dataCap.LoadWarnings.Any(w => w.Contains("1,000,000 record read limit")))
                        return LogFailCheck(log, "TreeUsn_MftReadBudget", "warnings=" + string.Join(" | ", dataCap.LoadWarnings.ToArray()));
                }
                finally { TreeUsnMftPathResolver.MaxMftRecordReadsForTest = null; }

                // 4,096-byte MFT record size detected from record 0 resolves C:\a\b\file.txt too.
                string mft4k = BuildSyntheticUsnMft(Path.Combine(root, "$MFT_4k"), 4096);
                var data4k = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        MftPath = mft4k,
                        UsnJournalPath = journalPath,
                        UsnJournalOriginalPath = "C/$Extend/$J",
                        DriveLetter = "C"
                    }
                };
                Fact first4k = FactStore.BuildFromCase(data4k).Facts.First(f => f.Source == UsnNormalizer.SourceName);
                if (TaskEntity(first4k, "Path") != @"C:\a\b\file.txt")
                    return LogFailCheck(log, "TreeUsn_Mft4kRecordSize", "got=" + (TaskEntity(first4k, "Path") ?? "<null>"));

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeUsn_IntakeLayoutsAndOtherVolumeWarning(StringBuilder log)
        {
            var warnings = new List<string>();

            // 1. Secondary artifact: $J alone does NOT make a Windows tree.
            if (InspectTree(warnings, "C/$Extend/$J") != null ||
                InspectTree(warnings, "uploads/ntfs/%5C%5C.%5CC%3A/$Extend/$UsnJrnl%3A$J") != null)
                return LogFailCheck(log, "TreeUsn_IntakeSecondaryOnly", "$J alone created a WindowsTree");

            // 2. KAPE $Extend/$J, nested $Extend/$UsnJrnl/$J, Velociraptor %3A / unpacked %00253A, CyLR %003A, sidecars ignored.
            warnings.Clear();
            WindowsTree kape = InspectTree(warnings, "C/Windows/Prefetch/A.EXE-1.pf", "C/$Extend/$J");
            WindowsTree nested = InspectTree(warnings, "C/Windows/Prefetch/A.EXE-1.pf", "C/$Extend/$UsnJrnl/$J");
            WindowsTree velo = InspectTree(warnings,
                "uploads/auto/C%3A/Windows/System32/winevt/Logs/System.evtx",
                "uploads/ntfs/%5C%5C.%5CC%3A/$Extend/$UsnJrnl%3A$J",
                "uploads/ntfs/%5C%5C.%5CC%3A/$Extend/$UsnJrnl%3A$J.idx",
                "uploads/ntfs/%5C%5C.%5CC%3A/$Extend/$UsnJrnl%3A$Max");
            WindowsTree veloUnpacked = InspectTree(warnings,
                "uploads/auto/C%00253A/Windows/System32/winevt/Logs/System.evtx",
                "uploads/ntfs/%00255C%00255C.%00255CC%00253A/$Extend/$UsnJrnl%00253A$J");
            WindowsTree cylrUnpacked = InspectTree(warnings,
                "C/Windows/Prefetch/A.EXE-1.pf",
                "C/$Extend/$UsnJrnl%003A$J");
            WindowsTree none = InspectTree(warnings, "C/Windows/Prefetch/A.EXE-1.pf");

            bool layoutsOk = warnings.Count == 0 &&
                kape != null && kape.UsnJournalPath == @"C:\evidence\C\$Extend\$J" &&
                nested != null && nested.UsnJournalPath == @"C:\evidence\C\$Extend\$UsnJrnl\$J" &&
                velo != null && velo.UsnJournalPath != null && velo.UsnJournalPath.EndsWith(@"$Extend\$UsnJrnl%3A$J", StringComparison.Ordinal) &&
                veloUnpacked != null && veloUnpacked.UsnJournalPath != null && veloUnpacked.UsnJournalPath.EndsWith(@"$Extend\$UsnJrnl%00253A$J", StringComparison.Ordinal) &&
                cylrUnpacked != null && cylrUnpacked.UsnJournalPath == @"C:\evidence\C\$Extend\$UsnJrnl%003A$J" &&
                none != null && none.UsnJournalPath == null;
            if (!layoutsOk)
                return LogFailCheck(log, "TreeUsn_IntakeLayouts", "warnings=" + string.Join(" | ", warnings.ToArray()));

            // 3. $J on a non-installation volume gives one warning and does not affect volume choice.
            warnings.Clear();
            WindowsTree otherVol = InspectTree(warnings,
                "C/Windows/System32/winevt/Logs/System.evtx",
                "D/$Extend/$J");
            if (otherVol == null || otherVol.UsnJournalPath != null ||
                warnings.Count != 1 || !warnings[0].Contains("The USN journal of other volumes was not read: \"D\"."))
                return LogFailCheck(log, "TreeUsn_IntakeOtherVolume", "warnings=" + string.Join(" | ", warnings.ToArray()));

            // 4. End-to-end ZIP intake with Velociraptor-encoded $UsnJrnl%3A$J + $MFT.
            string root = CreateTempDir("IRCollectTreeUsnZip_");
            CaseData zipCase = null;
            try
            {
                byte[] mftBytes = File.ReadAllBytes(BuildSyntheticUsnMft(Path.Combine(root, "tmp_mft"), 1024));
                byte[] jBytes;
                using (var ms = new MemoryStream())
                {
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(200UL, 1), TreeUsnTestHelpers.MakeFrn(20UL, 2),
                        500L, new DateTime(2026, 7, 1, 9, 0, 0, DateTimeKind.Utc).ToFileTimeUtc(),
                        0x80000100u, 0x20u, "from_zip.txt"));
                    TreeUsnTestHelpers.PadToPageBoundary(ms);
                    jBytes = ms.ToArray();
                }

                string zipPath = Path.Combine(root, "velo_usn.zip");
                using (var archive = ZipFile.Open(zipPath, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, "uploads.json", Encoding.UTF8.GetBytes("{}"));
                    WriteTaskZipEntry(archive, "uploads/auto/C%3A/Windows/Prefetch/A.EXE-1.pf", new byte[] { 1, 2, 3, 4 });
                    WriteTaskZipEntry(archive, "uploads/ntfs/%5C%5C.%5CC%3A/$MFT", mftBytes);
                    WriteTaskZipEntry(archive, "uploads/ntfs/%5C%5C.%5CC%3A/$Extend/$UsnJrnl%3A$J", jBytes);
                }

                zipCase = CaseManager.LoadCase(zipPath);
                if (zipCase == null || zipCase.WindowsTree == null || string.IsNullOrEmpty(zipCase.WindowsTree.UsnJournalPath))
                    return LogFailCheck(log, "TreeUsn_ZipIntake", "UsnJournalPath missing after ZIP load");

                List<Fact> zipUsn = FactStore.BuildFromCase(zipCase).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                if (zipUsn.Count != 1 || TaskEntity(zipUsn[0], "Path") != @"C:\a\b\from_zip.txt")
                    return LogFailCheck(log, "TreeUsn_ZipFacts",
                        "count=" + zipUsn.Count + ", path=" + (zipUsn.Count > 0 ? TaskEntity(zipUsn[0], "Path") : "<none>"));
                return true;
            }
            finally
            {
                if (zipCase != null) CaseManager.RemoveCase(zipCase);
                TryDeleteDir(root);
            }
        }

        private static bool TreeUsn_CacheInvalidationRevision13AndLiveCompat(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeUsnCache_");
            CaseData c1 = null, c2 = null, c3 = null, c4 = null;
            try
            {
                string treeDir = Path.Combine(root, "tree");
                string cacheRoot = Path.Combine(root, "cache");
                Directory.CreateDirectory(Path.Combine(treeDir, "C", "Windows", "Prefetch"));
                Directory.CreateDirectory(Path.Combine(treeDir, "C", "$Extend"));
                File.WriteAllBytes(Path.Combine(treeDir, "C", "Windows", "Prefetch", "A.EXE-1.pf"), new byte[] { 1, 2, 3, 4 });
                BuildSyntheticUsnMft(Path.Combine(treeDir, "C", "$MFT"), 1024);

                DateTime ts = new DateTime(2026, 8, 1, 10, 0, 0, DateTimeKind.Utc);
                string jPath = Path.Combine(treeDir, "C", "$Extend", "$J");
                WriteSingleResyncJournal(jPath, "v1.txt", ts);

                c1 = CaseManager.LoadCaseFromFolder(treeDir);
                if (FactStoreBuildCoordinator.WindowsRulesRevision != 13 ||
                    string.Equals(FactStoreBuildCoordinator.BuildConfigFingerprint(c1, 12),
                        FactStoreBuildCoordinator.BuildConfigFingerprint(c1), StringComparison.Ordinal))
                    return LogFailCheck(log, "TreeUsn_CacheRev13", "WindowsRulesRevision != 13");

                FactStoreBuildResult b1 = FactStoreBuildCoordinator.Build(c1, true, true, cacheRoot);
                if (b1.BuildMode != "Full" || !b1.CacheWritten ||
                    !b1.Inputs.Any(x => (x.RelativePath ?? "").EndsWith("$Extend/$J", StringComparison.OrdinalIgnoreCase)) ||
                    !b1.Store.Facts.Any(f => f.Source == UsnNormalizer.SourceName && TaskEntity(f, "Path") == @"C:\a\b\v1.txt") ||
                    !c1.LoadWarnings.Any(w => w.Contains("USN journal: resynced past 1")))
                    return LogFailCheck(log, "TreeUsn_CacheCold", "mode=" + b1.BuildMode + ", written=" + b1.CacheWritten +
                        ", paths=" + string.Join(" | ", b1.Store.Facts.Where(f => f.Source == UsnNormalizer.SourceName).Select(f => (TaskEntity(f, "Path") ?? "<none>") + " / " + f.Details).ToArray()) +
                        ", drive=" + (c1.WindowsTree != null ? c1.WindowsTree.DriveLetter : "<no tree>") + ", warnings=" + string.Join(" | ", c1.LoadWarnings.ToArray()));

                // Warm build reuses facts and preserves USN load notice.
                c2 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b2 = FactStoreBuildCoordinator.Build(c2, true, true, cacheRoot);
                if (b2.BuildMode != "Reused" ||
                    !b2.Store.Facts.Any(f => f.Source == UsnNormalizer.SourceName && TaskEntity(f, "Path") == @"C:\a\b\v1.txt") ||
                    !c2.LoadWarnings.Any(w => w.Contains("USN journal: resynced past 1")))
                    return LogFailCheck(log, "TreeUsn_CacheWarm", "mode=" + b2.BuildMode);

                // Changing $J invalidates the cache.
                WriteSingleResyncJournal(jPath, "v2.txt", ts.AddMinutes(1));
                c3 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b3 = FactStoreBuildCoordinator.Build(c3, true, true, cacheRoot);
                if (b3.BuildMode != "Full" ||
                    !b3.Store.Facts.Any(f => f.Source == UsnNormalizer.SourceName && TaskEntity(f, "Path") == @"C:\a\b\v2.txt"))
                    return LogFailCheck(log, "TreeUsn_CacheInvalidate", "mode=" + b3.BuildMode);

                // Changing $J drops stale USN warnings via ApplyNormalizationWarnings while keeping unrelated warnings.
                var synthCase = new CaseData();
                FactStoreBuildCoordinator.ApplyNormalizationWarnings(
                    synthCase,
                    new[]
                    {
                        "USN journal: resynced past 1 invalid header position(s).",
                        TreeScheduledTaskFacts.SkipsWarningPrefix + "corrupt 1."
                    },
                    new[] { new FactStoreInputFingerprint { RelativePath = "evidence/C/$Extend/$J", NormalizerName = "$J" } });
                if (synthCase.LoadWarnings.Any(TreeUsnFacts.IsLoaderWarning) ||
                    !synthCase.LoadWarnings.Any(w => w.StartsWith(TreeScheduledTaskFacts.SkipsWarningPrefix, StringComparison.Ordinal)))
                    return LogFailCheck(log, "TreeUsn_CacheDropStaleWarning", "stale USN warning not dropped");

                // Persisted cache stamped with rev 12 is NOT reused.
                string json;
                using (var fs = new FileStream(b3.CachePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var gz = new GZipStream(fs, CompressionMode.Decompress))
                using (var sr = new StreamReader(gz, Encoding.UTF8))
                    json = sr.ReadToEnd();
                string oldFp = FactStoreBuildCoordinator.BuildConfigFingerprint(c3, 12);
                string curFp = FactStoreBuildCoordinator.BuildConfigFingerprint(c3);
                using (var fs = new FileStream(b3.CachePath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var gz = new GZipStream(fs, CompressionMode.Compress))
                using (var sw = new StreamWriter(gz, new UTF8Encoding(false)))
                    sw.Write(json.Replace(curFp, oldFp));
                c4 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b4 = FactStoreBuildCoordinator.Build(c4, true, true, cacheRoot);
                if (b4.BuildMode != "Full")
                    return LogFailCheck(log, "TreeUsn_CacheRev12Rejected", "rev 12 cache was reused");

                // Live CSV normalizer output must remain 100% unchanged.
                string liveCsv = Path.Combine(root, ArtifactNames.UsnJournalCsv);
                var sb = new StringBuilder();
                sb.AppendLine("Usn,File name,File reference number,Parent file reference number,Time stamp,Reason,File attributes,Path");
                sb.AppendLine("100,drop.exe,0x0001000000000010,0x0005000000000005,2026-04-01 10:00:00 UTC,FILE_CREATE | CLOSE,ARCHIVE,C:\\Temp\\drop.exe");
                sb.AppendLine("200,no_path.dll,0x0001000000000011,0x0005000000000005,2026-04-01 10:01:00,DATA_EXTEND | CLOSE,HIDDEN | ARCHIVE,");
                sb.AppendLine("300,gone.txt,0x0001000000000012,0x0005000000000005,not-a-date,FILE_DELETE,NORMAL,C:\\Temp\\gone.txt");
                sb.AppendLine("400,long_" + new string('a', 480) + ".bin,0x0001000000000013,0x0005000000000005,2026-04-01 10:02:00 UTC,RENAME_NEW_NAME,ARCHIVE,");
                File.WriteAllText(liveCsv, sb.ToString(), new UTF8Encoding(false));

                List<Fact> expectedLive = FrozenMainUsnNormalizer.ToFacts(liveCsv, 50000);
                List<Fact> actualLive = UsnNormalizer.ToFacts(liveCsv, 50000);
                if (expectedLive.Count != 4 || !TaskFactsMatch(expectedLive, actualLive))
                    return LogFailCheck(log, "TreeUsn_LiveCsvCompat", "live CSV facts differed");

                return true;
            }
            finally
            {
                if (c1 != null) CaseManager.RemoveCase(c1);
                if (c2 != null) CaseManager.RemoveCase(c2);
                if (c3 != null) CaseManager.RemoveCase(c3);
                if (c4 != null) CaseManager.RemoveCase(c4);
                TryDeleteDir(root);
            }
        }

        private static string BuildSyntheticUsnMft(string path, int recordSize)
        {
            var image = new byte[64 * recordSize];
            ulong rootFrn = TreeUsnTestHelpers.MakeFrn(5UL, 5);
            ulong dirAFrn = TreeUsnTestHelpers.MakeFrn(10UL, 1);
            ulong loopAFrn = TreeUsnTestHelpers.MakeFrn(40UL, 4);
            ulong loopBFrn = TreeUsnTestHelpers.MakeFrn(41UL, 4);

            // Record 0 ($MFT header with AllocatedSize = recordSize).
            TreeUsnTestHelpers.WriteMftRecord(image, 0, recordSize, 1, 0x01,
                new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "$MFT", 3) }, true);
            // Record 5 (root directory, InUse | Directory).
            TreeUsnTestHelpers.WriteMftRecord(image, 5, recordSize, 5, 0x03,
                new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, ".", 3) }, true);
            // Record 10 ("a" under root 5): DOS short name first, then Win32 long name (Win32 must win!).
            TreeUsnTestHelpers.WriteMftRecord(image, 10, recordSize, 1, 0x03,
                new[]
                {
                    TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "ASHORT~1", 2),
                    TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "a", 1)
                }, true);
            // Record 20 ("b" under "a"): pad so parentFrn (bytes 504..511) has its high 2 sequence bytes
            // at 510..511 (sector 1 end). Without USA fixup those hold 0x5A3C and resolution fails; with fixup
            // they restore to seq 1 (dir "a") and the path resolves.
            int sectors = recordSize / 512;
            int firstAttr = TreeUsnTestHelpers.Align8(0x30 + (sectors + 1) * 2);
            int padLen = 480 - firstAttr;
            TreeUsnTestHelpers.WriteMftRecord(image, 20, recordSize, 2, 0x03,
                new[]
                {
                    TreeUsnTestHelpers.BuildMftPaddingAttr(padLen),
                    TreeUsnTestHelpers.BuildMftFileNameAttr(dirAFrn, "b", 1)
                }, true, 0x5A3C);
            // Record 30: deleted directory (flags = 0x02, InUse bit cleared).
            TreeUsnTestHelpers.WriteMftRecord(image, 30, recordSize, 3, 0x02,
                new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "deleted_dir", 1) }, true);
            // Records 40 & 41: directory loop 40 -> 41 -> 40.
            TreeUsnTestHelpers.WriteMftRecord(image, 40, recordSize, 4, 0x03,
                new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(loopBFrn, "loopA", 1) }, true);
            TreeUsnTestHelpers.WriteMftRecord(image, 41, recordSize, 4, 0x03,
                new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(loopAFrn, "loopB", 1) }, true);
            // Record 50: in-use regular file (NOT a directory, flags = 0x01).
            TreeUsnTestHelpers.WriteMftRecord(image, 50, recordSize, 5, 0x01,
                new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "notadir.bin", 1) }, true);

            File.WriteAllBytes(path, image);
            return path;
        }

        private static void WriteSingleResyncJournal(string path, string fileName, DateTime utcTime)
        {
            var page = new byte[4096];
            // Corrupt header at offset 0 (odd length), valid record at offset 8 -> 1 resync notice.
            TreeUsnTestHelpers.WriteU32(page, 0, 65u);
            TreeUsnTestHelpers.WriteU16(page, 4, 2);
            byte[] rec = TreeUsnTestHelpers.BuildV2Record(
                TreeUsnTestHelpers.MakeFrn(300UL, 1),
                TreeUsnTestHelpers.MakeFrn(20UL, 2),
                900L,
                utcTime.ToFileTimeUtc(),
                0x80000100u,
                0x20u,
                fileName);
            Buffer.BlockCopy(rec, 0, page, 8, rec.Length);
            File.WriteAllBytes(path, page);
        }
    }
}
#endif
