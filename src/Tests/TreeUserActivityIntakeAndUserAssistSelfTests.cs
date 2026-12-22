#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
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
        private static bool TreeUserActivity_UsrClassIntakeRulesAndCaps(StringBuilder log)
        {
            var warnings = new List<string>();

            // 1. UsrClass.dat alone does NOT make a Windows tree.
            var onlyUsrClass = new List<EvidenceFile>
            {
                new EvidenceFile { RelPath = "C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat" }
            };
            if (WindowsTreeIntake.Inspect("", onlyUsrClass, warnings) != null)
                return LogFailCheck(log, "UsrClassIntake", "UsrClass.dat alone created a WindowsTree");

            // 2. Volume choice unaffected; UsrClass.dat on unchosen volume counted in skipped hives warning.
            warnings.Clear();
            var volFiles = new List<EvidenceFile>
            {
                new EvidenceFile { RelPath = "VSS1/C/$MFT" },
                new EvidenceFile { RelPath = "group/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat" },
                new EvidenceFile { RelPath = "group/$MFT" }
            };
            WindowsTree volTree = WindowsTreeIntake.Inspect("", volFiles, warnings);
            if (volTree == null || !volTree.MftPath.Contains("VSS1") || volTree.UserClassHives.Count != 0 ||
                !warnings.Any(w => w.Contains("Registry hives on other volumes skipped: 1")))
                return LogFailCheck(log, "UsrClassIntake", "volume choice or other-volume skip failed");

            // 3. Must NOT consume MaxCandidateFolders (64).
            warnings.Clear();
            var candFiles = Enumerable.Range(0, 80)
                .Select(i => new EvidenceFile { RelPath = "C/Users/u" + i + "/AppData/Local/Microsoft/Windows/UsrClass.dat" }).ToList();
            string logDir = "C/Windows/System32/winevt/Logs/";
            candFiles.Add(new EvidenceFile { RelPath = logDir + "System.evtx" });
            string movedLog = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(logDir + "Security.evtx") + "/Security.evtx";
            candFiles.Add(new EvidenceFile { RelPath = movedLog });
            WindowsTree candTree = WindowsTreeIntake.Inspect("", candFiles, warnings);
            if (candTree == null || candTree.EventLogs.Count != 2 || candTree.UserClassHives.Count != 80)
                return LogFailCheck(log, "UsrClassIntake", "MaxCandidateFolders check failed");

            // 4. Case variants, Velociraptor %3A and profile escape decoding, ignored paths (Windows.old, deeper, RegBack, LOG1).
            warnings.Clear();
            var pathFiles = new List<EvidenceFile>
            {
                new EvidenceFile { RelPath = "uploads/auto/D%3A/Windows/System32/config/SYSTEM", SizeBytes = 100 },
                new EvidenceFile { RelPath = "uploads/auto/D%3A/USERS/John%20Doe/APPDATA/LOCAL/MICROSOFT/WINDOWS/usrclass.dat", SizeBytes = 50 },
                new EvidenceFile { RelPath = "uploads/auto/D%3A/Users/Caf%C3%A9/AppData/Local/Microsoft/Windows/UsrClass.dat", SizeBytes = 50 },
                new EvidenceFile { RelPath = "uploads/auto/D%3A/Users/x%002541dmin/AppData/Local/Microsoft/Windows/UsrClass.dat", SizeBytes = 50 },
                new EvidenceFile { RelPath = "uploads/auto/D%3A/Users/John%20Doe/AppData/Local/Microsoft/Windows/UsrClass.dat.LOG1", SizeBytes = 50 },
                new EvidenceFile { RelPath = "uploads/auto/D%3A/Windows.old/Users/olduser/AppData/Local/Microsoft/Windows/UsrClass.dat", SizeBytes = 50 },
                new EvidenceFile { RelPath = "uploads/auto/D%3A/Users/deep/AppData/Local/Microsoft/Windows/Sub/UsrClass.dat", SizeBytes = 50 },
                new EvidenceFile { RelPath = "uploads/auto/D%3A/Windows/System32/config/RegBack/UsrClass.dat", SizeBytes = 50 },
                new EvidenceFile { RelPath = "uploads/auto/D%3A/Users/shallow/UsrClass.dat", SizeBytes = 50 }
            };
            WindowsTree pathTree = WindowsTreeIntake.Inspect(@"C:\ev", pathFiles, warnings);
            if (pathTree == null || pathTree.DriveLetter != "D" || pathTree.UserClassHives.Count != 3 ||
                !pathTree.UserClassHives.Any(u => u.ProfileName == "John Doe") ||
                !pathTree.UserClassHives.Any(u => u.ProfileName == "Caf\u00E9") ||
                !pathTree.UserClassHives.Any(u => u.ProfileName == "x%002541dmin") ||
                pathTree.UserClassHives.Any(u => u.ProfileName == "xAdmin") ||
                warnings.Any(w => w.Contains("Registry hives on other volumes")))
                return LogFailCheck(log, "UsrClassIntake", "path matching or ignore rules failed: count=" +
                    (pathTree != null ? pathTree.UserClassHives.Count : -1) + ", warnings=" + string.Join(" | ", warnings.ToArray()));

            // 5. Separate limit 256 for UserClassHives with exact skip warning.
            warnings.Clear();
            var capFiles = Enumerable.Range(0, 260)
                .Select(i => new EvidenceFile { RelPath = "C/Users/u" + i.ToString("000") + "/AppData/Local/Microsoft/Windows/UsrClass.dat" }).ToList();
            capFiles.Add(new EvidenceFile { RelPath = "C/Windows/Prefetch/A.EXE-1.pf" });
            capFiles.Add(new EvidenceFile { RelPath = "C/Users/u000/NTUSER.DAT" });
            WindowsTree capTree = WindowsTreeIntake.Inspect("", capFiles, warnings);
            if (capTree == null || capTree.UserClassHives.Count != 256 || capTree.UserHives.Count != 1 ||
                !warnings.Contains("User class hive intake skipped 4 files (limit: 256 files)."))
                return LogFailCheck(log, "UsrClassIntake", "256 cap warning failed: " + string.Join(" | ", warnings.ToArray()));

            // 6. UsrClass.dat and its .LOG1/.LOG2 are listed as Fact Store inputs.
            string root = CreateTempDir("IRCollectUsrClassInputs_");
            CaseData c = null;
            try
            {
                Directory.CreateDirectory(Path.Combine(root, "C", "Windows", "Prefetch"));
                File.WriteAllBytes(Path.Combine(root, "C", "Windows", "Prefetch", "A.EXE-1.pf"), new byte[] { 1, 2, 3, 4 });
                string ucDir = Path.Combine(root, "C", "Users", "alice", "AppData", "Local", "Microsoft", "Windows");
                Directory.CreateDirectory(ucDir);
                string ucPath = new SyntheticRegfBuilder().WriteTo(Path.Combine(ucDir, "UsrClass.dat"));
                File.WriteAllBytes(ucPath + ".LOG1", new byte[512]);
                File.WriteAllBytes(ucPath + ".LOG2", new byte[512]);

                c = CaseManager.LoadCaseFromFolder(root);
                List<string> srcWithLogs = CaseManager.EnumerateFactStoreSourcePaths(c, null, null, true).ToList();
                List<FactStoreInputFingerprint> manifest = FactStoreBuildCoordinator.BuildInputManifest(c);
                bool ok = c.WindowsTree != null && c.WindowsTree.UserClassHives.Count == 1 &&
                    srcWithLogs.Any(p => p.EndsWith("UsrClass.dat", StringComparison.OrdinalIgnoreCase)) &&
                    srcWithLogs.Any(p => p.EndsWith("UsrClass.dat.LOG1", StringComparison.OrdinalIgnoreCase)) &&
                    srcWithLogs.Any(p => p.EndsWith("UsrClass.dat.LOG2", StringComparison.OrdinalIgnoreCase)) &&
                    manifest.Any(m => (m.RelativePath ?? "").EndsWith("UsrClass.dat", StringComparison.OrdinalIgnoreCase)) &&
                    manifest.Any(m => (m.RelativePath ?? "").EndsWith("UsrClass.dat.LOG1", StringComparison.OrdinalIgnoreCase)) &&
                    manifest.Any(m => (m.RelativePath ?? "").EndsWith("UsrClass.dat.LOG2", StringComparison.OrdinalIgnoreCase));
                if (!ok)
                    return LogFailCheck(log, "UsrClassIntake", "Fact Store inputs missing UsrClass.dat or logs");
                return true;
            }
            finally
            {
                if (c != null) CaseManager.RemoveCase(c);
                TryDeleteDir(root);
            }
        }

        private static bool TreeUserActivity_UserAssistFormatsAndLimits(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectUserAssist_");
            try
            {
                DateTime win7Time = new DateTime(2026, 5, 10, 14, 30, 0, DateTimeKind.Utc);
                DateTime xpTime = new DateTime(2024, 3, 15, 8, 45, 0, DateTimeKind.Utc);
                DateTime tooEarly = new DateTime(1979, 12, 31, 23, 59, 0, DateTimeKind.Utc);
                DateTime tooLate = new DateTime(2101, 1, 1, 0, 0, 0, DateTimeKind.Utc);

                string guidExe = "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}";
                string guidLnk = "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}";

                var b = new SyntheticRegfBuilder();
                SyntheticRegfKey countExe = b.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\" + guidExe + @"\Count");
                // Version must be skipped (both DWORD and binary cases).
                countExe.AddValue(SyntheticRegfValue.Dword("Version", 5u));
                // ROT13 of "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\cmd32.exe" -> "{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\pzq32.rkr"
                countExe.AddValue(SyntheticRegfValue.Binary(
                    @"{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\pzq32.rkr",
                    TreeUserActivityTestHelpers.BuildUserAssistWin7(12, 7, 45000u, win7Time)));
                // Larger than 72 bytes (80 bytes) also uses Win7+ format.
                countExe.AddValue(SyntheticRegfValue.Binary(
                    TreeRegistryFacts.DecodeRot13(@"{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}\calc.exe"),
                    TreeUserActivityTestHelpers.BuildUserAssistWin7(3, 1, 1200u, win7Time, 80)));
                // All remaining known-folder GUIDs.
                countExe.AddValue(SyntheticRegfValue.Binary(
                    TreeRegistryFacts.DecodeRot13(@"{F38BF404-1D43-42F2-9305-67DE0B28FC23}\notepad.exe"),
                    TreeUserActivityTestHelpers.BuildUserAssistWin7(1, 1, 500u, win7Time)));
                countExe.AddValue(SyntheticRegfValue.Binary(
                    TreeRegistryFacts.DecodeRot13(@"{6D809377-6AF0-444B-8957-A3773F02200E}\App\a.exe"),
                    TreeUserActivityTestHelpers.BuildUserAssistWin7(2, 1, 500u, win7Time)));
                countExe.AddValue(SyntheticRegfValue.Binary(
                    TreeRegistryFacts.DecodeRot13(@"{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}\App32\b.exe"),
                    TreeUserActivityTestHelpers.BuildUserAssistWin7(2, 1, 500u, win7Time)));
                countExe.AddValue(SyntheticRegfValue.Binary(
                    TreeRegistryFacts.DecodeRot13(@"{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}\Tool.lnk"),
                    TreeUserActivityTestHelpers.BuildUserAssistWin7(2, 1, 500u, win7Time)));
                countExe.AddValue(SyntheticRegfValue.Binary(
                    TreeRegistryFacts.DecodeRot13(@"{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}\UserTool.lnk"),
                    TreeUserActivityTestHelpers.BuildUserAssistWin7(4, 2, 900u, win7Time)));

                SyntheticRegfKey countLnk = b.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\" + guidLnk + @"\Count");
                countLnk.AddValue(SyntheticRegfValue.Binary("Version", new byte[72])); // Even binary "Version" skipped.
                // 16-byte XP format: raw 8 -> 3, raw 3 -> 0.
                countLnk.AddValue(SyntheticRegfValue.Binary(
                    TreeRegistryFacts.DecodeRot13(@"UEME_RUNPATH:C:\Tools\xp_high.exe"),
                    TreeUserActivityTestHelpers.BuildUserAssistXp(8, xpTime)));
                countLnk.AddValue(SyntheticRegfValue.Binary(
                    TreeRegistryFacts.DecodeRot13(@"UEME_RUNPATH:C:\Tools\xp_low.exe"),
                    TreeUserActivityTestHelpers.BuildUserAssistXp(3, xpTime)));
                // Other size (24 bytes) -> no counts, no time, ParserNote.
                countLnk.AddValue(SyntheticRegfValue.Binary(
                    TreeRegistryFacts.DecodeRot13(@"C:\Tools\odd_size.exe"),
                    new byte[24]));
                // Zero FILETIME and out-of-range FILETIMEs (1979, 2101).
                countLnk.AddValue(SyntheticRegfValue.Binary(
                    TreeRegistryFacts.DecodeRot13(@"C:\Tools\zero_time.exe"),
                    TreeUserActivityTestHelpers.BuildUserAssistWin7(5, 2, 100u, 0L)));
                countLnk.AddValue(SyntheticRegfValue.Binary(
                    TreeRegistryFacts.DecodeRot13(@"C:\Tools\early_time.exe"),
                    TreeUserActivityTestHelpers.BuildUserAssistWin7(1, 0, 0u, tooEarly)));
                countLnk.AddValue(SyntheticRegfValue.Binary(
                    TreeRegistryFacts.DecodeRot13(@"C:\Tools\late_time.exe"),
                    TreeUserActivityTestHelpers.BuildUserAssistWin7(1, 0, 0u, tooLate)));

                string ntuserPath = b.WriteTo(Path.Combine(root, "ua_NTUSER.DAT"));
                var tree = new WindowsTree { DriveLetter = "D" };
                tree.UserHives.Add(new TreeUserHive { FilePath = ntuserPath, OriginalPath = "D/Users/alice/NTUSER.DAT", ProfileName = "alice" });
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                List<Fact> ua = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "UserAssist").ToList();

                if (ua.Count != 13 || data.LoadWarnings.Count != 0)
                    return LogFailCheck(log, "UserAssistFormats", "expected 13 facts, got " + ua.Count + ", warnings=" + data.LoadWarnings.Count);

                Fact cmdFact = ua.FirstOrDefault(f => f.EntityRefs.Any(e => e.Type == "Path" && e.Value == @"D:\Windows\System32\cmd32.exe"));
                Fact wowFact = ua.FirstOrDefault(f => f.EntityRefs.Any(e => e.Type == "Path" && e.Value == @"D:\Windows\SysWOW64\calc.exe"));
                Fact winFact = ua.FirstOrDefault(f => f.EntityRefs.Any(e => e.Type == "Path" && e.Value == @"D:\Windows\notepad.exe"));
                Fact pfFact = ua.FirstOrDefault(f => f.EntityRefs.Any(e => e.Type == "Path" && e.Value == @"D:\Program Files\App\a.exe"));
                Fact pf86Fact = ua.FirstOrDefault(f => f.EntityRefs.Any(e => e.Type == "Path" && e.Value == @"D:\Program Files (x86)\App32\b.exe"));
                Fact pdFact = ua.FirstOrDefault(f => f.EntityRefs.Any(e => e.Type == "Path" && e.Value == @"D:\ProgramData\Microsoft\Windows\Start Menu\Programs\Tool.lnk"));
                Fact userProgFact = ua.FirstOrDefault(f => f.EntityRefs.Any(e => e.Type == "Path" && e.Value == @"D:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\UserTool.lnk"));
                Fact xpHigh = ua.FirstOrDefault(f => TaskEntity(f, "Path") == @"UEME_RUNPATH:C:\Tools\xp_high.exe");
                Fact xpLow = ua.FirstOrDefault(f => TaskEntity(f, "Path") == @"UEME_RUNPATH:C:\Tools\xp_low.exe");
                Fact oddFact = ua.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\Tools\odd_size.exe");
                Fact zeroFact = ua.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\Tools\zero_time.exe");
                Fact earlyFact = ua.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\Tools\early_time.exe");
                Fact lateFact = ua.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\Tools\late_time.exe");

                if (cmdFact == null || wowFact == null || winFact == null || pfFact == null || pf86Fact == null ||
                    pdFact == null || userProgFact == null || xpHigh == null || xpLow == null ||
                    oddFact == null || zeroFact == null || earlyFact == null || lateFact == null)
                    return LogFailCheck(log, "UserAssistFormats", "one or more expected UserAssist facts missing");

                bool detailsOk =
                    cmdFact.Action == "Run" &&
                    cmdFact.Time == win7Time && cmdFact.Time.Kind == DateTimeKind.Utc &&
                    cmdFact.TimeKind == FactTimeMetadata.MetadataTimeKind &&
                    cmdFact.TimeConfidence == FactTimeMetadata.MediumConfidence &&
                    cmdFact.ParseLevel == FactProvenanceMetadata.StructuredParseLevel &&
                    !cmdFact.FallbackUsed &&
                    cmdFact.SourceFile == "D/Users/alice/NTUSER.DAT" &&
                    cmdFact.RawRef == @"D/Users/alice/NTUSER.DAT#Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\" + guidExe + @"\Count\{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\pzq32.rkr" &&
                    TaskEntity(cmdFact, "User") == "alice" &&
                    cmdFact.EntityRefs.Any(e => e.Type == "Path" && e.Value == @"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\cmd32.exe") &&
                    cmdFact.Details == @"RunCount=12; FocusCount=7; FocusTimeMs=45000; UserAssistGuid=" + guidExe + @"; RegistryKey=HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\" + guidExe + @"\Count" &&
                    xpHigh.Time == xpTime && xpHigh.Details.StartsWith("RunCount=3; UserAssistGuid=", StringComparison.Ordinal) &&
                    !xpHigh.Details.Contains("FocusCount") && !xpHigh.Details.Contains("FocusTimeMs") &&
                    xpLow.Details.StartsWith("RunCount=0; UserAssistGuid=", StringComparison.Ordinal) &&
                    oddFact.Time == DateTime.MinValue && oddFact.FallbackUsed &&
                    oddFact.ParserNote == "UserAssist data of 24 bytes not decoded." &&
                    !oddFact.Details.Contains("RunCount=") &&
                    zeroFact.Time == DateTime.MinValue && zeroFact.FallbackUsed &&
                    zeroFact.TimeKind == FactTimeMetadata.UnknownTimeKind &&
                    zeroFact.TimeConfidence == FactTimeMetadata.LowConfidence &&
                    !string.IsNullOrEmpty(zeroFact.ParserNote) &&
                    earlyFact.Time == DateTime.MinValue && earlyFact.FallbackUsed &&
                    lateFact.Time == DateTime.MinValue && lateFact.FallbackUsed;
                if (!detailsOk)
                    return LogFailCheck(log, "UserAssistFormats", "field assertion failed: cmdDetails=" + cmdFact.Details +
                        ", oddNote=" + (oddFact.ParserNote ?? ""));

                // More than 64 GUID subkeys -> capped at 64 with keys-not-read warning.
                var guidCapB = new SyntheticRegfBuilder();
                SyntheticRegfKey uaKey = guidCapB.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
                byte[] sampleData = TreeUserActivityTestHelpers.BuildUserAssistWin7(1, 1, 10u, win7Time);
                for (int g = 0; g < 70; g++)
                {
                    string synthGuid = "{10000000-0000-4000-8000-" +
                        g.ToString("X12", System.Globalization.CultureInfo.InvariantCulture) + "}";
                    uaKey.AddSubkey(synthGuid).AddSubkey("Count")
                        .AddValue(SyntheticRegfValue.Binary("ncc" + g + ".rkr", sampleData));
                }
                string guidCapPath = guidCapB.WriteTo(Path.Combine(root, "ua_guidcap_NTUSER.DAT"));
                var guidCapTree = new WindowsTree();
                guidCapTree.UserHives.Add(new TreeUserHive { FilePath = guidCapPath, OriginalPath = "C/Users/bob/NTUSER.DAT", ProfileName = "bob" });
                var guidCapData = new CaseData { ExtractPath = root, WindowsTree = guidCapTree };
                int guidCapCount = FactStore.BuildFromCase(guidCapData).Facts.Count(f => f.Source == "UserAssist");
                if (guidCapCount != 64 || !guidCapData.LoadWarnings.Any(w => w.Contains("keys not read 6 in 1 hive")))
                    return LogFailCheck(log, "UserAssistGuidCap", "count=" + guidCapCount + ", warnings=" + string.Join(" | ", guidCapData.LoadWarnings.ToArray()));

                // Per-hive cap of 2,048 UserAssist facts (second profile still gets its facts; skip count = 2060 - 2048 = 12).
                var hiveCapB = new SyntheticRegfBuilder();
                SyntheticRegfKey bigCount = hiveCapB.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\" + guidExe + @"\Count");
                for (int i = 0; i < 2060; i++)
                    bigCount.AddValue(SyntheticRegfValue.Binary("cebt" + i + ".rkr", sampleData));
                string bigUaPath = hiveCapB.WriteTo(Path.Combine(root, "ua_big_NTUSER.DAT"));

                var smallB = new SyntheticRegfBuilder();
                smallB.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\" + guidExe + @"\Count")
                    .AddValue(SyntheticRegfValue.Binary("bgure.rkr", sampleData));
                string smallUaPath = smallB.WriteTo(Path.Combine(root, "ua_small_NTUSER.DAT"));

                var capTree = new WindowsTree();
                capTree.UserHives.Add(new TreeUserHive { FilePath = bigUaPath, OriginalPath = "C/Users/heavy/NTUSER.DAT", ProfileName = "heavy" });
                capTree.UserHives.Add(new TreeUserHive { FilePath = smallUaPath, OriginalPath = "C/Users/light/NTUSER.DAT", ProfileName = "light" });
                var capData = new CaseData { ExtractPath = root, WindowsTree = capTree };
                List<Fact> capFacts = FactStore.BuildFromCase(capData).Facts.Where(f => f.Source == "UserAssist").ToList();
                int heavyCount = capFacts.Count(f => TaskEntity(f, "User") == "heavy");
                int lightCount = capFacts.Count(f => TaskEntity(f, "User") == "light");
                if (heavyCount != 2048 || lightCount != 1 ||
                    !capData.LoadWarnings.Any(w => w.Contains("fact limit 12")))
                    return LogFailCheck(log, "UserAssistPerHiveCap", "heavy=" + heavyCount + ", light=" + lightCount +
                        ", warnings=" + string.Join(" | ", capData.LoadWarnings.ToArray()));
                return true;
            }
            finally { TryDeleteDir(root); }
        }
    }
}
#endif
