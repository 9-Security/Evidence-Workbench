#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Globalization;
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
        private static bool TreeUserActivity_R2_UserAssistGuid1980AndSanitize(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectUaR2_");
            try
            {
                DateTime t1980 = new DateTime(1980, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                DateTime t2100 = new DateTime(2100, 12, 31, 23, 59, 59, DateTimeKind.Utc);
                DateTime t1979 = new DateTime(1979, 12, 31, 23, 59, 59, DateTimeKind.Utc);
                DateTime t2101 = new DateTime(2101, 1, 1, 0, 0, 0, DateTimeKind.Utc);

                // A6: FactTimeMetadata.HasUsableTime must stay unchanged for 1980 (live sources depend on it).
                if (FactTimeMetadata.HasUsableTime(new DateTime(1980, 6, 1, 0, 0, 0, DateTimeKind.Utc)))
                    return LogFailCheck(log, "R2Ua1980LiveUnchanged", "FactTimeMetadata.HasUsableTime changed for 1980");

                // A3 + A6 + A8: non-GUID subkeys ignored, 1980/2100 accepted with MetadataTime/Medium, attacker text sanitized.
                string validGuid = "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}";
                var b = new SyntheticRegfBuilder();
                SyntheticRegfKey uaRoot = b.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
                byte[] d1980 = TreeUserActivityTestHelpers.BuildUserAssistWin7(3, 1, 50u, t1980);
                byte[] d2100 = TreeUserActivityTestHelpers.BuildUserAssistWin7(4, 2, 60u, t2100);
                byte[] d1979 = TreeUserActivityTestHelpers.BuildUserAssistWin7(1, 0, 0u, t1979);
                byte[] d2101 = TreeUserActivityTestHelpers.BuildUserAssistWin7(1, 0, 0u, t2101);

                string[] badGuids =
                {
                    "NotAGuid", "CEBFF5CD-ACE2-4F4F-9178-9926F41749EA",
                    "{GGGGGGGG-ACE2-4F4F-9178-9926F41749EA}", "{CEBFF5CD-ACE2-4F4F-9178-9926F41749E}",
                    "{CEBFF5CD_ACE2-4F4F-9178-9926F41749EA}"
                };
                for (int i = 0; i < badGuids.Length; i++)
                    uaRoot.AddSubkey(badGuids[i]).AddSubkey("Count")
                        .AddValue(SyntheticRegfValue.Binary("onq" + i + ".rkr", d1980));

                SyntheticRegfKey cnt = uaRoot.AddSubkey(validGuid).AddSubkey("Count");
                cnt.AddValue(SyntheticRegfValue.Binary(TreeRegistryFacts.DecodeRot13(@"C:\Tools\y1980.exe"), d1980));
                cnt.AddValue(SyntheticRegfValue.Binary(TreeRegistryFacts.DecodeRot13(@"C:\Tools\y2100.exe"), d2100));
                cnt.AddValue(SyntheticRegfValue.Binary(TreeRegistryFacts.DecodeRot13(@"C:\Tools\y1979.exe"), d1979));
                cnt.AddValue(SyntheticRegfValue.Binary(TreeRegistryFacts.DecodeRot13(@"C:\Tools\y2101.exe"), d2101));
                cnt.AddValue(new SyntheticRegfValue
                {
                    Name = TreeRegistryFacts.DecodeRot13("C:\\Tools\\ctrl\x07\u202E;fake.exe"),
                    UseUtf16Name = true,
                    Type = RegfValueType.Binary,
                    Data = d1980
                });

                string hivePath = b.WriteTo(Path.Combine(root, "ua_r2_NTUSER.DAT"));
                var tree = new WindowsTree();
                tree.UserHives.Add(new TreeUserHive
                {
                    FilePath = hivePath,
                    OriginalPath = "C/Users/alice/NTUSER.DAT",
                    ProfileName = "alice\x07\u202E;bad"
                });
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                List<Fact> ua = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "UserAssist").ToList();

                Fact f1980 = ua.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\Tools\y1980.exe");
                Fact f2100 = ua.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\Tools\y2100.exe");
                Fact f1979 = ua.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\Tools\y1979.exe");
                Fact f2101 = ua.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\Tools\y2101.exe");
                Fact fCtrl = ua.FirstOrDefault(f => (TaskEntity(f, "Path") ?? "").StartsWith(@"C:\Tools\ctrl", StringComparison.Ordinal));

                bool ok = ua.Count == 5 && data.LoadWarnings.Count == 0 &&
                    f1980 != null && f1980.Time == t1980 && !f1980.FallbackUsed &&
                    f1980.TimeKind == FactTimeMetadata.MetadataTimeKind && f1980.TimeConfidence == FactTimeMetadata.MediumConfidence &&
                    f2100 != null && f2100.Time == t2100 && !f2100.FallbackUsed &&
                    f2100.TimeKind == FactTimeMetadata.MetadataTimeKind && f2100.TimeConfidence == FactTimeMetadata.MediumConfidence &&
                    f1979 != null && f1979.Time == DateTime.MinValue && f1979.FallbackUsed &&
                    f2101 != null && f2101.Time == DateTime.MinValue && f2101.FallbackUsed &&
                    fCtrl != null &&
                    TaskEntity(fCtrl, "Path") == "C:\\Tools\\ctrl\uFFFD\uFFFD;fake.exe" &&
                    TaskEntity(fCtrl, "User") == "alice\uFFFD\uFFFD;bad";
                if (!ok)
                    return LogFailCheck(log, "R2UaGuid1980Sanitize", "count=" + ua.Count +
                        ", ctrlPath=" + (fCtrl != null ? TaskEntity(fCtrl, "Path") : "<null>"));

                // A3: Scan cap 256 subkeys (260 non-GUID followed by 5 valid GUID -> 256 scanned, 0 accepted, keys not read 9).
                var scanB = new SyntheticRegfBuilder();
                SyntheticRegfKey scanRoot = scanB.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
                for (int i = 0; i < 260; i++)
                    scanRoot.AddSubkey("Junk_" + i.ToString("000"));
                for (int g = 0; g < 5; g++)
                {
                    string guid = string.Format(CultureInfo.InvariantCulture, "{{20000000-0000-4000-8000-{0:X12}}}", g);
                    scanRoot.AddSubkey(guid).AddSubkey("Count").AddValue(SyntheticRegfValue.Binary("ncc" + g + ".rkr", d1980));
                }
                string scanPath = scanB.WriteTo(Path.Combine(root, "ua_scan256_NTUSER.DAT"));
                var scanTree = new WindowsTree();
                scanTree.UserHives.Add(new TreeUserHive { FilePath = scanPath, OriginalPath = "C/Users/s/NTUSER.DAT", ProfileName = "s" });
                var scanData = new CaseData { ExtractPath = root, WindowsTree = scanTree };
                int scanCount = FactStore.BuildFromCase(scanData).Facts.Count(f => f.Source == "UserAssist");
                if (scanCount != 0 || !scanData.LoadWarnings.Any(w => w.Contains("keys not read 9 in 1 hive")))
                    return LogFailCheck(log, "R2UaScanCap256", "count=" + scanCount + ", warnings=" + string.Join(" | ", scanData.LoadWarnings.ToArray()));

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeUserActivity_R2_BagTimeMruPathsZipAndSecurity(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectBagR2_");
            try
            {
                return VerifyR2BagTimeAndMruListEx(root, log) &&
                    VerifyR2BagCleanPathsZipAndSanitize(root, log) &&
                    VerifyR2BagVisitedBeforeTimeAndCheapSkip(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR2BagTimeAndMruListEx(string root, StringBuilder log)
        {
            DateTime holdTime = new DateTime(2026, 4, 1, 10, 0, 0, DateTimeKind.Utc);
            DateTime child0Time = new DateTime(2026, 5, 2, 11, 0, 0, DateTimeKind.Utc);
            DateTime child1Time = new DateTime(2026, 6, 3, 12, 0, 0, DateTimeKind.Utc);
            DateTime child2Time = new DateTime(2026, 7, 4, 13, 0, 0, DateTimeKind.Utc);

            var uc = new SyntheticRegfBuilder();
            SyntheticRegfKey bag = uc.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU", holdTime);
            // MRUListEx: slot 1 is position 0 (most recent), slot 0 is position 1, slot 2 is unlisted.
            bag.AddValue(SyntheticRegfValue.Binary("MRUListEx", TreeUserActivityR2TestHelpers.BuildMruListEx(true, 1u, 0u)));
            bag.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\")));
            bag.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"D:\")));
            bag.AddValue(SyntheticRegfValue.Binary("2", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"E:\")));

            SyntheticRegfKey k0 = bag.AddSubkey("0", false, "lh", child0Time);
            // Odd-length MRUListEx (5 bytes) -> malformed, ignored.
            k0.AddValue(SyntheticRegfValue.Binary("MRUListEx", new byte[] { 0, 0, 0, 0, 1 }));
            k0.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "ODDMRU")));

            SyntheticRegfKey k1 = bag.AddSubkey("1", false, "lh", child1Time);
            // Missing 0xFFFFFFFF terminator -> malformed, ignored.
            k1.AddValue(SyntheticRegfValue.Binary("MRUListEx", TreeUserActivityR2TestHelpers.BuildMruListEx(false, 0u)));
            k1.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "NOTERM")));

            SyntheticRegfKey k2 = bag.AddSubkey("2", false, "lh", child2Time);
            // Huge MRUListEx (100 slots in a 2-value key -> exceeds value count) -> bounded and ignored.
            uint[] many = new uint[100];
            for (uint i = 0; i < 100u; i++) many[i] = i;
            k2.AddValue(SyntheticRegfValue.Binary("MRUListEx", TreeUserActivityR2TestHelpers.BuildMruListEx(true, many)));
            k2.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "HUGEMRU")));

            string path = uc.WriteTo(Path.Combine(root, "mru_UsrClass.dat"));
            var tree = new WindowsTree();
            tree.UserClassHives.Add(new TreeUserHive { FilePath = path, OriginalPath = "C/Users/u/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "u" });
            var data = new CaseData { ExtractPath = root, WindowsTree = tree };
            List<Fact> bags = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "ShellBags").ToList();

            Fact cDrive = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\");
            Fact dDrive = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"D:\");
            Fact eDrive = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"E:\");
            Fact oddChild = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\ODDMRU");
            Fact noTermChild = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"D:\NOTERM");
            Fact hugeChild = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"E:\HUGEMRU");

            bool ok = bags.Count == 6 && data.LoadWarnings.Count == 0 &&
                dDrive != null && dDrive.Time == holdTime &&
                dDrive.Details.Contains("MruPosition=0") &&
                dDrive.Details.Contains("ChildKeyWritten=2026-06-03T12:00:00Z") &&
                dDrive.ParserNote == TreeRegistryFacts.ShellBagMruZeroTimeParserNote &&
                cDrive != null && cDrive.Time == holdTime &&
                cDrive.Details.Contains("MruPosition=1") &&
                cDrive.Details.Contains("ChildKeyWritten=2026-05-02T11:00:00Z") &&
                cDrive.ParserNote == TreeRegistryFacts.ShellBagKeyTimeParserNote &&
                eDrive != null && eDrive.Time == holdTime &&
                !eDrive.Details.Contains("MruPosition=") &&
                eDrive.Details.Contains("ChildKeyWritten=2026-07-04T13:00:00Z") &&
                eDrive.ParserNote == TreeRegistryFacts.ShellBagKeyTimeParserNote &&
                oddChild != null && oddChild.Time == child0Time && !oddChild.Details.Contains("MruPosition=") &&
                noTermChild != null && noTermChild.Time == child1Time && !noTermChild.Details.Contains("MruPosition=") &&
                hugeChild != null && hugeChild.Time == child2Time && !hugeChild.Details.Contains("MruPosition=");
            if (!ok)
                return LogFailCheck(log, "VerifyR2BagTimeAndMruListEx",
                    "count=" + bags.Count + ", d=" + (dDrive != null ? dDrive.Details : "<null>") +
                    ", c=" + (cDrive != null ? cDrive.Details : "<null>"));
            return true;
        }

        private static bool VerifyR2BagCleanPathsZipAndSanitize(string root, StringBuilder log)
        {
            var uc = new SyntheticRegfBuilder();
            SyntheticRegfKey bag = uc.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU");

            // 0: My Computer -> 0: C:\ -> hostile segments (.., a\b, a/b, ctrl, <unknown>) + children, ZIP, normal folder, semicolon.
            bag.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D"))));
            SyntheticRegfKey kComp = bag.AddSubkey("0");
            kComp.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\")));
            SyntheticRegfKey kC = kComp.AddSubkey("0");

            // 0: .. -> 0: AfterDotDot
            kC.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "DD", "..", 9)));
            kC.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "AFTERDD", "AfterDotDot", 9)));

            // 1: a\b -> 0: AfterBs
            kC.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "BS", @"a\b", 9)));
            kC.AddSubkey("1").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "AFTERBS", "AfterBs", 9)));

            // 2: a/b -> 0: AfterFs
            kC.AddValue(SyntheticRegfValue.Binary("2", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "FS", "a/b", 9)));
            kC.AddSubkey("2").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "AFTERFS", "AfterFs", 9)));

            // 3: bad\x07dir -> 0: AfterCtrl
            kC.AddValue(SyntheticRegfValue.Binary("3", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "CTRL", "bad\u0007dir", 9)));
            kC.AddSubkey("3").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "AFTERCTRL", "AfterCtrl", 9)));

            // 4: <unknown> -> 0: AfterUnk
            kC.AddValue(SyntheticRegfValue.Binary("4", TreeUserActivityTestHelpers.BuildUnknownTypeItem(0x00)));
            kC.AddSubkey("4").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "AFTERUNK", "AfterUnk", 9)));

            // 5: a.zip -> 0: ppt (ZIP 0x1A) -> 0: slides (ZIP 0x34)
            byte[] zipPpt = TreeUserActivityR2TestHelpers.BuildZipContentsItem(0x1A, "ppt");
            byte[] zipSlides = TreeUserActivityR2TestHelpers.BuildZipContentsItem(0x34, "slides");
            kC.AddValue(SyntheticRegfValue.Binary("5", TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "A.ZIP", "a.zip", 9)));
            SyntheticRegfKey kZip = kC.AddSubkey("5");
            kZip.AddValue(SyntheticRegfValue.Binary("0", zipPpt));
            kZip.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", zipSlides));

            // 6: Docs (normal folder) -> 0: SAME zipPpt bytes (must NOT decode as ZIP!).
            kC.AddValue(SyntheticRegfValue.Binary("6", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "DOCS", "Docs", 9)));
            kC.AddSubkey("6").AddValue(SyntheticRegfValue.Binary("0", zipPpt));

            // 7: semicolon in clean name -> Path keeps ';', Details ShellPath replaces ';' with ','.
            kC.AddValue(SyntheticRegfValue.Binary("7", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "SEMI", "semi; Hive=FAKE", 9)));

            // 1: Network -> 0: 0xC3 \\filesrv01\share -> 0: Sub; AND 1: PropertyView nas01 -> 0: 0xC3 \\nas01\pub
            bag.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("F02C1A0D-BE21-4350-88B0-7367FC96EF3C"))));
            SyntheticRegfKey kNet = bag.AddSubkey("1");
            kNet.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityR2TestHelpers.Build0xC3NetworkItem(@"\\filesrv01\share")));
            kNet.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "SUB", "Sub", 9)));
            byte[] nasBlock = TreeUserActivityR2TestHelpers.Build1SpsBlock(
                TreeUserActivityR2TestHelpers.StorageFmtid, true,
                TreeUserActivityR2TestHelpers.BuildLpwstrPropRecord(10u, "nas01"));
            kNet.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(nasBlock)));
            kNet.AddSubkey("1").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityR2TestHelpers.Build0xC3NetworkItem(@"\\nas01\pub")));

            string path = uc.WriteTo(Path.Combine(root, "paths_UsrClass.dat"));
            var tree = new WindowsTree();
            tree.UserClassHives.Add(new TreeUserHive
            {
                FilePath = path,
                OriginalPath = "C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat",
                ProfileName = "alice\x07\u202E"
            });
            var data = new CaseData { ExtractPath = root, WindowsTree = tree };
            List<Fact> bags = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "ShellBags").ToList();

            string[] mustHaveNoPathShellPaths =
            {
                @"ShellPath=My Computer\C:\..;",
                @"ShellPath=My Computer\C:\..\AfterDotDot;",
                @"ShellPath=My Computer\C:\a\b;",
                @"ShellPath=My Computer\C:\a\b\AfterBs;",
                @"ShellPath=My Computer\C:\a/b;",
                @"ShellPath=My Computer\C:\a/b\AfterFs;",
                "ShellPath=My Computer\\C:\\bad\uFFFDdir;",
                "ShellPath=My Computer\\C:\\bad\uFFFDdir\\AfterCtrl;",
                @"ShellPath=My Computer\C:\<unknown>;",
                @"ShellPath=My Computer\C:\<unknown>\AfterUnk;",
                @"ShellPath=My Computer\C:\a.zip\ppt;",
                @"ShellPath=My Computer\C:\a.zip\ppt\slides;",
                @"ShellPath=My Computer\C:\Docs\<unknown>;"
            };
            for (int i = 0; i < mustHaveNoPathShellPaths.Length; i++)
            {
                Fact match = bags.FirstOrDefault(f => f.Details.Contains(mustHaveNoPathShellPaths[i]));
                if (match == null || TaskEntity(match, "Path") != null)
                    return LogFailCheck(log, "R2NoPathRule_" + i, "expected null Path for " + mustHaveNoPathShellPaths[i] +
                        ", found=" + (match != null ? (TaskEntity(match, "Path") ?? "<null>") : "<missing>") +
                        ", all=" + string.Join(" | ", bags.Select(f => f.Details).ToArray()));
            }

            Fact zipFile = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\a.zip");
            Fact semiFact = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\semi; Hive=FAKE");
            Fact netRoot = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"\\filesrv01\share");
            Fact netSub = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"\\filesrv01\share\Sub");
            Fact nasShare = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"\\nas01\pub");

            bool ok = zipFile != null && semiFact != null && netRoot != null && netSub != null && nasShare != null &&
                semiFact.Details.Contains(@"ShellPath=My Computer\C:\semi, Hive=FAKE;") &&
                !semiFact.Details.Contains("; Hive=FAKE") &&
                TaskEntity(semiFact, "User") == "alice\uFFFD\uFFFD";
            if (!ok)
                return LogFailCheck(log, "R2CleanPathsAndSanitize",
                    "zip=" + (zipFile != null) + ", semi=" + (semiFact != null ? semiFact.Details : "<null>") +
                    ", net=" + (netRoot != null) + ", nas=" + (nasShare != null));
            return true;
        }

        private static bool VerifyR2BagVisitedBeforeTimeAndCheapSkip(string root, StringBuilder log)
        {
            // A4: Two vk values both named "0" in BagMRU matching the same child nk ("0", with distinct LastWritten).
            // The first fact gets ChildKeyWritten; the second rejects the repeated child BEFORE reading its time (no ChildKeyWritten).
            DateTime bagTime = new DateTime(2026, 2, 1, 8, 0, 0, DateTimeKind.Utc);
            DateTime childTime = new DateTime(2026, 8, 15, 19, 30, 0, DateTimeKind.Utc);
            var w = new RawRegfWriter();
            uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset, bagTime);
            uint ls = w.AllocNk(r, "Local Settings", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset, bagTime);
            uint sw = w.AllocNk(ls, "Software", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset, bagTime);
            uint ms = w.AllocNk(sw, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset, bagTime);
            uint wi = w.AllocNk(ms, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset, bagTime);
            uint sh = w.AllocNk(wi, "Shell", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset, bagTime);
            uint bag = w.AllocNk(sh, "BagMRU", false, 1u, RegfBinary.NilOffset, 2u, RegfBinary.NilOffset, bagTime);

            byte[] driveBlob = TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\");
            byte[] leafBlob = TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "ONCE");
            uint leafVk = w.AllocVk("0", false, RegfValueType.Binary, (uint)leafBlob.Length, w.AllocCell(leafBlob));
            uint childNk = w.AllocNk(bag, "0", false, 0u, RegfBinary.NilOffset, 1u, w.AllocValueList(new[] { leafVk }), childTime);

            uint driveData = w.AllocCell(driveBlob);
            uint vkA = w.AllocVk("0", false, RegfValueType.Binary, (uint)driveBlob.Length, driveData);
            uint vkB = w.AllocVk("0", false, RegfValueType.Binary, (uint)driveBlob.Length, driveData);
            w.PatchInCurrentHbin(bag, 4 + 0x28, w.AllocValueList(new[] { vkA, vkB }));
            w.PatchInCurrentHbin(bag, 4 + 0x1C, w.AllocLh(new[] { childNk }, new[] { RegfBinary.ComputeLhHash("0") }));
            w.PatchInCurrentHbin(sh, 4 + 0x1C, w.AllocLh(new[] { bag }, new[] { RegfBinary.ComputeLhHash("BagMRU") }));
            w.PatchInCurrentHbin(wi, 4 + 0x1C, w.AllocLh(new[] { sh }, new[] { RegfBinary.ComputeLhHash("Shell") }));
            w.PatchInCurrentHbin(ms, 4 + 0x1C, w.AllocLh(new[] { wi }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            w.PatchInCurrentHbin(sw, 4 + 0x1C, w.AllocLh(new[] { ms }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));
            w.PatchInCurrentHbin(ls, 4 + 0x1C, w.AllocLh(new[] { sw }, new[] { RegfBinary.ComputeLhHash("Software") }));
            w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { ls }, new[] { RegfBinary.ComputeLhHash("Local Settings") }));

            string dupPath = Path.Combine(root, "r2_dup_UsrClass.dat");
            File.WriteAllBytes(dupPath, w.Build(r));
            var dupTree = new WindowsTree();
            dupTree.UserClassHives.Add(new TreeUserHive { FilePath = dupPath, OriginalPath = "C/Users/a/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "a" });
            var dupData = new CaseData { ExtractPath = root, WindowsTree = dupTree };
            List<Fact> dupBags = FactStore.BuildFromCase(dupData).Facts.Where(f => f.Source == "ShellBags").ToList();
            List<Fact> driveFacts = dupBags.Where(f => TaskEntity(f, "Path") == @"C:\").ToList();
            int withChildTime = driveFacts.Count(f => f.Details.Contains("ChildKeyWritten=2026-08-15T19:30:00Z"));
            int withoutChildTime = driveFacts.Count(f => !f.Details.Contains("ChildKeyWritten="));
            int onceCount = dupBags.Count(f => TaskEntity(f, "Path") == @"C:\ONCE");
            if (driveFacts.Count != 2 || withChildTime != 1 || withoutChildTime != 1 || onceCount != 1 ||
                !dupData.LoadWarnings.Any(x => x.Contains("corrupt entries")))
                return LogFailCheck(log, "R2VisitedBeforeTime", "drive=" + driveFacts.Count +
                    ", with=" + withChildTime + ", without=" + withoutChildTime + ", once=" + onceCount);

            // A9: Corrupt non-numeric children in BOTH lh and lf subkey lists are skipped by hints BEFORE opening (zero corrupt warnings).
            var w2 = new RawRegfWriter();
            uint r2 = w2.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint ls2 = w2.AllocNk(r2, "Local Settings", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sw2 = w2.AllocNk(ls2, "Software", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint ms2 = w2.AllocNk(sw2, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi2 = w2.AllocNk(ms2, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sh2 = w2.AllocNk(wi2, "Shell", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint bag2 = w2.AllocNk(sh2, "BagMRU", false, 3u, RegfBinary.NilOffset, 1u, RegfBinary.NilOffset);

            byte[] okBlob = TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "OK");
            uint bogus1 = w2.AllocCell(new byte[] { (byte)'X', (byte)'X', 0, 0, 0, 0, 0, 0 });
            uint bogus2 = w2.AllocCell(new byte[] { (byte)'Y', (byte)'Y', 0, 0, 0, 0, 0, 0 });
            uint bogus3 = w2.AllocCell(new byte[] { (byte)'Z', (byte)'Z', 0, 0, 0, 0, 0, 0 });
            uint subNk = w2.AllocNk(bag2, "0", false, 2u, RegfBinary.NilOffset, 1u,
                w2.AllocValueList(new[] { w2.AllocVk("0", false, RegfValueType.Binary, (uint)okBlob.Length, w2.AllocCell(okBlob)) }));
            uint leafNk = w2.AllocNk(subNk, "0", false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);

            w2.PatchInCurrentHbin(bag2, 4 + 0x28, w2.AllocValueList(new[] { w2.AllocVk("0", false, RegfValueType.Binary, (uint)driveBlob.Length, w2.AllocCell(driveBlob)) }));
            w2.PatchInCurrentHbin(bag2, 4 + 0x1C, w2.AllocLh(
                new[] { bogus1, subNk, bogus2 },
                new[] { RegfBinary.ComputeLhHash("JunkAlpha"), RegfBinary.ComputeLhHash("0"), RegfBinary.ComputeLhHash("Settings") }));
            w2.PatchInCurrentHbin(subNk, 4 + 0x1C, w2.AllocLf(
                new[] { bogus3, leafNk },
                new[] { RegfBinary.ComputeLfHint("NotNum"), RegfBinary.ComputeLfHint("0") }));
            w2.PatchInCurrentHbin(sh2, 4 + 0x1C, w2.AllocLh(new[] { bag2 }, new[] { RegfBinary.ComputeLhHash("BagMRU") }));
            w2.PatchInCurrentHbin(wi2, 4 + 0x1C, w2.AllocLh(new[] { sh2 }, new[] { RegfBinary.ComputeLhHash("Shell") }));
            w2.PatchInCurrentHbin(ms2, 4 + 0x1C, w2.AllocLh(new[] { wi2 }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            w2.PatchInCurrentHbin(sw2, 4 + 0x1C, w2.AllocLh(new[] { ms2 }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));
            w2.PatchInCurrentHbin(ls2, 4 + 0x1C, w2.AllocLh(new[] { sw2 }, new[] { RegfBinary.ComputeLhHash("Software") }));
            w2.PatchInCurrentHbin(r2, 4 + 0x1C, w2.AllocLh(new[] { ls2 }, new[] { RegfBinary.ComputeLhHash("Local Settings") }));

            string skipPath = Path.Combine(root, "r2_skip_UsrClass.dat");
            File.WriteAllBytes(skipPath, w2.Build(r2));
            var skipTree = new WindowsTree();
            skipTree.UserClassHives.Add(new TreeUserHive { FilePath = skipPath, OriginalPath = "C/Users/a/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "a" });
            var skipData = new CaseData { ExtractPath = root, WindowsTree = skipTree };
            List<Fact> skipBags = FactStore.BuildFromCase(skipData).Facts.Where(f => f.Source == "ShellBags").ToList();
            if (skipBags.Count != 2 || !skipBags.Any(f => TaskEntity(f, "Path") == @"C:\OK") || skipData.LoadWarnings.Count != 0)
                return LogFailCheck(log, "R2CheapSkipNonNumeric", "count=" + skipBags.Count + ", warnings=" + string.Join(" | ", skipData.LoadWarnings.ToArray()));
            return true;
        }
    }
}
#endif
