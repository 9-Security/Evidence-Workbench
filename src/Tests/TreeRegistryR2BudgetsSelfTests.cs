#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeRegistry_R2_BudgetsOrderAndCuts(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR2Budget_");
            try
            {
                return VerifyUserHalfFactBudgetAndOrder(root, log) &&
                    VerifyUserHalfTextBudgetAndOrder(root, log) &&
                    VerifyTreeCutsAndLiveUnchanged(root, log) &&
                    VerifySeparatedWarningWording(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyUserHalfFactBudgetAndOrder(string root, StringBuilder log)
        {
            var sysB = new SyntheticRegfBuilder();
            sysB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            SyntheticRegfKey svcs = sysB.Root.EnsurePath(@"ControlSet001\Services");
            for (int i = 0; i < 5; i++)
                svcs.AddSubkey("Svc" + i).AddValue(SyntheticRegfValue.Dword("Type", 0x10u)).AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\s" + i + ".exe"));

            var swB = new SyntheticRegfBuilder();
            SyntheticRegfKey swRun = swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run");
            for (int i = 0; i < 5; i++)
                swRun.AddValue(SyntheticRegfValue.Sz("Sw" + i, @"C:\Tools\sw" + i + ".exe"));

            // User hive 0 has 10,100 distinct Run values (exceeds user half-limit of 10,000); user hive 1 must not be read.
            var wU0 = new RawRegfWriter();
            uint r = wU0.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint s = wU0.AllocNk(r, "Software", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint m = wU0.AllocNk(s, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi = wU0.AllocNk(m, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cv = wU0.AllocNk(wi, "CurrentVersion", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            byte[] valBytes = Encoding.Unicode.GetBytes(@"C:\Tools\u.exe" + "\0");
            uint sharedData = wU0.AllocCell(valBytes);
            var vks = new uint[10100];
            for (int i = 0; i < vks.Length; i++)
                vks[i] = wU0.AllocVk("U" + i, false, RegfValueType.Sz, (uint)valBytes.Length, sharedData);
            uint run = wU0.AllocNk(cv, "Run", false, 0u, RegfBinary.NilOffset, (uint)vks.Length, wU0.AllocValueList(vks));
            wU0.PatchInCurrentHbin(cv, 4 + 0x1C, wU0.AllocLh(new[] { run }, new[] { RegfBinary.ComputeLhHash("Run") }));
            wU0.PatchInCurrentHbin(wi, 4 + 0x1C, wU0.AllocLh(new[] { cv }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            wU0.PatchInCurrentHbin(m, 4 + 0x1C, wU0.AllocLh(new[] { wi }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            wU0.PatchInCurrentHbin(s, 4 + 0x1C, wU0.AllocLh(new[] { m }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));
            wU0.PatchInCurrentHbin(r, 4 + 0x1C, wU0.AllocLh(new[] { s }, new[] { RegfBinary.ComputeLhHash("Software") }));
            string u0Path = Path.Combine(root, "u0_NTUSER.DAT");
            File.WriteAllBytes(u0Path, wU0.Build(r));

            // User hive 1 is corrupt bytes; because budget is exhausted before it, it must NOT be opened.
            string u1Path = Path.Combine(root, "u1_NTUSER.DAT");
            File.WriteAllBytes(u1Path, new byte[] { 1, 2, 3, 4 });

            var tree = new WindowsTree
            {
                SystemHivePath = sysB.WriteTo(Path.Combine(root, "fact_SYSTEM")),
                SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                SoftwareHivePath = swB.WriteTo(Path.Combine(root, "fact_SOFTWARE")),
                SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
            };
            tree.UserHives.Add(new TreeUserHive { FilePath = u0Path, OriginalPath = "C/Users/u0/NTUSER.DAT", ProfileName = "u0" });
            tree.UserHives.Add(new TreeUserHive { FilePath = u1Path, OriginalPath = "C/Users/u1/NTUSER.DAT", ProfileName = "u1" });

            var data = new CaseData { ExtractPath = root, WindowsTree = tree };
            FactStore store = FactStore.BuildFromCase(data);
            int svcCount = store.Facts.Count(f => f.Source == "Service");
            int userArCount = store.Facts.Count(f => f.Source == "Autorun" && TaskEntity(f, "User") != null);
            int swArCount = store.Facts.Count(f => f.Source == "Autorun" && TaskEntity(f, "User") == null);
            string warn = data.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            bool ok = svcCount == 5 && swArCount == 5 && userArCount == 10000 &&
                warn.Contains("fact limit") && warn.Contains("hives not read 1") &&
                !warn.Contains("corrupt hive") && !warn.Contains(". Examples:");
            if (!ok)
                return LogFailCheck(log, "VerifyUserHalfFactBudgetAndOrder",
                    "svc=" + svcCount + ", sw=" + swArCount + ", user=" + userArCount + ", warn=" + warn);
            return true;
        }

        private static bool VerifyUserHalfTextBudgetAndOrder(string root, StringBuilder log)
        {
            var sysB = new SyntheticRegfBuilder();
            sysB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            for (int i = 0; i < 4; i++)
                sysB.Root.EnsurePath(@"ControlSet001\Services\SysT" + i)
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\st" + i + ".exe"));

            var swB = new SyntheticRegfBuilder();
            swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("SwT", @"C:\Tools\swt.exe"));

            // User hive 0 has 600 values of 9,000 chars split across Run (300) and RunOnce (300)
            // so neither key hits the 8 MiB per-key data limit (~5.4 MiB/key), while together they exceed the 8 MiB user text budget.
            var wU = new RawRegfWriter();
            uint r = wU.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint s = wU.AllocNk(r, "Software", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint m = wU.AllocNk(s, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi = wU.AllocNk(m, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cv = wU.AllocNk(wi, "CurrentVersion", false, 2u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            byte[] bigValBytes = Encoding.Unicode.GetBytes(@"C:\Tools\" + new string('Z', 9000) + ".exe\0");
            int seg0Len = RegfValueReader.BigDataSegmentMaxBytes;
            var seg0 = new byte[seg0Len];
            var seg1 = new byte[bigValBytes.Length - seg0Len];
            Buffer.BlockCopy(bigValBytes, 0, seg0, 0, seg0Len);
            Buffer.BlockCopy(bigValBytes, seg0Len, seg1, 0, seg1.Length);
            uint db = wU.AllocDb(2, wU.AllocValueList(new[] { wU.AllocCell(seg0), wU.AllocCell(seg1) }));
            var runVks = new uint[300];
            var onceVks = new uint[300];
            for (int i = 0; i < 300; i++)
            {
                runVks[i] = wU.AllocVk("R" + i, false, RegfValueType.Sz, (uint)bigValBytes.Length, db);
                onceVks[i] = wU.AllocVk("O" + i, false, RegfValueType.Sz, (uint)bigValBytes.Length, db);
            }
            uint run = wU.AllocNk(cv, "Run", false, 0u, RegfBinary.NilOffset, 300u, wU.AllocValueList(runVks));
            uint once = wU.AllocNk(cv, "RunOnce", false, 0u, RegfBinary.NilOffset, 300u, wU.AllocValueList(onceVks));
            wU.PatchInCurrentHbin(cv, 4 + 0x1C, wU.AllocLh(new[] { run, once }, new[] { RegfBinary.ComputeLhHash("Run"), RegfBinary.ComputeLhHash("RunOnce") }));
            wU.PatchInCurrentHbin(wi, 4 + 0x1C, wU.AllocLh(new[] { cv }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            wU.PatchInCurrentHbin(m, 4 + 0x1C, wU.AllocLh(new[] { wi }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            wU.PatchInCurrentHbin(s, 4 + 0x1C, wU.AllocLh(new[] { m }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));
            wU.PatchInCurrentHbin(r, 4 + 0x1C, wU.AllocLh(new[] { s }, new[] { RegfBinary.ComputeLhHash("Software") }));
            string ut0 = Path.Combine(root, "ut0_NTUSER.DAT");
            File.WriteAllBytes(ut0, wU.Build(r));
            string ut1 = Path.Combine(root, "ut1_NTUSER.DAT");
            File.WriteAllBytes(ut1, new byte[] { 9, 9, 9, 9 });

            var tree = new WindowsTree
            {
                SystemHivePath = sysB.WriteTo(Path.Combine(root, "txt_SYSTEM")),
                SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                SoftwareHivePath = swB.WriteTo(Path.Combine(root, "txt_SOFTWARE")),
                SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
            };
            tree.UserHives.Add(new TreeUserHive { FilePath = ut0, OriginalPath = "C/Users/ut0/NTUSER.DAT", ProfileName = "ut0" });
            tree.UserHives.Add(new TreeUserHive { FilePath = ut1, OriginalPath = "C/Users/ut1/NTUSER.DAT", ProfileName = "ut1" });

            var data = new CaseData { ExtractPath = root, WindowsTree = tree };
            FactStore store = FactStore.BuildFromCase(data);
            int svcCount = store.Facts.Count(f => f.Source == "Service");
            int swArCount = store.Facts.Count(f => f.Source == "Autorun" && TaskEntity(f, "User") == null);
            int userArCount = store.Facts.Count(f => f.Source == "Autorun" && TaskEntity(f, "User") != null);
            string warn = data.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            bool ok = svcCount == 4 && swArCount == 1 && userArCount > 300 && userArCount < 600 &&
                warn.Contains("text budget") && warn.Contains("hives not read 1") && !warn.Contains("corrupt hive");
            if (!ok)
                return LogFailCheck(log, "VerifyUserHalfTextBudgetAndOrder",
                    "svc=" + svcCount + ", sw=" + swArCount + ", user=" + userArCount + ", warn=" + warn);
            return true;
        }

        private static bool VerifyTreeCutsAndLiveUnchanged(string root, StringBuilder log)
        {
            string longName = "LongName_" + new string('N', 1500);
            string longValue = @"C:\Tools\" + new string('A', 9000) + ".exe";

            var swB = new SyntheticRegfBuilder();
            swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz(longName, longValue));
            string swPath = swB.WriteTo(Path.Combine(root, "cut_SOFTWARE"));

            var data = new CaseData
            {
                ExtractPath = root,
                WindowsTree = new WindowsTree { SoftwareHivePath = swPath, SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE" }
            };
            Fact treeFact = FactStore.BuildFromCase(data).Facts.Single(f => f.Source == "Autorun");
            string treePath = TaskEntity(treeFact, "Path") ?? "";
            string treeRegKey = TaskEntity(treeFact, "RegistryKey") ?? "";
            bool treeCutOk = treePath.Length == 8192 && treePath.EndsWith("...", StringComparison.Ordinal) &&
                treeRegKey.Length == 1024 &&
                treeFact.ParserNote != null &&
                treeFact.ParserNote.Contains(TreeRegistryFacts.ValueTextCutParserNote) &&
                treeFact.ParserNote.Contains(TreeRegistryFacts.KeyTimeParserNote);
            if (!treeCutOk)
                return LogFailCheck(log, "VerifyTreeCutsAndLiveUnchanged",
                    "treePath.Len=" + treePath.Length + ", treeRegKey.Len=" + treeRegKey.Length + ", note=" + (treeFact.ParserNote ?? ""));

            string liveCsv = Path.Combine(root, ArtifactNames.AutorunsRegistryCsv);
            File.WriteAllText(liveCsv,
                "Hive,Path,Name,Value\r\n" +
                string.Join(",", new[] { "HKEY_LOCAL_MACHINE", @"Software\Microsoft\Windows\CurrentVersion\Run", CsvUtils.EscapeField(longName), CsvUtils.EscapeField(longValue) }) + "\r\n",
                new UTF8Encoding(false));
            Fact liveFact = AutorunNormalizer.ToFacts(liveCsv).Single();
            string livePath = TaskEntity(liveFact, "Path") ?? "";
            string liveRegKey = TaskEntity(liveFact, "RegistryKey") ?? "";
            if (!(livePath == longValue && liveRegKey.Length > 1500 && liveFact.ParserNote == null))
                return LogFailCheck(log, "VerifyTreeCutsAndLiveUnchanged",
                    "livePath.Len=" + livePath.Length + ", liveRegKey.Len=" + liveRegKey.Length);
            return true;
        }

        private static bool VerifySeparatedWarningWording(string root, StringBuilder log)
        {
            string corruptSw = Path.Combine(root, "bad_SOFTWARE");
            File.WriteAllBytes(corruptSw, new byte[] { (byte)'B', (byte)'A', (byte)'D', (byte)'!' });

            var sysB = new SyntheticRegfBuilder();
            SyntheticRegfKey svcs = sysB.Root.EnsurePath(@"ControlSet001\Services");
            svcs.AddSubkey("ValidSvc").AddValue(SyntheticRegfValue.Dword("Type", 0x10u)).AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\ok.exe"));
            byte[] sysBytes = sysB.Build();
            SyntheticRegfBuilder.WriteUInt32LE(sysBytes, 4096 + (int)svcs.WrittenOffset + 4 + 0x14, 3u);
            string sysPath = Path.Combine(root, "warn_SYSTEM");
            File.WriteAllBytes(sysPath, sysBytes);

            var data = new CaseData
            {
                ExtractPath = root,
                WindowsTree = new WindowsTree
                {
                    SystemHivePath = sysPath,
                    SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                    SoftwareHivePath = corruptSw,
                    SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                }
            };
            FactStore.BuildFromCase(data);
            string warn = data.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            bool ok = warn.Contains("corrupt hive 1") &&
                warn.Contains("missing control set 1 hive") &&
                warn.Contains("corrupt entries 1 in 1 hive") &&
                warn.EndsWith(".", StringComparison.Ordinal) &&
                !warn.Contains(". Examples:");
            if (!ok)
                return LogFailCheck(log, "VerifySeparatedWarningWording", "warn=" + warn);
            return true;
        }
    }
}
#endif
