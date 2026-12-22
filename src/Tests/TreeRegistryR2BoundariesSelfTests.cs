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
        private static bool TreeRegistry_R2_CellBoundariesAndCorruption(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR2Bound_");
            try
            {
                return VerifyFabricatedInteriorCell(root, log) &&
                    VerifyHbinBoundaryCrossingAndIsolation(root, log) &&
                    VerifyParentMismatchDeclaredCountAndOddUtf16Names(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyFabricatedInteriorCell(string root, StringBuilder log)
        {
            var w = new RawRegfWriter();
            uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint ms = w.AllocNk(r, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint win = w.AllocNk(ms, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cv = w.AllocNk(win, "CurrentVersion", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);

            // Fabricate a valid-looking vk cell INSIDE a data cell payload at an 8-aligned interior offset.
            byte[] fakeData = Encoding.Unicode.GetBytes(@"C:\Evil\fabricated.exe" + "\0");
            uint fakeDataCell = w.AllocCell(fakeData);
            var container = new byte[64];
            SyntheticRegfBuilder.WriteUInt32LE(container, 4, unchecked((uint)(-32)));
            container[8] = (byte)'v'; container[9] = (byte)'k';
            SyntheticRegfBuilder.WriteUInt16LE(container, 10, 4);
            SyntheticRegfBuilder.WriteUInt32LE(container, 12, (uint)fakeData.Length);
            SyntheticRegfBuilder.WriteUInt32LE(container, 16, fakeDataCell);
            SyntheticRegfBuilder.WriteUInt32LE(container, 20, (uint)RegfValueType.Sz);
            SyntheticRegfBuilder.WriteUInt16LE(container, 24, 0x0001);
            container[28] = (byte)'F'; container[29] = (byte)'a'; container[30] = (byte)'k'; container[31] = (byte)'e';
            uint containerCell = w.AllocCell(container);
            uint fabricatedVkOffset = containerCell + 8u;

            uint realVk = w.AllocSzVk("RealVal", @"C:\Tools\real.exe");
            uint run = w.AllocNk(cv, "Run", false, 0u, RegfBinary.NilOffset, 2u, w.AllocValueList(new[] { fabricatedVkOffset, realVk }));
            w.PatchInCurrentHbin(cv, 4 + 0x1C, w.AllocLh(new[] { run }, new[] { RegfBinary.ComputeLhHash("Run") }));
            w.PatchInCurrentHbin(win, 4 + 0x1C, w.AllocLh(new[] { cv }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            w.PatchInCurrentHbin(ms, 4 + 0x1C, w.AllocLh(new[] { win }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { ms }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));

            string p = Path.Combine(root, "fabricated_SOFTWARE");
            File.WriteAllBytes(p, w.Build(r));
            var data = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree { SoftwareHivePath = p, SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE" } };
            List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "Autorun").ToList();
            bool ok = facts.Count == 1 &&
                TaskEntity(facts[0], "Path") == @"C:\Tools\real.exe" &&
                data.LoadWarnings.Any(x => x.Contains("corrupt entries 1 in 1 hive"));
            if (!ok)
                return LogFailCheck(log, "VerifyFabricatedInteriorCell",
                    "facts=" + facts.Count + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyHbinBoundaryCrossingAndIsolation(string root, StringBuilder log)
        {
            // 3 hbins: hbin 0 (valid Run -> Good0), hbin 1 (cell crossing boundary -> rejected), hbin 2 (valid Policies -> Good2).
            var w = new RawRegfWriter();
            uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint ms = w.AllocNk(r, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint win = w.AllocNk(ms, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cv = w.AllocNk(win, "CurrentVersion", false, 3u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint pol = w.AllocNk(cv, "Policies", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint exp = w.AllocNk(pol, "Explorer", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);

            uint runValList = w.AllocValueList(new[] { w.AllocSzVk("Good0", @"C:\Tools\good0.exe") });
            uint onceValList = w.AllocValueList(new[] { 0u });
            uint polValList = w.AllocValueList(new[] { 0u });

            uint runNk = w.AllocNk(cv, "Run", false, 0u, RegfBinary.NilOffset, 1u, runValList);
            uint onceNk = w.AllocNk(cv, "RunOnce", false, 0u, RegfBinary.NilOffset, 1u, onceValList);
            uint polRunNk = w.AllocNk(exp, "Run", false, 0u, RegfBinary.NilOffset, 1u, polValList);

            w.PatchInCurrentHbin(exp, 4 + 0x1C, w.AllocLh(new[] { polRunNk }, new[] { RegfBinary.ComputeLhHash("Run") }));
            w.PatchInCurrentHbin(pol, 4 + 0x1C, w.AllocLh(new[] { exp }, new[] { RegfBinary.ComputeLhHash("Explorer") }));
            w.PatchInCurrentHbin(cv, 4 + 0x1C, w.AllocLh(
                new[] { runNk, onceNk, pol },
                new[] { RegfBinary.ComputeLhHash("Run"), RegfBinary.ComputeLhHash("RunOnce"), RegfBinary.ComputeLhHash("Policies") }));
            w.PatchInCurrentHbin(win, 4 + 0x1C, w.AllocLh(new[] { cv }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            w.PatchInCurrentHbin(ms, 4 + 0x1C, w.AllocLh(new[] { win }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { ms }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));

            w.BeginHbin();
            uint hbin1Vk = w.AllocSzVk("BadCross", @"C:\Evil\cross.exe");
            uint crossingCell = w.AllocCell(new byte[16]);

            w.BeginHbin();
            uint hbin2Vk = w.AllocSzVk("Good2", @"C:\Tools\good2.exe");

            byte[] bytes = w.Build(r);
            SyntheticRegfBuilder.WriteUInt32LE(bytes, 4096 + (int)onceValList + 4, hbin1Vk);
            SyntheticRegfBuilder.WriteUInt32LE(bytes, 4096 + (int)polValList + 4, hbin2Vk);
            SyntheticRegfBuilder.WriteUInt32LE(bytes, 4096 + (int)crossingCell, unchecked((uint)(-8192)));

            string p = Path.Combine(root, "cross_hbin_SOFTWARE");
            File.WriteAllBytes(p, bytes);
            var data = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree { SoftwareHivePath = p, SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE" } };
            List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "Autorun").ToList();
            bool ok = facts.Count == 2 &&
                facts.Any(f => TaskEntity(f, "Path") == @"C:\Tools\good0.exe") &&
                facts.Any(f => TaskEntity(f, "Path") == @"C:\Tools\good2.exe") &&
                !facts.Any(f => TaskEntity(f, "Path") == @"C:\Evil\cross.exe") &&
                data.LoadWarnings.Any(x => x.Contains("corrupt entries"));
            if (!ok)
                return LogFailCheck(log, "VerifyHbinBoundaryCrossingAndIsolation",
                    "facts=" + facts.Count + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyParentMismatchDeclaredCountAndOddUtf16Names(string root, StringBuilder log)
        {
            var w1 = new RawRegfWriter();
            uint r = w1.AllocNk(RegfBinary.NilOffset, "ROOT", false, 2u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sel = w1.AllocNk(r, "Select", false, 0u, RegfBinary.NilOffset, 1u, w1.AllocValueList(new[] { w1.AllocDwordVk("Current", 1u) }));
            uint cs = w1.AllocNk(r, "ControlSet001", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint svcs = w1.AllocNk(cs, "Services", false, 3u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint good1 = w1.AllocNk(svcs, "Good1", false, 0u, RegfBinary.NilOffset, 2u,
                w1.AllocValueList(new[] { w1.AllocDwordVk("Type", 0x10u), w1.AllocSzVk("ImagePath", @"C:\Tools\g1.exe") }));
            uint wrongParent = w1.AllocNk(r, "WrongParent", false, 0u, RegfBinary.NilOffset, 2u,
                w1.AllocValueList(new[] { w1.AllocDwordVk("Type", 0x10u), w1.AllocSzVk("ImagePath", @"C:\Evil\wp.exe") }));
            uint oddKey = w1.AllocNkRawName(svcs, new byte[] { (byte)'A', 0, (byte)'B' }, false, 0u, RegfBinary.NilOffset, 2u,
                w1.AllocValueList(new[] { w1.AllocDwordVk("Type", 0x10u), w1.AllocSzVk("ImagePath", @"C:\Evil\odd.exe") }));
            uint extraSvc = w1.AllocNk(svcs, "ExtraSvc", false, 0u, RegfBinary.NilOffset, 2u,
                w1.AllocValueList(new[] { w1.AllocDwordVk("Type", 0x10u), w1.AllocSzVk("ImagePath", @"C:\Evil\extra.exe") }));
            w1.PatchInCurrentHbin(svcs, 4 + 0x1C, w1.AllocLh(
                new[] { good1, wrongParent, oddKey, extraSvc },
                new[] { RegfBinary.ComputeLhHash("Good1"), RegfBinary.ComputeLhHash("WrongParent"), 1u, RegfBinary.ComputeLhHash("ExtraSvc") }));
            w1.PatchInCurrentHbin(cs, 4 + 0x1C, w1.AllocLh(new[] { svcs }, new[] { RegfBinary.ComputeLhHash("Services") }));
            w1.PatchInCurrentHbin(r, 4 + 0x1C, w1.AllocLh(new[] { sel, cs }, new[] { RegfBinary.ComputeLhHash("Select"), RegfBinary.ComputeLhHash("ControlSet001") }));

            string p1 = Path.Combine(root, "mismatch_SYSTEM");
            File.WriteAllBytes(p1, w1.Build(r));
            var d1 = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree { SystemHivePath = p1, SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM" } };
            List<Fact> svcs1 = FactStore.BuildFromCase(d1).Facts.Where(f => f.Source == "Service").ToList();
            if (svcs1.Count != 1 || TaskEntity(svcs1[0], "ServiceName") != "Good1" ||
                !d1.LoadWarnings.Any(x => x.Contains("corrupt entries 3 in 1 hive")))
                return LogFailCheck(log, "VerifyParentMismatchDeclaredCountAndOddUtf16Names",
                    "case1 svcs=" + svcs1.Count + ", warnings=" + string.Join(" | ", d1.LoadWarnings.ToArray()));

            // Declared subkey count > flattened list count (5 vs 1).
            var wOver = new SyntheticRegfBuilder();
            wOver.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            SyntheticRegfKey overSvcs = wOver.Root.EnsurePath(@"ControlSet001\Services");
            overSvcs.AddSubkey("OnlyOne").AddValue(SyntheticRegfValue.Dword("Type", 0x10u)).AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\one.exe"));
            byte[] overBytes = wOver.Build();
            SyntheticRegfBuilder.WriteUInt32LE(overBytes, 4096 + (int)overSvcs.WrittenOffset + 4 + 0x14, 5u);
            string pOver = Path.Combine(root, "overdecl_SYSTEM");
            File.WriteAllBytes(pOver, overBytes);
            var dOver = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree { SystemHivePath = pOver, SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM" } };
            List<Fact> overFacts = FactStore.BuildFromCase(dOver).Facts.Where(f => f.Source == "Service").ToList();
            if (overFacts.Count != 1 || !dOver.LoadWarnings.Any(x => x.Contains("corrupt entries 1 in 1 hive")))
                return LogFailCheck(log, "VerifyParentMismatchDeclaredCountAndOddUtf16Names",
                    "case2 overFacts=" + overFacts.Count + ", warnings=" + string.Join(" | ", dOver.LoadWarnings.ToArray()));

            // Odd-length UTF-16 value name, >16383 value name, and odd-length string DATA (still allowed).
            var w2 = new RawRegfWriter();
            uint r2 = w2.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint m2 = w2.AllocNk(r2, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi2 = w2.AllocNk(m2, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cv2 = w2.AllocNk(wi2, "CurrentVersion", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);

            uint goodData = w2.AllocCell(Encoding.Unicode.GetBytes(@"C:\Tools\v.exe" + "\0"));
            uint oddValName = w2.AllocVkRawName(new byte[] { (byte)'V', 0, (byte)'X' }, false, RegfValueType.Sz, 30u, goodData);
            var longNameBytes = new byte[16384];
            for (int i = 0; i < longNameBytes.Length; i++) longNameBytes[i] = (byte)'L';
            uint tooLongValName = w2.AllocVkRawName(longNameBytes, true, RegfValueType.Sz, 30u, goodData);
            uint oddDataCell = w2.AllocCell(new byte[] { (byte)'O', 0, (byte)'K', 0, (byte)'.', 0, (byte)'e', 0, (byte)'x', 0, (byte)'e', 0, 0xFF });
            uint oddDataVk = w2.AllocVk("OddDataOk", false, RegfValueType.Sz, 13u, oddDataCell);

            uint run2 = w2.AllocNk(cv2, "Run", false, 0u, RegfBinary.NilOffset, 3u, w2.AllocValueList(new[] { oddValName, tooLongValName, oddDataVk }));
            w2.PatchInCurrentHbin(cv2, 4 + 0x1C, w2.AllocLh(new[] { run2 }, new[] { RegfBinary.ComputeLhHash("Run") }));
            w2.PatchInCurrentHbin(wi2, 4 + 0x1C, w2.AllocLh(new[] { cv2 }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            w2.PatchInCurrentHbin(m2, 4 + 0x1C, w2.AllocLh(new[] { wi2 }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            w2.PatchInCurrentHbin(r2, 4 + 0x1C, w2.AllocLh(new[] { m2 }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));

            string p2 = Path.Combine(root, "oddval_SOFTWARE");
            File.WriteAllBytes(p2, w2.Build(r2));
            var d2 = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree { SoftwareHivePath = p2, SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE" } };
            List<Fact> ar2 = FactStore.BuildFromCase(d2).Facts.Where(f => f.Source == "Autorun").ToList();
            bool ok = ar2.Count == 1 &&
                TaskEntity(ar2[0], "Path") == "OK.exe" &&
                d2.LoadWarnings.Any(x => x.Contains("corrupt entries 2 in 1 hive"));
            if (!ok)
                return LogFailCheck(log, "VerifyParentMismatchDeclaredCountAndOddUtf16Names",
                    "case3 ar2=" + ar2.Count + ", warnings=" + string.Join(" | ", d2.LoadWarnings.ToArray()));
            return true;
        }

        private static bool TreeRegistry_R2_PerHiveExceptionIsolation()
        {
            string root = CreateTempDir("IRCollectRegfR2Ex_");
            try
            {
                var sysB = new SyntheticRegfBuilder();
                sysB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
                sysB.Root.EnsurePath(@"ControlSet001\Services\SurvivingSvc")
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\survive.exe"));

                var swB = new SyntheticRegfBuilder();
                swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                    .AddValue(SyntheticRegfValue.Sz("FailSw", @"C:\Tools\sw.exe"));

                var u1B = new SyntheticRegfBuilder();
                u1B.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                    .AddValue(SyntheticRegfValue.Sz("FailU1", @"C:\Tools\u1.exe"));

                var u2B = new SyntheticRegfBuilder();
                u2B.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                    .AddValue(SyntheticRegfValue.Sz("SurvivingU2", @"C:\Tools\u2.exe"));

                var tree = new WindowsTree
                {
                    SystemHivePath = sysB.WriteTo(Path.Combine(root, "SYSTEM")),
                    SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                    SoftwareHivePath = swB.WriteTo(Path.Combine(root, "SOFTWARE")),
                    SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                };
                tree.UserHives.Add(new TreeUserHive { FilePath = u1B.WriteTo(Path.Combine(root, "u1_NTUSER.DAT")), OriginalPath = "C/Users/u1/NTUSER.DAT", ProfileName = "u1" });
                tree.UserHives.Add(new TreeUserHive { FilePath = u2B.WriteTo(Path.Combine(root, "u2_NTUSER.DAT")), OriginalPath = "C/Users/u2/NTUSER.DAT", ProfileName = "u2" });

                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                TreeRegistryFacts.OnBeforeLoadHiveForTest = delegate(string origPath)
                {
                    if (origPath.EndsWith("SOFTWARE", StringComparison.OrdinalIgnoreCase))
                        throw new OutOfMemoryException("Simulated OOM in SOFTWARE");
                    if (origPath.IndexOf("/u1/", StringComparison.OrdinalIgnoreCase) >= 0)
                        throw new IOException("Simulated IO error in u1");
                };
                try
                {
                    FactStore store = FactStore.BuildFromCase(data);
                    bool svcOk = store.Facts.Count(f => f.Source == "Service") == 1;
                    bool arOk = store.Facts.Count(f => f.Source == "Autorun") == 1 &&
                        store.Facts.Any(f => f.Source == "Autorun" && TaskEntity(f, "User") == "u2");
                    bool warnOk = data.LoadWarnings.Any(w => w.Contains("unexpected error 2 hives"));
                    return svcOk && arOk && warnOk;
                }
                finally
                {
                    TreeRegistryFacts.OnBeforeLoadHiveForTest = null;
                }
            }
            finally { TryDeleteDir(root); }
        }
    }
}
#endif
