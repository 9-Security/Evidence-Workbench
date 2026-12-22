#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Diagnostics;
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
        private static bool TreeRegistry_R2_AttacksAndWorkBudget(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR2Atk_");
            try
            {
                return VerifyAttackA_DuplicateVkAndDbSegments(root, log) &&
                    VerifyAttackB_DuplicateServiceAnd65kSubkeys(root, log) &&
                    VerifyAttackC_ThousandsOf65535ByteKeyNames(root, log) &&
                    VerifyLhLfHintsAndNodeCacheByteCap(root, log) &&
                    VerifyPerKeyValueDataLimitAndHiveWorkLimit(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyAttackA_DuplicateVkAndDbSegments(string root, StringBuilder log)
        {
            var w = new RawRegfWriter();
            uint rootOff = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint msOff = w.AllocNk(rootOff, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint winOff = w.AllocNk(msOff, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cvOff = w.AllocNk(winOff, "CurrentVersion", false, 2u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);

            // 1 MiB db value whose 65 segments all point to a single 16,344-byte cell.
            var oneSeg = new byte[RegfValueReader.BigDataSegmentMaxBytes];
            byte[] seed = Encoding.Unicode.GetBytes(@"C:\Evil\bomb.exe" + "\0");
            Buffer.BlockCopy(seed, 0, oneSeg, 0, seed.Length);
            uint segCell = w.AllocCell(oneSeg);
            var segOffsets = new uint[65];
            for (int i = 0; i < segOffsets.Length; i++) segOffsets[i] = segCell;
            uint dbCell = w.AllocDb(65, w.AllocValueList(segOffsets));
            uint bombVk = w.AllocVk("BombVal", false, RegfValueType.Sz, 1024u * 1024u, dbCell);

            // 16,384 value list entries all pointing to bombVk.
            var dupVals = new uint[16384];
            for (int i = 0; i < dupVals.Length; i++) dupVals[i] = bombVk;
            uint runOff = w.AllocNk(cvOff, "Run", false, 0u, RegfBinary.NilOffset, 16384u, w.AllocValueList(dupVals));
            uint onceOff = w.AllocNk(cvOff, "RunOnce", false, 0u, RegfBinary.NilOffset, 1u, w.AllocValueList(new[] { w.AllocSzVk("LegitOnce", @"C:\Tools\legit_once.exe") }));

            w.PatchInCurrentHbin(cvOff, 4 + 0x1C, w.AllocLh(new[] { runOff, onceOff }, new[] { RegfBinary.ComputeLhHash("Run"), RegfBinary.ComputeLhHash("RunOnce") }));
            w.PatchInCurrentHbin(winOff, 4 + 0x1C, w.AllocLh(new[] { cvOff }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            w.PatchInCurrentHbin(msOff, 4 + 0x1C, w.AllocLh(new[] { winOff }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            w.PatchInCurrentHbin(rootOff, 4 + 0x1C, w.AllocLh(new[] { msOff }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));

            string swPath = Path.Combine(root, "attackA_SOFTWARE");
            File.WriteAllBytes(swPath, w.Build(rootOff));

            var userB = new SyntheticRegfBuilder();
            userB.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("UserLegit", @"C:\Tools\user_legit.exe"));
            string userPath = userB.WriteTo(Path.Combine(root, "attackA_NTUSER.DAT"));

            var tree = new WindowsTree { SoftwareHivePath = swPath, SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE" };
            tree.UserHives.Add(new TreeUserHive { FilePath = userPath, OriginalPath = "C/Users/alice/NTUSER.DAT", ProfileName = "alice" });
            var data = new CaseData { ExtractPath = root, WindowsTree = tree };

            var sw = Stopwatch.StartNew();
            FactStore store = FactStore.BuildFromCase(data);
            sw.Stop();

            List<Fact> autoruns = store.Facts.Where(f => f.Source == "Autorun").ToList();
            string warn = data.LoadWarnings.FirstOrDefault(x => x.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            bool ok = sw.ElapsedMilliseconds < 5000 &&
                autoruns.Count == 2 &&
                autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\legit_once.exe") &&
                autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\user_legit.exe") &&
                warn.Contains("corrupt entries 16384 in 1 hive");
            if (!ok)
                return LogFailCheck(log, "VerifyAttackA_DuplicateVkAndDbSegments",
                    "ms=" + sw.ElapsedMilliseconds + ", autoruns=" + autoruns.Count + ", warn=" + warn);
            return true;
        }

        private static bool VerifyAttackB_DuplicateServiceAnd65kSubkeys(string root, StringBuilder log)
        {
            var w = new RawRegfWriter();
            uint rootOff = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 2u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint selOff = w.AllocNk(rootOff, "Select", false, 0u, RegfBinary.NilOffset, 1u, w.AllocValueList(new[] { w.AllocDwordVk("Current", 1u) }));
            uint csOff = w.AllocNk(rootOff, "ControlSet001", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint svcsOff = w.AllocNk(csOff, "Services", false, 8192u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);

            // dupSvc has 16,384 values (16,382 junk 1 MiB bogus offsets never read) and 65,536 distinct subkeys (no Parameters).
            uint dupSvcOff = w.AllocNk(svcsOff, "DupSvc", false, 65536u, RegfBinary.NilOffset, 16384u, RegfBinary.NilOffset);
            var valOffsets = new uint[16384];
            valOffsets[0] = w.AllocDwordVk("Type", 0x10u);
            valOffsets[1] = w.AllocSzVk("ImagePath", @"C:\Tools\dup.exe");
            for (int i = 2; i < 16384; i++)
                valOffsets[i] = w.AllocVk("J" + i, false, RegfValueType.Sz, 1024u * 1024u, 0x7FFFFFF8u);
            w.PatchInCurrentHbin(dupSvcOff, 4 + 0x28, w.AllocValueList(valOffsets));

            const int leafCount = 64;
            const int perLeaf = 1024;
            uint paramsHash = RegfBinary.ComputeLhHash("Parameters");
            var leafOffsets = new uint[leafCount];
            var subOffsets = new uint[perLeaf];
            var subHashes = new uint[perLeaf];
            for (int l = 0; l < leafCount; l++)
            {
                for (int j = 0; j < perLeaf; j++)
                {
                    string subName = "S" + (l * perLeaf + j);
                    uint h = RegfBinary.ComputeLhHash(subName);
                    if (h == paramsHash) { subName = "Q" + subName; h = RegfBinary.ComputeLhHash(subName); }
                    subOffsets[j] = w.AllocNk(dupSvcOff, subName, false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                    subHashes[j] = h;
                }
                leafOffsets[l] = w.AllocLh(subOffsets, subHashes);
            }
            w.PatchInCurrentHbin(dupSvcOff, 4 + 0x1C, w.AllocRi(leafOffsets));

            uint goodSvcOff = w.AllocNk(svcsOff, "GoodSvc", false, 0u, RegfBinary.NilOffset, 2u,
                w.AllocValueList(new[] { w.AllocDwordVk("Type", 0x10u), w.AllocSzVk("ImagePath", @"C:\Tools\good.exe") }));

            var svcList = new uint[8192];
            var svcHashes = new uint[8192];
            uint dupHash = RegfBinary.ComputeLhHash("DupSvc");
            for (int i = 0; i < 8191; i++) { svcList[i] = dupSvcOff; svcHashes[i] = dupHash; }
            svcList[8191] = goodSvcOff;
            svcHashes[8191] = RegfBinary.ComputeLhHash("GoodSvc");

            w.PatchInCurrentHbin(svcsOff, 4 + 0x1C, w.AllocLh(svcList, svcHashes));
            w.PatchInCurrentHbin(csOff, 4 + 0x1C, w.AllocLh(new[] { svcsOff }, new[] { RegfBinary.ComputeLhHash("Services") }));
            w.PatchInCurrentHbin(rootOff, 4 + 0x1C, w.AllocLh(new[] { selOff, csOff }, new[] { RegfBinary.ComputeLhHash("Select"), RegfBinary.ComputeLhHash("ControlSet001") }));

            string sysPath = Path.Combine(root, "attackB_SYSTEM");
            File.WriteAllBytes(sysPath, w.Build(rootOff));

            var swB = new SyntheticRegfBuilder();
            swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("SwLegit", @"C:\Tools\sw.exe"));
            string swPath = swB.WriteTo(Path.Combine(root, "attackB_SOFTWARE"));

            var data = new CaseData
            {
                ExtractPath = root,
                WindowsTree = new WindowsTree
                {
                    SystemHivePath = sysPath,
                    SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                    SoftwareHivePath = swPath,
                    SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                }
            };

            var sw = Stopwatch.StartNew();
            FactStore store = FactStore.BuildFromCase(data);
            sw.Stop();

            List<Fact> services = store.Facts.Where(f => f.Source == "Service").ToList();
            List<Fact> autoruns = store.Facts.Where(f => f.Source == "Autorun").ToList();
            string warn = data.LoadWarnings.FirstOrDefault(x => x.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            bool ok = sw.ElapsedMilliseconds < 5000 &&
                services.Count == 2 &&
                services.Any(f => TaskEntity(f, "ServiceName") == "DupSvc") &&
                services.Any(f => TaskEntity(f, "ServiceName") == "GoodSvc") &&
                autoruns.Count == 1 &&
                warn.Contains("corrupt entries 8190 in 1 hive");
            if (!ok)
                return LogFailCheck(log, "VerifyAttackB_DuplicateServiceAnd65kSubkeys",
                    "ms=" + sw.ElapsedMilliseconds + ", svcs=" + services.Count + ", ar=" + autoruns.Count + ", warn=" + warn);
            return true;
        }

        private static bool VerifyAttackC_ThousandsOf65535ByteKeyNames(string root, StringBuilder log)
        {
            var w = new RawRegfWriter();
            uint rootOff = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 2u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint selOff = w.AllocNk(rootOff, "Select", false, 0u, RegfBinary.NilOffset, 1u, w.AllocValueList(new[] { w.AllocDwordVk("Current", 1u) }));
            uint csOff = w.AllocNk(rootOff, "ControlSet001", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            const int badKeys = 2500;
            uint svcsOff = w.AllocNk(csOff, "Services", false, (uint)(badKeys + 1), RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);

            var childOffs = new uint[badKeys + 1];
            var childHashes = new uint[badKeys + 1];
            var hugeAscii = new byte[65535];
            for (int i = 0; i < hugeAscii.Length; i++) hugeAscii[i] = (byte)'K';
            var hugeUtf16 = new byte[65534];
            for (int i = 0; i < hugeUtf16.Length; i += 2) hugeUtf16[i] = (byte)'U';

            for (int i = 0; i < badKeys; i++)
            {
                if (i < 50)
                    childOffs[i] = w.AllocNkRawName(svcsOff, hugeAscii, true, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                else if (i < 100)
                    childOffs[i] = w.AllocNkRawName(svcsOff, hugeUtf16, false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                else
                    childOffs[i] = w.AllocNkRawName(svcsOff, new byte[8], (i & 1) == 0, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset, null, 65535);
                childHashes[i] = (uint)(i + 1);
            }

            uint goodSvcOff = w.AllocNk(svcsOff, "GoodSvc", false, 0u, RegfBinary.NilOffset, 2u,
                w.AllocValueList(new[] { w.AllocDwordVk("Type", 0x10u), w.AllocSzVk("ImagePath", @"C:\Tools\good_c.exe") }));
            childOffs[badKeys] = goodSvcOff;
            childHashes[badKeys] = RegfBinary.ComputeLhHash("GoodSvc");

            w.PatchInCurrentHbin(svcsOff, 4 + 0x1C, w.AllocLh(childOffs, childHashes));
            w.PatchInCurrentHbin(csOff, 4 + 0x1C, w.AllocLh(new[] { svcsOff }, new[] { RegfBinary.ComputeLhHash("Services") }));
            w.PatchInCurrentHbin(rootOff, 4 + 0x1C, w.AllocLh(new[] { selOff, csOff }, new[] { RegfBinary.ComputeLhHash("Select"), RegfBinary.ComputeLhHash("ControlSet001") }));

            string sysPath = Path.Combine(root, "attackC_SYSTEM");
            File.WriteAllBytes(sysPath, w.Build(rootOff));

            var swB = new SyntheticRegfBuilder();
            swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("SwLegitC", @"C:\Tools\sw_c.exe"));
            string swPath = swB.WriteTo(Path.Combine(root, "attackC_SOFTWARE"));

            var data = new CaseData
            {
                ExtractPath = root,
                WindowsTree = new WindowsTree
                {
                    SystemHivePath = sysPath,
                    SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                    SoftwareHivePath = swPath,
                    SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                }
            };

            var sw = Stopwatch.StartNew();
            FactStore store = FactStore.BuildFromCase(data);
            sw.Stop();

            List<Fact> services = store.Facts.Where(f => f.Source == "Service").ToList();
            List<Fact> autoruns = store.Facts.Where(f => f.Source == "Autorun").ToList();
            string warn = data.LoadWarnings.FirstOrDefault(x => x.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            bool ok = sw.ElapsedMilliseconds < 5000 &&
                services.Count == 1 && TaskEntity(services[0], "ServiceName") == "GoodSvc" &&
                autoruns.Count == 1 &&
                warn.Contains("corrupt entries 2500 in 1 hive");
            if (!ok)
                return LogFailCheck(log, "VerifyAttackC_ThousandsOf65535ByteKeyNames",
                    "ms=" + sw.ElapsedMilliseconds + ", svcs=" + services.Count + ", ar=" + autoruns.Count + ", warn=" + warn);
            return true;
        }

        private static bool VerifyLhLfHintsAndNodeCacheByteCap(string root, StringBuilder log)
        {
            var cache = new RegfNodeCache(4096, 1024L);
            for (uint i = 0; i < 20; i++)
                cache.Put(i * 8u, new RegfKeyRecord { CellOffset = i * 8u, Name = new string('N', 200) });
            if (cache.CurrentBytes > 1024L || cache.Count > 2)
                return LogFailCheck(log, "VerifyLhLfHintsAndNodeCacheByteCap",
                    "cache bytes=" + cache.CurrentBytes + ", count=" + cache.Count);

            foreach (bool useLf in new[] { true, false })
            {
                var w = new RawRegfWriter();
                uint rootOff = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 21u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                uint targetOff = w.AllocNk(rootOff, "TargetKey", false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                var offs = new uint[21];
                var hints = new uint[21];
                for (int i = 0; i < 20; i++)
                {
                    // Distinct bogus offsets so duplicate-offset detection does not trigger before hint filtering.
                    offs[i] = 0x7FFFF000u + (uint)(i * 8);
                    hints[i] = useLf ? RegfBinary.ComputeLfHint("Other" + i) : RegfBinary.ComputeLhHash("Other" + i);
                }
                offs[20] = targetOff;
                hints[20] = useLf ? RegfBinary.ComputeLfHint("TargetKey") : RegfBinary.ComputeLhHash("TargetKey");
                w.PatchInCurrentHbin(rootOff, 4 + 0x1C, useLf ? w.AllocLf(offs, hints) : w.AllocLh(offs, hints));

                string p = Path.Combine(root, useLf ? "hint_lf.hiv" : "hint_lh.hiv");
                File.WriteAllBytes(p, w.Build(rootOff));
                RegfHive hive;
                string err;
                if (!RegfHive.TryOpen(p, out hive, out err) || hive == null)
                    return LogFailCheck(log, "VerifyLhLfHintsAndNodeCacheByteCap", (useLf ? "lf" : "lh") + " open failed: " + err);
                using (hive)
                {
                    RegfKey found;
                    if (!hive.TryOpenKey("targetkey", out found) || found.Name != "TargetKey" || hive.CorruptEntriesSkipped != 0)
                        return LogFailCheck(log, "VerifyLhLfHintsAndNodeCacheByteCap",
                            (useLf ? "lf" : "lh") + " found=" + (found != null ? found.Name : "<null>") +
                            ", corrupt=" + hive.CorruptEntriesSkipped);
                }
            }
            return true;
        }

        private static bool VerifyPerKeyValueDataLimitAndHiveWorkLimit(string root, StringBuilder log)
        {
            // Per-key 8 MiB value data limit: 10 distinct 1 MiB values on Run -> 8 read, RunOnce still reads.
            var wKey = new RawRegfWriter();
            uint r1 = wKey.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint m1 = wKey.AllocNk(r1, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi1 = wKey.AllocNk(m1, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cv1 = wKey.AllocNk(wi1, "CurrentVersion", false, 2u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint oneMibDb = wKey.AllocOneMibValidDb(@"C:\Tools\one_mib.exe");
            var runVks = new uint[10];
            for (int i = 0; i < 10; i++)
                runVks[i] = wKey.AllocVk("Big" + i, false, RegfValueType.Sz, 1024u * 1024u, oneMibDb);
            uint run1 = wKey.AllocNk(cv1, "Run", false, 0u, RegfBinary.NilOffset, 10u, wKey.AllocValueList(runVks));
            uint once1 = wKey.AllocNk(cv1, "RunOnce", false, 0u, RegfBinary.NilOffset, 1u, wKey.AllocValueList(new[] { wKey.AllocSzVk("OkOnce", @"C:\Tools\once_ok.exe") }));
            wKey.PatchInCurrentHbin(cv1, 4 + 0x1C, wKey.AllocLh(new[] { run1, once1 }, new[] { RegfBinary.ComputeLhHash("Run"), RegfBinary.ComputeLhHash("RunOnce") }));
            wKey.PatchInCurrentHbin(wi1, 4 + 0x1C, wKey.AllocLh(new[] { cv1 }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            wKey.PatchInCurrentHbin(m1, 4 + 0x1C, wKey.AllocLh(new[] { wi1 }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            wKey.PatchInCurrentHbin(r1, 4 + 0x1C, wKey.AllocLh(new[] { m1 }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));

            string keyLimPath = Path.Combine(root, "key_val_limit_SOFTWARE");
            File.WriteAllBytes(keyLimPath, wKey.Build(r1));
            var dKey = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree { SoftwareHivePath = keyLimPath, SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE" } };
            List<Fact> arKey = FactStore.BuildFromCase(dKey).Facts.Where(f => f.Source == "Autorun").ToList();
            if (arKey.Count != 9 || !dKey.LoadWarnings.Any(x => x.Contains("value data limit 1 key")))
                return LogFailCheck(log, "VerifyPerKeyValueDataLimitAndHiveWorkLimit",
                    "per-key arKey=" + arKey.Count + ", warnings=" + string.Join(" | ", dKey.LoadWarnings.ToArray()));

            // Per-hive 256 MiB work limit: 70 services * 4 MiB stops SYSTEM mid-hive, keeps facts made, SOFTWARE still loads.
            var wWork = new RawRegfWriter();
            uint r2 = wWork.AllocNk(RegfBinary.NilOffset, "ROOT", false, 2u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sel2 = wWork.AllocNk(r2, "Select", false, 0u, RegfBinary.NilOffset, 1u, wWork.AllocValueList(new[] { wWork.AllocDwordVk("Current", 1u) }));
            uint cs2 = wWork.AllocNk(r2, "ControlSet001", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint svcs2 = wWork.AllocNk(cs2, "Services", false, 70u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint workDb = wWork.AllocOneMibValidDb(@"C:\Tools\work.exe");
            var svcOffs = new uint[70];
            var svcHs = new uint[70];
            for (int i = 0; i < 70; i++)
            {
                string nm = "W" + i.ToString("000");
                uint vList = wWork.AllocValueList(new[]
                {
                    wWork.AllocDwordVk("Type", 0x10u),
                    wWork.AllocVk("ImagePath", false, RegfValueType.Sz, 1024u * 1024u, workDb),
                    wWork.AllocVk("DisplayName", false, RegfValueType.Sz, 1024u * 1024u, workDb),
                    wWork.AllocVk("ObjectName", false, RegfValueType.Sz, 1024u * 1024u, workDb),
                    wWork.AllocVk("ServiceDll", false, RegfValueType.Sz, 1024u * 1024u, workDb)
                });
                svcOffs[i] = wWork.AllocNk(svcs2, nm, false, 0u, RegfBinary.NilOffset, 5u, vList);
                svcHs[i] = RegfBinary.ComputeLhHash(nm);
            }
            wWork.PatchInCurrentHbin(svcs2, 4 + 0x1C, wWork.AllocLh(svcOffs, svcHs));
            wWork.PatchInCurrentHbin(cs2, 4 + 0x1C, wWork.AllocLh(new[] { svcs2 }, new[] { RegfBinary.ComputeLhHash("Services") }));
            wWork.PatchInCurrentHbin(r2, 4 + 0x1C, wWork.AllocLh(new[] { sel2, cs2 }, new[] { RegfBinary.ComputeLhHash("Select"), RegfBinary.ComputeLhHash("ControlSet001") }));

            string workSysPath = Path.Combine(root, "work_SYSTEM");
            File.WriteAllBytes(workSysPath, wWork.Build(r2));
            var swOk = new SyntheticRegfBuilder();
            swOk.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run").AddValue(SyntheticRegfValue.Sz("AfterWork", @"C:\Tools\after.exe"));
            string swOkPath = swOk.WriteTo(Path.Combine(root, "work_SOFTWARE"));

            var dWork = new CaseData
            {
                ExtractPath = root,
                WindowsTree = new WindowsTree
                {
                    SystemHivePath = workSysPath,
                    SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                    SoftwareHivePath = swOkPath,
                    SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                }
            };
            var st = Stopwatch.StartNew();
            FactStore sWork = FactStore.BuildFromCase(dWork);
            st.Stop();
            int svcCount = sWork.Facts.Count(f => f.Source == "Service");
            int arCount = sWork.Facts.Count(f => f.Source == "Autorun");
            bool ok = st.ElapsedMilliseconds < 5000 &&
                svcCount > 50 && svcCount < 70 &&
                arCount == 1 &&
                dWork.LoadWarnings.Any(x => x.Contains("work limit 1 hive"));
            if (!ok)
                return LogFailCheck(log, "VerifyPerKeyValueDataLimitAndHiveWorkLimit",
                    "work ms=" + st.ElapsedMilliseconds + ", svcs=" + svcCount + ", ar=" + arCount +
                    ", warnings=" + string.Join(" | ", dWork.LoadWarnings.ToArray()));
            return true;
        }
    }
}
#endif
