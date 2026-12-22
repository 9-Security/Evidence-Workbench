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
        private static bool TreeRegistry_R3_BigDataAndSortDedup(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR3Hard_");
            try
            {
                return VerifyR3_BigDataBadFirstSegment8192Services(root, log) &&
                    VerifyR3_BigDataChargesBudgetWhenReadFails(root, log) &&
                    VerifyR3_SortDedup65536PrimeStrideAndOrder(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR3_BigDataBadFirstSegment8192Services(string root, StringBuilder log)
        {
            const int svcCount = 8192;
            var w = new RawRegfWriter();
            uint rootOff = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 2u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint selOff = w.AllocNk(rootOff, "Select", false, 0u, RegfBinary.NilOffset, 1u, w.AllocValueList(new[] { w.AllocDwordVk("Current", 1u) }));
            uint csOff = w.AllocNk(rootOff, "ControlSet001", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint svcsOff = w.AllocNk(csOff, "Services", false, (uint)svcCount, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);

            // Single shared db claiming 1 MiB (65 segments) whose first segment offset is invalid.
            var segOffs = new uint[65];
            segOffs[0] = 0x7FFFF008u; // Invalid cell offset outside hive.
            for (int i = 1; i < segOffs.Length; i++)
                segOffs[i] = 0x7FFFF008u + (uint)(i * 8);
            uint badDbOff = w.AllocDb(65, w.AllocValueList(segOffs));

            var svcOffs = new uint[svcCount];
            var svcHashes = new uint[svcCount];
            for (int i = 0; i < svcCount; i++)
            {
                string name = "BadDbSvc" + i;
                uint vList = w.AllocValueList(new[]
                {
                    w.AllocDwordVk("Type", 0x10u),
                    w.AllocVk("ImagePath", false, RegfValueType.Sz, 1024u * 1024u, badDbOff)
                });
                svcOffs[i] = w.AllocNk(svcsOff, name, false, 0u, RegfBinary.NilOffset, 2u, vList);
                svcHashes[i] = RegfBinary.ComputeLhHash(name);
            }
            w.PatchInCurrentHbin(svcsOff, 4 + 0x1C, w.AllocLh(svcOffs, svcHashes));
            w.PatchInCurrentHbin(csOff, 4 + 0x1C, w.AllocLh(new[] { svcsOff }, new[] { RegfBinary.ComputeLhHash("Services") }));
            w.PatchInCurrentHbin(rootOff, 4 + 0x1C, w.AllocLh(new[] { selOff, csOff }, new[] { RegfBinary.ComputeLhHash("Select"), RegfBinary.ComputeLhHash("ControlSet001") }));

            string sysPath = Path.Combine(root, "baddb_8192_SYSTEM");
            File.WriteAllBytes(sysPath, w.Build(rootOff));

            var swB = new SyntheticRegfBuilder();
            swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("SurvivingSw", @"C:\Tools\ok.exe"));
            string swPath = swB.WriteTo(Path.Combine(root, "baddb_8192_SOFTWARE"));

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

            List<Fact> emittedSvcs = store.Facts.Where(f => f.Source == "Service").ToList();
            int emittedAr = store.Facts.Count(f => f.Source == "Autorun");
            string warn = data.LoadWarnings.FirstOrDefault(x => x.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            bool noPaths = emittedSvcs.All(f => TaskEntity(f, "Path") == null);
            if (sw.ElapsedMilliseconds >= 5000 || emittedSvcs.Count != svcCount || !noPaths || emittedAr != 1 ||
                !warn.Contains("corrupt entries 8192 in 1 hive") || warn.Contains("work limit"))
            {
                return LogFailCheck(log, "VerifyR3_BigDataBadFirstSegment8192Services",
                    "ms=" + sw.ElapsedMilliseconds + ", svcs=" + emittedSvcs.Count + ", noPaths=" + noPaths +
                    ", ar=" + emittedAr + ", warn=" + warn);
            }

            // Directly verify low byte-budget usage (no 1 MiB allocations / charges for bad segment tables).
            RegfHive hive;
            string err;
            if (!RegfHive.TryOpen(sysPath, out hive, out err) || hive == null)
                return LogFailCheck(log, "VerifyR3_BigDataBadFirstSegment8192Services", "direct open failed: " + err);
            using (hive)
            {
                RegfKey svcsKey;
                if (!hive.TryOpenKey(@"ControlSet001\Services", out svcsKey))
                    return LogFailCheck(log, "VerifyR3_BigDataBadFirstSegment8192Services", "Services key not found");
                int skipped;
                uint[] offs = svcsKey.ReadSubkeyOffsets(svcCount, out skipped);
                for (int i = 0; i < offs.Length; i++)
                {
                    RegfKey k;
                    RegfValue img;
                    string txt;
                    if (svcsKey.TryOpenChildByOffset(offs[i], out k) && k.TryFindValue("ImagePath", out img))
                        img.TryReadText(out txt);
                }
                if (hive.WorkLimitHit || hive.CorruptEntriesSkipped != svcCount || hive.Storage.BytesRead >= 64L * 1024L * 1024L)
                    return LogFailCheck(log, "VerifyR3_BigDataBadFirstSegment8192Services",
                        "direct workLimit=" + hive.WorkLimitHit + ", corrupt=" + hive.CorruptEntriesSkipped +
                        ", bytesRead=" + hive.Storage.BytesRead);
            }
            return true;
        }

        private static bool VerifyR3_BigDataChargesBudgetWhenReadFails(string root, StringBuilder log)
        {
            var w = new RawRegfWriter();
            uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 0u, RegfBinary.NilOffset, 1u, RegfBinary.NilOffset);
            uint validDb = w.AllocOneMibValidDb(@"C:\Tools\big_ok.exe");
            uint vk = w.AllocVk("BigVal", false, RegfValueType.Sz, 1024u * 1024u, validDb);
            w.PatchInCurrentHbin(r, 4 + 0x28, w.AllocValueList(new[] { vk }));

            string path = Path.Combine(root, "db_fail_charge.hiv");
            File.WriteAllBytes(path, w.Build(r));

            RegfHive hive;
            string err;
            if (!RegfHive.TryOpen(path, out hive, out err) || hive == null)
                return LogFailCheck(log, "VerifyR3_BigDataChargesBudgetWhenReadFails", "open failed: " + err);
            using (hive)
            {
                RegfValue val;
                if (!hive.RootKey.TryFindValue("BigVal", out val))
                    return LogFailCheck(log, "VerifyR3_BigDataChargesBudgetWhenReadFails", "BigVal not found");

                long bytesBefore = hive.Storage.BytesRead;
                RegfStorage.OnBeforeReadRawForTest = delegate(string p, long fileOffset, int count)
                {
                    if (string.Equals(p, path, StringComparison.OrdinalIgnoreCase) &&
                        count == RegfValueReader.BigDataSegmentMaxBytes)
                        throw new IOException("Simulated failure on first big-data segment read");
                };
                try
                {
                    string text;
                    bool ok = val.TryReadText(out text);
                    long charged = hive.Storage.BytesRead - bytesBefore;
                    if (ok || !hive.ReadErrorHit || hive.CorruptEntriesSkipped != 0 || charged < 1024L * 1024L)
                        return LogFailCheck(log, "VerifyR3_BigDataChargesBudgetWhenReadFails",
                            "ok=" + ok + ", readErr=" + hive.ReadErrorHit + ", corrupt=" + hive.CorruptEntriesSkipped +
                            ", charged=" + charged);
                }
                finally
                {
                    RegfStorage.OnBeforeReadRawForTest = null;
                }
            }
            return true;
        }

        private static bool VerifyR3_SortDedup65536PrimeStrideAndOrder(string root, StringBuilder log)
        {
            // 65,536 distinct offsets that are multiples of .NET HashSet bucket prime 62851.
            var w = new RawRegfWriter();
            uint rootOff = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 65536u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint targetOff = w.AllocNk(rootOff, "TargetKey", false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);

            const int leafCount = 64;
            const int perLeaf = 1024;
            const uint primeStride = 62851u;
            uint targetHash = RegfBinary.ComputeLhHash("TargetKey");
            uint decoyHash = targetHash ^ 0x00FF00FFu;

            var leafOffs = new uint[leafCount];
            var childOffs = new uint[perLeaf];
            var childHashes = new uint[perLeaf];
            for (int l = 0; l < leafCount; l++)
            {
                for (int j = 0; j < perLeaf; j++)
                {
                    int idx = l * perLeaf + j;
                    if (idx == 65535)
                    {
                        childOffs[j] = targetOff;
                        childHashes[j] = targetHash;
                    }
                    else
                    {
                        // Start at stride * 16 (>1 MiB) so no offset can collide with hive cell offsets (~540 KiB).
                        childOffs[j] = primeStride * (uint)(idx + 16);
                        childHashes[j] = decoyHash;
                    }
                }
                leafOffs[l] = w.AllocLh(childOffs, childHashes);
            }
            w.PatchInCurrentHbin(rootOff, 4 + 0x1C, w.AllocRi(leafOffs));

            string primePath = Path.Combine(root, "prime_stride_65k.hiv");
            File.WriteAllBytes(primePath, w.Build(rootOff));

            RegfHive hive;
            string err;
            if (!RegfHive.TryOpen(primePath, out hive, out err) || hive == null)
                return LogFailCheck(log, "VerifyR3_SortDedup65536PrimeStrideAndOrder", "open failed: " + err);
            using (hive)
            {
                var sw = Stopwatch.StartNew();
                RegfKey found;
                bool ok = hive.TryOpenKey("TargetKey", out found);
                sw.Stop();
                if (!ok || found == null || found.Name != "TargetKey" ||
                    hive.CorruptEntriesSkipped != 0 || sw.ElapsedMilliseconds >= 2000)
                {
                    return LogFailCheck(log, "VerifyR3_SortDedup65536PrimeStrideAndOrder",
                        "prime lookup ok=" + ok + ", ms=" + sw.ElapsedMilliseconds + ", corrupt=" + hive.CorruptEntriesSkipped);
                }
            }

            // Explicit duplicate-offset and order-preservation checks for value list, subkey list, ri leaves, and db segments.
            var wDup = new RawRegfWriter();
            uint r2 = wDup.AllocNk(RegfBinary.NilOffset, "ROOT", false, 4u, RegfBinary.NilOffset, 5u, RegfBinary.NilOffset);
            uint vkA = wDup.AllocSzVk("ValA", "A");
            uint vkB = wDup.AllocSzVk("ValB", "B");
            uint vkC = wDup.AllocSzVk("ValC", "C");
            wDup.PatchInCurrentHbin(r2, 4 + 0x28, wDup.AllocValueList(new[] { vkA, vkB, vkA, vkC, vkB }));

            uint kA = wDup.AllocNk(r2, "KeyA", false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint kB = wDup.AllocNk(r2, "KeyB", false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint kC = wDup.AllocNk(r2, "KeyC", false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint leaf0 = wDup.AllocLh(new[] { kA, kB }, new[] { RegfBinary.ComputeLhHash("KeyA"), RegfBinary.ComputeLhHash("KeyB") });
            uint leaf1 = wDup.AllocLh(new[] { kA, kC }, new[] { RegfBinary.ComputeLhHash("KeyA"), RegfBinary.ComputeLhHash("KeyC") });
            wDup.PatchInCurrentHbin(r2, 4 + 0x1C, wDup.AllocRi(new[] { leaf0, leaf0, leaf1 }));

            string dupPath = Path.Combine(root, "dup_order.hiv");
            File.WriteAllBytes(dupPath, wDup.Build(r2));
            RegfHive dupHive;
            if (!RegfHive.TryOpen(dupPath, out dupHive, out err) || dupHive == null)
                return LogFailCheck(log, "VerifyR3_SortDedup65536PrimeStrideAndOrder", "dup open failed: " + err);
            using (dupHive)
            {
                List<string> valNames = dupHive.RootKey.EnumerateValues().Select(v => v.Name).ToList();
                List<string> subNames = dupHive.RootKey.GetSubkeyNames();
                bool orderOk = valNames.SequenceEqual(new[] { "ValA", "ValB", "ValC" }) &&
                    subNames.SequenceEqual(new[] { "KeyA", "KeyB", "KeyC" }) &&
                    dupHive.CorruptEntriesSkipped == 4; // 2 dup vks + 1 dup ri leaf + 1 dup child kA
                if (!orderOk)
                    return LogFailCheck(log, "VerifyR3_SortDedup65536PrimeStrideAndOrder",
                        "vals=" + string.Join(",", valNames.ToArray()) + ", subs=" + string.Join(",", subNames.ToArray()) +
                        ", corrupt=" + dupHive.CorruptEntriesSkipped);
            }
            return true;
        }
    }
}
#endif
