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
        private static bool TreeRegistry_R5_GrowthGapsHashesAndOldLogs(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR5Edge_");
            try
            {
                return VerifyR5_HiveBinsGrowthBeyondPrimaryFile(root, log) &&
                    VerifyR5_GapBadHashOutOfRangeAndOverflow(root, log) &&
                    VerifyR5_OldFormatLogs(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR5_HiveBinsGrowthBeyondPrimaryFile(string root, StringBuilder log)
        {
            string dir = Path.Combine(root, "hive_growth");
            Directory.CreateDirectory(dir);

            // Primary hive is 8192 bytes (4096 base + 4096 single hbin0).
            var wBase = new RawRegfWriter();
            uint r0 = wBase.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint m0 = wBase.AllocNk(r0, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi0 = wBase.AllocNk(m0, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cv0 = wBase.AllocNk(wi0, "CurrentVersion", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint run0 = wBase.AllocNk(cv0, "Run", false, 0u, RegfBinary.NilOffset, 1u,
                wBase.AllocValueList(new[] { wBase.AllocSzVk("OldVal", @"C:\Tools\old.exe") }));
            wBase.PatchInCurrentHbin(cv0, 4 + 0x1C, wBase.AllocLh(new[] { run0 }, new[] { RegfBinary.ComputeLhHash("Run") }));
            wBase.PatchInCurrentHbin(wi0, 4 + 0x1C, wBase.AllocLh(new[] { cv0 }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            wBase.PatchInCurrentHbin(m0, 4 + 0x1C, wBase.AllocLh(new[] { wi0 }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            wBase.PatchInCurrentHbin(r0, 4 + 0x1C, wBase.AllocLh(new[] { m0 }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));
            byte[] primaryBytes = wBase.Build(r0, 8u, 7u);
            if (primaryBytes.Length != 8192)
                return LogFailCheck(log, "VerifyR5_HiveBinsGrowthBeyondPrimaryFile", "unexpected primary size " + primaryBytes.Length);

            // Replayed hive grows to 2 hbins (hbin0 + hbin1 at 4096); Run references GrownVal in hbin1
            // AND an unmapped cell at offset 8224 (in page 8192, beyond primary file and NOT in overlay).
            var wGrown = new RawRegfWriter();
            uint r1 = wGrown.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint m1 = wGrown.AllocNk(r1, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi1 = wGrown.AllocNk(m1, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cv1 = wGrown.AllocNk(wi1, "CurrentVersion", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint valListOff = wGrown.AllocValueList(new[] { wGrown.AllocSzVk("OldVal", @"C:\Tools\old.exe"), 0u, 8224u });
            uint run1 = wGrown.AllocNk(cv1, "Run", false, 0u, RegfBinary.NilOffset, 3u, valListOff);
            wGrown.PatchInCurrentHbin(cv1, 4 + 0x1C, wGrown.AllocLh(new[] { run1 }, new[] { RegfBinary.ComputeLhHash("Run") }));
            wGrown.PatchInCurrentHbin(wi1, 4 + 0x1C, wGrown.AllocLh(new[] { cv1 }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            wGrown.PatchInCurrentHbin(m1, 4 + 0x1C, wGrown.AllocLh(new[] { wi1 }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            wGrown.PatchInCurrentHbin(r1, 4 + 0x1C, wGrown.AllocLh(new[] { m1 }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));

            wGrown.BeginHbin();
            uint grownVkOff = wGrown.AllocSzVk("GrownVal", @"C:\Tools\grown_hbin1.exe");
            byte[] grownBytes = wGrown.Build(r1, 8u, 8u);
            SyntheticRegfBuilder.WriteUInt32LE(grownBytes, 4096 + (int)valListOff + 4 + 4, grownVkOff);

            // Entry grows hiveBinsDataSize from 4096 to 8192 (2 pages), supplying pages 0 and 4096 in overlay.
            var entry = new SyntheticRegfLogBuilder.HvleEntrySpec
            {
                Sequence = 7u,
                HiveBinsDataSize = 8192u
            };
            var p0 = new byte[4096];
            var p1 = new byte[4096];
            Buffer.BlockCopy(grownBytes, 4096, p0, 0, 4096);
            Buffer.BlockCopy(grownBytes, 8192, p1, 0, 4096);
            entry.Pages.Add(new SyntheticRegfLogBuilder.DirtyPageSpec(0u, p0));
            entry.Pages.Add(new SyntheticRegfLogBuilder.DirtyPageSpec(4096u, p1));

            string swPath = Path.Combine(dir, "SOFTWARE");
            File.WriteAllBytes(swPath, primaryBytes);
            File.WriteAllBytes(swPath + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(7u, entry));

            var data = BuildSingleSoftwareCase(dir, swPath);
            FactStore store = FactStore.BuildFromCase(data);
            List<Fact> autoruns = store.Facts.Where(f => f.Source == "Autorun").ToList();
            string skipsWarn = data.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            bool ok = !store.NormalizationIncomplete &&
                autoruns.Count == 2 &&
                autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\old.exe") &&
                autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\grown_hbin1.exe") &&
                data.LoadWarnings.Contains("Transaction logs were applied in memory to 1 registry hive(s): C/Windows/System32/config/SOFTWARE.") &&
                skipsWarn.Contains("corrupt entries 1 in 1 hive") &&
                !skipsWarn.Contains("read error");
            if (!ok)
                return LogFailCheck(log, "VerifyR5_HiveBinsGrowthBeyondPrimaryFile",
                    "autoruns=" + autoruns.Count + ", incomplete=" + store.NormalizationIncomplete +
                    ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyR5_GapBadHashOutOfRangeAndOverflow(string root, StringBuilder log)
        {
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
            byte[] s3 = BuildRunStateHive(15u, 13u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe"),
                new KeyValuePair<string, string>("V3", @"C:\Tools\v3.exe")
            });

            // (a) Gap between LOG1 [10, 11] and LOG2 [14]: applies 10..11 and stops before 14.
            string gapMidDir = Path.Combine(root, "gap_mid");
            Directory.CreateDirectory(gapMidDir);
            string gapMidSw = Path.Combine(gapMidDir, "SOFTWARE");
            File.WriteAllBytes(gapMidSw, s0);
            File.WriteAllBytes(gapMidSw + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u,
                SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1),
                SyntheticRegfLogBuilder.DiffHivesToEntry(11u, s1, s2)));
            File.WriteAllBytes(gapMidSw + ".LOG2", SyntheticRegfLogBuilder.BuildNewFormatLog(
                14u, SyntheticRegfLogBuilder.DiffHivesToEntry(14u, s2, s3)));

            var dGapMid = BuildSingleSoftwareCase(gapMidDir, gapMidSw);
            List<Fact> arGapMid = FactStore.BuildFromCase(dGapMid).Facts.Where(f => f.Source == "Autorun").ToList();
            if (arGapMid.Count != 3 || arGapMid.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v3.exe") ||
                dGapMid.LoadWarnings.Any(w => w.StartsWith(TreeRegistryFacts.LogsAppliedWarningPrefix, StringComparison.Ordinal)) ||
                !HasPartialDirtyReason(dGapMid, "log sequence gap"))
                return LogFailCheck(log, "VerifyR5_GapBadHashOutOfRangeAndOverflow",
                    "mid-gap failed: count=" + arGapMid.Count + ", warn=" + string.Join(" | ", dGapMid.LoadWarnings.ToArray()));

            // (b) All log sequences older than primary secondary (seq 5 < 10) -> "log sequence gap", read as stored.
            string gapAllDir = Path.Combine(root, "gap_all");
            Directory.CreateDirectory(gapAllDir);
            string gapAllSw = Path.Combine(gapAllDir, "SOFTWARE");
            File.WriteAllBytes(gapAllSw, s0);
            File.WriteAllBytes(gapAllSw + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                5u, SyntheticRegfLogBuilder.DiffHivesToEntry(5u, s0, s1)));
            var dGapAll = BuildSingleSoftwareCase(gapAllDir, gapAllSw);
            List<Fact> arGapAll = FactStore.BuildFromCase(dGapAll).Facts.Where(f => f.Source == "Autorun").ToList();
            if (arGapAll.Count != 1 || !HasDirtyReason(dGapAll, "log sequence gap"))
                return LogFailCheck(log, "VerifyR5_GapBadHashOutOfRangeAndOverflow",
                    "all-gap failed: count=" + arGapAll.Count + ", warn=" + string.Join(" | ", dGapAll.LoadWarnings.ToArray()));

            // (c) Bad Hash-1 in the middle (entry 10 valid, entry 11 bad Hash-1, entry 12 valid): stops at 11.
            string badH1Dir = Path.Combine(root, "bad_hash1_mid");
            Directory.CreateDirectory(badH1Dir);
            string badH1Sw = Path.Combine(badH1Dir, "SOFTWARE");
            File.WriteAllBytes(badH1Sw, s0);
            var badMidEntry = SyntheticRegfLogBuilder.DiffHivesToEntry(11u, s1, s2);
            badMidEntry.CorruptHash1 = true;
            File.WriteAllBytes(badH1Sw + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u,
                SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1),
                badMidEntry,
                SyntheticRegfLogBuilder.DiffHivesToEntry(12u, s2, s3)));
            var dBadH1 = BuildSingleSoftwareCase(badH1Dir, badH1Sw);
            List<Fact> arBadH1 = FactStore.BuildFromCase(dBadH1).Facts.Where(f => f.Source == "Autorun").ToList();
            if (arBadH1.Count != 2 || !arBadH1.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v1.exe") ||
                arBadH1.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v2.exe") ||
                arBadH1.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v3.exe") ||
                dBadH1.LoadWarnings.Any(w => w.StartsWith(TreeRegistryFacts.LogsAppliedWarningPrefix, StringComparison.Ordinal)) ||
                !HasPartialDirtyReason(dBadH1, "invalid log"))
                return LogFailCheck(log, "VerifyR5_GapBadHashOutOfRangeAndOverflow",
                    "bad hash-1 mid failed: count=" + arBadH1.Count + ", warn=" + string.Join(" | ", dBadH1.LoadWarnings.ToArray()));

            // (d) Reference outside binsDataSize (offset=4096, size=4096, binsDataSize=4096) -> rejected, "invalid log".
            var outOfRangeSpec = new SyntheticRegfLogBuilder.HvleEntrySpec { Sequence = 10u, HiveBinsDataSize = 4096u };
            outOfRangeSpec.Pages.Add(new SyntheticRegfLogBuilder.DirtyPageSpec(4096u, new byte[4096]));
            if (!AssertInvalidSingleEntryLog(root, "ref_outside_bins", s0, outOfRangeSpec, log))
                return false;

            // (e) UInt32 overflow in offset + size (0xFFFFF000 + 0x2000 wraps to 0x1000 <= 4096 in 32-bit) -> rejected.
            var overflowSpec = new SyntheticRegfLogBuilder.HvleEntrySpec { Sequence = 10u, HiveBinsDataSize = 4096u };
            overflowSpec.Pages.Add(new SyntheticRegfLogBuilder.DirtyPageSpec(0xFFFFF000u, 0x2000u, new byte[8192]));
            if (!AssertInvalidSingleEntryLog(root, "ref_u32_overflow", s0, overflowSpec, log))
                return false;

            // (f) Reference sizes exceeding entry payload -> rejected, "invalid log".
            var tooBigRefSpec = new SyntheticRegfLogBuilder.HvleEntrySpec { Sequence = 10u, HiveBinsDataSize = 16384u };
            tooBigRefSpec.Pages.Add(new SyntheticRegfLogBuilder.DirtyPageSpec(0u, 16384u, new byte[4096]));
            if (!AssertInvalidSingleEntryLog(root, "ref_exceeds_entry", s0, tooBigRefSpec, log))
                return false;

            // (g) Bad Hash-2 and bad base block checksum -> "invalid log".
            var badH2Spec = SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1);
            badH2Spec.CorruptHash2 = true;
            if (!AssertInvalidSingleEntryLog(root, "bad_hash2", s0, badH2Spec, log))
                return false;

            string badBbDir = Path.Combine(root, "bad_baseblock");
            Directory.CreateDirectory(badBbDir);
            string badBbSw = Path.Combine(badBbDir, "SOFTWARE");
            File.WriteAllBytes(badBbSw, s0);
            byte[] badBbLog = SyntheticRegfLogBuilder.BuildNewFormatLog(10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1));
            badBbLog[0x1FC] ^= 0xFF;
            File.WriteAllBytes(badBbSw + ".LOG1", badBbLog);
            var dBadBb = BuildSingleSoftwareCase(badBbDir, badBbSw);
            if (FactStore.BuildFromCase(dBadBb).Facts.Count(f => f.Source == "Autorun") != 1 || !HasDirtyReason(dBadBb, "invalid log"))
                return LogFailCheck(log, "VerifyR5_GapBadHashOutOfRangeAndOverflow", "bad base block checksum failed");

            return true;
        }

        private static bool AssertInvalidSingleEntryLog(
            string root,
            string folderName,
            byte[] dirtyHive,
            SyntheticRegfLogBuilder.HvleEntrySpec badEntry,
            StringBuilder log)
        {
            string dir = Path.Combine(root, folderName);
            Directory.CreateDirectory(dir);
            string sw = Path.Combine(dir, "SOFTWARE");
            File.WriteAllBytes(sw, dirtyHive);
            File.WriteAllBytes(sw + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(10u, badEntry));
            var data = BuildSingleSoftwareCase(dir, sw);
            int count = FactStore.BuildFromCase(data).Facts.Count(f => f.Source == "Autorun");
            if (count != 1 || !HasDirtyReason(data, "invalid log") ||
                data.LoadWarnings.Any(w => w.StartsWith(TreeRegistryFacts.LogsAppliedWarningPrefix, StringComparison.Ordinal)))
                return LogFailCheck(log, "AssertInvalidSingleEntryLog:" + folderName,
                    "count=" + count + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyR5_OldFormatLogs(string root, StringBuilder log)
        {
            byte[] s0 = BuildRunStateHive(8u, 7u, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            var cases = new[]
            {
                new KeyValuePair<string, byte[]>("old_type1", SyntheticRegfLogBuilder.BuildOldFormatLog(7u, 1u, true)),
                new KeyValuePair<string, byte[]>("old_type2", SyntheticRegfLogBuilder.BuildOldFormatLog(7u, 2u, false)),
                new KeyValuePair<string, byte[]>("old_dirt_in_type6", SyntheticRegfLogBuilder.BuildOldFormatLog(7u, 6u, true))
            };
            for (int i = 0; i < cases.Length; i++)
            {
                string dir = Path.Combine(root, cases[i].Key);
                Directory.CreateDirectory(dir);
                string sw = Path.Combine(dir, "SOFTWARE");
                File.WriteAllBytes(sw, s0);
                File.WriteAllBytes(sw + ".LOG1", cases[i].Value);
                var data = BuildSingleSoftwareCase(dir, sw);
                int count = FactStore.BuildFromCase(data).Facts.Count(f => f.Source == "Autorun");
                if (count != 1 || !HasDirtyReason(data, "old log format"))
                    return LogFailCheck(log, "VerifyR5_OldFormatLogs:" + cases[i].Key,
                        "count=" + count + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            }
            return true;
        }
    }
}
#endif
