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
        private static bool TreeRegistry_R6_GrowthBudgetAndPartialWording(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR6Grow_");
            try
            {
                return VerifyR6_GrowthWithoutPagesRejected(root, log) &&
                    VerifyR6_ShrinkThenRegrowDoesNotResurrectOldPages(root, log) &&
                    VerifyR6_ReadBudgetCountsBothPasses(root, log) &&
                    VerifyR6_TruncatedHvleTailIsPartial(root, log) &&
                    VerifyR6_PartialReplayWordingAndNeutralPaths(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR6_GrowthWithoutPagesRejected(string root, StringBuilder log)
        {
            byte[] s0 = BuildRunStateHive(13u, 10u, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] s1 = BuildRunStateHive(13u, 11u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe")
            });
            byte[] s2 = BuildRunStateHive(13u, 12u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe")
            });

            // (a) Single entry grows bins 4096 -> 12288 supplying only pages 0 and 4096 (missing page 8192) -> "invalid log".
            var missingGrowthPage = new SyntheticRegfLogBuilder.HvleEntrySpec { Sequence = 10u, HiveBinsDataSize = 12288u };
            var p0 = new byte[4096];
            Buffer.BlockCopy(s1, 4096, p0, 0, 4096);
            missingGrowthPage.Pages.Add(new SyntheticRegfLogBuilder.DirtyPageSpec(0u, p0));
            missingGrowthPage.Pages.Add(new SyntheticRegfLogBuilder.DirtyPageSpec(4096u, new byte[4096]));
            if (!AssertInvalidSingleEntryLog(root, "growth_missing_page_first", s0, missingGrowthPage, log))
                return false;

            // (b) Entry 10 valid, entry 11 grows to 12288 without page 8192, entry 12 valid -> stops at 11, partial ("invalid log").
            string dirMid = Path.Combine(root, "growth_missing_page_mid");
            Directory.CreateDirectory(dirMid);
            string swMid = Path.Combine(dirMid, "SOFTWARE");
            File.WriteAllBytes(swMid, s0);
            var badGrowthMid = new SyntheticRegfLogBuilder.HvleEntrySpec { Sequence = 11u, HiveBinsDataSize = 12288u };
            var p0Mid = new byte[4096];
            Buffer.BlockCopy(s2, 4096, p0Mid, 0, 4096);
            badGrowthMid.Pages.Add(new SyntheticRegfLogBuilder.DirtyPageSpec(0u, p0Mid));
            badGrowthMid.Pages.Add(new SyntheticRegfLogBuilder.DirtyPageSpec(4096u, new byte[4096]));
            File.WriteAllBytes(swMid + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u,
                SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1),
                badGrowthMid,
                SyntheticRegfLogBuilder.DiffHivesToEntry(12u, s1, s2)));

            var dMid = BuildSingleSoftwareCase(dirMid, swMid);
            List<Fact> arMid = FactStore.BuildFromCase(dMid).Facts.Where(f => f.Source == "Autorun").ToList();
            if (arMid.Count != 2 || !arMid.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v1.exe") ||
                arMid.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v2.exe") ||
                dMid.LoadWarnings.Any(w => w.StartsWith(TreeRegistryFacts.LogsAppliedWarningPrefix, StringComparison.Ordinal)) ||
                !HasPartialDirtyReason(dMid, "invalid log"))
                return LogFailCheck(log, "VerifyR6_GrowthWithoutPagesRejected",
                    "mid growth failure: count=" + arMid.Count + ", warnings=" + string.Join(" | ", dMid.LoadWarnings.ToArray()));

            // (c) Declared HiveBinsDataSize beyond primary + overlay (0xFFFFF000 with 1 page) -> rejected cleanly.
            var hugeGrowth = new SyntheticRegfLogBuilder.HvleEntrySpec { Sequence = 10u, HiveBinsDataSize = 0xFFFFF000u };
            hugeGrowth.Pages.Add(new SyntheticRegfLogBuilder.DirtyPageSpec(0u, p0));
            return AssertInvalidSingleEntryLog(root, "growth_huge_size", s0, hugeGrowth, log);
        }

        private static bool VerifyR6_ShrinkThenRegrowDoesNotResurrectOldPages(string root, StringBuilder log)
        {
            byte[] baseHive = BuildOneHbinRunHive(15u, 10u, "OldVal", @"C:\Tools\old.exe", null, null);
            byte[] grownOld = BuildTwoHbinRunHive(15u, 11u, "OldVal", @"C:\Tools\old.exe", "GrownOld", @"C:\Tools\grown_old.exe");
            byte[] shrunk = BuildOneHbinRunHive(15u, 12u, "OldVal", @"C:\Tools\old.exe", "ShrunkVal", @"C:\Tools\shrunk.exe");
            byte[] grownNew = BuildTwoHbinRunHive(15u, 13u, "OldVal", @"C:\Tools\old.exe", "GrownNew", @"C:\Tools\grown_new.exe");

            if (baseHive.Length != 8192 || grownOld.Length != 12288 || shrunk.Length != 8192 || grownNew.Length != 12288)
                return LogFailCheck(log, "VerifyR6_ShrinkThenRegrowDoesNotResurrectOldPages", "unexpected synthetic hive sizes");

            // Entry 10 grows 4096 -> 8192 (puts page 4096 from grownOld into overlay).
            var e10Grow = MakeFullPagesEntry(10u, grownOld);
            // Entry 11 shrinks 8192 -> 4096 (must drop overlay page 4096).
            var e11Shrink = MakeFullPagesEntry(11u, shrunk);

            // (a) Entry 12 regrows 4096 -> 8192 supplying ONLY page 0 (pointing to GrownOld in page 4096), NOT page 4096:
            //     must be rejected so the dropped old page 4096 is NOT resurrected.
            var e12BadRegrow = new SyntheticRegfLogBuilder.HvleEntrySpec { Sequence = 12u, HiveBinsDataSize = 8192u };
            var p0FromGrownOld = new byte[4096];
            Buffer.BlockCopy(grownOld, 4096, p0FromGrownOld, 0, 4096);
            e12BadRegrow.Pages.Add(new SyntheticRegfLogBuilder.DirtyPageSpec(0u, p0FromGrownOld));

            string dirBad = Path.Combine(root, "shrink_regrow_missing_page");
            Directory.CreateDirectory(dirBad);
            string swBad = Path.Combine(dirBad, "SOFTWARE");
            File.WriteAllBytes(swBad, baseHive);
            File.WriteAllBytes(swBad + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(10u, e10Grow, e11Shrink, e12BadRegrow));

            var dBad = BuildSingleSoftwareCase(dirBad, swBad);
            List<Fact> arBad = FactStore.BuildFromCase(dBad).Facts.Where(f => f.Source == "Autorun").ToList();
            RegfHive openedBad;
            string errBad;
            bool openedBadOk = RegfHive.TryOpen(swBad, out openedBad, out errBad);
            long badBinsSize = -1L;
            bool badPartial = false;
            if (openedBad != null)
            {
                using (openedBad)
                {
                    badBinsSize = openedBad.Storage.HiveBinsDataSize;
                    badPartial = openedBad.LogsPartiallyApplied;
                }
            }
            bool badOk = openedBadOk && badBinsSize == 4096L && badPartial &&
                arBad.Count == 2 &&
                arBad.Any(f => TaskEntity(f, "Path") == @"C:\Tools\old.exe") &&
                arBad.Any(f => TaskEntity(f, "Path") == @"C:\Tools\shrunk.exe") &&
                !arBad.Any(f => TaskEntity(f, "Path") == @"C:\Tools\grown_old.exe") &&
                !dBad.LoadWarnings.Any(w => w.StartsWith(TreeRegistryFacts.LogsAppliedWarningPrefix, StringComparison.Ordinal)) &&
                HasPartialDirtyReason(dBad, "invalid log");
            if (!badOk)
                return LogFailCheck(log, "VerifyR6_ShrinkThenRegrowDoesNotResurrectOldPages",
                    "bad regrow failed: bins=" + badBinsSize + ", partial=" + badPartial + ", count=" + arBad.Count +
                    ", warnings=" + string.Join(" | ", dBad.LoadWarnings.ToArray()));

            // (b) Entry 12 regrows 4096 -> 8192 supplying BOTH page 0 and new page 4096 (grownNew) -> succeeds cleanly.
            string dirGood = Path.Combine(root, "shrink_regrow_supplied");
            Directory.CreateDirectory(dirGood);
            string swGood = Path.Combine(dirGood, "SOFTWARE");
            File.WriteAllBytes(swGood, baseHive);
            File.WriteAllBytes(swGood + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, e10Grow, e11Shrink, MakeFullPagesEntry(12u, grownNew)));

            var dGood = BuildSingleSoftwareCase(dirGood, swGood);
            List<Fact> arGood = FactStore.BuildFromCase(dGood).Facts.Where(f => f.Source == "Autorun").ToList();
            if (arGood.Count != 2 ||
                !arGood.Any(f => TaskEntity(f, "Path") == @"C:\Tools\old.exe") ||
                !arGood.Any(f => TaskEntity(f, "Path") == @"C:\Tools\grown_new.exe") ||
                arGood.Any(f => TaskEntity(f, "Path") == @"C:\Tools\grown_old.exe") ||
                !dGood.LoadWarnings.Contains("Transaction logs were applied in memory to 1 registry hive(s): C/Windows/System32/config/SOFTWARE."))
                return LogFailCheck(log, "VerifyR6_ShrinkThenRegrowDoesNotResurrectOldPages",
                    "good regrow failed: count=" + arGood.Count + ", warnings=" + string.Join(" | ", dGood.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyR6_TruncatedHvleTailIsPartial(string root, StringBuilder log)
        {
            byte[] s0 = BuildRunStateHive(11u, 10u, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] s1 = BuildRunStateHive(11u, 11u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe")
            });
            byte[] logBytes = SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1));

            // (a) 20 bytes starting with "HvLE" after the valid entry: a cut-off entry, so replay is partial.
            // (b) 20 bytes of other data: leftover bytes, the normal end of a log, so replay is complete.
            for (int variant = 0; variant < 2; variant++)
            {
                string dir = Path.Combine(root, variant == 0 ? "truncated_hvle_tail" : "short_other_tail");
                Directory.CreateDirectory(dir);
                var tail = new byte[20];
                if (variant == 0) { tail[0] = (byte)'H'; tail[1] = (byte)'v'; tail[2] = (byte)'L'; tail[3] = (byte)'E'; }
                else { for (int i = 0; i < tail.Length; i++) tail[i] = 0x5A; }
                var withTail = new byte[logBytes.Length + tail.Length];
                Buffer.BlockCopy(logBytes, 0, withTail, 0, logBytes.Length);
                Buffer.BlockCopy(tail, 0, withTail, logBytes.Length, tail.Length);

                string sw = Path.Combine(dir, "SOFTWARE");
                File.WriteAllBytes(sw, s0);
                File.WriteAllBytes(sw + ".LOG1", withTail);
                var d = BuildSingleSoftwareCase(dir, sw);
                int count = FactStore.BuildFromCase(d).Facts.Count(f => f.Source == "Autorun");
                bool ok = variant == 0
                    ? count == 2 && HasPartialDirtyReason(d, "invalid log")
                    : count == 2 && d.LoadWarnings.Contains(
                        "Transaction logs were applied in memory to 1 registry hive(s): C/Windows/System32/config/SOFTWARE.");
                if (!ok)
                    return LogFailCheck(log, "VerifyR6_TruncatedHvleTailIsPartial",
                        "variant=" + variant + ", count=" + count + ", warnings=" + string.Join(" | ", d.LoadWarnings.ToArray()));
            }
            return true;
        }

        private static bool VerifyR6_ReadBudgetCountsBothPasses(string root, StringBuilder log)
        {
            string dir = Path.Combine(root, "read_budget_both_passes");
            Directory.CreateDirectory(dir);

            byte[] s0 = BuildRunStateHive(11u, 10u, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] s1 = BuildRunStateHive(11u, 11u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe")
            });
            byte[] logBytes = SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1));
            // 512 base block + 4608 padded single-page HvLE entry = 5120 scan bytes; apply pass reads 4096 page bytes -> 9216 total.
            long scanBytes = logBytes.Length;
            long combinedBytes = scanBytes + 4096L;
            if (scanBytes != 5120L)
                return LogFailCheck(log, "VerifyR6_ReadBudgetCountsBothPasses", "unexpected log size " + scanBytes);

            string sw = Path.Combine(dir, "SOFTWARE");
            File.WriteAllBytes(sw, s0);
            File.WriteAllBytes(sw + ".LOG1", logBytes);

            try
            {
                RegfLogReplay.MaxTotalLogReadBytesForTest = scanBytes;
                var dPass1Only = BuildSingleSoftwareCase(dir, sw);
                if (FactStore.BuildFromCase(dPass1Only).Facts.Count(f => f.Source == "Autorun") != 1 ||
                    !HasDirtyReason(dPass1Only, "log limit"))
                    return LogFailCheck(log, "VerifyR6_ReadBudgetCountsBothPasses",
                        "pass-1-only budget did not hit log limit: " + string.Join(" | ", dPass1Only.LoadWarnings.ToArray()));

                RegfLogReplay.MaxTotalLogReadBytesForTest = combinedBytes - 1L;
                var dShort = BuildSingleSoftwareCase(dir, sw);
                if (FactStore.BuildFromCase(dShort).Facts.Count(f => f.Source == "Autorun") != 1 ||
                    !HasDirtyReason(dShort, "log limit"))
                    return LogFailCheck(log, "VerifyR6_ReadBudgetCountsBothPasses",
                        "combined-1 budget did not hit log limit: " + string.Join(" | ", dShort.LoadWarnings.ToArray()));

                RegfLogReplay.MaxTotalLogReadBytesForTest = combinedBytes;
                var dExact = BuildSingleSoftwareCase(dir, sw);
                List<Fact> arExact = FactStore.BuildFromCase(dExact).Facts.Where(f => f.Source == "Autorun").ToList();
                RegfHive opened;
                string err;
                long reportedBytes = 0L;
                bool openedOk = RegfHive.TryOpen(sw, out opened, out err);
                if (opened != null)
                {
                    using (opened) { reportedBytes = opened.Storage.BytesRead; }
                }
                if (!openedOk || reportedBytes < combinedBytes || arExact.Count != 2 ||
                    !dExact.LoadWarnings.Contains("Transaction logs were applied in memory to 1 registry hive(s): C/Windows/System32/config/SOFTWARE."))
                    return LogFailCheck(log, "VerifyR6_ReadBudgetCountsBothPasses",
                        "exact budget failed: opened=" + openedOk + ", bytes=" + reportedBytes + ", count=" + arExact.Count);
                return true;
            }
            finally { RegfLogReplay.MaxTotalLogReadBytesForTest = null; }
        }

        private static bool VerifyR6_PartialReplayWordingAndNeutralPaths(string root, StringBuilder log)
        {
            string dir = Path.Combine(root, "partial_and_neutral_paths");
            Directory.CreateDirectory(dir);

            var u0B = new SyntheticRegfBuilder { PrimarySequence = 15u, SecondarySequence = 10u };
            u0B.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("U0", @"C:\Tools\u0.exe"));
            byte[] u0 = u0B.Build();

            var u1B = new SyntheticRegfBuilder { PrimarySequence = 15u, SecondarySequence = 11u };
            u1B.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("U0", @"C:\Tools\u0.exe"))
                .AddValue(SyntheticRegfValue.Sz("U1", @"C:\Tools\u1.exe"));
            byte[] u1 = u1B.Build();

            var u2B = new SyntheticRegfBuilder { PrimarySequence = 15u, SecondarySequence = 12u };
            u2B.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("U0", @"C:\Tools\u0.exe"))
                .AddValue(SyntheticRegfValue.Sz("U1", @"C:\Tools\u1.exe"))
                .AddValue(SyntheticRegfValue.Sz("U2", @"C:\Tools\u2.exe"));
            byte[] u2 = u2B.Build();

            // (a) 7 fully completed hives with escaped paths -> neutral sentence lists up to 5 decoded readable paths.
            string fullDir = Path.Combine(dir, "seven_full");
            Directory.CreateDirectory(fullDir);
            string fullHive = Path.Combine(fullDir, "NTUSER.DAT");
            File.WriteAllBytes(fullHive, u0);
            File.WriteAllBytes(fullHive + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, u0, u1)));

            var tree7 = new WindowsTree();
            for (int i = 0; i < 7; i++)
            {
                tree7.UserHives.Add(new TreeUserHive
                {
                    FilePath = fullHive,
                    OriginalPath = "uploads/auto/C%00253A/Users/user" + i + "%002520x/NTUSER.DAT",
                    ProfileName = "user" + i + " x"
                });
            }
            var data7 = new CaseData { ExtractPath = dir, WindowsTree = tree7 };
            FactStore.BuildFromCase(data7);
            string expectedNeutral =
                "Transaction logs were applied in memory to 7 registry hive(s): " +
                "uploads/auto/C:/Users/user0 x/NTUSER.DAT, " +
                "uploads/auto/C:/Users/user1 x/NTUSER.DAT, " +
                "uploads/auto/C:/Users/user2 x/NTUSER.DAT, " +
                "uploads/auto/C:/Users/user3 x/NTUSER.DAT, " +
                "uploads/auto/C:/Users/user4 x/NTUSER.DAT.";
            if (data7.LoadWarnings.Count != 1 || data7.LoadWarnings[0] != expectedNeutral)
                return LogFailCheck(log, "VerifyR6_PartialReplayWordingAndNeutralPaths",
                    "7-hive neutral mismatch: " + string.Join(" | ", data7.LoadWarnings.ToArray()));

            // (b) Mixed case: 1 full + 1 partly completed (gap) + 1 uncompleted (no logs).
            string partialDir = Path.Combine(dir, "one_partial");
            string noLogDir = Path.Combine(dir, "one_nolog");
            Directory.CreateDirectory(partialDir);
            Directory.CreateDirectory(noLogDir);
            string partialHive = Path.Combine(partialDir, "NTUSER.DAT");
            string noLogHive = Path.Combine(noLogDir, "NTUSER.DAT");
            File.WriteAllBytes(partialHive, u0);
            File.WriteAllBytes(partialHive + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, u0, u1)));
            File.WriteAllBytes(partialHive + ".LOG2", SyntheticRegfLogBuilder.BuildNewFormatLog(
                14u, SyntheticRegfLogBuilder.DiffHivesToEntry(14u, u1, u2)));
            File.WriteAllBytes(noLogHive, u0);

            var treeMix = new WindowsTree();
            treeMix.UserHives.Add(new TreeUserHive { FilePath = fullHive, OriginalPath = "C/Users/full/NTUSER.DAT", ProfileName = "full" });
            treeMix.UserHives.Add(new TreeUserHive { FilePath = partialHive, OriginalPath = "C/Users/part/NTUSER.DAT", ProfileName = "part" });
            treeMix.UserHives.Add(new TreeUserHive { FilePath = noLogHive, OriginalPath = "C/Users/none/NTUSER.DAT", ProfileName = "none" });
            var dataMix = new CaseData { ExtractPath = dir, WindowsTree = treeMix };
            FactStore.BuildFromCase(dataMix);

            string neutralMix = dataMix.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.LogsAppliedWarningPrefix, StringComparison.Ordinal)) ?? "";
            string dirtyMix = dataMix.LoadWarnings.FirstOrDefault(w => w.Contains(TreeRegistryFacts.DirtyHiveWarningMarker)) ?? "";
            bool mixOk =
                neutralMix == "Transaction logs were applied in memory to 1 registry hive(s): C/Users/full/NTUSER.DAT." &&
                dirtyMix.StartsWith("2" + TreeRegistryFacts.DirtyHiveWarningMarker, StringComparison.Ordinal) &&
                dirtyMix.Contains("log sequence gap for C/Users/part/NTUSER.DAT") &&
                dirtyMix.Contains("no logs for C/Users/none/NTUSER.DAT") &&
                dirtyMix.Contains("1 partly completed in memory; changes still in the logs are not read.");
            if (!mixOk)
                return LogFailCheck(log, "VerifyR6_PartialReplayWordingAndNeutralPaths",
                    "mixed wording mismatch: neutral=" + neutralMix + " | dirty=" + dirtyMix);
            return true;
        }

        private static byte[] BuildOneHbinRunHive(
            uint primarySeq, uint secondarySeq, string name1, string val1, string name2, string val2)
        {
            var w = new RawRegfWriter();
            uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint m = w.AllocNk(r, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi = w.AllocNk(m, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cv = w.AllocNk(wi, "CurrentVersion", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint[] vks = name2 != null
                ? new[] { w.AllocSzVk(name1, val1), w.AllocSzVk(name2, val2) }
                : new[] { w.AllocSzVk(name1, val1) };
            uint run = w.AllocNk(cv, "Run", false, 0u, RegfBinary.NilOffset, (uint)vks.Length, w.AllocValueList(vks));
            w.PatchInCurrentHbin(cv, 4 + 0x1C, w.AllocLh(new[] { run }, new[] { RegfBinary.ComputeLhHash("Run") }));
            w.PatchInCurrentHbin(wi, 4 + 0x1C, w.AllocLh(new[] { cv }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            w.PatchInCurrentHbin(m, 4 + 0x1C, w.AllocLh(new[] { wi }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { m }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));
            return w.Build(r, primarySeq, secondarySeq);
        }

        private static byte[] BuildTwoHbinRunHive(
            uint primarySeq, uint secondarySeq, string hbin0Name, string hbin0Val, string hbin1Name, string hbin1Val)
        {
            var w = new RawRegfWriter();
            uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint m = w.AllocNk(r, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi = w.AllocNk(m, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cv = w.AllocNk(wi, "CurrentVersion", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint valListOff = w.AllocValueList(new[] { w.AllocSzVk(hbin0Name, hbin0Val), 0u });
            uint run = w.AllocNk(cv, "Run", false, 0u, RegfBinary.NilOffset, 2u, valListOff);
            w.PatchInCurrentHbin(cv, 4 + 0x1C, w.AllocLh(new[] { run }, new[] { RegfBinary.ComputeLhHash("Run") }));
            w.PatchInCurrentHbin(wi, 4 + 0x1C, w.AllocLh(new[] { cv }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            w.PatchInCurrentHbin(m, 4 + 0x1C, w.AllocLh(new[] { wi }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { m }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));

            w.BeginHbin();
            uint secondVkOff = w.AllocSzVk(hbin1Name, hbin1Val);
            byte[] bytes = w.Build(r, primarySeq, secondarySeq);
            SyntheticRegfBuilder.WriteUInt32LE(bytes, 4096 + (int)valListOff + 4 + 4, secondVkOff);
            return bytes;
        }

        private static SyntheticRegfLogBuilder.HvleEntrySpec MakeFullPagesEntry(uint sequence, byte[] hiveBytes)
        {
            int binsLen = hiveBytes.Length - 4096;
            var spec = new SyntheticRegfLogBuilder.HvleEntrySpec
            {
                Sequence = sequence,
                HiveBinsDataSize = (uint)binsLen
            };
            for (int off = 0; off < binsLen; off += 4096)
            {
                var page = new byte[4096];
                Buffer.BlockCopy(hiveBytes, 4096 + off, page, 0, 4096);
                spec.Pages.Add(new SyntheticRegfLogBuilder.DirtyPageSpec((uint)off, page));
            }
            return spec;
        }
    }
}
#endif
