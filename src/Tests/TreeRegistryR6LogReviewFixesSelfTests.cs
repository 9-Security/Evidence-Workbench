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
        private static bool TreeRegistry_R6_LogValidationAndSequencing(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR6Seq_");
            try
            {
                return VerifyR6_DirtyLogBaseBlockAndFirstEntryMismatch(root, log) &&
                    VerifyR6_InnerDiscontinuityInLog2NotUsed(root, log) &&
                    VerifyR6_StartGapAfterSecondaryApplied(root, log) &&
                    VerifyR6_StaleLogOlderThanSecondaryIgnored(root, log) &&
                    VerifyR6_SequenceWrapAcrossAndWithinLogs(root, log) &&
                    VerifyR6_ZeroPageEntryRejected(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR6_DirtyLogBaseBlockAndFirstEntryMismatch(string root, StringBuilder log)
        {
            byte[] s0 = BuildRunStateHive(12u, 10u, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] s1 = BuildRunStateHive(12u, 11u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe")
            });
            byte[] s2 = BuildRunStateHive(12u, 12u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe")
            });

            // (a) Dirty log base block (primarySeq=11 != secondarySeq=10) is invalid -> "invalid log", not applied.
            string dirDirtyBb = Path.Combine(root, "dirty_log_baseblock");
            Directory.CreateDirectory(dirDirtyBb);
            string swDirtyBb = Path.Combine(dirDirtyBb, "SOFTWARE");
            File.WriteAllBytes(swDirtyBb, s0);
            File.WriteAllBytes(swDirtyBb + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                11u, 10u, 0, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1)));
            var dDirtyBb = BuildSingleSoftwareCase(dirDirtyBb, swDirtyBb);
            int arDirtyBb = FactStore.BuildFromCase(dDirtyBb).Facts.Count(f => f.Source == "Autorun");
            if (arDirtyBb != 1 || !HasDirtyReason(dDirtyBb, "invalid log") ||
                dDirtyBb.LoadWarnings.Any(w => w.StartsWith(TreeRegistryFacts.LogsAppliedWarningPrefix, StringComparison.Ordinal)))
                return LogFailCheck(log, "VerifyR6_DirtyLogBaseBlockAndFirstEntryMismatch",
                    "dirty base block applied or wrong warning: count=" + arDirtyBb +
                    ", warnings=" + string.Join(" | ", dDirtyBb.LoadWarnings.ToArray()));

            // (b) Clean log base block declaring 500/500 while first HvLE entry declares 10 -> "invalid log", not applied.
            string dirMismatch = Path.Combine(root, "base_first_mismatch");
            Directory.CreateDirectory(dirMismatch);
            string swMismatch = Path.Combine(dirMismatch, "SOFTWARE");
            File.WriteAllBytes(swMismatch, s0);
            File.WriteAllBytes(swMismatch + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                500u, 500u, 0, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1)));
            var dMismatch = BuildSingleSoftwareCase(dirMismatch, swMismatch);
            int arMismatch = FactStore.BuildFromCase(dMismatch).Facts.Count(f => f.Source == "Autorun");
            if (arMismatch != 1 || !HasDirtyReason(dMismatch, "invalid log") ||
                dMismatch.LoadWarnings.Any(w => w.StartsWith(TreeRegistryFacts.LogsAppliedWarningPrefix, StringComparison.Ordinal)))
                return LogFailCheck(log, "VerifyR6_DirtyLogBaseBlockAndFirstEntryMismatch",
                    "base/entry mismatch applied or wrong warning: count=" + arMismatch +
                    ", warnings=" + string.Join(" | ", dMismatch.LoadWarnings.ToArray()));

            // (c) Valid LOG1 (seq 10) paired with dirty-base-block LOG2 (12/11) -> partly completed ("invalid log").
            string dirPartner = Path.Combine(root, "dirty_log2_partner");
            Directory.CreateDirectory(dirPartner);
            string swPartner = Path.Combine(dirPartner, "SOFTWARE");
            File.WriteAllBytes(swPartner, s0);
            File.WriteAllBytes(swPartner + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1)));
            File.WriteAllBytes(swPartner + ".LOG2", SyntheticRegfLogBuilder.BuildNewFormatLog(
                12u, 11u, 0, SyntheticRegfLogBuilder.DiffHivesToEntry(11u, s1, s2)));
            var dPartner = BuildSingleSoftwareCase(dirPartner, swPartner);
            List<Fact> arPartner = FactStore.BuildFromCase(dPartner).Facts.Where(f => f.Source == "Autorun").ToList();
            if (arPartner.Count != 2 || arPartner.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v2.exe") ||
                dPartner.LoadWarnings.Any(w => w.StartsWith(TreeRegistryFacts.LogsAppliedWarningPrefix, StringComparison.Ordinal)) ||
                !HasPartialDirtyReason(dPartner, "invalid log"))
                return LogFailCheck(log, "VerifyR6_DirtyLogBaseBlockAndFirstEntryMismatch",
                    "dirty partner LOG2 failed: count=" + arPartner.Count +
                    ", warnings=" + string.Join(" | ", dPartner.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyR6_InnerDiscontinuityInLog2NotUsed(string root, StringBuilder log)
        {
            string dir = Path.Combine(root, "inner_discontinuity_log2");
            Directory.CreateDirectory(dir);

            byte[] s0 = BuildRunStateHive(105u, 100u, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] s1 = BuildRunStateHive(105u, 101u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe")
            });
            byte[] s2 = BuildRunStateHive(105u, 102u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe")
            });
            byte[] s200 = BuildRunStateHive(205u, 200u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V200", @"C:\Tools\v200.exe")
            });
            byte[] s201 = BuildRunStateHive(205u, 201u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V200", @"C:\Tools\v200.exe"),
                new KeyValuePair<string, string>("V201", @"C:\Tools\v201.exe")
            });
            byte[] s102 = BuildRunStateHive(105u, 103u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe"),
                new KeyValuePair<string, string>("V102", @"C:\Tools\v102_resurrected.exe")
            });
            byte[] s103 = BuildRunStateHive(105u, 104u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe"),
                new KeyValuePair<string, string>("V102", @"C:\Tools\v102_resurrected.exe"),
                new KeyValuePair<string, string>("V103", @"C:\Tools\v103_resurrected.exe")
            });

            string sw = Path.Combine(dir, "SOFTWARE");
            File.WriteAllBytes(sw, s0);
            File.WriteAllBytes(sw + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                100u,
                SyntheticRegfLogBuilder.DiffHivesToEntry(100u, s0, s1),
                SyntheticRegfLogBuilder.DiffHivesToEntry(101u, s1, s2)));
            // LOG2 starts at 200..201, then has stale/discontinuous 102..103 later inside the file: MUST NOT be searched/used.
            File.WriteAllBytes(sw + ".LOG2", SyntheticRegfLogBuilder.BuildNewFormatLog(
                200u,
                SyntheticRegfLogBuilder.DiffHivesToEntry(200u, s0, s200),
                SyntheticRegfLogBuilder.DiffHivesToEntry(201u, s200, s201),
                SyntheticRegfLogBuilder.DiffHivesToEntry(102u, s2, s102),
                SyntheticRegfLogBuilder.DiffHivesToEntry(103u, s102, s103)));

            var data = BuildSingleSoftwareCase(dir, sw);
            List<Fact> autoruns = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "Autorun").ToList();
            bool ok = autoruns.Count == 3 &&
                autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v0.exe") &&
                autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v1.exe") &&
                autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v2.exe") &&
                !autoruns.Any(f => (TaskEntity(f, "Path") ?? "").Contains("resurrected")) &&
                !autoruns.Any(f => (TaskEntity(f, "Path") ?? "").Contains("v200")) &&
                !data.LoadWarnings.Any(w => w.StartsWith(TreeRegistryFacts.LogsAppliedWarningPrefix, StringComparison.Ordinal)) &&
                HasPartialDirtyReason(data, "log sequence gap");
            if (!ok)
                return LogFailCheck(log, "VerifyR6_InnerDiscontinuityInLog2NotUsed",
                    "count=" + autoruns.Count + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyR6_StartGapAfterSecondaryApplied(string root, StringBuilder log)
        {
            // Mirrors real Szechuan desktop SYSTEM: hive 268/267, LOG2 base 348 (348..350), LOG1 base 351 (351..352).
            string dir = Path.Combine(root, "start_gap_szechuan");
            Directory.CreateDirectory(dir);

            byte[] sys0 = BuildServicesStateHive(268u, 267u, new[] { new KeyValuePair<string, string>("OrigSvc", @"C:\Tools\orig.exe") });
            byte[] sys348 = BuildServicesStateHive(353u, 348u, new[]
            {
                new KeyValuePair<string, string>("OrigSvc", @"C:\Tools\orig.exe"),
                new KeyValuePair<string, string>("Svc348", @"C:\Tools\s348.exe")
            });
            byte[] sys349 = BuildServicesStateHive(353u, 349u, new[]
            {
                new KeyValuePair<string, string>("OrigSvc", @"C:\Tools\orig.exe"),
                new KeyValuePair<string, string>("Svc348", @"C:\Tools\s348.exe"),
                new KeyValuePair<string, string>("Svc349", @"C:\Tools\s349.exe")
            });
            byte[] sys350 = BuildServicesStateHive(353u, 350u, new[]
            {
                new KeyValuePair<string, string>("OrigSvc", @"C:\Tools\orig.exe"),
                new KeyValuePair<string, string>("Svc348", @"C:\Tools\s348.exe"),
                new KeyValuePair<string, string>("Svc349", @"C:\Tools\s349.exe"),
                new KeyValuePair<string, string>("Svc350", @"C:\Tools\s350.exe")
            });
            byte[] sys351 = BuildServicesStateHive(353u, 351u, new[]
            {
                new KeyValuePair<string, string>("OrigSvc", @"C:\Tools\orig.exe"),
                new KeyValuePair<string, string>("Svc348", @"C:\Tools\s348.exe"),
                new KeyValuePair<string, string>("Svc349", @"C:\Tools\s349.exe"),
                new KeyValuePair<string, string>("Svc350", @"C:\Tools\s350.exe"),
                new KeyValuePair<string, string>("Svc351", @"C:\Tools\s351.exe")
            });
            byte[] sys352 = BuildServicesStateHive(353u, 352u, new[]
            {
                new KeyValuePair<string, string>("OrigSvc", @"C:\Tools\orig.exe"),
                new KeyValuePair<string, string>("Svc348", @"C:\Tools\s348.exe"),
                new KeyValuePair<string, string>("Svc349", @"C:\Tools\s349.exe"),
                new KeyValuePair<string, string>("Svc350", @"C:\Tools\s350.exe"),
                new KeyValuePair<string, string>("Svc351", @"C:\Tools\s351.exe"),
                new KeyValuePair<string, string>("Svc352", @"C:\Tools\s352.exe")
            });

            string sysPath = Path.Combine(dir, "SYSTEM");
            File.WriteAllBytes(sysPath, sys0);
            File.WriteAllBytes(sysPath + ".LOG2", SyntheticRegfLogBuilder.BuildNewFormatLog(
                348u,
                SyntheticRegfLogBuilder.DiffHivesToEntry(348u, sys0, sys348),
                SyntheticRegfLogBuilder.DiffHivesToEntry(349u, sys348, sys349),
                SyntheticRegfLogBuilder.DiffHivesToEntry(350u, sys349, sys350)));
            File.WriteAllBytes(sysPath + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                351u,
                SyntheticRegfLogBuilder.DiffHivesToEntry(351u, sys350, sys351),
                SyntheticRegfLogBuilder.DiffHivesToEntry(352u, sys351, sys352)));

            var data = new CaseData
            {
                ExtractPath = dir,
                WindowsTree = new WindowsTree
                {
                    SystemHivePath = sysPath,
                    SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                    DriveLetter = "C"
                }
            };
            List<Fact> services = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "Service").ToList();
            bool ok = services.Count == 6 &&
                services.Any(f => TaskEntity(f, "ServiceName") == "Svc348") &&
                services.Any(f => TaskEntity(f, "ServiceName") == "Svc352") &&
                data.LoadWarnings.Count == 1 &&
                data.LoadWarnings[0] == "Transaction logs were applied in memory to 1 registry hive(s): C/Windows/System32/config/SYSTEM.";
            if (!ok)
                return LogFailCheck(log, "VerifyR6_StartGapAfterSecondaryApplied",
                    "services=" + services.Count + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyR6_StaleLogOlderThanSecondaryIgnored(string root, StringBuilder log)
        {
            // Mirrors real Szechuan DC NTUSER: hive 122/121, LOG1 base 121, LOG2 base 67 (stale -> ignored cleanly).
            string dir = Path.Combine(root, "stale_log2_ignored");
            Directory.CreateDirectory(dir);

            var u0B = new SyntheticRegfBuilder { PrimarySequence = 122u, SecondarySequence = 121u };
            u0B.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("U0", @"C:\Tools\u0.exe"));
            byte[] u0 = u0B.Build();

            var u1B = new SyntheticRegfBuilder { PrimarySequence = 122u, SecondarySequence = 122u };
            u1B.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("U0", @"C:\Tools\u0.exe"))
                .AddValue(SyntheticRegfValue.Sz("U1", @"C:\Tools\u1.exe"));
            byte[] u1 = u1B.Build();

            var uStaleB = new SyntheticRegfBuilder { PrimarySequence = 68u, SecondarySequence = 67u };
            uStaleB.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("Stale", @"C:\Tools\stale_must_ignore.exe"));
            byte[] uStale = uStaleB.Build();

            string ntPath = Path.Combine(dir, "NTUSER.DAT");
            File.WriteAllBytes(ntPath, u0);
            File.WriteAllBytes(ntPath + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                121u, SyntheticRegfLogBuilder.DiffHivesToEntry(121u, u0, u1)));
            File.WriteAllBytes(ntPath + ".LOG2", SyntheticRegfLogBuilder.BuildNewFormatLog(
                67u, SyntheticRegfLogBuilder.DiffHivesToEntry(67u, u0, uStale)));

            var tree = new WindowsTree();
            tree.UserHives.Add(new TreeUserHive { FilePath = ntPath, OriginalPath = "C/Users/alice/NTUSER.DAT", ProfileName = "alice" });
            var data = new CaseData { ExtractPath = dir, WindowsTree = tree };
            List<Fact> autoruns = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "Autorun").ToList();
            bool ok = autoruns.Count == 2 &&
                autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\u1.exe") &&
                !autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\stale_must_ignore.exe") &&
                data.LoadWarnings.Count == 1 &&
                data.LoadWarnings[0] == "Transaction logs were applied in memory to 1 registry hive(s): C/Users/alice/NTUSER.DAT.";
            if (!ok)
                return LogFailCheck(log, "VerifyR6_StaleLogOlderThanSecondaryIgnored",
                    "count=" + autoruns.Count + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyR6_SequenceWrapAcrossAndWithinLogs(string root, StringBuilder log)
        {
            byte[] s0 = BuildRunStateHive(2u, 0xFFFFFFFEu, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] s1 = BuildRunStateHive(2u, 0xFFFFFFFFu, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe")
            });
            byte[] s2 = BuildRunStateHive(2u, 0u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe")
            });
            byte[] s3 = BuildRunStateHive(2u, 1u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe"),
                new KeyValuePair<string, string>("V3", @"C:\Tools\v3.exe")
            });
            byte[] s4 = BuildRunStateHive(2u, 2u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe"),
                new KeyValuePair<string, string>("V3", @"C:\Tools\v3.exe"),
                new KeyValuePair<string, string>("V4", @"C:\Tools\v4.exe")
            });

            byte[] hiLog = SyntheticRegfLogBuilder.BuildNewFormatLog(
                0xFFFFFFFEu,
                SyntheticRegfLogBuilder.DiffHivesToEntry(0xFFFFFFFEu, s0, s1),
                SyntheticRegfLogBuilder.DiffHivesToEntry(0xFFFFFFFFu, s1, s2));
            byte[] loLog = SyntheticRegfLogBuilder.BuildNewFormatLog(
                0u,
                SyntheticRegfLogBuilder.DiffHivesToEntry(0u, s2, s3),
                SyntheticRegfLogBuilder.DiffHivesToEntry(1u, s3, s4));

            foreach (bool log2First in new[] { false, true })
            {
                string sub = Path.Combine(root, log2First ? "wrap_log2_then_log1" : "wrap_log1_then_log2");
                Directory.CreateDirectory(sub);
                string sw = Path.Combine(sub, "SOFTWARE");
                File.WriteAllBytes(sw, s0);
                File.WriteAllBytes(sw + ".LOG1", log2First ? loLog : hiLog);
                File.WriteAllBytes(sw + ".LOG2", log2First ? hiLog : loLog);

                var data = BuildSingleSoftwareCase(sub, sw);
                List<Fact> autoruns = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "Autorun").ToList();
                bool ok = autoruns.Count == 5 &&
                    autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v2.exe") &&
                    autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v3.exe") &&
                    autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v4.exe") &&
                    data.LoadWarnings.Count == 1 &&
                    data.LoadWarnings[0] == "Transaction logs were applied in memory to 1 registry hive(s): C/Windows/System32/config/SOFTWARE.";
                if (!ok)
                    return LogFailCheck(log, "VerifyR6_SequenceWrapAcrossAndWithinLogs",
                        "log2First=" + log2First + ", count=" + autoruns.Count +
                        ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            }

            // Wrap within a single log (0xFFFFFFFF -> 0 -> 1) with stale wrapped partner log (0xFFFFFFF0 < secondary 0xFFFFFFFF).
            string subSingle = Path.Combine(root, "wrap_within_single_and_stale");
            Directory.CreateDirectory(subSingle);
            byte[] swWrapBase = BuildRunStateHive(2u, 0xFFFFFFFFu, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] swWrap0 = BuildRunStateHive(2u, 0u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe")
            });
            byte[] swWrap1 = BuildRunStateHive(2u, 1u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe")
            });
            string swSingle = Path.Combine(subSingle, "SOFTWARE");
            File.WriteAllBytes(swSingle, swWrapBase);
            File.WriteAllBytes(swSingle + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                0xFFFFFFFFu,
                SyntheticRegfLogBuilder.DiffHivesToEntry(0xFFFFFFFFu, swWrapBase, swWrap0),
                SyntheticRegfLogBuilder.DiffHivesToEntry(0u, swWrap0, swWrap1)));
            File.WriteAllBytes(swSingle + ".LOG2", SyntheticRegfLogBuilder.BuildNewFormatLog(
                0xFFFFFFF0u, SyntheticRegfLogBuilder.DiffHivesToEntry(0xFFFFFFF0u, swWrapBase, s4)));
            var dSingle = BuildSingleSoftwareCase(subSingle, swSingle);
            List<Fact> arSingle = FactStore.BuildFromCase(dSingle).Facts.Where(f => f.Source == "Autorun").ToList();
            if (arSingle.Count != 3 ||
                !arSingle.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v1.exe") ||
                !arSingle.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v2.exe") ||
                dSingle.LoadWarnings.Count != 1 ||
                !dSingle.LoadWarnings[0].StartsWith(TreeRegistryFacts.LogsAppliedWarningPrefix, StringComparison.Ordinal))
                return LogFailCheck(log, "VerifyR6_SequenceWrapAcrossAndWithinLogs",
                    "single-log wrap + stale failed: count=" + arSingle.Count +
                    ", warnings=" + string.Join(" | ", dSingle.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyR6_ZeroPageEntryRejected(string root, StringBuilder log)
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

            // (a) Single zero-page entry (valid hashes, dirtyPagesCount == 0) -> rejected ("invalid log").
            var zeroSpecFirst = new SyntheticRegfLogBuilder.HvleEntrySpec { Sequence = 10u, HiveBinsDataSize = 4096u };
            if (!AssertInvalidSingleEntryLog(root, "zero_page_first", s0, zeroSpecFirst, log))
                return false;

            // (b) Zero-page entry as 2nd entry (10 valid, 11 zero-page, 12 valid) -> stops at 11, partial replay ("invalid log").
            string dirMid = Path.Combine(root, "zero_page_mid");
            Directory.CreateDirectory(dirMid);
            string swMid = Path.Combine(dirMid, "SOFTWARE");
            File.WriteAllBytes(swMid, s0);
            var zeroSpecMid = new SyntheticRegfLogBuilder.HvleEntrySpec { Sequence = 11u, HiveBinsDataSize = 4096u };
            File.WriteAllBytes(swMid + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u,
                SyntheticRegfLogBuilder.DiffHivesToEntry(10u, s0, s1),
                zeroSpecMid,
                SyntheticRegfLogBuilder.DiffHivesToEntry(12u, s1, s2)));

            var dMid = BuildSingleSoftwareCase(dirMid, swMid);
            List<Fact> arMid = FactStore.BuildFromCase(dMid).Facts.Where(f => f.Source == "Autorun").ToList();
            if (arMid.Count != 2 || !arMid.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v1.exe") ||
                arMid.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v2.exe") ||
                dMid.LoadWarnings.Any(w => w.StartsWith(TreeRegistryFacts.LogsAppliedWarningPrefix, StringComparison.Ordinal)) ||
                !HasPartialDirtyReason(dMid, "invalid log"))
                return LogFailCheck(log, "VerifyR6_ZeroPageEntryRejected",
                    "zero-page mid failed: count=" + arMid.Count +
                    ", warnings=" + string.Join(" | ", dMid.LoadWarnings.ToArray()));
            return true;
        }

        private static byte[] BuildServicesStateHive(uint primarySeq, uint secondarySeq, KeyValuePair<string, string>[] services)
        {
            var b = new SyntheticRegfBuilder { PrimarySequence = primarySeq, SecondarySequence = secondarySeq };
            b.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            SyntheticRegfKey svcs = b.Root.EnsurePath(@"ControlSet001\Services");
            for (int i = 0; i < services.Length; i++)
            {
                svcs.AddSubkey(services[i].Key)
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Dword("Start", 2u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", services[i].Value));
            }
            return b.Build();
        }
    }
}
#endif
