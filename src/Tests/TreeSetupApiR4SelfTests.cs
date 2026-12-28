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
        /// <summary>Round 4: a SYSTEM hive read failure marks the fact store incomplete; corrupt or missing evidence does not.</summary>
        private static bool TreeSetupApi_HiveReadFailure(StringBuilder log)
        {
            if (!TreeTimeZoneRules.IsReadFailure(RegfOpenStatus.Unreadable) || !TreeTimeZoneRules.IsReadFailure(RegfOpenStatus.ReadError) ||
                !TreeTimeZoneRules.IsReadFailure(RegfOpenStatus.UnexpectedError) || TreeTimeZoneRules.IsReadFailure(RegfOpenStatus.Corrupt) ||
                TreeTimeZoneRules.IsReadFailure(RegfOpenStatus.TooLarge) || TreeTimeZoneRules.IsReadFailure(RegfOpenStatus.WorkLimit))
                return LogFailCheck(log, "SetupApi_HiveRead", "status classification");

            string root = CreateTempDir("IRCollectSetupApiR4_");
            try
            {
                string hive = SetupApiSystemHive(root, 480, -60, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), null);
                byte[] text = Encoding.ASCII.GetBytes(SetupApiSection(@"USBSTOR\" + SetupApiClass + @"\" + SetupApiInstance, "2015/07/01 10:00:00", "SUCCESS"));
                string logPath = Path.Combine(root, "setupapi.dev.log");

                // The hive is held open without sharing (as by another process): untimed facts, store marked incomplete.
                var locked = new FactStore();
                CaseData lockedCase = SetupApiCase(hive, new KeyValuePair<string, byte[]>(logPath, text));
                using (new FileStream(hive, FileMode.Open, FileAccess.Read, FileShare.None))
                    TreeSetupApiFacts.Load(lockedCase, locked);
                Fact f = locked.Facts.FirstOrDefault();
                if (f == null || !f.FallbackUsed || !f.ParserNote.Contains("the SYSTEM hive could not be read") || !locked.NormalizationIncomplete)
                    return LogFailCheck(log, "SetupApi_HiveRead", "locked hive: " + (f == null ? "no fact" : f.ParserNote) + " incomplete=" + locked.NormalizationIncomplete);

                // The same hive once readable: converted and complete.
                var open = new FactStore();
                TreeSetupApiFacts.Load(SetupApiCase(hive, new KeyValuePair<string, byte[]>(logPath, text)), open);
                if (open.Facts.Count != 1 || open.Facts[0].FallbackUsed || open.NormalizationIncomplete)
                    return LogFailCheck(log, "SetupApi_HiveRead", "readable hive");

                // A corrupt hive and a hive without TimeZoneInformation are evidence problems, not read failures.
                string corrupt = Path.Combine(root, "SYSTEM_CORRUPT");
                File.WriteAllBytes(corrupt, new byte[8192]);
                var bad = new FactStore();
                TreeSetupApiFacts.Load(SetupApiCase(corrupt, new KeyValuePair<string, byte[]>(logPath, text)), bad);
                var empty = new SyntheticRegfBuilder();
                empty.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
                empty.Root.EnsurePath(@"ControlSet001\Control\Windows");
                string emptyHive = empty.WriteTo(Path.Combine(root, "SYSTEM_EMPTY"));
                var missing = new FactStore();
                TreeSetupApiFacts.Load(SetupApiCase(emptyHive, new KeyValuePair<string, byte[]>(logPath, text)), missing);
                if (bad.Facts.Count != 1 || !bad.Facts[0].ParserNote.Contains("the SYSTEM hive could not be opened") || bad.NormalizationIncomplete ||
                    missing.Facts.Count != 1 || !missing.Facts[0].FallbackUsed || missing.NormalizationIncomplete)
                    return LogFailCheck(log, "SetupApi_HiveRead", "corrupt or missing rules marked incomplete");
                return true;
            }
            finally { TryDeleteDir(root); }
        }

        /// <summary>Round 6: no conversion without a valid Select\Current; overlong rotated names are skipped logs.</summary>
        private static bool TreeSetupApi_ControlSetAndLongNames(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectSetupApiR6_");
            try
            {
                byte[] text = Encoding.ASCII.GetBytes(SetupApiSection(@"USBSTOR\" + SetupApiClass + @"\" + SetupApiInstance, "2015/07/01 10:00:00", "SUCCESS"));
                string logPath = Path.Combine(root, "setupapi.dev.log");
                // ControlSet001 holds valid rules, but Select\Current is missing, zero or not a DWORD.
                for (int variant = 0; variant < 3; variant++)
                {
                    var b = new SyntheticRegfBuilder();
                    if (variant == 1) b.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 0u));
                    if (variant == 2) b.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Sz("Current", "1"));
                    b.Root.EnsurePath(@"ControlSet001\Control\TimeZoneInformation")
                        .AddValue(SyntheticRegfValue.Dword("Bias", 480u))
                        .AddValue(SyntheticRegfValue.Dword("StandardBias", 0u))
                        .AddValue(SyntheticRegfValue.Dword("DaylightBias", unchecked((uint)-60)))
                        .AddValue(SyntheticRegfValue.Binary("StandardStart", SetupApiTimeFields(0, 11, 0, 1, 2)))
                        .AddValue(SyntheticRegfValue.Binary("DaylightStart", SetupApiTimeFields(0, 3, 0, 2, 2)));
                    string hive = b.WriteTo(Path.Combine(root, "SYSTEM_" + variant));
                    var store = new FactStore();
                    CaseData data = SetupApiCase(hive, new KeyValuePair<string, byte[]>(logPath, text));
                    TreeSetupApiFacts.Load(data, store);
                    Fact f = store.Facts.FirstOrDefault();
                    if (f == null || !f.FallbackUsed || f.Time != DateTime.MinValue || SetupApiDetail(f, "LocalTime") != "2015-07-01T10:00:00.000" ||
                        !f.ParserNote.Contains(TreeTimeZoneRules.ActiveControlSetUnknown) || store.NormalizationIncomplete ||
                        data.LoadWarnings.Count != 1 || !data.LoadWarnings[0].Contains("because " + TreeTimeZoneRules.ActiveControlSetUnknown))
                        return LogFailCheck(log, "SetupApi_ControlSet", "variant " + variant + ": " + (f == null ? "no fact" : f.ParserNote));
                }

                // A rotated name over 128 characters is a skipped log: incomplete marker, cache identity and a bounded warning.
                string longName = "setupapi.dev." + new string('x', 20) + "\u202E" + new string('y', 120) + ".log";
                if (WindowsTreeIntake.IsSetupApiLogName(longName) || !WindowsTreeIntake.IsOverlongSetupApiLogName(longName) ||
                    WindowsTreeIntake.IsOverlongSetupApiLogName("setupapi.dev." + new string('x', 130) + ".txt") ||
                    !WindowsTreeIntake.IsWindowsArtifactPath("C/Windows/INF/" + longName))
                    return LogFailCheck(log, "SetupApi_LongName", "classification");
                var warnings = new List<string>();
                var files = new List<EvidenceFile>
                {
                    new EvidenceFile { RelPath = "C/Windows/System32/config/SYSTEM", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "C/Windows/INF/setupapi.dev.log", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "C/Windows/INF/" + longName, SizeBytes = 10 }
                };
                WindowsTree tree = WindowsTreeIntake.Inspect(@"C:\ev", files, warnings);
                string warning = warnings.FirstOrDefault(w => w.Contains("names over 128 characters")) ?? "";
                if (tree == null || tree.SetupApiLogFiles.Count != 1 || !tree.SetupApiLogsIncomplete ||
                    tree.SetupApiSkippedLogs.Count != 1 || tree.SetupApiSkippedLogs[0] != "C/Windows/INF/" + longName ||
                    !warning.Contains("skipped 1 file(s) with names over 128 characters: setupapi.dev.xxxx") ||
                    warning.Contains("\u202E") || warning.Contains(new string('y', 60)) || warning.Length > 300)
                    return LogFailCheck(log, "SetupApi_LongName", "intake: " + string.Join(" | ", warnings.ToArray()));
                var data2 = new CaseData { WindowsTree = tree };
                var plain = new CaseData { WindowsTree = WindowsTreeIntake.Inspect(@"C:\ev", files.Take(2).ToList(), new List<string>()) };
                if (FactStoreBuildCoordinator.BuildConfigFingerprint(data2) == FactStoreBuildCoordinator.BuildConfigFingerprint(plain))
                    return LogFailCheck(log, "SetupApi_LongName", "cache identity");
                return true;
            }
            finally { TryDeleteDir(root); }
        }

        /// <summary>Round 5: unconverted times count only facts that the text budget let through.</summary>
        private static bool TreeSetupApi_UnconvertedCountsAddedFacts(StringBuilder log, string root)
        {
            string text = SetupApiSection(@"USBSTOR\Disk&Ven_U&Prod_U\U1&0", "2015/07/01 10:00:00", "SUCCESS") +
                SetupApiSection(@"USBSTOR\Disk&Ven_U&Prod_U\" + new string('U', 200) + "&0", "2015/07/02 10:00:00", "SUCCESS");
            byte[] bytes = Encoding.ASCII.GetBytes(text);
            string logPath = Path.Combine(root, "setupapi.dev.log");
            // No SYSTEM hive: both times stay local. First measure the first fact, then allow exactly its size with the incomplete note.
            CaseData full = SetupApiCase(null, new KeyValuePair<string, byte[]>(logPath, bytes));
            List<Fact> all = SetupApiFacts(full);
            if (all.Count != 2 || full.LoadWarnings.Count != 1 || !full.LoadWarnings[0].Contains("2 install time(s) kept as local time only"))
                return LogFailCheck(log, "SetupApi_Unconverted", "baseline: " + string.Join(" | ", full.LoadWarnings.ToArray()));
            long firstCost = IR_Collect.Analysis.Correlation.Normalizers.ScheduledTaskXmlReader.FactTextCost(all[0]) + 2L * (1 + TreeSetupApiFacts.IncompleteNote.Length);
            CaseData limited = SetupApiCase(null, new KeyValuePair<string, byte[]>(logPath, bytes));
            List<Fact> kept;
            try
            {
                TreeSetupApiFacts.MaxTextBytesForTest = firstCost;
                kept = SetupApiFacts(limited);
            }
            finally { TreeSetupApiFacts.MaxTextBytesForTest = null; }
            if (kept.Count != 1 || TaskEntity(kept[0], "DeviceSerial") != "U1" || limited.LoadWarnings.Count != 1 ||
                !limited.LoadWarnings[0].Contains("text budget 1") || !limited.LoadWarnings[0].Contains("; 1 install time(s) kept as local time only"))
                return LogFailCheck(log, "SetupApi_Unconverted", kept.Count + " " + string.Join(" | ", limited.LoadWarnings.ToArray()));
            return true;
        }

        /// <summary>Round 4: the fact-limit warning claims every device's earliest section only when that is true.</summary>
        private static bool TreeSetupApi_EarliestWarningWording(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectSetupApiR4w_");
            try
            {
                string hive = SetupApiSystemHive(root, 480, -60, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), null);
                const string cls = "Disk&Ven_V&Prod_P";
                Func<string, string> warning = delegate(string text)
                {
                    CaseData data = SetupApiCase(hive, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), Encoding.ASCII.GetBytes(text)));
                    SetupApiFacts(data);
                    return data.LoadWarnings.Count == 1 ? data.LoadWarnings[0] : "warnings: " + data.LoadWarnings.Count;
                };
                string twoDevices = SetupApiSection(@"USBSTOR\" + cls + @"\SA&0", "2015/07/01 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SB&0", "2015/07/02 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SB&0", "2015/06/01 10:00:00", "SUCCESS");
                string oneDevice = SetupApiSection(@"USBSTOR\" + cls + @"\SA&0", "2015/07/01 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SA&0", "2015/07/02 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SA&0", "2015/06/01 10:00:00", "SUCCESS");
                // Device limit 2, fact limit 3: SC's only section is kept at first, then displaced when SA's earlier
                // section (after the cap) becomes SA's priority section.
                string displacing = SetupApiSection(@"USBSTOR\" + cls + @"\SA&0", "2015/07/01 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SB&0", "2015/07/02 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SC&0", "2015/07/03 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SA&0", "2015/06/01 10:00:00", "SUCCESS");
                string beyondLimit, priorityCapped, budgetDropped, allKept, displaced;
                List<Fact> displacedFacts;
                try
                {
                    // Device limit 1: SB is not tracked and its dropped 06-01 section was its earliest.
                    TreeSetupApiFacts.MaxEarliestDevicesForTest = 1;
                    TreeSetupApiFacts.MaxFactsForTest = 2;
                    beyondLimit = warning(twoDevices);
                    TreeSetupApiFacts.MaxEarliestDevicesForTest = 2;
                    TreeSetupApiFacts.MaxFactsForTest = 3;
                    CaseData displacedCase = SetupApiCase(hive, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), Encoding.ASCII.GetBytes(displacing)));
                    displacedFacts = SetupApiFacts(displacedCase);
                    displaced = displacedCase.LoadWarnings.Count == 1 ? displacedCase.LoadWarnings[0] : "warnings: " + displacedCase.LoadWarnings.Count;
                    TreeSetupApiFacts.MaxEarliestDevicesForTest = null;
                    // More devices than the fact limit: one device's earliest section cannot be kept.
                    TreeSetupApiFacts.MaxFactsForTest = 1;
                    priorityCapped = warning(twoDevices);
                    // The text budget drops the kept earliest section.
                    TreeSetupApiFacts.MaxFactsForTest = 2;
                    TreeSetupApiFacts.MaxTextBytesForTest = 1;
                    budgetDropped = warning(oneDevice);
                    TreeSetupApiFacts.MaxTextBytesForTest = null;
                    allKept = warning(oneDevice);
                }
                finally
                {
                    TreeSetupApiFacts.MaxEarliestDevicesForTest = null;
                    TreeSetupApiFacts.MaxFactsForTest = null;
                    TreeSetupApiFacts.MaxTextBytesForTest = null;
                }
                string partly = "install sections beyond the 4,096-fact limit 1" + TreeSetupApiFacts.EarliestPartlyKeptNote;
                if (!beyondLimit.Contains(partly) || !priorityCapped.Contains("install sections beyond the 4,096-fact limit 2" + TreeSetupApiFacts.EarliestPartlyKeptNote) ||
                    !budgetDropped.Contains(partly) || !budgetDropped.Contains("text budget 2") ||
                    !allKept.Contains("install sections beyond the 4,096-fact limit 1" + TreeSetupApiFacts.EarliestKeptNote))
                    return LogFailCheck(log, "SetupApi_EarliestWording", beyondLimit + " || " + priorityCapped + " || " + budgetDropped + " || " + allKept);
                if (displacedFacts.Count != 3 || displacedFacts.Any(f => TaskEntity(f, "DeviceSerial") == "SC") ||
                    !displacedFacts.Any(f => TaskEntity(f, "DeviceSerial") == "SA" && f.Time == new DateTime(2015, 6, 1, 17, 0, 0, DateTimeKind.Utc)) ||
                    !displaced.Contains(partly))
                    return LogFailCheck(log, "SetupApi_EarliestWording", "displacement: " + displaced);
                return TreeSetupApi_UnconvertedCountsAddedFacts(log, root);
            }
            finally { TryDeleteDir(root); }
        }
    }
}
#endif
