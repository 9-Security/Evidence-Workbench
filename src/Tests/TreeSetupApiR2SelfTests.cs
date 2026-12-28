#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        // Literal values of a real US Eastern SYSTEM hive (CFReDS): TIME_FIELDS, March 2nd Sunday and November 1st Sunday at 02:00.
        private static readonly byte[] SetupApiEasternDaylightStart = { 0x00, 0x00, 0x03, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        private static readonly byte[] SetupApiEasternStandardStart = { 0x00, 0x00, 0x0b, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

        private static bool SetupApiConverts(TreeTimeZoneRules rules, DateTime local, DateTime expectedUtc, bool transition)
        {
            DateTime utc;
            int offset;
            string note, problem;
            return rules != null && rules.TryToUtc(local, out utc, out offset, out note, out problem) &&
                utc == DateTime.SpecifyKind(expectedUtc, DateTimeKind.Utc) && (note == TreeTimeZoneRules.TransitionNote) == transition;
        }

        /// <summary>Round 2: TIME_FIELDS layout, StandardBias without dates, and bias limits.</summary>
        private static bool TreeSetupApi_TimeFieldsAndBiasLimits(StringBuilder log)
        {
            string problem;
            TreeTimeZoneRules eastern = TreeTimeZoneRules.Create(300, 0, -60, SetupApiEasternStandardStart, SetupApiEasternDaylightStart, false, out problem);
            if (eastern == null || !eastern.HasDaylight || eastern.DaylightStart.Month != 3 || eastern.DaylightStart.Day != 2 ||
                eastern.DaylightStart.Hour != 2 || eastern.DaylightStart.DayOfWeek != 0 || eastern.StandardStart.Month != 11 || eastern.StandardStart.Day != 1)
                return LogFailCheck(log, "SetupApi_TimeFields", "CFReDS bytes not read as TIME_FIELDS: " + problem);
            if (!SetupApiConverts(eastern, new DateTime(2015, 3, 23, 14, 31, 12), new DateTime(2015, 3, 23, 18, 31, 12), false) ||
                !SetupApiConverts(eastern, new DateTime(2015, 1, 10, 12, 0, 0), new DateTime(2015, 1, 10, 17, 0, 0), false) ||
                !SetupApiConverts(eastern, new DateTime(2015, 3, 8, 3, 30, 0), new DateTime(2015, 3, 8, 7, 30, 0), false) ||
                !SetupApiConverts(eastern, new DateTime(2015, 3, 8, 2, 30, 0), new DateTime(2015, 3, 8, 7, 30, 0), true))
                return LogFailCheck(log, "SetupApi_TimeFields", "CFReDS US Eastern conversion");

            // StandardBias is ignored without transition dates, as Windows does.
            TreeTimeZoneRules noDates = TreeTimeZoneRules.Create(300, 60, -60, new byte[16], new byte[16], false, out problem);
            if (noDates == null || noDates.HasDaylight || !SetupApiConverts(noDates, new DateTime(2015, 7, 1, 12, 0, 0), new DateTime(2015, 7, 1, 17, 0, 0), false))
                return LogFailCheck(log, "SetupApi_TimeFields", "StandardBias without dates");

            // Bias limits [-840, 720] for Bias, Bias+StandardBias and Bias+DaylightBias, without int overflow.
            Func<int, int?, int?, bool, string> reason = delegate(int bias, int? std, int? dst, bool dates)
            {
                string why;
                TreeTimeZoneRules r = dates
                    ? TreeTimeZoneRules.Create(bias, std, dst, SetupApiEasternStandardStart, SetupApiEasternDaylightStart, false, out why)
                    : TreeTimeZoneRules.Create(bias, std, dst, new byte[16], new byte[16], false, out why);
                return r == null ? why ?? "null" : "ok";
            };
            if (reason(-840, 0, 0, false) != "ok" || reason(720, 0, 0, false) != "ok" ||
                reason(721, 0, 0, false) != "Bias out of range" || reason(-841, 0, 0, false) != "Bias out of range" ||
                reason(int.MinValue, 0, 0, false) != "Bias out of range" || reason(int.MaxValue, 0, 0, true) != "Bias out of range" ||
                reason(700, 60, -60, true) != "Bias plus StandardBias out of range" ||
                reason(0, int.MinValue, -60, true) != "Bias plus StandardBias out of range" ||
                reason(-800, 0, -60, true) != "Bias plus DaylightBias out of range" ||
                reason(300, 0, int.MaxValue, true) != "Bias plus DaylightBias out of range" ||
                reason(300, int.MaxValue, -60, false) != "ok")
                return LogFailCheck(log, "SetupApi_BiasLimits", "range checks");

            // The same bytes read from a SYSTEM hive.
            string root = CreateTempDir("IRCollectSetupApiEst_");
            try
            {
                string hive = SetupApiSystemHive(root, 300, -60, SetupApiEasternStandardStart, SetupApiEasternDaylightStart, null);
                string section = SetupApiSection(@"USBSTOR\" + SetupApiClass + @"\" + SetupApiInstance, "2015/03/23 14:31:12.000", "SUCCESS");
                List<Fact> facts = SetupApiFacts(SetupApiCase(hive, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), Encoding.ASCII.GetBytes(section))));
                if (facts.Count != 1 || facts[0].Time != new DateTime(2015, 3, 23, 18, 31, 12, DateTimeKind.Utc) || SetupApiDetail(facts[0], "UtcOffsetMinutes") != "-240")
                    return LogFailCheck(log, "SetupApi_TimeFields", "CFReDS bytes from a hive");
                return true;
            }
            finally { TryDeleteDir(root); }
        }

        /// <summary>Round 2: invalid UTF-8 costs no exception per line; overlong headers close the section.</summary>
        private static bool TreeSetupApi_ReaderHardening(StringBuilder log)
        {
            if (!TreeSetupApiLineReader.IsValidUtf8(new byte[] { 0x41, 0xC3, 0xA9 }, 0, 3) ||
                !TreeSetupApiLineReader.IsValidUtf8(new byte[] { 0xF0, 0x9F, 0x98, 0x80 }, 0, 4) ||
                TreeSetupApiLineReader.IsValidUtf8(new byte[] { 0xC0, 0x80 }, 0, 2) ||
                TreeSetupApiLineReader.IsValidUtf8(new byte[] { 0xED, 0xA0, 0x80 }, 0, 3) ||
                TreeSetupApiLineReader.IsValidUtf8(new byte[] { 0xF4, 0x90, 0x80, 0x80 }, 0, 4) ||
                TreeSetupApiLineReader.IsValidUtf8(new byte[] { 0xE2, 0x82 }, 0, 2) ||
                TreeSetupApiLineReader.IsValidUtf8(new byte[] { 0xFF }, 0, 1))
                return LogFailCheck(log, "SetupApi_Utf8", "validator");

            string root = CreateTempDir("IRCollectSetupApiRd_");
            try
            {
                string system = SetupApiSystemHive(root, 480, -60, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), null);
                // 1.5 million invalid UTF-8 lines, half of them section markers that are decoded.
                var ms = new MemoryStream();
                byte[] shortBad = { (byte)'>', 0xFF, 0x0A };
                byte[] markerBad = { (byte)'>', (byte)'>', (byte)'>', 0xFF, 0xFE, 0x0D, 0x0A };
                for (int i = 0; i < 750000; i++)
                {
                    ms.Write(shortBad, 0, shortBad.Length);
                    ms.Write(markerBad, 0, markerBad.Length);
                }
                byte[] tail = Encoding.ASCII.GetBytes(SetupApiSection(@"USBSTOR\" + SetupApiClass + @"\" + SetupApiInstance, "2015/07/01 10:00:00", "SUCCESS"));
                ms.Write(tail, 0, tail.Length);
                CaseData data = SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), ms.ToArray()));
                Stopwatch watch = Stopwatch.StartNew();
                List<Fact> facts = SetupApiFacts(data);
                watch.Stop();
                if (facts.Count != 1 || watch.Elapsed.TotalSeconds > 30)
                    return LogFailCheck(log, "SetupApi_Utf8", "facts " + facts.Count + " in " + watch.Elapsed.TotalSeconds + " s");

                // The reader returns an overlong marker line's prefix.
                byte[] longLine = Encoding.ASCII.GetBytes(">>>  [Device Install - USBSTOR\\" + new string('Z', 70000) + "]\r\nnext\r\n");
                var reader = new TreeSetupApiLineReader(new MemoryStream(longLine), TreeSetupApiFacts.MaxLineBytes);
                string text;
                if (reader.Next(out text) != TreeSetupApiLineReader.Kind.Overlong || text == null ||
                    !text.StartsWith(">>>  [Device Install", StringComparison.Ordinal) || text.Length != TreeSetupApiLineReader.OverlongPrefixBytes ||
                    reader.Next(out text) != TreeSetupApiLineReader.Kind.Ignored || reader.Next(out text) != TreeSetupApiLineReader.Kind.Eof)
                    return LogFailCheck(log, "SetupApi_Overlong", "reader prefix");

                // An overlong header ends the open section: its Section start and status never attach to the device before it.
                string closed = ">>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_A&Prod_A\\A1&0]\r\n" +
                    ">>>  Section start 2015/07/01 10:00:00\r\n     dvi: something\r\n" +
                    ">>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_Z&Prod_Z\\" + new string('Z', 70000) + "&0]\r\n" +
                    ">>>  Section start 2015/07/02 10:00:00\r\n<<<  Section end 2015/07/02 10:00:01\r\n<<<  [Exit status: NEXT_DEVICE]\r\n";
                CaseData closedCase = SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), Encoding.ASCII.GetBytes(closed)));
                facts = SetupApiFacts(closedCase);
                if (facts.Count != 1 || TaskEntity(facts[0], "DeviceSerial") != "A1" || TaskEntity(facts[0], "InstallStatus") != null ||
                    facts[0].Time != new DateTime(2015, 7, 1, 17, 0, 0, DateTimeKind.Utc) || !facts[0].ParserNote.Contains(TreeSetupApiFacts.IncompleteNote))
                    return LogFailCheck(log, "SetupApi_Overlong", "section not closed: " + string.Join(" | ", facts.Select(f => f.Details).ToArray()));

                // A header followed by a blank line is not a section, even when Section start comes next.
                string gap = ">>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_G&Prod_G\\GAP1&0]\r\n\r\n>>>  Section start 2015/07/01 10:00:00\r\n";
                CaseData gapCase = SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), Encoding.ASCII.GetBytes(gap)));
                if (SetupApiFacts(gapCase).Count != 0 || gapCase.LoadWarnings.Count != 1 ||
                    !gapCase.LoadWarnings[0].Contains("install headers not followed by a Section start line 1"))
                    return LogFailCheck(log, "SetupApi_Header", "header gap: " + string.Join(" | ", gapCase.LoadWarnings.ToArray()));
                return true;
            }
            finally { TryDeleteDir(root); }
        }

        /// <summary>Round 2: caps keep each device's earliest section; truncated identities; RawRef and SourceFile; intake duplicates; cache inputs.</summary>
        private static bool TreeSetupApi_EarliestAndIdentity(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectSetupApiEa_");
            try
            {
                string system = SetupApiSystemHive(root, 480, -60, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), null);
                const string cls = "Disk&Ven_V&Prod_P";
                string text = SetupApiSection(@"USBSTOR\" + cls + @"\SA&0", "2015/07/05 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SB&0", "2015/07/01 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SA&0", "2015/06/15 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SC&0", "2015/07/02 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SA&0", "2015/06/01 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SB&0", "2015/08/01 10:00:00", "SUCCESS");
                List<Fact> facts;
                CaseData capped;
                try
                {
                    TreeSetupApiFacts.MaxFactsForTest = 3;
                    capped = SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), Encoding.ASCII.GetBytes(text)));
                    facts = SetupApiFacts(capped);
                }
                finally { TreeSetupApiFacts.MaxFactsForTest = null; }
                DateTime aFirst = new DateTime(2015, 6, 1, 17, 0, 0, DateTimeKind.Utc);
                if (facts.Count != 3 || !facts.Any(f => TaskEntity(f, "DeviceSerial") == "SA" && f.Time == aFirst) ||
                    !facts.Any(f => TaskEntity(f, "DeviceSerial") == "SB" && f.Time == new DateTime(2015, 7, 1, 17, 0, 0, DateTimeKind.Utc)) ||
                    !facts.Any(f => TaskEntity(f, "DeviceSerial") == "SC") ||
                    facts.Any(f => !f.ParserNote.Contains(TreeSetupApiFacts.IncompleteNote)) ||
                    capped.LoadWarnings.Count != 1 || !capped.LoadWarnings[0].Contains("install sections beyond the 4,096-fact limit 3 (the earliest section of each device was kept)"))
                    return LogFailCheck(log, "SetupApi_Earliest", string.Join(" | ", facts.Select(f => f.Details).ToArray()) + " || " + string.Join(" | ", capped.LoadWarnings.ToArray()));

                // GH-USB-001 shows the earliest kept install and says the list may be incomplete.
                DateTime c0 = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                var inputs = new List<Fact> { VolumeInput("removable", "1234ABCD", "STICK"), DeviceInput("DeviceLastConnected", cls, "SA", "V P USB Device", c0) };
                inputs.AddRange(facts);
                GuidedHuntRuleMatch m = MediaMatch(inputs.ToArray());
                if (m == null || !m.Summary.Contains(" first=" + aFirst.ToString("o") + " (setupapi list may be incomplete)") ||
                    !m.Explanation.Contains("an earlier install may be missing"))
                    return LogFailCheck(log, "SetupApi_Earliest", "GH-USB-001: " + (m == null ? "no match" : m.Summary));

                // Two serials sharing a 1,024-character prefix are kept as facts but never joined.
                string prefix = new string('Q', 1024);
                string longText = SetupApiSection(@"USBSTOR\" + cls + @"\" + prefix + "A&0", "2015/07/01 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\" + prefix + "B&0", "2015/07/02 10:00:00", "SUCCESS");
                CaseData longCase = SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), Encoding.ASCII.GetBytes(longText)));
                List<Fact> longFacts = SetupApiFacts(longCase);
                if (longFacts.Count != 2 || longFacts.Any(f => TaskEntity(f, "DeviceSerial") != prefix || !f.ParserNote.Contains(TreeSetupApiFacts.IdentityTruncatedNote) ||
                    SetupApiDetail(f, "IdentityTruncated") != "true" || f.ParserNote.Contains(TreeSetupApiFacts.IncompleteNote)))
                    return LogFailCheck(log, "SetupApi_Identity", "truncated facts: " + longFacts.Count);
                var joinInputs = new List<Fact> { VolumeInput("removable", "1234ABCD", "STICK"), DeviceInput("DeviceLastConnected", cls, prefix, "Q USB Device", c0) };
                joinInputs.AddRange(longFacts);
                m = MediaMatch(joinInputs.ToArray());
                if (m == null || m.Summary.Contains("first=") || longFacts.Any(f => m.FactIds.Contains(f.Id)))
                    return LogFailCheck(log, "SetupApi_Identity", "truncated identity joined: " + (m == null ? "no match" : m.Summary));

                // RawRef keeps its line suffix and SourceFile is bounded and sanitized for a long, hostile path.
                string longPath = "C/" + new string('p', 2000) + "\u202E/Windows/INF/setupapi.dev.log";
                string file = Path.Combine(root, "long.bin");
                File.WriteAllBytes(file, Encoding.ASCII.GetBytes("\r\n" + SetupApiSection(@"USBSTOR\" + cls + @"\SR&0", "2015/07/01 10:00:00", "SUCCESS")));
                var tree = new WindowsTree { SystemHivePath = system };
                tree.SetupApiLogFiles.Add(new TreeTaskFile { FilePath = file, OriginalPath = longPath, RelativePath = "" });
                facts = SetupApiFacts(new CaseData { WindowsTree = tree });
                if (facts.Count != 1 || !facts[0].RawRef.EndsWith(":2", StringComparison.Ordinal) || facts[0].RawRef.Length > 1024 ||
                    facts[0].SourceFile.Length > 1024 || facts[0].SourceFile.Contains("\u202E") ||
                    facts[0].SourceFile != ShellItemHelpers.BoundAndSanitize(longPath, 1024))
                    return LogFailCheck(log, "SetupApi_RawRef", facts.Count == 0 ? "no fact" : facts[0].RawRef.Length + " " + facts[0].SourceFile.Length);

                return TreeSetupApi_IntakeDuplicatesAndCache(log, root);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeSetupApi_IntakeDuplicatesAndCache(StringBuilder log, string root)
        {
            if (WindowsTreeIntake.SetupApiRotationStamp("setupapi.dev.20240824_051237.log") != "20240824051237" ||
                WindowsTreeIntake.SetupApiRotationStamp("SETUPAPI.DEV.20240824_051237.LOG") != "20240824051237" ||
                WindowsTreeIntake.SetupApiRotationStamp("setupapi.dev.2024082_40512370.log") != null ||
                WindowsTreeIntake.SetupApiRotationStamp("setupapi.dev.log") != null)
                return LogFailCheck(log, "SetupApi_Intake", "rotation stamp");

            // An oversize copy of the same name never displaces a usable copy.
            var warnings = new List<string>();
            var files = new List<EvidenceFile>
            {
                new EvidenceFile { RelPath = "C/Windows/System32/config/SYSTEM", SizeBytes = 10 },
                new EvidenceFile { RelPath = "C/Windows/INF/setupapi.dev.log", SizeBytes = WindowsTreeIntake.MaxSetupApiLogBytes + 1 },
                new EvidenceFile { RelPath = "C/Windows/inf/setupapi.dev.log", SizeBytes = 100 }
            };
            WindowsTree tree = WindowsTreeIntake.Inspect(@"C:\ev", files, warnings);
            if (tree == null || tree.SetupApiLogFiles.Count != 1 || tree.SetupApiLogFiles[0].OriginalPath != "C/Windows/inf/setupapi.dev.log" ||
                tree.SetupApiLogsIncomplete || !warnings.Any(w => w.Contains("1 file(s) larger than 64 MiB: C/Windows/INF/setupapi.dev.log")))
                return LogFailCheck(log, "SetupApi_Intake", "duplicate: " + (tree == null ? "null" : tree.SetupApiLogFiles.Count + " " + string.Join(" | ", warnings.ToArray())));

            // The SYSTEM hive and every rotated log are fact store inputs, so changing either one alone changes the manifest.
            string dir = Path.Combine(root, "cache");
            Directory.CreateDirectory(dir);
            string system = SetupApiSystemHive(dir, 480, -60, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), null);
            CaseData data = SetupApiCase(system,
                new KeyValuePair<string, byte[]>(Path.Combine(dir, "setupapi.dev.20150101_000000.log"), Encoding.ASCII.GetBytes("old")),
                new KeyValuePair<string, byte[]>(Path.Combine(dir, "setupapi.dev.log"), Encoding.ASCII.GetBytes("now")));
            data.ExtractPath = dir;
            string rotated = data.WindowsTree.SetupApiLogFiles[0].FilePath;
            Func<string, string> sha = delegate(string path)
            {
                FactStoreInputFingerprint input = FactStoreBuildCoordinator.BuildInputManifest(data).FirstOrDefault(x => x.FullPath == path);
                return input == null ? null : input.Sha256 + "/" + input.Size;
            };
            string systemBefore = sha(system), rotatedBefore = sha(rotated);
            if (systemBefore == null || rotatedBefore == null)
                return LogFailCheck(log, "SetupApi_Cache", "inputs missing from the manifest");
            File.WriteAllBytes(rotated, Encoding.ASCII.GetBytes("OLD"));
            if (sha(rotated) == rotatedBefore || sha(system) != systemBefore)
                return LogFailCheck(log, "SetupApi_Cache", "rotated log change not seen");
            byte[] hive = File.ReadAllBytes(system);
            hive[hive.Length - 1] ^= 0x5A;
            File.WriteAllBytes(system, hive);
            if (sha(system) == systemBefore)
                return LogFailCheck(log, "SetupApi_Cache", "SYSTEM hive change not seen");
            return true;
        }
    }
}
#endif
