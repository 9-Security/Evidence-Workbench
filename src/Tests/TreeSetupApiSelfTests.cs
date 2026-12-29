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
        private const string SetupApiClass = "Disk&Ven_SanDisk&Prod_Cruzer_Fit&Rev_2.01";
        private const string SetupApiInstance = "4C530012450531101593&0";
        private const string SetupApiSerial = "4C530012450531101593";
        private const string SetupApiOrig = "C/Windows/INF/setupapi.dev.log";

        // TIME_FIELDS as stored under Control\TimeZoneInformation: Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday.
        private static byte[] SetupApiTimeFields(int year, int month, int dayOfWeek, int day, int hour)
        {
            var data = new byte[16];
            int[] fields = { year, month, day, hour, 0, 0, 0, dayOfWeek };
            for (int i = 0; i < fields.Length; i++)
            {
                data[2 * i] = (byte)(fields[i] & 0xFF);
                data[2 * i + 1] = (byte)((fields[i] >> 8) & 0xFF);
            }
            return data;
        }

        private static TreeTimeZoneRules SetupApiPacific()
        {
            string problem;
            return TreeTimeZoneRules.Create(480, 0, -60, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), false, out problem);
        }

        private static string SetupApiSystemHive(string root, int bias, int daylightBias, byte[] standardStart, byte[] daylightStart, uint? dynamicDisabled)
        {
            var b = new SyntheticRegfBuilder();
            b.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            SyntheticRegfKey tz = b.Root.EnsurePath(@"ControlSet001\Control\TimeZoneInformation")
                .AddValue(SyntheticRegfValue.Dword("Bias", unchecked((uint)bias)))
                .AddValue(SyntheticRegfValue.Dword("StandardBias", 0u))
                .AddValue(SyntheticRegfValue.Dword("DaylightBias", unchecked((uint)daylightBias)))
                .AddValue(SyntheticRegfValue.Binary("StandardStart", standardStart))
                .AddValue(SyntheticRegfValue.Binary("DaylightStart", daylightStart))
                .AddValue(SyntheticRegfValue.Sz("TimeZoneKeyName", "Pacific Standard Time"));
            if (dynamicDisabled.HasValue) tz.AddValue(SyntheticRegfValue.Dword("DynamicDaylightTimeDisabled", dynamicDisabled.Value));
            return b.WriteTo(Path.Combine(root, "SYSTEM"));
        }

        private static string SetupApiSection(string id, string start, string status)
        {
            var sb = new StringBuilder();
            sb.Append(">>>  [Device Install (Hardware initiated) - " + id + "]\r\n");
            if (start != null) sb.Append(">>>  Section start " + start + "\r\n");
            sb.Append("     ump: Creating Install Process: DrvInst.exe 18:30:22.130\r\n");
            sb.Append("     ndv: Retrieving device info...\r\n");
            if (status != null) sb.Append("<<<  Section end " + (start ?? "") + "\r\n<<<  [Exit status: " + status + "]\r\n");
            sb.Append("\r\n");
            return sb.ToString();
        }

        private static CaseData SetupApiCase(string systemHive, params KeyValuePair<string, byte[]>[] logs)
        {
            var tree = new WindowsTree { SystemHivePath = systemHive, SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM" };
            foreach (KeyValuePair<string, byte[]> log in logs)
            {
                string path = log.Key + ".bin";
                File.WriteAllBytes(path, log.Value);
                tree.SetupApiLogFiles.Add(new TreeTaskFile { FilePath = path, OriginalPath = "C/Windows/INF/" + Path.GetFileName(log.Key), RelativePath = "" });
            }
            return new CaseData { WindowsTree = tree };
        }

        private static List<Fact> SetupApiFacts(CaseData data)
        {
            var store = new FactStore();
            TreeSetupApiFacts.Load(data, store);
            return store.Facts;
        }

        private static string SetupApiDetail(Fact f, string key)
        {
            foreach (string part in (f.Details ?? "").Split(new[] { "; " }, StringSplitOptions.None))
                if (part.StartsWith(key + "=", StringComparison.Ordinal)) return part.Substring(key.Length + 1);
            return null;
        }

        private static bool TreeSetupApi_UsbInstallsAndPacificTime(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectSetupApi_");
            try
            {
                string system = SetupApiSystemHive(root, 480, -60, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), null);
                string text = "[Device Install Log]\r\n     OS Version = 6.1.7601\r\n[BeginLog]\r\n\r\n[Boot Session: 2015/07/01 09:00:00.000]\r\n\r\n" +
                    SetupApiSection(@"USBSTOR\" + SetupApiClass + @"\" + SetupApiInstance, "2015/07/01 10:00:00.123", "SUCCESS") +
                    SetupApiSection(@"USB\VID_0781&PID_5571\4C530012450531101593", "2015/07/01 10:00:01.000", "SUCCESS") +
                    SetupApiSection(@"usbstor\CdRom&Ven_Generic&Prod_Flash&Rev_8.07\7&12345678&0", "2015/01/15 10:00:00", null);
                CaseData data = SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), Encoding.UTF8.GetBytes(text)));
                List<Fact> facts = SetupApiFacts(data);
                if (data.LoadWarnings.Count != 0) return LogFailCheck(log, "SetupApi_Pacific", "warnings: " + string.Join(" | ", data.LoadWarnings.ToArray()));
                if (facts.Count != 2) return LogFailCheck(log, "SetupApi_Pacific", "expected 2 facts, got " + facts.Count);

                Fact summer = facts[0];
                bool ok = summer.Source == "SetupApi" && summer.Action == "DeviceInstallStarted" && summer.Id == "TreeSetupApi_0" &&
                    summer.Time == new DateTime(2015, 7, 1, 17, 0, 0, 123, DateTimeKind.Utc) && summer.Time.Kind == DateTimeKind.Utc &&
                    summer.TimeKind == FactTimeMetadata.EventTimeKind && summer.TimeConfidence == FactTimeMetadata.MediumConfidence &&
                    !summer.FallbackUsed && summer.ParseLevel == FactProvenanceMetadata.StructuredParseLevel &&
                    summer.SourceFile == SetupApiOrig && summer.RawRef == SetupApiOrig + ":7" &&
                    TaskEntity(summer, "DeviceClass") == SetupApiClass && TaskEntity(summer, "DeviceVendor") == "SanDisk" &&
                    TaskEntity(summer, "DeviceProduct") == "Cruzer_Fit" && TaskEntity(summer, "DeviceRevision") == "2.01" &&
                    TaskEntity(summer, "DeviceSerial") == SetupApiSerial && TaskEntity(summer, "SerialUnique") == "true" &&
                    TaskEntity(summer, "InstallStatus") == "SUCCESS" &&
                    SetupApiDetail(summer, "LocalTime") == "2015-07-01T10:00:00.123" && SetupApiDetail(summer, "UtcOffsetMinutes") == "-420" &&
                    SetupApiDetail(summer, "InstallStatus") == "SUCCESS" &&
                    summer.ParserNote.Contains(TreeSetupApiFacts.ConvertedNote) && !summer.ParserNote.Contains(TreeTimeZoneRules.TransitionNote);
                if (!ok) return LogFailCheck(log, "SetupApi_Pacific", "summer fact: " + summer.Time.ToString("o") + " " + summer.Details + " | " + summer.RawRef);

                // Registry helpers give the same values the UsbDevice facts carry; a truncated last section has no status.
                Fact winter = facts[1];
                ok = winter.Time == new DateTime(2015, 1, 15, 18, 0, 0, DateTimeKind.Utc) && SetupApiDetail(winter, "UtcOffsetMinutes") == "-480" &&
                    TaskEntity(winter, "DeviceClass") == "CdRom&Ven_Generic&Prod_Flash&Rev_8.07" && TaskEntity(winter, "DeviceSerial") == "7&12345678" &&
                    TaskEntity(winter, "SerialUnique") == "false" && TaskEntity(winter, "InstallStatus") == null && SetupApiDetail(winter, "InstallStatus") == null;
                if (!ok) return LogFailCheck(log, "SetupApi_Pacific", "winter fact: " + winter.Time.ToString("o") + " " + winter.Details);

                // The whole fact store keeps the UTC times and the warning prefix counts as a normalization warning.
                data.ExtractPath = root;
                FactStore built = FactStore.BuildFromCase(data);
                if (built.Facts.Count(f => f.Source == "SetupApi") != 2 || built.Facts.First(f => f.Source == "SetupApi").Time != summer.Time)
                    return LogFailCheck(log, "SetupApi_Pacific", "BuildFromCase lost or shifted SetupApi facts");
                if (!FactStoreBuildCoordinator.IsNormalizationWarning(TreeSetupApiFacts.WarningPrefix + "skips and issues: x."))
                    return LogFailCheck(log, "SetupApi_Pacific", "warning prefix not classified");
                if (!CaseManager.EnumerateFactStoreSourcePaths(data, null, null, false).Any(p => p.EndsWith("setupapi.dev.log.bin", StringComparison.Ordinal)))
                    return LogFailCheck(log, "SetupApi_Pacific", "setupapi log missing from fact store inputs");
                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeSetupApi_TimeZoneRules(StringBuilder log)
        {
            string problem, note;
            DateTime utc;
            int offset;
            TreeTimeZoneRules pacific = SetupApiPacific();
            if (pacific == null || !pacific.HasDaylight) return LogFailCheck(log, "SetupApi_Tz", "Pacific rules rejected");
            // 2015: DST from Sunday 8 March 02:00 to Sunday 1 November 02:00.
            Func<TreeTimeZoneRules, DateTime, DateTime, int, bool, bool> check = delegate(TreeTimeZoneRules r, DateTime local, DateTime expected, int expectedOffset, bool transition)
            {
                return r.TryToUtc(local, out utc, out offset, out note, out problem) && utc == expected && utc.Kind == DateTimeKind.Utc &&
                    offset == expectedOffset && (note == TreeTimeZoneRules.TransitionNote) == transition;
            };
            if (!check(pacific, new DateTime(2015, 3, 8, 1, 59, 0), new DateTime(2015, 3, 8, 9, 59, 0), -480, false) ||
                !check(pacific, new DateTime(2015, 3, 8, 2, 30, 0), new DateTime(2015, 3, 8, 10, 30, 0), -480, true) ||
                !check(pacific, new DateTime(2015, 3, 8, 3, 0, 0), new DateTime(2015, 3, 8, 10, 0, 0), -420, false) ||
                !check(pacific, new DateTime(2015, 11, 1, 0, 59, 0), new DateTime(2015, 11, 1, 7, 59, 0), -420, false) ||
                !check(pacific, new DateTime(2015, 11, 1, 1, 30, 0), new DateTime(2015, 11, 1, 9, 30, 0), -480, true) ||
                !check(pacific, new DateTime(2015, 11, 1, 2, 0, 0), new DateTime(2015, 11, 1, 10, 0, 0), -480, false) ||
                !check(pacific, new DateTime(2016, 3, 13, 12, 0, 0), new DateTime(2016, 3, 13, 19, 0, 0), -420, false))
                return LogFailCheck(log, "SetupApi_Tz", "Pacific conversion");

            // Sydney (southern): DST from the first Sunday of October 02:00 to the first Sunday of April 03:00.
            TreeTimeZoneRules sydney = TreeTimeZoneRules.Create(-600, 0, -60, SetupApiTimeFields(0, 4, 0, 1, 3), SetupApiTimeFields(0, 10, 0, 1, 2), false, out problem);
            if (sydney == null ||
                !check(sydney, new DateTime(2016, 1, 15, 12, 0, 0), new DateTime(2016, 1, 15, 1, 0, 0), 660, false) ||
                !check(sydney, new DateTime(2016, 7, 15, 12, 0, 0), new DateTime(2016, 7, 15, 2, 0, 0), 600, false) ||
                !check(sydney, new DateTime(2016, 4, 3, 2, 30, 0), new DateTime(2016, 4, 2, 16, 30, 0), 600, true) ||
                !check(sydney, new DateTime(2016, 10, 2, 2, 30, 0), new DateTime(2016, 10, 1, 16, 30, 0), 600, true) ||
                !check(sydney, new DateTime(2016, 12, 31, 23, 0, 0), new DateTime(2016, 12, 31, 12, 0, 0), 660, false))
                return LogFailCheck(log, "SetupApi_Tz", "Sydney conversion");

            // Fixed dates (wYear != 0) cover only their year; last-occurrence rules (wDay 5).
            TreeTimeZoneRules fixedRule = TreeTimeZoneRules.Create(0, 0, -60, SetupApiTimeFields(2015, 10, 0, 25, 3), SetupApiTimeFields(2015, 3, 0, 29, 1), false, out problem);
            if (fixedRule == null || !check(fixedRule, new DateTime(2015, 7, 1, 12, 0, 0), new DateTime(2015, 7, 1, 11, 0, 0), 60, false) ||
                fixedRule.TryToUtc(new DateTime(2016, 7, 1, 12, 0, 0), out utc, out offset, out note, out problem) || !problem.Contains("2015"))
                return LogFailCheck(log, "SetupApi_Tz", "fixed-date rule");
            TreeTimeZoneRules london = TreeTimeZoneRules.Create(0, 0, -60, SetupApiTimeFields(0, 10, 0, 5, 2), SetupApiTimeFields(0, 3, 0, 5, 1), false, out problem);
            if (london == null || !check(london, new DateTime(2015, 3, 29, 1, 0, 0), new DateTime(2015, 3, 29, 1, 0, 0), 0, true) ||
                !check(london, new DateTime(2015, 3, 29, 2, 0, 0), new DateTime(2015, 3, 29, 1, 0, 0), 60, false) ||
                !check(london, new DateTime(2015, 10, 25, 2, 0, 0), new DateTime(2015, 10, 25, 2, 0, 0), 0, false))
                return LogFailCheck(log, "SetupApi_Tz", "last-Sunday rule");

            // No DST, DST turned off, and invalid rules.
            TreeTimeZoneRules taipei = TreeTimeZoneRules.Create(-480, 0, 0, new byte[16], new byte[16], false, out problem);
            TreeTimeZoneRules off = TreeTimeZoneRules.Create(480, 0, -60, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), true, out problem);
            if (taipei == null || taipei.HasDaylight || !check(taipei, new DateTime(2020, 7, 1, 8, 0, 0), new DateTime(2020, 7, 1, 0, 0, 0), 480, false) ||
                off == null || !off.DaylightDisabled || !check(off, new DateTime(2015, 7, 1, 10, 0, 0), new DateTime(2015, 7, 1, 18, 0, 0), -480, false))
                return LogFailCheck(log, "SetupApi_Tz", "no-DST rules");
            if (TreeTimeZoneRules.Create(480, 0, -60, SetupApiTimeFields(0, 13, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), false, out problem) != null ||
                TreeTimeZoneRules.Create(480, 0, -60, SetupApiTimeFields(0, 11, 0, 6, 2), SetupApiTimeFields(0, 3, 0, 2, 2), false, out problem) != null ||
                TreeTimeZoneRules.Create(480, 0, -60, SetupApiTimeFields(0, 11, 0, 1, 2), new byte[16], false, out problem) != null ||
                TreeTimeZoneRules.Create(480, 0, null, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), false, out problem) != null ||
                TreeTimeZoneRules.Create(5000, 0, -60, new byte[16], new byte[16], false, out problem) != null ||
                TreeTimeZoneRules.Create(480, 0, -60, new byte[15], new byte[16], false, out problem) != null)
                return LogFailCheck(log, "SetupApi_Tz", "invalid rules accepted");
            return TreeSetupApi_TimeZoneFromHive(log);
        }

        private static bool TreeSetupApi_TimeZoneFromHive(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectSetupApiTz_");
            try
            {
                string section = SetupApiSection(@"USBSTOR\" + SetupApiClass + @"\" + SetupApiInstance, "2016/01/15 12:00:00.000", "SUCCESS");
                byte[] bytes = Encoding.ASCII.GetBytes(section);
                // Sydney rules from a hive, and DynamicDaylightTimeDisabled honoured.
                string sydney = SetupApiSystemHive(root, -600, -60, SetupApiTimeFields(0, 4, 0, 1, 3), SetupApiTimeFields(0, 10, 0, 1, 2), 0u);
                List<Fact> facts = SetupApiFacts(SetupApiCase(sydney, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), bytes)));
                if (facts.Count != 1 || facts[0].Time != new DateTime(2016, 1, 15, 1, 0, 0, DateTimeKind.Utc) || SetupApiDetail(facts[0], "UtcOffsetMinutes") != "660")
                    return LogFailCheck(log, "SetupApi_TzHive", "Sydney hive");
                string disabledRoot = Path.Combine(root, "d");
                Directory.CreateDirectory(disabledRoot);
                string disabled = SetupApiSystemHive(disabledRoot, -600, -60, SetupApiTimeFields(0, 4, 0, 1, 3), SetupApiTimeFields(0, 10, 0, 1, 2), 1u);
                facts = SetupApiFacts(SetupApiCase(disabled, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), bytes)));
                if (facts.Count != 1 || facts[0].Time != new DateTime(2016, 1, 15, 2, 0, 0, DateTimeKind.Utc) || !facts[0].ParserNote.Contains(TreeSetupApiFacts.DaylightDisabledNote))
                    return LogFailCheck(log, "SetupApi_TzHive", "DynamicDaylightTimeDisabled");

                // No SYSTEM hive: untimed fact that keeps the local time.
                CaseData missing = SetupApiCase(null, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), bytes));
                facts = SetupApiFacts(missing);
                Fact f = facts.Count == 1 ? facts[0] : null;
                bool ok = f != null && f.Time == DateTime.MinValue && f.FallbackUsed && f.TimeKind == FactTimeMetadata.UnknownTimeKind &&
                    f.TimeConfidence == FactTimeMetadata.UnknownConfidence && SetupApiDetail(f, "LocalTime") == "2016-01-15T12:00:00.000" &&
                    SetupApiDetail(f, "UtcOffsetMinutes") == null && f.ParserNote.Contains("no SYSTEM hive was collected") &&
                    missing.LoadWarnings.Count == 1 && missing.LoadWarnings[0].StartsWith(TreeSetupApiFacts.WarningPrefix, StringComparison.Ordinal) &&
                    missing.LoadWarnings[0].Contains("1 install time(s) kept as local time only, because no SYSTEM hive was collected");
                if (!ok) return LogFailCheck(log, "SetupApi_TzHive", "missing time zone: " + (f == null ? "no fact" : f.ParserNote) + " | " + string.Join(" | ", missing.LoadWarnings.ToArray()));

                // A SYSTEM hive without TimeZoneInformation.
                var empty = new SyntheticRegfBuilder();
                empty.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
                empty.Root.EnsurePath(@"ControlSet001\Control\Windows");
                string emptyHive = empty.WriteTo(Path.Combine(root, "SYSTEM_EMPTY"));
                facts = SetupApiFacts(SetupApiCase(emptyHive, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), bytes)));
                return facts.Count == 1 && facts[0].FallbackUsed && facts[0].ParserNote.Contains("TimeZoneInformation is missing");
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeSetupApi_EncodingsAndHostileInput(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectSetupApiEnc_");
            try
            {
                string system = SetupApiSystemHive(root, 480, -60, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), null);
                string section = SetupApiSection(@"USBSTOR\" + SetupApiClass + @"\" + SetupApiInstance, "2015/07/01 10:00:00", "SUCCESS");
                byte[] le = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(section)).ToArray();
                byte[] be = Encoding.BigEndianUnicode.GetPreamble().Concat(Encoding.BigEndianUnicode.GetBytes(section.Replace("\r\n", "\n"))).ToArray();
                byte[] bom8 = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(section)).ToArray();
                foreach (byte[] bytes in new[] { le, be, bom8 })
                {
                    List<Fact> facts = SetupApiFacts(SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), bytes)));
                    if (facts.Count != 1 || facts[0].Time != new DateTime(2015, 7, 1, 17, 0, 0, DateTimeKind.Utc) ||
                        TaskEntity(facts[0], "DeviceSerial") != SetupApiSerial || TaskEntity(facts[0], "InstallStatus") != "SUCCESS")
                        return LogFailCheck(log, "SetupApi_Enc", "BOM file not parsed (" + bytes.Length + " bytes)");
                }

                // Hostile: an overlong header line, an ANSI byte, controls and bidi in the id, a bad start time,
                // an unterminated header, a status line inside another section, a fake marker not at column 0,
                // and headers not followed directly by their Section start line (no section).
                var ms = new MemoryStream();
                Action<string> put = s => { byte[] b = Encoding.UTF8.GetBytes(s); ms.Write(b, 0, b.Length); };
                put(">>>  [Device Install (Hardware initiated) - USBSTOR\\" + new string('A', 70000) + "\\X&0]\r\n");
                put(">>>  Section start 2015/07/01 10:00:00\r\n");
                ms.Write(new byte[] { (byte)'>', (byte)'>', (byte)'>', 0x20, 0x20, (byte)'[', (byte)'D', 0xE9, (byte)']', 0x0D, 0x0A }, 0, 11);
                put(SetupApiSection("USBSTOR\\Disk&Ven_\u0007Evil\u202E&Prod_X\\SER\u0000IAL&0", "2015/07/01 10:00:00", "FAILURE\u200B"));
                put(SetupApiSection(@"USBSTOR\Disk&Ven_B&Prod_B\BAD1&0", "2015/13/45 99:00:00", null));
                put(">>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_C&Prod_C\\CUT1&0\r\n");
                put(">>>  Section start 2015/07/01 10:00:00\r\n");
                put("<<<  [Exit status: SHOULD_NOT_ATTACH]\r\n");
                put("     >>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_D&Prod_D\\FAKE&0]\r\n");
                put(SetupApiSection(@"USBSTOR\Disk&Ven_N&Prod_N\NOSTART&0", null, "NOSTART_STATUS"));
                put(">>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_E&Prod_E\\ONLY&0]");
                CaseData hostileCase = SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.20150701_000000.log"), ms.ToArray()));
                List<Fact> hostile = SetupApiFacts(hostileCase);
                if (hostile.Count != 2) return LogFailCheck(log, "SetupApi_Hostile", "expected 2 facts, got " + hostile.Count + ": " + string.Join(" | ", hostile.Select(x => x.Details).ToArray()));
                Fact evil = hostile[0], bad = hostile[1];
                string all = string.Join("|", hostile.SelectMany(x => x.EntityRefs.Select(e => e.Value)).ToArray()) + string.Join("|", hostile.Select(x => x.Details + x.RawRef).ToArray());
                bool ok = !all.Any(c => char.IsControl(c) || c == '\u202E' || c == '\u200B') &&
                    TaskEntity(evil, "DeviceVendor") == "\uFFFDEvil\uFFFD" && TaskEntity(evil, "DeviceSerial") == "SER\uFFFDIAL" &&
                    TaskEntity(evil, "InstallStatus") == "FAILURE\uFFFD" && !evil.FallbackUsed &&
                    evil.Time == new DateTime(2015, 7, 1, 17, 0, 0, DateTimeKind.Utc) &&
                    bad.FallbackUsed && bad.ParserNote.Contains(TreeSetupApiFacts.NoStartNote) && TaskEntity(bad, "DeviceSerial") == "BAD1" &&
                    SetupApiDetail(bad, "LocalTime") == null &&
                    !all.Contains("SHOULD_NOT_ATTACH") && !all.Contains("FAKE") && !all.Contains("CUT1") && !all.Contains("NOSTART") && !all.Contains("ONLY") &&
                    evil.RawRef.EndsWith(":4", StringComparison.Ordinal) &&
                    evil.ParserNote.Contains(TreeSetupApiFacts.IncompleteNote) && bad.ParserNote.Contains(TreeSetupApiFacts.IncompleteNote) &&
                    hostileCase.LoadWarnings.Count == 1 && hostileCase.LoadWarnings[0].Contains("lines over 64 KiB 1") &&
                    hostileCase.LoadWarnings[0].Contains("install headers not followed by a Section start line 2");
                if (!ok) return LogFailCheck(log, "SetupApi_Hostile", "values: " + all + " | " + string.Join(" | ", hostileCase.LoadWarnings.ToArray()));

                // An ANSI (Windows-1252) byte in a header decodes the same on every analysis machine.
                byte[] ansi = Encoding.ASCII.GetBytes(">>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_X&Prod_Caf?\\S1&0]\r\n>>>  Section start 2015/07/01 10:00:00\r\n");
                ansi[Array.IndexOf(ansi, (byte)'?')] = 0xE9;
                List<Fact> ansiFacts = SetupApiFacts(SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), ansi)));
                if (ansiFacts.Count != 1 || TaskEntity(ansiFacts[0], "DeviceProduct") != "Caf\u00E9")
                    return LogFailCheck(log, "SetupApi_Hostile", "ANSI fallback");

                // Long ids are dropped and long statuses cut before sections are kept.
                string longText = SetupApiSection(@"USBSTOR\Disk&Ven_L&Prod_L\" + new string('L', TreeSetupApiFacts.MaxInstanceIdChars) + "&0", "2015/07/01 10:00:00", "OK") +
                    SetupApiSection(@"USBSTOR\Disk&Ven_S&Prod_S\S1&0", "2015/07/01 10:00:00", new string('x', 10000));
                CaseData longCase = SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), Encoding.ASCII.GetBytes(longText)));
                List<Fact> longFacts = SetupApiFacts(longCase);
                if (longFacts.Count != 1 || TaskEntity(longFacts[0], "InstallStatus") != new string('x', 256) ||
                    longCase.LoadWarnings.Count != 1 || !longCase.LoadWarnings[0].Contains("device instance IDs over 2112 characters 1"))
                    return LogFailCheck(log, "SetupApi_Hostile", "long id/status: " + longFacts.Count + " " + string.Join(" | ", longCase.LoadWarnings.ToArray()));
                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeSetupApi_CapsAndIntake(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectSetupApiCap_");
            try
            {
                string system = SetupApiSystemHive(root, 480, -60, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), null);
                var text = new StringBuilder();
                for (int i = 0; i < 5; i++) text.Append(SetupApiSection(@"USBSTOR\Disk&Ven_V&Prod_P\S" + i + "&0", "2015/07/01 10:00:0" + i, "SUCCESS"));
                byte[] bytes = Encoding.ASCII.GetBytes(text.ToString());
                try
                {
                    TreeSetupApiFacts.MaxFactsForTest = 3;
                    CaseData capped = SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), bytes));
                    List<Fact> facts = SetupApiFacts(capped);
                    if (facts.Count != 3 || capped.LoadWarnings.Count != 1 || !capped.LoadWarnings[0].Contains("install sections beyond the 4,096-fact limit 2"))
                        return LogFailCheck(log, "SetupApi_Caps", "fact cap: " + facts.Count + " " + string.Join(" | ", capped.LoadWarnings.ToArray()));
                    TreeSetupApiFacts.MaxFactsForTest = null;
                    TreeSetupApiFacts.MaxTextBytesForTest = 1;
                    CaseData budget = SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), bytes));
                    facts = SetupApiFacts(budget);
                    if (facts.Count != 0 || budget.LoadWarnings.Count != 1 || !budget.LoadWarnings[0].Contains("text budget 5"))
                        return LogFailCheck(log, "SetupApi_Caps", "text budget");
                }
                finally
                {
                    TreeSetupApiFacts.MaxFactsForTest = null;
                    TreeSetupApiFacts.MaxTextBytesForTest = null;
                }

                // Intake: KAPE lower-case inf, Velociraptor escapes, rotated copies kept oldest first, 16-file and 64 MiB caps.
                var warnings = new List<string>();
                var files = new List<EvidenceFile>
                {
                    new EvidenceFile { RelPath = "K/Extracted/C/Windows/System32/config/SYSTEM", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "K/Extracted/C/Windows/inf/setupapi.dev.log", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "K/Extracted/C/Windows/inf/setupapi.app.log", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "K/Extracted/C/Windows/inf/setupapi.dev.big.log", SizeBytes = WindowsTreeIntake.MaxSetupApiLogBytes + 1 },
                    new EvidenceFile { RelPath = "K/Extracted/C/Windows/setupapi.dev.log", SizeBytes = 10 }
                };
                for (int i = 16; i >= 0; i--)
                    files.Add(new EvidenceFile { RelPath = "K/Extracted/C/Windows/INF/setupapi.dev.201501" + (10 + i) + "_000000.log", SizeBytes = 10 });
                WindowsTree tree = WindowsTreeIntake.Inspect(@"C:\ev", files, warnings);
                if (tree == null || tree.SetupApiLogFiles.Count != 16 || tree.SetupApiLogFiles[15].OriginalPath != "K/Extracted/C/Windows/inf/setupapi.dev.log" ||
                    !tree.SetupApiLogFiles[0].OriginalPath.EndsWith("setupapi.dev.20150110_000000.log", StringComparison.Ordinal) ||
                    !tree.SetupApiLogFiles[14].OriginalPath.EndsWith("setupapi.dev.20150124_000000.log", StringComparison.Ordinal) ||
                    tree.SetupApiLogFiles.Any(f => f.OriginalPath.Contains("20150125") || f.OriginalPath.Contains("20150126")) ||
                    tree.SetupApiLogFiles[15].FilePath != @"C:\ev\K\Extracted\C\Windows\inf\setupapi.dev.log" || !tree.SetupApiLogsIncomplete ||
                    !warnings.Any(w => w.Contains("2 newer rotated file(s) (limit: 16 files")) ||
                    !warnings.Any(w => w.Contains("1 file(s) larger than 64 MiB: K/Extracted/C/Windows/inf/setupapi.dev.big.log")))
                    return LogFailCheck(log, "SetupApi_Intake", "KAPE layout: " + (tree == null ? "null" : tree.SetupApiLogFiles.Count.ToString()) + " " + string.Join(" | ", warnings.ToArray()));

                warnings.Clear();
                var velo = new List<EvidenceFile>
                {
                    new EvidenceFile { RelPath = "uploads/auto/C%3A/Windows/System32/config/SYSTEM", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "uploads/auto/C%3A/Windows/INF/setupapi.dev.log", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "uploads/auto/D%3A/Windows/INF/setupapi.dev.log", SizeBytes = 10 }
                };
                tree = WindowsTreeIntake.Inspect(@"C:\ev", velo, warnings);
                if (tree == null || tree.SetupApiLogFiles.Count != 1 || tree.SetupApiLogFiles[0].OriginalPath != "uploads/auto/C%3A/Windows/INF/setupapi.dev.log" || tree.SetupApiLogsIncomplete ||
                    !warnings.Any(w => w == "SetupAPI device logs on other volumes skipped: 1"))
                    return LogFailCheck(log, "SetupApi_Intake", "Velociraptor layout: " + string.Join(" | ", warnings.ToArray()));
                // A setupapi log alone does not identify a Windows tree.
                return WindowsTreeIntake.Inspect(@"C:\ev", new List<EvidenceFile> { new EvidenceFile { RelPath = "C/Windows/INF/setupapi.dev.log", SizeBytes = 1 } }, new List<string>()) == null &&
                    WindowsTreeIntake.IsWindowsArtifactPath("C/Windows/INF/setupapi.dev.log") && !WindowsTreeIntake.IsWindowsArtifactPath("C/Windows/INF/setupapi.offline.log");
            }
            finally { TryDeleteDir(root); }
        }

        private static Fact SetupApiInput(string cls, string serial, DateTime time)
        {
            Fact f = HuntInput("SetupApi", "DeviceClass", cls, "DeviceSerial", serial, "SerialUnique", "true");
            f.Action = "DeviceInstallStarted";
            f.Time = time;
            return f;
        }

        private static bool GuidedHunt_media_setupapi()
        {
            DateTime c0 = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            const string dt = "Disk&Ven_Kingston&Prod_DT";
            Fact stick = VolumeInput("removable", "1234ABCD", "STICK");
            Fact last = DeviceInput("DeviceLastConnected", dt, "AA11", "Kingston DT USB Device", c0.AddDays(2));
            Fact early = SetupApiInput(dt.ToUpperInvariant(), "aa11", c0.AddDays(-3));
            Fact later = SetupApiInput(dt, "AA11", c0.AddDays(-1));
            Fact otherSerial = SetupApiInput(dt, "BB22", c0.AddDays(-9));
            Fact otherClass = SetupApiInput("Disk&Ven_Other", "AA11", c0.AddDays(-9));
            var m = MediaMatch(stick, last, later, early, otherSerial, otherClass);
            if (!m.Summary.EndsWith("SYSTEM: 1 (\"Kingston DT USB Device\" serial=AA11 last=" + c0.AddDays(2).ToString("o") + " first=" + c0.AddDays(-3).ToString("o") + ")") ||
                !m.Explanation.Contains("first= value is the earliest SetupAPI") ||
                m.FactIds.Count != 4 || m.FactIds[0] != stick.Id || m.FactIds[1] != last.Id || m.FactIds[2] != early.Id || m.FactIds[3] != later.Id ||
                m.FactIds.Contains(otherSerial.Id) || m.FactIds.Contains(otherClass.Id))
                return false;

            // Untimed install records only, no install records, and install records alone.
            Fact untimed = SetupApiInput(dt, "AA11", DateTime.MinValue);
            var noTime = MediaMatch(stick, last, untimed);
            if (!noTime.Summary.EndsWith(" first=time unavailable)") || !noTime.FactIds.Contains(untimed.Id)) return false;
            var none = MediaMatch(stick, last);
            if (none.Summary.Contains("first=") || none.Explanation.Contains("SetupAPI")) return false;
            var alone = MediaMatch(stick, early, later);
            if (alone.Summary.Contains("first=") || alone.Summary.Contains("USB storage devices recorded")) return false;
            return MediaMatch(early, later) == null && MediaMatch(last, early) == null;
        }
    }
}
#endif
