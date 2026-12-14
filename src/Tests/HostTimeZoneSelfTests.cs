#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private const string ZoneEventHeader = "TimeCreated,EventId,LevelDisplayName,ProviderName,Computer,UserId,TaskDisplayName,Message,EventData\r\n";

        private static string FormatZoneTime(DateTime time)
        {
            return time.Kind + " " + time.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        }

        private static string ConvertInZone(TimeZoneInfo zone, int month, int hour)
        {
            return zone == null ? "none" : FormatZoneTime(HostTimeZone.ToUtc(new DateTime(2026, month, 15, hour, 0, 0), zone));
        }

        private static bool TimeZone_posix_rules()
        {
            TimeZoneInfo vienna = PosixTimeZone.Parse("CET-1CEST,M3.5.0,M10.5.0/3"), sydney = PosixTimeZone.Parse("AEST-10AEDT,M10.1.0,M4.1.0/3");
            // 02:30 on the day of the change does not exist in Vienna.
            DateTime skipped = vienna == null ? DateTime.MinValue : HostTimeZone.ToUtc(new DateTime(2026, 3, 29, 2, 30, 0), vienna);
            return ConvertInZone(vienna, 1, 12) == "Utc 2026-01-15 11:00:00" && ConvertInZone(vienna, 7, 12) == "Utc 2026-07-15 10:00:00" &&
                FormatZoneTime(skipped) == "Utc 2026-03-29 01:30:00" &&
                ConvertInZone(sydney, 1, 12) == "Utc 2026-01-15 01:00:00" && ConvertInZone(sydney, 7, 12) == "Utc 2026-07-15 02:00:00" &&
                ConvertInZone(PosixTimeZone.Parse("CST-8"), 1, 12) == "Utc 2026-01-15 04:00:00" &&
                ConvertInZone(PosixTimeZone.Parse("<+0530>-5:30"), 1, 12) == "Utc 2026-01-15 06:30:00" &&
                ConvertInZone(PosixTimeZone.Parse("EST5EDT,M3.2.0,M11.1.0"), 7, 12) == "Utc 2026-07-15 16:00:00" &&
                PosixTimeZone.Parse("UTC0") == TimeZoneInfo.Utc &&
                new[] { null, "", "x", "CET-99", "CET-1CEST,M13.5.0,M10.5.0", "CET-1CEST,J60,J300", "CET-1CEST,M3.5.0/-2,M10.5.0", new string('A', 5000) + "0" }
                    .All(t => PosixTimeZone.Parse(t) == null);
        }

        // Collected local times get the zone of the host, whatever the zone of the analysis machine is.
        private static bool TimeZone_of_windows_host_is_used()
        {
            string dir = CreateTempDir("IRCollectHostZone_");
            try
            {
                string logs = Path.Combine(dir, "EventLogs"), coverage = Path.Combine(dir, ArtifactNames.CollectionCoverageJson);
                string info = Path.Combine(dir, ArtifactNames.SystemInfoFullTxt);
                Directory.CreateDirectory(logs);
                Directory.CreateDirectory(Path.Combine(dir, "x"));
                File.WriteAllText(Path.Combine(logs, "Security_filtered.csv"), ZoneEventHeader +
                    "2026-07-01 12:00:00,4624,Info,Microsoft-Windows-Security-Auditing,H,,,m,\r\n" +
                    "2026-07-01T12:00:00.1234567Z,4625,Info,Microsoft-Windows-Security-Auditing,H,,,m,\r\n");
                Func<string> times = delegate
                {
                    CaseData c = CaseManager.LoadCaseFromFolder(dir);
                    FactStore store = FactStore.BuildFromCase(c);
                    bool warned = c.LoadWarnings.Any(w => w.StartsWith("The time zone of the host is ", StringComparison.Ordinal) && w.EndsWith("for 1 time(s) without a zone.", StringComparison.Ordinal));
                    return string.Join("|", store.Facts.Where(f => f.Source == "EventLog:Security")
                        .Select(f => FormatZoneTime(FactStore.ToComparableUtc(f.Time))).ToArray()) + (warned ? "|warned" : "");
                };
                const string utc = "|Utc 2026-07-01 12:00:00";
                File.WriteAllText(coverage, "{\"time_zone_id\":\"Pacific Standard Time\",\"steps\":[]}");
                bool recorded = times() == "Utc 2026-07-01 19:00:00" + utc;
                File.WriteAllText(coverage, "{\"steps\":[]}");
                File.WriteAllText(info, "Host Name: H\r\n\u6642\u5340:    (UTC+09:30) Somewhere unknown\r\n", Encoding.UTF8);
                bool offset = times() == "Utc 2026-07-01 02:30:00" + utc + "|warned";
                File.Delete(info);
                string local = FormatZoneTime(new DateTime(2026, 7, 1, 12, 0, 0, DateTimeKind.Local).ToUniversalTime());
                return recorded && offset && times() == local + utc + "|warned";
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool TimeZone_of_unix_host_is_used()
        {
            string dir = CreateTempDir("IRCollectUnixZone_");
            try
            {
                string etc = Path.Combine(dir, "[root]", "etc"), log = Path.Combine(dir, "[root]", "var", "log");
                Directory.CreateDirectory(etc);
                Directory.CreateDirectory(log);
                File.WriteAllText(Path.Combine(dir, "uac.log"), "Created by UAC (Unix-like Artifacts Collector)\n2026-07-20 10:00:00 +0200 INF start\n");
                File.WriteAllText(Path.Combine(log, "auth.log"),
                    "Jul  1 12:00:00 web sshd[1]: Accepted password for root from 10.0.0.1 port 1 ssh2\n" +
                    "2026-07-01T12:00:00.5+02:00 web sshd[1]: Accepted password for root from 10.0.0.2 port 1 ssh2\n" +
                    "2026-07-01T12:00:00 web sshd[1]: Accepted password for root from 10.0.0.3 port 1 ssh2\n" + new string('x', 100000) + "\n");
                File.WriteAllText(Path.Combine(dir, "bodyfile.txt"), "0|/etc/passwd|1|-rw-r--r--|0|0|1|1782900000|1782900000|1782900000|1782900000\n");
                Func<string> times = delegate
                {
                    FactStore store = FactStore.BuildFromCase(CaseManager.LoadCaseFromFolder(dir));
                    return string.Join("|", store.Facts.Where(f => f.Source == "UacAuth").Select(f => FormatZoneTime(FactStore.ToComparableUtc(f.Time))).ToArray()) +
                        "|" + string.Join("|", store.Facts.Where(f => f.Source.Contains("Bodyfile") || f.SourceFile == ArtifactNames.ActivityTimelineCsv)
                            .Select(f => FormatZoneTime(FactStore.ToComparableUtc(f.Time))).Distinct().ToArray());
                };
                string body = "|Utc " + new DateTime(1970, 1, 1).AddSeconds(1782900000).ToString("yyyy-MM-dd HH:mm:ss");
                const string t10 = "Utc 2026-07-01 10:00:00", t12 = "Utc 2026-07-01 12:00:00", t04 = "Utc 2026-07-01 04:00:00";
                bool unknownIsUtc = times() == t12 + "|" + t10 + "|" + t12 + body;
                File.WriteAllText(Path.Combine(etc, "timezone"), "Asia/Taipei\n");
                bool byName = times() == t04 + "|" + t10 + "|" + t04 + body;
                File.WriteAllBytes(Path.Combine(etc, "localtime"), Encoding.ASCII.GetBytes("TZif2" + new string('\0', 60) + "\nCET-1CEST,M3.5.0,M10.5.0/3\n"));
                return unknownIsUtc && byName && times() == t10 + "|" + t10 + "|" + t10 + body;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool TimeZone_hostile_and_odd_times()
        {
            TimeZoneInfo pacific = TimeZoneInfo.FindSystemTimeZoneById("Pacific Standard Time");
            DateTime last = new DateTime(9999, 12, 31, 23, 59, 59), first = new DateTime(1, 1, 1);
            return HostTimeZone.ToUtc(last, pacific).Year == 9999 && HostTimeZone.ToUtc(first, pacific).Year == 1;
        }

        private static string RuleSeverity(string rule, params Fact[] facts)
        {
            var store = new FactStore();
            store.AppendFacts(facts);
            var c = new CaseData();
            c.FactStore = store;
            GuidedHuntRuleMatch match = GuidedHuntPack.Evaluate(c, true).RuleMatches.FirstOrDefault(m => m.Id == rule);
            return match == null ? "none" : match.Severity;
        }

        // What every healthy Windows host shows must not be High.
        private static bool GuidedHunt_normal_windows_activity_is_not_high()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            Func<string[], Fact> service = p => CreateFact("s", t, "Service", "ServiceConfigurationObserved", p.SelectMany(v => new[] { "Path", v }).ToArray());
            Func<string, string, string, Fact> run = (source, action, path) => CreateFact("e", t, source, action, "Path", path);
            Func<string, Fact> prefetch = file => CreateFact("p", t, "Prefetch", "Executed", "FileName", "A.EXE", "ReferencedFile", file);
            const string user = @"C:\Users\a\AppData\Local\";
            return RuleSeverity("GH-SVC-001", service(new[] { "\"C:\\Program Files\\V\\S.exe\" --service", @"C:\Program Files\V\S.exe" })) == "none" &&
                RuleSeverity("GH-SVC-001", service(new[] { @"""C:\ProgramData\Microsoft\Windows Defender\Platform\4\MsMpEng.exe""" })) == "none" &&
                RuleSeverity("GH-SVC-001", service(new[] { @"C:\Program Files\V\S.exe -x", @"C:\Program Files\V\S.exe" })) == "Low" &&
                RuleSeverity("GH-SVC-001", service(new[] { @"C:\Windows\Temp\s.exe" })) == "High" &&
                RuleSeverity("GH-SVC-001", service(new[] { @"C:\Users\a\AppData\Local\Temp\ProgramData\Microsoft\Windows Defender\s.exe" })) == "High" &&
                RuleSeverity("GH-EXEC-SUSPATH-001", run("BAM", "Executed", user + @"Temp\ProgramData\Microsoft\Windows Defender\x.exe")) == "High" &&
                RuleSeverity("GH-SVC-001", service(new[] { @"C:\ProgramData\Microsoft\Windows Defender\..\..\..\Users\a\AppData\Local\Temp\s.exe" })) == "High" &&
                RuleSeverity("GH-SVC-001", service(new[] { @"cmd.exe /c echo abc > \\.\pipe\abc" })) == "High" &&
                RuleSeverity("GH-PF-SIDELOAD-001", prefetch(@"\VOLUME{1}\USERS\A\DESKTOP.INI")) == "none" &&
                RuleSeverity("GH-PF-SIDELOAD-001", prefetch(@"\VOLUME{1}\USERS\A\APPDATA\LOCAL\PROGRAMS\V\LIB.DLL")) == "Medium" &&
                RuleSeverity("GH-PF-SIDELOAD-001", prefetch(@"\VOLUME{1}\USERS\A\DOWNLOADS\VERSION.DLL")) == "High" &&
                RuleSeverity("GH-EXEC-SUSPATH-001", run("Process", "Running", user + @"Programs\V\App.exe")) == "Medium" &&
                RuleSeverity("GH-EXEC-SUSPATH-001", run("Amcache", "FirstObserved", user + @"Temp\x.exe")) == "Low" &&
                RuleSeverity("GH-EXEC-SUSPATH-001", run("BAM", "Executed", user + @"Temp\x.exe")) == "High" &&
                RuleSeverity("GH-EXEC-SUSPATH-001", run("BAM", "Executed", @"C:\ProgramData\x.exe")) == "High" &&
                RuleSeverity("GH-SMB-001", CreateFact("n", t, "NetworkResource", "x", "ShareName", "IPC$")) == "Low" &&
                RuleSeverity("GH-SMB-001", CreateFact("n", t, "NetworkResource", "x", "ShareName", "C$")) == "Medium" &&
                RuleSeverity("GH-RDP-001", CreateFact("r", t, "LogonSession", "RemoteInteractiveSessionObserved", "User", "a")) == "Medium";
        }
    }
}
#endif
