#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static readonly DateTime EvStart = new DateTime(2026, 1, 2, 3, 0, 0, DateTimeKind.Utc);

        // The limit keeps the newest events and the newest key events of each id; a flood of one id cannot
        // push out the others.
        private static bool EventLog_limit_keeps_newest_and_key_events()
        {
            var stats = new EventLogExportStats { Label = "System", DaysBack = 7 };
            var selector = new EventLogSelector(1000, stats);
            for (int i = 0; i < 5000; i++)
            {
                int id = i == 3 ? 7045 : i >= 100 && i < 200 ? 4720 : 36874;
                selector.Add(i, id, id != 36874, EvStart.AddSeconds(i));
            }
            HashSet<long> keys = selector.GetSelectedKeys();
            bool flood = keys.Contains(3) && keys.Contains(199) && keys.Contains(190) && !keys.Contains(189);
            bool newest = keys.Contains(4999) && keys.Contains(4011) && !keys.Contains(4010);
            bool counts = keys.Count == 1000 && stats.Skipped == 4000 &&
                stats.OldestSkippedUtc == EvStart && stats.NewestSkippedUtc == EvStart.AddSeconds(4010);

            var small = new EventLogExportStats();
            var all = new EventLogSelector(10, small);
            for (int i = 0; i < 10; i++) all.Add(i, 1, false, EvStart);
            return flood && newest && counts && small.Skipped == 0 && all.GetSelectedKeys().Count == 10;
        }

        private static bool EventLog_limit_note_is_bounded()
        {
            var stats = new List<EventLogExportStats>();
            if (EventLogLimitNote.Build(stats) != "" || EventLogLimitNote.Build(null) != "") return false;
            for (int i = 0; i < 200; i++)
                stats.Add(new EventLogExportStats
                {
                    Label = "log" + i + "\r\n\u202e" + new string('x', 500), DaysBack = 7, EventsInWindow = 20000, Skipped = 10000 + i,
                    EventsOutsideWindow = 5, OldestSkippedUtc = EvStart, NewestSkippedUtc = EvStart.AddHours(1)
                });
            string note = EventLogLimitNote.Build(stats);
            return note.StartsWith(EventLogLimitNote.Prefix, StringComparison.Ordinal) && note.Length < 1200 &&
                note.Contains("log199") && note.Contains("195 more log(s)") && note.Contains("2026-01-02 04:00:00Z") &&
                note.Contains("1000 events in 200 log(s)") &&
                EventLogLimitNote.Build(new[] { new EventLogExportStats { Label = "A", Lost = 3, EventsWithoutTime = 2 } }) ==
                    EventLogLimitNote.Prefix + " A lost 3 events while it was read (cleared, rolled over or unreadable); 2 events without a time were not read." &&
                !note.Any(c => char.IsControl(c) || c == '\u202e');
        }

        // The same id means something else in another log.
        private static bool EventLog_id_needs_its_source()
        {
            string dir = CreateTempDir("IRCollectEventSource_");
            try
            {
                string path = Path.Combine(dir, "Application_filtered.csv");
                File.WriteAllLines(path, new[]
                {
                    "TimeCreated,EventId,LevelDisplayName,ProviderName,Computer,UserId,TaskDisplayName,Message,EventData",
                    "2026-01-01 00:00:00,4625,Info,Microsoft-Windows-EventSystem,H,,,text,TargetUserName=x",
                    "2026-01-01 00:00:00,25,Info,Microsoft-Windows-Kernel-Boot,H,,,text,",
                    "2026-01-01 00:00:00,7045,Info,Service Control Manager,H,,,text,ServiceName=x",
                    "2026-01-01 00:00:00,4625,Info,Microsoft-Windows-Security-Auditing,H,,,text,TargetUserName=x",
                    "2026-01-01 00:00:00,4625,Info,,H,,,text,TargetUserName=x"
                }, new UTF8Encoding(false));
                string actions = string.Join("|", EventLogNormalizer.ToFacts(path, "Application").Select(f => f.Action).ToArray());
                if (actions != "EventId 4625|EventId 25|ServiceInstalled|LogonFailed|LogonFailed") return false;
            }
            finally
            {
                TryDeleteDir(dir);
            }

            Func<string, string, string, bool> flagged = delegate(string log, string id, string provider)
            {
                var store = new FactStore();
                store.AppendFacts(new[] { CreateFact("clear", EvStart, "EventLog:" + log, "x", "EventId", id, "Provider", provider) });
                var c = new CaseData();
                c.FactStore = store;
                return GuidedHuntPack.Evaluate(c, true).RuleMatches.Any(m => m.Id == "GH-LOGCLEAR-001");
            };
            return flagged("Security", "1102", "Microsoft-Windows-Eventlog") && flagged("Archive-Security", "1102", "Microsoft-Windows-Eventlog") &&
                flagged("System", "104", "Microsoft-Windows-Eventlog") && flagged("Security", "1102", "") &&
                !flagged("Microsoft-Windows-TerminalServices-RDPClient%4Operational", "1102", "Microsoft-Windows-TerminalServices-ClientActiveXCore") &&
                !flagged("System", "104", "Microsoft-Windows-Eventlog-ForwardingPlugin") && !flagged("Application", "1102", "") &&
                !flagged("Security", "104", "Other");
        }

        // A case from an older collector lost the newest events when its CSV stops at the limit. The log of this
        // machine serves as EVTX file; the evidence stays unchanged.
        private static bool EventLog_old_limited_csv_is_rebuilt()
        {
            string dir = CreateTempDir("IRCollectEventOldLimit_");
            try
            {
                string root = Path.Combine(dir, "case"), logs = Path.Combine(root, "EventLogs");
                Directory.CreateDirectory(logs);
                File.WriteAllText(Path.Combine(root, "note.txt"), "x");
                string evtx = Path.Combine(logs, "Application.evtx");
                using (var session = new System.Diagnostics.Eventing.Reader.EventLogSession())
                    session.ExportLog("Application", System.Diagnostics.Eventing.Reader.PathType.LogName, "*", evtx);
                string csv = Path.Combine(logs, "Application_filtered.csv"), complete = Path.Combine(dir, "complete.csv");
                int count;
                string window, error;
                EventLogExportStats stats;
                EventLogFilteredCsvExporter.TryExportFromEvtxFile(evtx, complete, 3650, 100000, out count, out window, out error, out stats);
                string[] lines = File.ReadAllLines(complete);
                if (lines.Length < 121)
                {
                    Console.WriteLine("SKIP: EventLog_old_limited_csv_is_rebuilt needs 120 Application events.");
                    return true;
                }

                Func<IEnumerable<string>, string, CaseData> load = delegate(IEnumerable<string> rows, string coverage)
                {
                    File.WriteAllLines(csv, rows.ToArray(), new UTF8Encoding(false));
                    string path = Path.Combine(root, ArtifactNames.CollectionCoverageJson);
                    if (coverage == null) File.Delete(path);
                    else File.WriteAllText(path, "{\"steps\":[{\"step\":\"Event Logs\",\"status\":\"complete\",\"detail\":\"" + coverage + "\"}]}");
                    return CaseManager.LoadCaseFromFolder(root);
                };
                Func<CaseData, bool> readAgain = c => c.LoadWarnings.Any(w => w.StartsWith("An older collector", StringComparison.Ordinal)) &&
                    CaseManager.ResolveArtifactPath(c, "Application_filtered.csv").StartsWith(c.AnalysisPath, StringComparison.OrdinalIgnoreCase);

                // Repeats of the last event two hours apart do not stand for the last events.
                string[] lastEvent = lines[lines.Length - 1].Split(new[] { ',' }, 2);
                DateTime lastTime = DateTime.Parse(lastEvent[0].Trim('"'), System.Globalization.CultureInfo.InvariantCulture);
                var repeats = lines.Take(1).Concat(Enumerable.Range(1, 60).Select(i =>
                    "\"" + lastTime.AddHours(-2 * i).ToString("yyyy-MM-dd HH:mm:ss") + "\"," + lastEvent[1]));

                // A live event after the EVTX export, and a shorter window, do not matter.
                string live = "\"2026-01-01 00:00:00\",\"1\",\"Info\",\"p\",\"H\",\"\",\"\",\"m\",\"\"";
                string note = EventLogLimitNote.Prefix + " Application skipped 9 of 109 events.";
                IEnumerable<string> header = lines.Take(1), newest = header.Concat(lines.Skip(lines.Length - 60));
                CaseData current = load(lines.Take(71), "x; " + EventLogLimitNote.NewestPolicy + "; " + note);
                return readAgain(load(lines.Take(71), null)) && readAgain(load(repeats, null)) && !readAgain(load(newest.Concat(new[] { live }), null)) &&
                    !readAgain(load(lines.Take(41), null)) && !readAgain(current) && current.LoadWarnings.Contains(note);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }
    }
}
#endif
