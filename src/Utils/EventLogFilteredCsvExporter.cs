using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Text;

namespace IR_Collect.Utils
{
    internal static class EventLogFilteredCsvExporter
    {
        public const int DefaultFilteredEventLogDays = 7;
        public const int DefaultFilteredEventLogMaxEvents = 10000;

        public static int GetConfiguredDaysBack()
        {
            try
            {
                var cfg = new IR_Collect.ConfigManager();
                int days;
                if (int.TryParse(cfg.Get("EventLogDays"), out days) && days >= 0)
                    return days;
            }
            catch (Exception ex)
            {
                Logger.Warning("EventLogFilteredCsvExporter.GetConfiguredDaysBack: " + ex.Message);
            }

            return 0;
        }

        public static int GetConfiguredMaxEvents()
        {
            try
            {
                var cfg = new IR_Collect.ConfigManager();
                int maxEvents;
                if (int.TryParse(cfg.Get("EventLogMaxEvents"), out maxEvents) && maxEvents > 0)
                    return NormalizeMaxEvents(maxEvents);
            }
            catch (Exception ex)
            {
                Logger.Warning("EventLogFilteredCsvExporter.GetConfiguredMaxEvents: " + ex.Message);
            }

            return DefaultFilteredEventLogMaxEvents;
        }

        public const int DefaultFilteredEventLogFormatBudgetSeconds = 90;

        // Per-log budget (seconds) for the EXPENSIVE human-readable formatting. FormatDescription /
        // LevelDisplayName / TaskDisplayName each load the publisher's resource templates and dominate
        // runtime on big logs (e.g. Security, observed 8-13 min). Past the budget we keep EVERY event and
        // the full structured EventData (what the normalizers consume); only the display strings degrade
        // to cheap numeric/structured equivalents. 0 = always format (no budget). No events are dropped.
        public static int GetConfiguredFormatBudgetSeconds()
        {
            try
            {
                var cfg = new IR_Collect.ConfigManager();
                int sec;
                if (int.TryParse(cfg.Get("EventLogMessageFormatBudgetSeconds"), out sec) && sec >= 0)
                    return sec;
            }
            catch (Exception ex)
            {
                Logger.Warning("EventLogFilteredCsvExporter.GetConfiguredFormatBudgetSeconds: " + ex.Message);
            }
            return DefaultFilteredEventLogFormatBudgetSeconds;
        }

        public static int NormalizeConfiguredDaysBack(int configuredDaysBack)
        {
            return configuredDaysBack > 0 ? configuredDaysBack : DefaultFilteredEventLogDays;
        }

        public static int NormalizeMaxEvents(int maxPerLog)
        {
            if (maxPerLog <= 0) return DefaultFilteredEventLogMaxEvents;
            return Math.Min(maxPerLog, 100000);
        }

        public static bool TryExportFromLiveLog(string logName, string csvPath, int daysBack, int maxPerLog, out int count, out string windowDescription, out string error, out EventLogExportStats stats)
        {
            count = 0;
            stats = new EventLogExportStats { Label = logName };
            error = null;
            windowDescription = null;

            try
            {
                int normalizedDays = NormalizeConfiguredDaysBack(daysBack);
                int normalizedMax = NormalizeMaxEvents(maxPerLog);
                DateTime endUtc = DateTime.UtcNow;
                DateTime startUtc = endUtc.AddDays(-normalizedDays);
                string xpath = BuildTimeRangeXPath(startUtc, endUtc);
                windowDescription = "last " + normalizedDays + " day(s) anchored to current time";
                stats.DaysBack = normalizedDays;
                Func<EventLogReader> open = delegate { return new EventLogReader(new EventLogQuery(logName, PathType.LogName, xpath)); };
                return TryExportEvents(open, logName, true, csvPath, normalizedMax, null, null, null, stats, out count, out error);
            }
            catch (Exception ex)
            {
                error = ex.Message;
                Logger.Error("EventLog filtered live export " + (logName ?? ""), ex);
                return false;
            }
        }

        public static bool TryExportFromEvtxFile(string evtxPath, string csvPath, int daysBack, int maxPerLog, out int count, out string windowDescription, out string error, out EventLogExportStats stats, DateTime? formatDeadlineUtc = null)
        {
            count = 0;
            stats = new EventLogExportStats { Label = Path.GetFileNameWithoutExtension(evtxPath ?? "") };
            error = null;
            windowDescription = null;

            if (string.IsNullOrWhiteSpace(evtxPath) || !File.Exists(evtxPath))
            {
                error = "EVTX file not found.";
                return false;
            }

            try
            {
                int normalizedDays = NormalizeConfiguredDaysBack(daysBack);
                int normalizedMax = NormalizeMaxEvents(maxPerLog);
                DateTime newestEventUtc;
                DateTime? startUtc = null;
                DateTime? endUtc = null;

                if (TryGetNewestEventUtc(evtxPath, out newestEventUtc))
                {
                    startUtc = newestEventUtc.AddDays(-normalizedDays);
                    endUtc = newestEventUtc;
                    windowDescription = "last " + normalizedDays + " day(s) anchored to newest event in EVTX";
                }
                else
                {
                    windowDescription = "all available events (EVTX timestamps unavailable)";
                }

                stats.DaysBack = normalizedDays;
                Func<EventLogReader> open = delegate { return new EventLogReader(evtxPath, PathType.FilePath); };
                return TryExportEvents(open, stats.Label, false, csvPath, normalizedMax, startUtc, endUtc, formatDeadlineUtc, stats, out count, out error);
            }
            catch (Exception ex)
            {
                error = ex.Message;
                Logger.Error("EventLog filtered EVTX export " + evtxPath, ex);
                return false;
            }
        }

        public static string ReadNewestComputerName(string evtxPath)
        {
            try
            {
                var query = new EventLogQuery(evtxPath, PathType.FilePath) { ReverseDirection = true };
                using (var reader = new EventLogReader(query))
                using (EventRecord record = reader.ReadEvent())
                    return record != null ? record.MachineName ?? "" : "";
            }
            catch (Exception ex)
            {
                Logger.Warning("ReadNewestComputerName " + evtxPath + ": " + ex.Message);
                return "";
            }
        }

        private static bool TryGetNewestEventUtc(string evtxPath, out DateTime newestEventUtc)
        {
            newestEventUtc = DateTime.MinValue;
            using (var reader = new EventLogReader(evtxPath, PathType.FilePath))
            {
                EventRecord record;
                while ((record = reader.ReadEvent()) != null)
                {
                    try
                    {
                        if (record.TimeCreated.HasValue)
                        {
                            DateTime timeUtc = record.TimeCreated.Value.ToUniversalTime();
                            if (timeUtc > newestEventUtc)
                                newestEventUtc = timeUtc;
                        }
                    }
                    catch (Exception ex)
                    {
                        Logger.Warning("TryGetNewestEventUtc " + evtxPath + ": " + ex.Message);
                    }
                    finally
                    {
                        record.Dispose();
                    }
                }
            }

            return newestEventUtc > DateTime.MinValue;
        }

        // Two passes: choose the events first, then format and write only those. A live log can change between
        // the passes, so its events are identified by record id; in a file the position cannot be forged.
        private static bool TryExportEvents(Func<EventLogReader> open, string logLabel, bool useRecordId, string csvPath, int maxPerLog,
            DateTime? startUtc, DateTime? endUtc, DateTime? formatDeadlineUtc, EventLogExportStats stats, out int count, out string error)
        {
            var selector = new EventLogSelector(maxPerLog, stats);
            using (EventLogReader reader = open())
            {
                EventRecord record;
                for (long position = 0; (record = reader.ReadEvent()) != null; position++)
                {
                    using (record)
                    {
                        if (!ShouldIncludeRecord(record, startUtc, endUtc))
                        {
                            if (record.TimeCreated.HasValue) stats.EventsOutsideWindow++;
                            else stats.EventsWithoutTime++;
                            continue;
                        }
                        stats.EventsInWindow++;
                        EventRecord current = record;
                        string provider = SafeGetString(delegate { return current.ProviderName; });
                        DateTime time = record.TimeCreated.HasValue ? record.TimeCreated.Value.ToUniversalTime() : DateTime.MinValue;
                        selector.Add(GetRecordKey(record, position, useRecordId), record.Id,
                            EventLogSource.IsKeyEvent(record.Id, provider, logLabel), time);
                    }
                }
            }

            HashSet<long> selected = stats.Skipped > 0 ? selector.GetSelectedKeys() : null;
            bool written;
            using (EventLogReader reader = open())
            {
                written = TryExportFromReader(reader, selected, useRecordId, csvPath, maxPerLog, startUtc, endUtc, formatDeadlineUtc, out count, out error);
            }
            // A live log that was cleared or rolled over in between, or records that could not be formatted.
            stats.Lost = Math.Max(0, stats.EventsInWindow - stats.Skipped - count);
            return written;
        }

        /// <summary>
        /// True when the last events of an EVTX file are not all in a CSV that was written after it, so the CSV
        /// stopped early. The CSV has local times of the collected host, so all of them must fit one time zone
        /// offset. Several events are needed because scheduled events repeat with the same text.
        /// </summary>
        public static bool AreLastEventsMissing(string evtxPath, List<Dictionary<string, string>> csvRows)
        {
            const int eventsToFind = 5;
            const int maxOffsetQuarters = 14 * 4;
            try
            {
                var last = new List<KeyValuePair<DateTime, string>>();
                var query = new EventLogQuery(evtxPath, PathType.FilePath) { ReverseDirection = true };
                using (var reader = new EventLogReader(query))
                {
                    EventRecord record;
                    while (last.Count < eventsToFind && (record = reader.ReadEvent()) != null)
                        using (record)
                            if (record.TimeCreated.HasValue)
                                last.Add(new KeyValuePair<DateTime, string>(WholeSecond(record.TimeCreated.Value.ToUniversalTime()),
                                    BuildEventKey(record.Id.ToString(), record.ProviderName, FlattenRecordData(record.ToXml()))));
                }
                if (last.Count == 0) return false;

                var rows = new HashSet<KeyValuePair<DateTime, string>>();
                foreach (Dictionary<string, string> row in csvRows)
                {
                    DateTime time;
                    if (DateTime.TryParse(GetColumn(row, "TimeCreated"), System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.None, out time))
                        rows.Add(new KeyValuePair<DateTime, string>(WholeSecond(time),
                            BuildEventKey(GetColumn(row, "EventId"), GetColumn(row, "ProviderName"), GetColumn(row, EventLogDataHelper.EventDataColumn))));
                }
                for (int quarter = -maxOffsetQuarters; quarter <= maxOffsetQuarters; quarter++)
                {
                    bool all = true;
                    foreach (KeyValuePair<DateTime, string> item in last)
                        if (!rows.Contains(new KeyValuePair<DateTime, string>(item.Key.AddMinutes(15 * quarter), item.Value))) { all = false; break; }
                    if (all) return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                Logger.Warning("AreLastEventsMissing " + evtxPath + ": " + ex.Message);
                return false;
            }
        }

        private static string GetColumn(Dictionary<string, string> row, string name)
        {
            string value;
            return row.TryGetValue(name, out value) ? value ?? "" : "";
        }

        private static string BuildEventKey(string id, string provider, string data)
        {
            return id + "\n" + (provider ?? "") + "\n" + data;
        }

        private static DateTime WholeSecond(DateTime time)
        {
            return new DateTime(time.Year, time.Month, time.Day, time.Hour, time.Minute, time.Second, DateTimeKind.Unspecified);
        }

        private static string FlattenRecordData(string xml)
        {
            return EventLogDataHelper.FlattenEventData(EventLogDataHelper.ExtractEventDataFromXml(xml), 48, 220, 2400);
        }

        private static long GetRecordKey(EventRecord record, long position, bool useRecordId)
        {
            return useRecordId && record.RecordId.HasValue ? record.RecordId.Value : position;
        }

        private static bool TryExportFromReader(EventLogReader reader, HashSet<long> selected, bool useRecordId, string csvPath, int maxPerLog, DateTime? startUtc, DateTime? endUtc, DateTime? formatDeadlineUtc, out int count, out string error)
        {
            count = 0;
            error = null;
            int writtenCount = 0;
            string csvDir = Path.GetDirectoryName(csvPath);
            if (!string.IsNullOrEmpty(csvDir) && !Directory.Exists(csvDir))
                Directory.CreateDirectory(csvDir);

            try
            {
                AtomicFile.WriteText(csvPath, new UTF8Encoding(false), delegate(StreamWriter sw)
                {
                    sw.WriteLine("TimeCreated,EventId,LevelDisplayName,ProviderName,Computer,UserId,TaskDisplayName,Message," + EventLogDataHelper.EventDataColumn);

                    int budgetSec = GetConfiguredFormatBudgetSeconds();
                    DateTime formatDeadline = formatDeadlineUtc.HasValue ? formatDeadlineUtc.Value
                        : budgetSec > 0 ? DateTime.UtcNow.AddSeconds(budgetSec) : DateTime.MaxValue;
                    int degraded = 0;

                    EventRecord record;
                    for (long position = 0; writtenCount < maxPerLog && (record = reader.ReadEvent()) != null; position++)
                    {
                        try
                        {
                            if (selected != null && !selected.Contains(GetRecordKey(record, position, useRecordId)))
                                continue;
                            if (!ShouldIncludeRecord(record, startUtc, endUtc))
                                continue;
                            // Past the budget, skip the expensive publisher-template formatting but KEEP
                            // the event and its full structured EventData (no forensic loss).
                            bool degrade = DateTime.UtcNow >= formatDeadline;
                            WriteRecord(sw, record, degrade);
                            if (degrade) degraded++;
                            writtenCount++;
                        }
                        catch (Exception ex)
                        {
                            Logger.Warning("EventLogFilteredCsvExporter.WriteRecord: " + ex.Message);
                        }
                        finally
                        {
                            record.Dispose();
                        }
                    }

                    if (degraded > 0)
                        Console.WriteLine(string.Format("      ({0}s format budget exceeded: {1}/{2} events kept with fast formatting; all events + structured EventData retained, message/level/task display degraded)", budgetSec, degraded, writtenCount));
                });

                count = writtenCount;
                return true;
            }
            catch (Exception ex)
            {
                count = writtenCount;
                error = ex.Message;
                return false;
            }
        }

        private static bool ShouldIncludeRecord(EventRecord record, DateTime? startUtc, DateTime? endUtc)
        {
            if (!startUtc.HasValue || !endUtc.HasValue)
                return true;
            if (record == null || !record.TimeCreated.HasValue)
                return false;

            DateTime eventUtc = record.TimeCreated.Value.ToUniversalTime();
            return eventUtc >= startUtc.Value && eventUtc <= endUtc.Value;
        }

        private static void WriteRecord(StreamWriter sw, EventRecord record)
        {
            WriteRecord(sw, record, false);
        }

        /// <param name="degrade">When true, skip the expensive publisher-template lookups
        /// (FormatDescription / LevelDisplayName / TaskDisplayName) and use cheap numeric/structured
        /// equivalents. The structured EventData column is unaffected, so normalizers are unchanged.</param>
        internal static void WriteRecord(StreamWriter sw, EventRecord record, bool degrade)
        {
            string xml = "";
            try { xml = record.ToXml(); }
            catch { xml = ""; }

            string flattenedEventData = FlattenRecordData(xml);
            string time = SafeGetString(delegate { return record.TimeCreated.HasValue ? record.TimeCreated.Value.ToUniversalTime().ToString("o", System.Globalization.CultureInfo.InvariantCulture) : ""; });
            string eventId = SafeGetString(delegate { return record.Id.ToString(); });
            string level = degrade
                ? SafeGetString(delegate { return record.Level.HasValue ? record.Level.Value.ToString() : ""; })
                : SafeGetString(delegate { return record.LevelDisplayName ?? ""; });
            string provider = SafeGetString(delegate { return record.ProviderName ?? ""; });
            string computer = SafeGetString(delegate { return record.MachineName ?? ""; });
            string userId = SafeGetString(delegate { return record.UserId != null ? record.UserId.Value : ""; });
            string taskDisplay = degrade
                ? SafeGetString(delegate { return record.Task.HasValue ? record.Task.Value.ToString() : ""; })
                : SafeGetString(delegate { return record.TaskDisplayName ?? (record.Task.HasValue ? record.Task.Value.ToString() : ""); });
            string message = degrade
                ? (flattenedEventData.Length > 500 ? flattenedEventData.Substring(0, 497) + "..." : flattenedEventData)
                : BuildFilteredEventMessage(record, flattenedEventData, xml);

            sw.WriteLine(string.Join(",",
                Csv(time),
                Csv(eventId),
                Csv(level),
                Csv(provider),
                Csv(computer),
                Csv(userId),
                Csv(taskDisplay),
                Csv(message),
                Csv(flattenedEventData)));
        }

        private static string BuildTimeRangeXPath(DateTime startUtc, DateTime endUtc)
        {
            string startStr = startUtc.ToString("yyyy-MM-ddTHH:mm:ssZ");
            string endStr = endUtc.ToString("yyyy-MM-ddTHH:mm:ssZ");
            return string.Format("*[System[TimeCreated[@SystemTime>='{0}' and @SystemTime<='{1}']]]", startStr, endStr);
        }

        private static string BuildFilteredEventMessage(EventRecord record, string flattenedEventData, string xml)
        {
            string message = "";
            try { message = record.FormatDescription() ?? ""; }
            catch { message = ""; }

            message = EventLogDataHelper.SanitizeSingleLine(message);

            if (string.IsNullOrWhiteSpace(message) && !string.IsNullOrWhiteSpace(flattenedEventData))
                message = flattenedEventData;

            if (string.IsNullOrWhiteSpace(message) && !string.IsNullOrWhiteSpace(xml))
                message = EventLogDataHelper.SanitizeSingleLine(xml);

            if (message.Length > 500)
                message = message.Substring(0, 497) + "...";

            return message;
        }

        private static void TryDeleteIncompleteCsv(string csvPath)
        {
            try
            {
                if (!string.IsNullOrEmpty(csvPath) && File.Exists(csvPath))
                    File.Delete(csvPath);
            }
            catch (Exception ex)
            {
                Logger.Warning("TryDeleteIncompleteCsv " + (csvPath ?? "") + ": " + ex.Message);
            }
        }

        private static string Csv(string value)
        {
            string text = CsvUtils.EncodeLineBreaks(value ?? "");
            return "\"" + text.Replace("\"", "\"\"") + "\"";
        }

        private static string SafeGetString(Func<string> getter)
        {
            try
            {
                return getter() ?? "";
            }
            catch
            {
                return "";
            }
        }
    }
}
