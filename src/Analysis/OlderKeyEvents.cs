using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils;

namespace IR_Collect.Analysis
{
    // Supplement the chosen CSV, never the collection or export selection.
    internal static class OlderKeyEvents
    {
        internal const string Prefix = "Older key event check:";
        internal const string Header = "TimeCreated,EventId,LevelDisplayName,ProviderName,Computer,UserId,TaskDisplayName,Message,EventData";
        private const int MaxRecordChars = 1024 * 1024;
        internal sealed class Candidate
        {
            internal int Id;
            internal DateTime Time;
            internal string Provider, Data, Row;
            internal bool Cleared { get { return Id == 1102 || Id == 104; } }
        }
        internal sealed class Check
        {
            internal string Label, Error;
            internal DateTime? Oldest;
            internal bool Older;
            internal int Added;
            internal string Output;
        }
        internal sealed class Comparison
        {
            internal List<Candidate> Missing = new List<Candidate>();
            internal int Rows, PhysicalRows;
            internal DateTime? Newest;
            internal string Error;
        }

        private static void AddCandidate(List<Candidate> selected, Candidate candidate)
        {
            if (selected.Any(c => c.Id == candidate.Id && c.Time == candidate.Time && c.Provider == candidate.Provider && c.Data == candidate.Data)) return;
            int index = selected.FindIndex(c => (candidate.Cleared && !c.Cleared) ||
                (candidate.Cleared == c.Cleared && candidate.Time > c.Time));
            if (index < 0) index = selected.Count;
            if (index >= 500) return;
            selected.Insert(index, candidate);
            if (selected.Count > 500) selected.RemoveAt(500);
        }

        internal static List<Candidate> Select(IEnumerable<Candidate> candidates)
        {
            var selected = new List<Candidate>();
            foreach (Candidate candidate in candidates) AddCandidate(selected, candidate);
            return selected;
        }

        // Reads one logical record without changing the text, including quoted line breaks.
        private static string ReadRecord(TextReader reader)
        {
            var value = new StringBuilder();
            bool quote = false;
            int next;
            while ((next = reader.Read()) >= 0)
            {
                char c = (char)next;
                value.Append(c);
                if (value.Length > MaxRecordChars) throw new IOException("CSV record exceeds check limit");
                if (c == '"') quote = !quote;
                if (!quote && (c == '\n' || c == '\r'))
                {
                    if (c == '\r' && reader.Peek() == '\n') value.Append((char)reader.Read());
                    break;
                }
            }
            if (quote) throw new IOException("CSV has unfinished quotes");
            return value.Length == 0 ? null : value.ToString();
        }

        private static string Signature(string id, string provider, string data)
        {
            return id + "\n" + provider + "\n" + CsvUtils.EncodeLineBreaks(data);
        }

        internal static Comparison Compare(IEnumerable<Candidate> candidates, TextReader reader, long bytes)
        {
            var result = new Comparison();
            try
            {
                if (bytes > CorrelationCsvHelper.MaxCsvFileBytes) throw new IOException("CSV exceeds 100 MiB");
                List<Candidate> selected = Select(candidates);
                var pending = selected.GroupBy(c => Signature(c.Id.ToString(CultureInfo.InvariantCulture), c.Provider, c.Data))
                    .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);
                var present = new HashSet<Candidate>();
                string header = ReadRecord(reader);
                string[] columns = CsvUtils.SplitLine(header);
                int ti = Array.IndexOf(columns, "TimeCreated"), id = Array.IndexOf(columns, "EventId"), pr = Array.IndexOf(columns, "ProviderName"), da = Array.IndexOf(columns, "EventData");
                if (ti < 0 || id < 0 || pr < 0 || da < 0) throw new IOException("CSV columns are unavailable");
                long chars = header.Length;
                string raw;
                while ((raw = ReadRecord(reader)) != null)
                {
                    chars += raw.Length;
                    if (chars > CorrelationCsvHelper.MaxCsvFileBytes) throw new IOException("CSV exceeds check limit");
                    int physical = 0;
                    for (int i = 0; i < raw.Length; i++)
                        if (raw[i] == '\n' || (raw[i] == '\r' && (i + 1 == raw.Length || raw[i + 1] != '\n'))) physical++;
                    result.PhysicalRows += Math.Max(1, physical);
                    if (result.PhysicalRows > CorrelationCsvHelper.MaxCsvRows) throw new IOException("CSV exceeds row limit");
                    if (string.IsNullOrWhiteSpace(raw)) continue;
                    result.Rows++;
                    string[] row = CsvUtils.SplitLine(raw);
                    if (row.Length != columns.Length) throw new IOException("CSV row has wrong column count");
                    DateTime time;
                    if (!DateTime.TryParse(row[ti], CultureInfo.CurrentCulture, DateTimeStyles.RoundtripKind, out time)) continue;
                    bool explicitZone = time.Kind != DateTimeKind.Unspecified;
                    if (explicitZone) time = time.ToUniversalTime();
                    if (explicitZone && (!result.Newest.HasValue || time > result.Newest.Value)) result.Newest = time;
                    List<Candidate> possible;
                    if (!pending.TryGetValue(Signature(row[id], row[pr], row[da]), out possible)) continue;
                    long second = time.Ticks / TimeSpan.TicksPerSecond;
                    foreach (Candidate candidate in possible)
                    {
                        long delta = second - candidate.Time.Ticks / TimeSpan.TicksPerSecond;
                        if (delta == 0 || (!explicitZone && Math.Abs(delta) <= 14 * 3600 && delta % 900 == 0)) present.Add(candidate);
                    }
                }
                result.Missing = selected.Where(c => !present.Contains(c)).ToList();
            }
            catch (Exception ex) { result.Error = ex.Message; result.Missing.Clear(); }
            return result;
        }

        internal static Comparison CompareText(IEnumerable<Candidate> candidates, string text)
        {
            using (var reader = new StringReader(text)) return Compare(candidates, reader, Encoding.UTF8.GetByteCount(text));
        }

        internal static int Supplement(string source, string destination, IEnumerable<Candidate> candidates, out int rows)
        {
            DateTime? newest;
            return Supplement(source, destination, candidates, out rows, out newest);
        }

        private static int Supplement(string source, string destination, IEnumerable<Candidate> candidates, out int rows, out DateTime? newest)
        {
            rows = 0;
            newest = null;
            Comparison comparison;
            // Keep the source locked through comparison and staging so its contents cannot change between them.
            using (var stream = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var reader = new StreamReader(stream, new UTF8Encoding(false, true), true))
            {
                comparison = Compare(candidates, reader, stream.Length);
                if (comparison.Error != null) throw new IOException(comparison.Error);
                rows = comparison.Rows;
                newest = comparison.Newest;
                if (comparison.Missing.Count == 0) return 0;
                long extra = comparison.Missing.Sum(c => (long)Encoding.UTF8.GetByteCount(c.Row));
                if (stream.Length + extra > CorrelationCsvHelper.MaxCsvFileBytes || comparison.PhysicalRows + comparison.Missing.Count > CorrelationCsvHelper.MaxCsvRows)
                    throw new IOException("Adding key events would exceed the CSV reader limit");
                reader.DiscardBufferedData(); stream.Position = 0;
                // A rewound reader keeps its encoding and returns the byte order mark as text.
                if (reader.Peek() == 0xFEFF) reader.Read();
                string temp = AtomicFile.CreateTempPath(destination);
                try
                {
                    using (var writer = new StreamWriter(temp, false, new UTF8Encoding(false)))
                    {
                        string header = ReadRecord(reader);
                        // The row writer uses these columns in this order. Unknown schemas cannot be extended safely.
                        if (!CsvUtils.SplitLine(header).SequenceEqual(Header.Split(','))) throw new IOException("CSV schema differs from exporter");
                        writer.Write(header.TrimEnd('\r', '\n')); writer.Write("\r\n");
                        foreach (Candidate candidate in comparison.Missing) writer.Write(candidate.Row);
                        char[] buffer = new char[8192]; int count;
                        while ((count = reader.Read(buffer, 0, buffer.Length)) > 0) writer.Write(buffer, 0, count);
                    }
                    if (new FileInfo(temp).Length > CorrelationCsvHelper.MaxCsvFileBytes) throw new IOException("Copy exceeds CSV reader limit");
                    // Close source before atomically replacing an analysis CSV on Windows.
                    reader.Dispose(); stream.Dispose();
                    AtomicFile.Commit(temp, destination);
                }
                finally { AtomicFile.TryDelete(temp); }
            }
            return comparison.Missing.Count;
        }

        internal static Check Run(string label, string evtx, string csv, string destination, int days)
        {
            var check = new Check { Label = label };
            try
            {
                DateTime? newest = null;
                bool hasEvents = false;
                using (var reader = new EventLogReader(evtx, PathType.FilePath))
                using (EventRecord first = reader.ReadEvent())
                {
                    hasEvents = first != null;
                    if (first != null && first.TimeCreated.HasValue) check.Oldest = first.TimeCreated.Value.ToUniversalTime();
                }
                using (var reader = new EventLogReader(new EventLogQuery(evtx, PathType.FilePath) { ReverseDirection = true }))
                using (EventRecord last = reader.ReadEvent())
                    if (last != null && last.TimeCreated.HasValue) newest = last.TimeCreated.Value.ToUniversalTime();
                check.Older = check.Oldest.HasValue && newest.HasValue && check.Oldest.Value < newest.Value.AddDays(-days);
                var candidates = new List<Candidate>();
                string[] ids = EventLogSource.KeyEventIds.OrderBy(x => x, StringComparer.Ordinal).ToArray();
                for (int start = 0; start < ids.Length; start += 8)
                {
                    string xpath = "*[System[" + string.Join(" or ", ids.Skip(start).Take(8).Select(id => "EventID=" + id).ToArray()) + "]]";
                    using (var reader = new EventLogReader(new EventLogQuery(evtx, PathType.FilePath, xpath) { ReverseDirection = true }))
                    {
                        for (int n = 0; n < 5000; n++)
                        using (EventRecord record = reader.ReadEvent())
                        {
                            if (record == null) break;
                            if (!record.TimeCreated.HasValue || !EventLogSource.IsKeyEvent(record.Id, record.ProviderName, label)) continue;
                            string row;
                            using (var memory = new MemoryStream())
                            {
                                using (var writer = new StreamWriter(memory, new UTF8Encoding(false), 1024, true)) EventLogFilteredCsvExporter.WriteRecord(writer, record, true);
                                if (memory.Length > MaxRecordChars) throw new IOException("EVTX record exceeds check limit");
                                row = Encoding.UTF8.GetString(memory.ToArray());
                            }
                            string[] fields = CsvUtils.SplitLine(row);
                            AddCandidate(candidates, new Candidate { Id = record.Id, Time = record.TimeCreated.Value.ToUniversalTime(), Provider = fields[3], Data = fields[8], Row = row });
                        }
                    }
                }
                int rows;
                DateTime? newestRow;
                check.Added = Supplement(csv, destination, candidates, out rows, out newestRow);
                // The last record is not the newest one when the clock was set back; the CSV holds the newest events.
                if (newestRow.HasValue && check.Oldest.HasValue && check.Oldest.Value < newestRow.Value.AddDays(-days)) check.Older = true;
                if (rows == 0 && hasEvents) check.Older = true;
                if (check.Added > 0) check.Output = destination;
            }
            catch (Exception ex)
            {
                check.Error = ex.Message;
                Logger.Warning(Prefix + " " + label + ": " + ex.Message);
            }
            return check;
        }

        private static string Names(IEnumerable<Check> checks)
        {
            return string.Join(", ", checks.Take(5).Select(c => { string label = EventLogDataHelper.SanitizeSingleLine(c.Label ?? ""); return label.Length > 60 ? label.Substring(0, 60) : label; }).ToArray());
        }
        internal static string Warning(IEnumerable<Check> checks, int days)
        {
            List<Check> all = checks.ToList(), older = all.Where(c => c.Older).ToList(), added = all.Where(c => c.Added > 0).ToList(), failed = all.Where(c => c.Error != null).ToList();
            if (older.Count == 0 && added.Count == 0 && failed.Count == 0) return "";
            var parts = new List<string>();
            DateTime? oldest = older.Select(c => c.Oldest).Min();
            if (older.Count > 0) parts.Add(older.Count + " log(s) hold events older than the " + days + "-day window; oldest " + (oldest.HasValue ? oldest.Value.ToString("o") : "unknown") + ". Only key events older than the window are loaded when the check and copy succeed");
            parts.Add(added.Sum(c => c.Added) + " key event(s) added from EVTX" + (added.Count > 0 ? " to " + added.Count + " log(s): " + Names(added) : ""));
            if (failed.Count > 0) parts.Add(failed.Count + " log(s) could not be checked or supplemented (coverage unknown; existing CSV kept): " + Names(failed));
            parts.Add("EventLogDays changes the window");
            return Prefix + " " + string.Join(". ", parts.ToArray()) + ".";
        }

        // Drops the window clause only when the new check covers at least as many logs as the clause names.
        internal static string WithoutWindowClause(string note, int olderLogs)
        {
            if (note == null || !note.StartsWith(EventLogLimitNote.Prefix, StringComparison.Ordinal)) return note;
            string[] parts = note.Substring(EventLogLimitNote.Prefix.Length).Trim().TrimEnd('.').Split(';');
            string[] kept = parts.Where(p =>
            {
                var clause = System.Text.RegularExpressions.Regex.Match(p.Trim(),
                    @"^\d+ events in (\d+) log\(s\) are older than the \d+-day window \(EventLogDays\)$");
                int logs;
                return !clause.Success || !int.TryParse(clause.Groups[1].Value, out logs) || logs > olderLogs;
            }).ToArray();
            if (kept.Length == parts.Length) return note;
            string text = string.Join("; ", kept.Select(p => p.Trim()).ToArray());
            return text.Length == 0 ? "" : EventLogLimitNote.Prefix + " " + text + ".";
        }
    }
}
