using System;
using System.Collections.Generic;
using System.Text;
using IR_Collect;
using IR_Collect.Analysis;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    public static class UacAuthEventNormalizer
    {
        public const string SourceName = "UacAuth";

        public static List<Fact> ToFacts(string csvPath)
        {
            var list = new List<Fact>();
            var rows = CorrelationCsvHelper.ReadCsv(csvPath);
            for (int i = 0; i < rows.Count; i++)
            {
                var row = rows[i];
                string timeText = CorrelationCsvHelper.Get(row, "Time");
                string timeUtc = CorrelationCsvHelper.Get(row, "TimeUtc");
                string timeParseStatus = CorrelationCsvHelper.Get(row, "TimeParseStatus");
                string origin = CorrelationCsvHelper.Get(row, "Origin");
                string journalUid = CorrelationCsvHelper.Get(row, "JournalUid");
                string journalComm = CorrelationCsvHelper.Get(row, "JournalComm");
                string journalExe = CorrelationCsvHelper.Get(row, "JournalExe");
                string journalTransport = CorrelationCsvHelper.Get(row, "JournalTransport");
                string journalEntryIndex = CorrelationCsvHelper.Get(row, "JournalEntryIndex");
                string journalPath = CorrelationCsvHelper.Get(row, "JournalPath");
                string subSource = CorrelationCsvHelper.Get(row, "Source");
                string action = CorrelationCsvHelper.Get(row, "Action");
                string user = CorrelationCsvHelper.Get(row, "User");
                string targetUser = CorrelationCsvHelper.Get(row, "TargetUser");
                string remoteIp = CorrelationCsvHelper.Get(row, "RemoteIP");
                string remoteName = CorrelationCsvHelper.Get(row, "RemoteName");
                string terminal = CorrelationCsvHelper.Get(row, "Terminal");
                string commandLine = CorrelationCsvHelper.Get(row, "CommandLine");
                string details = CorrelationCsvHelper.Get(row, "Details");

                bool journalRow = !string.IsNullOrWhiteSpace(journalPath) ||
                    !string.IsNullOrWhiteSpace(journalEntryIndex);
                DateTime time;
                string confidence = FactTimeMetadata.MediumConfidence;
                if (!string.IsNullOrWhiteSpace(timeUtc))
                {
                    time = CorrelationCsvHelper.ParseDateTime(timeUtc, DateTime.MinValue);
                    if (time.Kind == DateTimeKind.Unspecified)
                        time = DateTime.SpecifyKind(time, DateTimeKind.Utc);
                    if (journalRow)
                    {
                        confidence = string.Equals(origin, "verified", StringComparison.OrdinalIgnoreCase)
                            ? FactTimeMetadata.MediumConfidence
                            : FactTimeMetadata.LowConfidence;
                    }
                    else
                        confidence = FactTimeMetadata.HighConfidence;
                }
                else
                    time = CorrelationCsvHelper.ParseDateTime(timeText, DateTime.MinValue);

                // A text row whose sudo fields were ambiguous (or marked unverified) is Low whether
                // or not its time is in UTC: syslog-format lines without a year have no TimeUtc.
                if (!journalRow &&
                    (details.IndexOf("fields_ambiguous=1", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     string.Equals(origin, "unverified", StringComparison.OrdinalIgnoreCase)))
                    confidence = FactTimeMetadata.LowConfidence;

                if (journalRow && !string.Equals(timeParseStatus, "epoch-utc", StringComparison.Ordinal))
                    confidence = FactTimeMetadata.LowConfidence;

                var fact = new Fact(SourceName + "_" + i.ToString(), time, SourceName, string.IsNullOrWhiteSpace(action) ? "AuthEventObserved" : action.Trim());
                FactTimeMetadata.Apply(fact,
                    FactTimeMetadata.HasUsableTime(time) ? FactTimeMetadata.EventTimeKind : FactTimeMetadata.UnknownTimeKind,
                    FactTimeMetadata.HasUsableTime(time) ? confidence : FactTimeMetadata.LowConfidence);
                fact.SourceFile = ArtifactNames.UacAuthEventsCsv;
                fact.RawRef = ArtifactNames.UacAuthEventsCsv + ":" + (i + 2);
                fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
                fact.Details = BuildDetails(subSource, details, commandLine, journalRow, origin, journalUid, journalComm,
                    journalExe, journalTransport, journalEntryIndex, journalPath);

                AddEntity(fact, "User", user);
                AddEntity(fact, "TargetUser", targetUser);
                AddEntity(fact, "RemoteIP", remoteIp);
                AddEntity(fact, "RemoteName", remoteName);
                AddEntity(fact, "Terminal", terminal);
                AddEntity(fact, "CommandLine", commandLine);

                if (!FactTimeMetadata.HasUsableTime(time))
                {
                    fact.ParserNote = "UAC auth row did not provide a usable timestamp.";
                    fact.FallbackUsed = true;
                }

                list.Add(fact);
            }

            return list;
        }

        private static string BuildDetails(string subSource, string details, string commandLine, bool journalRow,
            string origin, string journalUid, string journalComm, string journalExe, string journalTransport,
            string journalEntryIndex, string journalPath)
        {
            var sb = new StringBuilder();
            if (journalRow)
            {
                AppendDetail(sb, "origin", origin);
                AppendDetail(sb, "uid", journalUid);
                AppendDetail(sb, "comm", journalComm);
                AppendDetail(sb, "exe", journalExe);
                AppendDetail(sb, "transport", journalTransport);
                AppendDetail(sb, "entry_index", journalEntryIndex);
                AppendDetail(sb, "path", journalPath);
                AppendDetail(sb, "journal_source", "journal");
            }
            if (!string.IsNullOrWhiteSpace(details))
            {
                if (sb.Length > 0)
                    sb.Append(" | ");
                sb.Append(details.Trim());
            }
            AppendDetail(sb, "command", commandLine);
            AppendDetail(sb, "source", subSource);
            return sb.ToString();
        }

        private static void AppendDetail(StringBuilder sb, string key, string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return;
            if (sb.Length > 0)
                sb.Append(" | ");
            sb.Append(UacAuthDetailEscape.EscapeKey(key.Trim()));
            sb.Append("=");
            sb.Append(UacAuthDetailEscape.EscapeValue(value.Trim()));
        }

        private static void AddEntity(Fact fact, string type, string value)
        {
            if (fact == null || string.IsNullOrWhiteSpace(value))
                return;
            fact.AddEntity(type, value.Trim());
        }
    }
}