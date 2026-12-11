using System;
using System.Collections.Generic;
using IR_Collect;
using IR_Collect.Analysis;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    public static class UacJournalEventNormalizer
    {
        public const string SourceName = "UacJournalEvent";

        public static List<Fact> ToFacts(string csvPath)
        {
            var facts = new List<Fact>();
            var rows = CorrelationCsvHelper.ReadCsv(csvPath);
            for (int i = 0; i < rows.Count; i++)
            {
                var row = rows[i];
                string timeUtc = CorrelationCsvHelper.Get(row, "TimeUtc");
                string parseStatus = CorrelationCsvHelper.Get(row, "TimeParseStatus");
                string identifier = CorrelationCsvHelper.Get(row, "Identifier");
                string priority = CorrelationCsvHelper.Get(row, "Priority");
                string host = CorrelationCsvHelper.Get(row, "Host");
                string uid = CorrelationCsvHelper.Get(row, "Uid");
                string executable = CorrelationCsvHelper.Get(row, "Executable");
                string commandLine = CorrelationCsvHelper.Get(row, "CommandLine");
                string message = CorrelationCsvHelper.Get(row, "Message");
                string sourcePath = CorrelationCsvHelper.Get(row, "SourcePath");
                string details = CorrelationCsvHelper.Get(row, "Details");
                string transport = CorrelationCsvHelper.Get(row, "Transport");

                string action = ClassifyAction(identifier, priority);
                DateTime time = CorrelationCsvHelper.ParseDateTime(timeUtc, DateTime.MinValue);
                var fact = new Fact(SourceName + "_" + i.ToString(), time, SourceName, action);
                bool hasTime = FactTimeMetadata.HasUsableTime(time);
                string confidence = string.Equals(parseStatus, "epoch-utc", StringComparison.Ordinal)
                    ? FactTimeMetadata.HighConfidence
                    : FactTimeMetadata.LowConfidence;
                FactTimeMetadata.Apply(fact,
                    hasTime ? FactTimeMetadata.EventTimeKind : FactTimeMetadata.UnknownTimeKind,
                    hasTime ? confidence : FactTimeMetadata.LowConfidence);
                fact.SourceFile = ArtifactNames.UacJournalEventsCsv;
                fact.RawRef = ArtifactNames.UacJournalEventsCsv + ":" + (i + 2);
                fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
                fact.ParserNote = "The fact records a normalized systemd journal entry and does not by itself prove authentication success, account change success, or malicious intent.";
                fact.Details = BuildDetails(identifier, priority, transport, message, sourcePath, details);

                if (!string.IsNullOrWhiteSpace(uid))
                    fact.AddEntity("User", "uid:" + uid.Trim());
                AddEntity(fact, "JournalExe", CorrelationCsvHelper.Get(row, "JournalExe"));
                AddEntity(fact, "JournalComm", CorrelationCsvHelper.Get(row, "JournalComm"));
                AddEntity(fact, "Process", executable);
                AddEntity(fact, "CommandLine", commandLine);
                AddEntity(fact, "Host", host);
                AddEntity(fact, "Path", sourcePath);
                AddEntity(fact, "Transport", transport);

                if (!hasTime)
                    fact.FallbackUsed = true;

                facts.Add(fact);
            }
            return facts;
        }

        private static string ClassifyAction(string identifier, string priority)
        {
            string id = (identifier ?? "").Trim();
            if (id.Length == 0)
            {
                int pri;
                if (int.TryParse((priority ?? "").Trim(), out pri) && pri >= 0 && pri <= 3)
                    return "JournalError";
                return "JournalEventObserved";
            }
            if (IsAuthFamily(id))
                return "JournalAuthEvent";
            if (IsAccountFamily(id))
                return "JournalAccountChange";
            if (IsScheduledFamily(id))
                return "JournalScheduledTask";
            int p;
            if (int.TryParse((priority ?? "").Trim(), out p) && p >= 0 && p <= 3)
                return "JournalError";
            return "JournalEventObserved";
        }

        private static bool IsAuthFamily(string id)
        {
            return string.Equals(id, "sshd", StringComparison.Ordinal) ||
                string.Equals(id, "sshd-session", StringComparison.Ordinal) ||
                string.Equals(id, "sudo", StringComparison.Ordinal) ||
                string.Equals(id, "su", StringComparison.Ordinal) ||
                string.Equals(id, "login", StringComparison.Ordinal) ||
                string.Equals(id, "systemd-logind", StringComparison.Ordinal) ||
                string.Equals(id, "polkitd", StringComparison.Ordinal) ||
                string.Equals(id, "pkexec", StringComparison.Ordinal);
        }

        private static bool IsAccountFamily(string id)
        {
            return string.Equals(id, "adduser", StringComparison.Ordinal) ||
                string.Equals(id, "addgroup", StringComparison.Ordinal) ||
                string.Equals(id, "useradd", StringComparison.Ordinal) ||
                string.Equals(id, "usermod", StringComparison.Ordinal) ||
                string.Equals(id, "userdel", StringComparison.Ordinal) ||
                string.Equals(id, "groupadd", StringComparison.Ordinal) ||
                string.Equals(id, "groupmod", StringComparison.Ordinal) ||
                string.Equals(id, "groupdel", StringComparison.Ordinal) ||
                string.Equals(id, "passwd", StringComparison.Ordinal) ||
                string.Equals(id, "chpasswd", StringComparison.Ordinal) ||
                string.Equals(id, "chage", StringComparison.Ordinal) ||
                string.Equals(id, "gpasswd", StringComparison.Ordinal) ||
                string.Equals(id, "newusers", StringComparison.Ordinal) ||
                string.Equals(id, "systemd-sysusers", StringComparison.Ordinal);
        }

        private static bool IsScheduledFamily(string id)
        {
            return string.Equals(id, "cron", StringComparison.Ordinal) ||
                string.Equals(id, "CRON", StringComparison.Ordinal) ||
                string.Equals(id, "crond", StringComparison.Ordinal) ||
                string.Equals(id, "anacron", StringComparison.Ordinal) ||
                string.Equals(id, "atd", StringComparison.Ordinal) ||
                string.Equals(id, "at", StringComparison.Ordinal);
        }

        private static string BuildDetails(string identifier, string priority, string transport, string message,
            string sourcePath, string details)
        {
            var parts = new List<string>();
            AddPart(parts, "identifier", identifier);
            AddPart(parts, "priority", priority);
            AddPart(parts, "transport", transport);
            AddPart(parts, "source", sourcePath);
            if (!string.IsNullOrWhiteSpace(details))
                parts.Add(EscapeDetailsBlob(details.Trim()));
            if (!string.IsNullOrWhiteSpace(message))
                parts.Add("message=" + UacAuthDetailEscape.EscapeValue(message.Trim()));
            return string.Join("; ", parts.ToArray());
        }

        private static void AddPart(List<string> parts, string name, string value)
        {
            if (!string.IsNullOrWhiteSpace(value))
                parts.Add(name + "=" + UacAuthDetailEscape.EscapeValue(value.Trim()));
        }

        private static string EscapeDetailsBlob(string value)
        {
            if (string.IsNullOrEmpty(value))
                return "";
            if (value.IndexOf('=') < 0 && value.IndexOf(';') < 0 && value.IndexOf('|') < 0 && value.IndexOf('%') < 0)
                return value;
            string[] segments = value.Split(';');
            for (int i = 0; i < segments.Length; i++)
            {
                string segment = segments[i].Trim();
                if (segment.Length == 0)
                {
                    segments[i] = segment;
                    continue;
                }
                int eq = segment.IndexOf('=');
                if (eq <= 0)
                {
                    segments[i] = UacAuthDetailEscape.EscapeValue(segment);
                    continue;
                }
                string key = segment.Substring(0, eq).Trim();
                string val = segment.Substring(eq + 1);
                segments[i] = UacAuthDetailEscape.EscapeKey(key) + "=" + UacAuthDetailEscape.EscapeValue(val);
            }
            return string.Join("; ", segments);
        }

        private static void AddEntity(Fact fact, string type, string value)
        {
            if (fact != null && !string.IsNullOrWhiteSpace(value))
                fact.AddEntity(type, value.Trim());
        }
    }
}