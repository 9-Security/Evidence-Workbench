using System;
using System.Collections.Generic;
using IR_Collect;
using IR_Collect.Analysis;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    public static class UacProcessLinkNormalizer
    {
        public const string SourceName = "UacProcessLink";

        public static List<Fact> ToFacts(string csvPath)
        {
            var facts = new List<Fact>();
            List<Dictionary<string, string>> rows =
                CorrelationCsvHelper.ReadCsv(csvPath);
            for (int i = 0; i < rows.Count; i++)
            {
                Dictionary<string, string> row = rows[i];
                string pid = UntrustedText.SanitizeUtf8String(
                    CorrelationCsvHelper.Get(row, "ProcessId")).Trim();
                string linkType = UntrustedText.SanitizeUtf8String(
                    CorrelationCsvHelper.Get(row, "LinkType")).Trim().ToLowerInvariant();
                string targetPath = UntrustedText.SanitizeUtf8String(
                    CorrelationCsvHelper.Get(row, "TargetPath"));
                string deletedRaw = CorrelationCsvHelper.Get(row, "Deleted").Trim();
                bool deleted = string.Equals(deletedRaw, "true", StringComparison.OrdinalIgnoreCase) ||
                    deletedRaw == "1";
                string sourcePath = UntrustedText.SanitizeUtf8String(
                    CorrelationCsvHelper.Get(row, "SourcePath")).Trim();
                string lineNumber = UntrustedText.SanitizeUtf8String(
                    CorrelationCsvHelper.Get(row, "LineNumber")).Trim();

                string action;
                if (linkType == "exe")
                    action = "ProcessExeLink";
                else if (linkType == "cwd")
                    action = "ProcessCwdLink";
                else
                    continue;

                if (string.IsNullOrEmpty(pid) || string.IsNullOrWhiteSpace(targetPath))
                    continue;

                var fact = new Fact(SourceName + "_" + i.ToString(),
                    DateTime.MinValue, SourceName, action);
                FactTimeMetadata.Apply(fact,
                    FactTimeMetadata.UnknownTimeKind,
                    FactTimeMetadata.LowConfidence);
                fact.SourceFile = ArtifactNames.UacProcessLinksCsv;
                fact.RawRef = ArtifactNames.UacProcessLinksCsv + ":" + (i + 2);
                fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
                fact.Details = BuildDetails(pid, linkType, targetPath, deleted,
                    sourcePath, lineNumber);
                if (CorrelationCsvHelper.Get(row, "LinkConflict") == "1") fact.Details += "; link_conflict=1";
                if (row.ContainsKey("ExeConflict")) fact.Details += "; exe_conflict=" + (CorrelationCsvHelper.Get(row, "ExeConflict") == "1" ? "1" : "0");
                if (row.ContainsKey("CwdConflict")) fact.Details += "; cwd_conflict=" + (CorrelationCsvHelper.Get(row, "CwdConflict") == "1" ? "1" : "0");
                if (CorrelationCsvHelper.Get(row, "TargetTruncated") == "1") fact.Details += "; target_truncated=1";
                fact.ParserNote = "The UAC process collector recorded a /proc/<pid> symbolic link without a reliable process creation timestamp. Treat link target text as untrusted.";
                fact.FallbackUsed = true;

                AddEntity(fact, "ProcessId", pid);
                AddEntity(fact, "Path", targetPath);
                facts.Add(fact);
            }
            return facts;
        }

        private static string BuildDetails(string pid, string linkType,
            string targetPath, bool deleted, string sourcePath,
            string lineNumber)
        {
            var parts = new List<string>();
            AddPart(parts, "pid", pid);
            AddPart(parts, "link_type", linkType);
            AddPart(parts, "target", targetPath);
            AddPart(parts, "deleted", deleted ? "true" : "false");
            AddPart(parts, "source", sourcePath);
            AddPart(parts, "source_line", lineNumber);
            return string.Join("; ", parts.ToArray());
        }

        private static void AddPart(List<string> parts, string name,
            string value)
        {
            if (!string.IsNullOrWhiteSpace(value))
                parts.Add(UacAuthDetailEscape.EscapeKey(name) + "=" +
                    UacAuthDetailEscape.EscapeValue(value.Trim()));
        }

        private static void AddEntity(Fact fact, string type, string value)
        {
            if (fact != null && !string.IsNullOrWhiteSpace(value))
                fact.AddEntity(type, value.Trim());
        }
    }
}
