using System;
using System.Collections.Generic;
using IR_Collect;
using IR_Collect.Analysis;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    public static class UacHiddenProcessNormalizer
    {
        public const string SourceName = "UacHiddenProcess";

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
                if (string.IsNullOrEmpty(pid))
                    continue;

                string hasExeRaw = CorrelationCsvHelper.Get(row, "HasExeLink").Trim();
                bool hasExe = string.Equals(hasExeRaw, "true", StringComparison.OrdinalIgnoreCase) ||
                    hasExeRaw == "1";
                string exeTarget = UntrustedText.SanitizeUtf8String(
                    CorrelationCsvHelper.Get(row, "ExeTarget"));
                if (!string.IsNullOrWhiteSpace(exeTarget))
                    hasExe = true;
                string exeDeletedRaw = CorrelationCsvHelper.Get(row, "ExeDeleted").Trim();
                bool exeDeleted = string.Equals(exeDeletedRaw, "true", StringComparison.OrdinalIgnoreCase) ||
                    exeDeletedRaw == "1";
                string sourcePath = UntrustedText.SanitizeUtf8String(
                    CorrelationCsvHelper.Get(row, "SourcePath")).Trim();
                string lineNumber = UntrustedText.SanitizeUtf8String(
                    CorrelationCsvHelper.Get(row, "LineNumber")).Trim();

                var fact = new Fact(SourceName + "_" + i.ToString(),
                    DateTime.MinValue, SourceName, "HiddenProcessObserved");
                FactTimeMetadata.Apply(fact,
                    FactTimeMetadata.UnknownTimeKind,
                    FactTimeMetadata.LowConfidence);
                fact.SourceFile = ArtifactNames.UacHiddenProcessesCsv;
                fact.RawRef = ArtifactNames.UacHiddenProcessesCsv + ":" + (i + 2);
                fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
                fact.Details = BuildDetails(pid, hasExe, exeTarget, exeDeleted,
                    sourcePath, lineNumber);
                if (CorrelationCsvHelper.Get(row, "LinkConflict") == "1") fact.Details += "; link_conflict=1";
                if (CorrelationCsvHelper.Get(row, "TargetTruncated") == "1") fact.Details += "; target_truncated=1";
                fact.ParserNote = "The UAC process collector recorded a PID visible in /proc but absent from ps output. Short-lived processes can appear as collection races when no matching /proc/<pid>/exe link exists.";
                fact.FallbackUsed = true;

                AddEntity(fact, "ProcessId", pid);
                if (!string.IsNullOrWhiteSpace(exeTarget))
                    AddEntity(fact, "Path", exeTarget);
                facts.Add(fact);
            }
            return facts;
        }

        private static string BuildDetails(string pid, bool hasExe,
            string exeTarget, bool exeDeleted, string sourcePath,
            string lineNumber)
        {
            var parts = new List<string>();
            AddPart(parts, "pid", pid);
            AddPart(parts, "has_exe", hasExe ? "true" : "false");
            AddPart(parts, "exe_target", exeTarget);
            AddPart(parts, "exe_deleted", exeDeleted ? "true" : "false");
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
