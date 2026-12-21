using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using IR_Collect;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    public static class ServiceNormalizer
    {
        public const string SourceName = "Service";
        public const string ActionServiceConfigurationObserved = "ServiceConfigurationObserved";

        public static List<Fact> ToFacts(string servicesCsvPath)
        {
            var list = new List<Fact>();
            var rows = CorrelationCsvHelper.ReadCsv(servicesCsvPath);
            for (int i = 0; i < rows.Count; i++)
            {
                var row = rows[i];
                string serviceName = CorrelationCsvHelper.Get(row, "Name");
                string displayName = CorrelationCsvHelper.Get(row, "DisplayName");
                string pathName = CorrelationCsvHelper.Get(row, "PathName");
                string startMode = CorrelationCsvHelper.Get(row, "StartMode");
                string state = CorrelationCsvHelper.Get(row, "State");

                if (string.IsNullOrWhiteSpace(serviceName) && string.IsNullOrWhiteSpace(pathName))
                    continue;

                Fact fact = CreateFact(
                    SourceName + "_" + i.ToString(),
                    DateTime.MinValue,
                    FactTimeMetadata.InferTimeKind(SourceName, DateTime.MinValue),
                    FactTimeMetadata.InferTimeConfidence(SourceName, DateTime.MinValue),
                    ArtifactNames.ServicesCsv,
                    ArtifactNames.ServicesCsv + ":" + (i + 2),
                    serviceName,
                    displayName,
                    startMode,
                    state,
                    pathName);
                if (fact != null)
                    list.Add(fact);
            }
            return list;
        }

        internal static Fact CreateFact(
            string id,
            DateTime time,
            string timeKind,
            string timeConfidence,
            string sourceFile,
            string rawRef,
            string serviceName,
            string displayName,
            string startMode,
            string state,
            string pathName,
            string serviceDll = null,
            string objectName = null)
        {
            if (string.IsNullOrWhiteSpace(serviceName) && string.IsNullOrWhiteSpace(pathName))
                return null;

            var fact = new Fact(id, time, SourceName, ActionServiceConfigurationObserved);
            FactTimeMetadata.Apply(fact, timeKind, timeConfidence);
            fact.SourceFile = sourceFile;
            fact.RawRef = rawRef;
            fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
            fact.Details = BuildDetails(displayName, startMode, state, pathName, serviceDll, objectName);

            AddEntity(fact, "ServiceName", serviceName);
            AddPathEntities(fact, pathName);
            if (!string.IsNullOrWhiteSpace(serviceDll))
                AddDistinctPathEntities(fact, serviceDll);
            return fact;
        }

        private static string BuildDetails(
            string displayName,
            string startMode,
            string state,
            string pathName,
            string serviceDll = null,
            string objectName = null)
        {
            var parts = new List<string>();
            if (!string.IsNullOrWhiteSpace(displayName))
                parts.Add("DisplayName=" + displayName.Trim());
            if (!string.IsNullOrWhiteSpace(startMode))
                parts.Add("StartMode=" + startMode.Trim());
            if (!string.IsNullOrWhiteSpace(state))
                parts.Add("State=" + state.Trim());
            if (!string.IsNullOrWhiteSpace(pathName))
                parts.Add("PathName=" + TrimForDetails(pathName.Trim(), 320));
            if (!string.IsNullOrWhiteSpace(serviceDll))
                parts.Add("ServiceDll=" + TrimForDetails(serviceDll.Trim(), 320));
            if (!string.IsNullOrWhiteSpace(objectName))
                parts.Add("ObjectName=" + TrimForDetails(objectName.Trim(), 120));
            return string.Join("; ", parts.ToArray());
        }

        private static string TrimForDetails(string value, int maxLength)
        {
            if (string.IsNullOrWhiteSpace(value) || value.Length <= maxLength)
                return value ?? "";
            return value.Substring(0, maxLength - 3) + "...";
        }

        private static void AddEntity(Fact fact, string type, string value)
        {
            if (fact == null || string.IsNullOrWhiteSpace(value))
                return;
            fact.AddEntity(type, value.Trim());
        }

        private static void AddPathEntities(Fact fact, string pathName)
        {
            if (fact == null || string.IsNullOrWhiteSpace(pathName))
                return;

            string raw = pathName.Trim();
            fact.AddEntity("Path", raw);

            string binaryPath = TryExtractBinaryPath(raw);
            if (!string.IsNullOrWhiteSpace(binaryPath) &&
                !string.Equals(binaryPath, raw, StringComparison.OrdinalIgnoreCase))
                fact.AddEntity("Path", binaryPath);
        }

        internal static void AddDistinctPathEntities(Fact fact, string pathValue)
        {
            if (fact == null || string.IsNullOrWhiteSpace(pathValue))
                return;

            string raw = pathValue.Trim();
            AddDistinctPath(fact, raw);

            string binaryPath = TryExtractBinaryPath(raw);
            if (!string.IsNullOrWhiteSpace(binaryPath))
                AddDistinctPath(fact, binaryPath);
        }

        internal static void AddDistinctPath(Fact fact, string pathValue)
        {
            if (fact == null || string.IsNullOrWhiteSpace(pathValue))
                return;

            string trimmed = pathValue.Trim();
            for (int i = 0; i < fact.EntityRefs.Count; i++)
            {
                EntityRef er = fact.EntityRefs[i];
                if (er != null &&
                    string.Equals(er.Type, "Path", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(er.Value, trimmed, StringComparison.OrdinalIgnoreCase))
                    return;
            }
            fact.AddEntity("Path", trimmed);
        }

        internal static string TryExtractBinaryPath(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return "";

            string trimmed = value.Trim();
            if (trimmed.StartsWith("\"", StringComparison.Ordinal))
            {
                int endQuote = trimmed.IndexOf('"', 1);
                if (endQuote > 1)
                    return trimmed.Substring(1, endQuote - 1).Trim();
            }

            Match m = Regex.Match(trimmed, @"(?i)^[A-Z]:\\.*?\.(exe|com|cmd|bat|ps1|vbs|js)\b");
            if (m.Success)
                return m.Value.Trim();

            m = Regex.Match(trimmed, @"(?i)^\\\\[^\\]+\\[^\\]+\\.*?\.(exe|com|cmd|bat|ps1|vbs|js)\b");
            if (m.Success)
                return m.Value.Trim();

            return "";
        }
    }
}
