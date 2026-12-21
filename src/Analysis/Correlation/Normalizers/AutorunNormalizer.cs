using System;
using System.Collections.Generic;
using IR_Collect;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    public static class AutorunNormalizer
    {
        public const string SourceName = "Autorun";

        public static List<Fact> ToFacts(string autorunsCsvPath)
        {
            var list = new List<Fact>();
            var rows = CorrelationCsvHelper.ReadCsv(autorunsCsvPath);
            for (int i = 0; i < rows.Count; i++)
            {
                var row = rows[i];
                string hive = CorrelationCsvHelper.Get(row, "Hive");
                string keyPath = CorrelationCsvHelper.Get(row, "Path");
                string name = CorrelationCsvHelper.Get(row, "Name");
                string value = CorrelationCsvHelper.Get(row, "Value");

                if (string.IsNullOrWhiteSpace(value)) continue;

                Fact fact = CreateFact(
                    "Autorun_" + i,
                    DateTime.MinValue,
                    FactTimeMetadata.InferTimeKind(SourceName, DateTime.MinValue),
                    FactTimeMetadata.InferTimeConfidence(SourceName, DateTime.MinValue),
                    ArtifactNames.AutorunsRegistryCsv,
                    ArtifactNames.AutorunsRegistryCsv + ":" + (i + 2),
                    hive + "\\" + keyPath + "\\" + name,
                    value);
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
            string registryKey,
            string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;

            var fact = new Fact(id, time, SourceName, "Persist");
            FactTimeMetadata.Apply(fact, timeKind, timeConfidence);
            fact.SourceFile = sourceFile;
            fact.RawRef = rawRef;
            fact.ParseLevel = FactProvenanceMetadata.RegistryValueParseLevel;
            fact.Details = value.Length > 500 ? value.Substring(0, 497) + "..." : value;

            fact.AddEntity("RegistryKey", (registryKey ?? "").Trim('\\'));
            bool hasPath = value.IndexOf('\\') >= 0 || value.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
            if (hasPath)
                fact.AddEntity("Path", value.Trim());
            else
            {
                fact.ParserNote = "Autorun value did not expose a normalizable executable path; raw registry data is preserved in Details.";
                fact.FallbackUsed = true;
            }

            return fact;
        }
    }
}
