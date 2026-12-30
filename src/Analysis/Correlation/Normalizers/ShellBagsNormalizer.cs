using System;
using System.Collections.Generic;
using IR_Collect;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    public static class ShellBagsNormalizer
    {
        public const string SourceName = "ShellBags";

        public static List<Fact> ToFacts(string csvPath)
        {
            var list = new List<Fact>();
            var rows = CorrelationCsvHelper.ReadCsv(csvPath);
            for (int i = 0; i < rows.Count; i++)
            {
                var row = rows[i];
                string sid = CorrelationCsvHelper.Get(row, "Sid");
                string user = CorrelationCsvHelper.Get(row, "User");
                string decodedPath = CorrelationCsvHelper.Get(row, "DecodedPath");
                string bagPath = CorrelationCsvHelper.Get(row, "BagPath");
                string regKey = CorrelationCsvHelper.Get(row, "RegistryKey");
                string valName = CorrelationCsvHelper.Get(row, "ValueName");
                string mruSlot = CorrelationCsvHelper.Get(row, "MruSlot");
                string lastWrite = CorrelationCsvHelper.Get(row, "LastWriteTime");
                string parserNote = CorrelationCsvHelper.Get(row, "ParserNote");
                string srcFile = CorrelationCsvHelper.Get(row, "SourceFile");

                DateTime time = CorrelationCsvHelper.ParseDateTime(lastWrite, DateTime.MinValue);
                bool hasUsableTime = FactTimeMetadata.HasUsableTime(time);

                string factId = SourceName + "_" + i.ToString();
                var fact = new Fact(factId, hasUsableTime ? time : DateTime.MinValue, SourceName, "FolderBrowsed");
                FactTimeMetadata.Apply(fact, FactTimeMetadata.ObservedTimeKind, FactTimeMetadata.LowConfidence);
                fact.SourceFile = ArtifactNames.ShellBagsCsv;
                fact.RawRef = ArtifactNames.ShellBagsCsv + ":" + (i + 2);
                fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;

                // DecodedPath is display text only (see BoundDecodedPath): it goes into Details and a DecodedPath entity,
                // never into a Path entity.
                string shownPath = BoundDecodedPath(decodedPath);
                var details = new System.Text.StringBuilder();
                if (shownPath.Length > 0)
                    details.Append("DecodedPath=").Append(shownPath.Replace(';', ',')).Append("; ");
                if (!string.IsNullOrWhiteSpace(bagPath))
                    details.Append("BagPath=").Append(DetailField(bagPath)).Append("; ");
                if (!string.IsNullOrWhiteSpace(regKey))
                    details.Append("RegistryKey=").Append(DetailField(regKey)).Append("; ");
                if (!string.IsNullOrWhiteSpace(valName))
                    details.Append("ValueName=").Append(DetailField(valName)).Append("; ");
                if (!string.IsNullOrWhiteSpace(mruSlot))
                    details.Append("MruSlot=").Append(DetailField(mruSlot)).Append("; ");
                if (!string.IsNullOrWhiteSpace(srcFile))
                    details.Append("SourceReg=").Append(DetailField(srcFile));
                fact.Details = details.ToString().Trim();

                if (shownPath.Length > 0)
                    fact.AddEntity(DecodedPathEntity, shownPath);
                if (!string.IsNullOrWhiteSpace(user))
                    fact.AddEntity("User", user.Trim());
                if (!string.IsNullOrWhiteSpace(sid))
                    fact.AddEntity("Sid", sid.Trim());

                if (!string.IsNullOrWhiteSpace(parserNote))
                    fact.ParserNote = parserNote.Trim();

                if (!hasUsableTime)
                {
                    fact.Time = DateTime.MinValue;
                    fact.FallbackUsed = true;
                    string timeHint = "ShellBags: LastWriteTime column empty or unparsable (no source .reg file timestamp to use as observation anchor).";
                    fact.ParserNote = string.IsNullOrEmpty(fact.ParserNote)
                        ? timeHint
                        : (fact.ParserNote + " " + timeHint);
                }
                else
                {
                    if (time.Kind == DateTimeKind.Unspecified)
                        fact.Time = DateTime.SpecifyKind(time, DateTimeKind.Utc);
                    else
                        fact.Time = time.ToUniversalTime();
                    fact.FallbackUsed = false;
                }

                list.Add(fact);
            }

            return list;
        }

        // A CSV column shown in Details: trimmed, control characters replaced, at most 1,024 characters, and ";" made ","
        // so a crafted value (for example "0; MruSlot=99") cannot add a field of its own.
        internal static string DetailField(string value)
        {
            return TreeRegistryFacts.BoundAndSanitizeWithEllipsis(value.Trim(), 1024).Replace(';', ',');
        }

        internal const string DecodedPathEntity = "DecodedPath";

        // Same total limit as a tree ShellBags Path (TreeRegistryFacts.MaxTreeAutorunValueChars).
        internal const int MaxDecodedPathChars = 8192;

        // The live ShellBagsParser is a phase-1 name scan: it reads names at a simplified offset, joins only the items it
        // can read, and a single item can hold '\' itself, so DecodedPath (also in CSVs written by older builds) is not a
        // reliable hierarchy and never becomes a Path entity. It is kept as display text: trimmed, control and unsafe
        // characters replaced, and cut to 8,192 characters with "..." at the end.
        internal static string BoundDecodedPath(string decodedPath)
        {
            if (string.IsNullOrWhiteSpace(decodedPath)) return "";
            return TreeRegistryFacts.BoundAndSanitizeWithEllipsis(decodedPath.Trim(), MaxDecodedPathChars);
        }
    }
}
