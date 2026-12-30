using System;
using System.Collections.Generic;
using System.Text;
using IR_Collect;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    /// <summary>What to do with a jump_lists.csv row that names (Copy=) a copy in JumpLists\.</summary>
    internal enum CopyRowDecision
    {
        /// <summary>Use the row: the copy was not parsed.</summary>
        Keep,
        /// <summary>Leave the row out: the parsed copy gave the same destination.</summary>
        Replaced,
        /// <summary>Use the row although its copy was parsed: the copy's facts do not cover it.</summary>
        KeptForCoverage
    }

    /// <summary>A jump_lists.csv row that names exactly one copy, as passed to the caller's decision.</summary>
    internal sealed class JumpListCsvRow
    {
        internal int Line;
        internal string Source = "", AppId = "", Path = "", User = "";
        /// <summary>Decoded Copy= value.</summary>
        internal string CopyName = "";
        /// <summary>Decoded File: value; null when the row has none that decodes.</summary>
        internal string FileName;
    }

    public static class JumpListNormalizer
    {
        public const string SourceName = "JumpList";

        /// <summary>Neutral action: a destination entry was read from jump_lists.csv (AutomaticDestinations / CustomDestinations).</summary>
        public const string ActionJumpListDestinationObserved = "JumpListDestinationObserved";

        /// <summary>Key in the collector's Details column naming the copy in JumpLists\ that the row was parsed from.</summary>
        internal const string CopyDetailMarker = "; Copy=";
        internal const string FileDetailMarker = "File: ";

        public static List<Fact> ToFacts(string csvPath)
        {
            int skipped, kept;
            return ToFacts(csvPath, null, out skipped, out kept);
        }

        /// <summary>
        /// As <see cref="ToFacts(string)"/>, but each row whose Details name exactly one copy (one well-formed Copy= field)
        /// is passed to <paramref name="decide"/>: a <see cref="CopyRowDecision.Replaced"/> row is left out because the
        /// copy itself was parsed into the same facts. <paramref name="replaced"/> and <paramref name="keptForCoverage"/>
        /// count the decisions.
        /// </summary>
        internal static List<Fact> ToFacts(string csvPath, Func<JumpListCsvRow, CopyRowDecision> decide, out int replaced, out int keptForCoverage)
        {
            replaced = 0;
            keptForCoverage = 0;
            var list = new List<Fact>();
            var rows = CorrelationCsvHelper.ReadCsv(csvPath);
            for (int i = 0; i < rows.Count; i++)
            {
                var row = rows[i];
                string timeStr = CorrelationCsvHelper.Get(row, "Time");
                string sourceCol = CorrelationCsvHelper.Get(row, "Source");
                string appId = CorrelationCsvHelper.Get(row, "AppId");
                string path = CorrelationCsvHelper.Get(row, "Path");
                string user = CorrelationCsvHelper.Get(row, "User");
                string details = CorrelationCsvHelper.Get(row, "Details");

                if (IsRowEmpty(path, appId, user, sourceCol, details))
                    continue;
                string copy;
                if (decide != null && TryGetCopyName(details, out copy))
                {
                    string fileName;
                    var csvRow = new JumpListCsvRow
                    {
                        Line = i + 2, Source = sourceCol ?? "", AppId = appId ?? "", Path = path ?? "", User = user ?? "",
                        CopyName = copy, FileName = TryGetFileName(details, out fileName) ? fileName : null
                    };
                    CopyRowDecision decision = decide(csvRow);
                    if (decision == CopyRowDecision.Replaced) { replaced++; continue; }
                    if (decision == CopyRowDecision.KeptForCoverage) keptForCoverage++;
                }

                DateTime time = CorrelationCsvHelper.ParseDateTime(timeStr, DateTime.MinValue);

                var fact = new Fact(SourceName + "_" + i.ToString(), time, SourceName, ActionJumpListDestinationObserved);
                bool hasUsableTime = FactTimeMetadata.HasUsableTime(time);
                FactTimeMetadata.Apply(fact,
                    hasUsableTime ? FactTimeMetadata.EventTimeKind : FactTimeMetadata.UnknownTimeKind,
                    hasUsableTime ? FactTimeMetadata.MediumConfidence : FactTimeMetadata.LowConfidence);
                fact.SourceFile = ArtifactNames.JumpListsCsv;
                fact.RawRef = ArtifactNames.JumpListsCsv + ":" + (i + 2);
                fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
                fact.Details = BuildDetails(sourceCol, details);

                string parserMode = GetCollectorDetail(details, "Parser");
                string collectorParserNote = GetCollectorDetail(details, "ParserNote");
                bool collectorFallback = string.Equals(GetCollectorDetail(details, "Fallback"), "true",
                    StringComparison.OrdinalIgnoreCase) ||
                    (!string.IsNullOrWhiteSpace(parserMode) &&
                     parserMode.IndexOf("Fallback", StringComparison.OrdinalIgnoreCase) >= 0);
                if (collectorFallback)
                {
                    fact.FallbackUsed = true;
                    AppendParserNote(fact, !string.IsNullOrWhiteSpace(collectorParserNote)
                        ? collectorParserNote
                        : "Jump List collector used " + parserMode + ".");
                }

                if (!hasUsableTime)
                {
                    fact.FallbackUsed = true;
                    AppendParserNote(fact, "Jump List row did not expose a usable timestamp in the Time column.");
                }

                if (!string.IsNullOrWhiteSpace(path))
                {
                    fact.AddEntity("Path", path.Trim());
                    UncNetworkEntityHelper.AddFromUncOrUrl(fact, path);
                }
                if (!string.IsNullOrWhiteSpace(user))
                    fact.AddEntity("User", user.Trim());
                if (!string.IsNullOrWhiteSpace(appId))
                    fact.AddEntity("AppId", appId.Trim());

                list.Add(fact);
            }
            return list;
        }

        /// <summary>
        /// A name as the collector writes it in Details (File: and Copy=): '%', ';', '=' and control characters are
        /// percent-encoded (%XX, upper-case hex), so the name cannot end its field or start another one.
        /// </summary>
        internal static string EncodeDetailValue(string value)
        {
            var sb = new StringBuilder();
            foreach (char ch in value ?? "")
            {
                if (ch == '%' || ch == ';' || ch == '=' || ch < 0x20 || ch == 0x7F)
                    sb.Append('%').Append(((int)ch).ToString("X2", System.Globalization.CultureInfo.InvariantCulture));
                else sb.Append(ch);
            }
            return sb.ToString();
        }

        /// <summary>Reverses <see cref="EncodeDetailValue"/>; false unless the text is exactly what it writes.</summary>
        internal static bool TryDecodeDetailValue(string encoded, out string value)
        {
            value = null;
            if (encoded == null) return false;
            var sb = new StringBuilder();
            for (int i = 0; i < encoded.Length; i++)
            {
                char ch = encoded[i];
                if (ch != '%') { sb.Append(ch); continue; }
                if (i + 2 >= encoded.Length) return false;
                int high = HexValue(encoded[i + 1]), low = HexValue(encoded[i + 2]);
                if (high < 0 || low < 0) return false;
                sb.Append((char)(high * 16 + low));
                i += 2;
            }
            string decoded = sb.ToString();
            if (!string.Equals(EncodeDetailValue(decoded), encoded, StringComparison.Ordinal)) return false;
            value = decoded;
            return true;
        }

        private static int HexValue(char ch)
        {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
            return -1;
        }

        /// <summary>
        /// The copy a row was parsed from: true only when Details has exactly one field starting with "Copy=" (any case),
        /// it is not the first field and follows "; " exactly, and its value is non-empty and decodes cleanly.
        /// Collections made before this field have none, so their rows are always used.
        /// </summary>
        internal static bool TryGetCopyName(string details, out string copyName)
        {
            copyName = null;
            if (string.IsNullOrEmpty(details)) return false;
            string[] fields = details.Split(';');
            string value = null;
            int found = 0;
            for (int f = 0; f < fields.Length; f++)
            {
                if (!fields[f].TrimStart().StartsWith("Copy=", StringComparison.OrdinalIgnoreCase)) continue;
                found++;
                if (f == 0 || !fields[f].StartsWith(" Copy=", StringComparison.Ordinal)) return false;
                value = fields[f].Substring(" Copy=".Length);
            }
            if (found != 1 || string.IsNullOrEmpty(value)) return false;
            string decoded;
            if (!TryDecodeDetailValue(value, out decoded) || decoded.Length == 0) return false;
            copyName = decoded;
            return true;
        }

        /// <summary>The decoded File: value of the first Details field; false when there is none or it does not decode.</summary>
        internal static bool TryGetFileName(string details, out string fileName)
        {
            fileName = null;
            if (string.IsNullOrEmpty(details) || !details.StartsWith(FileDetailMarker, StringComparison.Ordinal)) return false;
            int end = details.IndexOf(';');
            string value = end < 0 ? details.Substring(FileDetailMarker.Length) : details.Substring(FileDetailMarker.Length, end - FileDetailMarker.Length);
            return TryDecodeDetailValue(value, out fileName) && fileName.Length > 0;
        }

        private static bool IsRowEmpty(params string[] values)
        {
            if (values == null)
                return true;
            foreach (string v in values)
            {
                if (!string.IsNullOrWhiteSpace(v))
                    return false;
            }
            return true;
        }

        private static string BuildDetails(string sourceCol, string details)
        {
            var sb = new StringBuilder();
            if (!string.IsNullOrWhiteSpace(sourceCol))
                sb.Append("JumpListSource=").Append(sourceCol.Trim());
            if (!string.IsNullOrWhiteSpace(details))
            {
                if (sb.Length > 0)
                    sb.Append("; ");
                sb.Append("CollectorDetails=").Append(details.Trim());
            }
            return sb.Length == 0 ? "" : sb.ToString();
        }

        private static string GetCollectorDetail(string details, string key)
        {
            if (string.IsNullOrWhiteSpace(details) || string.IsNullOrWhiteSpace(key))
                return "";
            string marker = key + "=";
            int start = details.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (start < 0)
                return "";
            start += marker.Length;
            int end = details.IndexOf(';', start);
            if (end < 0)
                end = details.Length;
            return details.Substring(start, end - start).Trim();
        }

        private static void AppendParserNote(Fact fact, string note)
        {
            if (fact == null || string.IsNullOrWhiteSpace(note))
                return;
            if (string.IsNullOrWhiteSpace(fact.ParserNote))
                fact.ParserNote = note.Trim();
            else
                fact.ParserNote += " " + note.Trim();
        }
    }
}
