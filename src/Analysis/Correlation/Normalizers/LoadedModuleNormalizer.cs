using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Text;
namespace IR_Collect.Analysis.Correlation.Normalizers
{
    public static class LoadedModuleNormalizer
    {
        internal const long MaxBytes = 100L * 1024 * 1024;
        internal const int MaxRows = 200000;
        public static List<Fact> ToFacts(string path)
        {
            var facts = new List<Fact>();
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return facts;
            try
            {
                if (new FileInfo(path).Length > MaxBytes)
                {
                    Note("file size limit");
                    return facts;
                }
                using (var reader = new StreamReader(path, Encoding.UTF8))
                {
                    string header = (ReadBoundedLine(reader) ?? "").Trim().TrimStart((char)0xFEFF).Trim();
                    if (header != IR_Collect.Collectors.SystemCollector.ModuleHeader)
                    {
                        Note("invalid header");
                        return facts;
                    }
                    string line;
                    int row = 0, malformed = 0, tooLong = 0;
                    var badRows = new List<int>();
                    string firstRejectedPath = null, firstRejectedField = "module";
                    while ((line = ReadBoundedLine(reader)) != null)
                    {
                        if (++row > MaxRows)
                        {
                            Note("row limit");
                            break;
                        }
                        string[] fields = ParseFields(line);
                        int pid;
                        bool fieldTooLong = fields != null && (fields[2].Length > 4096 || fields[3].Length > 4096);
                        if (fields == null || fieldTooLong || fields[0].Length == 0 ||
                            fields[0].Any(c => c < '0' || c > '9') ||
                            !int.TryParse(fields[0], out pid) || string.IsNullOrWhiteSpace(fields[3]))
                        {
                            malformed++;
                            if (fieldTooLong) { tooLong++; if (firstRejectedPath == null) { string longField = fields[3].Length > 4096 ? fields[3] : fields[2]; firstRejectedField = fields[3].Length > 4096 ? "module" : "process"; firstRejectedPath = Sanitize(longField.Substring(0, Math.Min(200, longField.Length))).Replace("\"", " "); } }
                            if (badRows.Count < 5) badRows.Add(row + 1);
                            continue;
                        }
                        foreach (int index in new[] { 4, 6, 7 })
                            if (fields[index].Length > 1024) fields[index] = fields[index].Substring(0, 1024) + " [truncated]";
                        for (int i = 0; i < fields.Length; i++) fields[i] = Sanitize(fields[i]);
                        var fact = new Fact("LoadedModule_" + (row + 1) + "_pid" + pid, DateTime.MinValue, "LoadedModule", "Loaded");
                        fact.SourceFile = ArtifactNames.LoadedModulesCsv;
                        fact.RawRef = ArtifactNames.LoadedModulesCsv + ":" + (row + 1);
                        fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
                        fact.ParserNote = "Live module snapshot has no row timestamp; process ownership is observational.";
                        fact.FallbackUsed = true;
                        fact.AddEntity("File", fields[3]);
                        fact.AddEntity("Path", fields[2]);
                        if (fields[5].Length == 64 && fields[5].All(Uri.IsHexDigit)) fact.AddEntity("Hash", fields[5]);
                        fact.Details = "program=" + fields[2] + " | module=" + fields[3] + " | signature=" + fields[6] + " | signer=" + fields[7];
                        facts.Add(fact);
                    }
                    if (malformed > 0) Note("malformed rows=" + malformed + "; first rows=" + string.Join(",", badRows) + (tooLong > 0 ? "; field too long=" + tooLong + "; first rejected " + firstRejectedField + " path=" + firstRejectedPath : ""));
                }
            }
            catch (Exception ex)
            {
                Note("read failure: " + ex.GetType().Name);
            }
            return facts;
        }
        internal static string Sanitize(string value)
        {
            return new string(value.Select(ch => char.IsControl(ch) || char.IsSurrogate(ch)
                || char.GetUnicodeCategory(ch) == System.Globalization.UnicodeCategory.Format
                || ch == '\u2028' || ch == '\u2029' || ch == '|' ? ' ' : ch).ToArray());
        }
        private static string ReadBoundedLine(TextReader reader)
        {
            var buffer = new StringBuilder();
            int ch;
            bool any = false, overflow = false;
            while ((ch = reader.Read()) >= 0)
            {
                any = true;
                if (ch == '\n') break;
                if (ch == '\r') { if (reader.Peek() == '\n') reader.Read(); break; }
                if (buffer.Length < 32768) buffer.Append((char)ch); else overflow = true;
            }
            return !any ? null : overflow ? "" : buffer.ToString();
        }
        private static string[] ParseFields(string line)
        {
            var fields = new List<string>();
            int index = 0;
            while (true)
            {
                if (fields.Count == 10) return null;
                var field = new StringBuilder();
                bool quoted = index < line.Length && line[index] == '"';
                if (quoted)
                {
                    index++;
                    bool closed = false;
                    while (index < line.Length)
                    {
                        char ch = line[index++];
                        if (ch == '"')
                        {
                            if (index < line.Length && line[index] == '"') index++;
                            else { closed = true; break; }
                        }
                        field.Append(ch);
                    }
                    if (!closed) return null;
                }
                else while (index < line.Length && line[index] != ',')
                {
                    char ch = line[index++];
                    if (ch == '"') return null;
                    field.Append(ch);
                }
                fields.Add(field.ToString());
                if (index == line.Length) break;
                if (line[index++] != ',') return null;
            }
            return fields.Count == 10 ? fields.ToArray() : null;
        }
        private static void Note(string text)
        {
            CorrelationCsvHelper.ReportDiagnostic("loaded_modules.csv: " + text);
        }
    }
}
