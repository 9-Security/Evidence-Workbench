#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private const string TaskNs = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        private const string TaskPrefix = "C/Windows/System32/Tasks/";

        private static byte[] TaskBytesWithBom(Encoding encoding, string text)
        {
            return encoding.GetPreamble().Concat(encoding.GetBytes(text)).ToArray();
        }

        private static string TaskEntity(Fact fact, string type)
        {
            EntityRef item = fact.EntityRefs.FirstOrDefault(e => e.Type == type);
            return item == null ? null : item.Value;
        }

        private static TreeTaskFile WriteTreeTask(string root, string diskName, string originalPath, byte[] bytes)
        {
            string full = Path.Combine(root, diskName);
            File.WriteAllBytes(full, bytes);
            int idx = originalPath.IndexOf("Windows/", StringComparison.OrdinalIgnoreCase);
            string rel = idx >= 0 ? originalPath.Substring(idx).Replace('/', '\\') : originalPath.Replace('/', '\\');
            return new TreeTaskFile { FilePath = full, OriginalPath = originalPath, RelativePath = rel };
        }

        private static string MakeSimpleTaskXml(string uri, string command, string args = "", string userTag = "UserId",
            string user = "S-1-5-18", string author = null, string date = null, bool? hidden = null, bool? enabled = null,
            string workDir = null, bool withDecl = true, string declEncoding = "UTF-16")
        {
            var sb = new StringBuilder();
            if (withDecl) sb.Append("<?xml version=\"1.0\" encoding=\"").Append(declEncoding).Append("\"?>");
            sb.Append("<Task version=\"1.2\" xmlns=\"").Append(TaskNs).Append("\"><RegistrationInfo>");
            if (date != null) sb.Append("<Date>").Append(date).Append("</Date>");
            if (author != null) sb.Append("<Author>").Append(author).Append("</Author>");
            if (uri != null) sb.Append("<URI>").Append(uri).Append("</URI>");
            sb.Append("</RegistrationInfo><Principals><Principal id=\"Author\">");
            if (!string.IsNullOrEmpty(user)) sb.Append("<").Append(userTag).Append(">").Append(user).Append("</").Append(userTag).Append(">");
            sb.Append("</Principal></Principals><Triggers><CalendarTrigger><Enabled>false</Enabled></CalendarTrigger></Triggers><Settings>");
            if (hidden.HasValue) sb.Append("<Hidden>").Append(hidden.Value ? "true" : "false").Append("</Hidden>");
            if (enabled.HasValue) sb.Append("<Enabled>").Append(enabled.Value ? "true" : "false").Append("</Enabled>");
            sb.Append("</Settings><Actions><Exec><Command>").Append(command).Append("</Command>");
            if (!string.IsNullOrEmpty(args)) sb.Append("<Arguments>").Append(args).Append("</Arguments>");
            if (!string.IsNullOrEmpty(workDir)) sb.Append("<WorkingDirectory>").Append(workDir).Append("</WorkingDirectory>");
            sb.Append("</Exec></Actions></Task>");
            return sb.ToString();
        }

        private static void WriteTaskZipEntry(ZipArchive archive, string name, byte[] bytes)
        {
            using (Stream output = archive.CreateEntry(name).Open())
                output.Write(bytes, 0, bytes.Length);
        }

        private static string BuildDeepTaskXml(string wrapTag, int depth)
        {
            var sb = new StringBuilder(depth * 7 + 160);
            sb.Append("<Task xmlns=\"").Append(TaskNs).Append("\">");
            if (wrapTag == "URI")
            {
                sb.Append("<RegistrationInfo><URI>");
                for (int i = 0; i < depth; i++) sb.Append("<a>");
                sb.Append("\\Deep");
                for (int i = 0; i < depth; i++) sb.Append("</a>");
                sb.Append("</URI></RegistrationInfo><Actions><Exec><Command>C:\\a.exe</Command></Exec></Actions>");
            }
            else if (wrapTag == "UserId")
            {
                sb.Append("<Principals><Principal><UserId>");
                for (int i = 0; i < depth; i++) sb.Append("<a>");
                sb.Append("S-1-5-18");
                for (int i = 0; i < depth; i++) sb.Append("</a>");
                sb.Append("</UserId></Principal></Principals><Actions><Exec><Command>C:\\a.exe</Command></Exec></Actions>");
            }
            else
            {
                sb.Append("<Actions><Exec><Command>");
                for (int i = 0; i < depth; i++) sb.Append("<a>");
                sb.Append("C:\\a.exe");
                for (int i = 0; i < depth; i++) sb.Append("</a>");
                sb.Append("</Command></Exec></Actions>");
            }
            sb.Append("</Task>");
            return sb.ToString();
        }

        private static bool TaskFactsMatch(List<Fact> expected, List<Fact> actual)
        {
            if (expected == null || actual == null || expected.Count != actual.Count) return false;
            for (int i = 0; i < expected.Count; i++)
            {
                if (!TaskFactEquals(expected[i], actual[i])) return false;
            }
            return true;
        }

        private static bool TaskFactEquals(Fact a, Fact b)
        {
            if (a == null || b == null) return false;
            bool fieldsEqual =
                string.Equals(a.Id, b.Id, StringComparison.Ordinal) &&
                a.Time == b.Time && a.Time.Kind == b.Time.Kind &&
                string.Equals(a.TimeKind, b.TimeKind, StringComparison.Ordinal) &&
                string.Equals(a.TimeConfidence, b.TimeConfidence, StringComparison.Ordinal) &&
                string.Equals(a.Source, b.Source, StringComparison.Ordinal) &&
                string.Equals(a.Action, b.Action, StringComparison.Ordinal) &&
                string.Equals(a.SourceFile, b.SourceFile, StringComparison.Ordinal) &&
                string.Equals(a.CollectionStep, b.CollectionStep, StringComparison.Ordinal) &&
                string.Equals(a.CollectionStatus, b.CollectionStatus, StringComparison.Ordinal) &&
                string.Equals(a.CollectionPrivilege, b.CollectionPrivilege, StringComparison.Ordinal) &&
                string.Equals(a.ParseLevel, b.ParseLevel, StringComparison.Ordinal) &&
                a.FallbackUsed == b.FallbackUsed &&
                string.Equals(a.ParserNote, b.ParserNote, StringComparison.Ordinal) &&
                string.Equals(a.Details, b.Details, StringComparison.Ordinal) &&
                string.Equals(a.RawRef, b.RawRef, StringComparison.Ordinal);
            if (!fieldsEqual || a.EntityRefs.Count != b.EntityRefs.Count) return false;
            for (int i = 0; i < a.EntityRefs.Count; i++)
            {
                if (!string.Equals(a.EntityRefs[i].Type, b.EntityRefs[i].Type, StringComparison.Ordinal) ||
                    !string.Equals(a.EntityRefs[i].Value, b.EntityRefs[i].Value, StringComparison.Ordinal))
                    return false;
            }
            return true;
        }
    }
}
#endif
