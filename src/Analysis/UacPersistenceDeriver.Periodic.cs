using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace IR_Collect.Analysis
{
    public static partial class UacPersistenceDeriver
    {
#if INCLUDE_TESTS
        internal static Func<string, FileAttributes> TestPeriodicAttributes;
#endif
        private static FileAttributes PeriodicAttributes(string path)
        {
#if INCLUDE_TESTS
            if (TestPeriodicAttributes != null) return TestPeriodicAttributes(path);
#endif
            return File.GetAttributes(path);
        }

        private static string ReadPeriodicBody(string file, string source, string evidenceRoot,
            List<string> warnings, out int bodyLine, out string details)
        {
            bodyLine = 0;
            details = "";
            string path = (source ?? "").Replace('\\', '/');
            int root = path.IndexOf("[root]/", StringComparison.Ordinal);
            if (root < 0 || (root > 0 && path[root - 1] != '/')) return "";
            string relative = path.Substring(root + 7);
            string[] directories = { "etc/cron.hourly/", "etc/cron.daily/", "etc/cron.weekly/", "etc/cron.monthly/" };
            string name = "";
            foreach (string directory in directories)
                if (relative.StartsWith(directory, StringComparison.Ordinal)) name = relative.Substring(directory.Length);
            if (name.Length == 0 || name.Contains("/") || name.StartsWith(".", StringComparison.Ordinal)) return "";
            if (!GuidedHuntPack.IsRunPartsExecutableName(name)) details = "run_parts_debian_skips=1";
            // Attribute failures propagate to the per-file catch in DeriveInto.
            string boundary = Path.GetFullPath(evidenceRoot).TrimEnd(Path.DirectorySeparatorChar);
            for (string current = Path.GetFullPath(file); ; current = Path.GetDirectoryName(current))
            {
                if ((PeriodicAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Periodic source is a reparse point: " + source);
                if (string.Equals(current.TrimEnd(Path.DirectorySeparatorChar), boundary, StringComparison.OrdinalIgnoreCase)) break;
                if (string.IsNullOrEmpty(current) || !current.StartsWith(boundary + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Periodic source is outside evidence root");
            }
            bool incomplete = false;
            string selected = "", category = "";
            int fetchLine = 0;
            var variables = new Dictionary<string, string>(StringComparer.Ordinal);
            var outputs = new Dictionary<string, int>(StringComparer.Ordinal);
            using (var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                byte[] probe = new byte[8192];
                int count = stream.Read(probe, 0, probe.Length), nonText = 0;
                for (int i = 0; i < count; i++)
                    if (probe[i] < 32 && probe[i] != 9 && probe[i] != 10 && probe[i] != 13 || probe[i] == 127) nonText++;
                stream.Position = 0;
                if (count > 0 && nonText * 10 > count * 3) details = JoinDetails(details, "body_binary_like=1");
                {
                    const int limit = 1024 * 1024;
                    int consumed = 0, lineNumber = 1, joinedCount = 0, startLine = 1;
                    var line = new List<byte>();
                    string joined = "";
                    while (consumed < limit)
                    {
                        int value = stream.ReadByte();
                        if (value >= 0) consumed++;
                        if (value != 10 && value >= 0)
                        {
                            if (value >= 32 && value != 127 || value == 9)
                            {
                                if (line.Count < 16384) line.Add((byte)value);
                                else incomplete = true;
                            }
                            continue;
                        }
                        string text = Encoding.UTF8.GetString(line.ToArray());
                        line.Clear();
                        if (text.Length > 4096) { text = text.Substring(0, 4096); incomplete = true; }
                        if (text.TrimStart().StartsWith("#", StringComparison.Ordinal))
                        {
                            if (joinedCount > 0) ConsiderPeriodicLine(joined, startLine, ref selected, ref category, ref bodyLine, ref fetchLine, variables, outputs);
                            joined = ""; joinedCount = 0; lineNumber++;
                            if (value < 0) break;
                            continue;
                        }
                        if (joinedCount == 0) startLine = lineNumber;
                        bool continuation = text.EndsWith("\\", StringComparison.Ordinal);
                        if (continuation) text = text.Substring(0, text.Length - 1);
                        joined += text;
                        joinedCount++;
                        if (joined.Length > 4096) { joined = joined.Substring(0, 4096); incomplete = true; }
                        if (!continuation || joinedCount >= 8 || value < 0)
                        {
                            if (continuation) incomplete = true;
                            ConsiderPeriodicLine(joined, startLine, ref selected, ref category, ref bodyLine, ref fetchLine, variables, outputs);
                            joined = ""; joinedCount = 0;
                        }
                        lineNumber++;
                        if (value < 0) break;
                    }
                    if (consumed >= limit)
                    {
                        incomplete = incomplete || stream.Position < stream.Length;
                        string tail = Encoding.UTF8.GetString(line.ToArray());
                        // A physical comment line never continues a command, also at the scan limit.
                        if (tail.TrimStart().StartsWith("#", StringComparison.Ordinal)) tail = "";
                        if (tail.Length > 4096) { tail = tail.Substring(0, 4096); incomplete = true; }
                        string pending = joined + tail;
                        if (pending.Length > 4096) { pending = pending.Substring(0, 4096); incomplete = true; }
                        ConsiderPeriodicLine(pending, joinedCount > 0 ? startLine : lineNumber, ref selected, ref category, ref bodyLine, ref fetchLine, variables, outputs);
                    }
                }
            }
            if (fetchLine > 0) details = JoinDetails(details, "body_fetch_line=" + fetchLine);
            if (bodyLine > 0) details = JoinDetails(details, "body_line=" + bodyLine, "body_category=" + category);
            if (incomplete)
            {
                details = JoinDetails(details, "body_scan_incomplete=1", "body_scan_limits=1 MiB bytes / 16384 physical-line bytes / 4096 command characters / 8 continuation lines");
                Warn(warnings, "periodic body_scan_incomplete=1 (scan limit): " + source);
            }
            return selected;
        }

        private static void ConsiderPeriodicLine(string line, int number, ref string selected, ref string category, ref int bodyLine, ref int fetchLine, Dictionary<string, string> variables, Dictionary<string, int> outputs)
        {
            if (line.TrimStart().StartsWith("#", StringComparison.Ordinal)) return;
            // TAB is shell token whitespace: normalize before classifying so `curl<TAB>url |<TAB>sh`
            // matches the same patterns as the space-separated form.
            line = line.Replace('\t', ' ');
            if (fetchLine == 0 && GuidedHuntPack.HasUnixFetchToken(line)) fetchLine = number;
            bool download = GuidedHuntPack.ScanPeriodicDownload(line, variables, outputs);
            string candidate = GuidedHuntPack.MatchSuspiciousUnixCommand(line);
            if (download && candidate != "reverse-shell") candidate = "download-exec";
            if (candidate == null) return;
            bool preferred = candidate == "reverse-shell" || candidate == "download-exec";
            if (category.Length == 0 || (preferred && category != "reverse-shell" && category != "download-exec"))
            {
                selected = UntrustedText.SanitizeUtf8String(line); category = candidate; bodyLine = number;
            }
        }
    }
}
