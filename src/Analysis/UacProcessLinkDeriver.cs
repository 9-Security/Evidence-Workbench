using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Utils;

namespace IR_Collect.Analysis
{
    /// <summary>
    /// Bounded intake for UAC live_response/process proc-link and hidden-PID outputs:
    /// - running_processes_full_paths.txt (ls -l /proc/*/exe)
    /// - ls_-l_proc_pid_exe.txt (alternate UAC /proc/*/exe listing)
    /// - ls_-l_proc_pid_cwd.txt (ls -l /proc/*/cwd)
    /// - hidden_pids_for_ps_command.txt (PIDs present in /proc but absent from ps)
    /// </summary>
    public static partial class UacProcessLinkDeriver
    {
        private const long MaxSourceFileBytes = 128L * 1024 * 1024;
        private const int MaxSourceFiles = 32;
        internal const int MaxLinesPerFile = 50000;
        internal const int MaxLineCharacters = 4096;
        private const string DeletedSuffix = " (deleted)";

        public static void DeriveInto(string folder, List<string> warnings)
        {
            DeriveInto(folder, folder, warnings);
        }

        public static void DeriveInto(string sourceRoot, string outputRoot,
            List<string> warnings)
        {
            if (string.IsNullOrWhiteSpace(sourceRoot) ||
                !Directory.Exists(sourceRoot) ||
                string.IsNullOrWhiteSpace(outputRoot))
                return;

            Directory.CreateDirectory(outputRoot);
            string linksOutput = Path.Combine(outputRoot, ArtifactNames.UacProcessLinksCsv);
            string hiddenOutput = Path.Combine(outputRoot, ArtifactNames.UacHiddenProcessesCsv);
            bool needLinks = !File.Exists(linksOutput);
            bool needHidden = !File.Exists(hiddenOutput);
            if (!needLinks && !needHidden)
                return;

            List<string> files = EnumerateSourceFiles(sourceRoot)
                .Take(MaxSourceFiles + 1)
                .ToList();
            if (files.Count > MaxSourceFiles)
            {
                files.RemoveAt(files.Count - 1);
                Warn(warnings, "process-link sources were capped at " +
                    MaxSourceFiles.ToString(CultureInfo.InvariantCulture) +
                    " files.");
            }
            if (files.Count == 0)
                return;

            var exeFiles = new List<string>();
            var cwdFiles = new List<string>();
            var hiddenFiles = new List<string>();
            for (int i = 0; i < files.Count; i++)
            {
                string kind = GetSourceKind("live_response/process/" + Path.GetFileName(files[i]));
                if (kind == "exe") exeFiles.Add(files[i]);
                else if (kind == "cwd") cwdFiles.Add(files[i]);
                else if (kind == "hidden") hiddenFiles.Add(files[i]);
            }

            var linkRows = new List<ProcessLinkRow>();
            var budget = new LinkBudget();
            var exeByDirectoryAndPid = new Dictionary<string, ProcessLinkRow>(StringComparer.OrdinalIgnoreCase);


            // Always parse exe files if either output is needed so hidden PIDs can be enriched.
            for (int i = 0; i < exeFiles.Count; i++)
                ParseLinkFile(sourceRoot, exeFiles[i], "exe", linkRows, budget,
                    exeByDirectoryAndPid, warnings);

            // Observe cwd conflicts separately; retain exe enrichment.
            {
                for (int i = 0; i < cwdFiles.Count; i++)
                    ParseLinkFile(sourceRoot, cwdFiles[i], "cwd", linkRows, budget,
                        exeByDirectoryAndPid, warnings);
            }

            // Build enrichment only from retained rows, never from discarded targets.
            linkRows = budget.LimitCsvBytes(linkRows, warnings);
            foreach (ProcessLinkRow row in linkRows)
                if (row.LinkType == "exe")
                {
                    string key = GetDirectoryKey(row.SourcePath) + "|" + row.ProcessId;
                    if (!exeByDirectoryAndPid.ContainsKey(key)) exeByDirectoryAndPid[key] = row;
                }
            budget.Report(warnings);

            if (needLinks && linkRows.Count > 0)
            {
                AtomicFile.WriteText(linksOutput, new UTF8Encoding(false),
                    delegate(StreamWriter sw)
                    {
                        sw.WriteLine("ProcessId,LinkType,TargetPath,Deleted,SourcePath,LineNumber,LinkConflict,TargetTruncated,ExeConflict,CwdConflict");
                        for (int i = 0; i < linkRows.Count; i++)
                        {
                            ProcessLinkRow row = linkRows[i];
                            sw.WriteLine(string.Join(",", new string[]
                            {
                                CsvUtils.EscapeField(row.ProcessId),
                                CsvUtils.EscapeField(row.LinkType),
                                CsvUtils.EscapeField(row.TargetPath),
                                row.Deleted ? "true" : "false",
                                CsvUtils.EscapeField(row.SourcePath),
                                row.LineNumber.ToString(CultureInfo.InvariantCulture),
                                row.State.Conflict ? "1" : "0",
                                row.TargetTruncated ? "1" : "0",
                                row.State.ExeConflict ? "1" : "0",
                                row.State.CwdConflict ? "1" : "0"
                            }));
                        }
                    });
                Logger.Info("Derived " + ArtifactNames.UacProcessLinksCsv + " (" +
                    linkRows.Count.ToString(CultureInfo.InvariantCulture) + " rows).");
            }

            if (!needHidden || hiddenFiles.Count == 0)
                return;

            var hiddenRows = new List<HiddenProcessRow>();
            var seenHiddenPids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < hiddenFiles.Count; i++)
                ParseHiddenFile(sourceRoot, hiddenFiles[i], hiddenRows, seenHiddenPids,
                    exeByDirectoryAndPid, budget, warnings);

            if (hiddenRows.Count == 0)
                return;

            AtomicFile.WriteText(hiddenOutput, new UTF8Encoding(false),
                delegate(StreamWriter sw)
                {
                    sw.WriteLine("ProcessId,HasExeLink,ExeTarget,ExeDeleted,SourcePath,LineNumber,LinkConflict,TargetTruncated");
                    for (int i = 0; i < hiddenRows.Count; i++)
                    {
                        HiddenProcessRow row = hiddenRows[i];
                        sw.WriteLine(string.Join(",", new string[]
                        {
                            CsvUtils.EscapeField(row.ProcessId),
                            row.HasExeLink ? "true" : "false",
                            CsvUtils.EscapeField(row.ExeTarget),
                            row.ExeDeleted ? "true" : "false",
                            CsvUtils.EscapeField(row.SourcePath),
                            row.LineNumber.ToString(CultureInfo.InvariantCulture),
                            row.LinkConflict ? "1" : "0",
                            row.TargetTruncated ? "1" : "0"
                        }));
                    }
                });
            Logger.Info("Derived " + ArtifactNames.UacHiddenProcessesCsv + " (" +
                hiddenRows.Count.ToString(CultureInfo.InvariantCulture) + " rows).");
        }

        public static bool IsSupportedSourceRelativePath(string relativePath)
        {
            return GetSourceKind(relativePath).Length > 0;
        }

        internal static string GetSourceKind(string relativePath)
        {
            string path = "/" + (relativePath ?? "").Replace('\\', '/')
                .TrimStart('/').ToLowerInvariant();
            if (!path.StartsWith("/live_response/process/", StringComparison.Ordinal))
                return "";
            string name = Path.GetFileName(path) ?? "";
            if (name == "running_processes_full_paths.txt" ||
                name == "ls_-l_proc_pid_exe.txt")
                return "exe";
            if (name == "ls_-l_proc_pid_cwd.txt")
                return "cwd";
            if (name == "hidden_pids_for_ps_command.txt")
                return "hidden";
            return "";
        }

        private static IEnumerable<string> EnumerateSourceFiles(string root)
        {
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories); }
            catch { yield break; }

            foreach (string file in files.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            {
                if (IsCollectionSource(root, file))
                    yield return file;
            }
        }

        private static void ParseLinkFile(string root, string file, string linkType,
            List<ProcessLinkRow> rows, LinkBudget budget,
            Dictionary<string, ProcessLinkRow> exeByDirectoryAndPid,
            List<string> warnings)
        {
            string sourcePath = UntrustedText.SanitizeUtf8String(ToRelativeSourcePath(root, file));
            long size;
            try { size = new FileInfo(file).Length; }
            catch { return; }
            if (size <= 0)
                return;
            if (size > MaxSourceFileBytes)
            {
                Warn(warnings, "process-link source exceeded the " +
                    MaxSourceFileBytes.ToString(CultureInfo.InvariantCulture) +
                    "-byte parser limit and remained raw: " + sourcePath + ".");
                return;
            }

            string dirKey = GetDirectoryKey(sourcePath);
            int skipped = 0;
            int oversized = 0;
            bool hitLineCap = false;

            try
            {
                using (var reader = new StreamReader(new FileStream(file,
                    FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete), Encoding.UTF8, true))
                using (var bounded = new BoundedLineReader(reader, MaxLineCharacters))
                {
                    string line;
                    bool lineOversized;
                    int lineNumber = 0;
                    while ((line = bounded.ReadLine(out lineOversized)) != null)
                    {
                        lineNumber++;
                        if (lineNumber > MaxLinesPerFile)
                        {
                            hitLineCap = true;
                            break;
                        }
                        if (lineOversized)
                        {
                            oversized++;
                            continue;
                        }

                        string pid;
                        string targetPath;
                        bool deleted;
                        if (!TryParseProcLinkLine(line, linkType, out pid, out targetPath, out deleted))
                        {
                            if (!string.IsNullOrWhiteSpace(line))
                                skipped++;
                            continue;
                        }

                        LinkState state = budget.Observe(dirKey + "|" + pid, linkType, targetPath + (deleted ? "|deleted" : "|present"));
                        bool truncated = targetPath.Length > 1024;
                        if (truncated) { targetPath = targetPath.Substring(0, 1024); budget.Truncated++; }

                        var row = new ProcessLinkRow
                        {
                            ProcessId = pid,
                            LinkType = linkType,
                            TargetPath = targetPath,
                            Deleted = deleted,
                            SourcePath = sourcePath,
                            LineNumber = lineNumber,
                            State = state,
                            TargetTruncated = truncated
                        };
                        budget.Add(rows, row);


                    }
                }
            }
            catch (Exception ex)
            {
                Warn(warnings, "process-link source could not be parsed: " +
                    sourcePath + " (" + (ex.Message ?? "") + ")");
                return;
            }

            if (hitLineCap)
                Warn(warnings, "process-link source was capped at " +
                    MaxLinesPerFile.ToString(CultureInfo.InvariantCulture) +
                    " lines: " + sourcePath + ".");
            if (skipped > 0 || oversized > 0)
                Warn(warnings, "process-link source skipped " +
                    (skipped + oversized).ToString(CultureInfo.InvariantCulture) +
                    " unsupported, malformed, or oversized line(s): " + sourcePath + ".");
        }

        private static void ParseHiddenFile(string root, string file,
            List<HiddenProcessRow> rows, HashSet<string> seenHiddenPids,
            Dictionary<string, ProcessLinkRow> exeByDirectoryAndPid,
            LinkBudget budget, List<string> warnings)
        {
            string sourcePath = UntrustedText.SanitizeUtf8String(ToRelativeSourcePath(root, file));
            long size;
            try { size = new FileInfo(file).Length; }
            catch { return; }
            if (size <= 0)
                return;
            if (size > MaxSourceFileBytes)
            {
                Warn(warnings, "hidden-process source exceeded the " +
                    MaxSourceFileBytes.ToString(CultureInfo.InvariantCulture) +
                    "-byte parser limit and remained raw: " + sourcePath + ".");
                return;
            }

            string dirKey = GetDirectoryKey(sourcePath);
            int skipped = 0;
            int oversized = 0;
            bool hitLineCap = false;

            try
            {
                using (var reader = new StreamReader(new FileStream(file,
                    FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete), Encoding.UTF8, true))
                using (var bounded = new BoundedLineReader(reader, MaxLineCharacters))
                {
                    string line;
                    bool lineOversized;
                    int lineNumber = 0;
                    while ((line = bounded.ReadLine(out lineOversized)) != null)
                    {
                        lineNumber++;
                        if (lineNumber > MaxLinesPerFile)
                        {
                            hitLineCap = true;
                            break;
                        }
                        if (lineOversized)
                        {
                            oversized++;
                            continue;
                        }

                        string pid;
                        if (!TryParseHiddenPidLine(line, out pid))
                        {
                            if (!string.IsNullOrWhiteSpace(line))
                                skipped++;
                            continue;
                        }

                        string dedupeKey = dirKey + "|" + pid;
                        if (!seenHiddenPids.Add(dedupeKey))
                            continue;

                        ProcessLinkRow exeRow;
                        bool hasExe = exeByDirectoryAndPid.TryGetValue(dedupeKey, out exeRow);

                        if (rows.Count >= 50000)
                        {
                            Warn(warnings, "hidden-process total row limit (50000) reached.");
                            break;
                        }
                        rows.Add(new HiddenProcessRow
                        {
                            ProcessId = pid,
                            HasExeLink = hasExe,
                            ExeTarget = hasExe ? exeRow.TargetPath : "",
                            ExeDeleted = hasExe && exeRow.Deleted,
                            LinkConflict = budget.IsConflict(dedupeKey),
                            TargetTruncated = hasExe && exeRow.TargetTruncated,
                            SourcePath = sourcePath,
                            LineNumber = lineNumber
                        });
                    }
                }
            }
            catch (Exception ex)
            {
                Warn(warnings, "hidden-process source could not be parsed: " +
                    sourcePath + " (" + (ex.Message ?? "") + ")");
                return;
            }

            if (hitLineCap)
                Warn(warnings, "hidden-process source was capped at " +
                    MaxLinesPerFile.ToString(CultureInfo.InvariantCulture) +
                    " lines: " + sourcePath + ".");
            if (skipped > 0 || oversized > 0)
                Warn(warnings, "hidden-process source skipped " +
                    (skipped + oversized).ToString(CultureInfo.InvariantCulture) +
                    " unsupported, malformed, or oversized line(s): " + sourcePath + ".");
        }

        internal static bool TryParseProcLinkLine(string line, string expectedLinkType,
            out string pid, out string targetPath, out bool deleted)
        {
            pid = "";
            targetPath = "";
            deleted = false;

            if (string.IsNullOrEmpty(line) || line.Length > MaxLineCharacters)
                return false;
            if (expectedLinkType != "exe" && expectedLinkType != "cwd")
                return false;

            string value = line.TrimStart('\uFEFF').TrimEnd('\r', '\n');
            if (value.Length == 0)
                return false;

            string suffix = "/" + expectedLinkType + " -> ";
            int search = 0;
            while (search < value.Length)
            {
                int procIndex = value.IndexOf("/proc/", search, StringComparison.Ordinal);
                if (procIndex < 0)
                    return false;
                search = procIndex + 6;

                if (procIndex > 0 && value[procIndex - 1] != ' ' && value[procIndex - 1] != '\t')
                    continue;

                int digitStart = procIndex + 6;
                int pos = digitStart;
                while (pos < value.Length && value[pos] >= '0' && value[pos] <= '9')
                    pos++;
                int digitLen = pos - digitStart;
                if (digitLen == 0 || digitLen > 10)
                    continue;

                if (pos + suffix.Length > value.Length ||
                    string.Compare(value, pos, suffix, 0, suffix.Length, StringComparison.Ordinal) != 0)
                    continue;

                long parsedPid;
                string pidToken = value.Substring(digitStart, digitLen);
                if (!long.TryParse(pidToken, NumberStyles.None, CultureInfo.InvariantCulture, out parsedPid) ||
                    parsedPid <= 0)
                    continue;

                int targetStart = pos + suffix.Length;
                if (targetStart >= value.Length)
                    return false;

                string rawTarget = value.Substring(targetStart);
                bool isDeleted = false;
                if (rawTarget.EndsWith(DeletedSuffix, StringComparison.Ordinal))
                {
                    isDeleted = true;
                    rawTarget = rawTarget.Substring(0, rawTarget.Length - DeletedSuffix.Length);
                }

                string cleanTarget = UntrustedText.SanitizeUtf8String(rawTarget);
                if (string.IsNullOrWhiteSpace(cleanTarget))
                    return false;

                pid = parsedPid.ToString(CultureInfo.InvariantCulture);
                targetPath = cleanTarget;
                deleted = isDeleted;
                return true;
            }

            return false;
        }

        internal static bool TryParseHiddenPidLine(string line, out string pid)
        {
            pid = "";
            if (string.IsNullOrEmpty(line) || line.Length > MaxLineCharacters)
                return false;

            string trimmed = line.Trim('\uFEFF', ' ', '\t', '\r', '\n');
            if (trimmed.Length == 0 || trimmed.Length > 10)
                return false;

            for (int i = 0; i < trimmed.Length; i++)
            {
                char c = trimmed[i];
                if (c < '0' || c > '9')
                    return false;
            }

            long parsedPid;
            if (!long.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out parsedPid) ||
                parsedPid <= 0)
                return false;

            pid = parsedPid.ToString(CultureInfo.InvariantCulture);
            return true;
        }

        private static string GetDirectoryKey(string relativeSourcePath)
        {
            string normalized = (relativeSourcePath ?? "").Replace('\\', '/');
            int slash = normalized.LastIndexOf('/');
            return slash > 0 ? normalized.Substring(0, slash) : "";
        }

        private static string ToRelativeSourcePath(string root, string file)
        {
            try
            {
                string rootFull = Path.GetFullPath(root).TrimEnd(
                    Path.DirectorySeparatorChar,
                    Path.AltDirectorySeparatorChar) +
                    Path.DirectorySeparatorChar;
                string fileFull = Path.GetFullPath(file);
                if (fileFull.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase))
                    return fileFull.Substring(rootFull.Length).Replace('\\', '/');
            }
            catch
            {
            }
            return (file ?? "").Replace('\\', '/');
        }

        private static void Warn(List<string> warnings, string message)
        {
            if (warnings != null)
                warnings.Add("UAC derive: " + (message ?? ""));
        }

        private sealed class BoundedLineReader : IDisposable
        {
            private readonly TextReader _reader;
            private readonly int _maxLineCharacters;

            public BoundedLineReader(TextReader reader, int maxLineCharacters)
            {
                _reader = reader;
                _maxLineCharacters = maxLineCharacters;
            }

            public string ReadLine(out bool oversized)
            {
                oversized = false;
                var value = new StringBuilder();
                bool sawCharacter = false;
                while (true)
                {
                    int next = _reader.Read();
                    if (next < 0)
                        return sawCharacter ? value.ToString() : null;
                    sawCharacter = true;
                    char c = (char)next;
                    if (c == '\n')
                        return value.ToString();
                    if (c == '\r')
                        continue;
                    if (value.Length < _maxLineCharacters)
                        value.Append(c);
                    else
                        oversized = true;
                }
            }

            public void Dispose()
            {
            }
        }

        private sealed class ProcessLinkRow
        {
            public string ProcessId = "";
            public string LinkType = "";
            public string TargetPath = "";
            public bool Deleted;
            public LinkState State;
            public bool TargetTruncated;
            public string SourcePath = "";
            public int LineNumber;
        }

        private sealed class HiddenProcessRow
        {
            public string ProcessId = "";
            public bool HasExeLink;
            public bool LinkConflict;
            public bool TargetTruncated;
            public string ExeTarget = "";
            public bool ExeDeleted;
            public string SourcePath = "";
            public int LineNumber;
        }
    }
}
