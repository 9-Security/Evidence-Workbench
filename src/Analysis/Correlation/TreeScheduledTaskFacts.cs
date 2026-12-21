using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Xml.Linq;
using IR_Collect.Analysis.Correlation.Normalizers;
using MftEntry = IR_Collect.MFT.MftParser.MftEntry;

namespace IR_Collect.Analysis.Correlation
{
    internal sealed class TreeScheduledTaskFacts
    {
        private const int MaxFileBytes = 1024 * 1024;
        private const long MaxCaseBytes = 64L * 1024 * 1024;
        private const long MaxTextBytes = 16L * 1024 * 1024;
        private const long MaxXmlCharacters = 2L * 1024 * 1024;
        private const int MaxActionsPerTask = 32;
        private const int MaxFactsPerCase = 20000;
        private const string TasksPrefix = "Windows\\System32\\Tasks\\";
        internal const string SkipsWarningPrefix = "Scheduled task load skips and issues: ";
        internal const string NonExecSingleSuffix = " scheduled task has only COM handler or other non-Exec actions and gives no fact.";
        internal const string NonExecPluralSuffix = " scheduled tasks have only COM handler or other non-Exec actions and give no fact.";

        private long bytesLeft = MaxCaseBytes;
        private long textLeft = MaxTextBytes;
        private int emitted;
        private int nonExecTasks;
        private readonly Dictionary<string, long> counts = new Dictionary<string, long>();
        private readonly List<string> examples = new List<string>();

        internal static void Load(CaseData data, FactStore store, TreeMftIndex mftIndex)
        {
            if (data == null || data.WindowsTree == null || data.WindowsTree.ScheduledTaskFiles == null ||
                data.WindowsTree.ScheduledTaskFiles.Count == 0)
                return;

            var loader = new TreeScheduledTaskFacts();
            foreach (TreeTaskFile file in data.WindowsTree.ScheduledTaskFiles)
            {
                try { loader.Read(file, store, LookupMftEntry(mftIndex, file != null ? file.RelativePath : null)); }
                catch (Exception) { loader.Warn(file, "unreadable"); }
            }
            if (data.LoadWarnings != null)
            {
                if (loader.nonExecTasks > 0)
                    data.LoadWarnings.Add(loader.nonExecTasks == 1
                        ? "1" + NonExecSingleSuffix
                        : loader.nonExecTasks + NonExecPluralSuffix);
                if (loader.counts.Count > 0)
                    data.LoadWarnings.Add(SkipsWarningPrefix +
                        string.Join(", ", loader.counts.Select(pair => pair.Key + ": " + pair.Value).ToArray()) +
                        (loader.examples.Count > 0 ? ". Examples: " + string.Join(", ", loader.examples.ToArray()) : ""));
            }
        }

        private void Warn(TreeTaskFile file, string reason, long count = 1)
        {
            if (!counts.ContainsKey(reason)) counts.Add(reason, 0);
            counts[reason] += count;
            string raw = file != null ? (file.OriginalPath ?? file.RelativePath ?? file.FilePath ?? "") : "";
            string name = UntrustedText.SanitizeUtf8String(raw);
            if (examples.Count < 5 && name.Length > 0 && !examples.Contains(name)) examples.Add(name);
        }

        private void Read(TreeTaskFile file, FactStore store, MftEntry match)
        {
            if (file == null || string.IsNullOrEmpty(file.FilePath)) { Warn(file, "unreadable"); return; }
            if (emitted >= MaxFactsPerCase) { Warn(file, "files beyond fact limit"); return; }

            byte[] bytes;
            if (!TryReadFileOnce(file, out bytes)) return;

            XElement taskRoot;
            TaskXmlStatus status = TreeTaskXmlDecoder.TryParseSingleTaskXml(bytes, MaxXmlCharacters, out taskRoot);
            if (status != TaskXmlStatus.Ok) { Warn(file, ReasonForStatus(status)); return; }

            if (match != null && match.StdModified == DateTime.MinValue) match = null;
            DateTime modified = match == null ? File.GetLastWriteTimeUtc(file.FilePath) : match.StdModified;
            var options = new TreeTaskParseOptions
            {
                SourceFile = file.OriginalPath ?? "",
                Time = modified,
                TimeFromMft = match != null,
                PathBelowTasks = ExtractPathBelowTasks(file),
                MaxActions = MaxActionsPerTask
            };
            TreeTaskParseResult parsed = TreeTaskParser.ParseTreeTaskElement(taskRoot, options);
            if (parsed.HasDuplicateElements) Warn(file, "duplicate task elements");
            if (parsed.SkippedActions > 0) Warn(file, "action limit", parsed.SkippedActions);
            if (parsed.EmptyCommandExecActions > 0) Warn(file, "Exec actions without command", parsed.EmptyCommandExecActions);
            if (parsed.TotalActions == 0)
            {
                Warn(file, "tasks without actions");
                return;
            }
            if (parsed.Facts.Count == 0)
            {
                if (parsed.SkippedActions == 0 && parsed.EmptyCommandExecActions == 0 &&
                    !parsed.HasDuplicateElements && parsed.NonExecActions > 0)
                    nonExecTasks++;
                return;
            }
            EmitFacts(file, parsed.Facts, store);
        }

        private static MftEntry LookupMftEntry(TreeMftIndex mftIndex, string relativePath)
        {
            if (mftIndex == null || string.IsNullOrEmpty(relativePath)) return null;
            MftEntry match;
            if (TryFindFile(mftIndex, relativePath, out match)) return match;
            string unescaped = relativePath.Replace("%0025", "%");
            if (!string.Equals(unescaped, relativePath, StringComparison.Ordinal) &&
                TryFindFile(mftIndex, unescaped, out match))
                return match;
            string decoded;
            if (TreeTaskPath.TryDecodeVelociraptorEscapes(unescaped, out decoded) &&
                !string.Equals(decoded, unescaped, StringComparison.Ordinal) &&
                TryFindFile(mftIndex, decoded, out match))
                return match;
            return null;
        }

        // A task is a file: an in-use directory with the same path is not its record, so the next form is tried.
        // An ambiguous path (match is null) still ends the search.
        private static bool TryFindFile(TreeMftIndex mftIndex, string path, out MftEntry match)
        {
            if (!mftIndex.TryFind(path, out match)) return false;
            if (match != null && match.IsDirectory) { match = null; return false; }
            return true;
        }

        private bool TryReadFileOnce(TreeTaskFile file, out byte[] bytes)
        {
            bytes = null;
            using (var stream = new FileStream(file.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                long length = stream.Length;
                if (length == 0) { Warn(file, "empty"); return false; }
                if (length > MaxFileBytes) { Warn(file, "oversized"); return false; }
                if (length > bytesLeft) { Warn(file, "case byte limit"); return false; }
                var buffer = new byte[(int)length + 1];
                int total = 0;
                while (total < buffer.Length)
                {
                    int read = stream.Read(buffer, total, buffer.Length - total);
                    if (read == 0) break;
                    total += read;
                }
                if (total == 0) { Warn(file, "empty"); return false; }
                if (total > MaxFileBytes) { Warn(file, "oversized"); return false; }
                if (total > bytesLeft) { Warn(file, "case byte limit"); return false; }
                bytesLeft -= total;
                Array.Resize(ref buffer, total);
                bytes = buffer;
                return true;
            }
        }

        private void EmitFacts(TreeTaskFile file, List<Fact> facts, FactStore store)
        {
            foreach (Fact fact in facts)
            {
                if (emitted >= MaxFactsPerCase) { Warn(file, "fact limit"); continue; }
                long cost = ScheduledTaskXmlReader.FactTextCost(fact);
                if (cost > textLeft) { Warn(file, "text budget"); continue; }
                textLeft -= cost;
                fact.Id = "TreeTask_" + emitted;
                store.Facts.Add(fact);
                emitted++;
            }
        }

        internal static string ExtractPathBelowTasks(TreeTaskFile file)
        {
            if (file == null) return "";
            string rel = ExtractAfterTasksPrefix(file.RelativePath);
            if (rel.Length > 0) return rel;
            return ExtractAfterTasksPrefix(file.OriginalPath);
        }

        private static string ExtractAfterTasksPrefix(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            string normalized = path.Replace('/', '\\');
            if (normalized.StartsWith(TasksPrefix, StringComparison.OrdinalIgnoreCase))
                return normalized.Substring(TasksPrefix.Length).TrimStart('\\');
            int index = normalized.IndexOf("\\" + TasksPrefix, StringComparison.OrdinalIgnoreCase);
            if (index >= 0)
                return normalized.Substring(index + 1 + TasksPrefix.Length).TrimStart('\\');
            return "";
        }

        private static string ReasonForStatus(TaskXmlStatus status)
        {
            switch (status)
            {
                case TaskXmlStatus.Empty: return "empty";
                case TaskXmlStatus.InvalidEncoding: return "invalid encoding";
                case TaskXmlStatus.UnsupportedEncoding: return "unsupported encoding";
                case TaskXmlStatus.NotTaskRoot: return "not a Task root";
                default: return "malformed or prohibited XML";
            }
        }
    }
}
