using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace IR_Collect.Analysis
{
    public static partial class UacProcessLinkDeriver
    {
        private static bool IsCollectionSource(string root, string file)
        {
            return string.Equals(Path.GetFullPath(Path.GetDirectoryName(Path.GetDirectoryName(Path.GetDirectoryName(file)))),
                Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase) &&
                IsSupportedSourceRelativePath(ToRelativeSourcePath(root, file));
        }

        private sealed class LinkState
        {
            public string ExeHash;
            public string CwdHash;
            public bool Conflict { get { return ExeConflict || CwdConflict; } }
            public readonly List<int> ExeSlots = new List<int>();
            public readonly List<int> CwdSlots = new List<int>();
            public bool ExeConflict;
            public bool CwdConflict;
        }

        private sealed class LinkBudget
        {
            private readonly Dictionary<string, LinkState> states = new Dictionary<string, LinkState>(StringComparer.Ordinal);
            private readonly Queue<int> ordinary = new Queue<int>();
            public int Truncated;
            private int excess;
            private int totalExcess;
            private readonly SHA256 hasher = SHA256.Create();

            public LinkState Observe(string key, string kind, string target)
            {
                LinkState state;
                if (!states.TryGetValue(key, out state)) { state = new LinkState(); states.Add(key, state); }
                string hash = Convert.ToBase64String(hasher.ComputeHash(Encoding.UTF8.GetBytes(target)));
                string first = kind == "exe" ? state.ExeHash : state.CwdHash;
                if (first != null && first != hash) { if (kind == "exe") state.ExeConflict = true; else state.CwdConflict = true; }
                if (kind == "exe") state.ExeHash = first ?? hash;
                else state.CwdHash = first ?? hash;
                return state;
            }

            public bool IsConflict(string key)
            {
                LinkState state;
                return states.TryGetValue(key, out state) && state.Conflict;
            }

            public void Add(List<ProcessLinkRow> rows, ProcessLinkRow row)
            {
                List<int> slots = row.LinkType == "exe" ? row.State.ExeSlots : row.State.CwdSlots;
                slots.RemoveAll(i => rows[i].State != row.State || rows[i].LinkType != row.LinkType);
                if (slots.Any(i => rows[i].TargetPath == row.TargetPath && rows[i].Deleted == row.Deleted)) return;
                if (slots.Count >= 16)
                {
                    excess++;
                    int worst = slots.OrderBy(i => Priority(rows[i])).First();
                    if (Priority(row) > Priority(rows[worst])) rows[worst] = row;
                    return;
                }
                bool priority = row.Deleted || GuidedHuntPack.IsUnixStagingPath(row.TargetPath) ||
                    GuidedHuntPack.IsUnixStagingDirectory(row.TargetPath);
                if (rows.Count < 50000)
                {
                    if (!priority) ordinary.Enqueue(rows.Count);
                    slots.Add(rows.Count);
                    rows.Add(row);
                }
                else
                {
                    totalExcess++;
                    while (ordinary.Count > 0 && Priority(rows[ordinary.Peek()]) > 0) ordinary.Dequeue();
                    if (priority && ordinary.Count > 0) { int slot = ordinary.Dequeue(); rows[slot] = row; slots.Add(slot); }
                }
            }

            private static int Priority(ProcessLinkRow row)
            {
                bool staging = GuidedHuntPack.IsUnixStagingPath(row.TargetPath) || GuidedHuntPack.IsUnixStagingDirectory(row.TargetPath);
                return (row.Deleted ? 2 : 0) + (staging ? 1 : 0);
            }

            public List<ProcessLinkRow> LimitCsvBytes(List<ProcessLinkRow> rows, List<string> warnings)
            {
                // Conservative serialized size, including doubled CSV quotes and line/header overhead.
                long bytes = 1024;
                var kept = new List<ProcessLinkRow>();
                foreach (ProcessLinkRow row in rows.OrderByDescending(Priority))
                {
                    string text = row.ProcessId + row.TargetPath + row.SourcePath;
                    long size = Encoding.UTF8.GetByteCount(text) + text.Count(c => c == '"') + 128;
                    if (bytes + size > 90L * 1024 * 1024) continue;
                    bytes += size;
                    kept.Add(row);
                }
                if (kept.Count < rows.Count) Warn(warnings, "process-link CSV byte limit (90 MiB) discarded " + (rows.Count - kept.Count) + " rows.");
                return kept;
            }

            public void Report(List<string> warnings)
            {
                hasher.Dispose();
                if (excess > 0) Warn(warnings, "process-link per-PID limit (16 distinct exe and 16 distinct cwd rows per collection) discarded " + excess + " rows.");
                if (totalExcess > 0) Warn(warnings, "process-link total limit (50000 rows; deleted/staging first) discarded " + totalExcess + " rows.");
                if (Truncated > 0) Warn(warnings, "process-link target limit (1024 characters) truncated " + Truncated + " targets; target_truncated=1.");
            }
        }
    }
}
