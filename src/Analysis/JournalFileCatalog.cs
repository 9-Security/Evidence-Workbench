using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;

namespace IR_Collect.Analysis
{
    internal static class JournalFileCatalog
    {
        internal sealed class JournalFileInfo
        {
            public string FullPath = "";
            public string SourcePath = "";
            /// <summary>Path in the original archive; differs from SourcePath when extraction shortened it.</summary>
            public string OriginalPath = "";
        }

        private sealed class FileFamily
        {
            public string Path;
            public ulong Uid;
            public int Class;
            public List<JournalFileInfo> Files = new List<JournalFileInfo>();
        }

        internal static List<JournalFileInfo> ListSelected(string root, List<string> warnings,
            bool auth, HashSet<string> incompleteFamilies = null)
        {
            var catalog = new List<JournalFileInfo>();
            string lane = "UAC journal " + (auth ? "auth" : "event");
            bool complete = true;
            try
            {
                foreach (string path in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
                {
                    if (!UacJournalDeriver.IsJournalFilePath(path)) continue;
                    string source = UacJournalDeriver.ToRelativeSourcePath(root, path);
                    catalog.Add(new JournalFileInfo { FullPath = path, SourcePath = source, OriginalPath = source.Replace('\\', '/') });
                }
            }
            catch (Exception ex)
            {
                complete = false;
                if (warnings != null) warnings.Add(lane + " catalog incomplete: " + ex.Message);
            }
            int unmapped = RestoreOriginalPaths(root, catalog, warnings, lane);
            if (unmapped > 0 && warnings != null)
                warnings.Add(lane + ": original path unknown for " + unmapped.ToString(CultureInfo.InvariantCulture) +
                    " relocated file(s); they are selected and read last.");
            if (incompleteFamilies != null)
                foreach (var file in catalog)
                    if (!complete || !CanOrder(file.OriginalPath)) incompleteFamilies.Add(Family(file.OriginalPath));
            return Select(catalog, warnings, auth);
        }

        // Extraction moves files with long paths to __longpath__/<hash of the original path>/. The entry index has
        // that path. Another extractor may leave no index, so also try the journald directories of the other files.
        private static int RestoreOriginalPaths(string root, List<JournalFileInfo> catalog, List<string> warnings, string lane)
        {
            string prefix = ArchiveIntake.LongPathFolder + "/";
            var moved = catalog.FindAll(f => f.OriginalPath.StartsWith(prefix, StringComparison.Ordinal));
            if (moved.Count == 0) return 0;
            var index = new Dictionary<string, string>();
            try { index = ArchiveIntake.ReadRelocatedPaths(root); }
            catch (Exception ex)
            {
                if (warnings != null) warnings.Add(lane + " archive entry index not read: " + ex.Message);
            }
            bool marked;
            var folders = catalog.Where(f => JournalDirectoryDepth(f.OriginalPath, out marked) >= 0)
                .OrderBy(f => JournalDirectoryDepth(f.OriginalPath, out marked))
                .Select(f => DirectoryOf(f.OriginalPath)).Distinct().Take(32).ToList();
            int unknown = 0;
            foreach (var file in moved)
            {
                string original;
                if (!index.TryGetValue(file.OriginalPath, out original))
                {
                    string key = NameOf(DirectoryOf(file.OriginalPath)), name = NameOf(file.OriginalPath);
                    original = folders.Select(f => f + "/" + name).FirstOrDefault(p => ArchiveIntake.RelocationKey(p) == key);
                }
                if (original == null) unknown++;
                else file.OriginalPath = original;
            }
            return unknown;
        }

        // String operations only: an original path can be longer than System.IO.Path accepts.
        internal static string NameOf(string path)
        {
            return path.Substring(path.LastIndexOfAny(new[] { '/', '\\' }) + 1);
        }

        internal static string DirectoryOf(string path)
        {
            return path.Substring(0, Math.Max(0, path.LastIndexOfAny(new[] { '/', '\\' })));
        }

        // Number of folders above the journald directory, or -1 when the path is not in one.
        // Below [root] the location must be exact: home/x/var/log/journal/ is not the host's journal.
        private static int JournalDirectoryDepth(string path, out bool marked)
        {
            string[] parts = path.Split(new[] { '/', '\\' }, StringSplitOptions.RemoveEmptyEntries);
            int marker = Array.IndexOf(parts, "[root]");
            marked = marker >= 0;
            for (int i = marker + 1; i + 3 < parts.Length; i++)
            {
                if ((string.Equals(parts[i], "var", StringComparison.OrdinalIgnoreCase) || string.Equals(parts[i], "run", StringComparison.OrdinalIgnoreCase)) &&
                    string.Equals(parts[i + 1], "log", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(parts[i + 2], "journal", StringComparison.OrdinalIgnoreCase))
                    return i;
                if (marked) return -1;
            }
            return -1;
        }

        // Group once, sort once, then traverse nonempty family queues: O(n log n).
        internal static List<JournalFileInfo> Select(List<JournalFileInfo> catalog, List<string> warnings, bool auth)
        {
            // Without [root] only the shallowest location counts, and a [root] location below it does not:
            // a deeper copy cannot pose as the host's own journal. [root] locations may differ in depth (several hosts).
            int plain = int.MaxValue;
            // Names alone decide only in a collection without any known location or relocated file.
            bool located = catalog.Exists(f => f.OriginalPath.StartsWith(ArchiveIntake.LongPathFolder + "/", StringComparison.Ordinal)), marked;
            foreach (var file in catalog)
            {
                if (string.IsNullOrEmpty(file.OriginalPath)) file.OriginalPath = file.SourcePath;
                int found = JournalDirectoryDepth(file.OriginalPath, out marked);
                if (found >= 0) located = true;
                if (found >= 0 && !marked) plain = Math.Min(plain, found);
            }
            var families = new Dictionary<string, FileFamily>(StringComparer.OrdinalIgnoreCase);
            foreach (var file in catalog)
            {
                string key = Family(file.OriginalPath);
                FileFamily family;
                if (!families.TryGetValue(key, out family))
                {
                    string name = NameOf(key);
                    ulong uid = ulong.MaxValue;
                    bool user = name.StartsWith("user-", StringComparison.OrdinalIgnoreCase) &&
                        ulong.TryParse(name.Substring(5), NumberStyles.None, CultureInfo.InvariantCulture, out uid);
                    if (!user) uid = ulong.MaxValue;
                    int kind = 2;
                    int depth = JournalDirectoryDepth(file.OriginalPath, out marked);
                    if (!located || (depth >= 0 && (marked ? depth < plain : depth == plain)))
                        kind = string.Equals(name, "system", StringComparison.OrdinalIgnoreCase) ? 0 : user && uid < 65536 ? 1 : 2;
                    family = new FileFamily { Path = key, Uid = uid, Class = kind };
                    families.Add(key, family);
                }
                family.Files.Add(file);
            }
            var ordered = new List<FileFamily>(families.Values);
            ordered.Sort(delegate(FileFamily a, FileFamily b) {
                int cmp = a.Uid.CompareTo(b.Uid);
                return cmp != 0 ? cmp : StringComparer.OrdinalIgnoreCase.Compare(a.Path, b.Path);
            });
            var rounds = new List<List<JournalFileInfo>>[3];
            var totals = new int[3];
            for (int c = 0; c < 3; c++) rounds[c] = new List<List<JournalFileInfo>>();
            foreach (var family in ordered)
            {
                family.Files.Sort(delegate(JournalFileInfo a, JournalFileInfo b) {
                    bool activeA = NameOf(a.OriginalPath).IndexOf('@') < 0;
                    bool activeB = NameOf(b.OriginalPath).IndexOf('@') < 0;
                    if (activeA != activeB) return activeA ? -1 : 1;
                    int cmp = GetArchivedNameRealtime(b.OriginalPath).CompareTo(GetArchivedNameRealtime(a.OriginalPath));
                    return cmp != 0 ? cmp : StringComparer.OrdinalIgnoreCase.Compare(a.OriginalPath, b.OriginalPath);
                });
                for (int r = 0; r < family.Files.Count; r++)
                {
                    if (rounds[family.Class].Count <= r) rounds[family.Class].Add(new List<JournalFileInfo>());
                    rounds[family.Class][r].Add(family.Files[r]);
                    totals[family.Class]++;
                }
            }
            int[] limits = { Math.Min(32, totals[0]), Math.Min(16, totals[1]), Math.Min(16, totals[2]) };
            int spare = 64 - limits[0] - limits[1] - limits[2];
            for (int c = 0; c < 3; c++)
            {
                int extra = Math.Min(spare, totals[c] - limits[c]);
                limits[c] += extra;
                spare -= extra;
            }
            var selected = new List<JournalFileInfo>[3];
            var loginRounds = new List<List<JournalFileInfo>>();
            var skipped = new List<string>();
            for (int c = 0; c < 3; c++)
            {
                selected[c] = new List<JournalFileInfo>();
                foreach (var round in rounds[c])
                {
                    var keptRound = new List<JournalFileInfo>();
                    foreach (var file in round)
                        if (selected[c].Count < limits[c]) { selected[c].Add(file); keptRound.Add(file); }
                        else
                        {
                            if (skipped.Count < 5) skipped.Add(file.SourcePath);
                            if (JournalWorkBudget.Current != null) JournalWorkBudget.Current.MarkFileSkipped(file.SourcePath);
                        }
                    if (c == 1 && keptRound.Count > 0) loginRounds.Add(keptRound);
                }
            }
            int notRead = catalog.Count - limits[0] - limits[1] - limits[2];
            if (notRead > 0 && warnings != null)
                warnings.Add("UAC derive: journal " + (auth ? "auth " : "") + "file budget keeps newest 64 file(s); " +
                    notRead.ToString(CultureInfo.InvariantCulture) + " not read (System=" + (totals[0] - limits[0]) +
                    ", Login=" + (totals[1] - limits[1]) + ", Other=" + (totals[2] - limits[2]) + "): " + string.Join(", ", skipped) + ".");
            var result = new List<JournalFileInfo>();
            // The newest file of every login user first, then all system archives, then older user archives.
            result.AddRange(selected[0].GetRange(0, Math.Min(1, selected[0].Count)));
            if (loginRounds.Count > 0) result.AddRange(loginRounds[0]);
            if (selected[0].Count > 1) result.AddRange(selected[0].GetRange(1, selected[0].Count - 1));
            for (int r = 1; r < loginRounds.Count; r++) result.AddRange(loginRounds[r]);
            // Last, so that large files of subordinate UIDs cannot use up the work budget first.
            result.AddRange(selected[2]);
            return result;
        }

        private static int GetSortTier(string path)
        {
            string name = NameOf(path ?? "");
            if (string.Equals(name, "system.journal", StringComparison.OrdinalIgnoreCase))
                return 0;
            if (name.StartsWith("user-", StringComparison.OrdinalIgnoreCase) &&
                name.EndsWith(".journal", StringComparison.OrdinalIgnoreCase) &&
                name.IndexOf('@') < 0)
                return 0;
            return 1;
        }

        internal static string Family(string path)
        {
            string name = NameOf(path);
            int end = name.IndexOf('@');
            if (end < 0) end = name.IndexOf(".journal", StringComparison.OrdinalIgnoreCase);
            return DirectoryOf(path).Replace('\\', '/') + "/" + (end < 0 ? name : name.Substring(0, end));
        }

        internal static bool CanOrder(string path)
        {
            return GetSortTier(path) == 0 || GetArchivedNameRealtime(path) != 0;
        }

        internal static ulong GetArchivedNameRealtime(string path)
        {
            string name = NameOf(path ?? "");
            int at = name.IndexOf('@');
            if (at < 0)
                return 0;
            int dash = name.LastIndexOf('-');
            if (dash <= at || dash >= name.Length - 1)
                return 0;
            string hex = name.EndsWith(".journal~", StringComparison.OrdinalIgnoreCase)
                ? name.Substring(at + 1, name.IndexOf('-', at) - at - 1) : name.Substring(dash + 1);
            int dot = hex.IndexOf('.');
            if (dot >= 0)
                hex = hex.Substring(0, dot);
            if (hex.EndsWith("~", StringComparison.Ordinal))
                hex = hex.Substring(0, hex.Length - 1);
            ulong value;
            if (ulong.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value))
                return value;
            return 0;
        }
    }
}