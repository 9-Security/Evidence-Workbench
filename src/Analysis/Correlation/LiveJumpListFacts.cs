using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using IR_Collect.Analysis.Correlation.Normalizers;

namespace IR_Collect.Analysis.Correlation
{
    /// <summary>
    /// Jump List facts for collections made by this tool: the live collector copies each profile's
    /// AutomaticDestinations / CustomDestinations files into JumpLists\ and records each copy in jump_list_files.csv.
    /// The copies with a trusted manifest row are parsed here with the folder/ZIP ("tree") Jump List loader, so live and
    /// tree facts have the same fields, entity names, caps and notes. Only files the case's evidence list accepted are
    /// read, and their bytes must still match that list. Without a usable jump_list_files.csv (collections made before
    /// it) the copies are not parsed and the facts come from jump_lists.csv as before: older collectors overwrote copies
    /// of the same AppID from different users.
    /// </summary>
    internal static class LiveJumpListFacts
    {
        internal const string WarningPrefix = "Live Jump List load skipped ";
        internal const string ManifestWarningPrefix = "Live Jump List manifest: ";
        internal const string SkipsWarningPrefix = "Live Jump List load skips and issues: ";
        internal const string CsvWarningPrefix = "Live Jump List CSV: ";
        internal const string SelectionNormalizer = "LiveJumpListSelection";
        internal const string IdPrefix = "LiveJumpList_";
        internal const int MaxFiles = 2000;

        private sealed class Candidate
        {
            internal string Name, Relative, FullPath, Sha256;
            internal long Size;
            internal LiveLnkManifestRow Row;
        }

        private sealed class CaseFiles
        {
            internal readonly List<Candidate> Candidates = new List<Candidate>();
            internal EvidenceFile Manifest;
            internal string ManifestPath;
            internal string RootPath;
        }

        private sealed class Skips
        {
            internal int Count;
            internal readonly List<string> Names = new List<string>();
            internal void Add(string name) { Count++; if (Names.Count < 5) Names.Add(name); }
            internal string List() { return string.Join(", ", Names.ToArray()); }
        }

        /// <summary>True for a collection made by this tool: not a folder/ZIP tree and not a Unix collection.</summary>
        private static bool Applies(CaseData c)
        {
            return c != null && c.WindowsTree == null && (c.UacEvidence == null || !c.UacEvidence.IsUac) && c.EvidenceFiles != null;
        }

        internal static bool IsJumpListFileName(string name)
        {
            return name.EndsWith(".automaticDestinations-ms", StringComparison.OrdinalIgnoreCase) ||
                name.EndsWith(".customDestinations-ms", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>JumpLists/* Jump List files and jump_list_files.csv from the evidence list (regular files under the case root).</summary>
        private static CaseFiles FindFiles(CaseData c)
        {
            var files = new CaseFiles();
            if (!Applies(c)) return files;
            string root = !string.IsNullOrEmpty(c.EvidencePath) ? c.EvidencePath : c.ExtractPath;
            if (string.IsNullOrEmpty(root)) return files;
            string rootKey;
            try { rootKey = Path.GetFullPath(root).TrimEnd('\\', '/') + "\\"; }
            catch (Exception) { return files; }
            files.RootPath = rootKey.TrimEnd('\\');
            string prefix = ArtifactNames.JumpListsFolder + "/";
            foreach (EvidenceFile e in c.EvidenceFiles)
            {
                if (e == null || string.IsNullOrEmpty(e.RelPath)) continue;
                string rel = e.RelPath.Replace('\\', '/');
                if (string.Equals(rel, ArtifactNames.JumpListFilesCsv, StringComparison.OrdinalIgnoreCase))
                {
                    string full = LiveLnkFacts.Under(rootKey, rel);
                    if (full != null) { files.Manifest = e; files.ManifestPath = full; }
                    continue;
                }
                if (!rel.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
                string name = rel.Substring(prefix.Length);
                if (name.Length == 0 || name.IndexOfAny(new[] { '/', ':' }) >= 0 || !IsJumpListFileName(name)) continue;
                string path = LiveLnkFacts.Under(rootKey, rel);
                if (path == null) continue;
                files.Candidates.Add(new Candidate
                {
                    Name = name, Relative = prefix + name, FullPath = path, Size = e.SizeBytes, Sha256 = e.Sha256 ?? ""
                });
            }
            return files;
        }

        /// <summary>
        /// Cache identity of the live Jump List inputs, from the evidence list's sizes and hashes (no file is read):
        /// every candidate (also those beyond the cap) and the manifest, with oversize ones marked. Null when the case has none.
        /// </summary>
        internal static string SelectionFingerprint(CaseData c, out int candidateCount)
        {
            CaseFiles files = FindFiles(c);
            candidateCount = files.Candidates.Count;
            if (files.Candidates.Count == 0 && files.Manifest == null) return null;
            var lines = new List<string>();
            lines.Add("candidates=" + files.Candidates.Count.ToString(CultureInfo.InvariantCulture) + ";cap=" + MaxFiles.ToString(CultureInfo.InvariantCulture));
            foreach (Candidate f in files.Candidates.OrderBy(x => x.Relative, StringComparer.Ordinal))
                lines.Add(f.Relative + "|" + f.Size.ToString(CultureInfo.InvariantCulture) + "|" + f.Sha256 +
                    (f.Size > TreeJumpListFacts.MaxFileBytes ? "|OVERSIZED" : ""));
            if (files.Manifest != null)
                lines.Add(ArtifactNames.JumpListFilesCsv + "|" + files.Manifest.SizeBytes.ToString(CultureInfo.InvariantCulture) + "|" +
                    (files.Manifest.Sha256 ?? "") + (files.Manifest.SizeBytes > LiveLnkManifest.MaxBytes ? "|OVERSIZED" : ""));
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(string.Join("\n", lines.ToArray())));
                return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
            }
        }

        /// <summary>
        /// Adds facts for the copied Jump List files that have a trusted jump_list_files.csv row. Returns what was parsed,
        /// which decides which jump_lists.csv rows the copies replace; null when the copies are not used (no
        /// jump_list_files.csv in the evidence list, an unusable one, a tree or Unix case): then every jump_lists.csv
        /// row is used as before. Copies without a trusted row are not parsed: their rows in jump_lists.csv stay.
        /// </summary>
        internal static LiveJumpListCopies Load(CaseData c, FactStore store)
        {
            if (!Applies(c) || store == null) return null;
            CaseFiles files = FindFiles(c);
            if (files.Manifest == null) return null;

            string rootFinal = LiveLnkFacts.FolderFinalPath(files.RootPath);
            if (rootFinal == null) store.NormalizationIncomplete = true;
            var sizes = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            foreach (Candidate f in files.Candidates) sizes[f.Name] = f.Size;
            LiveLnkManifest manifest = LiveLnkManifest.Read(files.ManifestPath, rootFinal, files.Manifest.SizeBytes,
                files.Manifest.Sha256, sizes, LiveManifestKind.JumpLists);
            // A manifest that cannot be read or no longer matches the evidence list must not be cached as complete.
            if (manifest.Transient) store.NormalizationIncomplete = true;
            if (!manifest.Usable)
            {
                AddWarning(c, ManifestWarningPrefix + ArtifactNames.JumpListFilesCsv + " was not used because " + manifest.Problem +
                    "; no Jump List copy was parsed and the Jump List facts come from " + ArtifactNames.JumpListsCsv + ".");
                return null;
            }
            ReportManifest(c, manifest);

            var copies = new LiveJumpListCopies();
            Skips untrusted = new Skips();
            var trustedCandidates = new List<Candidate>();
            foreach (Candidate f in files.Candidates)
            {
                LiveLnkManifestRow row;
                manifest.Rows.TryGetValue(f.Name, out row);
                f.Row = row;
                if (row != null && row.Trusted) trustedCandidates.Add(f);
                else untrusted.Add(f.Relative);
            }
            List<Candidate> selected = Select(trustedCandidates);
            int beyondLimit = trustedCandidates.Count - selected.Count;

            var loader = new TreeJumpListFacts();
            Skips rejected = new Skips(), refused = new Skips();
            foreach (Candidate f in selected)
            {
                bool admitted = false, read = false;
                try
                {
                    if (!loader.Admit(f.Size, f.Relative)) continue;
                    admitted = true;
                    bool transient, wasRefused, opened;
                    DateTime ignored;
                    byte[] bytes = LiveLnkFacts.ReadVerifiedFile(f.FullPath, f.Size, f.Sha256, TreeJumpListFacts.MaxFileBytes,
                        rootFinal, out transient, out wasRefused, out opened, out ignored);
                    if (transient) store.NormalizationIncomplete = true;
                    if (wasRefused) { refused.Add(f.Relative); continue; }
                    if (bytes == null) { rejected.Add(f.Relative); continue; }
                    read = true;
                    TreeJumpListFacts.EmitResult result = loader.Emit(bytes, BuildSource(f), store, f.Relative);
                    copies.Add(f.Name, f.Row, result);
                }
                catch (Exception ex)
                {
                    if (ex is IOException || ex is UnauthorizedAccessException) store.NormalizationIncomplete = true;
                    rejected.Add(f.Relative);
                }
                finally
                {
                    // A file that was admitted but not read gives its share of the case byte limit back.
                    if (admitted && !read) loader.Refund(f.Size);
                }
            }

            string folder = ArtifactNames.JumpListsFolder;
            if (untrusted.Count > 0)
                AddWarning(c, WarningPrefix + untrusted.Count + " Jump List files in " + folder + " without a trusted " +
                    ArtifactNames.JumpListFilesCsv + " row (not listed, listed more than once or not agreeing with the copy); they were not parsed and their " +
                    ArtifactNames.JumpListsCsv + " rows are used: " + untrusted.List());
            if (rejected.Count > 0)
                AddWarning(c, WarningPrefix + rejected.Count + " unreadable or changed Jump List files in " + folder +
                    " (their " + ArtifactNames.JumpListsCsv + " rows are used): " + rejected.List());
            if (refused.Count > 0)
                AddWarning(c, WarningPrefix + refused.Count + " Jump List files in " + folder +
                    " that could not be opened inside the evidence folder without following links (missing, redirected or changed after loading; their " +
                    ArtifactNames.JumpListsCsv + " rows are used): " + refused.List());
            if (beyondLimit > 0)
                AddWarning(c, WarningPrefix + beyondLimit + " Jump List files in " + folder + " beyond the " +
                    MaxFiles.ToString("N0", CultureInfo.InvariantCulture) + "-file limit (their " + ArtifactNames.JumpListsCsv + " rows are used).");
            loader.Report(c, SkipsWarningPrefix);
            return copies;
        }

        /// <summary>Deterministic selection of trusted copies: users take turns, at most <see cref="MaxFiles"/>.</summary>
        private static List<Candidate> Select(List<Candidate> candidates)
        {
            var turns = new List<KeyValuePair<int, Candidate>>();
            foreach (var user in candidates.GroupBy(f => f.Row.User, StringComparer.Ordinal))
            {
                int rank = 0;
                foreach (Candidate f in user.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.Name, StringComparer.Ordinal))
                    turns.Add(new KeyValuePair<int, Candidate>(rank++, f));
            }
            return turns
                .OrderBy(t => t.Key)
                .ThenBy(t => t.Value.Row.User, StringComparer.Ordinal)
                .ThenBy(t => t.Value.Name, StringComparer.OrdinalIgnoreCase)
                .ThenBy(t => t.Value.Name, StringComparer.Ordinal)
                .Select(t => t.Value)
                .Take(MaxFiles)
                .ToList();
        }

        /// <summary>User, original path, AppId and file time of a copy, all from its trusted row.</summary>
        private static TreeJumpListFacts.Source BuildSource(Candidate f)
        {
            return new TreeJumpListFacts.Source
            {
                Profile = f.Row.User,
                OriginalPath = f.Row.OriginalPath,
                AppId = StemOf(FileNameOf(f.Row.OriginalPath)),
                Automatic = f.Name.EndsWith(".automaticDestinations-ms", StringComparison.OrdinalIgnoreCase),
                Modified = f.Row.ModifiedUtc,
                TimeSource = f.Row.ModifiedUtc != DateTime.MinValue
                    ? ArtifactNames.JumpListFilesCsv + ", source file before the copy"
                    : "unknown (the collector could not read it, " + ArtifactNames.JumpListFilesCsv + ")",
                IdPrefix = IdPrefix,
                UnknownWhenNoFileTime = true
            };
        }

        internal static string StemOf(string name)
        {
            int dot = name.LastIndexOf('.');
            return dot > 0 ? name.Substring(0, dot) : name;
        }

        internal static string FileNameOf(string path)
        {
            string clean = path.Replace('/', '\\');
            int slash = clean.LastIndexOf('\\');
            return slash >= 0 ? clean.Substring(slash + 1) : clean;
        }

        private static void ReportManifest(CaseData c, LiveLnkManifest manifest)
        {
            if (manifest.DuplicateNames.Count > 0)
                AddWarning(c, ManifestWarningPrefix + manifest.DuplicateNames.Count + " copied names occur more than once in " +
                    ArtifactNames.JumpListFilesCsv + "; none of their rows were used: " +
                    string.Join(", ", manifest.DuplicateNames.OrderBy(x => x, StringComparer.Ordinal).Take(5)
                        .Select(x => ArtifactNames.JumpListsFolder + "/" + x).ToArray()));
            if (manifest.UntrustedRows > 0)
                AddWarning(c, ManifestWarningPrefix + manifest.UntrustedRows + " rows of " + ArtifactNames.JumpListFilesCsv +
                    " do not agree with their copies and were not used (" +
                    string.Join("; ", manifest.UntrustedReasons.Select(r => r.Key + ": " + r.Value).ToArray()) + ").");
            if (manifest.IgnoredRows > 0)
                AddWarning(c, ManifestWarningPrefix + manifest.IgnoredRows +
                    " rows naming no copied Jump List file in " + ArtifactNames.JumpListFilesCsv + " were ignored.");
        }

        internal static void AddWarning(CaseData c, string warning)
        {
            if (c == null || c.LoadWarnings == null) return;
            lock (c.LoadWarnings) c.LoadWarnings.Add(warning);
        }
    }

    /// <summary>
    /// The Jump List copies <see cref="LiveJumpListFacts.Load"/> parsed, and the rule for which jump_lists.csv rows they
    /// replace. A row is left out only when it names exactly one copy that was parsed completely and gave at least one
    /// fact, its user, type, file name and AppId agree with that copy's trusted manifest row, and its path (when it has
    /// one) is a target path of a fact from that copy. Any other row is used, so a copy can only remove rows it covers.
    /// </summary>
    internal sealed class LiveJumpListCopies
    {
        /// <summary>Entity types that hold a destination's target path in Jump List facts.</summary>
        private static readonly string[] PathEntities = { "Path", "DestListPath", "LocalBasePath", "IdListPath", "NetworkShare" };

        private sealed class Parsed
        {
            internal string Name, RawUser, FileName, AppId;
            internal bool Automatic, Complete;
            internal int FactCount;
            internal readonly HashSet<string> Paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }

        // Null value: two copies whose names differ only in case (never written by the collector); rows naming either stay.
        private readonly Dictionary<string, Parsed> copies = new Dictionary<string, Parsed>(StringComparer.OrdinalIgnoreCase);
        private readonly SortedDictionary<string, int> keptReasons = new SortedDictionary<string, int>(StringComparer.Ordinal);
        private readonly List<string> keptExamples = new List<string>();

        internal int Count { get { return copies.Count; } }

        internal void Add(string name, LiveLnkManifestRow row, TreeJumpListFacts.EmitResult result)
        {
            if (copies.ContainsKey(name)) { copies[name] = null; return; }
            string fileName = LiveJumpListFacts.FileNameOf(row.RawOriginalPath);
            var parsed = new Parsed
            {
                Name = name,
                RawUser = row.RawUser,
                FileName = fileName,
                AppId = LiveJumpListFacts.StemOf(fileName),
                Automatic = string.Equals(row.OriginalParent, "AutomaticDestinations", StringComparison.OrdinalIgnoreCase),
                Complete = result.Complete,
                FactCount = result.Facts.Count
            };
            foreach (Fact fact in result.Facts)
                foreach (var entity in fact.EntityRefs)
                    if (Array.IndexOf(PathEntities, entity.Type) >= 0 && !string.IsNullOrWhiteSpace(entity.Value))
                        parsed.Paths.Add(entity.Value.Trim());
            copies[name] = parsed;
        }

        /// <summary>Decision for one jump_lists.csv row that names a copy (see the class summary).</summary>
        internal CopyRowDecision Decide(JumpListCsvRow row)
        {
            Parsed copy;
            if (row == null || !copies.TryGetValue(row.CopyName, out copy) || copy == null ||
                !string.Equals(copy.Name, row.CopyName, StringComparison.Ordinal))
                return CopyRowDecision.Keep;
            string reason = null;
            string path = (row.Path ?? "").Trim();
            if (!copy.Complete) reason = "its copy was not parsed completely";
            else if (copy.FactCount == 0) reason = "its copy gave no facts";
            else if (!string.Equals(row.User, copy.RawUser, StringComparison.Ordinal) ||
                !string.Equals(row.Source, copy.Automatic ? "JumpList_Automatic" : "JumpList_Custom", StringComparison.Ordinal))
                reason = "its user or Jump List type does not match the copy";
            else if (row.FileName == null || !string.Equals(row.FileName, copy.FileName, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals((row.AppId ?? "").Trim(), copy.AppId.Trim(), StringComparison.OrdinalIgnoreCase))
                reason = "its file name or AppId does not match the copy";
            else if (path.Length > 0 && !copy.Paths.Contains(path))
                reason = "its path is not a target path of the copy's facts";
            if (reason == null) return CopyRowDecision.Replaced;
            int n;
            keptReasons.TryGetValue(reason, out n);
            keptReasons[reason] = n + 1;
            if (keptExamples.Count < 5) keptExamples.Add(ArtifactNames.JumpListsCsv + ":" + row.Line.ToString(CultureInfo.InvariantCulture));
            return CopyRowDecision.KeptForCoverage;
        }

        /// <summary>One warning with the rows the copies replaced and the rows naming a parsed copy that were kept.</summary>
        internal void ReportCsv(CaseData c, int replaced, int keptForCoverage)
        {
            if (replaced <= 0 && keptForCoverage <= 0) return;
            var text = new StringBuilder(LiveJumpListFacts.CsvWarningPrefix);
            text.Append(replaced).Append(" rows of ").Append(ArtifactNames.JumpListsCsv)
                .Append(" were not used as facts because the copies in ").Append(ArtifactNames.JumpListsFolder)
                .Append(" they were read from were parsed directly and gave the same destinations.");
            if (keptForCoverage > 0)
                text.Append(' ').Append(keptForCoverage).Append(" rows naming a parsed copy were kept as facts (")
                    .Append(string.Join("; ", keptReasons.Select(r => r.Key + ": " + r.Value).ToArray()))
                    .Append("). Examples: ").Append(string.Join(", ", keptExamples.ToArray())).Append('.');
            LiveJumpListFacts.AddWarning(c, text.ToString());
        }
    }
}
