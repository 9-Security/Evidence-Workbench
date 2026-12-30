using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using IR_Collect.Collectors;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Analysis.Correlation
{
    /// <summary>
    /// Shortcut facts for collections made by this tool: the live collector copies .lnk files from the profiles'
    /// Recent and Desktop folders into LnkFiles\ and records each copy in lnk_files.csv. The facts use the same
    /// entity layout as the folder/ZIP ("tree") shortcut facts, so Guided Hunt rules such as GH-USB-001 read both.
    /// Only files the case's evidence list accepted are read, and their bytes must still match that list.
    /// </summary>
    internal static class LiveLnkFacts
    {
        internal const string WarningPrefix = "Live LNK load skipped ";
        internal const string ManifestWarningPrefix = "Live LNK manifest: ";
        internal const string SelectionNormalizer = "LiveLnkSelection";
        internal const int MaxFiles = 5000;
        private const int MaxFileBytes = 1048576;

        private sealed class Candidate
        {
            internal string Name, Relative, FullPath, Sha256;
            internal long Size;
            internal LiveLnkManifestRow Row;
            internal int Group;
            internal string User = "";
            internal DateTime ReadModifiedUtc = DateTime.MinValue;
            internal bool Opened;
        }

        private sealed class CaseFiles
        {
            internal readonly List<Candidate> Candidates = new List<Candidate>();
            internal EvidenceFile Manifest;
            internal string ManifestPath;
            internal string RootPath;
        }

        /// <summary>True for a collection made by this tool: not a folder/ZIP tree and not a Unix collection.</summary>
        private static bool Applies(CaseData c)
        {
            return c != null && c.WindowsTree == null && (c.UacEvidence == null || !c.UacEvidence.IsUac) && c.EvidenceFiles != null;
        }

        private static string EvidenceRoot(CaseData c)
        {
            return !string.IsNullOrEmpty(c.EvidencePath) ? c.EvidencePath : c.ExtractPath;
        }

        /// <summary>LnkFiles/*.lnk entries and lnk_files.csv from the evidence list (regular files under the case root).</summary>
        private static CaseFiles FindFiles(CaseData c)
        {
            var files = new CaseFiles();
            if (!Applies(c)) return files;
            string root = EvidenceRoot(c);
            if (string.IsNullOrEmpty(root)) return files;
            string rootKey;
            try { rootKey = Path.GetFullPath(root).TrimEnd('\\', '/') + "\\"; }
            catch (Exception) { return files; }
            files.RootPath = rootKey.TrimEnd('\\');
            string prefix = ArtifactNames.LnkFilesFolder + "/";
            foreach (EvidenceFile e in c.EvidenceFiles)
            {
                if (e == null || string.IsNullOrEmpty(e.RelPath)) continue;
                string rel = e.RelPath.Replace('\\', '/');
                if (string.Equals(rel, ArtifactNames.LnkFilesCsv, StringComparison.OrdinalIgnoreCase))
                {
                    string full = Under(rootKey, rel);
                    if (full != null) { files.Manifest = e; files.ManifestPath = full; }
                    continue;
                }
                if (!rel.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
                string name = rel.Substring(prefix.Length);
                if (name.Length == 0 || name.IndexOfAny(new[] { '/', ':' }) >= 0 || !name.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)) continue;
                string path = Under(rootKey, rel);
                if (path == null) continue;
                files.Candidates.Add(new Candidate
                {
                    Name = name, Relative = prefix + name, FullPath = path, Size = e.SizeBytes, Sha256 = e.Sha256 ?? ""
                });
            }
            return files;
        }

        /// <summary>Full path of an evidence-list relative path under the case root; null for "." / ".." parts or an escape.</summary>
        internal static string Under(string rootKey, string rel)
        {
            if (rel.Split('/').Any(p => p == ".." || p == ".")) return null;
            try
            {
                string full = Path.GetFullPath(Path.Combine(rootKey, rel.Replace('/', '\\')));
                return full.StartsWith(rootKey, StringComparison.OrdinalIgnoreCase) ? full : null;
            }
            catch (Exception) { return null; }
        }

        /// <summary>
        /// Cache identity of the live shortcut inputs, from the evidence list's sizes and hashes (no file is read):
        /// every candidate (also those beyond the cap) and the manifest, with oversize ones marked. Null when the case has none.
        /// </summary>
        internal static string SelectionFingerprint(CaseData c, out int candidateCount)
        {
            CaseFiles files = FindFiles(c);
            candidateCount = files.Candidates.Count;
            if (files.Candidates.Count == 0 && files.Manifest == null) return null;
            var lines = new List<string>();
            string rootFinal = null;
            lines.Add("candidates=" + files.Candidates.Count.ToString(CultureInfo.InvariantCulture) + ";cap=" + MaxFiles.ToString(CultureInfo.InvariantCulture));
            foreach (Candidate f in files.Candidates.OrderBy(x => x.Relative, StringComparer.Ordinal))
                lines.Add(f.Relative + "|" + f.Size.ToString(CultureInfo.InvariantCulture) + "|" + f.Sha256 + (f.Size > MaxFileBytes ? "|OVERSIZED" : "") +
                    // Without a manifest the fact time is the copy's modified time, so that time is part of the identity.
                    (files.Manifest == null ? "|mtime=" + GuardedModifiedText(f, ref rootFinal, files.RootPath) : ""));
            if (files.Manifest != null)
                lines.Add(ArtifactNames.LnkFilesCsv + "|" + files.Manifest.SizeBytes.ToString(CultureInfo.InvariantCulture) + "|" + (files.Manifest.Sha256 ?? "") +
                    (files.Manifest.SizeBytes > LiveLnkManifest.MaxBytes ? "|OVERSIZED" : ""));
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(string.Join("\n", lines.ToArray())));
                return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
            }
        }

        internal static void Load(CaseData c, FactStore store)
        {
            if (!Applies(c) || store == null) return;
            CaseFiles files = FindFiles(c);
            if (files.Candidates.Count == 0 && files.Manifest == null) return;

            string rootFinal = FolderFinalPath(files.RootPath);
            // A root that cannot be opened without following links refuses every read below; mark the build incomplete
            // here too, so a case whose files are all skipped before opening is not cached as complete.
            if (rootFinal == null) store.NormalizationIncomplete = true;
            LiveLnkManifest manifest = null;
            if (files.Manifest != null)
            {
                var sizes = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
                foreach (Candidate f in files.Candidates) sizes[f.Name] = f.Size;
                manifest = LiveLnkManifest.Read(files.ManifestPath, rootFinal, files.Manifest.SizeBytes, files.Manifest.Sha256, sizes);
                // A manifest that cannot be read or no longer matches the evidence list must not be cached as complete.
                if (manifest.Transient) store.NormalizationIncomplete = true;
                ReportManifest(c, manifest);
            }
            List<Candidate> selected = Select(files.Candidates, manifest);
            int beyondLimit = files.Candidates.Count - selected.Count;

            long textBudget = 64L * 1024 * 1024;
            int rejected = 0, budgetSkipped = 0, duplicates = 0, unlisted = 0, refused = 0;
            var rejectedNames = new List<string>();
            var refusedNames = new List<string>();
            var duplicateNames = new List<string>();
            var unlistedNames = new List<string>();
            var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Candidate f in selected)
            {
                try
                {
                    bool trusted = f.Row != null && f.Row.Trusted;
                    if (!trusted && seenHashes.Contains(f.Sha256)) { Note(ref duplicates, duplicateNames, f.Relative); continue; }
                    if (textBudget <= 0) { budgetSkipped++; Note(ref rejected, rejectedNames, f.Relative); continue; }
                    bool transient, wasRefused;
                    byte[] bytes = ReadVerified(f, rootFinal, out transient, out wasRefused);
                    if (transient) store.NormalizationIncomplete = true;
                    if (wasRefused) { Note(ref refused, refusedNames, f.Relative); continue; }
                    if (bytes == null) { Note(ref rejected, rejectedNames, f.Relative); continue; }
                    var fields = TreeLnkParser.Parse(bytes).Fields;
                    if (fields.Count == 0) { Note(ref rejected, rejectedNames, f.Relative); continue; }
                    long cost = fields.Sum(x => 2L * (x.Key.Length + x.Value.Length)) +
                        (trusted ? 2L * (f.Row.User.Length + f.Row.OriginalPath.Length) : 0);
                    if (cost > textBudget) { budgetSkipped++; Note(ref rejected, rejectedNames, f.Relative); continue; }
                    textBudget -= cost;
                    if (manifest != null && manifest.Usable && f.Row == null && !manifest.DuplicateNames.Contains(f.Name))
                        Note(ref unlisted, unlistedNames, f.Relative);
                    store.Facts.Add(BuildFact(store, f, manifest, fields));
                    // Registered only after the fact exists, so a failed copy does not hide an identical good one.
                    seenHashes.Add(f.Sha256);
                }
                catch (Exception ex)
                {
                    // Read errors are transient; a parser exception on malformed bytes is a permanent rejection.
                    if (ex is IOException || ex is UnauthorizedAccessException) store.NormalizationIncomplete = true;
                    Note(ref rejected, rejectedNames, f.Relative);
                }
            }

            // Without a manifest the cache fingerprint holds each copy's guarded modified time. A copy that was not
            // opened here (duplicate, beyond the cap, oversize or over the text budget) is probed the same way, so a
            // refused fingerprint read never ends in a build cached as complete.
            if (files.Manifest == null && !store.NormalizationIncomplete)
            {
                string probeRoot = rootFinal ?? "";
                foreach (Candidate f in files.Candidates)
                {
                    if (f.Opened) continue;
                    if (GuardedModifiedText(f, ref probeRoot, files.RootPath) == "refused")
                    {
                        store.NormalizationIncomplete = true;
                        AddWarning(c, WarningPrefix + "parsing " + f.Relative + " (a duplicate, beyond the cap or over a size limit), and it " +
                            "could not be opened inside the evidence folder without following links, so this build is not cached as complete.");
                        break;
                    }
                }
            }

            if (rejected > 0)
                AddWarning(c, WarningPrefix + rejected + " malformed, oversize, unreadable, changed or text-budget-limited shortcuts in " +
                    ArtifactNames.LnkFilesFolder + " (text budget: " + budgetSkipped + "): " + string.Join(", ", rejectedNames.ToArray()));
            if (refused > 0)
                AddWarning(c, WarningPrefix + refused + " shortcuts in " + ArtifactNames.LnkFilesFolder +
                    " that could not be opened inside the evidence folder without following links (missing, redirected or changed after loading): " +
                    string.Join(", ", refusedNames.ToArray()));
            if (duplicates > 0)
                AddWarning(c, WarningPrefix + duplicates + " shortcuts in " + ArtifactNames.LnkFilesFolder +
                    " with the same bytes as a shortcut already parsed (for example copies of the collection's own output): " +
                    string.Join(", ", duplicateNames.ToArray()));
            if (beyondLimit > 0)
                AddWarning(c, WarningPrefix + beyondLimit + " shortcuts in " + ArtifactNames.LnkFilesFolder + " beyond the " +
                    MaxFiles.ToString("N0", CultureInfo.InvariantCulture) + "-file limit.");
            if (unlisted > 0)
                AddWarning(c, ManifestWarningPrefix + unlisted + " shortcuts in " + ArtifactNames.LnkFilesFolder + " are not listed in " +
                    ArtifactNames.LnkFilesCsv + " (mixed collection runs or tampering); their user and times are unknown: " +
                    string.Join(", ", unlistedNames.ToArray()));
        }

        /// <summary>
        /// Deterministic selection: trusted manifest rows from Recent folders first, then other trusted rows, then
        /// unlisted copies, then copies of an older collector's own output; users take turns within each group.
        /// </summary>
        private static List<Candidate> Select(List<Candidate> candidates, LiveLnkManifest manifest)
        {
            foreach (Candidate f in candidates)
            {
                LiveLnkManifestRow row = null;
                if (manifest != null && manifest.Usable) manifest.Rows.TryGetValue(f.Name, out row);
                f.Row = row;
                bool trusted = row != null && row.Trusted;
                f.User = trusted ? row.User : "";
                if (trusted) f.Group = string.Equals(row.OriginalParent, "Recent", StringComparison.OrdinalIgnoreCase) ? 0 : 1;
                else f.Group = IsSelfCopy(f.Name) ? 3 : 2;
            }
            var ordered = new List<Candidate>();
            foreach (var group in candidates.GroupBy(f => f.Group).OrderBy(g => g.Key))
            {
                var turns = new List<KeyValuePair<int, Candidate>>();
                foreach (var user in group.GroupBy(f => f.User, StringComparer.Ordinal))
                {
                    int rank = 0;
                    foreach (Candidate f in user.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.Name, StringComparer.Ordinal))
                        turns.Add(new KeyValuePair<int, Candidate>(rank++, f));
                }
                ordered.AddRange(turns
                    .OrderBy(t => t.Key)
                    .ThenBy(t => t.Value.User, StringComparer.Ordinal)
                    .ThenBy(t => t.Value.Name, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(t => t.Value.Name, StringComparer.Ordinal)
                    .Select(t => t.Value));
            }
            return ordered.Take(MaxFiles).ToList();
        }

        private static bool IsSelfCopy(string name)
        {
            return name.StartsWith("LnkFiles_", StringComparison.OrdinalIgnoreCase) ||
                name.IndexOf("_LnkFiles_", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static Fact BuildFact(FactStore store, Candidate f, LiveLnkManifest manifest, Dictionary<string, string> fields)
        {
            bool trusted = f.Row != null && f.Row.Trusted;
            DateTime created = DateTime.MinValue, modified = DateTime.MinValue, accessed = DateTime.MinValue;
            string timeNote;
            if (trusted)
            {
                created = f.Row.CreatedUtc; modified = f.Row.ModifiedUtc; accessed = f.Row.AccessedUtc;
                timeNote = ArtifactNames.LnkFilesCsv + " (source file before the copy)";
                if (created == DateTime.MinValue || modified == DateTime.MinValue || accessed == DateTime.MinValue)
                    timeNote += "; times the collector could not read are unknown";
            }
            else if (manifest == null)
            {
                // Collections made before the manifest: the copy keeps only the modified time.
                modified = f.ReadModifiedUtc;
                timeNote = "copied file; the copy keeps only the modified time, so creation and access times are left out" +
                    "; a ZIP keeps that time as local time to 2 seconds, so it can be off by the time zone difference between hosts";
            }
            else
            {
                timeNote = "unknown; " + (!manifest.Usable ? ArtifactNames.LnkFilesCsv + " was not used: " + manifest.Problem
                    : manifest.DuplicateNames.Contains(f.Name) ? ArtifactNames.LnkFilesCsv + " lists this copy more than once"
                    : f.Row == null ? "not listed in " + ArtifactNames.LnkFilesCsv + " (mixed collection runs or tampering)"
                    : ArtifactNames.LnkFilesCsv + " row not used: " + f.Row.Reason);
            }
            bool hasTime = FactTimeMetadata.HasUsableTime(modified);

            string source = trusted && f.Row.OriginalPath.Length > 0 ? f.Row.OriginalPath : f.Relative;
            string lnkName = trusted ? FileNameOf(f.Row.OriginalPath) : f.Name;
            var fact = new Fact("LiveLnk_" + store.Facts.Count, hasTime ? modified : DateTime.MinValue, "RecentFiles", "Access");
            fact.SourceFile = source; fact.RawRef = source; fact.ParseLevel = "Structured";
            FactTimeMetadata.Apply(fact, hasTime ? FactTimeMetadata.MetadataTimeKind : FactTimeMetadata.UnknownTimeKind,
                hasTime ? FactTimeMetadata.UnknownConfidence : FactTimeMetadata.LowConfidence);
            fact.CollectionStep = "Recent Files";
            fact.ParserNote = "Shortcut metadata does not prove target execution or access. LNK times: " + timeNote;
            fact.AddEntity("User", trusted ? f.Row.User : "");
            fact.AddEntity("LnkFileName", lnkName);
            fact.AddEntity("LnkCreated", Iso(created)); fact.AddEntity("LnkModified", Iso(modified)); fact.AddEntity("LnkAccessed", Iso(accessed));
            if (fields.ContainsKey("ParserNote")) fact.ParserNote += "; " + fields["ParserNote"];
            foreach (var field in fields) if (field.Key != "ParserNote") fact.AddEntity(field.Key, field.Value);
            return fact;
        }

        private static void ReportManifest(CaseData c, LiveLnkManifest manifest)
        {
            if (!manifest.Usable)
            {
                AddWarning(c, ManifestWarningPrefix + ArtifactNames.LnkFilesCsv + " was not used because " + manifest.Problem + "; shortcut users and times are unknown.");
                return;
            }
            if (manifest.DuplicateNames.Count > 0)
                AddWarning(c, ManifestWarningPrefix + manifest.DuplicateNames.Count + " copied names occur more than once in " +
                    ArtifactNames.LnkFilesCsv + "; none of their rows were used: " +
                    string.Join(", ", manifest.DuplicateNames.OrderBy(x => x, StringComparer.Ordinal).Take(5).Select(x => ArtifactNames.LnkFilesFolder + "/" + x).ToArray()));
            if (manifest.UntrustedRows > 0)
                AddWarning(c, ManifestWarningPrefix + manifest.UntrustedRows + " rows of " + ArtifactNames.LnkFilesCsv +
                    " do not agree with their copies and were not used (" +
                    string.Join("; ", manifest.UntrustedReasons.Select(r => r.Key + ": " + r.Value).ToArray()) + ").");
            if (manifest.IgnoredRows > 0)
                AddWarning(c, ManifestWarningPrefix + manifest.IgnoredRows +
                    " rows naming no copied shortcut in " + ArtifactNames.LnkFilesCsv + " were ignored.");
        }

        /// <summary>
        /// Modified time of a copy in a collection without lnk_files.csv, read through the same guarded handle as its
        /// bytes (no access outside the evidence folder). "refused" when the open is refused; the build that follows
        /// refuses the same file and is marked incomplete, so such a fingerprint is never cached as complete.
        /// </summary>
        private static string GuardedModifiedText(Candidate f, ref string rootFinal, string rootPath)
        {
            if (rootFinal == null) rootFinal = FolderFinalPath(rootPath) ?? "";
            string problem;
            FileStream stream = OpenInsideEvidence(f.FullPath, rootFinal, out problem);
            if (stream == null) return "refused";
            using (stream)
                return HandleModifiedUtc(stream.SafeFileHandle).Ticks.ToString(CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// Reads a copy whose length and SHA-256 still match the evidence list; null otherwise. The file is opened
        /// without following reparse points anywhere on its path and must resolve under the evidence folder
        /// (<paramref name="refused"/> otherwise). <paramref name="transient"/> is set for refused opens, read errors and
        /// integrity mismatches (not for a size the evidence list already rejects).
        /// </summary>
        private static byte[] ReadVerified(Candidate f, string rootFinal, out bool transient, out bool refused)
        {
            bool opened;
            DateTime modified;
            byte[] bytes = ReadVerifiedFile(f.FullPath, f.Size, f.Sha256, MaxFileBytes, rootFinal, out transient, out refused, out opened, out modified);
            if (opened) { f.Opened = true; f.ReadModifiedUtc = modified; }
            return bytes;
        }

        /// <summary>
        /// Reads an evidence file of at most <paramref name="maxBytes"/> whose length and SHA-256 still match the
        /// evidence list (<paramref name="size"/>, <paramref name="sha256"/>); null otherwise. Opened without following
        /// reparse points and only under the evidence folder (<paramref name="refused"/> otherwise); see
        /// <see cref="ReadVerified"/> for <paramref name="transient"/>. <paramref name="modifiedUtc"/> is the handle's
        /// last-write time when <paramref name="opened"/>.
        /// </summary>
        internal static byte[] ReadVerifiedFile(string fullPath, long size, string sha256, long maxBytes, string rootFinal,
            out bool transient, out bool refused, out bool opened, out DateTime modifiedUtc)
        {
            transient = false;
            refused = false;
            opened = false;
            modifiedUtc = DateTime.MinValue;
            if (size < 0 || size > maxBytes) return null;
            transient = true;
            string problem;
            FileStream stream = OpenInsideEvidence(fullPath, rootFinal, out problem);
            if (stream == null) { refused = true; return null; }
            opened = true;
            try
            {
                using (stream)
                {
                    modifiedUtc = HandleModifiedUtc(stream.SafeFileHandle);
                    var bytes = new byte[size + 1];
                    int count = 0, read;
                    while (count < bytes.Length && (read = stream.Read(bytes, count, bytes.Length - count)) > 0) count += read;
                    if (count != size) return null;
                    Array.Resize(ref bytes, count);
                    using (SHA256 sha = SHA256.Create())
                    {
                        string hash = BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "");
                        if (!string.Equals(hash, sha256 ?? "", StringComparison.OrdinalIgnoreCase)) return null;
                    }
                    transient = false;
                    return bytes;
                }
            }
            catch (Exception) { return null; }
        }

        /// <summary>
        /// Opens an evidence file for reading without following reparse points on any part of its path
        /// (<see cref="SystemCollector.OpenModuleFile"/> with refuseLinks) and accepts the handle only when its final
        /// path lies under <paramref name="rootFinal"/>. Null with a short reason otherwise; the reason never holds a path.
        /// </summary>
        internal static FileStream OpenInsideEvidence(string fullPath, string rootFinal, out string problem)
        {
            problem = null;
            if (string.IsNullOrEmpty(rootFinal)) { problem = "evidence folder unavailable"; return null; }
            SafeFileHandle handle = null;
            try
            {
                string status;
                handle = SystemCollector.OpenModuleFile(fullPath, out status, true);
                if (handle == null) { problem = string.IsNullOrEmpty(status) ? "Unreadable" : status; return null; }
                string final = HandleFinalPath(handle);
                if (final == null || !final.StartsWith(rootFinal + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    problem = "outside the evidence folder";
                    return null;
                }
                var stream = new FileStream(handle, FileAccess.Read);
                handle = null;
                return stream;
            }
            catch (Exception ex)
            {
                problem = ex.GetType().Name;
                return null;
            }
            finally
            {
                if (handle != null) handle.Dispose();
            }
        }

        /// <summary>NT final path of the evidence folder; null when it cannot be opened.</summary>
        internal static string FolderFinalPath(string folder)
        {
            if (string.IsNullOrEmpty(folder)) return null;
            try
            {
                // FILE_READ_ATTRIBUTES, all sharing, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT:
                // a root that became a reparse point (or is no longer a folder) is refused, never followed.
                using (SafeFileHandle handle = CreateFileNative(folder, 0x80, 7, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero))
                {
                    if (handle.IsInvalid) return null;
                    FolderInfo info;
                    if (!GetFileInformationByHandle(handle, out info) || (info.Attributes & 0x400) != 0 || (info.Attributes & 0x10) == 0) return null;
                    return HandleFinalPath(handle);
                }
            }
            catch (Exception) { return null; }
        }

        private static string HandleFinalPath(SafeFileHandle handle)
        {
            var buffer = new StringBuilder(32768);
            uint length = IR_Collect.MFT.NativeMethods.GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, 2);
            return length > 0 && length < buffer.Capacity ? buffer.ToString() : null;
        }

        private static DateTime HandleModifiedUtc(SafeFileHandle handle)
        {
            long created, accessed, written;
            if (!GetFileTime(handle, out created, out accessed, out written) || written <= 0) return DateTime.MinValue;
            try { return DateTime.FromFileTimeUtc(written); }
            catch (ArgumentOutOfRangeException) { return DateTime.MinValue; }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FolderInfo
        {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FolderInfo info);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileTime(SafeFileHandle handle, out long creation, out long access, out long write);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateFileW")]
        private static extern SafeFileHandle CreateFileNative(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

        private static string Iso(DateTime utc)
        {
            return utc == DateTime.MinValue ? "" : utc.ToString("o");
        }

        private static string FileNameOf(string path)
        {
            string clean = path.Replace('/', '\\');
            int slash = clean.LastIndexOf('\\');
            return slash >= 0 ? clean.Substring(slash + 1) : clean;
        }

        private static void Note(ref int count, List<string> names, string name)
        {
            count++;
            if (names.Count < 5) names.Add(name);
        }

        private static void AddWarning(CaseData c, string warning)
        {
            if (c == null || c.LoadWarnings == null) return;
            lock (c.LoadWarnings) c.LoadWarnings.Add(warning);
        }
    }
}
