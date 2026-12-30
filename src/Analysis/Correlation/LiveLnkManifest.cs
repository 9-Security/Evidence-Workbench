using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using IR_Collect.Utils;

namespace IR_Collect.Analysis.Correlation
{
    /// <summary>One row of lnk_files.csv. Only a <see cref="Trusted"/> row supplies user, original path and times.</summary>
    internal sealed class LiveLnkManifestRow
    {
        internal string CopiedName = "", User = "", OriginalPath = "", RawUser = "", RawOriginalPath = "";
        internal string Created = "", Modified = "", Accessed = "", Size = "", NameClippedTo = "";
        internal DateTime CreatedUtc = DateTime.MinValue, ModifiedUtc = DateTime.MinValue, AccessedUtc = DateTime.MinValue;
        internal string OriginalParent = "";
        internal bool Trusted;
        internal string Reason = "";
    }

    /// <summary>Which collector step wrote a manifest: the rows describe copied shortcuts or copied Jump List files.</summary>
    internal enum LiveManifestKind { Shortcuts, JumpLists }

    /// <summary>
    /// Bounded streaming reader and validator for the live collector's shortcut manifest (lnk_files.csv) and Jump List
    /// manifest (jump_list_files.csv), which share one format. The collection is
    /// attacker-controlled at analysis time, so a row is trusted only when it agrees with the copy it describes.
    /// </summary>
    internal sealed class LiveLnkManifest
    {
        internal const string Header = IR_Collect.Collectors.UserActivityCollector.LnkManifestHeader;
        private const int FieldCount = 8;
        internal const long MaxBytes = IR_Collect.Collectors.UserActivityCollector.MaxLnkManifestBytes;
        internal const int MaxRows = 20000;
        internal const int MaxRecordChars = IR_Collect.Collectors.UserActivityCollector.MaxLnkManifestRecordChars;
        private const int MaxText = 4096;
        private static readonly Regex DrivePath = new Regex(@"^[A-Za-z]:\\", RegexOptions.CultureInvariant);

        /// <summary>False when the file is too large, changed, unreadable or has an unexpected header: no row is used.</summary>
        internal bool Usable;
        internal string Problem = "";
        /// <summary>True when the manifest could not be read or no longer matches the evidence list (not a format rejection).</summary>
        internal bool Transient;
        internal readonly Dictionary<string, LiveLnkManifestRow> Rows = new Dictionary<string, LiveLnkManifestRow>(StringComparer.OrdinalIgnoreCase);
        internal readonly HashSet<string> DuplicateNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        internal int BadRecords, IgnoredRows, UntrustedRows;
        internal bool RowLimitReached;
        internal int OverlongRecords;
        internal readonly SortedDictionary<string, int> UntrustedReasons = new SortedDictionary<string, int>(StringComparer.Ordinal);

        /// <summary>True when the fields re-encode with CsvUtils.EscapeField to exactly the record's text.</summary>
        internal static bool IsCanonicalRecord(string record, string[] fields)
        {
            var encoded = new string[fields.Length];
            for (int i = 0; i < fields.Length; i++) encoded[i] = CsvUtils.EscapeField(fields[i]);
            return string.Equals(string.Join(",", encoded), record, StringComparison.Ordinal);
        }

        /// <param name="evidenceSha256">The manifest's SHA-256 in the evidence list; the bytes parsed must match it.</param>
        /// <param name="copySizes">Copied file name → length of each shortcut copy the evidence list accepted.</param>
        /// <param name="rootFinal">NT final path of the evidence folder; the manifest must resolve under it.</param>
        internal static LiveLnkManifest Read(string path, string rootFinal, long evidenceSize, string evidenceSha256, IDictionary<string, long> copySizes)
        {
            return Read(path, rootFinal, evidenceSize, evidenceSha256, copySizes, LiveManifestKind.Shortcuts);
        }

        /// <param name="kind">Shortcuts: original paths end in .lnk. JumpLists: original paths are Jump List files in
        /// their AutomaticDestinations or CustomDestinations folder.</param>
        internal static LiveLnkManifest Read(string path, string rootFinal, long evidenceSize, string evidenceSha256,
            IDictionary<string, long> copySizes, LiveManifestKind kind)
        {
            var manifest = new LiveLnkManifest();
            if (evidenceSize > MaxBytes)
            {
                manifest.Problem = "it is larger than " + (MaxBytes / 1048576) + " MiB";
                return manifest;
            }
            byte[] bytes;
            try
            {
                // Read once into a bounded buffer and parse exactly the bytes whose hash was checked.
                string problem;
                FileStream opened = LiveLnkFacts.OpenInsideEvidence(path, rootFinal, out problem);
                if (opened == null)
                {
                    manifest.Transient = true;
                    manifest.Problem = "it could not be opened inside the evidence folder without following links (" + problem + ")";
                    return manifest;
                }
                using (var stream = opened)
                {
                    bytes = new byte[evidenceSize + 1];
                    int count = 0, read;
                    while (count < bytes.Length && (read = stream.Read(bytes, count, bytes.Length - count)) > 0) count += read;
                    if (count != evidenceSize) bytes = null;
                    else Array.Resize(ref bytes, count);
                }
            }
            catch (Exception ex)
            {
                manifest.Transient = true;
                manifest.Problem = "it could not be read (" + ex.GetType().Name + ")";
                return manifest;
            }
            if (bytes == null || !HashMatches(bytes, evidenceSha256))
            {
                manifest.Transient = true;
                manifest.Problem = "it changed after the case was loaded";
                return manifest;
            }
            try
            {
                using (var reader = new StreamReader(new MemoryStream(bytes, false), new UTF8Encoding(false), true))
                    manifest.Parse(reader, copySizes, kind);
            }
            catch (Exception ex)
            {
                manifest.Usable = false;
                manifest.Rows.Clear();
                manifest.Problem = "it could not be parsed (" + ex.GetType().Name + ")";
            }
            return manifest;
        }

        private static bool HashMatches(byte[] bytes, string expected)
        {
            if (string.IsNullOrEmpty(expected)) return false;
            using (SHA256 sha = SHA256.Create())
                return string.Equals(BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", ""), expected, StringComparison.OrdinalIgnoreCase);
        }

        private void Parse(TextReader reader, IDictionary<string, long> copySizes, LiveManifestKind kind)
        {
            bool overlong;
            string header = ReadRecord(reader, out overlong);
            if (header == null || overlong || header != Header) { Problem = "its header is not the expected one"; return; }
            Usable = true;
            var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            int rows = 0;
            string line;
            while ((line = ReadRecord(reader, out overlong)) != null)
            {
                if (line.Length == 0 && !overlong) continue;
                if (++rows > MaxRows) { RowLimitReached = true; break; }
                if (overlong) { OverlongRecords++; continue; }
                string[] fields = CsvUtils.SplitLine(line);
                // The collector writes every field with CsvUtils.EscapeField: a record that does not re-encode to
                // exactly the same text (wrong field count, unmatched or stray quotes) is not one it wrote.
                if (fields.Length != FieldCount || !IsCanonicalRecord(line, fields)) { BadRecords++; continue; }
                string name = fields[0];
                long size;
                // Only plain names of copies that are in the evidence: traversal strings and other names are ignored.
                if (!copySizes.TryGetValue(name, out size) || name.IndexOfAny(new[] { '\\', '/', ':' }) >= 0) { IgnoredRows++; continue; }
                int seen;
                counts.TryGetValue(name, out seen);
                counts[name] = seen + 1;
                if (seen > 0) { DuplicateNames.Add(name); continue; }
                Rows[name] = new LiveLnkManifestRow
                {
                    CopiedName = name, RawUser = fields[1], RawOriginalPath = fields[2],
                    Created = fields[3], Modified = fields[4], Accessed = fields[5], Size = fields[6], NameClippedTo = fields[7]
                };
            }
            // A manifest cut short by the row or record limit, or with a malformed record, cannot be checked for
            // duplicate rows (the collector never writes such records): trust no row.
            if (RowLimitReached || OverlongRecords > 0 || BadRecords > 0)
            {
                Usable = false;
                Rows.Clear();
                DuplicateNames.Clear();
                Problem = RowLimitReached
                    ? "it has more than " + MaxRows.ToString("N0", CultureInfo.InvariantCulture) + " rows"
                    : OverlongRecords > 0
                        ? "it has " + OverlongRecords + " records longer than " + MaxRecordChars.ToString("N0", CultureInfo.InvariantCulture) + " characters"
                        : "it has " + BadRecords + " malformed records (not in the collector's format)";
                return;
            }
            foreach (string name in DuplicateNames) Rows.Remove(name);
            foreach (LiveLnkManifestRow row in Rows.Values)
            {
                Validate(row, copySizes[row.CopiedName], kind);
                if (!row.Trusted)
                {
                    UntrustedRows++;
                    int n;
                    UntrustedReasons.TryGetValue(row.Reason, out n);
                    UntrustedReasons[row.Reason] = n + 1;
                }
            }
        }

        private static void Validate(LiveLnkManifestRow row, long copySize, LiveManifestKind kind)
        {
            long size;
            if (!long.TryParse(row.Size, NumberStyles.None, CultureInfo.InvariantCulture, out size) || size != copySize)
            { row.Reason = "its size does not match the copy"; return; }
            string original = row.RawOriginalPath;
            if (!DrivePath.IsMatch(original) || original.Length > 32767) { row.Reason = "its original path is not an absolute drive path"; return; }
            string[] parts = original.Split('\\');
            string name = parts[parts.Length - 1], parent = parts.Length >= 3 ? parts[parts.Length - 2] : "";
            foreach (string part in parts)
                if (part == "." || part == "..") { row.Reason = "its original path is not an absolute drive path"; return; }
            if (kind == LiveManifestKind.JumpLists)
            {
                if (!IsJumpListOriginal(parent, name))
                { row.Reason = "its original path is not a Jump List file in its destinations folder"; return; }
            }
            else if (parent.Length == 0 || !name.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
            { row.Reason = "its original path is not a shortcut in a folder"; return; }
            if (!InClaimedProfile(parts, row.RawUser, kind))
            { row.Reason = "its original path is not in the claimed user's profile folder"; return; }
            int minKeep = IR_Collect.Collectors.UserActivityCollector.CopyNamePrefixLength(row.RawUser,
                kind == LiveManifestKind.JumpLists ? parent : null);
            int keep;
            if (row.NameClippedTo.Length != 0 &&
                int.TryParse(row.NameClippedTo, NumberStyles.None, CultureInfo.InvariantCulture, out keep) && keep < minKeep)
            { row.Reason = "its copied name was clipped into the user prefix"; return; }
            if (!IR_Collect.Collectors.UserActivityCollector.CopyNameMatches(row.CopiedName,
                IR_Collect.Collectors.UserActivityCollector.BuildCopyName(row.RawUser, parent, name), row.NameClippedTo, minKeep))
            { row.Reason = "its copied name does not match the user and original path"; return; }
            if (!ParseTime(row.Created, out row.CreatedUtc) || !ParseTime(row.Modified, out row.ModifiedUtc) ||
                !ParseTime(row.Accessed, out row.AccessedUtc))
            { row.Reason = "a time is not a UTC round-trip value"; return; }
            row.User = CleanText(row.RawUser);
            row.OriginalPath = CleanText(original);
            row.OriginalParent = parent;
            row.Trusted = true;
        }

        private static readonly string[] RecentTail = { "AppData", "Roaming", "Microsoft", "Windows", "Recent" };

        /// <summary>
        /// The collector names the user after the profile folder's leaf (UserProfileHelper: the last component of the
        /// ProfileList ProfileImagePath) and copies only from that profile's Recent folder (shortcuts and Jump Lists)
        /// or Desktop folder (shortcuts). So the claimed user must be the folder just above AppData\Roaming\Microsoft\
        /// Windows\Recent (or above Desktop for a shortcut) in the original path. Jump Lists must sit exactly in
        /// Recent\AutomaticDestinations or Recent\CustomDestinations; shortcuts may be in subfolders.
        /// </summary>
        internal static bool InClaimedProfile(string[] parts, string user, LiveManifestKind kind)
        {
            if (string.IsNullOrEmpty(user) || parts == null) return false;
            int n = parts.Length;
            if (kind == LiveManifestKind.JumpLists)
                return n >= 9 && IsProfileAt(parts, n - 8, user, RecentTail);
            // parts[0] is the drive; the profile leaf is at 1..n-3 and the file is last.
            for (int i = 1; i + 1 < n - 1; i++)
            {
                if (!string.Equals(parts[i], user, StringComparison.OrdinalIgnoreCase)) continue;
                if (IsProfileAt(parts, i, user, RecentTail) && i + RecentTail.Length < n - 1) return true;
                if (string.Equals(parts[i + 1], "Desktop", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private static bool IsProfileAt(string[] parts, int at, string user, string[] tail)
        {
            if (at < 1 || at + tail.Length >= parts.Length) return false;
            if (!string.Equals(parts[at], user, StringComparison.OrdinalIgnoreCase)) return false;
            for (int i = 0; i < tail.Length; i++)
                if (!string.Equals(parts[at + 1 + i], tail[i], StringComparison.OrdinalIgnoreCase)) return false;
            return true;
        }

        /// <summary>An AutomaticDestinations file in AutomaticDestinations, or a CustomDestinations file in CustomDestinations.</summary>
        internal static bool IsJumpListOriginal(string parent, string name)
        {
            return (string.Equals(parent, "AutomaticDestinations", StringComparison.OrdinalIgnoreCase) &&
                    name.EndsWith(".automaticDestinations-ms", StringComparison.OrdinalIgnoreCase) && name.Length > 25) ||
                (string.Equals(parent, "CustomDestinations", StringComparison.OrdinalIgnoreCase) &&
                    name.EndsWith(".customDestinations-ms", StringComparison.OrdinalIgnoreCase) && name.Length > 22);
        }

        /// <summary>Empty is allowed (the collector could not read that time); otherwise exact "o" format in UTC.</summary>
        private static bool ParseTime(string value, out DateTime utc)
        {
            utc = DateTime.MinValue;
            if (value.Length == 0) return true;
            DateTime parsed;
            if (!DateTime.TryParseExact(value, "o", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out parsed) ||
                parsed.Kind != DateTimeKind.Utc)
                return false;
            utc = parsed;
            return true;
        }

        private static string CleanText(string value)
        {
            string clean = UntrustedText.SanitizeUtf8String(value ?? "");
            if (clean.Length <= MaxText) return clean;
            return clean.Substring(0, char.IsHighSurrogate(clean[MaxText - 1]) ? MaxText - 1 : MaxText);
        }

        /// <summary>Reads one line of at most <see cref="MaxRecordChars"/> characters; a longer line is skipped to its end.</summary>
        private static string ReadRecord(TextReader reader, out bool overlong)
        {
            overlong = false;
            var sb = new StringBuilder();
            int c;
            bool any = false;
            while ((c = reader.Read()) >= 0)
            {
                any = true;
                if (c == '\n') break;
                if (c == '\r') { if (reader.Peek() == '\n') reader.Read(); break; }
                if (sb.Length < MaxRecordChars) sb.Append((char)c);
                else overlong = true;
            }
            return any ? sb.ToString() : null;
        }
    }
}
