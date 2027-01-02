#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Runtime.InteropServices;
using IR_Collect.Analysis;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private const string ZipCjkFolder = "\u4E2D\u6587\u8CC7\u6599\u593E";
        private const string ZipCjkFile = ZipCjkFolder + "/\u6A94\u6848.txt";

        // Entry names in the order the writer must produce them (ordinal per folder, depth first).
        private static readonly string[] ZipTreeOrder =
            { "A/B/deep.bin", "A/a.txt", "Empty/", "old.txt", "root.txt", ZipCjkFile };

        private static readonly DateTime ZipTreeTime = new DateTime(2020, 5, 6, 7, 8, 10, DateTimeKind.Local);

        // A collection-like tree: nested folders, an empty folder, a CJK name, files at the root, a pre-1980 time.
        private static Dictionary<string, byte[]> BuildZipTree(string source)
        {
            var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            var random = new Random(7);
            byte[] deep = new byte[70000];
            random.NextBytes(deep);
            files["A/B/deep.bin"] = deep;
            files["A/a.txt"] = Encoding.UTF8.GetBytes("a");
            files["old.txt"] = Encoding.UTF8.GetBytes("old");
            files["root.txt"] = Encoding.UTF8.GetBytes("root");
            files[ZipCjkFile] = Encoding.UTF8.GetBytes("\u4E2D\u6587\u5167\u5BB9");
            foreach (var pair in files)
            {
                string path = Path.Combine(source, pair.Key.Replace('/', '\\'));
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                File.WriteAllBytes(path, pair.Value);
                File.SetLastWriteTime(path, ZipTreeTime);
            }
            File.SetLastWriteTime(Path.Combine(source, "old.txt"), new DateTime(1975, 1, 2, 3, 4, 6, DateTimeKind.Local));
            Directory.CreateDirectory(Path.Combine(source, "Empty"));
            return files;
        }

        // Raw names: '/' only, folders end with '/', the exact order, equal bytes, file times as CreateEntryFromFile sets them.
        private static string CheckZipEntries(string zipPath, Dictionary<string, byte[]> files)
        {
            using (ZipArchive archive = ZipFile.OpenRead(zipPath))
            {
                string[] names = archive.Entries.Select(e => e.FullName).ToArray();
                if (names.Any(n => n.IndexOf('\\') >= 0)) return "backslash in " + string.Join(" | ", names);
                if (!names.SequenceEqual(ZipTreeOrder)) return "names/order: " + string.Join(" | ", names);
                foreach (ZipArchiveEntry entry in archive.Entries)
                {
                    if (entry.FullName.EndsWith("/", StringComparison.Ordinal)) { if (entry.Length != 0) return "folder has data"; continue; }
                    using (var data = new MemoryStream())
                    {
                        using (Stream input = entry.Open()) input.CopyTo(data);
                        if (!data.ToArray().SequenceEqual(files[entry.FullName])) return "bytes differ: " + entry.FullName;
                    }
                    DateTime expected = entry.FullName == "old.txt" ? new DateTime(1980, 1, 1) : ZipTreeTime;
                    if (entry.LastWriteTime.DateTime != expected) return "time " + entry.FullName + " " + entry.LastWriteTime;
                }
            }
            return ZipUtf8FlagProblem(zipPath);
        }

        // Central directory records: general purpose bit 11 (UTF-8 name) set exactly for the non-ASCII name.
        private static string ZipUtf8FlagProblem(string zipPath)
        {
            byte[] raw = File.ReadAllBytes(zipPath);
            int end = raw.Length - 22; // the writer adds no archive comment
            if (end < 0 || BitConverter.ToUInt32(raw, end) != 0x06054b50) return "no end of central directory record";
            int count = BitConverter.ToUInt16(raw, end + 10);
            int at = (int)BitConverter.ToUInt32(raw, end + 16);
            for (int i = 0; i < count; i++)
            {
                if (BitConverter.ToUInt32(raw, at) != 0x02014b50) return "bad central directory record " + i;
                bool utf8 = (BitConverter.ToUInt16(raw, at + 8) & 0x0800) != 0;
                int nameLength = BitConverter.ToUInt16(raw, at + 28);
                string name = Encoding.UTF8.GetString(raw, at + 46, nameLength);
                if (utf8 != (name == ZipCjkFile)) return "UTF-8 flag " + utf8 + " on " + name;
                at += 46 + nameLength + BitConverter.ToUInt16(raw, at + 30) + BitConverter.ToUInt16(raw, at + 32);
            }
            return count == ZipTreeOrder.Length ? null : "central directory records: " + count;
        }

        // Relative path ('/', folders end with '/') -> bytes (null for folders); the intake's own entry index is left out.
        private static SortedDictionary<string, byte[]> TreeSnapshot(string root)
        {
            var tree = new SortedDictionary<string, byte[]>(StringComparer.Ordinal);
            string prefix = Path.GetFullPath(root).TrimEnd('\\') + "\\";
            foreach (string path in Directory.GetFileSystemEntries(root, "*", SearchOption.AllDirectories))
            {
                string relative = path.Substring(prefix.Length).Replace('\\', '/');
                if (relative == ArtifactNames.UacArchiveEntriesCsv) continue;
                if (Directory.Exists(path)) tree[relative + "/"] = null;
                else tree[relative] = File.ReadAllBytes(path);
            }
            return tree;
        }

        private static SortedDictionary<string, byte[]> ExpectedTree(Dictionary<string, byte[]> files, params string[] folders)
        {
            var tree = new SortedDictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (string folder in folders) tree[folder] = null;
            foreach (var pair in files)
            {
                tree[pair.Key] = pair.Value;
                for (int at = pair.Key.IndexOf('/'); at > 0; at = pair.Key.IndexOf('/', at + 1)) tree[pair.Key.Substring(0, at + 1)] = null;
            }
            return tree;
        }

        private static string TreeDifference(SortedDictionary<string, byte[]> expected, SortedDictionary<string, byte[]> actual)
        {
            if (!expected.Keys.SequenceEqual(actual.Keys)) return "tree: " + string.Join(" | ", actual.Keys.ToArray());
            foreach (var pair in expected)
                if (pair.Value != null && !pair.Value.SequenceEqual(actual[pair.Key])) return "bytes " + pair.Key;
            return null;
        }

        // The whole extracted tree and every file's bytes must match, through both ZIP readers of the engine.
        private static string CheckBothExtractors(string zip, string work, Dictionary<string, byte[]> files)
        {
            SortedDictionary<string, byte[]> expected = ExpectedTree(files, "Empty/");
            string intake = Path.Combine(work, "intake");
            ArchiveIntake.ExtractSafely(zip, intake);
            string problem = TreeDifference(expected, TreeSnapshot(intake));
            if (problem != null) return "ExtractSafely " + problem;
            string legacy = Path.Combine(work, "legacy");
            CaseManager.ExtractZipSafely(zip, legacy);
            problem = TreeDifference(expected, TreeSnapshot(legacy));
            return problem == null ? null : "ExtractZipSafely " + problem;
        }

        private static bool CollectionZip_forward_slash_names(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectZipSep_");
            try
            {
                string source = Directory.CreateDirectory(Path.Combine(work, "IR_Output_CASE-SEP")).FullName;
                Dictionary<string, byte[]> files = BuildZipTree(source);
                Collector.PackResult pack = Collector.PackDir(source, Path.Combine(work, "CASE-SEP.zip"));
                string problem = CheckZipEntries(pack.ZipPath, files);
                if (problem == null && pack.Skipped.Count != 0) problem = "skipped items reported";
                // Two packs of the same tree are byte-identical apart from timestamps: here, the entry order is checked again.
                Collector.PackResult again = Collector.PackDir(source, Path.Combine(work, "CASE-SEP.zip"));
                if (problem == null) problem = CheckZipEntries(again.ZipPath, files);
                if (problem == null) problem = CheckBothExtractors(pack.ZipPath, work, files);
                if (problem != null) sb.AppendLine("NOTE: " + problem);
                return problem == null;
            }
            finally { TryDeleteDir(work); }
        }

        // Collections packed before '/' (ZipFile.CreateFromDirectory under .NET 4.5 rules) keep extracting to the same tree.
        private static bool CollectionZip_backslash_zip_still_extracts(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectZipOld_");
            try
            {
                Dictionary<string, byte[]> files = BuildZipTree(Directory.CreateDirectory(Path.Combine(work, "tree")).FullName);
                string zip = Path.Combine(work, "old.zip");
                using (FileStream file = File.Create(zip))
                using (ZipArchive archive = new ZipArchive(file, ZipArchiveMode.Create))
                {
                    archive.CreateEntry("Empty\\");
                    foreach (var pair in files)
                        using (Stream output = archive.CreateEntry(pair.Key.Replace('/', '\\')).Open())
                            output.Write(pair.Value, 0, pair.Value.Length);
                }
                string problem = CheckBothExtractors(zip, work, files);
                if (problem != null) sb.AppendLine("NOTE: " + problem);
                return problem == null;
            }
            finally { TryDeleteDir(work); }
        }

        // A junction inside the collection folder is skipped and reported, never followed; a folder holding only a link
        // still gets its folder entry; the rest of the pack succeeds.
        private static bool CollectionZip_junction_not_followed(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectZipLink_");
            string link = Path.Combine(work, "IR_Output_CASE-L", "Junc");
            string inner = Path.Combine(work, "IR_Output_CASE-L", "OnlyLink", "Inner");
            try
            {
                string outside = Directory.CreateDirectory(Path.Combine(work, "outside")).FullName;
                File.WriteAllText(Path.Combine(outside, "secret.txt"), "secret");
                string source = Directory.CreateDirectory(Path.Combine(work, "IR_Output_CASE-L")).FullName;
                File.WriteAllText(Path.Combine(source, "system_info.txt"), "kept");
                Directory.CreateDirectory(Path.GetDirectoryName(inner));
                if (!MakeCleanupJunction(link, outside) || !MakeCleanupJunction(inner, outside)) return false;
                // The lookup itself works on the fixture, whatever the policy decides.
                uint tag;
                string lookup = CollectionZipWriter.ReadReparseTag(new DirectoryInfo(link), out tag);
                if (lookup != null || tag != 0xA0000003) { sb.AppendLine("NOTE: junction lookup " + lookup + " tag 0x" + tag.ToString("X8")); return false; }
                Collector.PackResult pack = Collector.PackDir(source, Path.Combine(work, "CASE-L.zip"));
                string[] names;
                string list = null;
                using (ZipArchive archive = ZipFile.OpenRead(pack.ZipPath))
                {
                    names = archive.Entries.Select(e => e.FullName).ToArray();
                    ZipArchiveEntry entry = archive.GetEntry(CollectionZipWriter.SkippedListName);
                    if (entry != null) using (var reader = new StreamReader(entry.Open(), Encoding.UTF8)) list = reader.ReadToEnd();
                }
                string reason = "link or junction (tag 0xA0000003)";
                bool ok = names.SequenceEqual(new[] { "OnlyLink/", "system_info.txt", CollectionZipWriter.SkippedListName }) &&
                    SkipNames(pack).SequenceEqual(new[] { "Junc", "OnlyLink/Inner" }) && pack.Skipped.All(s => s.Reason == reason) &&
                    list == "Items of the collection folder that were not packed (entry name<TAB>reason):\n" +
                        "Junc\t" + reason + "\nOnlyLink/Inner\t" + reason + "\n";
                if (!ok) sb.AppendLine("NOTE: entries " + string.Join(" | ", names) + "; skipped " + string.Join(" | ", SkipNames(pack)) + "; list " + list);
                return ok && CaseLoadsCleanly(pack.ZipPath, sb);
            }
            finally
            {
                foreach (string path in new[] { link, inner })
                    try { if (Directory.Exists(path)) Directory.Delete(path, false); } catch { }
                TryDeleteDir(work);
            }
        }

        // As with CreateFromDirectory, sources are opened with FileShare.Read: a file another handle has open for
        // writing fails the pack, and nothing is published.
        private static bool CollectionZip_file_open_for_write_fails(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectZipOpen_");
            try
            {
                string source = Directory.CreateDirectory(Path.Combine(work, "IR_Output_CASE-O")).FullName;
                string busy = Path.Combine(source, "busy.txt");
                File.WriteAllText(busy, "busy");
                string zipPath = Path.Combine(work, "CASE-O.zip");
                bool failed = false;
                using (new FileStream(busy, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                {
                    try { Collector.PackDir(source, zipPath); }
                    catch (IOException) { failed = true; }
                }
                bool ok = failed && !File.Exists(zipPath) && Directory.GetDirectories(work, ".*").Length == 0;
                if (!ok) sb.AppendLine("NOTE: failed=" + failed + " zip=" + File.Exists(zipPath));
                return ok;
            }
            finally { TryDeleteDir(work); }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool CreateDirectoryW(string path, IntPtr security);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool DeleteFileW(string path);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool RemoveDirectoryW(string path);

        // A file "name." only exists through the literal \\?\ form; .NET 4.x paths would strip the dot.
        private static bool CreateLiteralFile(string path, byte[] data)
        {
            using (SafeFileHandle handle = CreateFileW(@"\\?\" + path, 0x40000000, 0, IntPtr.Zero, 1, 0x80, IntPtr.Zero))
            {
                if (handle.IsInvalid) return false;
                using (var stream = new FileStream(handle, FileAccess.Write)) stream.Write(data, 0, data.Length);
            }
            return true;
        }

        // "d." and "f." are opened as "d" (a junction to outside) and "f" by normal paths: both are skipped, not read.
        private static bool CollectionZip_rewritten_names_not_read(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectZipDot_");
            string source = Path.Combine(work, "IR_Output_CASE-D");
            string link = Path.Combine(source, "d"), dotDir = Path.Combine(source, "d."), dotFile = Path.Combine(source, "f.");
            string linkFile = Path.Combine(source, "g");
            try
            {
                string outside = Directory.CreateDirectory(Path.Combine(work, "outside")).FullName;
                File.WriteAllText(Path.Combine(outside, "secret.txt"), "secret");
                Directory.CreateDirectory(source);
                File.WriteAllText(Path.Combine(source, "f"), "plain");
                if (!MakeCleanupJunction(link, outside)) return false;
                if (!CreateDirectoryW(@"\\?\" + dotDir, IntPtr.Zero) || !CreateLiteralFile(dotFile, Encoding.UTF8.GetBytes("dot")))
                {
                    sb.AppendLine("NOTE: could not create names with a trailing dot (Win32 " + Marshal.GetLastWin32Error() + ")");
                    return false;
                }
                // A file symlink needs the privilege or developer mode; with it, "g." would be read through "g".
                bool symlink = CreateSymbolicLinkW(linkFile, Path.Combine(outside, "secret.txt"), 2) ||
                    CreateSymbolicLinkW(linkFile, Path.Combine(outside, "secret.txt"), 0);
                if (symlink && !CreateLiteralFile(linkFile + ".", Encoding.UTF8.GetBytes("g"))) return false;
                if (!symlink) sb.AppendLine("NOTE: CollectionZip_rewritten_names_not_read: no file symlink privilege; the 'g.' next to a symlink case was not checked.");
                Collector.PackResult pack = Collector.PackDir(source, Path.Combine(work, "CASE-D.zip"));
                string[] names;
                using (ZipArchive archive = ZipFile.OpenRead(pack.ZipPath))
                    names = archive.Entries.Select(e => e.FullName).ToArray();
                string[] skipped = symlink ? new[] { "d", "d.", "f.", "g", "g." } : new[] { "d", "d.", "f." };
                bool ok = names.SequenceEqual(new[] { "f", CollectionZipWriter.SkippedListName }) && SkipNames(pack).SequenceEqual(skipped) &&
                    pack.Skipped[0].Reason == "link or junction (tag 0xA0000003)" &&
                    pack.Skipped[1].Reason == CollectionZipWriter.NormalizedNameReason && pack.Skipped[2].Reason == CollectionZipWriter.NormalizedNameReason;
                if (!ok) sb.AppendLine("NOTE: entries " + string.Join(" | ", names) + "; skipped " + string.Join(" | ", SkipNames(pack)));
                return ok;
            }
            finally
            {
                DeleteFileW(@"\\?\" + dotFile);
                DeleteFileW(@"\\?\" + linkFile + ".");
                RemoveDirectoryW(@"\\?\" + dotDir);
                try { if (File.Exists(linkFile)) File.Delete(linkFile); } catch { }
                try { if (Directory.Exists(link)) Directory.Delete(link, false); } catch { }
                TryDeleteDir(work);
            }
        }

        // Only tags whose item holds its own data are packed; links and unknown tags are not.
        private static bool CollectionZip_reparse_tag_allow_list()
        {
            uint[] packed = { 0xC0000004, 0x80000006, 0x80000007, 0x80000008, 0x80000013, 0x80000017, 0x8000001E,
                0x80000021, 0x9000001A, 0x9000101A, 0x9000F01A };
            uint[] skipped = { 0xA0000003, 0xA000000C, 0xA000001D, 0x8000001B, 0x80000014, 0x80000018, 0x8000000A,
                0x9000001B, 0x9001001A, 0x00000000, 0xFFFFFFFF };
            return packed.All(CollectionZipWriter.HoldsOwnData) && !skipped.Any(CollectionZipWriter.HoldsOwnData);
        }
    }
}
#endif
