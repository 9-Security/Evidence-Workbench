using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;
using IR_Collect.Utils;

namespace IR_Collect
{
    /// <summary>An item of the collection folder that was not packed, with the reason (sanitized text).</summary>
    internal sealed class CollectionZipSkip
    {
        internal string Name;
        internal string Reason;
        /// <summary>The entry name as written in the skipped list: escaped so that distinct names stay distinct.</summary>
        internal string ListName;
    }

    /// <summary>
    /// Writes a collection folder into a new ZIP whose entry names use '/' (the ZIP specification's separator), so
    /// unzip and Python's zipfile on Linux see folders. ZipFile.CreateFromDirectory cannot be used: in an exe without a
    /// 4.6.1+ TargetFrameworkAttribute it keeps the backslashes of the Windows path. Otherwise the archive matches what
    /// CreateFromDirectory wrote: the same files, the given compression level, an entry ending in '/' for each empty
    /// folder, each file's last write time, UTF-8 names when they are not ASCII, and sources opened with FileShare.Read
    /// (a file another handle has open for writing still fails the pack). Unlike CreateFromDirectory, links are not
    /// followed as seen when a folder is listed: a reparse point is packed only when its tag is on a list of tags whose
    /// item holds its own data (deduplication, compression, cloud and tiering placeholders); junctions, symbolic links,
    /// mount points and every other tag are skipped. So is a name that Win32 path normalization would rewrite (trailing
    /// dot or space, device name, unpaired surrogate): it would be read by its normalized name, which can be a link next
    /// to it. An allow-listed placeholder that cannot be opened is skipped too. Every skipped item is warned about and
    /// listed in a last entry, <see cref="SkippedListName"/>. Folder contents are written in ordinal name order.
    /// Items are opened by name after listing, so an item swapped for a link in between could still be followed; the
    /// private output folder prevents that for elevated runs.
    /// </summary>
    internal static class CollectionZipWriter
    {
        /// <summary>Last entry of a ZIP with skipped items: one line per item, entry name and reason separated by a tab.</summary>
        internal const string SkippedListName = "collection_packaging_skipped.txt";
        internal const int MaxSkippedLines = 1000;
        internal const string NormalizedNameReason = "name changed by Win32 path normalization";
        internal const string ReservedNameReason = "name reserved for the skipped list";

        // Reparse tags (Windows SDK ntifs.h) whose item keeps its own data at its own name.
        private const uint TagHsm = 0xC0000004;         // IO_REPARSE_TAG_HSM: hierarchical storage, recalled on open
        private const uint TagHsm2 = 0x80000006;        // IO_REPARSE_TAG_HSM2
        private const uint TagSis = 0x80000007;         // IO_REPARSE_TAG_SIS: single-instance store copy
        private const uint TagWim = 0x80000008;         // IO_REPARSE_TAG_WIM: WIMBoot file backed by a WIM image
        private const uint TagDedup = 0x80000013;       // IO_REPARSE_TAG_DEDUP: data deduplication
        private const uint TagWof = 0x80000017;         // IO_REPARSE_TAG_WOF: compact OS / WOF compressed file
        private const uint TagStorageSync = 0x8000001E; // IO_REPARSE_TAG_STORAGE_SYNC: Azure File Sync tiered file
        private const uint TagOneDrive = 0x80000021;    // IO_REPARSE_TAG_ONEDRIVE
        private const uint TagCloud = 0x9000001A;       // IO_REPARSE_TAG_CLOUD; CLOUD_1..CLOUD_F are 0x9000101A..0x9000F01A
        private const uint TagCloudMask = 0xFFFF0FFF;
        private const uint NameSurrogateBit = 0x20000000;
        private const int SourceBufferSize = 0x1000;

        /// <summary>Creates <paramref name="zipPath"/> (it must not exist) and returns the items that were skipped (not read).</summary>
        internal static List<CollectionZipSkip> Write(string sourceDir, string zipPath, CompressionLevel level)
        {
            var skipped = new List<CollectionZipSkip>();
            var root = new DirectoryInfo(sourceDir);
            if (!root.Exists) throw new DirectoryNotFoundException("Collection folder not found: " + sourceDir);
            using (var file = new FileStream(zipPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var archive = new ZipArchive(file, ZipArchiveMode.Create, false))
            {
                WriteFolder(archive, root, "", level, skipped, true);
                if (skipped.Count != 0) WriteSkippedList(archive, skipped, level);
            }
            return skipped;
        }

        // Returns the number of entries written for this folder's contents (the caller adds a folder entry when it is 0),
        // or -1 when the folder is an allow-listed placeholder that could not be listed (it was recorded as skipped).
        private static int WriteFolder(ZipArchive archive, DirectoryInfo folder, string prefix, CompressionLevel level,
            List<CollectionZipSkip> skipped, bool isRoot)
        {
            FileSystemInfo[] children = ListChildren(folder, prefix, skipped);
            if (children == null) return -1;
            Array.Sort(children, (a, b) => string.CompareOrdinal(a.Name, b.Name));
            int written = 0;
            foreach (FileSystemInfo child in children)
            {
                string name = prefix + child.Name;
                string reason = isRoot && string.Equals(child.Name, SkippedListName, StringComparison.OrdinalIgnoreCase)
                    ? ReservedNameReason : SkipReason(child);
                if (reason != null)
                {
                    Skip(name, reason, skipped);
                    continue;
                }
                var subfolder = child as DirectoryInfo;
                if (subfolder == null)
                {
                    if (AddFile(archive, child, name, level, skipped)) written++;
                    continue;
                }
                int inner = WriteFolder(archive, subfolder, name + "/", level, skipped, false);
                if (inner < 0) continue;
                if (inner == 0) archive.CreateEntry(name + "/");
                written++;
            }
            return written;
        }

        // An ordinary folder that cannot be listed fails the pack, as before. An allow-listed folder placeholder whose
        // filter is not loaded is skipped instead (null); nothing of it has been written yet.
        private static FileSystemInfo[] ListChildren(DirectoryInfo folder, string prefix, List<CollectionZipSkip> skipped)
        {
            bool placeholder = prefix.Length != 0 && (folder.Attributes & FileAttributes.ReparsePoint) != 0;
            try { return folder.GetFileSystemInfos(); }
            catch (IOException ex)
            {
                if (!placeholder) throw;
                Skip(prefix.TrimEnd('/'), PlaceholderReason(ex), skipped);
            }
            catch (UnauthorizedAccessException ex)
            {
                if (!placeholder) throw;
                Skip(prefix.TrimEnd('/'), PlaceholderReason(ex), skipped);
            }
            return null;
        }

        // As ZipFileExtensions.CreateEntryFromFile: the source is opened first, the DOS date range is enforced.
        private static bool AddFile(ZipArchive archive, FileSystemInfo item, string name, CompressionLevel level, List<CollectionZipSkip> skipped)
        {
            FileStream input = OpenSource(item, name, skipped);
            if (input == null) return false;
            using (input)
            {
                ZipArchiveEntry entry = archive.CreateEntry(name, level);
                DateTime lastWrite = File.GetLastWriteTime(item.FullName);
                if (lastWrite.Year < 1980 || lastWrite.Year > 2107) lastWrite = new DateTime(1980, 1, 1, 0, 0, 0);
                entry.LastWriteTime = lastWrite;
                using (Stream output = entry.Open()) input.CopyTo(output);
            }
            return true;
        }

        // An ordinary file that cannot be opened fails the pack, as before. An allow-listed placeholder whose filter is
        // not loaded (ERROR_CANT_ACCESS_FILE and the like) is skipped instead.
        private static FileStream OpenSource(FileSystemInfo item, string name, List<CollectionZipSkip> skipped)
        {
            bool placeholder = (item.Attributes & FileAttributes.ReparsePoint) != 0;
            try { return new FileStream(item.FullName, FileMode.Open, FileAccess.Read, FileShare.Read, SourceBufferSize, false); }
            catch (IOException ex)
            {
                if (!placeholder) throw;
                Skip(name, PlaceholderReason(ex), skipped);
            }
            catch (UnauthorizedAccessException ex)
            {
                if (!placeholder) throw;
                Skip(name, PlaceholderReason(ex), skipped);
            }
            return null;
        }

        // Only the Win32 code (e.g. 1920 when the filter is not loaded) or the exception type: the message holds the full
        // path of the output folder, which must not go into the ZIP's skipped list.
        internal static string PlaceholderReason(Exception ex)
        {
            int hr = Marshal.GetHRForException(ex);
            string code = ((uint)hr >> 16) == 0x8007 ? "Win32 error " + (hr & 0xFFFF) : ex.GetType().Name;
            return "data placeholder could not be read (" + code + ")";
        }

        private static void Skip(string name, string reason, List<CollectionZipSkip> skipped)
        {
            var item = new CollectionZipSkip
            {
                Name = HandleTreeDelete.SafeText(name),
                Reason = HandleTreeDelete.SafeText(reason),
                ListName = EscapeListName(name)
            };
            skipped.Add(item);
            string text = "Packaging skipped an item of the collection folder (not read): " + item.Name + " - " + item.Reason;
            Console.WriteLine("[!] " + text);
            Logger.Warning("PackDir: " + text);
        }

        /// <summary>The list text: a header, one "name TAB reason" line per item up to the cap, then "... N more".</summary>
        internal static string SkippedListText(List<CollectionZipSkip> skipped)
        {
            var sb = new StringBuilder();
            sb.Append("Items of the collection folder that were not packed (entry name<TAB>reason):\n");
            int shown = Math.Min(skipped.Count, MaxSkippedLines);
            for (int i = 0; i < shown; i++)
                sb.Append(skipped[i].ListName ?? skipped[i].Name).Append('\t').Append(skipped[i].Reason).Append('\n');
            if (skipped.Count > shown) sb.Append("... ").Append(skipped.Count - shown).Append(" more\n");
            return sb.ToString();
        }

        // A collected item with the list's name was skipped as reserved, so the list always has its fixed name and the
        // packaging warning, which names it, points at it.
        private static void WriteSkippedList(ZipArchive archive, List<CollectionZipSkip> skipped, CompressionLevel level)
        {
            byte[] data = new UTF8Encoding(false).GetBytes(SkippedListText(skipped));
            using (Stream output = archive.CreateEntry(SkippedListName, level).Open()) output.Write(data, 0, data.Length);
        }

        /// <summary>
        /// The entry name for the skipped list, reversible: a backslash is doubled; control, format, separator, private-use,
        /// unassigned and surrogate characters (except an inner ASCII space) become a backslash, "u" and four hex digits,
        /// and so does a space or dot at the end of a name part. So "report.txt " and "report.txt" stay distinct, and no
        /// name can start a new line or column.
        /// </summary>
        internal static string EscapeListName(string name)
        {
            var sb = new StringBuilder(name.Length);
            for (int i = 0; i < name.Length; i++)
            {
                char c = name[i];
                bool partEnd = i == name.Length - 1 || name[i + 1] == '/';
                if (c == '\\') sb.Append('\\').Append('\\');
                else if (NeedsEscape(c) || (partEnd && (c == ' ' || c == '.')))
                    sb.Append('\\').Append('u').Append(((int)c).ToString("X4"));
                else sb.Append(c);
            }
            return sb.ToString();
        }

        private static bool NeedsEscape(char c)
        {
            if (c == ' ') return false;
            switch (char.GetUnicodeCategory(c))
            {
                case UnicodeCategory.Control: case UnicodeCategory.Format: case UnicodeCategory.Surrogate:
                case UnicodeCategory.SpaceSeparator: case UnicodeCategory.LineSeparator:
                case UnicodeCategory.ParagraphSeparator: case UnicodeCategory.PrivateUse: case UnicodeCategory.OtherNotAssigned:
                    return true;
                default:
                    return false;
            }
        }

        /// <summary>Null when the item may be read; otherwise why it is skipped.</summary>
        internal static string SkipReason(FileSystemInfo item)
        {
            if (HasRewrittenName(item)) return NormalizedNameReason;
            if ((item.Attributes & FileAttributes.ReparsePoint) == 0) return null;
            uint tag;
            string problem = ReadReparseTag(item, out tag);
            return problem ?? TagReason(tag);
        }

        // Listing, FileStream and File.GetLastWriteTime use normal paths, so "d." or "d " would be opened as "d". An
        // unpaired surrogate would become U+FFFD in the ZIP, where two names could collide.
        private static bool HasRewrittenName(FileSystemInfo item)
        {
            return HasUnpairedSurrogate(item.Name) ||
                IR_Collect.Collectors.SystemCollector.UnsafeWin32Segment(item.Name) ||
                !string.Equals(Path.GetFileName(Path.GetFullPath(item.FullName)), item.Name, StringComparison.Ordinal);
        }

        internal static bool HasUnpairedSurrogate(string name)
        {
            for (int i = 0; i < name.Length; i++)
            {
                if (char.IsHighSurrogate(name[i]) && i + 1 < name.Length && char.IsLowSurrogate(name[i + 1])) { i++; continue; }
                if (char.IsSurrogate(name[i])) return true;
            }
            return false;
        }

        /// <summary>Null for a tag whose item holds its own data; otherwise the reason text.</summary>
        internal static string TagReason(uint tag)
        {
            if (HoldsOwnData(tag)) return null;
            string hex = "0x" + tag.ToString("X8");
            return (tag & NameSurrogateBit) != 0 ? "link or junction (tag " + hex + ")" : "unsupported reparse tag " + hex;
        }

        internal static bool HoldsOwnData(uint tag)
        {
            switch (tag)
            {
                case TagHsm: case TagHsm2: case TagSis: case TagWim: case TagDedup:
                case TagWof: case TagStorageSync: case TagOneDrive:
                    return true;
                default:
                    return (tag & TagCloudMask) == TagCloud;
            }
        }

        /// <summary>Reads the tag through the literal \\?\ path. Null on success; otherwise the reason the lookup failed.</summary>
        internal static string ReadReparseTag(FileSystemInfo item, out uint tag)
        {
            FindData data;
            IntPtr find = FindFirstFileW(Extended(item.FullName), out data);
            if (find == new IntPtr(-1))
                return LookupProblem(false, Marshal.GetLastWin32Error(), null, item.Name, 0, 0, out tag);
            FindClose(find);
            return LookupProblem(true, 0, data.FileName, item.Name, data.Attributes, data.ReparseTag, out tag);
        }

        /// <summary>The lookup must succeed, name the item asked for, and still show a reparse point.</summary>
        internal static string LookupProblem(bool found, int win32Error, string foundName, string name, uint attributes, uint foundTag, out uint tag)
        {
            tag = 0;
            if (!found) return "tag lookup failed (Win32 error " + win32Error + ")";
            if (!string.Equals(foundName, name, StringComparison.Ordinal)) return "lookup returned another name";
            if ((attributes & (uint)FileAttributes.ReparsePoint) == 0) return "tag lookup failed (no reparse point)";
            tag = foundTag;
            return null;
        }

        private static string Extended(string path)
        {
            return path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path :
                path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path.Substring(2) : @"\\?\" + path;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct FindData
        {
            internal uint Attributes;
            internal uint CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
            internal uint SizeHigh, SizeLow;
            internal uint ReparseTag, Reserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] internal string FileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] internal string AlternateFileName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string name, out FindData data);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FindClose(IntPtr handle);
    }
}
