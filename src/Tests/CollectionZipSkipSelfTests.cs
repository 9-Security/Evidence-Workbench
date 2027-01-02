#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using IR_Collect.Analysis;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static string[] SkipNames(Collector.PackResult pack)
        {
            return pack.Skipped.Select(s => s.Name).ToArray();
        }

        private static string[] ZipNames(string zip)
        {
            using (ZipArchive archive = ZipFile.OpenRead(zip)) return archive.Entries.Select(e => e.FullName).ToArray();
        }

        // The engine's own case loading takes a ZIP with the skipped list without a warning about it.
        private static bool CaseLoadsCleanly(string zip, StringBuilder sb)
        {
            CaseData loaded = CaseManager.LoadCase(zip);
            try
            {
                bool ok = loaded != null && !loaded.LoadWarnings.Any(w => w.IndexOf(CollectionZipWriter.SkippedListName, StringComparison.OrdinalIgnoreCase) >= 0);
                if (!ok) sb.AppendLine("NOTE: case load warnings: " + (loaded == null ? "(no case)" : string.Join(" | ", loaded.LoadWarnings.ToArray())));
                return ok;
            }
            finally { if (loaded != null) CaseManager.RemoveCase(loaded); }
        }

        // Each reason that can be told apart, from the pure helpers and one real failed lookup.
        private static bool CollectionZip_skip_reason_texts(StringBuilder sb)
        {
            uint tag;
            var checks = new List<KeyValuePair<string, string>>
            {
                Pair(CollectionZipWriter.TagReason(0xA0000003), "link or junction (tag 0xA0000003)"),
                Pair(CollectionZipWriter.TagReason(0xA000000C), "link or junction (tag 0xA000000C)"),
                Pair(CollectionZipWriter.TagReason(0x80000014), "unsupported reparse tag 0x80000014"),
                Pair(CollectionZipWriter.TagReason(0x80000013), null),
                Pair(CollectionZipWriter.LookupProblem(false, 5, null, "x", 0, 0, out tag), "tag lookup failed (Win32 error 5)"),
                Pair(CollectionZipWriter.LookupProblem(true, 0, "y", "x", 0x400, 1, out tag), "lookup returned another name"),
                Pair(CollectionZipWriter.LookupProblem(true, 0, "x", "x", 0x20, 1, out tag), "tag lookup failed (no reparse point)"),
                Pair(CollectionZipWriter.ReadReparseTag(new FileInfo(Path.Combine(Path.GetTempPath(), "none-" + Guid.NewGuid().ToString("N"))), out tag),
                    "tag lookup failed (Win32 error 2)"),
            };
            string problem = null;
            foreach (var check in checks) if (check.Key != check.Value) { problem = "reason '" + check.Key + "' expected '" + check.Value + "'"; break; }
            if (problem == null && (CollectionZipWriter.LookupProblem(true, 0, "x", "x", 0x400, 0xA0000003, out tag) != null || tag != 0xA0000003))
                problem = "lookup of a matching reparse point";
            bool surrogates = CollectionZipWriter.HasUnpairedSurrogate("a\uD800b") && CollectionZipWriter.HasUnpairedSurrogate("\uDC00") &&
                CollectionZipWriter.HasUnpairedSurrogate("a\uD800") && !CollectionZipWriter.HasUnpairedSurrogate("\uD83D\uDE00.txt");
            if (problem == null && !surrogates) problem = "unpaired surrogate detection";
            if (problem != null) sb.AppendLine("NOTE: " + problem);
            return problem == null;
        }

        private static KeyValuePair<string, string> Pair(string actual, string expected)
        {
            return new KeyValuePair<string, string>(actual, expected);
        }

        private static bool CollectionZip_skipped_list_bounded()
        {
            var skipped = Enumerable.Range(0, CollectionZipWriter.MaxSkippedLines + 3)
                .Select(i => new CollectionZipSkip { Name = "n" + i, Reason = "r" }).ToList();
            string[] lines = CollectionZipWriter.SkippedListText(skipped).Split('\n');
            return lines.Length == CollectionZipWriter.MaxSkippedLines + 3 && lines[1] == "n0\tr" &&
                lines[CollectionZipWriter.MaxSkippedLines] == "n999\tr" && lines[CollectionZipWriter.MaxSkippedLines + 1] == "... 3 more" &&
                lines[CollectionZipWriter.MaxSkippedLines + 2] == "";
        }

        // A name with an unpaired surrogate would become U+FFFD in the ZIP: it is skipped as a rewritten name.
        private static bool CollectionZip_unpaired_surrogate_skipped(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectZipSur_");
            string source = Path.Combine(work, "IR_Output_CASE-U");
            string odd = Path.Combine(source, "x\uD800.txt");
            try
            {
                Directory.CreateDirectory(source);
                File.WriteAllText(Path.Combine(source, "a.txt"), "a");
                if (!CreateLiteralFile(odd, Encoding.UTF8.GetBytes("odd")))
                {
                    sb.AppendLine("NOTE: could not create a name with an unpaired surrogate (Win32 " + Marshal.GetLastWin32Error() + ")");
                    return false;
                }
                Collector.PackResult pack = Collector.PackDir(source, Path.Combine(work, "CASE-U.zip"));
                string[] names = ZipNames(pack.ZipPath);
                bool ok = names.SequenceEqual(new[] { "a.txt", CollectionZipWriter.SkippedListName }) && pack.Skipped.Count == 1 &&
                    pack.Skipped[0].Reason == CollectionZipWriter.NormalizedNameReason;
                if (!ok) sb.AppendLine("NOTE: entries " + string.Join(" | ", names) + "; skipped " + pack.Skipped.Count);
                return ok;
            }
            finally
            {
                DeleteFileW(@"\\?\" + odd);
                TryDeleteDir(work);
            }
        }

        // An allow-listed placeholder whose filter is not loaded (here a deduplication tag on a client without the
        // filter) cannot be opened: it is skipped with its reason and the pack goes on.
        private static bool CollectionZip_unreadable_placeholder_skipped(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectZipPh_");
            string source = Path.Combine(work, "IR_Output_CASE-P");
            string placeholder = Path.Combine(source, "ph.bin");
            try
            {
                Directory.CreateDirectory(source);
                File.WriteAllText(Path.Combine(source, "a.txt"), "a");
                File.WriteAllText(placeholder, "data");
                int error = SetRawReparseTag(placeholder, 0x80000013);
                if (error != 0) { sb.AppendLine("NOTE: CollectionZip_unreadable_placeholder_skipped: could not set a dedup tag (Win32 " + error + "); not checked."); return true; }
                string expected;
                try { using (File.OpenRead(placeholder)) { } sb.AppendLine("NOTE: CollectionZip_unreadable_placeholder_skipped: the dedup filter is loaded; not checked."); return true; }
                catch (IOException ex) { expected = CollectionZipWriter.PlaceholderReason(ex); }
                catch (UnauthorizedAccessException ex) { expected = CollectionZipWriter.PlaceholderReason(ex); }
                Collector.PackResult pack = Collector.PackDir(source, Path.Combine(work, "CASE-P.zip"));
                string[] names = ZipNames(pack.ZipPath);
                bool ok = names.SequenceEqual(new[] { "a.txt", CollectionZipWriter.SkippedListName }) &&
                    SkipNames(pack).SequenceEqual(new[] { "ph.bin" }) &&
                    pack.Skipped[0].Reason == expected && expected.StartsWith("data placeholder could not be read (", StringComparison.Ordinal) &&
                    expected.IndexOf(work, StringComparison.OrdinalIgnoreCase) < 0;
                if (!ok) sb.AppendLine("NOTE: entries " + string.Join(" | ", names) + "; skipped " +
                    string.Join(" | ", pack.Skipped.Select(s => s.Name + " " + s.Reason).ToArray()));
                return ok;
            }
            finally
            {
                DeleteFileW(@"\\?\" + placeholder);
                TryDeleteDir(work);
            }
        }

        // FSCTL_SET_REPARSE_POINT with a Microsoft tag and eight data bytes; returns 0 or the Win32 error.
        private static int SetRawReparseTag(string path, uint tag)
        {
            var data = new byte[16];
            BitConverter.GetBytes(tag).CopyTo(data, 0);
            BitConverter.GetBytes((ushort)8).CopyTo(data, 4);
            using (var handle = CreateFileRaw(path, 0x40000000, 0, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero))
            {
                if (handle.IsInvalid) return Marshal.GetLastWin32Error();
                int returned;
                return DeviceIoControlBytes(handle, 0x000900A4, data, data.Length, IntPtr.Zero, 0, out returned, IntPtr.Zero)
                    ? 0 : Marshal.GetLastWin32Error();
            }
        }

        // A collected root item with the list's name is skipped as reserved: the list keeps its fixed name, so the
        // packaging warning (which names it) cannot point at a planted file.
        private static bool CollectionZip_reserved_list_name(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectZipRes_");
            try
            {
                string source = Directory.CreateDirectory(Path.Combine(work, "IR_Output_CASE-R")).FullName;
                File.WriteAllText(Path.Combine(source, "system_info.txt"), "kept");
                File.WriteAllText(Path.Combine(source, "COLLECTION_PACKAGING_SKIPPED.TXT"), "planted");
                Directory.CreateDirectory(Path.Combine(source, "Sub"));
                File.WriteAllText(Path.Combine(source, "Sub", CollectionZipWriter.SkippedListName), "nested is fine");
                Collector.PackResult pack = Collector.PackDir(source, Path.Combine(work, "CASE-R.zip"));
                string[] names = ZipNames(pack.ZipPath);
                string list;
                using (ZipArchive archive = ZipFile.OpenRead(pack.ZipPath))
                using (var reader = new StreamReader(archive.GetEntry(CollectionZipWriter.SkippedListName).Open(), Encoding.UTF8))
                    list = reader.ReadToEnd();
                bool ok = names.SequenceEqual(new[] { "Sub/" + CollectionZipWriter.SkippedListName, "system_info.txt", CollectionZipWriter.SkippedListName }) &&
                    SkipNames(pack).SequenceEqual(new[] { "COLLECTION_PACKAGING_SKIPPED.TXT" }) &&
                    pack.Skipped[0].Reason == CollectionZipWriter.ReservedNameReason && list.IndexOf("planted", StringComparison.Ordinal) < 0;
                if (!ok) sb.AppendLine("NOTE: entries " + string.Join(" | ", names) + "; list " + list);
                return ok;
            }
            finally { TryDeleteDir(work); }
        }

        // Names in the skipped list stay distinct and cannot break its lines or columns.
        private static bool CollectionZip_list_name_escaping()
        {
            string bs = "\u005C";
            return CollectionZipWriter.EscapeListName("report.txt") == "report.txt" &&
                CollectionZipWriter.EscapeListName("report.txt ") == "report.txt" + bs + "u0020" &&
                CollectionZipWriter.EscapeListName("d./x") == "d" + bs + "u002E/x" &&
                CollectionZipWriter.EscapeListName("a b") == "a b" &&
                CollectionZipWriter.EscapeListName("a\tb\nc") == "a" + bs + "u0009b" + bs + "u000Ac" &&
                CollectionZipWriter.EscapeListName("x\uD800") == "x" + bs + "uD800" &&
                CollectionZipWriter.EscapeListName("a\u00A0") == "a" + bs + "u00A0" &&
                CollectionZipWriter.EscapeListName("a" + bs + "u0020") == "a" + bs + bs + "u0020" &&
                CollectionZipWriter.EscapeListName("caf\u00E9") == "caf\u00E9";
        }

        // Packaging warnings are named only when nothing worse applies, and always repeated in the GUI message.
        private static bool CollectionZip_packaging_warning_status()
        {
            string warning = Collector.BuildPackagingWarning(2);
            var clean = new Collector.CollectionResult { FailedSteps = new List<string>(),
                CoverageReport = new CollectionCoverageReport { OverallStatus = "complete" }, PackagingWarning = warning };
            string gui = MainForm.BuildCollectionCompletionMessage(false, false, clean);
            return Collector.BuildPackagingWarning(0) == "" && warning.Contains(CollectionZipWriter.SkippedListName) &&
                Collector.CompletionLine(false, false, true) == "Collection completed with packaging warnings." &&
                Collector.CompletionLine(false, false, false) == "Collection Complete." &&
                Collector.CompletionLine(true, true, true) == "Collection completed with errors." &&
                Collector.CompletionLine(false, true, true) == "Collection completed with coverage gaps." &&
                gui.StartsWith("Collection completed with packaging warnings.", StringComparison.Ordinal) &&
                gui.Contains("Packaging: " + warning);
        }
    }
}
#endif
