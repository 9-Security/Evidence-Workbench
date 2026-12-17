#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using IR_Collect.Analysis;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private const string TreeLogs = "Windows/System32/winevt/Logs/";

        private static WindowsTree InspectTree(List<string> warnings, params string[] paths)
        {
            return WindowsTreeIntake.Inspect(@"C:\evidence", paths.Select(p => new EvidenceFile { RelPath = p, SizeBytes = p.Length, Sha256 = "" + p.Length }).ToList(), warnings);
        }

        private static string TreeLabels(WindowsTree tree)
        {
            return string.Join("|", tree.EventLogs.Select(l => l.Key).ToArray());
        }

        // The path styles of KAPE and CyLR, of Velociraptor before and after this tool unpacked its archive, and
        // of a copy without a drive folder.
        private static bool WindowsTree_reads_layouts_of_other_collectors()
        {
            var warnings = new List<string>();
            const string remote = "Microsoft-Windows-TerminalServices-RemoteConnectionManager";
            WindowsTree kape = InspectTree(warnings, "C/" + TreeLogs + "System.evtx", "c/windows/system32/WINEVT/logs/" + remote + "%4Operational.evtx",
                "C/Windows/Prefetch/CMD.EXE-1.pf", "C/$MFT", "C/Users/a/Windows/Prefetch/readme.txt", "notes.txt");
            WindowsTree velociraptor = InspectTree(warnings, "uploads/auto/C%3A/" + TreeLogs + "Security.evtx",
                "uploads/ntfs/%5C%5C.%5CC%3A/" + TreeLogs + remote + "%254Operational.evtx", "uploads/ntfs/%5C%5C.%5CC%3A/$MFT", "uploads.json",
                "uploads/auto/C%3A/Users/alice/Documents/system_info.txt");
            WindowsTree unpacked = InspectTree(warnings, "uploads/auto/C%00253A/" + TreeLogs + remote + "%0025254Operational.evtx",
                "uploads/auto/C%00253A/" + TreeLogs + "System.evtx");
            WindowsTree plain = InspectTree(warnings, TreeLogs + "System.evtx", "$MFT");
            return warnings.Count == 0 && TreeLabels(kape) == "System|TerminalServices-RemoteConnectionManager_Operational" &&
                kape.PrefetchFiles.Single() == @"C:\evidence\C\Windows\Prefetch\CMD.EXE-1.pf" && kape.MftPath == @"C:\evidence\C\$MFT" &&
                TreeLabels(velociraptor) == "Security|TerminalServices-RemoteConnectionManager_Operational" && velociraptor.MftPath != null &&
                velociraptor.PrefetchFiles.Count == 0 && TreeLabels(unpacked) == "System|TerminalServices-RemoteConnectionManager_Operational" &&
                TreeLabels(plain) == "System" && plain.MftPath == @"C:\evidence\$MFT" &&
                InspectTree(warnings, "Logs/System.evtx", "folder/$MFT", "Windows/System32/cmd.exe") == null;
        }

        // Extraction moves files with long paths. The index, or else the hash of the path, brings them back.
        private static bool WindowsTree_finds_relocated_files()
        {
            if (!WindowsTree_zip_percent_roundtrip() || !WindowsTree_path_boundaries()) return false;
            const string remote = "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx";
            const string top = "long-folder/uploads/auto/C%3A/", disk = "long-folder/uploads/auto/C%00253A/";
            string log = "__longpath__/" + ArchiveIntake.RelocationKey(top + TreeLogs + remote) + "/" + remote.Replace("%", "%0025");
            string prefetch = "__longpath__/" + ArchiveIntake.RelocationKey(top + "Windows/Prefetch/A.EXE-1.pf") + "/A.EXE-1.pf";
            string foreign = "__longpath__/" + new string('0', 24) + "/Security.evtx";
            var warnings = new List<string>();
            WindowsTree byHash = InspectTree(warnings, disk + TreeLogs + "System.evtx", log, prefetch, foreign);
            string literal = "literal%2525.evtx";
            string literalMoved = "__longpath__/" + ArchiveIntake.RelocationKey(top + TreeLogs + literal) + "/" + literal.Replace("%", "%0025");
            var restore = typeof(WindowsTreeIntake).GetMethod("RestoreOriginalPaths", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
            var restored = (List<KeyValuePair<string, EvidenceFile>>)restore.Invoke(null, new object[] {
                new List<EvidenceFile> { new EvidenceFile { RelPath = disk + TreeLogs + "System.evtx" }, new EvidenceFile { RelPath = literalMoved } }, null, new List<string>() });
            if (WindowsTreeIntake.GetLogLabel(restored.Single(p => p.Value.RelPath == literalMoved).Key) != "literal%25") return false;
            bool found = TreeLabels(byHash) == "System|TerminalServices-RemoteConnectionManager_Operational" && byHash.PrefetchFiles.Count == 1 &&
                byHash.EventLogs[1].Value == @"C:\evidence\" + log.Replace('/', '\\') && warnings.Count == 1 &&
                warnings[0].StartsWith("1 event log or Prefetch file(s)", StringComparison.Ordinal);

            warnings.Clear();
            var index = new Dictionary<string, string> { { foreign, disk + TreeLogs + "Security.evtx" } };
            WindowsTree byIndex = WindowsTreeIntake.Inspect(@"C:\evidence", new List<EvidenceFile> { new EvidenceFile { RelPath = foreign } }, warnings, index);
            return found && TreeLabels(byIndex) == "Security" && warnings.Count == 0;
        }

        private static bool WindowsTree_path_boundaries()
        {
            string root = Path.Combine(Path.GetTempPath(), "boundary-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            try
            {
                var method = typeof(ArchiveIntake).GetMethod("TryMapArchivePath", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
                foreach (int length in new[] { 247, 248, 259, 260 })
                {
                    bool directory = length < 250;
                    string relative = PathOfLength(length - root.Length - 1, directory ? 0 : 20);
                    object[] args = { relative, directory, root, null, false };
                    method.Invoke(null, args);
                    bool moved = ((string)args[3]).StartsWith(ArchiveIntake.LongPathFolder);
                    if (moved != (length == 248 || length == 260)) return false;
                }
                string output = Path.Combine(root, "out");
                string parent = PathOfLength(247 - output.Length - 1);
                string zip = Path.Combine(root, "input.zip");
                using (var stream = File.Create(zip))
                using (var archive = new System.IO.Compression.ZipArchive(stream, System.IO.Compression.ZipArchiveMode.Create))
                    foreach (string entry in new[] { parent + "/a.evtx", parent + "/a.evtx", parent + "/A.evtx",
                        parent + "c/x", "C/Windows/System32/config/SYSTEM", "C/Windows/System32/config/SYSTEM.LOG1",
                        "C/Windows/System32/sru/SRUDB.dat", "C/Windows/System32/sru/SRU00001.jrs" })
                        using (var writer = new StreamWriter(archive.CreateEntry(entry).Open())) writer.Write("synthetic");
                ArchiveIntake.ExtractSafely(zip, output);
                if (!DuplicatesUnderLongDestinationEnd(root)) return false;
                string[] files = Directory.GetFiles(output, "*", SearchOption.AllDirectories);
                return files.Count(f => f.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase)) == 3 &&
                    Path.GetDirectoryName(files.Single(f => Path.GetFileName(f) == "SYSTEM")) == Path.GetDirectoryName(files.Single(f => Path.GetFileName(f) == "SYSTEM.LOG1")) &&
                    Path.GetDirectoryName(files.Single(f => Path.GetFileName(f) == "SRUDB.dat")) == Path.GetDirectoryName(files.Single(f => Path.GetFileName(f) == "SRU00001.jrs"));
            }
            finally { Directory.Delete(root, true); }
        }

        // Duplicates that do not fit even after they were moved aside must fail the archive, not recurse without end.
        // The third copy of a name lands on the moved-aside path of the second; the lengths sweep the range where the
        // moved-aside folder still exists but has no room for a duplicate suffix.
        private static bool DuplicatesUnderLongDestinationEnd(string root)
        {
            string zip = Path.Combine(root, "dups.zip");
            string parent = new string('p', 40);
            using (var stream = File.Create(zip))
            using (var archive = new System.IO.Compression.ZipArchive(stream, System.IO.Compression.ZipArchiveMode.Create))
                for (int i = 0; i < 3; i++)
                    using (var writer = new StreamWriter(archive.CreateEntry(parent + "/a.evtx").Open())) writer.Write("synthetic");
            for (int length = 145; length <= 175; length++)
            {
                string destination = Path.Combine(root, "dup" + length.ToString(System.Globalization.CultureInfo.InvariantCulture), "");
                destination = Path.Combine(destination.TrimEnd('\\'), new string('d', Math.Max(1, length - destination.Length)));
                try { ArchiveIntake.ExtractSafely(zip, destination); }
                catch (PathTooLongException) { }
                catch (InvalidDataException) { }
                catch (IOException) { }
            }
            return true;
        }

        // A relative path of exactly this many characters, in folders of at most 40 characters, so the test reaches a
        // length limit through the folder depth, not through one long name (long names are shortened, not moved).
        // With a name length, the path ends in a name of that length, so its folder stays under the folder limit.
        private static string PathOfLength(int length, int nameLength = 0)
        {
            var parts = new List<string>();
            int left = nameLength > 0 ? length - nameLength - 1 : length;
            while (left > 41)
            {
                parts.Add(new string((char)('a' + parts.Count % 26), 40));
                left -= 41;
            }
            parts.Add(new string('y', Math.Max(1, left)));
            if (nameLength > 0) parts.Add(new string('z', nameLength));
            return string.Join("/", parts.ToArray());
        }

        private static bool WindowsTree_zip_percent_roundtrip()
        {
            // The ZIP and extraction contain synthetic bytes only.
            string root = Path.Combine(Path.GetTempPath(), "tree-zip-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            try
            {
                string zip = Path.Combine(root, "input.zip"), output = Path.Combine(root, "out");
                string folder = PathOfLength(Math.Max(100, 260 - output.Length)) + "/uploads/auto/C%3A/" + TreeLogs;
                string name = "Microsoft-Windows-TerminalServices-LocalSessionManager%254Operational.evtx";
                using (var stream = File.Create(zip))
                using (var archive = new System.IO.Compression.ZipArchive(stream, System.IO.Compression.ZipArchiveMode.Create))
                {
                    foreach (string entry in new[] { folder + "System.evtx", folder + name, folder + "literal%2525.evtx" })
                        using (var writer = new StreamWriter(archive.CreateEntry(entry).Open())) writer.Write("synthetic");
                }
                ArchiveIntake.ExtractSafely(zip, output);
                var files = Directory.GetFiles(output, "*", SearchOption.AllDirectories)
                    .Select(p => new EvidenceFile { RelPath = p.Substring(output.Length + 1).Replace('\\', '/'), SizeBytes = new FileInfo(p).Length }).ToList();
                var map = ArchiveIntake.ReadRelocatedPaths(output);
                var warnings = new List<string>();
                WindowsTree tree = WindowsTreeIntake.Inspect(output, files, warnings, map);
                return map.Count >= 3 && tree != null && TreeLabels(tree) == "System|TerminalServices-LocalSessionManager_Operational" &&
                    tree.EventLogs.All(p => File.Exists(p.Value)) &&
                    WindowsTreeIntake.GetLogLabel("literal%00252525.evtx") == "literal%25" &&
                    WindowsTreeIntake.GetLogLabel("literal%2525.evtx") == "literal%25";
            }
            finally { Directory.Delete(root, true); }
        }

        // Facts of two hosts or of a shadow copy must not mix.
        private static bool WindowsTree_keeps_hosts_apart()
        {
            var warnings = new List<string>();
            WindowsTree hosts = InspectTree(warnings, "HOST1/C/" + TreeLogs + "System.evtx", "HOST10/C/" + TreeLogs + "System.evtx",
                "HOST10/C/" + TreeLogs + "Security.evtx");
            bool separate = hosts.EventLogs.All(l => l.Value.StartsWith(@"C:\evidence\HOST10\C\", StringComparison.Ordinal)) &&
                warnings.Count == 1 && warnings[0].Contains("Only \"HOST10/C\"") && warnings[0].Contains("separately: \"HOST1/C\".");

            warnings.Clear();
            WindowsTree shadow = InspectTree(warnings, "VSS1/C/" + TreeLogs + "System.evtx", "VSS1/C/" + TreeLogs + "Security.evtx", "C/" + TreeLogs + "System.evtx",
                "VSS1/C/Windows/System32/config/SYSTEM");
            bool live = TreeLabels(shadow) == "System" && shadow.SystemHivePath == null && shadow.EventLogs[0].Value.StartsWith(@"C:\evidence\C\", StringComparison.Ordinal) && warnings.Count == 1;

            // A second installation on another drive, a data drive, and a shadow copy device with its own $MFT.
            warnings.Clear();
            WindowsTree drives = InspectTree(warnings, "C/" + TreeLogs + "System.evtx", "C/Windows/Prefetch/A.EXE-1.pf", "D/" + TreeLogs + "Security.evtx", "E/$MFT");
            bool onlyC = TreeLabels(drives) == "System" && drives.MftPath == null && warnings.Count == 2 &&
                warnings[0].Contains("separately: \"D\".") && warnings[1].Contains("other drives was not read: \"E\"");
            warnings.Clear();
            const string device = "uploads/ntfs/%5C%5C%3F%5CGLOBALROOT%5CDevice%5CHarddiskVolumeShadowCopy1/";
            WindowsTree snapshot = InspectTree(warnings, device + TreeLogs + "System.evtx", device + "$MFT");
            WindowsTree both = InspectTree(warnings, device + TreeLogs + "System.evtx", "uploads/auto/C%3A/" + TreeLogs + "System.evtx");
            bool shadowDevice = snapshot.MftPath != null && both.EventLogs[0].Value.Contains("C%3A") && warnings.Count == 1;

            // Copies without a drive folder, next to files that only look like this tool's output.
            warnings.Clear();
            WindowsTree bare = InspectTree(warnings, "HOST1/" + TreeLogs + "System.evtx", "HOST1/$MFT", "HOST2/Windows/Prefetch/A.EXE-1.pf", "notes/system_info.txt", "x y/$MFT");
            bool loose = bare.MftPath == @"C:\evidence\HOST1\$MFT" && bare.PrefetchFiles.Count == 0 && warnings.Count == 2 && warnings[0].StartsWith("1 $MFT", StringComparison.Ordinal);

            // The same log through two accessors: equal content is silent, other content is named.
            warnings.Clear();
            InspectTree(warnings, "uploads/auto/C%3A/" + TreeLogs + "System.evtx", "uploads/file/C%3A/" + TreeLogs + "System.evtx");
            bool silent = warnings.Count == 0;
            InspectTree(warnings, "uploads/auto/C%3A/" + TreeLogs + "System.evtx", "uploads/ntfs/%5C%5C.%5CC%3A/" + TreeLogs + "System.evtx");
            bool copies = silent && warnings.Count == 1 && warnings[0].StartsWith("1 further copy", StringComparison.Ordinal);

            warnings.Clear();
            bool ownCase = InspectTree(warnings, "case/collection_coverage.json", "kape\u202e/C/" + TreeLogs + "System.evtx") == null &&
                warnings.Count == 1 && warnings[0].Contains("\"kape?/C\"");

            warnings.Clear();
            string[] many = Enumerable.Range(0, 500).Select(i => "C/" + TreeLogs + "Other" + i + new string('x', 200) + ".evtx").ToArray();
            WindowsTree unread = InspectTree(warnings, many);
            return separate && live && onlyC && loose && shadowDevice && copies && ownCase && unread.EventLogs.Count == 0 && warnings.Count == 1 &&
                warnings[0].StartsWith("500 of 500 event logs were not read", StringComparison.Ordinal) && warnings[0].Length < 1000;
        }

        // End to end with the log of this machine: facts and host name come from the original path.
        private static bool WindowsTree_case_has_event_facts()
        {
            string dir = CreateTempDir("IRCollectWindowsTree_");
            try
            {
                string logs = Path.Combine(dir, "C", "Windows", "System32", "winevt", "Logs");
                Directory.CreateDirectory(logs);
                using (var session = new System.Diagnostics.Eventing.Reader.EventLogSession())
                    session.ExportLog("System", System.Diagnostics.Eventing.Reader.PathType.LogName,
                        "*[System[TimeCreated[timediff(@SystemTime) <= 86400000]]]", Path.Combine(logs, "System.evtx"));
                string other = Path.Combine(dir, "HOST2", "Csv EventLogs");
                Directory.CreateDirectory(other);
                File.WriteAllText(Path.Combine(other, "System_filtered.csv"), "TimeCreated,EventId\r\n2026-01-01,1\r\n");
                File.WriteAllText(Path.Combine(dir, "HOST2", ArtifactNames.MftDumpBin), "x");
                File.WriteAllText(Path.Combine(dir, ArtifactNames.ServicesCsv), "Name\r\nx\r\n");
                File.WriteAllText(Path.Combine(dir, "C", "$MFT"), "x");
                File.WriteAllText(Path.Combine(dir, "HOST2", "bodyfile.txt"), "0|/tmp/evil|1|-rwxr-xr-x|0|0|1|1700000000|1700000000|1700000000|1700000000\n");
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                string csv = CaseManager.ResolveArtifactPath(c, "System_filtered.csv");
                // Files with the names of this tool's output can come from another host.
                if (c.Artifacts.Keys.Any(k => k.Contains("HOST2")) || CaseManager.ResolveArtifactPath(c, ArtifactNames.ServicesCsv) != null ||
                    CaseManager.ResolveArtifactPath(c, ArtifactNames.ActivityTimelineCsv) != null ||
                    CaseManager.EnumerateFactStoreSourcePaths(c, null, null).All(p => !p.EndsWith("$MFT", StringComparison.Ordinal))) return false;
                bool hasEvents = csv != null && File.ReadLines(csv).Count() > 1;
                if (!hasEvents)
                {
                    Console.WriteLine("SKIP: WindowsTree_case_has_event_facts needs a System event of the last day.");
                    return c.WindowsTree != null;
                }
                return csv.StartsWith(c.AnalysisPath, StringComparison.OrdinalIgnoreCase) &&
                    c.Hostname.StartsWith(Environment.MachineName, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }
    }
}
#endif
