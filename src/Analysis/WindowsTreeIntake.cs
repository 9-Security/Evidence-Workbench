using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using IR_Collect.Utils;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Analysis
{
    internal sealed class TreeTaskFile
    {
        internal string FilePath;
        internal string OriginalPath;
        internal string RelativePath;
    }

    internal sealed class TreeUserHive
    {
        internal string FilePath;
        internal string OriginalPath;
        internal string ProfileName;
    }

    /// <summary>
    /// The artifacts of one Windows installation that another collector copied with their original paths. Only
    /// these files are read for facts: anything else in the evidence can belong to another host or a shadow copy.
    /// </summary>
    public sealed class WindowsTree
    {
        /// <summary>Log label to EVTX path, most useful logs first.</summary>
        public List<KeyValuePair<string, string>> EventLogs { get; private set; }
        public List<string> PrefetchFiles { get; private set; }
        internal List<TreeLnkFile> JumpListFiles = new List<TreeLnkFile>();
        internal List<TreeLnkFile> LnkFiles = new List<TreeLnkFile>();
        internal List<TreeTaskFile> ScheduledTaskFiles = new List<TreeTaskFile>();
        internal List<TreeUserHive> UserHives = new List<TreeUserHive>();
        internal List<TreeUserHive> UserClassHives = new List<TreeUserHive>();
        /// <summary>
        /// Windows\INF\setupapi.dev.log and its rotated copies, in reading order: rotated copies oldest first by the
        /// time in their name (other names after those), then the current log last.
        /// </summary>
        internal List<TreeTaskFile> SetupApiLogFiles = new List<TreeTaskFile>();
        /// <summary>
        /// Collected paths of setupapi logs that intake dropped on the chosen volume (16-file cap, or no copy under
        /// the size limit). Part of the fact store cache identity, because the facts then carry the incomplete note.
        /// </summary>
        internal List<string> SetupApiSkippedLogs = new List<string>();
        internal bool SetupApiLogsIncomplete { get { return SetupApiSkippedLogs.Count > 0; } }
        public string MftPath { get; set; }
        public string UsnJournalPath { get; set; }
        internal string UsnJournalOriginalPath { get; set; }
        public string SystemHivePath { get; set; }
        internal string SystemHiveOriginalPath { get; set; }
        public string SoftwareHivePath { get; set; }
        public string SamHivePath { get; set; }
        internal string SoftwareHiveOriginalPath { get; set; }
        internal string SamHiveOriginalPath { get; set; }
        internal string DriveLetter { get; set; }
        public string AmcachePath { get; set; }
        public string SrumPath { get; set; }

        public WindowsTree()
        {
            EventLogs = new List<KeyValuePair<string, string>>();
            PrefetchFiles = new List<string>();
        }
    }

    /// <summary>
    /// Finds Windows artifacts by the paths that Windows itself uses (Windows\System32\winevt\Logs and so on), so
    /// output of KAPE, Velociraptor and CyLR and manual copies work without a format for each tool. One
    /// installation is read per case, and a load warning names everything that was left out.
    /// </summary>
    public static class WindowsTreeIntake
    {
        private const int MaxReportedNames = 5;
        private const int MaxCandidateFolders = 64;
        private const string MftName = "$MFT";
        internal const int MaxSetupApiLogs = 16;
        internal const long MaxSetupApiLogBytes = 64L * 1024 * 1024;
        internal const int MaxSetupApiLogNameChars = 128;
        private const string SetupApiLogName = "setupapi.dev.log";
        private const RegexOptions PathOptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

        // A drive folder: C, C:, C%3A, or \\.\C: in the escaped form of Velociraptor.
        private static readonly Regex DriveSegment = new Regex(@"^(%5C%5C\.%5C)?(?<letter>[A-Z])(%3A|:|_)?$", PathOptions);
        // A shadow copy device that takes the place of a drive, or a folder for shadow copies such as VSS1.
        private static readonly Regex ShadowDeviceSegment = new Regex(@"HarddiskVolumeShadowCopy\d+$", PathOptions);
        private static readonly Regex ShadowFolderSegment = new Regex(@"^vss\d*$", PathOptions);
        private static readonly string[] VelociraptorAccessors = { "auto", "file", "ntfs", "lazy_ntfs", "mft" };

        // Logs that are read, in this order. A full Windows host has several hundred, most without
        // investigative value, and reading them all takes longer than callers wait.
        private static readonly string[] LogLabels =
        {
            "Security", "System", "Sysmon_Operational", "PowerShell_Operational", "Windows PowerShell", "PowerShellCore_Operational",
            "TaskScheduler_Operational", "TerminalServices-LocalSessionManager_Operational",
            "TerminalServices-RemoteConnectionManager_Operational", "TerminalServices-RDPClient_Operational",
            "RemoteDesktopServices-RdpCoreTS_Operational", "Windows Defender_Operational", "WMI-Activity_Operational",
            "WinRM_Operational", "Bits-Client_Operational", "SmbClient_Security", "SmbClient_Operational", "SmbClient_Connectivity",
            "SMBServer_Security", "SMBServer_Operational", "SMBServer_Connectivity", "NTLM_Operational",
            "Windows Firewall With Advanced Security_Firewall", "AppLocker_EXE and DLL", "AppLocker_MSI and Script",
            "CodeIntegrity_Operational", "Application", "Directory Service", "DNS Server", "User Profile Service_Operational",
            "Shell-Core_Operational", "PrintService_Operational", "PrintService_Admin", "DriverFrameworks-UserMode_Operational",
            "Partition_Diagnostic", "Kernel-PnP_Configuration", "GroupPolicy_Operational", "OpenSSH_Operational"
        };

        private enum ArtifactKind { None, EventLog, Prefetch, SystemHive, SoftwareHive, SamHive, UserHive, UserClassHive, Amcache, Srum, Mft, Lnk, JumpList, ScheduledTask, UsnJournal, SetupApiLog }

        private static bool IsSecondary(ArtifactKind kind)
        {
            return kind == ArtifactKind.Lnk || kind == ArtifactKind.JumpList || kind == ArtifactKind.ScheduledTask ||
                kind == ArtifactKind.SoftwareHive || kind == ArtifactKind.SamHive || kind == ArtifactKind.UserHive || kind == ArtifactKind.UserClassHive ||
                kind == ArtifactKind.UsnJournal || kind == ArtifactKind.SetupApiLog;
        }

        private sealed class Artifact
        {
            public ArtifactKind Kind;
            /// <summary>The original path; File has the place on disk.</summary>
            public string[] Parts;
            public EvidenceFile File;

            public string Name { get { return Parts[Parts.Length - 1]; } }
            public string OriginalPath { get { return string.Join("/", Parts); } }
        }

        // One volume of one collection: the folder above the drive, plus the drive letter or shadow device.
        private sealed class Volume
        {
            public string Container;
            public string Drive;
            public bool IsShadowCopy;
            public readonly List<Artifact> Artifacts = new List<Artifact>();

            public bool OnlyJumpListsOrTasks
            {
                get
                {
                    return Artifacts.All(item => item.Kind == ArtifactKind.JumpList ||
                        item.Kind == ArtifactKind.ScheduledTask ||
                        item.Kind == ArtifactKind.SoftwareHive || item.Kind == ArtifactKind.SamHive ||
                        item.Kind == ArtifactKind.UserHive ||
                        item.Kind == ArtifactKind.UserClassHive ||
                        item.Kind == ArtifactKind.UsnJournal ||
                        item.Kind == ArtifactKind.SetupApiLog);
                }
            }

            /// <summary>Artifacts that identify a Windows tree; profile shortcuts, Jump Lists and scheduled tasks do not.</summary>
            public int PrimaryCount { get { return Artifacts.Count(item => !IsSecondary(item.Kind)); } }

            /// <summary>A data drive has an $MFT but no Windows folder.</summary>
            public bool IsInstallation { get { return Artifacts.Any(item => item.Kind != ArtifactKind.Mft && !IsSecondary(item.Kind)); } }
        }

        /// <summary>Null when the evidence has no Windows folder tree or belongs to another intake.</summary>
        /// <param name="relocated">Original paths of files that extraction moved because their path was too long.</param>
        public static WindowsTree Inspect(string evidenceRoot, IEnumerable<EvidenceFile> files, List<string> warnings,
            Dictionary<string, string> relocated = null, string unwrappedFolderName = null)
        {
            var volumes = new Dictionary<string, Volume>(StringComparer.OrdinalIgnoreCase);
            var looseMfts = new List<Artifact>();
            var looseJournals = new List<KeyValuePair<Artifact, int>>();
            bool hasCollectorOutput = false;
            foreach (KeyValuePair<string, EvidenceFile> item in RestoreOriginalPaths(files, relocated, warnings))
            {
                EvidenceFile file = item.Value;
                string[] parts = item.Key.Split('/');
                if (IsCollectorOutput(parts)) hasCollectorOutput = true;
                int start;
                ArtifactKind kind = Classify(parts, out start);
                if (kind == ArtifactKind.None && Same(parts[parts.Length - 1], MftName))
                    looseMfts.Add(new Artifact { Kind = ArtifactKind.Mft, Parts = parts, File = file });
                else if (kind == ArtifactKind.None)
                {
                    int usnStart;
                    if (TryMatchUsnJournal(parts, out usnStart))
                        looseJournals.Add(new KeyValuePair<Artifact, int>(
                            new Artifact { Kind = ArtifactKind.UsnJournal, Parts = parts, File = file }, usnStart));
                }
                if (kind != ArtifactKind.None) AddToVolume(volumes, new Artifact { Kind = kind, Parts = parts, File = file }, start);
            }
            if (!volumes.Values.Any(volume => volume.PrimaryCount > 0)) return null;
            // Copies without a drive folder: HOST1/$MFT and HOST1/$Extend/$J belong to HOST1/Windows.
            int unplaced = looseMfts.Count(mft => !TryAddToInstallation(volumes, mft, mft.Parts.Length - 1));
            if (unplaced > 0)
                warnings.Add(unplaced + " $MFT file(s) were not read, because they do not lie next to a Windows folder.");
            int unplacedJournals = looseJournals.Count(journal => !TryAddToInstallation(volumes, journal.Key, journal.Value));
            if (unplacedJournals > 0)
                warnings.Add(unplacedJournals + " USN journal file(s) were not read, because they do not lie next to a Windows folder.");
            if (hasCollectorOutput)
            {
                warnings.Add("A Windows folder tree lies next to the output of this collector and was not analyzed. Open its folder separately: " +
                    DescribeVolumes(volumes.Values) + ".");
                return null;
            }

            List<Volume> ordered = volumes.Values.OrderByDescending(volume => volume.IsInstallation)
                .ThenBy(volume => volume.OnlyJumpListsOrTasks).ThenBy(volume => volume.IsShadowCopy)
                .ThenByDescending(volume => volume.PrimaryCount).ThenByDescending(v => v.Drive == "C")
                .ThenBy(v => v.Container, StringComparer.OrdinalIgnoreCase).ThenBy(v => v.Drive, StringComparer.OrdinalIgnoreCase).ToList();
            Volume chosen = ordered[0];
            int otherLists = ordered.Skip(1).Sum(volume => volume.Artifacts.Count(item => item.Kind == ArtifactKind.JumpList));
            if (otherLists > 0) warnings.Add("Jump Lists on other volumes skipped: " + otherLists);
            int otherTasks = ordered.Skip(1).Sum(volume => volume.Artifacts.Count(item => item.Kind == ArtifactKind.ScheduledTask));
            if (otherTasks > 0) warnings.Add("Scheduled tasks on other volumes skipped: " + otherTasks);
            int otherHives = ordered.Skip(1).Sum(volume => volume.Artifacts.Count(item =>
                item.Kind == ArtifactKind.SoftwareHive || item.Kind == ArtifactKind.SamHive || item.Kind == ArtifactKind.UserHive || item.Kind == ArtifactKind.UserClassHive));
            if (otherHives > 0) warnings.Add("Registry hives on other volumes skipped: " + otherHives);
            int otherSetupApi = ordered.Skip(1).Sum(volume => volume.Artifacts.Count(item => item.Kind == ArtifactKind.SetupApiLog));
            if (otherSetupApi > 0) warnings.Add("SetupAPI device logs on other volumes skipped: " + otherSetupApi);
            List<Volume> others = ordered.Skip(1).Where(v => v.IsInstallation).ToList();
            int otherLinks = ordered.Skip(1).Sum(v => v.Artifacts.Count(a => a.Kind == ArtifactKind.Lnk));
            if (others.Count > 0)
                warnings.Add("This input has more than one Windows installation (several hosts, drives or shadow copies). Only " + Describe(chosen) +
                    " was analyzed. Open the others separately: " + DescribeVolumes(others) + ".");
            if (otherLinks > 0) warnings.Add("Shortcuts on other volumes skipped: " + otherLinks + ". Only " + Describe(chosen) + " was analyzed.");
            List<Volume> dataDrives = ordered.Skip(1).Where(v => !v.IsInstallation && v.Artifacts.Any(x => x.Kind == ArtifactKind.Mft)).ToList();
            if (dataDrives.Count > 0)
                warnings.Add("The $MFT of other drives was not read: " + DescribeVolumes(dataDrives) + ".");
            List<Volume> otherJournals = ordered.Skip(1).Where(v => v.Artifacts.Any(x => x.Kind == ArtifactKind.UsnJournal)).ToList();
            if (otherJournals.Count > 0)
                warnings.Add("The USN journal of other volumes was not read: " + DescribeVolumes(otherJournals) + ".");
            return BuildTree(evidenceRoot, chosen, warnings, unwrappedFolderName);
        }

        // Extraction moves files with long paths to __longpath__/<hash of the original path>/ (or the hash of the
        // companion base for hive/SRUM companion groups). Without an index (another extractor), the hash shows which
        // folder of the other artifacts a file came from.
        private static List<KeyValuePair<string, EvidenceFile>> RestoreOriginalPaths(IEnumerable<EvidenceFile> files,
            Dictionary<string, string> relocated, List<string> warnings)
        {
            var result = new List<KeyValuePair<string, EvidenceFile>>();
            var unknown = new List<KeyValuePair<string, EvidenceFile>>();
            var folders = new HashSet<string>(StringComparer.Ordinal);
            foreach (EvidenceFile file in files ?? Enumerable.Empty<EvidenceFile>())
            {
                if (file == null || string.IsNullOrEmpty(file.RelPath)) continue;
                string path = file.RelPath.Replace('\\', '/'), original;
                bool isMoved = path.StartsWith(ArchiveIntake.LongPathFolder + "/", StringComparison.Ordinal);
                if (isMoved && relocated != null && relocated.TryGetValue(path, out original)) path = original;
                else if (isMoved)
                {
                    unknown.Add(new KeyValuePair<string, EvidenceFile>(path, file));
                    continue;
                }
                result.Add(new KeyValuePair<string, EvidenceFile>(path, file));
                if (folders.Count < MaxCandidateFolders && IsPrimaryArtifactPath(path))
                    folders.Add(path.Substring(0, path.LastIndexOf('/') + 1));
            }
            AddSiblingFolders(folders);

            int lost = 0;
            int lostOther = 0;
            foreach (KeyValuePair<string, EvidenceFile> item in unknown)
            {
                string[] parts = item.Key.Split('/');
                string name = parts[parts.Length - 1].Replace("%0025", "%");
                string folder = parts.Length == 3
                    ? folders.FirstOrDefault(f => MatchesRelocatedCandidate(f.Replace("%0025", "%") + name, parts[1]))
                    : null;
                // ReadRelocatedPaths returns DiskPath(original), retaining extraction encoding.
                // Keep that encoding here too. Decoding here and again
                // in GetLogLabel would consume a literal percent escape in the original name.
                if (folder != null) result.Add(new KeyValuePair<string, EvidenceFile>(folder + parts[parts.Length - 1], item.Value));
                else if (name.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".pf", StringComparison.OrdinalIgnoreCase)) lost++;
                else lostOther++;
            }
            if (warnings != null && (lost > 0 || lostOther > 0))
            {
                if (lostOther == 0)
                    warnings.Add(lost + " event log or Prefetch file(s) were not read: extraction moved them to " + ArchiveIntake.LongPathFolder +
                        " because of their long paths, and their original place is unknown. Unpack the archive to a short path and open that folder.");
                else if (lost == 0)
                    warnings.Add(lostOther + " relocated file(s) (which may include scheduled tasks or other artifacts) were not read: extraction moved them to " + ArchiveIntake.LongPathFolder +
                        " because of their long paths, and their original place is unknown. Unpack the archive to a short path and open that folder.");
                else
                    warnings.Add((lost + lostOther) + " event log, Prefetch, or other relocated file(s) (including scheduled tasks; " +
                        lost + " event log/Prefetch, " + lostOther + " other) were not read: extraction moved them to " + ArchiveIntake.LongPathFolder +
                        " because of their long paths, and their original place is unknown. Unpack the archive to a short path and open that folder.");
            }
            return result;
        }

        private static bool MatchesRelocatedCandidate(string candidatePath, string key)
        {
            if (ArchiveIntake.RelocationKey(candidatePath) == key)
                return true;
            string companionBase = ArchiveIntake.CompanionBase(candidatePath);
            return companionBase != null && ArchiveIntake.RelocationKey(companionBase) == key;
        }

        // Long names move first, so the Prefetch folder can be known only from the logs next to it.
        private static void AddSiblingFolders(HashSet<string> folders)
        {
            foreach (string folder in folders.ToList())
            {
                int windows = folder.IndexOf("/Windows/", StringComparison.OrdinalIgnoreCase);
                string root = windows >= 0 ? folder.Substring(0, windows + 9) : folder.StartsWith("Windows/", StringComparison.OrdinalIgnoreCase) ? folder.Substring(0, 8) : null;
                if (root == null) continue;
                string volumePrefix = windows >= 0 ? folder.Substring(0, windows + 1) : "";
                folders.Add(volumePrefix + "$Extend/");
                folders.Add(volumePrefix + "$Extend/$UsnJrnl/");
                folders.Add(root + "Prefetch/");
                folders.Add(root + "prefetch/");
                folders.Add(root + "AppCompat/Programs/");
                folders.Add(root + "INF/");
                folders.Add(root + "inf/");
                foreach (string system in new[] { "System32", "system32" })
                {
                    foreach (string logs in new[] { "Logs", "logs" })
                        folders.Add(root + system + "/winevt/" + logs + "/");
                    folders.Add(root + system + "/Tasks/");
                    folders.Add(root + system + "/tasks/");
                    folders.Add(root + system + "/config/");
                    folders.Add(root + system + "/sru/");
                }
            }
        }

        /// <summary>True for a path that Windows itself uses for an artifact, wherever the evidence holds it.</summary>
        internal static bool IsWindowsArtifactPath(string relativePath)
        {
            int start;
            return Classify((relativePath ?? "").Split('/', '\\'), out start) != ArtifactKind.None;
        }

        private static bool IsPrimaryArtifactPath(string relativePath)
        {
            int start;
            ArtifactKind kind = Classify((relativePath ?? "").Split('/', '\\'), out start);
            return kind != ArtifactKind.None && !IsSecondary(kind);
        }

        /// <summary>Computer name of the newest event in the first readable log; empty when there is none.</summary>
        public static string ReadHostname(WindowsTree tree)
        {
            if (tree == null) return "";
            foreach (KeyValuePair<string, string> log in tree.EventLogs.Take(3))
            {
                string name = EventLogFilteredCsvExporter.ReadNewestComputerName(log.Value);
                if (name.Length > 0) return Clean(name);
            }
            return "";
        }

        /// <summary>The label this tool gives a log, from a file name that may carry the escapes of a collector.</summary>
        internal static string GetLogLabel(string fileName)
        {
            string name = Path.GetFileNameWithoutExtension(Unescape(fileName));
            name = name.Replace("%4", "_");
            const string prefix = "Microsoft-Windows-";
            return name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ? name.Substring(prefix.Length) : name;
        }

        // Archives are unpacked with %XXXX for characters that are not safe, including the percent sign, and
        // Velociraptor writes a percent sign as %25.
        private static string Unescape(string name)
        {
            return (name ?? "").Replace("%0025", "%").Replace("%25", "%");
        }

        // This tool writes these at the top of a case. The same names inside a copied drive mean nothing.
        private static bool IsCollectorOutput(string[] parts)
        {
            string name = parts[parts.Length - 1];
            bool hasName = Same(name, ArtifactNames.CollectionCoverageJson) ||
                (parts.Length > 1 && Same(parts[parts.Length - 2], "EventLogs") && name.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase));
            return hasName && !parts.Take(parts.Length - 1).Any(p => Same(p, "Windows") || Same(p, "Users") || Same(p, "ProgramData") ||
                DriveSegment.IsMatch(Unescape(p)) || ShadowDeviceSegment.IsMatch(Unescape(p)));
        }

        /// <param name="start">Index of the first part below the drive.</param>
        private static ArtifactKind Classify(string[] parts, out int start)
        {
            start = 0;
            int last = parts.Length - 1;
            if (last < 0) return ArtifactKind.None;
            string name = parts[last];
            // Anything below Windows/System32/Tasks/ is a scheduled task file and nothing else.
            if (name.Length > 0)
            {
                for (int i = 0; i + 3 <= last; i++)
                    if (Same(parts[i], "Windows") && Same(parts[i + 1], "System32") && Same(parts[i + 2], "Tasks"))
                    { start = i; return ArtifactKind.ScheduledTask; }
            }
            start = last - 8;
            if (start >= 0 && Same(parts[start], "Users") && parts[start+1].Length > 0 &&
                Same(parts[start+2], "AppData") && Same(parts[start+3], "Roaming") &&
                Same(parts[start+4], "Microsoft") && Same(parts[start+5], "Windows") && Same(parts[start+6], "Recent") &&
                ((Same(parts[last-1], "AutomaticDestinations") && name.EndsWith(".automaticDestinations-ms", StringComparison.OrdinalIgnoreCase)) ||
                 (Same(parts[last-1], "CustomDestinations") && name.EndsWith(".customDestinations-ms", StringComparison.OrdinalIgnoreCase))))
                return ArtifactKind.JumpList;
            if (name.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
            {
                for (int i = 0; i < last; i++)
                    if (Same(parts[i], "Users") && ((last == i + 3 && Same(parts[i+2], "Desktop")) ||
                        (last == i + 7 && Same(parts[i+2], "AppData") && Same(parts[i+3], "Roaming") && Same(parts[i+4], "Microsoft") && Same(parts[i+5], "Windows") && Same(parts[i+6], "Recent"))))
                    { start = i; return ArtifactKind.Lnk; }
            }
            start = last - 6;
            if (start >= 0 && Same(parts[start], "Users") && parts[start + 1].Length > 0 &&
                Same(parts[start + 2], "AppData") && Same(parts[start + 3], "Local") &&
                Same(parts[start + 4], "Microsoft") && Same(parts[start + 5], "Windows") &&
                Same(name, "UsrClass.dat") && !HasWindowsOldAncestor(parts, start))
                return ArtifactKind.UserClassHive;
            start = last - 4;
            if (EndsWithFolders(parts, "Windows", "System32", "winevt", "Logs") && name.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase)) return ArtifactKind.EventLog;
            start = last - 3;
            if (EndsWithFolders(parts, "Windows", "System32", "config") && Same(name, "SYSTEM")) return ArtifactKind.SystemHive;
            if (EndsWithFolders(parts, "Windows", "System32", "config") && Same(name, "SOFTWARE")) return ArtifactKind.SoftwareHive;
            if (EndsWithFolders(parts, "Windows", "System32", "config") && Same(name, "SAM")) return ArtifactKind.SamHive;
            if (start >= 0 && Same(parts[start], "Windows") && Same(parts[start + 1], "ServiceProfiles") &&
                parts[start + 2].Length > 0 && Same(name, "NTUSER.DAT"))
                return ArtifactKind.UserHive;
            if (EndsWithFolders(parts, "Windows", "System32", "sru") && Same(name, "SRUDB.dat")) return ArtifactKind.Srum;
            if (EndsWithFolders(parts, "Windows", "AppCompat", "Programs") && Same(name, "Amcache.hve")) return ArtifactKind.Amcache;
            start = last - 2;
            if (EndsWithFolders(parts, "Windows", "INF") && (IsSetupApiLogName(name) || IsOverlongSetupApiLogName(name)))
                return ArtifactKind.SetupApiLog;
            if (start >= 0 && Same(parts[start], "Users") && parts[start + 1].Length > 0 && Same(name, "NTUSER.DAT"))
                return ArtifactKind.UserHive;
            if (EndsWithFolders(parts, "Windows", "Prefetch") && name.EndsWith(".pf", StringComparison.OrdinalIgnoreCase)) return ArtifactKind.Prefetch;
            start = last;
            if (Same(name, MftName) && (last == 0 || IsVolumeSegment(parts[last - 1]))) return ArtifactKind.Mft;
            if (TryMatchUsnJournal(parts, out start) && (start == 0 || IsVolumeSegment(parts[start - 1]))) return ArtifactKind.UsnJournal;
            return ArtifactKind.None;
        }

        /// <summary>setupapi.dev.log or a rotated copy such as setupapi.dev.20240824_051237.log (any case).</summary>
        internal static bool IsSetupApiLogName(string fileName)
        {
            string name = fileName ?? "";
            if (Same(name, SetupApiLogName)) return true;
            const string prefix = "setupapi.dev.";
            return name.Length > prefix.Length + 4 && name.Length <= MaxSetupApiLogNameChars &&
                name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
                name.EndsWith(".log", StringComparison.OrdinalIgnoreCase) &&
                name.IndexOf('/') < 0 && name.IndexOf('\\') < 0;
        }

        /// <summary>
        /// A setupapi.dev.*.log name rejected only because it is longer than 128 characters. Intake lists such files
        /// as skipped logs (incomplete marker, cache identity, warning) instead of ignoring them.
        /// </summary>
        internal static bool IsOverlongSetupApiLogName(string fileName)
        {
            string name = fileName ?? "";
            return name.Length > MaxSetupApiLogNameChars &&
                name.StartsWith("setupapi.dev.", StringComparison.OrdinalIgnoreCase) &&
                name.EndsWith(".log", StringComparison.OrdinalIgnoreCase) &&
                name.IndexOf('/') < 0 && name.IndexOf('\\') < 0;
        }

        internal static bool IsUsnJournalFileName(string fileName)
        {
            string name = UnescapeUsnName(fileName);
            return Same(name, "$J") || Same(name, "$UsnJrnl:$J") || Same(name, "$UsnJrnl_$J");
        }

        private static bool TryMatchUsnJournal(string[] parts, out int start)
        {
            start = 0;
            int last = parts.Length - 1;
            if (last < 0) return false;
            string name = UnescapeUsnName(parts[last]);
            if (Same(name, "$J"))
            {
                if (last >= 2 && Same(parts[last - 2], "$Extend") && Same(parts[last - 1], "$UsnJrnl"))
                { start = last - 2; return true; }
                if (last >= 1 && (Same(parts[last - 1], "$Extend") || Same(parts[last - 1], "$UsnJrnl")))
                { start = last - 1; return true; }
                start = last;
                return true;
            }
            if (Same(name, "$UsnJrnl:$J") || Same(name, "$UsnJrnl_$J"))
            {
                if (last >= 1 && Same(parts[last - 1], "$Extend"))
                { start = last - 1; return true; }
                start = last;
                return true;
            }
            return false;
        }

        private static string UnescapeUsnName(string name)
        {
            return Unescape(name)
                .Replace("%003A", ":").Replace("%003a", ":")
                .Replace("%3A", ":").Replace("%3a", ":");
        }

        private static bool HasWindowsOldAncestor(string[] parts, int start)
        {
            for (int i = 0; i < start; i++)
                if (Same(parts[i], "Windows.old")) return true;
            return false;
        }

        private static bool IsVolumeSegment(string part)
        {
            string name = Unescape(part).Replace("%003A", "%3A").Replace("%003a", "%3A");
            return DriveSegment.IsMatch(name) || ShadowDeviceSegment.IsMatch(name);
        }

        private static bool EndsWithFolders(string[] parts, params string[] folders)
        {
            int start = parts.Length - 1 - folders.Length;
            if (start < 0) return false;
            for (int i = 0; i < folders.Length; i++)
                if (!Same(parts[start + i], folders[i])) return false;
            return true;
        }

        private static bool TryAddToInstallation(Dictionary<string, Volume> volumes, Artifact artifact, int start)
        {
            Volume volume;
            string container = string.Join("/", artifact.Parts.Take(start).ToArray());
            if (!volumes.TryGetValue(container + "\n", out volume) || volume.OnlyJumpListsOrTasks) return false;
            volume.Artifacts.Add(artifact);
            return true;
        }

        private static void AddToVolume(Dictionary<string, Volume> volumes, Artifact artifact, int start)
        {
            string[] parts = artifact.Parts;
            string drive = "";
            int container = start;
            if (start > 0 && IsVolumeSegment(parts[start - 1]))
            {
                container--;
                string segment = Unescape(parts[start - 1]).Replace("%003A", "%3A").Replace("%003a", "%3A");
                Match letter = DriveSegment.Match(segment);
                drive = letter.Success ? letter.Groups["letter"].Value.ToUpperInvariant() : segment;
            }
            bool isShadowCopy = parts.Take(start).Select(Unescape).Any(p => ShadowFolderSegment.IsMatch(p) || ShadowDeviceSegment.IsMatch(p));
            // Velociraptor can take the files of one host through several accessors.
            if (container > 1 && Same(parts[container - 2], "uploads") && VelociraptorAccessors.Contains(parts[container - 1], StringComparer.OrdinalIgnoreCase))
                container--;

            string containerPath = string.Join("/", parts.Take(container).ToArray());
            string key = containerPath + "\n" + drive;
            Volume volume;
            if (!volumes.TryGetValue(key, out volume))
                volumes[key] = volume = new Volume { Container = containerPath, Drive = drive, IsShadowCopy = isShadowCopy };
            volume.Artifacts.Add(artifact);
        }

        // The case loader opens a lone top folder (a single "C" folder or ZIP entry) as the evidence root, so that drive
        // folder is no longer part of the file paths. Only that unwrapped name counts: a folder the analyst opened
        // directly is a case name, not a drive.
        internal static string ResolveDriveLetter(string unwrappedFolderName, string container, string drive)
        {
            if (string.IsNullOrEmpty(drive) && string.IsNullOrEmpty(container) && !string.IsNullOrEmpty(unwrappedFolderName))
            {
                string leaf = unwrappedFolderName;
                Match letter = leaf == null ? Match.Empty : DriveSegment.Match(Unescape(leaf).Replace("%003A", "%3A").Replace("%003a", "%3A"));
                if (letter.Success) drive = letter.Groups["letter"].Value.ToUpperInvariant();
            }
            return drive != null && drive.Length == 1 && drive[0] >= 'A' && drive[0] <= 'Z' ? drive : "";
        }

        private static WindowsTree BuildTree(string evidenceRoot, Volume volume, List<string> warnings, string unwrappedFolderName)
        {
            var copies = new List<string>();
            Func<Artifact, string> locate = a => Path.Combine(evidenceRoot, a.File.RelPath.Replace('/', '\\'));
            Func<IEnumerable<Artifact>, Artifact> chooseArtifact = delegate(IEnumerable<Artifact> candidates)
            {
                List<Artifact> sorted = candidates.OrderByDescending(a => a.File.SizeBytes).ThenBy(a => a.OriginalPath, StringComparer.OrdinalIgnoreCase).ToList();
                if (sorted.Count == 0) return null;
                copies.AddRange(sorted.Skip(1).Where(a => string.IsNullOrEmpty(a.File.Sha256) || !Same(a.File.Sha256, sorted[0].File.Sha256)).Select(a => a.OriginalPath));
                return sorted[0];
            };
            Func<IEnumerable<Artifact>, string> choose = candidates =>
            {
                Artifact selected = chooseArtifact(candidates);
                return selected == null ? null : locate(selected);
            };
            ILookup<ArtifactKind, Artifact> byKind = volume.Artifacts.ToLookup(a => a.Kind);
            Artifact systemHive = chooseArtifact(byKind[ArtifactKind.SystemHive]);
            Artifact softwareHive = chooseArtifact(byKind[ArtifactKind.SoftwareHive]);
            Artifact samHive = chooseArtifact(byKind[ArtifactKind.SamHive]);
            Artifact usnJournal = chooseArtifact(byKind[ArtifactKind.UsnJournal]);
            var tree = new WindowsTree
            {
                MftPath = choose(byKind[ArtifactKind.Mft]),
                UsnJournalPath = usnJournal == null ? null : locate(usnJournal),
                UsnJournalOriginalPath = usnJournal == null ? null : usnJournal.OriginalPath,
                SystemHivePath = systemHive == null ? null : locate(systemHive),
                SystemHiveOriginalPath = systemHive == null ? null : systemHive.OriginalPath,
                SoftwareHivePath = softwareHive == null ? null : locate(softwareHive),
                SamHivePath = samHive == null ? null : locate(samHive),
                SoftwareHiveOriginalPath = softwareHive == null ? null : softwareHive.OriginalPath,
                SamHiveOriginalPath = samHive == null ? null : samHive.OriginalPath,
                DriveLetter = ResolveDriveLetter(unwrappedFolderName, volume.Container, volume.Drive),
                AmcachePath = choose(byKind[ArtifactKind.Amcache]),
                SrumPath = choose(byKind[ArtifactKind.Srum])
            };

            foreach (IGrouping<string, Artifact> prefetch in byKind[ArtifactKind.Prefetch].GroupBy(a => a.Name, StringComparer.OrdinalIgnoreCase))
                tree.PrefetchFiles.Add(choose(prefetch));

            int excess = 0;
            foreach (Artifact item in byKind[ArtifactKind.JumpList].OrderBy(artifact => artifact.OriginalPath, StringComparer.OrdinalIgnoreCase))
            {
                if (tree.JumpListFiles.Count >= 2000) { excess++; continue; }
                int start;
                Classify(item.Parts, out start);
                tree.JumpListFiles.Add(new TreeLnkFile {
                    FilePath = locate(item),
                    Profile = item.Parts[start+1],
                    OriginalPath = item.OriginalPath,
                    RelativePath = string.Join("\\", item.Parts.Skip(start).ToArray())
                });
            }
            if (excess > 0) warnings.Add("Jump List intake skipped " + excess + " files (limit: 2,000 files).");
            int skipped = 0;
            foreach (Artifact a in byKind[ArtifactKind.Lnk].OrderBy(a => a.OriginalPath, StringComparer.OrdinalIgnoreCase))
            {
                if (tree.LnkFiles.Count >= 5000) { skipped++; continue; }
                int start; Classify(a.Parts, out start);
                tree.LnkFiles.Add(new TreeLnkFile { FilePath = locate(a), Profile = a.Parts[start+1], OriginalPath = a.OriginalPath, RelativePath = string.Join("\\", a.Parts.Skip(start).ToArray()) });
            }
            if (skipped > 0) warnings.Add("LNK intake skipped " + skipped + " files (limit: 5,000 files).");
            AddScheduledTasks(tree, byKind[ArtifactKind.ScheduledTask], locate, warnings);
            AddUserHiveList(tree.UserHives, byKind[ArtifactKind.UserHive], 2, "User hive", chooseArtifact, locate, warnings);
            AddUserHiveList(tree.UserClassHives, byKind[ArtifactKind.UserClassHive], 6, "User class hive", chooseArtifact, locate, warnings);
            AddSetupApiLogs(tree, byKind[ArtifactKind.SetupApiLog], chooseArtifact, locate, warnings);
            Dictionary<string, List<Artifact>> logs = byKind[ArtifactKind.EventLog].GroupBy(a => GetLogLabel(a.Name), StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
            foreach (string label in LogLabels)
            {
                List<Artifact> candidates;
                if (!logs.TryGetValue(label, out candidates)) continue;
                tree.EventLogs.Add(new KeyValuePair<string, string>(label, choose(candidates)));
                logs.Remove(label);
            }
            if (logs.Count > 0)
                warnings.Add(logs.Count + " of " + (logs.Count + tree.EventLogs.Count) + " event logs were not read, because they rarely help an investigation, for example " +
                    string.Join(", ", logs.Keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase).Take(MaxReportedNames).Select(Clean).ToArray()) +
                    ". Examine them with another tool if they matter.");
            if (copies.Count > 0)
                warnings.Add(copies.Count + " further copy or copies of artifacts with other content were not read; the largest copy was used: " +
                    string.Join(", ", copies.Take(MaxReportedNames).Select(Clean).ToArray()) + ".");
            return tree;
        }

        private static void AddScheduledTasks(WindowsTree tree, IEnumerable<Artifact> tasks,
            Func<Artifact, string> locate, List<string> warnings)
        {
            int skipped = 0;
            foreach (Artifact item in tasks.OrderBy(a => a.OriginalPath, StringComparer.OrdinalIgnoreCase))
            {
                if (tree.ScheduledTaskFiles.Count >= 5000) { skipped++; continue; }
                int start;
                Classify(item.Parts, out start);
                tree.ScheduledTaskFiles.Add(new TreeTaskFile
                {
                    FilePath = locate(item),
                    OriginalPath = item.OriginalPath,
                    RelativePath = string.Join("\\", item.Parts.Skip(start).ToArray())
                });
            }
            if (skipped > 0) warnings.Add("Scheduled task intake skipped " + skipped + " files (limit: 5,000 files).");
        }

        // The current log is always kept; rotated copies are kept oldest first by the rotation time in their name
        // (setupapi.dev.YYYYMMDD_HHMMSS.log, other names after those), so the cap keeps the earliest installs.
        // The files are listed in that order with the current log last, so they are read oldest first.
        private static void AddSetupApiLogs(WindowsTree tree, IEnumerable<Artifact> logs,
            Func<IEnumerable<Artifact>, Artifact> chooseArtifact, Func<Artifact, string> locate, List<string> warnings)
        {
            var selected = new List<Artifact>();
            var tooLarge = new List<Artifact>();
            List<Artifact> longNames = logs.Where(a => IsOverlongSetupApiLogName(a.Name))
                .OrderBy(a => a.OriginalPath, StringComparer.OrdinalIgnoreCase).ToList();
            if (longNames.Count > 0)
            {
                tree.SetupApiSkippedLogs.AddRange(longNames.Select(a => a.OriginalPath));
                warnings.Add("SetupAPI device log intake skipped " + longNames.Count + " file(s) with names over " + MaxSetupApiLogNameChars +
                    " characters: " + string.Join(", ", longNames.Take(MaxReportedNames)
                        .Select(a => ShellItemHelpers.BoundAndSanitize(a.Name, 64) + "...").ToArray()) + ".");
            }
            foreach (IGrouping<string, Artifact> group in logs.Where(a => !IsOverlongSetupApiLogName(a.Name))
                .GroupBy(a => a.Name, StringComparer.OrdinalIgnoreCase))
            {
                // The size limit comes before the choice among copies, so an oversize copy never displaces a usable one.
                List<Artifact> usable = group.Where(a => a.File.SizeBytes <= MaxSetupApiLogBytes).ToList();
                tooLarge.AddRange(group.Where(a => a.File.SizeBytes > MaxSetupApiLogBytes));
                if (usable.Count == 0)
                {
                    tree.SetupApiSkippedLogs.AddRange(group.Select(a => a.OriginalPath));
                    continue;
                }
                Artifact chosen = chooseArtifact(usable);
                if (chosen != null) selected.Add(chosen);
            }
            if (tooLarge.Count > 0)
                warnings.Add("SetupAPI device log intake skipped " + tooLarge.Count + " file(s) larger than 64 MiB: " +
                    string.Join(", ", tooLarge.OrderBy(a => a.OriginalPath, StringComparer.OrdinalIgnoreCase)
                        .Take(MaxReportedNames).Select(a => Clean(a.OriginalPath)).ToArray()) + ".");
            List<Artifact> current = selected.Where(a => Same(a.Name, SetupApiLogName)).ToList();
            List<Artifact> rotated = selected.Where(a => !Same(a.Name, SetupApiLogName))
                .OrderBy(a => SetupApiRotationStamp(a.Name) == null ? 1 : 0)
                .ThenBy(a => SetupApiRotationStamp(a.Name) ?? "", StringComparer.Ordinal)
                .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
                .ThenBy(a => a.OriginalPath, StringComparer.OrdinalIgnoreCase).ToList();
            int room = Math.Max(0, MaxSetupApiLogs - current.Count);
            if (rotated.Count > room)
            {
                tree.SetupApiSkippedLogs.AddRange(rotated.Skip(room).Select(a => a.OriginalPath));
                warnings.Add("SetupAPI device log intake skipped " + (rotated.Count - room) +
                    " newer rotated file(s) (limit: 16 files; the oldest are kept for first install times).");
            }
            tree.SetupApiSkippedLogs.Sort(StringComparer.OrdinalIgnoreCase);
            foreach (Artifact item in rotated.Take(room).Concat(current))
            {
                int start;
                Classify(item.Parts, out start);
                tree.SetupApiLogFiles.Add(new TreeTaskFile
                {
                    FilePath = locate(item),
                    OriginalPath = item.OriginalPath,
                    RelativePath = string.Join("\\", item.Parts.Skip(start).ToArray())
                });
            }
        }

        /// <summary>The digits of <c>setupapi.dev.YYYYMMDD_HHMMSS.log</c> with a real date and time (sortable as text), else null.</summary>
        internal static string SetupApiRotationStamp(string fileName)
        {
            const string prefix = "setupapi.dev.", suffix = ".log";
            string name = fileName ?? "";
            if (name.Length != prefix.Length + 15 + suffix.Length ||
                !name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || !name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                return null;
            string stamp = name.Substring(prefix.Length, 15);
            for (int i = 0; i < stamp.Length; i++)
            {
                bool digit = stamp[i] >= '0' && stamp[i] <= '9';
                if (i == 8 ? stamp[i] != '_' : !digit) return null;
            }
            DateTime parsed;
            if (!DateTime.TryParseExact(stamp, "yyyyMMdd_HHmmss", System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None, out parsed))
                return null;
            return stamp.Remove(8, 1);
        }

        private static void AddUserHiveList(List<TreeUserHive> target, IEnumerable<Artifact> hives,
            int profileOffsetFromEnd, string warningLabel,
            Func<IEnumerable<Artifact>, Artifact> chooseArtifact, Func<Artifact, string> locate, List<string> warnings)
        {
            var selected = new List<Artifact>();
            foreach (IGrouping<string, Artifact> group in hives.GroupBy(UserHiveRelativeKey, StringComparer.OrdinalIgnoreCase))
            {
                Artifact chosen = chooseArtifact(group);
                if (chosen != null) selected.Add(chosen);
            }
            int skipped = 0;
            foreach (Artifact item in selected.OrderBy(a => a.OriginalPath, StringComparer.OrdinalIgnoreCase))
            {
                if (target.Count >= 256) { skipped++; continue; }
                int idx = item.Parts.Length - profileOffsetFromEnd;
                string rawProfile = idx >= 0 && idx < item.Parts.Length ? item.Parts[idx] : "";
                target.Add(new TreeUserHive
                {
                    FilePath = locate(item),
                    OriginalPath = item.OriginalPath,
                    ProfileName = DecodeProfileName(rawProfile)
                });
            }
            if (skipped > 0) warnings.Add(warningLabel + " intake skipped " + skipped + " files (limit: 256 files).");
        }

        private static string UserHiveRelativeKey(Artifact artifact)
        {
            int start;
            Classify(artifact.Parts, out start);
            return string.Join("/", artifact.Parts.Skip(start).ToArray());
        }

        private static string DecodeProfileName(string rawSegment)
        {
            if (string.IsNullOrEmpty(rawSegment)) return "";
            string decoded;
            return IR_Collect.Analysis.Correlation.Normalizers.TreeTaskPath.TryDecodeVelociraptorEscapes(rawSegment, out decoded)
                ? decoded : rawSegment;
        }

        private static string DescribeVolumes(IEnumerable<Volume> volumes)
        {
            List<string> names = volumes.Select(Describe).ToList();
            string text = string.Join(", ", names.Take(MaxReportedNames).ToArray());
            return names.Count > MaxReportedNames ? text + " and " + (names.Count - MaxReportedNames) + " more" : text;
        }

        private static string Describe(Volume volume)
        {
            string name = volume.Container + (volume.Container.Length > 0 && volume.Drive.Length > 0 ? "/" : "") + volume.Drive;
            return name.Length == 0 ? "the top folder" : "\"" + Clean(name) + "\"";
        }

        // Names come from the evidence.
        private static string Clean(string name)
        {
            var text = new System.Text.StringBuilder();
            foreach (char c in name)
            {
                if (text.Length >= 120) { text.Append("..."); break; }
                text.Append(char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format ? '?' : c);
            }
            return text.ToString();
        }

        private static bool Same(string a, string b)
        {
            return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }
    }
}
