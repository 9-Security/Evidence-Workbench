using System;
using System.IO;
using System.Collections.Generic;
using System.Text;
using Microsoft.Win32;
using IR_Collect.Utils;

namespace IR_Collect.Collectors
{
    public static partial class UserActivityCollector
    {
        public static void CollectRecentFiles(string outputDir)
        {
            CollectRecentFiles(outputDir, BuildRecentRoots(UserProfileHelper.GetUserProfiles()));
        }

        /// <summary>
        /// Recent and Desktop of each profile. Without profiles, the current user's Recent and Desktop folders, named
        /// after the leaf of the current profile folder like the profiles are (not Environment.UserName, which can
        /// differ from the folder name, for example after a rename or for a domain profile).
        /// </summary>
        internal static List<RecentScanRoot> BuildRecentRoots(List<UserProfileInfo> profiles)
        {
            var roots = new List<RecentScanRoot>();
            if (profiles == null || profiles.Count == 0)
            {
                UserProfileInfo current = UserProfileHelper.CurrentProfileFallback();
                string user = current != null ? current.UserName : "";
                roots.Add(new RecentScanRoot { User = user, RecentOnly = true, Folder = Environment.GetFolderPath(Environment.SpecialFolder.Recent, Environment.SpecialFolderOption.DoNotVerify) });
                roots.Add(new RecentScanRoot { User = user, RecentOnly = false, Folder = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolderOption.DoNotVerify) });
            }
            else
            {
                foreach (UserProfileInfo profile in profiles)
                {
                    roots.Add(new RecentScanRoot { User = profile.UserName, RecentOnly = true, Folder = Path.Combine(profile.ProfilePath, "AppData\\Roaming\\Microsoft\\Windows\\Recent") });
                    roots.Add(new RecentScanRoot { User = profile.UserName, RecentOnly = false, Folder = Path.Combine(profile.ProfilePath, "Desktop") });
                }
            }
            return roots;
        }

        /// <summary>
        /// Writes recent_files.csv, copies each .lnk into a new LnkFiles folder under a unique user_parent_name and
        /// records the copies in lnk_files.csv. The output folder is never scanned (by path and by volume/file
        /// identity), so a collection saved under a profile's Desktop does not copy its own output.
        /// </summary>
        internal static void CollectRecentFiles(string outputDir, List<RecentScanRoot> roots)
        {
            var stats = new LnkCopyStats();
            var counters = new ScanCounters();
            SetRecentFilesCoverage(null, null);
            try
            {
                Console.WriteLine("[*] Collecting Recent Files List & LNK Copy...");
                string csvPath = Path.Combine(outputDir, ArtifactNames.RecentFilesCsv);
                // Creates LnkFiles (fails when it already exists) and lnk_files.csv before anything is scanned.
                using (LnkCopier copier = LnkCopier.Create(outputDir, stats))
                using (StreamWriter sw = new StreamWriter(csvPath, false, new System.Text.UTF8Encoding(false)))
                {
                    sw.WriteLine("FileName,Extension,LastModified,Created,Directory");
                    var context = new RecentScanContext
                    {
                        Csv = sw,
                        Copier = copier,
                        ExcludedKey = FolderKey(outputDir),
                        ExcludedIdentity = copier.OutputIdentity,
                        Counters = counters
                    };
                    string lastUser = null;
                    foreach (RecentScanRoot root in roots ?? new List<RecentScanRoot>())
                    {
                        if (root == null || string.IsNullOrEmpty(root.Folder)) continue;
                        copier.User = root.User ?? "";
                        if (!string.Equals(lastUser, copier.User, StringComparison.Ordinal))
                        {
                            Console.WriteLine("    > Scanning User: " + copier.User);
                            lastUser = copier.User;
                        }
                        try
                        {
                            if (SystemCollector.AcceptLocalFolder(root.Folder) && Directory.Exists(root.Folder))
                                ProcessDirectory(root.Folder, context, root.RecentOnly);
                        }
                        catch (Exception ex)
                        {
                            CountScanError(ex, counters);
                            if (counters.Total <= 2) Logger.Warning("UserActivity " + (root.RecentOnly ? "recentPath" : "desktopPath") + ": " + ex.GetType().Name);
                        }
                    }
                }
                if (counters.Total > 0 || stats.Lost > 0)
                    Console.WriteLine("    (Skipped: {0} access denied, {1} path too long, {2} other errors, {3} shortcuts not copied)",
                        counters.AccessDenied, counters.PathTooLong, counters.Other, stats.Lost);
                Console.WriteLine(string.Format("[+] Recent files list saved to {0}", csvPath));
            }
            catch (Exception ex)
            {
                Console.WriteLine(string.Format("[!] Error collecting recent files: {0}", ex.Message));
                Logger.Warning("UserActivityCollector.CollectRecentFiles: " + ex.Message);
                throw;
            }
            finally
            {
                var gaps = stats.Gaps();
                // Folders or files the scan could not read are gaps too: their shortcuts were never seen.
                if (counters != null && counters.Total > 0)
                    gaps.Add("Not scanned: " + counters.AccessDenied + " access denied, " + counters.PathTooLong +
                        " path too long, " + counters.Other + " other (folders or files under Recent or Desktop).");
                SetRecentFilesCoverage(gaps, stats.Detail(counters));
            }
        }

        private static void ProcessDirectory(string dir, RecentScanContext context, bool recentFolderOnly)
        {
            using (var warnings = new SystemCollector.FolderWarnings())
                ProcessDirectory(dir, context, recentFolderOnly, warnings);
        }

        private static void ProcessDirectory(string dir, RecentScanContext context, bool recentFolderOnly, SystemCollector.FolderWarnings warnings)
        {
            try
            {
                // The collection output (or anything under it) is never scanned: it would copy the tool's own output.
                if (context.IsOutput(dir)) return;
                if (!warnings.Accept(dir)) return;
                foreach (string file in Directory.GetFiles(dir))
                {
                    string fileName = Path.GetFileName(file);
                    // Exclude system/hidden noise so Recent Files tab shows meaningful entries (LNK); avoid single desktop.ini row
                    if (fileName.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase) ||
                        fileName.Equals("Thumbs.db", StringComparison.OrdinalIgnoreCase))
                        continue;

                    bool isLnk = Path.GetExtension(file).Equals(".lnk", StringComparison.OrdinalIgnoreCase);
                    // In Recent folder per SPEC only LNK are "recent files"; skip non-LNK for CSV (still copy LNK below)
                    if (recentFolderOnly && !isLnk)
                        continue;

                    // Copy .lnk first so Lnk Files (Dump) is populated even when FileInfo fails (e.g. access denied on metadata)
                    if (isLnk) context.Copier.Copy(file);

                    try
                    {
                        FileInfo fi = new FileInfo(file);
                        string line = string.Format("\"{0}\",\"{1}\",\"{2}\",\"{3}\",\"{4}\"",
                            fi.Name,
                            fi.Extension,
                            fi.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss"),
                            fi.CreationTime.ToString("yyyy-MM-dd HH:mm:ss"),
                            fi.DirectoryName
                        );
                        context.Csv.WriteLine(line);
                    }
                    catch (Exception ex) { CountScanError(ex, context.Counters); }
                }

                foreach (DirectoryInfo entry in new DirectoryInfo(dir).EnumerateDirectories())
                {
                    if ((entry.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    string subDir = entry.FullName;
                    string subName = entry.Name;
                    // Jump List data (.automaticDestinations-ms, .customDestinations-ms) is collected and parsed in Jump Lists tab; skip here to reduce noise in Recent Files
                    if (subName.Equals("AutomaticDestinations", StringComparison.OrdinalIgnoreCase) ||
                        subName.Equals("CustomDestinations", StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (context.IsOutput(subDir)) continue;
                    ProcessDirectory(subDir, context, recentFolderOnly, warnings);
                }
            }
            catch (Exception ex) { CountScanError(ex, context.Counters); }
        }

        public static void CollectRecentModifications(string outputDir)
        {
            scannedFilesCount = 0;
            Console.WriteLine("[*] Collecting Files Created/Modified in Last 7 Days...");
            string csvPath = Path.Combine(outputDir, ArtifactNames.Filesystem7DaysCsv);
            DateTime limit = DateTime.Now.AddDays(-7);
            int count = 0;

            // Wall-clock budget so the recursive scan can't run away on a large profile (the recursive
            // walk + per-file SHA-256 of C:\Users + ProgramData can take tens of minutes on a dev box).
            // Configurable in Advanced -> Settings; 0 or negative = unlimited (full forensic scan). Truncation is logged honestly.
            int maxSeconds = ConfigManager.DefaultRecentFileScanMaxSeconds;
            try { int p; if (int.TryParse(new ConfigManager().Get("RecentFileScanMaxSeconds"), out p)) maxSeconds = p; } catch { }
            DateTime deadline = maxSeconds > 0 ? DateTime.UtcNow.AddSeconds(maxSeconds) : DateTime.MaxValue;
            bool truncated = false;

            try
            {
                using (StreamWriter sw = new StreamWriter(csvPath, false, new System.Text.UTF8Encoding(false)))
                {
                    sw.WriteLine("Path,Size,Created,Modified,Extension,SHA256");

                    var roots = new List<string>();
                    
                    // 1. Users Directory (Profiles)
                    string sysDrive = Path.GetPathRoot(Environment.SystemDirectory);
                    if (string.IsNullOrEmpty(sysDrive)) sysDrive = "C:\\";
                    
                    string usersLink = Path.Combine(sysDrive, "Users");
                    if ((SystemCollector.AcceptLocalFolder(usersLink) && Directory.Exists(usersLink))) roots.Add(usersLink);

                    // 2. Windows Temp
                    string winTemp = Path.Combine(Environment.GetEnvironmentVariable("SystemRoot"), "Temp");
                    if ((SystemCollector.AcceptLocalFolder(winTemp) && Directory.Exists(winTemp))) roots.Add(winTemp);

                    // 3. ProgramData (Optional but useful for malware persistence)
                    string progData = Path.Combine(sysDrive, "ProgramData");
                    if ((SystemCollector.AcceptLocalFolder(progData) && Directory.Exists(progData))) roots.Add(progData);

                    int skipAccessDenied = 0, skipPathTooLong = 0;
                    foreach (var root in roots)
                    {
                        Console.WriteLine("    > Scanning: " + root);
                        ScanRecursive(root, limit, sw, ref count, ref skipAccessDenied, ref skipPathTooLong, deadline, ref truncated);
                        if (truncated) break;
                    }
                    if (truncated)
                    {
                        sw.WriteLine(string.Format("\"[TRUNCATED: recent-file scan stopped to bound live-response time after ~{0}s / {1} files scanned; raise the recent-file scan budget in Advanced -> Settings (RecentFileScanMaxSeconds; 0 = unlimited) for a fuller scan]\",0,\"\",\"\",\"\",\"\"", maxSeconds, scannedFilesCount));
                        Console.WriteLine(string.Format("    (Scan truncated at {0}s budget: {1} files scanned, {2} recent files captured.)", maxSeconds, scannedFilesCount, count));
                    }
                    if (skipAccessDenied > 0 || skipPathTooLong > 0)
                        Console.WriteLine("    (Skipped: {0} access denied, {1} path too long)", skipAccessDenied, skipPathTooLong);
                }
                Console.WriteLine();
                Console.WriteLine(string.Format("    + Found {0} recent files.", count));
            }
            catch (Exception ex)
            {
                Console.WriteLine("    ! Error collecting recent modifications: " + ex.Message);
                Logger.Warning("UserActivityCollector.CollectRecentModifications: " + ex.Message);
                throw;
            }
        }

        // Limit global scan count to prevent infinite loops or huge delays
        private static int scannedFilesCount = 0;

        /// <summary>Iterative scan to avoid stack overflow on deep trees (e.g. C:\Users\...\node_modules).</summary>
        private static void ScanRecursive(string rootDir, DateTime limit, StreamWriter sw, ref int count, ref int skipAccessDenied, ref int skipPathTooLong, DateTime deadline, ref bool truncated)
        {
            var toProcess = new Queue<string>();
            toProcess.Enqueue(rootDir);

            int rejectedFolders = 0;
            try
            {
            while (toProcess.Count > 0 && scannedFilesCount <= 500000)
            {
                if (DateTime.UtcNow >= deadline) { truncated = true; return; }
                string dir = toProcess.Dequeue();
                try
                {
                    string folderStatus;
                    if (!SystemCollector.ValidateLocalFolder(dir, out folderStatus))
                    {
                        SystemCollector.RecordFolderRejection(folderStatus);
                        if (folderStatus != "Missing" && ++rejectedFolders <= 20)
                            Logger.Warning(folderStatus + ": skipped folder " + dir.Substring(0, Math.Min(dir.Length, 200)));
                        continue;
                    }
                    string[] files = Directory.GetFiles(dir);
                    scannedFilesCount += files.Length;
                    if (scannedFilesCount % 5000 == 0) Console.Write(".");

                    foreach (string f in files)
                    {
                        try
                        {
                            FileInfo fi = new FileInfo(f);
                            if (fi.LastWriteTime >= limit || fi.CreationTime >= limit)
                            {
                                string hash = "";
                                if (fi.Length < MaxHashBytes) hash = ComputeSha256(fi.FullName);
                                sw.WriteLine(string.Format("\"{0}\",{1},\"{2}\",\"{3}\",\"{4}\",\"{5}\"",
                                    fi.FullName.Replace("\"", "\"\""),
                                    fi.Length,
                                    fi.CreationTime.ToString("yyyy-MM-dd HH:mm:ss"),
                                    fi.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss"),
                                    fi.Extension,
                                    hash
                                ));
                                count++;
                            }
                        }
                        catch (UnauthorizedAccessException) { skipAccessDenied++; }
                        catch (PathTooLongException) { skipPathTooLong++; }
                        catch (Exception ex)
                        {
                            if (ex.Message != null && ex.Message.IndexOf("拒絕存取", StringComparison.OrdinalIgnoreCase) >= 0) skipAccessDenied++;
                            else if (ex.Message != null && (ex.Message.IndexOf("太長", StringComparison.OrdinalIgnoreCase) >= 0 || ex.Message.IndexOf("260", StringComparison.OrdinalIgnoreCase) >= 0)) skipPathTooLong++;
                        }
                    }

                    foreach (DirectoryInfo di in new DirectoryInfo(dir).EnumerateDirectories())
                    {
                        try
                        {
                            string d = di.FullName;
                            if ((di.Attributes & FileAttributes.ReparsePoint) != 0)
                                continue;
                            string name = di.Name;
                            if (name.Equals("INetCache", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("History", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("Temporary Internet Files", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("Cache", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("Code Cache", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("Cache_Data", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("CacheStorage", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("GPUCache", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("ShaderCache", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("GrShaderCache", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("DawnCache", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("Service Worker", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("Crashpad", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("node_modules", StringComparison.OrdinalIgnoreCase) ||
                                name.StartsWith("npm-", StringComparison.OrdinalIgnoreCase))
                                continue;
                            toProcess.Enqueue(d);
                        }
                        catch (UnauthorizedAccessException) { skipAccessDenied++; }
                        catch (PathTooLongException) { skipPathTooLong++; }
                        catch (Exception ex)
                        {
                            if (ex.Message != null && ex.Message.IndexOf("拒絕存取", StringComparison.OrdinalIgnoreCase) >= 0) skipAccessDenied++;
                            else if (ex.Message != null && (ex.Message.IndexOf("太長", StringComparison.OrdinalIgnoreCase) >= 0 || ex.Message.IndexOf("260", StringComparison.OrdinalIgnoreCase) >= 0)) skipPathTooLong++;
                        }
                    }
                }
                catch (UnauthorizedAccessException) { skipAccessDenied++; }
                catch (PathTooLongException) { skipPathTooLong++; }
                catch (Exception ex)
                {
                    if (ex.Message != null && ex.Message.IndexOf("拒絕存取", StringComparison.OrdinalIgnoreCase) >= 0) skipAccessDenied++;
                    else if (ex.Message != null && (ex.Message.IndexOf("太長", StringComparison.OrdinalIgnoreCase) >= 0 || ex.Message.IndexOf("260", StringComparison.OrdinalIgnoreCase) >= 0)) skipPathTooLong++;
                }
            }
            }
            finally
            {
                if (rejectedFolders > 20) Logger.Warning("ScanRecursive: suppressed " + (rejectedFolders - 20) + " additional folder warnings.");
            }
            // Hit the global file-count backstop (not just the time budget) -> also a truncation.
            if (scannedFilesCount > 500000) truncated = true;
        }

        // Test seam: run the bounded scan over an arbitrary root. maxSeconds: >0 = budget seconds,
        // 0 = unlimited, <0 = already-expired (forces immediate truncation).
        internal static void ScanRootForTest(string root, int maxSeconds, out int count, out bool truncated)
        {
            scannedFilesCount = 0;
            count = 0; truncated = false;
            int a = 0, p = 0;
            DateTime deadline = maxSeconds > 0 ? DateTime.UtcNow.AddSeconds(maxSeconds)
                : (maxSeconds == 0 ? DateTime.MaxValue : DateTime.UtcNow.AddSeconds(-1));
            string tmpCsv = Path.Combine(Path.GetTempPath(), "ircol_scan_" + Guid.NewGuid().ToString("N") + ".csv");
            try
            {
                using (var sw = new StreamWriter(tmpCsv, false, new System.Text.UTF8Encoding(false)))
                {
                    sw.WriteLine("Path,Size,Created,Modified,Extension,SHA256");
                    ScanRecursive(root, DateTime.Now.AddDays(-7), sw, ref count, ref a, ref p, deadline, ref truncated);
                }
            }
            finally { try { File.Delete(tmpCsv); } catch { } }
        }


        /// <summary>
        /// SHA-256 of a scanned file, or "" when it cannot be read. The file is opened without following links or
        /// reparse points (<see cref="SystemCollector.OpenModuleFile"/>), so a link planted in a profile cannot make the
        /// collector open another file or a network path; files of <see cref="MaxHashBytes"/> or more are not hashed.
        /// </summary>
        internal static string ComputeSha256(string file)
        {
            try
            {
                string status;
                using (var handle = SystemCollector.OpenModuleFile(file, out status, true))
                {
                    if (handle == null) return "";
                    using (var stream = new FileStream(handle, FileAccess.Read))
                    {
                        // Read-only sharing: no writer can extend the file while it is hashed.
                        if (stream.Length >= MaxHashBytes) return "";
                        using (var sha256 = System.Security.Cryptography.SHA256.Create())
                            return BitConverter.ToString(sha256.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
                    }
                }
            }
            catch (Exception)
            {
                // Locked or unreadable files keep an empty hash, as before; logging each would flood the log.
                return "";
            }
        }

        private const long MaxHashBytes = 50L * 1024 * 1024;
    }

    internal sealed class UserProfileInfo
    {
        public string Sid { get; set; }
        public string UserName { get; set; }
        public string ProfilePath { get; set; }
    }

    internal static class UserProfileHelper
    {
        private static readonly object _lock = new object();
        private static List<UserProfileInfo> _cachedProfiles;

        public static List<UserProfileInfo> GetUserProfiles()
        {
            lock (_lock)
            {
                if (_cachedProfiles == null)
                    _cachedProfiles = LoadProfiles();
                return new List<UserProfileInfo>(_cachedProfiles);
            }
        }

        /// <summary>
        /// The current user's profile, named after the leaf of its folder like <see cref="GetUserProfiles"/> names
        /// profiles; null when the folder is unknown. Used only when no profile could be enumerated.
        /// </summary>
        internal static UserProfileInfo CurrentProfileFallback()
        {
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify);
            if (string.IsNullOrEmpty(profile)) return null;
            string leaf = Path.GetFileName(profile.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            if (string.IsNullOrEmpty(leaf)) return null;
            return new UserProfileInfo { Sid = "", UserName = leaf, ProfilePath = profile };
        }

        /// <summary>The profiles, or the current profile (<see cref="CurrentProfileFallback"/>) when there are none.</summary>
        internal static List<UserProfileInfo> ProfilesOrCurrent(List<UserProfileInfo> profiles)
        {
            var list = profiles != null ? new List<UserProfileInfo>(profiles) : new List<UserProfileInfo>();
            if (list.Count == 0)
            {
                UserProfileInfo current = CurrentProfileFallback();
                if (current != null) list.Add(current);
            }
            return list;
        }

        public static string GetUserNameForPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";

            string fullPath;
            try { fullPath = Path.GetFullPath(path); }
            catch { return ExtractUsersFolderName(path); }

            string bestUser = "";
            int bestLen = -1;
            foreach (UserProfileInfo profile in GetUserProfiles())
            {
                string profileRoot = AppendDirectorySeparator(profile.ProfilePath);
                if (string.IsNullOrEmpty(profileRoot)) continue;
                if (fullPath.StartsWith(profileRoot, StringComparison.OrdinalIgnoreCase) && profileRoot.Length > bestLen)
                {
                    bestUser = profile.UserName ?? "";
                    bestLen = profileRoot.Length;
                }
            }

            if (!string.IsNullOrEmpty(bestUser)) return bestUser;
            return ExtractUsersFolderName(fullPath);
        }

        internal static bool AcceptProfilePath(string path, Func<string, bool> remote, Action<string> warn)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            if (!remote(path)) return true;
            warn("Skipped remote profile path: " + path.Substring(0, Math.Min(path.Length, 200)));
            return false;
        }

        private static List<UserProfileInfo> LoadProfiles()
        {
            var list = new List<UserProfileInfo>();
            var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                using (var warnings = new SystemCollector.FolderWarnings())
                using (RegistryKey profileList = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"))
                {
                    if (profileList != null)
                    {
                        foreach (string sid in profileList.GetSubKeyNames())
                        {
                            using (RegistryKey profile = profileList.OpenSubKey(sid))
                            {
                                if (profile == null) continue;
                                string profilePath = profile.GetValue("ProfileImagePath") as string;
                                if (string.IsNullOrEmpty(profilePath)) continue;
                                profilePath = Environment.ExpandEnvironmentVariables(profilePath).Trim();
                                if (!(warnings.Accept(profilePath) && Directory.Exists(profilePath))) continue;
                                if (!seenPaths.Add(profilePath)) continue;

                                string userName = Path.GetFileName(profilePath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                                if (string.IsNullOrEmpty(userName)) userName = sid;
                                list.Add(new UserProfileInfo { Sid = sid, UserName = userName, ProfilePath = profilePath });
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("UserProfileHelper.LoadProfiles: " + ex.Message);
            }

            string currentProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify);
            if (AcceptProfilePath(currentProfile, SystemCollector.IsRemoteModulePath, Logger.Warning) && (SystemCollector.AcceptLocalFolder(currentProfile) && Directory.Exists(currentProfile)) && seenPaths.Add(currentProfile))
            {
                string currentUser = Path.GetFileName(currentProfile.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                list.Add(new UserProfileInfo { Sid = "", UserName = currentUser, ProfilePath = currentProfile });
            }

            return list;
        }

        private static string AppendDirectorySeparator(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            string fullPath;
            try { fullPath = Path.GetFullPath(path); }
            catch { return ""; }

            if (!fullPath.EndsWith(Path.DirectorySeparatorChar.ToString()) &&
                !fullPath.EndsWith(Path.AltDirectorySeparatorChar.ToString()))
                fullPath += Path.DirectorySeparatorChar;
            return fullPath;
        }

        private static string ExtractUsersFolderName(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";

            string marker = Path.DirectorySeparatorChar + "Users" + Path.DirectorySeparatorChar;
            int idx = path.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                marker = Path.AltDirectorySeparatorChar + "Users" + Path.AltDirectorySeparatorChar;
                idx = path.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            }
            if (idx < 0) return "";

            int start = idx + marker.Length;
            int end = path.IndexOfAny(new char[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar }, start);
            if (end < 0) end = path.Length;
            if (end <= start) return "";
            return path.Substring(start, end - start);
        }
    }

}
