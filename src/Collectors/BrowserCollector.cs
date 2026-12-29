using System;
using System.IO;
using System.Collections.Generic;

namespace IR_Collect.Collectors
{
    public static class BrowserCollector
    {
        internal const int MaxChromiumProfiles = 100;

        public static void CollectBrowserHistory(string outputDir)
        {
            var failures = new List<string>();
            using (var warnings = new SystemCollector.FolderWarnings())
            try
            {
                Console.WriteLine("[*] Collecting Browser History...");
                string browserDir = Path.Combine(outputDir, "Browsers");
                Directory.CreateDirectory(browserDir);

                foreach (UserProfileInfo profile in UserProfileHelper.GetUserProfiles())
                {
                    string username = profile.UserName;
                    string userDir = profile.ProfilePath;
                    // One user's profiles cannot use up the step budget for everyone.
                    using (NoFollowSourceCopy.ForUser(userDir, NoFollowSourceCopy.BrowserUserBudget))
                    {
                        var browsers = new Dictionary<string, string>
                        {
                            { "Chrome", "AppData\\Local\\Google\\Chrome\\User Data" },
                            { "Edge", "AppData\\Local\\Microsoft\\Edge\\User Data" },
                            { "Brave", "AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data" },
                            { "Vivaldi", "AppData\\Local\\Vivaldi\\User Data" }
                        };

                        foreach (var b in browsers)
                        {
                            CollectChromiumProfiles(Path.Combine(userDir, b.Value), b.Key, username, browserDir, failures);
                        }

                        CollectSingleHistory(Path.Combine(userDir, "AppData\\Roaming\\Opera Software\\Opera Stable\\History"),
                            Path.Combine(browserDir, string.Format("Opera_{0}_History", SanitizeFilePart(username))), failures);
                        CollectSingleHistory(Path.Combine(userDir, "AppData\\Roaming\\Opera Software\\Opera GX Stable\\History"),
                            Path.Combine(browserDir, string.Format("OperaGX_{0}_History", SanitizeFilePart(username))), failures);

                        string firefoxProfiles = Path.Combine(userDir, "AppData\\Roaming\\Mozilla\\Firefox\\Profiles");
                        if (SystemCollector.AcceptLocalFolder(firefoxProfiles) && Directory.Exists(firefoxProfiles))
                        {
                            foreach (string firefoxProfileDir in Directory.GetDirectories(firefoxProfiles))
                            {
                                if (!warnings.Accept(firefoxProfileDir) || SystemCollector.IsReparseDirectory(File.GetAttributes(firefoxProfileDir))) continue;
                                string placesPath = Path.Combine(firefoxProfileDir, "places.sqlite");
                                if (File.Exists(placesPath))
                                {
                                    string profileName = Path.GetFileName(firefoxProfileDir);
                                    CopyBrowserDatabase(placesPath, Path.Combine(browserDir, string.Format("Firefox_{0}_{1}_places.sqlite", SanitizeFilePart(username), SanitizeFilePart(profileName))), failures);
                                }
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine(string.Format("[!] Error collecting browser history: {0}", ex.Message));
                failures.Add(ex.Message);
            }
            if (failures.Count > 0)
            {
                throw new InvalidOperationException("Browser history collection incomplete: " + failures[0]);
            }
        }

        internal static List<string> EnumerateChromiumHistoryFiles(string userDataDir)
        {
            var files = new List<string>();
            if (string.IsNullOrEmpty(userDataDir) || !SystemCollector.AcceptLocalFolder(userDataDir) || !Directory.Exists(userDataDir)) return files;

            using (var warnings = new SystemCollector.FolderWarnings())
            try
            {
                int overLimit = 0;
                foreach (string profileDir in Directory.GetDirectories(userDataDir))
                {
                    if (!warnings.Accept(profileDir) || SystemCollector.IsReparseDirectory(File.GetAttributes(profileDir))) continue;
                    string historyPath = Path.Combine(profileDir, "History");
                    if (!File.Exists(historyPath)) continue;
                    // A user can create any number of profile folders; the rest is a coverage gap.
                    if (files.Count >= MaxChromiumProfiles) { overLimit++; continue; }
                    files.Add(historyPath);
                }
                if (overLimit > 0)
                {
                    NoFollowSourceCopy.CountProfilesOverLimit(overLimit);
                    Console.WriteLine(string.Format("   [!] {0} Chromium profiles over the limit of {1} skipped in {2}", overLimit, MaxChromiumProfiles, userDataDir));
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine(string.Format("   [!] Failed to enumerate Chromium profiles in {0}: {1}", userDataDir, ex.Message));
            }

            return files;
        }

        private static void CollectChromiumProfiles(string userDataDir, string browserName, string username, string browserDir, List<string> failures)
        {
            foreach (string historyPath in EnumerateChromiumHistoryFiles(userDataDir))
            {
                string profileName = Path.GetFileName(Path.GetDirectoryName(historyPath));
                string destName = string.Equals(profileName, "Default", StringComparison.OrdinalIgnoreCase)
                    ? string.Format("{0}_{1}_History", browserName, SanitizeFilePart(username))
                    : string.Format("{0}_{1}_{2}_History", browserName, SanitizeFilePart(username), SanitizeFilePart(profileName));
                CopyBrowserDatabase(historyPath, Path.Combine(browserDir, destName), failures);
            }
        }

        private static void CollectSingleHistory(string source, string dest, List<string> failures)
        {
            if (SystemCollector.AcceptLocalFolder(Path.GetDirectoryName(source)) && File.Exists(source))
                CopyBrowserDatabase(source, dest, failures);
        }

        private static string SanitizeFilePart(string value)
        {
            if (string.IsNullOrEmpty(value)) return "user";
            foreach (char c in Path.GetInvalidFileNameChars())
                value = value.Replace(c.ToString(), "_");
            return value.Replace(" ", "_");
        }

        internal static string[] GetSqliteSidecarPaths(string source)
        {
            return new string[]
            {
                source + "-wal",
                source + "-shm",
                source + "-journal"
            };
        }

        private static void CopyBrowserDatabase(string source, string dest, List<string> failures)
        {
            string written = CopyFileSafe(source, dest, failures);
            if (written == null) return;
            foreach (string sidecar in GetSqliteSidecarPaths(source))
            {
                if (!File.Exists(sidecar)) continue;
                // Sidecars follow the name the database actually got, so SQLite still pairs them.
                CopyOptionalSidecar(sidecar, written + sidecar.Substring(source.Length), failures);
            }
        }

        /// <summary>
        /// Copies one browser file without following links (see NoFollowSourceCopy); a file locked by a running
        /// browser is read with read/write sharing. Returns the written path, or null when nothing was copied.
        /// Refused links and oversize files are coverage gaps, not step failures.
        /// </summary>
        private static string CopyFileSafe(string source, string dest, List<string> failures)
        {
            string written, error;
            SourceCopyOutcome outcome = NoFollowSourceCopy.Copy(source, dest, NoFollowSourceCopy.BrowserMaxBytes,
                NoFollowSourceCopy.BrowserStepBudget, true, out written, out error);
            switch (outcome)
            {
                case SourceCopyOutcome.Copied:
                    Console.WriteLine(string.Format("   [+] Collected: {0}", Path.GetFileName(written)));
                    return written;
                case SourceCopyOutcome.Missing:
                    return null;
                case SourceCopyOutcome.RefusedLink:
                    Console.WriteLine(string.Format("   [!] Skipped link or reparse point: {0}", source));
                    return null;
                case SourceCopyOutcome.TooLarge:
                case SourceCopyOutcome.Sparse:
                case SourceCopyOutcome.OverBudget:
                case SourceCopyOutcome.LowSpace:
                    Console.WriteLine(string.Format("   [!] Skipped ({0}): {1}", error, source));
                    return null;
                default:
                    Console.WriteLine(string.Format("   [!] Failed to copy {0}: {1}", source, error));
                    if (failures != null) failures.Add(source + ": " + error);
                    return null;
            }
        }

        private static void CopyOptionalSidecar(string source, string dest, List<string> failures)
        {
            try
            {
                CopyFileSafe(source, dest, failures);
            }
            catch (Exception ex)
            {
                Console.WriteLine(string.Format("   [!] Failed to copy sidecar {0}: {1}", source, ex.Message));
                if (failures != null) failures.Add(source + ": " + ex.Message);
            }
        }
    }
}

