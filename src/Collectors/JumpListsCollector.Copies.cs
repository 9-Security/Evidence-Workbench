using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Utils;

namespace IR_Collect.Collectors
{
    /// <summary>Copying the Jump List files into JumpLists\ and listing them in jump_list_files.csv.</summary>
    public static partial class JumpListsCollector
    {
        /// <summary>
        /// Most Jump List files copied in one collection (and rows in jump_list_files.csv); below the analysis row limit
        /// (LiveLnkManifest.MaxRows), so a full manifest is still read. Users share it fairly (<see cref="FairShares"/>).
        /// </summary>
        internal const int MaxJumpListCopies = 10000;
        /// <summary>Jump list files live in the user profile and are attacker-writable: copies larger than this are kept but not parsed.</summary>
        private const long MaxJumpListBytes = 16L * 1024 * 1024;
#if INCLUDE_TESTS
        internal static int? CopyCapForTest;
        /// <summary>Called with each destination path just before the copy is made.</summary>
        internal static Action<string> BeforeCopyForTest;
        /// <summary>Called with each kept copy's path before it is listed and parsed (a throw simulates a processing failure).</summary>
        internal static Action<string> AfterCopyForTest;
        /// <summary>True for a folder whose listing should fail.</summary>
        internal static Func<string, bool> FailListingForTest;
        /// <summary>Called with the number of rows written; true makes the manifest writer throw on this row.</summary>
        internal static Func<int, bool> FailManifestRowForTest;
        /// <summary>Replaces the destination check of the copies.</summary>
        internal static Func<Microsoft.Win32.SafeHandles.SafeFileHandle, bool> ContainsForTest;
        /// <summary>A validation status to use for a folder instead of SystemCollector.ValidateLocalFolder; null validates.</summary>
        internal static Func<string, string> FolderStatusForTest;
#endif

        private static readonly object CoverageLock = new object();
        private static List<string> coverageGaps = new List<string>();

        /// <summary>Gaps of the last run (files not copied, a refused JumpLists folder), read once by the coverage report.</summary>
        internal static List<string> ConsumeCoverageGaps()
        {
            lock (CoverageLock)
            {
                List<string> gaps = coverageGaps;
                coverageGaps = new List<string>();
                return gaps;
            }
        }

        public static void Collect(string outputDir)
        {
            // Without enumerated profiles, the current profile (named after its folder like the others).
            Collect(outputDir, UserProfileHelper.ProfilesOrCurrent(UserProfileHelper.GetUserProfiles()));
        }

        /// <summary>One profile's Jump List files in copy order: Automatic and Custom interleaved, each by name.</summary>
        private sealed class UserFiles
        {
            internal UserProfileInfo Profile;
            internal readonly List<KeyValuePair<string, string>> Files = new List<KeyValuePair<string, string>>();
            internal int Next;
            internal int Untried { get { return Files.Count - Next; } }
        }

        /// <summary>
        /// Copies each profile's Jump List files into a new JumpLists\ folder as user_AutomaticDestinations_file /
        /// user_CustomDestinations_file (two users' files with the same AppID never collide), lists every copy in
        /// jump_list_files.csv (user, original path, source times) and writes jump_lists.csv from the copies.
        /// </summary>
        internal static void Collect(string outputDir, IList<UserProfileInfo> profiles)
        {
            Console.WriteLine("[*] Collecting Jump Lists...");
            var entries = new List<JumpListEntry>();
            var gaps = new List<string>();
            int errorCount = 0;
            // Each source is copied first (no-follow) and then parsed from the acquired copy, so the CSV and the
            // raw files come from the same bytes and the source is opened only once.
            CopyList copies = null;

            try
            {
                copies = CopyList.Open(outputDir, gaps, ref errorCount);
                if (copies != null) CopyAll(copies, profiles, entries, gaps, ref errorCount);
            }
            catch (Exception ex)
            {
                errorCount++;
                Logger.Error("Jump Lists Collect", ex);
                Console.WriteLine("Jump Lists Error: " + ex.Message);
            }
            finally
            {
                if (copies != null)
                {
                    copies.AddGaps(gaps);
                    if (!copies.Close()) errorCount++;
                }
                lock (CoverageLock) coverageGaps = gaps;
            }

            WriteCsv(outputDir, entries, ref errorCount);
            if (errorCount > 0)
                throw new InvalidOperationException("Jump Lists collection incomplete: " + errorCount + " error(s).");
        }

        private static void CopyAll(CopyList copies, IList<UserProfileInfo> profiles, List<JumpListEntry> entries, List<string> gaps, ref int errorCount)
        {
            var users = new List<UserFiles>();
            var unlisted = new List<string>();
            foreach (UserProfileInfo profile in profiles ?? new List<UserProfileInfo>())
            {
                var user = new UserFiles { Profile = profile };
                // Each folder is listed on its own, so a folder that cannot be listed costs only its own files.
                List<string> automatic = ListUserFolder(profile, "AutomaticDestinations", "*.automaticDestinations-ms", unlisted, ref errorCount);
                List<string> custom = ListUserFolder(profile, "CustomDestinations", "*.customDestinations-ms", unlisted, ref errorCount);
                for (int i = 0; i < Math.Max(automatic.Count, custom.Count); i++)
                {
                    if (i < automatic.Count) user.Files.Add(new KeyValuePair<string, string>(automatic[i], "Automatic"));
                    if (i < custom.Count) user.Files.Add(new KeyValuePair<string, string>(custom[i], "Custom"));
                }
                users.Add(user);
            }
            if (unlisted.Count > 0)
                gaps.Add("Jump List folders not listed (their files were not copied): " + unlisted.Count + " (examples: " +
                    string.Join(", ", unlisted.Take(3).ToArray()) + ").");
            int cap = MaxJumpListCopies;
#if INCLUDE_TESTS
            if (CopyCapForTest.HasValue) cap = CopyCapForTest.Value;
#endif
            // Rounds of fair shares over the files not tried yet: a file that left no copy on disk (oversized, a link,
            // locked, a copy removed after a failure) gives its slot back to the next round, within at most twice the
            // cap of attempts in all. A copy that exists keeps its slot even when listing or parsing it failed later.
            int copied = 0, attempts = 0, maxAttempts = 2 * cap, abandoned = 0;
            while (copied < cap && attempts < maxAttempts)
            {
                int[] shares = FairShares(users.Select(u => u.Untried).ToArray(), Math.Min(cap - copied, maxAttempts - attempts));
                if (shares.Sum() == 0) break;
                for (int i = 0; i < users.Count; i++)
                {
                    if (shares[i] == 0) continue;
                    UserFiles user = users[i];
                    try
                    {
                        using (NoFollowSourceCopy.ForUser(user.Profile.ProfilePath, NoFollowSourceCopy.JumpListUserBudget))
                            for (int j = 0; j < shares[i]; j++)
                            {
                                KeyValuePair<string, string> file = user.Files[user.Next++];
                                attempts++;
                                if (ParseJumpListFile(file.Key, copies, Path.GetFileNameWithoutExtension(file.Key), file.Value,
                                    user.Profile.UserName, entries, ref errorCount))
                                    copied++;
                            }
                    }
                    catch (Exception ex)
                    {
                        // Not retried: the user's remaining files are a gap (this also ends the rounds).
                        errorCount++;
                        abandoned += user.Untried;
                        user.Next = user.Files.Count;
                        Logger.Warning("JumpLists user dir: " + ex.Message);
                    }
                }
            }
            if (abandoned > 0) gaps.Add("Jump List files not copied: " + abandoned + " after an error in their user's folder.");
            int untried = users.Sum(u => u.Untried);
            if (untried > 0)
                gaps.Add("Jump List files not copied: " + untried + " over the " + cap.ToString("N0", CultureInfo.InvariantCulture) +
                    "-copy cap or the attempt limit (each user keeps an equal share, unused shares and the slots of files that " +
                    "could not be copied go to users with more files).");
        }

        /// <summary>
        /// Per-user copy counts within <paramref name="cap"/>: every user gets an equal share, and the shares users
        /// do not need go in turns to users with more files. The result never exceeds a user's count.
        /// </summary>
        internal static int[] FairShares(int[] counts, int cap)
        {
            var shares = new int[counts.Length];
            int left = cap;
            var open = new List<int>();
            for (int i = 0; i < counts.Length; i++) if (counts[i] > 0) open.Add(i);
            while (left > 0 && open.Count > 0)
            {
                int each = Math.Max(1, left / open.Count);
                foreach (int i in open)
                {
                    int give = Math.Min(Math.Min(each, counts[i] - shares[i]), left);
                    shares[i] += give;
                    left -= give;
                    if (left == 0) break;
                }
                open.RemoveAll(i => shares[i] >= counts[i]);
            }
            return shares;
        }

        /// <summary>A Jump List folder that exists but failed the local folder validation; the message is its status.</summary>
        private sealed class FolderRefusedException : IOException
        {
            internal FolderRefusedException(string status) : base(status) { }
        }

        /// <summary>One Jump List folder of a profile; a folder that cannot be listed is noted and gives no files.</summary>
        private static List<string> ListUserFolder(UserProfileInfo profile, string folder, string pattern, List<string> unlisted, ref int errorCount)
        {
            try
            {
                return ListFiles(Path.Combine(profile.ProfilePath, "AppData\\Roaming\\Microsoft\\Windows\\Recent", folder), pattern);
            }
            catch (Exception ex)
            {
                errorCount++;
                unlisted.Add((profile.UserName ?? "") + "\\" + folder + ": " +
                    (ex is FolderRefusedException ? "refused (" + ex.Message + ")" : ex.GetType().Name));
                Logger.Warning("JumpLists folder not listed (" + folder + "): " + ex.Message);
                return new List<string>();
            }
        }

        /// <summary>The folder's files matching <paramref name="pattern"/>, ordinal by name (no file system order).</summary>
        private static List<string> ListFiles(string dir, string pattern)
        {
            var files = new List<string>();
#if INCLUDE_TESTS
            if (FailListingForTest != null && FailListingForTest(dir)) throw new UnauthorizedAccessException("listing refused (test)");
#endif
            // A missing folder is no gap; one that exists but is refused (a link, a remote path, unreadable) is.
            string status = null;
            bool valid;
#if INCLUDE_TESTS
            if (FolderStatusForTest != null) status = FolderStatusForTest(dir);
#endif
            valid = status == null ? SystemCollector.ValidateLocalFolder(dir, out status) : false;
            if (!valid)
            {
                SystemCollector.RecordFolderRejection(status);
                if (status == "Missing") return files;
                throw new FolderRefusedException(status);
            }
            // Enumerated directly: only a folder that is really gone counts as missing; access and I/O errors reach
            // the caller's folder gap.
            try { files.AddRange(Directory.GetFiles(dir, pattern)); }
            catch (DirectoryNotFoundException) { return files; }
            files.Sort((a, b) => string.CompareOrdinal(Path.GetFileName(a), Path.GetFileName(b)));
            return files;
        }

        private static void WriteCsv(string outputDir, List<JumpListEntry> entries, ref int errorCount)
        {
            try
            {
                string csvPath = Path.Combine(outputDir, ArtifactNames.JumpListsCsv);
                using (StreamWriter sw = new StreamWriter(csvPath, false, new UTF8Encoding(false)))
                {
                    sw.WriteLine("Time,Source,AppId,Path,User,Details");
                    foreach (var e in entries.OrderByDescending(x => x.Time))
                    {
                        string time = e.Time.Year > 1980 ? e.Time.ToString("yyyy-MM-dd HH:mm:ss") : "";
                        sw.WriteLine(string.Join(",", new string[] {
                            CsvUtils.EscapeField(time), CsvUtils.EscapeField(e.Source), CsvUtils.EscapeField(e.AppId),
                            CsvUtils.EscapeField(e.Path), CsvUtils.EscapeField(e.User), CsvUtils.EscapeField(e.Details)
                        }));
                    }
                }
            }
            catch (Exception ex)
            {
                errorCount++;
                Console.WriteLine("Jump Lists CSV Write Error: " + ex.Message);
            }
        }

        /// <summary>
        /// Copies one Jump List file, lists it and adds its jump_lists.csv rows. True when a copy of it exists on disk
        /// (it takes a slot of the cap), also when listing or parsing it failed afterwards or a failed copy could not
        /// be removed.
        /// </summary>
        private static bool ParseJumpListFile(string filePath, CopyList copies, string appId, string type, string user, List<JumpListEntry> entries, ref int errorCount)
        {
            bool exists = false;
            try
            {
                string parent = type == "Custom" ? "CustomDestinations" : "AutomaticDestinations";
                string baseName = UserActivityCollector.BuildCopyName(user ?? "", parent, Path.GetFileName(filePath));
                int minKeep = UserActivityCollector.CopyNamePrefixLength(user ?? "", parent);
                // Copied without following links: a planted symlink must not make the collector read another
                // file or connect to a remote share. Links, oversize and vanished files are coverage gaps.
                // Only the allocated name itself is written (a taken name takes the allocator's next one), so the
                // manifest's clipping metadata always describes the name on disk; a name that would have to be clipped
                // into the user prefix is not used. One handle on the new copy checks that it is directly inside
                // JumpLists\, writes it, reads its bytes and metadata back and removes it after any failure.
                string error = null, name = null;
                int clippedTo = -1;
                ExactCopyResult copy = null;
                SourceCopyOutcome outcome = SourceCopyOutcome.NameTaken;
                for (int attempt = 0; attempt < 4 && outcome == SourceCopyOutcome.NameTaken; attempt++)
                {
                    bool prefixLost;
                    name = copies.Reserve(baseName, minKeep, out clippedTo, out prefixLost);
                    if (name == null && prefixLost) { copies.NotePrefixLost(baseName); return false; }
                    if (name == null) throw new IOException("Jump list source not copied (no destination name short enough): " + filePath);
#if INCLUDE_TESTS
                    if (BeforeCopyForTest != null) BeforeCopyForTest(Path.Combine(copies.Folder, name));
#endif
                    outcome = NoFollowSourceCopy.CopyExact(filePath, Path.Combine(copies.Folder, name), NoFollowSourceCopy.JumpListMaxBytes,
                        NoFollowSourceCopy.JumpListStepBudget, true, copies.Contains, MaxJumpListBytes, out copy, out error);
                }
                if (copy != null && copy.LeftBehind)
                {
                    // The failed copy is still on disk: it keeps its slot and is reported as not removed.
                    exists = true;
                    if (outcome == SourceCopyOutcome.OutsideFolder)
                    {
                        copies.OutsideLeftBehind++;
                        Logger.Warning("Jump list copy resolved outside " + ArtifactNames.JumpListsFolder + " and could not be removed: " +
                            (copy.LeftBehindPath ?? "(final path unknown)"));
                    }
                    else copies.NoteLeftBehind();
                    throw new IOException("Jump list copy failed and could not be removed (" + error + "): " + filePath);
                }
                if (outcome == SourceCopyOutcome.OutsideFolder) { copies.Outside++; return false; }
                if (outcome == SourceCopyOutcome.Locked || outcome == SourceCopyOutcome.Failed || outcome == SourceCopyOutcome.NameTaken)
                    throw new IOException("Jump list source not copied (" + error + "): " + filePath);
                if (outcome != SourceCopyOutcome.Copied) return false;
                exists = true;
                bool listed = false;
                try
                {
#if INCLUDE_TESTS
                    if (AfterCopyForTest != null) AfterCopyForTest(copy.Written);
#endif
                    listed = true;
                    // Times, size and bytes come from the handle that wrote the copy, never from a reopened path.
                    if (!copies.Add(name, user, filePath, copy, clippedTo)) errorCount++;
                    if (copy.Size <= 0) return true;
                    if (copy.Data == null)
                    {
                        Logger.Warning("ParseJumpListFile: copied but not parsed, oversized jump list (" + (copy.Size / 1024 / 1024) + " MB): " + filePath);
                        return true;
                    }
                    AddEntries(entries, copy.Data, filePath, name, appId, type, user,
                        copy.ModifiedUtc == DateTime.MinValue ? DateTime.MinValue : copy.ModifiedUtc.ToLocalTime());
                    return true;
                }
                catch (Exception)
                {
                    copies.NoteUnprocessed();
                    if (!listed) copies.Unlisted++;
                    throw;
                }
            }
            catch (Exception ex) { errorCount++; Logger.Warning("ParseJumpListFile: " + ex.Message); return exists; }
        }

        private static void AddEntries(List<JumpListEntry> entries, byte[] data, string filePath, string copiedName, string appId,
            string type, string user, DateTime fileTime)
        {
            JumpListPathExtractionResult extraction = ExtractJumpListPathsWithDiagnostics(data);
            string details = BuildCollectorDetails(Path.GetFileName(filePath), copiedName, extraction);
            // At least one row per file: an empty Path records that the file exists.
            var paths = extraction.Paths.Count > 0 ? extraction.Paths : new List<string> { "" };
            foreach (string path in paths)
                entries.Add(new JumpListEntry
                {
                    Time = fileTime, Source = "JumpList_" + type, AppId = appId, Path = path, User = user,
                    Details = details, FilePath = filePath
                });
        }

        /// <summary>
        /// The new JumpLists\ folder (held open without delete sharing, see UserActivityCollector.OwnedOutputFolder),
        /// unique copy names and the jump_list_files.csv manifest (the lnk_files.csv format). A copy whose row cannot be
        /// written stays in JumpLists\ without a row; the analysis does not parse it and uses its jump_lists.csv rows.
        /// </summary>
        private sealed class CopyList
        {
            internal readonly string Folder;
            private readonly UserActivityCollector.OwnedOutputFolder owned;
            private readonly UserActivityCollector.LnkNameAllocator names;
            private StreamWriter writer;
            private long bytes;
            private int rows;
            private bool broken;
            internal int Outside, OutsideLeftBehind, Unlisted;
            private int leftBehind, unprocessed;
            private int prefixLost;
            private readonly List<string> prefixExamples = new List<string>();

            private CopyList(UserActivityCollector.OwnedOutputFolder owned)
            {
                this.owned = owned;
                Folder = owned.FullPath;
                names = new UserActivityCollector.LnkNameAllocator(UserActivityCollector.LnkNameAllocator.BudgetFor(Folder));
            }

            /// <summary>
            /// Creates JumpLists\ (never an existing folder, file or reparse point) and jump_list_files.csv (never an
            /// existing file). Null, with a gap, when the folder cannot be created safely: nothing is copied and
            /// jump_lists.csv has no rows. Without the manifest the copies are still made.
            /// </summary>
            internal static CopyList Open(string outputDir, List<string> gaps, ref int errorCount)
            {
                UserActivityCollector.OwnedOutputFolder owned;
                try { owned = UserActivityCollector.OwnedOutputFolder.Create(outputDir, ArtifactNames.JumpListsFolder); }
                catch (Exception ex)
                {
                    errorCount++;
                    gaps.Add("No Jump List file was copied and " + ArtifactNames.JumpListsCsv + " has no rows: " + ex.Message);
                    Logger.Warning("Jump Lists: " + ex.Message);
                    return null;
                }
                var list = new CopyList(owned);
                try
                {
                    list.writer = new StreamWriter(owned.CreateManifest(ArtifactNames.JumpListFilesCsv), new UTF8Encoding(false));
                    list.writer.WriteLine(UserActivityCollector.LnkManifestHeader);
                    list.writer.Flush();
                    list.bytes = Encoding.UTF8.GetByteCount(UserActivityCollector.LnkManifestHeader) + 2;
                }
                catch (Exception ex)
                {
                    errorCount++;
                    list.broken = true;
                    if (list.writer != null) { try { list.writer.Dispose(); } catch (Exception) { } list.writer = null; }
                    gaps.Add(ArtifactNames.JumpListFilesCsv + " was not written (" + ex.GetType().Name +
                        "); the analysis uses jump_lists.csv for this collection.");
                    Logger.Warning("Jump Lists: " + ArtifactNames.JumpListFilesCsv + " not written (" + ex.GetType().Name + ").");
                }
                return list;
            }

            /// <summary>Next free copy name keeping at least <paramref name="minKeep"/> stem characters; see LnkNameAllocator.</summary>
            internal string Reserve(string baseName, int minKeep, out int clippedTo, out bool lost)
            {
                return names.Reserve(baseName, minKeep, out clippedTo, out lost);
            }

            internal void NotePrefixLost(string baseName)
            {
                prefixLost++;
                if (prefixExamples.Count < 3) prefixExamples.Add(baseName);
            }

            internal void NoteLeftBehind() { leftBehind++; }
            internal void NoteUnprocessed() { unprocessed++; }

            /// <summary>Destination check for NoFollowSourceCopy: the new copy's final path is directly in JumpLists\.</summary>
            internal bool Contains(Microsoft.Win32.SafeHandles.SafeFileHandle handle)
            {
#if INCLUDE_TESTS
                if (ContainsForTest != null) return ContainsForTest(handle);
#endif
                return owned.Contains(handle);
            }

            internal void AddGaps(List<string> gaps)
            {
                if (prefixLost > 0)
                    gaps.Add("Jump List files not copied: " + prefixLost + " because the output path is too long to keep the user prefix " +
                        "in the copy name (examples: " + string.Join(", ", prefixExamples.ToArray()) + ").");
                if (Outside > 0)
                    gaps.Add("Jump List files not copied: " + Outside + " copies resolved outside " + ArtifactNames.JumpListsFolder + " and were removed.");
                if (leftBehind > 0)
                    gaps.Add("Jump List files not copied: " + leftBehind + " failed copies could not be removed (they have no " +
                        ArtifactNames.JumpListFilesCsv + " row; see the log).");
                if (OutsideLeftBehind > 0)
                    gaps.Add("Jump List files not copied: " + OutsideLeftBehind + " copies resolved outside " + ArtifactNames.JumpListsFolder +
                        " and could not be removed (see the log).");
                if (Unlisted > 0)
                    gaps.Add("Jump List copies without a manifest row: " + Unlisted + " copies have no " + ArtifactNames.JumpListFilesCsv +
                        " row (the analysis does not parse them and uses their jump_lists.csv rows).");
                if (unprocessed > 0)
                    gaps.Add("Jump List files copied but not fully listed or parsed: " + unprocessed + " (see the log).");
            }

            /// <summary>
            /// Lists a finished copy with the source times it carries; false when its row could not be written. Every
            /// copy left without a row (also after the manifest failed earlier) is counted once in <see cref="Unlisted"/>.
            /// </summary>
            internal bool Add(string copiedName, string user, string source, ExactCopyResult metadata, int clippedTo)
            {
                if (writer == null || broken) { Unlisted++; return true; }
                try
                {
                    string row = string.Join(",", new[] {
                        CsvUtils.EscapeField(copiedName), CsvUtils.EscapeField(user ?? ""), CsvUtils.EscapeField(source),
                        CsvUtils.EscapeField(TimeText(metadata.CreatedUtc)), CsvUtils.EscapeField(TimeText(metadata.ModifiedUtc)),
                        CsvUtils.EscapeField(TimeText(metadata.AccessedUtc)),
                        CsvUtils.EscapeField(metadata.Size.ToString(CultureInfo.InvariantCulture)),
                        CsvUtils.EscapeField(clippedTo < 0 ? "" : clippedTo.ToString(CultureInfo.InvariantCulture)) });
                    // Stay within what the analysis reads: a longer row or manifest is not written.
                    long rowBytes = Encoding.UTF8.GetByteCount(row) + 2;
                    if (rows >= MaxJumpListCopies || row.Length > UserActivityCollector.MaxLnkManifestRecordChars ||
                        bytes + rowBytes > UserActivityCollector.MaxLnkManifestBytes)
                    {
                        Logger.Warning("Jump Lists: " + ArtifactNames.JumpListFilesCsv + " row not written (size limit): " + copiedName);
                        Unlisted++;
                        return false;
                    }
#if INCLUDE_TESTS
                    if (FailManifestRowForTest != null && FailManifestRowForTest(rows)) throw new IOException("forced manifest write failure");
#endif
                    writer.WriteLine(row);
                    writer.Flush();
                    bytes += rowBytes;
                    rows++;
                    return true;
                }
                catch (Exception ex)
                {
                    broken = true;
                    Unlisted++;
                    Logger.Warning("Jump Lists: " + ArtifactNames.JumpListFilesCsv + " could not be written (" + ex.GetType().Name + "); later copies are not listed.");
                    return false;
                }
            }

            /// <summary>Closes the manifest and releases the folder handle; false when the manifest could not be closed.</summary>
            internal bool Close()
            {
                bool ok = true;
                if (writer != null)
                {
                    try { writer.Dispose(); }
                    catch (Exception) { ok = false; }
                    writer = null;
                }
                if (owned.Handle != null) owned.Handle.Dispose();
                return ok;
            }

            private static string TimeText(DateTime utc)
            {
                return utc.Year <= 1601 ? "" : utc.ToString("o");
            }
        }
    }
}
