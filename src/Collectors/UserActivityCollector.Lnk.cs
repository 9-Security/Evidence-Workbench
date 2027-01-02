using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using Microsoft.Win32.SafeHandles;
using IR_Collect.Utils;

namespace IR_Collect.Collectors
{
    /// <summary>
    /// Shortcut copying for the Recent Files step. The collector runs as administrator on a host that may be
    /// compromised, so sources are opened without following links, copies go into a folder this step creates and
    /// holds open, and every loss is reported in the collection coverage.
    /// </summary>
    public static partial class UserActivityCollector
    {
        internal const int MaxLnkCopies = 10000;
        internal const int MaxLnkBytes = 1048576;
        internal const int MaxCopyNameLength = 200;
        /// <summary>Largest lnk_files.csv the collector writes and the analysis reads (UTF-8 bytes).</summary>
        internal const long MaxLnkManifestBytes = 32L * 1024 * 1024;
        /// <summary>Longest lnk_files.csv record (characters, without the line break) on both sides.</summary>
        internal const int MaxLnkManifestRecordChars = 16384;
#if INCLUDE_TESTS
        internal static long? MaxLnkManifestBytesForTest;
        internal static Action<int> OnBeforeManifestRowForTest;
        internal static bool FailHandleDeleteForTest;
        internal static Action OnManifestCloseForTest;
#endif

        /// <summary>One folder to scan for recent files: a profile's Recent or Desktop folder.</summary>
        internal sealed class RecentScanRoot
        {
            internal string User;
            internal string Folder;
            internal bool RecentOnly;
        }

        internal sealed class ScanCounters
        {
            internal int AccessDenied, PathTooLong, Other;
            internal int Total { get { return AccessDenied + PathTooLong + Other; } }
        }

        private sealed class RecentScanContext
        {
            internal StreamWriter Csv;
            internal LnkCopier Copier;
            internal string ExcludedKey;
            internal string ExcludedIdentity;
            internal ScanCounters Counters;

            /// <summary>True for the output folder or a folder under it, by path or by volume serial and file ID.</summary>
            internal bool IsOutput(string dir)
            {
                if (IsUnder(dir, ExcludedKey)) return true;
                if (ExcludedIdentity == null) return false;
                string identity = FolderIdentity(dir);
                return identity != null && string.Equals(identity, ExcludedIdentity, StringComparison.Ordinal);
            }
        }

        /// <summary>Counts a scan error by exception type and HRESULT (message text depends on the system language).</summary>
        internal static void CountScanError(Exception ex, ScanCounters counters)
        {
            if (ex is UnauthorizedAccessException || ex is System.Security.SecurityException) { counters.AccessDenied++; return; }
            if (ex is PathTooLongException) { counters.PathTooLong++; return; }
            int code = ex.HResult;
            if (code == unchecked((int)0x80070005)) counters.AccessDenied++;
            else if (code == unchecked((int)0x800700CE) || code == unchecked((int)0x8007006F)) counters.PathTooLong++;
            else counters.Other++;
        }

        internal sealed class LnkCopyStats
        {
            internal int Copied, Oversize, Refused, Failed, OverCap, NoName, PrefixLost, HardLinked, LeftBehind, ManifestFull, Stopped;
            internal bool Redirected, ManifestBroken, ManifestRowFailed, ManifestCloseFailed;
            /// <summary>After a failed manifest row: whether the copy being made was removed through its handle.</summary>
            internal bool FailedRowCopyRemoved;
            internal int Lost { get { return Oversize + Refused + Failed + OverCap + NoName + PrefixLost + ManifestFull + Stopped; } }

            internal List<string> Gaps()
            {
                var gaps = new List<string>();
                if (Lost == 0 && LeftBehind == 0 && !ManifestBroken && !Redirected) return gaps;
                var parts = new List<string>();
                if (Oversize > 0) parts.Add(Oversize + " over 1 MiB");
                if (Refused > 0) parts.Add(Refused + " refused as links or redirected");
                if (Failed > 0) parts.Add(Failed + " copy failures");
                if (OverCap > 0) parts.Add(OverCap + " over the " + MaxLnkCopies.ToString("N0", CultureInfo.InvariantCulture) + "-copy cap");
                if (NoName > 0) parts.Add(NoName + " without a destination name short enough");
                if (PrefixLost > 0) parts.Add(PrefixLost + " whose destination name could not keep the user prefix (output path too long)");
                if (ManifestFull > 0) parts.Add(ManifestFull + " that would make " + ArtifactNames.LnkFilesCsv + " exceed " +
                    (MaxLnkManifestBytes / 1048576) + " MiB or a " + MaxLnkManifestRecordChars.ToString("N0", CultureInfo.InvariantCulture) + "-character row");
                if (Stopped > 0) parts.Add(Stopped + " after copying stopped");
                if (LeftBehind > 0) parts.Add(LeftBehind + " incomplete copies that could not be removed from " + ArtifactNames.LnkFilesFolder + " (not listed in " + ArtifactNames.LnkFilesCsv + ")");
                gaps.Add("Shortcuts not copied: " + (parts.Count > 0 ? string.Join(", ", parts.ToArray()) : "none") + "." +
                    (Redirected ? " The LnkFiles folder resolved outside the output; copying stopped." : "") +
                    (ManifestRowFailed ? " " + ArtifactNames.LnkFilesCsv + " could not be written; copying stopped and the shortcut being copied " +
                        (FailedRowCopyRemoved ? "was removed." : "could not be removed (it stays in " + ArtifactNames.LnkFilesFolder + " without a row).") : "") +
                    (ManifestCloseFailed ? " " + ArtifactNames.LnkFilesCsv + " could not be closed cleanly; rows written before were flushed one by one." : ""));
                return gaps;
            }

            internal string Detail(ScanCounters counters)
            {
                string detail = "recent files CSV plus shortcut manifest; " + Copied + " shortcuts copied";
                if (HardLinked > 0) detail += "; " + HardLinked + " copied shortcuts have more than one hard link";
                if (counters != null && counters.Total > 0)
                    detail += "; scan errors: " + counters.AccessDenied + " access denied, " + counters.PathTooLong +
                        " path too long, " + counters.Other + " other";
                return detail;
            }
        }

        private static readonly object RecentCoverageLock = new object();
        private static List<string> recentCoverageGaps = new List<string>();
        private static string recentCoverageDetail;

        private static void SetRecentFilesCoverage(List<string> gaps, string detail)
        {
            lock (RecentCoverageLock)
            {
                recentCoverageGaps = gaps ?? new List<string>();
                recentCoverageDetail = detail;
            }
        }

        /// <summary>Losses and detail of the last Recent Files run, read once by the coverage report.</summary>
        internal static void ConsumeRecentFilesCoverage(out List<string> gaps, out string detail)
        {
            lock (RecentCoverageLock)
            {
                gaps = recentCoverageGaps ?? new List<string>();
                detail = recentCoverageDetail;
                recentCoverageGaps = new List<string>();
                recentCoverageDetail = null;
            }
        }

        /// <summary>Copies shortcuts into a new LnkFiles folder and records each copy in lnk_files.csv.</summary>
        private sealed class LnkCopier : IDisposable
        {
            private readonly LnkCopyStats stats;
            private SafeFileHandle destHandle;
            private string destDir, destFinal;
            private StreamWriter manifest;
            private LnkNameAllocator names;
            private long manifestBytes, manifestLimit = MaxLnkManifestBytes;
            private int manifestRows;
            internal string OutputIdentity;
            internal string User = "";

            private LnkCopier(LnkCopyStats stats) { this.stats = stats; }

            internal static LnkCopier Create(string outputDir, LnkCopyStats stats)
            {
                var copier = new LnkCopier(stats);
                try
                {
                    copier.Open(outputDir);
                    return copier;
                }
                catch
                {
                    copier.Dispose();
                    throw;
                }
            }

            private void Open(string outputDir)
            {
                OwnedOutputFolder folder = OwnedOutputFolder.Create(outputDir, ArtifactNames.LnkFilesFolder);
                destHandle = folder.Handle;
                OutputIdentity = folder.OutputIdentity;
                destFinal = folder.FinalPath;
                destDir = folder.FullPath;
                names = new LnkNameAllocator(LnkNameAllocator.BudgetFor(destDir));
                manifest = new StreamWriter(folder.CreateManifest(ArtifactNames.LnkFilesCsv), new UTF8Encoding(false));
                manifest.WriteLine(LnkManifestHeader);
                manifest.Flush();
                manifestBytes = Encoding.UTF8.GetByteCount(LnkManifestHeader) + 2;
#if INCLUDE_TESTS
                if (MaxLnkManifestBytesForTest.HasValue) manifestLimit = MaxLnkManifestBytesForTest.Value;
#endif
            }

            internal void Copy(string file)
            {
                if (stats.Redirected || stats.ManifestBroken) { stats.Stopped++; return; }
                if (stats.Copied >= MaxLnkCopies) { stats.OverCap++; return; }
                byte[] data;
                HandleInfo info;
                if (!ReadSource(file, out data, out info)) return;

                string parent = "";
                try { parent = Path.GetFileName(Path.GetDirectoryName(file)) ?? ""; } catch (Exception) { parent = ""; }
                string baseName = BuildCopyName(User, parent, Path.GetFileName(file));
                int minKeep = CopyNamePrefixLength(User, null);
                for (int attempt = 0; attempt < 4; attempt++)
                {
                    int clippedTo;
                    bool prefixLost;
                    string name = names.Reserve(baseName, minKeep, out clippedTo, out prefixLost);
                    if (name == null) { if (prefixLost) stats.PrefixLost++; else stats.NoName++; return; }
                    string row = string.Join(",", new[] {
                        CsvUtils.EscapeField(name), CsvUtils.EscapeField(User), CsvUtils.EscapeField(file),
                        CsvUtils.EscapeField(FileTimeText(info.Creation)), CsvUtils.EscapeField(FileTimeText(info.Write)),
                        CsvUtils.EscapeField(FileTimeText(info.Access)),
                        CsvUtils.EscapeField(data.Length.ToString(CultureInfo.InvariantCulture)),
                        CsvUtils.EscapeField(clippedTo < 0 ? "" : clippedTo.ToString(CultureInfo.InvariantCulture)) });
                    // The manifest must stay within what the analysis reads: stop before a row would pass the limit.
                    long rowBytes = Encoding.UTF8.GetByteCount(row) + 2;
                    if (row.Length > MaxLnkManifestRecordChars || manifestBytes + rowBytes > manifestLimit) { stats.ManifestFull++; return; }
                    FileStream output;
                    int opened = OpenCopy(Path.Combine(destDir, name), out output);
                    if (opened == 1) continue;   // the name exists on disk: take the next one
                    if (opened != 0) { stats.Failed++; return; }
                    if (WriteAndList(output, data, row, rowBytes))
                    {
                        stats.Copied++;
                        if (info.Links > 1) stats.HardLinked++;
                    }
                    else if (!stats.ManifestBroken) stats.Failed++;
                    return;
                }
                stats.Failed++;
            }

            // Opens the source without following links (final path checked), takes its times from that handle
            // before reading, and reads at most 1 MiB.
            private bool ReadSource(string file, out byte[] data, out HandleInfo info)
            {
                data = null;
                info = new HandleInfo();
                string status;
                SafeFileHandle source;
                try { source = SystemCollector.OpenModuleFile(file, out status, true); }
                catch (Exception) { stats.Failed++; return false; }
                if (source == null) { if (status == "Redirected-NotRead") stats.Refused++; else stats.Failed++; return false; }
                try
                {
                    if (!GetFileInformationByHandle(source, out info)) { stats.Failed++; return false; }
                    if ((info.Attributes & 0x410) != 0) { stats.Refused++; return false; }
                    long size = ((long)info.SizeHigh << 32) | info.SizeLow;
                    if (size > MaxLnkBytes) { stats.Oversize++; return false; }
                    using (var input = new FileStream(source, FileAccess.Read))
                    {
                        var buffer = new byte[size + 1];
                        int count = 0, read;
                        while (count < buffer.Length && (read = input.Read(buffer, count, buffer.Length - count)) > 0) count += read;
                        // The file grew after its size was read: read on until the 1 MiB bound.
                        while (count == buffer.Length && count <= MaxLnkBytes)
                        {
                            Array.Resize(ref buffer, Math.Min(buffer.Length * 2, MaxLnkBytes + 1));
                            while (count < buffer.Length && (read = input.Read(buffer, count, buffer.Length - count)) > 0) count += read;
                            if (count < buffer.Length) break;
                        }
                        if (count > MaxLnkBytes) { stats.Oversize++; return false; }
                        Array.Resize(ref buffer, count);
                        data = buffer;
                    }
                    return true;
                }
                catch (Exception) { stats.Failed++; return false; }
                finally { source.Dispose(); }
            }

            // 0 = created, 1 = the name already exists, 2 = failed.
            private static int OpenCopy(string target, out FileStream output)
            {
                output = null;
                try { output = CreateCopyStream(target); return 0; }
                catch (IOException ex)
                {
                    int code = ex.HResult;
                    return code == unchecked((int)0x80070050) || code == unchecked((int)0x800700B7) ? 1 : 2;
                }
                catch (Exception) { return 2; }
            }

            /// <summary>
            /// Writes and flushes the copy, then writes and flushes its manifest row while the copy is still open.
            /// A copy that is incomplete, misplaced or not listed is removed through the handle that created it.
            /// </summary>
            private bool WriteAndList(FileStream output, byte[] data, string row, long rowBytes)
            {
                bool complete = false, listed = false;
                try
                {
                    if (!string.Equals(ParentOf(FinalPath(output.SafeFileHandle)), destFinal, StringComparison.OrdinalIgnoreCase))
                        stats.Redirected = true;
                    else
                    {
                        output.Write(data, 0, data.Length);
                        output.Flush(true);
                        complete = true;
                    }
                }
                catch (Exception) { complete = false; }
                if (complete)
                {
                    try
                    {
#if INCLUDE_TESTS
                        if (OnBeforeManifestRowForTest != null) OnBeforeManifestRowForTest(manifestRows + 1);
#endif
                        manifest.WriteLine(row);
                        manifest.Flush();
                        manifestBytes += rowBytes;
                        manifestRows++;
                        listed = true;
                    }
                    catch (Exception)
                    {
                        // The manifest is no longer reliable: no further copies, recent_files.csv continues.
                        stats.ManifestBroken = true;
                        stats.ManifestRowFailed = true;
                        stats.Failed++;
                    }
                }
                if (!listed)
                {
                    bool skipDelete = false;
#if INCLUDE_TESTS
                    skipDelete = FailHandleDeleteForTest;
#endif
                    bool removed = !skipDelete && DeleteThroughHandle(output.SafeFileHandle);
                    if (!removed) stats.LeftBehind++;
                    if (complete) stats.FailedRowCopyRemoved = removed;
                }
                try { output.Dispose(); }
                catch (Exception)
                {
                    // Closing failed: a listed copy was already flushed in full; an unlisted one was marked for deletion.
                }
                return listed;
            }

            public void Dispose()
            {
                if (manifest != null)
                {
                    try
                    {
#if INCLUDE_TESTS
                        if (OnManifestCloseForTest != null) OnManifestCloseForTest();
#endif
                        manifest.Dispose();
                    }
                    catch (Exception)
                    {
                        stats.ManifestBroken = true;
                        stats.ManifestCloseFailed = true;
                        try { manifest.Dispose(); } catch (Exception) { }
                    }
                    manifest = null;
                }
                if (destHandle != null) { destHandle.Dispose(); destHandle = null; }
            }
        }

        /// <summary>
        /// A copy folder this step creates under the collection output (never an existing folder, file or reparse point)
        /// and holds open without delete sharing, so it cannot be renamed or replaced while copies are written. Used by
        /// the shortcut (LnkFiles) and Jump List (JumpLists) copies.
        /// </summary>
        internal sealed class OwnedOutputFolder
        {
            internal SafeFileHandle Handle;
            internal string FullPath, FinalPath, OutputFinal, OutputIdentity;

            internal static OwnedOutputFolder Create(string outputDir, string folderName)
            {
                var folder = new OwnedOutputFolder();
                using (SafeFileHandle output = OpenFolder(outputDir, 7))
                {
                    HandleInfo outputInfo;
                    if (output.IsInvalid || !GetFileInformationByHandle(output, out outputInfo) || (outputInfo.Attributes & 0x400) != 0)
                        throw new IOException("The collection output folder could not be opened as a regular folder.");
                    folder.OutputFinal = UserActivityCollector.FinalPath(output);
                    folder.OutputIdentity = outputInfo.Volume + ":" + outputInfo.IndexHigh + ":" + outputInfo.IndexLow;
                }
                if (folder.OutputFinal == null) throw new IOException("The final path of the collection output folder is unavailable.");

                string dest = Path.Combine(outputDir, folderName);
                // CreateDirectory fails on any existing entry (folder, file or reparse point): it is never reused.
                if (!CreateDirectoryNative(dest, IntPtr.Zero))
                    throw new IOException("The " + folderName + " folder already exists or could not be created (Win32 error " +
                        Marshal.GetLastWin32Error() + "); it is not reused.");
                // Held without delete sharing, so the folder cannot be renamed or replaced while copies are written.
                folder.Handle = OpenFolder(dest, 3);
                try
                {
                    HandleInfo info;
                    if (folder.Handle.IsInvalid || !GetFileInformationByHandle(folder.Handle, out info) ||
                        (info.Attributes & 0x400) != 0 || (info.Attributes & 0x10) == 0)
                        throw new IOException("The new " + folderName + " folder is not a regular folder.");
                    folder.FinalPath = UserActivityCollector.FinalPath(folder.Handle);
                    if (folder.FinalPath == null || !folder.FinalPath.StartsWith(folder.OutputFinal + "\\", StringComparison.OrdinalIgnoreCase))
                        throw new IOException("The new " + folderName + " folder resolves outside the output folder.");
                    folder.FullPath = Path.GetFullPath(dest);
                    return folder;
                }
                catch
                {
                    folder.Handle.Dispose();
                    throw;
                }
            }

            /// <summary>Creates a new manifest file in the output folder (never an existing one) whose final path is directly in it.</summary>
            internal FileStream CreateManifest(string fileName)
            {
                var stream = new FileStream(Path.Combine(Path.GetDirectoryName(FullPath), fileName), FileMode.CreateNew, FileAccess.Write, FileShare.Read);
                try
                {
                    if (!string.Equals(ParentOf(UserActivityCollector.FinalPath(stream.SafeFileHandle)), OutputFinal, StringComparison.OrdinalIgnoreCase))
                        throw new IOException(fileName + " resolves outside the output folder.");
                    return stream;
                }
                catch
                {
                    stream.Dispose();
                    throw;
                }
            }

            /// <summary>True when the open file's final path is directly in this folder.</summary>
            internal bool Contains(SafeFileHandle file)
            {
                return string.Equals(ParentOf(UserActivityCollector.FinalPath(file)), FinalPath, StringComparison.OrdinalIgnoreCase);
            }
        }

        /// <summary>
        /// Unique copy names in O(1) amortized time per name: a counter per clipped stem, and every name is kept
        /// within the budget, so the full destination path stays under 260 characters including the _N suffix.
        /// </summary>
        internal sealed class LnkNameAllocator
        {
            private const int SuffixReserve = 6; // "_" + up to 5 digits
            private readonly HashSet<string> used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            private readonly Dictionary<string, int> next = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            internal readonly int Budget;

            internal LnkNameAllocator(int budget) { Budget = budget; }

            /// <summary>Longest name that keeps destDir\name under 260 characters, at most 200.</summary>
            internal static int BudgetFor(string destDir)
            {
                return Math.Min(MaxCopyNameLength, 259 - (destDir ?? "").TrimEnd('\\').Length - 1);
            }

            /// <param name="clippedTo">Stem characters kept when the name was clipped, -1 when it was not.</param>
            internal string Reserve(string name, out int clippedTo)
            {
                bool prefixLost;
                return Reserve(name, 1, out clippedTo, out prefixLost);
            }

            /// <param name="minKeep">Fewest stem characters a clipped name may keep (<see cref="CopyNamePrefixLength"/>):
            /// a name, or a collision name, that would have to be clipped shorter is not given.</param>
            /// <param name="prefixLost">True when null was returned because the name could not keep <paramref name="minKeep"/> characters.</param>
            internal string Reserve(string name, int minKeep, out int clippedTo, out bool prefixLost)
            {
                clippedTo = -1;
                prefixLost = false;
                string stem, ext;
                SplitCopyName(name ?? "", out stem, out ext);
                if (Budget - ext.Length - SuffixReserve < 1) { prefixLost = minKeep > 1; return null; }
                string firstStem = ClipCopyStem(stem, Budget - ext.Length);
                if (firstStem.Length < stem.Length && firstStem.Length < minKeep) { prefixLost = true; return null; }
                if (used.Add(firstStem + ext)) { clippedTo = ClippedLength(stem, firstStem); return firstStem + ext; }
                // A candidate key_N decomposes uniquely at its last "_digits", so a taken candidate was taken by a
                // first name; each first name blocks at most one probe, which keeps the total work linear.
                string key = ClipCopyStem(stem, Budget - ext.Length - SuffixReserve);
                if (key.Length < stem.Length && key.Length < minKeep) { prefixLost = true; return null; }
                int n;
                if (!next.TryGetValue(key, out n)) n = 2;
                for (; n <= 99999; n++)
                {
                    string candidate = key + "_" + n.ToString(CultureInfo.InvariantCulture) + ext;
                    if (used.Add(candidate)) { next[key] = n + 1; clippedTo = ClippedLength(stem, key); return candidate; }
                }
                next[key] = n;
                return null;
            }

            private static int ClippedLength(string stem, string kept) { return kept.Length < stem.Length ? kept.Length : -1; }
        }

        internal const string LnkManifestHeader = "CopiedName,User,OriginalPath,CreatedUtc,ModifiedUtc,AccessedUtc,Size,NameClippedTo";

        /// <summary>
        /// Copy name for a shortcut before clipping: user_parent_name with characters not valid in file names replaced.
        /// The collector clips its stem to the destination path budget and records the kept length (NameClippedTo).
        /// </summary>
        internal static string BuildCopyName(string user, string parent, string fileName)
        {
            return SanitizeNamePart(user) + "_" + SanitizeNamePart(parent) + "_" + SanitizeNamePart(fileName).Replace(' ', '_');
        }

        /// <summary>
        /// Length of the copy-name prefix that names the user ("user_"), and with <paramref name="parent"/> also the
        /// folder ("user_AutomaticDestinations_"). Analysis does not trust a clipped name that kept less than this.
        /// </summary>
        internal static int CopyNamePrefixLength(string user, string parent)
        {
            int length = SanitizeNamePart(user).Length + 1;
            if (parent != null) length += SanitizeNamePart(parent).Length + 1;
            return length;
        }

        internal static void SplitCopyName(string name, out string stem, out string ext)
        {
            ext = Path.GetExtension(name);
            // 32 keeps the Jump List extensions (.automaticDestinations-ms is 25 characters) whole; shortcuts end in .lnk.
            if (ext.Length > 32) ext = "";
            stem = name.Substring(0, name.Length - ext.Length);
        }

        /// <summary>Stem clipped to at most <paramref name="keep"/> characters without splitting a surrogate pair.</summary>
        internal static string ClipCopyStem(string stem, int keep)
        {
            return Clip(stem, keep);
        }

        /// <summary>
        /// Shared check for a copied name, used by analysis: the copied name must be the unclipped base name, or
        /// its stem clipped to exactly <paramref name="clippedTo"/> characters, optionally followed by _N (N 2..99999).
        /// </summary>
        internal static bool CopyNameMatches(string copied, string baseName, string clippedTo)
        {
            return CopyNameMatches(copied, baseName, clippedTo, 1);
        }

        /// <param name="minKeep">Fewest stem characters a clipped name may keep (the user prefix, see
        /// <see cref="CopyNamePrefixLength"/>); a shorter clip could make one user's copy look like another's.</param>
        internal static bool CopyNameMatches(string copied, string baseName, string clippedTo, int minKeep)
        {
            if (copied == null || baseName == null) return false;
            string stem, ext;
            SplitCopyName(baseName, out stem, out ext);
            string prefix = stem;
            if (!string.IsNullOrEmpty(clippedTo))
            {
                int keep;
                if (!int.TryParse(clippedTo, NumberStyles.None, CultureInfo.InvariantCulture, out keep) || keep < Math.Max(1, minKeep) ||
                    keep >= stem.Length) return false;
                prefix = ClipCopyStem(stem, keep);
                if (prefix.Length != keep) return false;
            }
            if (!copied.EndsWith(ext, StringComparison.Ordinal)) return false;
            string copiedStem = copied.Substring(0, copied.Length - ext.Length);
            if (string.Equals(copiedStem, prefix, StringComparison.Ordinal)) return true;
            if (copiedStem.Length <= prefix.Length + 1 || !copiedStem.StartsWith(prefix + "_", StringComparison.Ordinal)) return false;
            string digits = copiedStem.Substring(prefix.Length + 1);
            if (digits.Length > 5 || digits[0] == '0') return false;
            foreach (char ch in digits) if (ch < '0' || ch > '9') return false;
            return int.Parse(digits, CultureInfo.InvariantCulture) >= 2;
        }

        /// <summary>Creates a copy with a handle that can also delete it, so an incomplete copy is removed through that handle.</summary>
        internal static FileStream CreateCopyStream(string path)
        {
#if ANALYSIS_ONLY
            // .NET (Core) has no FileStream constructor that takes FileSystemRights; this is its equivalent.
            return FileSystemAclExtensions.Create(new FileInfo(path), FileMode.CreateNew,
                FileSystemRights.Write | FileSystemRights.ReadAttributes | FileSystemRights.Delete | FileSystemRights.Synchronize,
                FileShare.None, 1, FileOptions.None, null);
#else
            return new FileStream(path, FileMode.CreateNew,
                FileSystemRights.Write | FileSystemRights.ReadAttributes | FileSystemRights.Delete | FileSystemRights.Synchronize,
                FileShare.None, 1, FileOptions.None);
#endif
        }

        /// <summary>Marks the file behind the handle for deletion when the handle closes (FileDispositionInfo).</summary>
        internal static bool DeleteThroughHandle(SafeFileHandle handle)
        {
            if (handle == null || handle.IsInvalid || handle.IsClosed) return false;
            byte delete = 1;
            try { return SetFileInformationByHandle(handle, 4, ref delete, 1); }
            catch (Exception) { return false; }
        }

        private static string SanitizeNamePart(string value)
        {
            var sb = new StringBuilder(value ?? "");
            char[] invalid = Path.GetInvalidFileNameChars();
            for (int i = 0; i < sb.Length; i++)
                if (Array.IndexOf(invalid, sb[i]) >= 0 || char.IsControl(sb[i])) sb[i] = '_';
            return sb.ToString().Trim();
        }

        private static string Clip(string value, int max)
        {
            if (max < 1) max = 1;
            if (value.Length <= max) return value;
            return value.Substring(0, char.IsHighSurrogate(value[max - 1]) ? max - 1 : max);
        }

        /// <summary>Full path with a trailing separator, for prefix comparison; empty when the path is not valid.</summary>
        private static string FolderKey(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            try { return Path.GetFullPath(path).TrimEnd('\\', '/') + "\\"; }
            catch (Exception) { return ""; }
        }

        private static bool IsUnder(string dir, string excludedKey)
        {
            if (string.IsNullOrEmpty(excludedKey)) return false;
            string key = FolderKey(dir);
            return key.Length > 0 && key.StartsWith(excludedKey, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Volume serial and file ID of a folder (the folder itself when it is a reparse point); null when unavailable.</summary>
        internal static string FolderIdentity(string path)
        {
            try
            {
                using (SafeFileHandle handle = OpenFolder(path, 7))
                {
                    HandleInfo info;
                    if (handle.IsInvalid || !GetFileInformationByHandle(handle, out info)) return null;
                    return info.Volume + ":" + info.IndexHigh + ":" + info.IndexLow;
                }
            }
            catch (Exception) { return null; }
        }

        private static SafeFileHandle OpenFolder(string path, uint share)
        {
            // FILE_READ_ATTRIBUTES, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
            return CreateFileNative(path, 0x80, share, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero);
        }

        internal static string FinalPath(SafeFileHandle handle)
        {
            var buffer = new StringBuilder(32768);
            uint length = IR_Collect.MFT.NativeMethods.GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, 2);
            return length > 0 && length < buffer.Capacity ? buffer.ToString() : null;
        }

        private static string ParentOf(string finalPath)
        {
            if (finalPath == null) return null;
            int slash = finalPath.LastIndexOf('\\');
            return slash > 0 ? finalPath.Substring(0, slash) : null;
        }

        private static string FileTimeText(System.Runtime.InteropServices.ComTypes.FILETIME time)
        {
            long value = ((long)(uint)time.dwHighDateTime << 32) | (uint)time.dwLowDateTime;
            if (value <= 0) return "";
            try { return DateTime.FromFileTimeUtc(value).ToString("o"); }
            catch (ArgumentOutOfRangeException) { return ""; }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct HandleInfo
        {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out HandleInfo info);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateFileW")]
        private static extern SafeFileHandle CreateFileNative(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int infoClass, ref byte info, uint size);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateDirectoryW")]
        private static extern bool CreateDirectoryNative(string path, IntPtr security);
    }
}
