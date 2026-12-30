using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using IR_Collect.Utils;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Collectors
{
    internal enum SourceCopyOutcome
    {
        Copied,
        Missing,
        RefusedLink,
        TooLarge,
        Sparse,
        OverBudget,
        LowSpace,
        Locked,
        Failed,
        /// <summary>Only from <see cref="NoFollowSourceCopy.CopyExact"/>: the destination name is already taken; nothing was written.</summary>
        NameTaken,
        /// <summary>Only from <see cref="NoFollowSourceCopy.CopyExact"/>: the new copy failed the caller's destination check.</summary>
        OutsideFolder
    }

    /// <summary>The exact destination name of a copy already exists.</summary>
    internal sealed class CopyNameTakenException : IOException
    {
        internal CopyNameTakenException(string message) : base(message) { }
    }

    /// <summary>
    /// Copies live source files without following links: the source is opened with OBJ_DONT_REPARSE and a final-path
    /// check (SystemCollector.OpenModuleFile), read through that handle up to a size bound, a per-step byte budget and
    /// a per-user budget inside the step, and written to a new destination file (a taken name gets a numeric suffix;
    /// nothing is overwritten). The source's creation, last-write and last-access times are set on the copy. Refused
    /// links, oversize, sparse, over-budget, vanished sources and a full output volume are counted per collection step
    /// and reported in collection_coverage.json; copies of files with more than one hard link are counted in the detail.
    /// </summary>
    internal static partial class NoFollowSourceCopy
    {
        internal const long JumpListMaxBytes = 64L * 1024 * 1024;
        internal const long PrefetchMaxBytes = 64L * 1024 * 1024;
        internal const long BrowserMaxBytes = 1024L * 1024 * 1024;
        internal const long SrumMaxBytes = 4L * 1024 * 1024 * 1024;
        internal const long BrowserStepBudget = 8L * 1024 * 1024 * 1024;
        internal const long JumpListStepBudget = 1024L * 1024 * 1024;
        internal const long PrefetchStepBudget = 1024L * 1024 * 1024;
        internal const long BrowserUserBudget = 2L * 1024 * 1024 * 1024;
        internal const long JumpListUserBudget = 256L * 1024 * 1024;
        internal const long NoStepBudget = long.MaxValue;
        internal const long MinFreeSpace = 512L * 1024 * 1024;
        private const int MaxNameAttempts = 1000;
        private const int SharingViolation = unchecked((int)0x80070020);
        private const int FileExists = unchecked((int)0x80070050);
        private const int AlreadyExists = unchecked((int)0x800700B7);
        private const uint SparseAttribute = 0x200, CompressedAttribute = 0x800;
        private const long SparseCheckFloor = 1024L * 1024, CompressedCheckFloor = 64L * 1024 * 1024;
        private const long FreeSpaceCheckInterval = 16L * 1024 * 1024;

        // Gaps (the file was not acquired) make the step partial; the other counts are detail only.
        private static int refusedLinks, oversize, sparseOrBudget, lowSpace, disappeared, profileLimit;
        private static int sharedWrite, hardLinks, changedKept;
        private static readonly object budgetLock = new object();
        private static long stepBytes;
        private static readonly Dictionary<string, long> userBytes = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        [ThreadStatic] private static string currentUser;
        [ThreadStatic] private static long currentUserBudget;
#if INCLUDE_TESTS
        [ThreadStatic] internal static Action BeforeChangeCheckForTest;
        [ThreadStatic] internal static Action<long> BeforeWriteForTest;
        internal static Func<string, long> FreeSpaceForTest;
#endif

        internal static int RefusedLinks { get { return Thread.VolatileRead(ref refusedLinks); } }
        internal static int Oversize { get { return Thread.VolatileRead(ref oversize); } }
        internal static int SparseOrBudget { get { return Thread.VolatileRead(ref sparseOrBudget); } }
        internal static int LowSpaceSkips { get { return Thread.VolatileRead(ref lowSpace); } }
        internal static int Disappeared { get { return Thread.VolatileRead(ref disappeared); } }
        internal static int SharedWriteCopies { get { return Thread.VolatileRead(ref sharedWrite); } }
        internal static int HardLinkCopies { get { return Thread.VolatileRead(ref hardLinks); } }
        internal static int ChangedKept { get { return Thread.VolatileRead(ref changedKept); } }
        internal static long StepBytes { get { lock (budgetLock) return stepBytes; } }

        internal static void ResetStepCounters()
        {
            Interlocked.Exchange(ref refusedLinks, 0);
            Interlocked.Exchange(ref oversize, 0);
            Interlocked.Exchange(ref sparseOrBudget, 0);
            Interlocked.Exchange(ref lowSpace, 0);
            Interlocked.Exchange(ref disappeared, 0);
            Interlocked.Exchange(ref profileLimit, 0);
            Interlocked.Exchange(ref sharedWrite, 0);
            Interlocked.Exchange(ref hardLinks, 0);
            Interlocked.Exchange(ref changedKept, 0);
            lock (budgetLock)
            {
                stepBytes = 0;
                userBytes.Clear();
            }
        }

        internal static void CountRefusedLink() { Interlocked.Increment(ref refusedLinks); }
        internal static void CountOversize() { Interlocked.Increment(ref oversize); }
        internal static void CountDisappeared() { Interlocked.Increment(ref disappeared); }
        internal static void CountProfilesOverLimit(int count) { Interlocked.Add(ref profileLimit, count); }

        /// <summary>
        /// Charges the copies made on this thread until disposal to <paramref name="user"/> (a profile path), up to
        /// <paramref name="budget"/> bytes inside the current step, so one user cannot use up the step budget.
        /// </summary>
        internal static IDisposable ForUser(string user, long budget)
        {
            var scope = new UserScope(currentUser, currentUserBudget);
            currentUser = user;
            currentUserBudget = budget;
            return scope;
        }

        private sealed class UserScope : IDisposable
        {
            private readonly string previousUser;
            private readonly long previousBudget;
            internal UserScope(string user, long budget) { previousUser = user; previousBudget = budget; }
            public void Dispose()
            {
                currentUser = previousUser;
                currentUserBudget = previousBudget;
            }
        }

        /// <summary>Fixed text for the coverage step listing sources that were not acquired, or "".</summary>
        internal static string StepGapNote()
        {
            var parts = new StringBuilder();
            Append(parts, "links or reparse points refused", RefusedLinks);
            Append(parts, "over the size limit", Oversize);
            Append(parts, "sparse or over the step or per-user budget", SparseOrBudget);
            Append(parts, "not enough free space on the output volume", LowSpaceSkips);
            Append(parts, "disappeared during collection", Disappeared);
            Append(parts, "Chromium profiles over the limit", Thread.VolatileRead(ref profileLimit));
            return parts.Length == 0 ? "" : "Source files not copied: " + parts + ".";
        }

        /// <summary>Fixed text about copies that were acquired with caveats, or "".</summary>
        internal static string StepInfoNote()
        {
            var parts = new List<string>();
            if (SharedWriteCopies > 0) parts.Add(SharedWriteCopies + " copied while another program had them open for writing");
            if (ChangedKept > 0) parts.Add(ChangedKept + " changed during copy (kept; may be internally inconsistent)");
            if (HardLinkCopies > 0) parts.Add(HardLinkCopies + " copied files with more than one hard link");
            return parts.Count == 0 ? "" : "Source copies: " + string.Join("; ", parts.ToArray()) + ".";
        }

        private static void Append(StringBuilder parts, string label, int count)
        {
            if (count <= 0) return;
            if (parts.Length != 0) parts.Append(", ");
            parts.Append(label + "=" + count);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileTime { internal uint Low, High; }

        [StructLayout(LayoutKind.Sequential)]
        private struct HandleInfo
        {
            internal uint Attributes;
            internal FileTime Creation, Access, Write;
            internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
            internal long Size { get { return ((long)SizeHigh << 32) | SizeLow; } }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct StandardInfo
        {
            internal long AllocationSize, EndOfFile;
            internal uint NumberOfLinks;
            internal byte DeletePending, Directory;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out HandleInfo info);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, out StandardInfo info, uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileTime(SafeFileHandle handle, ref FileTime creation, ref FileTime access, ref FileTime write);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool GetDiskFreeSpaceExW(string folder, out ulong available, out ulong total, out ulong totalFree);

        /// <summary>
        /// Opens a source file for reading without following links. Returns null with the outcome when the file is
        /// missing, a link, locked or unreadable. With <paramref name="sharedWriteFallback"/>, a sharing violation is
        /// retried with read/write sharing (as the browser copy did before), so files open in a running program still
        /// copy; <paramref name="usedSharedWrite"/> then tells the caller the file may change while it is read.
        /// </summary>
        internal static SafeFileHandle OpenSource(string source, bool sharedWriteFallback, out SourceCopyOutcome outcome,
            out string status, out bool usedSharedWrite)
        {
            usedSharedWrite = false;
            SafeFileHandle handle = TryOpen(source, false, out status);
            if (handle == null && status == "Locked" && sharedWriteFallback)
            {
                handle = TryOpen(source, true, out status);
                usedSharedWrite = handle != null;
            }
            if (handle != null)
            {
                outcome = SourceCopyOutcome.Copied;
                return handle;
            }
            if (status == "Missing") outcome = SourceCopyOutcome.Missing;
            else if (status == "Redirected-NotRead") outcome = SourceCopyOutcome.RefusedLink;
            else if (status == "Locked") outcome = SourceCopyOutcome.Locked;
            else outcome = SourceCopyOutcome.Failed;
            return null;
        }

        private static SafeFileHandle TryOpen(string source, bool allowShareWrite, out string status)
        {
            try
            {
                return SystemCollector.OpenModuleFile(source, out status, true, true, allowShareWrite);
            }
            catch (IOException ex)
            {
                if (ex.HResult != SharingViolation) throw;
                status = "Locked";
                return null;
            }
        }

        /// <summary>
        /// Copies <paramref name="source"/> to <paramref name="destination"/> (or a suffixed free name, returned in
        /// <paramref name="written"/>). Callers pass sources they found by enumeration, so a missing source counts as
        /// "disappeared during collection". Every skipped source is counted for the current step; the bytes kept count
        /// against <paramref name="stepBudget"/> and the per-user budget set with <see cref="ForUser"/>.
        /// </summary>
        internal static SourceCopyOutcome Copy(string source, string destination, long maxBytes, long stepBudget,
            bool sharedWriteFallback, out string written, out string error)
        {
            written = null;
            error = null;
            SourceCopyOutcome outcome;
            string status;
            bool usedSharedWrite;
            SafeFileHandle handle;
            try
            {
                handle = OpenSource(source, sharedWriteFallback, out outcome, out status, out usedSharedWrite);
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return SourceCopyOutcome.Failed;
            }
            if (handle == null)
            {
                error = status;
                if (outcome == SourceCopyOutcome.RefusedLink)
                {
                    CountRefusedLink();
                    Logger.Warning("Source copy refused (link or reparse point): " + Bounded(source));
                }
                else if (outcome == SourceCopyOutcome.Missing)
                    CountDisappeared();
                return outcome;
            }
            using (handle)
            {
                SourceCopyOutcome result;
                var limits = new Limits { MaxBytes = maxBytes, StepBudget = stepBudget, User = currentUser,
                    UserBudget = currentUser == null ? NoStepBudget : currentUserBudget };
                try
                {
                    result = CopyFromHandle(handle, destination, limits, out written, out error);
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                    return SourceCopyOutcome.Failed;
                }
                if (result == SourceCopyOutcome.Copied && usedSharedWrite) Interlocked.Increment(ref sharedWrite);
                if (result != SourceCopyOutcome.Copied)
                    Logger.Warning("Source copy skipped (" + error + "): " + Bounded(source));
                return result;
            }
        }

        private sealed class Limits
        {
            internal long MaxBytes, StepBudget, UserBudget;
            internal string User;
        }

        private static SourceCopyOutcome Skip(ref int counter, SourceCopyOutcome outcome, string reason, out string error)
        {
            Interlocked.Increment(ref counter);
            error = reason;
            return outcome;
        }

        private static long UsedByUser(string user)
        {
            long used = 0;
            if (user != null) userBytes.TryGetValue(user, out used);
            return used;
        }

        private static bool Fits(long count, Limits limits)
        {
            lock (budgetLock)
                return count <= limits.StepBudget - stepBytes && count <= limits.UserBudget - UsedByUser(limits.User);
        }

        // Charges bytes before they are written; false when the step or the user budget would be passed.
        private static bool Reserve(long count, Limits limits)
        {
            lock (budgetLock)
            {
                long used = UsedByUser(limits.User);
                if (count > limits.StepBudget - stepBytes || count > limits.UserBudget - used) return false;
                stepBytes += count;
                if (limits.User != null) userBytes[limits.User] = used + count;
                return true;
            }
        }

        private static void Refund(long count, Limits limits)
        {
            if (count == 0) return;
            lock (budgetLock)
            {
                stepBytes -= count;
                if (limits.User != null) userBytes[limits.User] = UsedByUser(limits.User) - count;
            }
        }

        private static SourceCopyOutcome CopyFromHandle(SafeFileHandle handle, string destination, Limits limits,
            out string written, out string error)
        {
            written = null;
            error = null;
            HandleInfo before = Info(handle);
            SourceCopyOutcome admitted = Admit(handle, before, destination, limits, out error);
            if (admitted != SourceCopyOutcome.Copied) return admitted;

            using (var input = new FileStream(handle, FileAccess.Read, 65536))
            {
                // A copy that changed while it was read is made once more (after the admission checks again); a second
                // change keeps the second copy.
                for (int attempt = 0; ; attempt++)
                {
                    if (attempt != 0)
                    {
                        input.Seek(0, SeekOrigin.Begin);
                        before = Info(handle);
                        admitted = Admit(handle, before, destination, limits, out error);
                        if (admitted != SourceCopyOutcome.Copied) return admitted;
                    }
                    Attempt copy = CopyOnce(input, handle, before, destination, limits);
                    if (copy.Outcome == SourceCopyOutcome.TooLarge)
                        return Skip(ref oversize, SourceCopyOutcome.TooLarge, "grew past the size limit while it was read", out error);
                    if (copy.Outcome == SourceCopyOutcome.OverBudget)
                        return Skip(ref sparseOrBudget, SourceCopyOutcome.OverBudget, "over the step or per-user budget", out error);
                    if (copy.Outcome == SourceCopyOutcome.LowSpace)
                        return Skip(ref lowSpace, SourceCopyOutcome.LowSpace, LowSpaceReason, out error);
                    if (copy.Changed && attempt == 0)
                    {
                        DeleteCopy(copy.Target, copy.Written, limits);
                        continue;
                    }
                    if (copy.Changed) Interlocked.Increment(ref changedKept);
                    if (before.Links > 1) Interlocked.Increment(ref hardLinks);
                    written = copy.Target;
                    return SourceCopyOutcome.Copied;
                }
            }
        }

        private const string LowSpaceReason = "not enough free space on the output volume";

        // Size, sparse, budget and free-space checks before a copy attempt; Copied when the source may be read.
        private static SourceCopyOutcome Admit(SafeFileHandle handle, HandleInfo info, string destination, Limits limits, out string error)
        {
            error = null;
            long length = info.Size;
            if (length > limits.MaxBytes) return Skip(ref oversize, SourceCopyOutcome.TooLarge, "over the size limit", out error);
            if (IsSparse(handle, info, length)) return Skip(ref sparseOrBudget, SourceCopyOutcome.Sparse, "sparse file", out error);
            if (!Fits(length, limits)) return Skip(ref sparseOrBudget, SourceCopyOutcome.OverBudget, "over the step or per-user budget", out error);
            if (!EnoughSpace(destination, length)) return Skip(ref lowSpace, SourceCopyOutcome.LowSpace, LowSpaceReason, out error);
            return SourceCopyOutcome.Copied;
        }

        private sealed class Attempt
        {
            internal SourceCopyOutcome Outcome = SourceCopyOutcome.Copied;
            internal string Target;
            /// <summary>Bytes charged to the budgets; Written of them reached the copy.</summary>
            internal long Reserved;
            internal long Written;
            internal bool Changed;
        }

        private static Attempt CopyOnce(FileStream input, SafeFileHandle handle, HandleInfo before, string destination, Limits limits)
        {
            var attempt = new Attempt();
            bool keep = false;
            try
            {
                using (FileStream output = CreateUnique(destination, out attempt.Target))
                {
                    string folder = Path.GetDirectoryName(attempt.Target);
                    byte[] buffer = new byte[65536];
                    long nextSpaceCheck = FreeSpaceCheckInterval;
                    int count;
                    while ((count = input.Read(buffer, 0, buffer.Length)) != 0)
                    {
                        if (attempt.Written + count > limits.MaxBytes) { attempt.Outcome = SourceCopyOutcome.TooLarge; return attempt; }
                        if (!Reserve(count, limits)) { attempt.Outcome = SourceCopyOutcome.OverBudget; return attempt; }
                        attempt.Reserved += count;
#if INCLUDE_TESTS
                        if (BeforeWriteForTest != null) BeforeWriteForTest(attempt.Written);
#endif
                        output.Write(buffer, 0, count);
                        attempt.Written += count;
                        if (attempt.Written >= nextSpaceCheck)
                        {
                            // Other writers can fill the volume while a large file streams.
                            nextSpaceCheck = attempt.Written + FreeSpaceCheckInterval;
                            if (!StillEnoughSpace(folder, before.Size - attempt.Written)) { attempt.Outcome = SourceCopyOutcome.LowSpace; return attempt; }
                        }
                    }
#if INCLUDE_TESTS
                    if (BeforeChangeCheckForTest != null) BeforeChangeCheckForTest();
#endif
                    attempt.Changed = ChangedWhileRead(handle, before, attempt.Written);
                    // Write the data before the times, or closing the stream would set a new last-write time.
                    output.Flush();
                    FileTime creation = before.Creation, access = before.Access, write = before.Write;
                    if (!SetFileTime(output.SafeFileHandle, ref creation, ref access, ref write))
                        throw new IOException("Cannot set copy times (Win32 " + Marshal.GetLastWin32Error() + ").");
                    keep = true;
                    return attempt;
                }
            }
            finally
            {
                // A reservation whose write threw never reached the disk: it is always refunded.
                Refund(attempt.Reserved - attempt.Written, limits);
                if (!keep) DeleteCopy(attempt.Target, attempt.Written, limits);
            }
        }

        // A copy that cannot be deleted keeps its bytes charged.
        private static void DeleteCopy(string target, long charged, Limits limits)
        {
            if (string.IsNullOrEmpty(target)) { Refund(charged, limits); return; }
            if (TryDelete(target)) Refund(charged, limits);
        }

        private static HandleInfo Info(SafeFileHandle handle)
        {
            HandleInfo info;
            if (!GetFileInformationByHandle(handle, out info))
                throw new IOException("Source file information unavailable (Win32 " + Marshal.GetLastWin32Error() + ").");
            return info;
        }

        // Size and last-write time from the handle before and after the read. Best effort: Windows may not update
        // either while a writer keeps the file open.
        private static bool ChangedWhileRead(SafeFileHandle handle, HandleInfo before, long total)
        {
            HandleInfo after;
            if (!GetFileInformationByHandle(handle, out after)) return true;
            return after.Size != before.Size || total != before.Size ||
                after.Write.Low != before.Write.Low || after.Write.High != before.Write.High;
        }

        // A sparse file, or one whose allocation is far below its length, can claim a large size without using disk:
        // reading it costs time and output space for zeros. NTFS-compressed files get a much looser ratio.
        private static bool IsSparse(SafeFileHandle handle, HandleInfo info, long length)
        {
            if ((info.Attributes & SparseAttribute) != 0) return true;
            bool compressed = (info.Attributes & CompressedAttribute) != 0;
            if (length < (compressed ? CompressedCheckFloor : SparseCheckFloor)) return false;
            StandardInfo standard;
            if (!GetFileInformationByHandleEx(handle, 1, out standard, (uint)Marshal.SizeOf(typeof(StandardInfo)))) return false;
            return standard.AllocationSize < length / (compressed ? 64 : 2);
        }

        // Keeps at least MinFreeSpace free on the output volume after the copy; unknown free space does not block.
        private static bool EnoughSpace(string destination, long length)
        {
            long free = FreeSpace(Path.GetDirectoryName(Path.GetFullPath(destination)));
            return free < 0 || free - length >= MinFreeSpace;
        }

        // During streaming: the rest of the source must still fit above MinFreeSpace; unknown free space does not stop.
        private static bool StillEnoughSpace(string folder, long remaining)
        {
            long free = FreeSpace(folder);
            return free < 0 || free - Math.Max(0L, remaining) >= MinFreeSpace;
        }

        private static long FreeSpace(string folder)
        {
#if INCLUDE_TESTS
            if (FreeSpaceForTest != null) return FreeSpaceForTest(folder);
#endif
            ulong available, total, totalFree;
            if (!GetDiskFreeSpaceExW(folder.EndsWith("\\") ? folder : folder + "\\", out available, out total, out totalFree)) return -1;
            return available > long.MaxValue ? long.MaxValue : (long)available;
        }

        /// <summary>Creates the destination, or name_1.ext, name_2.ext ... when the name is taken. Never overwrites.</summary>
        internal static FileStream CreateUnique(string destination, out string written)
        {
            string full = Path.GetFullPath(destination);
            string folder = Path.GetDirectoryName(full);
            string stem = Path.GetFileNameWithoutExtension(full);
            string extension = Path.GetExtension(full);
            for (int i = 0; i < MaxNameAttempts; i++)
            {
                string candidate = i == 0 ? full : Path.Combine(folder, stem + "_" + i + extension);
                try
                {
                    var stream = new FileStream(candidate, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    written = candidate;
                    return stream;
                }
                catch (IOException ex)
                {
                    if (ex.HResult != FileExists && ex.HResult != AlreadyExists) throw;
                }
            }
            throw new IOException("No free destination name for " + Path.GetFileName(full));
        }

        private static bool TryDelete(string path)
        {
            try
            {
                File.Delete(path);
                return true;
            }
            catch (Exception ex)
            {
                Logger.Warning("Partial source copy cleanup failed: " + ex.Message);
                return false;
            }
        }

        private static string Bounded(string path)
        {
            path = path ?? "";
            return path.Length <= 260 ? path : path.Substring(0, 260) + "...";
        }
    }
}
