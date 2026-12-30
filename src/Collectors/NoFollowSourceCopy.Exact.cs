using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using IR_Collect.Utils;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Collectors
{
    /// <summary>A copy made by <see cref="NoFollowSourceCopy.CopyExact"/>, read back through the handle that wrote it.</summary>
    internal sealed class ExactCopyResult
    {
        /// <summary>Full path of the copy; null unless the copy was kept.</summary>
        internal string Written;
        internal long Size;
        /// <summary>Times set on the copy (the source's), UTC; DateTime.MinValue when unset.</summary>
        internal DateTime CreatedUtc = DateTime.MinValue, ModifiedUtc = DateTime.MinValue, AccessedUtc = DateTime.MinValue;
        internal uint VolumeSerial;
        internal ulong FileIndex;
        /// <summary>The copy's bytes, read back through its handle; null when the copy is longer than the read-back limit.</summary>
        internal byte[] Data;
        /// <summary>
        /// True when an unsuccessful copy could not be removed through its handle: it stays on disk (its bytes stay
        /// charged to the budgets). The caller reports it as "could not be removed".
        /// </summary>
        internal bool LeftBehind;
        /// <summary>Final path of a copy left behind, from its handle (for the log); null when unknown.</summary>
        internal string LeftBehindPath;
    }

    /// <summary>
    /// Exact-name copies: the destination is created once (CREATE_NEW, no reparse point followed) with read, write and
    /// delete access, and that one handle is used for the destination check, the write, the times, the read-back of
    /// the bytes and metadata, and the removal of every unsuccessful copy. Nothing is deleted or reopened by path.
    /// </summary>
    internal static partial class NoFollowSourceCopy
    {
#if INCLUDE_TESTS
        /// <summary>Replaces the removal through the handle (tests only); return false to simulate a failed removal.</summary>
        internal static Func<SafeFileHandle, bool> DeleteThroughHandleForTest;
        /// <summary>Called with the destination before a copy that changed while it was read is made again.</summary>
        [ThreadStatic] internal static Action<string> BeforeExactRetryForTest;
        /// <summary>Called with the destination after the write, before the bytes are read back.</summary>
        [ThreadStatic] internal static Action<string> BeforeReadBackForTest;
        /// <summary>Called with the bytes written so far; true writes half of the current chunk and then throws.</summary>
        [ThreadStatic] internal static Func<long, bool> PartialWriteForTest;
        /// <summary>Replaces the link count read back from the copy.</summary>
        [ThreadStatic] internal static Func<uint, uint> LinkCountForTest;
#endif

        private const uint GenericRead = 0x80000000, GenericWrite = 0x40000000, DeleteAccess = 0x00010000;
        private const uint CreateNew = 1, NormalAttribute = 0x80, OpenReparsePoint = 0x00200000;
        private const int ErrorFileExists = 80, ErrorAlreadyExists = 183;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateFileW")]
        private static extern SafeFileHandle CreateFileExact(string name, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);

        /// <summary>
        /// Copies <paramref name="source"/> (no-follow, the same size, sparse, budget and free-space checks as
        /// <see cref="Copy(string, string, long, long, bool, out string, out string)"/>) to exactly
        /// <paramref name="destination"/>: a taken name returns <see cref="SourceCopyOutcome.NameTaken"/>.
        /// <paramref name="destinationCheck"/> is called with the new copy's handle before anything is written; false
        /// returns <see cref="SourceCopyOutcome.OutsideFolder"/>. A kept copy is read back through its handle into
        /// <paramref name="result"/> (bytes only up to <paramref name="readBackMax"/>). Every unsuccessful copy is
        /// removed through its handle; <see cref="ExactCopyResult.LeftBehind"/> tells when that failed.
        /// </summary>
        internal static SourceCopyOutcome CopyExact(string source, string destination, long maxBytes, long stepBudget,
            bool sharedWriteFallback, Func<SafeFileHandle, bool> destinationCheck, long readBackMax,
            out ExactCopyResult result, out string error)
        {
            result = new ExactCopyResult();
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
                var limits = new Limits { MaxBytes = maxBytes, StepBudget = stepBudget, User = currentUser,
                    UserBudget = currentUser == null ? NoStepBudget : currentUserBudget };
                SourceCopyOutcome copied;
                try
                {
                    copied = ExactFromHandle(handle, Path.GetFullPath(destination), limits, destinationCheck, readBackMax, result, out error);
                }
                catch (CopyNameTakenException ex)
                {
                    error = ex.Message;
                    return SourceCopyOutcome.NameTaken;
                }
                catch (Exception ex)
                {
                    error = ex.Message + RemovalNote(result);
                    copied = SourceCopyOutcome.Failed;
                }
                if (copied == SourceCopyOutcome.Copied && usedSharedWrite) Interlocked.Increment(ref sharedWrite);
                if (copied != SourceCopyOutcome.Copied)
                    Logger.Warning("Source copy skipped (" + error + "): " + Bounded(source));
                return copied;
            }
        }

        private static string RemovalNote(ExactCopyResult result)
        {
            return result.LeftBehind ? "; the copy could not be removed" : "";
        }

        private static SourceCopyOutcome ExactFromHandle(SafeFileHandle handle, string destination, Limits limits,
            Func<SafeFileHandle, bool> destinationCheck, long readBackMax, ExactCopyResult result, out string error)
        {
            HandleInfo before = Info(handle);
            SourceCopyOutcome admitted = Admit(handle, before, destination, limits, out error);
            if (admitted != SourceCopyOutcome.Copied) return admitted;
            using (var input = new FileStream(handle, FileAccess.Read, 65536))
            {
                // A copy that changed while it was read is removed and made once more with a new handle; a second
                // change keeps the second copy.
                for (int attempt = 0; ; attempt++)
                {
                    if (attempt != 0)
                    {
#if INCLUDE_TESTS
                        if (BeforeExactRetryForTest != null) BeforeExactRetryForTest(destination);
#endif
                        input.Seek(0, SeekOrigin.Begin);
                        before = Info(handle);
                        admitted = Admit(handle, before, destination, limits, out error);
                        if (admitted != SourceCopyOutcome.Copied) return admitted;
                    }
                    ExactAttempt copy = ExactOnce(input, handle, before, destination, limits, destinationCheck, readBackMax, attempt != 0, result);
                    string note = RemovalNote(result);
                    if (copy.Outcome == SourceCopyOutcome.TooLarge)
                        return Skip(ref oversize, SourceCopyOutcome.TooLarge, "grew past the size limit while it was read" + note, out error);
                    if (copy.Outcome == SourceCopyOutcome.OverBudget)
                        return Skip(ref sparseOrBudget, SourceCopyOutcome.OverBudget, "over the step or per-user budget" + note, out error);
                    if (copy.Outcome == SourceCopyOutcome.LowSpace)
                        return Skip(ref lowSpace, SourceCopyOutcome.LowSpace, LowSpaceReason + note, out error);
                    if (copy.Outcome == SourceCopyOutcome.OutsideFolder)
                    {
                        error = "the copy resolved outside its destination folder" + (result.LeftBehind ? " and could not be removed" : " and was removed");
                        return SourceCopyOutcome.OutsideFolder;
                    }
                    if (copy.Outcome == SourceCopyOutcome.Failed)
                    {
                        error = copy.Error + note;
                        return SourceCopyOutcome.Failed;
                    }
                    if (!copy.Kept)
                    {
                        // Changed on the first read: the name is free again only when the copy was removed.
                        if (result.LeftBehind) { error = "changed while it was read" + note; return SourceCopyOutcome.Failed; }
                        continue;
                    }
                    if (copy.Changed) Interlocked.Increment(ref changedKept);
                    if (before.Links > 1) Interlocked.Increment(ref hardLinks);
                    return SourceCopyOutcome.Copied;
                }
            }
        }

        private sealed class ExactAttempt
        {
            internal SourceCopyOutcome Outcome = SourceCopyOutcome.Copied;
            internal long Reserved, Written;
            internal bool Changed, Kept, ExtraLink;
            internal string Error;
        }

        private static ExactAttempt ExactOnce(FileStream input, SafeFileHandle handle, HandleInfo before, string destination,
            Limits limits, Func<SafeFileHandle, bool> destinationCheck, long readBackMax, bool keepIfChanged, ExactCopyResult result)
        {
            var attempt = new ExactAttempt();
            SafeFileHandle output = CreateExactDestination(destination);
            FileStream stream = null;
            try
            {
                stream = new FileStream(output, FileAccess.ReadWrite, 1);
                if (destinationCheck != null && !destinationCheck(output)) { attempt.Outcome = SourceCopyOutcome.OutsideFolder; return attempt; }
                if (!WriteExact(input, stream, before, destination, limits, attempt)) return attempt;
#if INCLUDE_TESTS
                if (BeforeChangeCheckForTest != null) BeforeChangeCheckForTest();
#endif
                attempt.Changed = ChangedWhileRead(handle, before, attempt.Written);
                if (attempt.Changed && !keepIfChanged) return attempt;
                stream.Flush();
#if INCLUDE_TESTS
                if (BeforeReadBackForTest != null) BeforeReadBackForTest(destination);
#endif
                string problem = ReadBackExact(stream, output, before, attempt.Written, readBackMax, result, out attempt.ExtraLink);
                if (problem != null) { attempt.Outcome = SourceCopyOutcome.Failed; attempt.Error = problem; return attempt; }
                result.Written = destination;
                attempt.Kept = true;
                return attempt;
            }
            finally
            {
                if (attempt.Kept) Refund(attempt.Reserved - attempt.Written, limits);
                else
                {
                    result.Data = null;
                    // Checked before removal on every failure path (also before the read-back ran): another hard link
                    // keeps the data after this name is removed.
                    bool otherLink = attempt.ExtraLink || HasOtherLink(output);
                    bool removed = DeleteExact(output);
                    if (removed && !otherLink) Refund(attempt.Reserved, limits);
                    else
                    {
                        // Not removed, or removed only under this name while another hard link keeps the data: the
                        // bytes on disk stay charged (the whole reservation when the length cannot be read).
                        result.LeftBehind = true;
                        result.LeftBehindPath = UserActivityCollector.FinalPath(output);
                        long onDisk = LengthThrough(output);
                        if (onDisk >= 0) Refund(Math.Max(0, attempt.Reserved - onDisk), limits);
                    }
                }
                // Closing the handle completes a removal.
                try { if (stream != null) stream.Dispose(); else output.Dispose(); }
                catch (IOException) { output.Dispose(); }
            }
        }

        // Streams the source into the copy with the size, budget and free-space checks; false with the outcome set.
        private static bool WriteExact(FileStream input, FileStream stream, HandleInfo before, string destination, Limits limits, ExactAttempt attempt)
        {
            string folder = Path.GetDirectoryName(destination);
            byte[] buffer = new byte[65536];
            long nextSpaceCheck = FreeSpaceCheckInterval;
            int count;
            while ((count = input.Read(buffer, 0, buffer.Length)) != 0)
            {
                if (attempt.Written + count > limits.MaxBytes) { attempt.Outcome = SourceCopyOutcome.TooLarge; return false; }
                if (!Reserve(count, limits)) { attempt.Outcome = SourceCopyOutcome.OverBudget; return false; }
                attempt.Reserved += count;
#if INCLUDE_TESTS
                if (BeforeWriteForTest != null) BeforeWriteForTest(attempt.Written);
#endif
#if INCLUDE_TESTS
                if (PartialWriteForTest != null && PartialWriteForTest(attempt.Written))
                {
                    stream.Write(buffer, 0, count / 2);
                    throw new IOException("forced partial write");
                }
#endif
                stream.Write(buffer, 0, count);
                attempt.Written += count;
                if (attempt.Written >= nextSpaceCheck)
                {
                    nextSpaceCheck = attempt.Written + FreeSpaceCheckInterval;
                    if (!StillEnoughSpace(folder, before.Size - attempt.Written)) { attempt.Outcome = SourceCopyOutcome.LowSpace; return false; }
                }
            }
            return true;
        }

        // Reads the bytes back through the copy's own handle, sets the source times and reads the copy's metadata
        // from the same handle; null when the copy is as written, otherwise the problem.
        private static string ReadBackExact(FileStream stream, SafeFileHandle output, HandleInfo before, long written,
            long readBackMax, ExactCopyResult result, out bool extraLink)
        {
            extraLink = false;
            if (written <= readBackMax)
            {
                stream.Seek(0, SeekOrigin.Begin);
                var data = new byte[written];
                int count = 0, read;
                while (count < data.Length && (read = stream.Read(data, count, data.Length - count)) > 0) count += read;
                if (count != data.Length || stream.ReadByte() >= 0) return "the copy could not be read back as written";
                result.Data = data;
            }
            // The times are set after the read-back, so neither the write nor the read changes them afterwards.
            FileTime creation = before.Creation, access = before.Access, write = before.Write;
            if (!SetFileTime(output, ref creation, ref access, ref write))
                throw new IOException("Cannot set copy times (Win32 " + Marshal.GetLastWin32Error() + ").");
            HandleInfo info;
            if (!GetFileInformationByHandle(output, out info)) return "the copy's metadata could not be read";
            if ((info.Attributes & 0x410) != 0) return "the copy is not a regular file";
            uint links = info.Links;
#if INCLUDE_TESTS
            if (LinkCountForTest != null) links = LinkCountForTest(links);
#endif
            if (links != 1)
            {
                // Removing this name would not remove the data another link keeps: reported as left behind.
                extraLink = true;
                return "the copy has another hard link (its data remains under the other link)";
            }
            if (info.Size != written) return "the copy's size changed";
            result.Size = info.Size;
            result.CreatedUtc = UtcOf(info.Creation);
            result.ModifiedUtc = UtcOf(info.Write);
            result.AccessedUtc = UtcOf(info.Access);
            result.VolumeSerial = info.Volume;
            result.FileIndex = ((ulong)info.IndexHigh << 32) | info.IndexLow;
            return null;
        }

        // True when the copy has a link count other than 1, or when the count cannot be read (the charge then stays).
        private static bool HasOtherLink(SafeFileHandle output)
        {
            HandleInfo info;
            if (!GetFileInformationByHandle(output, out info)) return true;
            uint links = info.Links;
#if INCLUDE_TESTS
            if (LinkCountForTest != null) links = LinkCountForTest(links);
#endif
            return links != 1;
        }

        private static long LengthThrough(SafeFileHandle output)
        {
            HandleInfo info;
            return GetFileInformationByHandle(output, out info) ? info.Size : -1;
        }

        private static DateTime UtcOf(FileTime time)
        {
            long value = ((long)time.High << 32) | time.Low;
            if (value <= 0) return DateTime.MinValue;
            try { return DateTime.FromFileTimeUtc(value); }
            catch (ArgumentOutOfRangeException) { return DateTime.MinValue; }
        }

        /// <summary>Creates exactly <paramref name="path"/> (never an existing file or reparse point) with read, write and delete access.</summary>
        private static SafeFileHandle CreateExactDestination(string path)
        {
            SafeFileHandle handle = CreateFileExact(path, GenericRead | GenericWrite | DeleteAccess, 0, IntPtr.Zero, CreateNew,
                NormalAttribute | OpenReparsePoint, IntPtr.Zero);
            if (!handle.IsInvalid) return handle;
            int code = Marshal.GetLastWin32Error();
            handle.Dispose();
            if (code == ErrorFileExists || code == ErrorAlreadyExists)
                throw new CopyNameTakenException("destination name taken: " + Path.GetFileName(path));
            throw new IOException("Cannot create the copy (Win32 " + code + ").");
        }

        private static bool DeleteExact(SafeFileHandle output)
        {
#if INCLUDE_TESTS
            if (DeleteThroughHandleForTest != null) return DeleteThroughHandleForTest(output);
#endif
            return UserActivityCollector.DeleteThroughHandle(output);
        }
    }
}
