#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using IR_Collect.Collectors;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool NoFollowCopy_normal_file_identical()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                var data = new byte[200 * 1024 + 17];
                new Random(7).NextBytes(data);
                string source = Path.Combine(work, "a.automaticDestinations-ms");
                File.WriteAllBytes(source, data);
                string dest = Path.Combine(work, "out.automaticDestinations-ms");
                string written, error;
                NoFollowSourceCopy.ResetStepCounters();
                SourceCopyOutcome outcome = NoFollowSourceCopy.Copy(source, dest, NoFollowSourceCopy.JumpListMaxBytes, NoFollowSourceCopy.NoStepBudget, true, out written, out error);
                return outcome == SourceCopyOutcome.Copied && written == dest && File.ReadAllBytes(dest).SequenceEqual(data) &&
                    NoFollowSourceCopy.StepGapNote() == "";
            }
            finally { TryDeleteDir(work); }
        }

        private static bool NoFollowCopy_never_overwrites()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string source = Path.Combine(work, "source.pf");
                File.WriteAllText(source, "new");
                string dest = Path.Combine(work, "CMD.EXE-1234.pf");
                File.WriteAllText(dest, "old");
                File.WriteAllText(Path.Combine(work, "CMD.EXE-1234_1.pf"), "older");
                string written, error;
                SourceCopyOutcome outcome = NoFollowSourceCopy.Copy(source, dest, NoFollowSourceCopy.PrefetchMaxBytes, NoFollowSourceCopy.NoStepBudget, false, out written, out error);
                return outcome == SourceCopyOutcome.Copied && written == Path.Combine(work, "CMD.EXE-1234_2.pf") &&
                    File.ReadAllText(dest) == "old" && File.ReadAllText(Path.Combine(work, "CMD.EXE-1234_1.pf")) == "older" &&
                    File.ReadAllText(written) == "new";
            }
            finally { TryDeleteDir(work); }
        }

        private static bool NoFollowCopy_size_bound()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string source = Path.Combine(work, "History");
                File.WriteAllBytes(source, new byte[10000]);
                string dest = Path.Combine(work, "Chrome_user_History");
                string written, error;
                NoFollowSourceCopy.ResetStepCounters();
                SourceCopyOutcome over = NoFollowSourceCopy.Copy(source, dest, 4096, NoFollowSourceCopy.NoStepBudget, true, out written, out error);
                if (over != SourceCopyOutcome.TooLarge || written != null || File.Exists(dest) || NoFollowSourceCopy.Oversize != 1) return false;
                SourceCopyOutcome exact = NoFollowSourceCopy.Copy(source, dest, 10000, NoFollowSourceCopy.NoStepBudget, true, out written, out error);
                return exact == SourceCopyOutcome.Copied && new FileInfo(dest).Length == 10000 && NoFollowSourceCopy.Oversize == 1 &&
                    NoFollowSourceCopy.StepGapNote().Contains("over the size limit=1");
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        private static bool NoFollowCopy_refuses_junction()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            string link = Path.Combine(work, "AutomaticDestinations");
            try
            {
                string target = Directory.CreateDirectory(Path.Combine(work, "elsewhere")).FullName;
                File.WriteAllText(Path.Combine(target, "x.automaticDestinations-ms"), "secret");
                if (!MakeCleanupJunction(link, target)) return false;
                string dest = Path.Combine(work, "copy.automaticDestinations-ms");
                string written, error;
                NoFollowSourceCopy.ResetStepCounters();
                SourceCopyOutcome outcome = NoFollowSourceCopy.Copy(Path.Combine(link, "x.automaticDestinations-ms"), dest,
                    NoFollowSourceCopy.JumpListMaxBytes, NoFollowSourceCopy.NoStepBudget, true, out written, out error);
                SourceCopyOutcome missing = NoFollowSourceCopy.Copy(Path.Combine(work, "none.pf"), dest,
                    NoFollowSourceCopy.JumpListMaxBytes, NoFollowSourceCopy.NoStepBudget, true, out written, out error);
                // A source found by enumeration that is gone at open time is a gap of its own.
                return outcome == SourceCopyOutcome.RefusedLink && missing == SourceCopyOutcome.Missing && !File.Exists(dest) &&
                    NoFollowSourceCopy.RefusedLinks == 1 && NoFollowSourceCopy.Disappeared == 1 &&
                    NoFollowSourceCopy.StepGapNote() == "Source files not copied: links or reparse points refused=1, disappeared during collection=1.";
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                try { if (Directory.Exists(link)) Directory.Delete(link, false); } catch { }
                TryDeleteDir(work);
            }
        }

        private static bool NoFollowCopy_refuses_file_symlink(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string target = Path.Combine(work, "target.pf");
                File.WriteAllText(target, "secret");
                string link = Path.Combine(work, "link.pf");
                // 2 = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE (Developer Mode); otherwise the privilege is needed.
                if (!CreateSymbolicLinkW(link, target, 2) && !CreateSymbolicLinkW(link, target, 0))
                {
                    sb.AppendLine("NOTE: NoFollowCopy_refuses_file_symlink skipped: cannot create a file symlink (Win32 " +
                        Marshal.GetLastWin32Error() + "); the junction test covers link refusal.");
                    return true;
                }
                if ((File.GetAttributes(link) & FileAttributes.ReparsePoint) == 0) return false;
                string dest = Path.Combine(work, "copy.pf");
                string written, error;
                NoFollowSourceCopy.ResetStepCounters();
                SourceCopyOutcome outcome = NoFollowSourceCopy.Copy(link, dest, NoFollowSourceCopy.PrefetchMaxBytes, NoFollowSourceCopy.NoStepBudget, true, out written, out error);
                bool ok = outcome == SourceCopyOutcome.RefusedLink && !File.Exists(dest) && NoFollowSourceCopy.RefusedLinks == 1;
                if (!ok) sb.AppendLine("NOTE: NoFollowCopy_refuses_file_symlink outcome=" + outcome + " error=" + error);
                return ok;
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        private static bool NoFollowCopy_gap_in_coverage_step()
        {
            string work = CreateTempDir("IRCollectCopyGap_");
            var failed = new List<string>();
            try
            {
                Directory.CreateDirectory(Path.Combine(work, "Prefetch"));
                File.WriteAllText(Path.Combine(work, "Prefetch", "A.EXE-1.pf"), "pf");
                Collector.RunCollectorStep("Prefetch", delegate {
                    NoFollowSourceCopy.CountRefusedLink();
                    NoFollowSourceCopy.CountRefusedLink();
                    NoFollowSourceCopy.CountOversize();
                }, failed);
                CollectionCoverageReport report = Collector.BuildCollectionCoverageReportForPolicy(work, "CASE-GAP", failed, new CollectionRunContext());
                CollectionCoverageStep step = report.Steps.First(s => s.Step == "Prefetch");
                const string note = "Source files not copied: links or reparse points refused=2, over the size limit=1.";
                return failed.Count == 0 && step.Detail.Contains(note) && step.ArtifactsMissing.Contains(note) &&
                    step.Status == "partial";
            }
            finally
            {
                // Clear the per-step note so later coverage tests see a clean step.
                Collector.RunCollectorStep("Prefetch", delegate { }, failed);
                TryDeleteDir(work);
            }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(Microsoft.Win32.SafeHandles.SafeFileHandle handle, uint code,
            IntPtr input, int inputSize, IntPtr output, int outputSize, out int returned, IntPtr overlapped);

        private static bool NoFollowCopy_keeps_timestamps()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string source = Path.Combine(work, "A.EXE-12345678.pf");
                File.WriteAllBytes(source, new byte[3000]);
                DateTime created = new DateTime(2019, 3, 4, 5, 6, 7, DateTimeKind.Utc);
                DateTime written = new DateTime(2020, 8, 9, 10, 11, 12, DateTimeKind.Utc);
                DateTime accessed = new DateTime(2021, 1, 2, 3, 4, 5, DateTimeKind.Utc);
                File.SetCreationTimeUtc(source, created);
                File.SetLastWriteTimeUtc(source, written);
                File.SetLastAccessTimeUtc(source, accessed);
                string copy, error;
                SourceCopyOutcome outcome = NoFollowSourceCopy.Copy(source, Path.Combine(work, "copy.pf"),
                    NoFollowSourceCopy.PrefetchMaxBytes, NoFollowSourceCopy.NoStepBudget, false, out copy, out error);
                return outcome == SourceCopyOutcome.Copied && File.GetCreationTimeUtc(copy) == created &&
                    File.GetLastWriteTimeUtc(copy) == written && File.GetLastAccessTimeUtc(copy) == accessed;
            }
            finally { TryDeleteDir(work); }
        }

        // Recent Modifications hashes scanned files without following links: a file reached through a junction gets
        // no hash, a normal file gets its SHA-256.
        private static bool RecentModifications_hash_no_follow()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            string link = Path.Combine(work, "Documents");
            try
            {
                string target = Directory.CreateDirectory(Path.Combine(work, "elsewhere")).FullName;
                File.WriteAllText(Path.Combine(target, "x.txt"), "secret");
                string plain = Path.Combine(work, "plain.txt");
                File.WriteAllText(plain, "abc");
                if (!MakeCleanupJunction(link, target)) return false;
                string expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
                return UserActivityCollector.ComputeSha256(plain) == expected &&
                    UserActivityCollector.ComputeSha256(Path.Combine(link, "x.txt")) == "" &&
                    UserActivityCollector.ComputeSha256(Path.Combine(work, "missing.txt")) == "";
            }
            finally
            {
                try { if (Directory.Exists(link)) Directory.Delete(link); } catch (IOException) { }
                TryDeleteDir(work);
            }
        }

        private static bool NoFollowCopy_step_budget()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string first = Path.Combine(work, "one.pf"), second = Path.Combine(work, "two.pf");
                File.WriteAllBytes(first, new byte[6000]);
                File.WriteAllBytes(second, new byte[6000]);
                string written, error;
                NoFollowSourceCopy.ResetStepCounters();
                SourceCopyOutcome a = NoFollowSourceCopy.Copy(first, Path.Combine(work, "c1.pf"), 1 << 20, 10000, false, out written, out error);
                SourceCopyOutcome b = NoFollowSourceCopy.Copy(second, Path.Combine(work, "c2.pf"), 1 << 20, 10000, false, out written, out error);
                return a == SourceCopyOutcome.Copied && b == SourceCopyOutcome.OverBudget && written == null &&
                    !File.Exists(Path.Combine(work, "c2.pf")) && NoFollowSourceCopy.SparseOrBudget == 1 &&
                    NoFollowSourceCopy.StepBytes == 6000 &&
                    NoFollowSourceCopy.StepGapNote() == "Source files not copied: sparse or over the step or per-user budget=1." &&
                    NoFollowSourceCopy.BrowserStepBudget == 8L << 30 && NoFollowSourceCopy.JumpListStepBudget == 1L << 30 &&
                    NoFollowSourceCopy.PrefetchStepBudget == 1L << 30;
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        private static bool NoFollowCopy_sparse_skipped(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string source = Path.Combine(work, "History");
                using (var stream = new FileStream(source, FileMode.CreateNew, FileAccess.ReadWrite))
                {
                    int returned;
                    // FSCTL_SET_SPARSE
                    if (!DeviceIoControl(stream.SafeFileHandle, 0x000900C4, IntPtr.Zero, 0, IntPtr.Zero, 0, out returned, IntPtr.Zero))
                    {
                        sb.AppendLine("NOTE: NoFollowCopy_sparse_skipped skipped: volume does not support sparse files");
                        return true;
                    }
                    stream.SetLength(64L * 1024 * 1024);
                }
                string written, error;
                NoFollowSourceCopy.ResetStepCounters();
                SourceCopyOutcome outcome = NoFollowSourceCopy.Copy(source, Path.Combine(work, "copy"),
                    NoFollowSourceCopy.BrowserMaxBytes, NoFollowSourceCopy.BrowserStepBudget, true, out written, out error);
                return outcome == SourceCopyOutcome.Sparse && written == null && NoFollowSourceCopy.SparseOrBudget == 1 &&
                    !File.Exists(Path.Combine(work, "copy"));
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        private static bool NoFollowCopy_hard_link_counted()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string source = Path.Combine(work, "B.EXE-1.pf");
                File.WriteAllText(source, "linked");
                if (!CreateHardLinkW(Path.Combine(work, "other.pf"), source, IntPtr.Zero)) return false;
                string written, error;
                NoFollowSourceCopy.ResetStepCounters();
                SourceCopyOutcome outcome = NoFollowSourceCopy.Copy(source, Path.Combine(work, "copy.pf"),
                    NoFollowSourceCopy.PrefetchMaxBytes, NoFollowSourceCopy.NoStepBudget, false, out written, out error);
                return outcome == SourceCopyOutcome.Copied && File.ReadAllText(written) == "linked" &&
                    NoFollowSourceCopy.HardLinkCopies == 1 && NoFollowSourceCopy.StepGapNote() == "" &&
                    NoFollowSourceCopy.StepInfoNote() == "Source copies: 1 copied files with more than one hard link.";
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        private static bool NoFollowCopy_shared_write_counted()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string source = Path.Combine(work, "History");
                File.WriteAllText(source, "open in browser");
                string written, error;
                NoFollowSourceCopy.ResetStepCounters();
                SourceCopyOutcome strict, shared;
                using (new FileStream(source, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                {
                    strict = NoFollowSourceCopy.Copy(source, Path.Combine(work, "strict"), 1 << 20, NoFollowSourceCopy.NoStepBudget, false, out written, out error);
                    shared = NoFollowSourceCopy.Copy(source, Path.Combine(work, "shared"), 1 << 20, NoFollowSourceCopy.NoStepBudget, true, out written, out error);
                }
                return strict == SourceCopyOutcome.Locked && shared == SourceCopyOutcome.Copied &&
                    File.ReadAllText(written) == "open in browser" && NoFollowSourceCopy.SharedWriteCopies == 1 &&
                    NoFollowSourceCopy.StepInfoNote() == "Source copies: 1 copied while another program had them open for writing.";
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        // A writer that changes the source during the read: the copy is deleted and counted as a gap.
        // A writer that changes the source during the read: one retry; a second change keeps the second copy and flags it.
        private static bool NoFollowCopy_changed_during_copy()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string source = Path.Combine(work, "History");
                File.WriteAllBytes(source, new byte[5000]);
                string onceCopy, alwaysCopy, error;
                SourceCopyOutcome once, always;
                int changesOnce = 0;
                NoFollowSourceCopy.ResetStepCounters();
                using (var writer = new FileStream(source, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                {
                    Action grow = delegate {
                        writer.Seek(0, SeekOrigin.End);
                        writer.Write(new byte[100], 0, 100);
                        writer.Flush(true);
                    };
                    try
                    {
                        NoFollowSourceCopy.BeforeChangeCheckForTest = delegate { if (changesOnce++ == 0) grow(); };
                        once = NoFollowSourceCopy.Copy(source, Path.Combine(work, "once"), 1 << 20, NoFollowSourceCopy.NoStepBudget,
                            true, out onceCopy, out error);
                        if (once != SourceCopyOutcome.Copied || NoFollowSourceCopy.ChangedKept != 0 ||
                            new FileInfo(onceCopy).Length != 5100 || NoFollowSourceCopy.StepBytes != 5100) return false;
                        NoFollowSourceCopy.BeforeChangeCheckForTest = grow;
                        always = NoFollowSourceCopy.Copy(source, Path.Combine(work, "always"), 1 << 20, NoFollowSourceCopy.NoStepBudget,
                            true, out alwaysCopy, out error);
                    }
                    finally { NoFollowSourceCopy.BeforeChangeCheckForTest = null; }
                }
                return always == SourceCopyOutcome.Copied && File.Exists(alwaysCopy) && NoFollowSourceCopy.ChangedKept == 1 &&
                    NoFollowSourceCopy.StepGapNote() == "" &&
                    NoFollowSourceCopy.StepInfoNote().Contains("1 changed during copy (kept; may be internally inconsistent)") &&
                    Directory.GetFiles(work).Length == 3;
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        private static bool NoFollowCopy_info_note_in_coverage()
        {
            string work = CreateTempDir("IRCollectCopyInfo_");
            var failed = new List<string>();
            try
            {
                string prefetch = Directory.CreateDirectory(Path.Combine(work, "Prefetch")).FullName;
                string source = Path.Combine(work, "C.EXE-1.pf");
                File.WriteAllText(source, "pf");
                if (!CreateHardLinkW(Path.Combine(work, "link.pf"), source, IntPtr.Zero)) return false;
                Collector.RunCollectorStep("Prefetch", delegate {
                    string written, error;
                    NoFollowSourceCopy.Copy(source, Path.Combine(prefetch, "C.EXE-1.pf"), NoFollowSourceCopy.PrefetchMaxBytes,
                        NoFollowSourceCopy.PrefetchStepBudget, true, out written, out error);
                }, failed);
                CollectionCoverageReport report = Collector.BuildCollectionCoverageReportForPolicy(work, "CASE-INFO", failed, new CollectionRunContext());
                CollectionCoverageStep step = report.Steps.First(s => s.Step == "Prefetch");
                const string note = "Source copies: 1 copied files with more than one hard link.";
                return failed.Count == 0 && step.Detail.Contains(note) && !step.ArtifactsMissing.Any(m => m.Contains("hard link")) &&
                    step.Status != "partial";
            }
            finally
            {
                Collector.RunCollectorStep("Prefetch", delegate { }, failed);
                TryDeleteDir(work);
            }
        }

        private static bool BrowserProfiles_capped()
        {
            string work = CreateTempDir("IRCollectProfiles_");
            try
            {
                for (int i = 0; i < BrowserCollector.MaxChromiumProfiles + 2; i++)
                {
                    string profile = Directory.CreateDirectory(Path.Combine(work, "Profile " + i)).FullName;
                    File.WriteAllText(Path.Combine(profile, "History"), "h");
                }
                NoFollowSourceCopy.ResetStepCounters();
                List<string> files = BrowserCollector.EnumerateChromiumHistoryFiles(work);
                return files.Count == BrowserCollector.MaxChromiumProfiles &&
                    NoFollowSourceCopy.StepGapNote() == "Source files not copied: Chromium profiles over the limit=2.";
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        // Windows before 10 1607 rejects OBJ_DONT_REPARSE; the fallback must still refuse links and copy normal files.
        private static bool NoDontReparse_fallback_refuses_links()
        {
            if (!SystemCollector.FinalPathMatches(@"\Device\HarddiskVolume3\Users\a\x.pf", @"C:\Users\a\x.pf") ||
                SystemCollector.FinalPathMatches(@"\Device\HarddiskVolume3\Elsewhere\x.pf", @"C:\Users\a\x.pf") ||
                SystemCollector.FinalPathMatches(@"\Device\Mup\server\share\x.pf", @"C:\x.pf") ||
                !SystemCollector.FinalPathMatches(@"\Device\HarddiskVolume3\", @"C:\")) return false;
            string work = CreateTempDir("IRCollectNoReparse_");
            string link = Path.Combine(work, "AutomaticDestinations");
            SystemCollector.ForceNoDontReparseForTest = true;
            try
            {
                string target = Directory.CreateDirectory(Path.Combine(work, "elsewhere")).FullName;
                File.WriteAllText(Path.Combine(target, "x.automaticDestinations-ms"), "secret");
                if (!MakeCleanupJunction(link, target)) return false;
                var data = new byte[70000];
                new Random(3).NextBytes(data);
                string normal = Path.Combine(work, "normal.automaticDestinations-ms");
                File.WriteAllBytes(normal, data);
                string written, error;
                NoFollowSourceCopy.ResetStepCounters();
                SourceCopyOutcome refused = NoFollowSourceCopy.Copy(Path.Combine(link, "x.automaticDestinations-ms"),
                    Path.Combine(work, "refused.bin"), NoFollowSourceCopy.JumpListMaxBytes, NoFollowSourceCopy.NoStepBudget, true, out written, out error);
                SourceCopyOutcome linkItself = NoFollowSourceCopy.Copy(link, Path.Combine(work, "dir.bin"),
                    NoFollowSourceCopy.JumpListMaxBytes, NoFollowSourceCopy.NoStepBudget, true, out written, out error);
                SourceCopyOutcome copied = NoFollowSourceCopy.Copy(normal, Path.Combine(work, "copy.bin"),
                    NoFollowSourceCopy.JumpListMaxBytes, NoFollowSourceCopy.NoStepBudget, true, out written, out error);
                return refused == SourceCopyOutcome.RefusedLink && linkItself == SourceCopyOutcome.RefusedLink &&
                    !File.Exists(Path.Combine(work, "refused.bin")) &&
                    copied == SourceCopyOutcome.Copied && File.ReadAllBytes(written).SequenceEqual(data);
            }
            finally
            {
                SystemCollector.ForceNoDontReparseForTest = false;
                NoFollowSourceCopy.ResetStepCounters();
                try { if (Directory.Exists(link)) Directory.Delete(link, false); } catch { }
                TryDeleteDir(work);
            }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(Microsoft.Win32.SafeHandles.SafeFileHandle handle, uint code,
            ref ushort input, int inputSize, IntPtr output, int outputSize, out int returned, IntPtr overlapped);

        private static bool NoFollowCopy_per_user_budget()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string a = Path.Combine(work, "a"), b = Path.Combine(work, "b"), c = Path.Combine(work, "c");
                File.WriteAllBytes(a, new byte[6000]);
                File.WriteAllBytes(b, new byte[6000]);
                File.WriteAllBytes(c, new byte[6000]);
                string written, error;
                SourceCopyOutcome first, second, other;
                NoFollowSourceCopy.ResetStepCounters();
                using (NoFollowSourceCopy.ForUser(@"C:\Users\one", 10000))
                {
                    first = NoFollowSourceCopy.Copy(a, Path.Combine(work, "a.copy"), 1 << 20, NoFollowSourceCopy.NoStepBudget, false, out written, out error);
                    second = NoFollowSourceCopy.Copy(b, Path.Combine(work, "b.copy"), 1 << 20, NoFollowSourceCopy.NoStepBudget, false, out written, out error);
                }
                using (NoFollowSourceCopy.ForUser(@"C:\Users\two", 10000))
                    other = NoFollowSourceCopy.Copy(c, Path.Combine(work, "c.copy"), 1 << 20, NoFollowSourceCopy.NoStepBudget, false, out written, out error);
                return first == SourceCopyOutcome.Copied && second == SourceCopyOutcome.OverBudget && other == SourceCopyOutcome.Copied &&
                    NoFollowSourceCopy.StepBytes == 12000 && NoFollowSourceCopy.SparseOrBudget == 1 && !File.Exists(Path.Combine(work, "b.copy")) &&
                    NoFollowSourceCopy.BrowserUserBudget == 2L << 30 && NoFollowSourceCopy.JumpListUserBudget == 256L << 20;
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        private static bool NoFollowCopy_low_free_space()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string big = Path.Combine(work, "big"), small = Path.Combine(work, "small");
                File.WriteAllBytes(big, new byte[200]);
                File.WriteAllBytes(small, new byte[50]);
                string written, error;
                SourceCopyOutcome skipped, copied;
                NoFollowSourceCopy.ResetStepCounters();
                NoFollowSourceCopy.FreeSpaceForTest = folder => NoFollowSourceCopy.MinFreeSpace + 100;
                try
                {
                    skipped = NoFollowSourceCopy.Copy(big, Path.Combine(work, "big.copy"), 1 << 20, NoFollowSourceCopy.NoStepBudget, false, out written, out error);
                    copied = NoFollowSourceCopy.Copy(small, Path.Combine(work, "small.copy"), 1 << 20, NoFollowSourceCopy.NoStepBudget, false, out written, out error);
                }
                finally { NoFollowSourceCopy.FreeSpaceForTest = null; }
                return skipped == SourceCopyOutcome.LowSpace && copied == SourceCopyOutcome.Copied && !File.Exists(Path.Combine(work, "big.copy")) &&
                    NoFollowSourceCopy.StepGapNote() == "Source files not copied: not enough free space on the output volume=1.";
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        // Free space is checked again every 16 MiB while a file streams: here it runs out after the admission check.
        private static bool NoFollowCopy_free_space_rechecked_while_streaming()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string source = Path.Combine(work, "big");
                File.WriteAllBytes(source, new byte[20 * 1024 * 1024]);
                int calls = 0;
                string written, error;
                SourceCopyOutcome outcome;
                NoFollowSourceCopy.ResetStepCounters();
                NoFollowSourceCopy.FreeSpaceForTest = folder => calls++ == 0 ? long.MaxValue / 2 : NoFollowSourceCopy.MinFreeSpace;
                try
                {
                    outcome = NoFollowSourceCopy.Copy(source, Path.Combine(work, "big.copy"), 1L << 30, NoFollowSourceCopy.NoStepBudget,
                        false, out written, out error);
                }
                finally { NoFollowSourceCopy.FreeSpaceForTest = null; }
                return outcome == SourceCopyOutcome.LowSpace && calls == 2 && Directory.GetFiles(work).Length == 1 &&
                    NoFollowSourceCopy.StepBytes == 0 && NoFollowSourceCopy.LowSpaceSkips == 1;
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        // The retry after a change during the copy repeats the admission checks (here: free space).
        private static bool NoFollowCopy_retry_rechecks_admission()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string source = Path.Combine(work, "History");
                File.WriteAllBytes(source, new byte[5000]);
                string written, error;
                SourceCopyOutcome outcome;
                NoFollowSourceCopy.ResetStepCounters();
                using (var writer = new FileStream(source, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                {
                    try
                    {
                        NoFollowSourceCopy.BeforeChangeCheckForTest = delegate {
                            NoFollowSourceCopy.BeforeChangeCheckForTest = null;
                            writer.Seek(0, SeekOrigin.End);
                            writer.Write(new byte[100], 0, 100);
                            writer.Flush(true);
                            NoFollowSourceCopy.FreeSpaceForTest = folder => NoFollowSourceCopy.MinFreeSpace;
                        };
                        outcome = NoFollowSourceCopy.Copy(source, Path.Combine(work, "copy"), 1 << 20, NoFollowSourceCopy.NoStepBudget,
                            true, out written, out error);
                    }
                    finally
                    {
                        NoFollowSourceCopy.BeforeChangeCheckForTest = null;
                        NoFollowSourceCopy.FreeSpaceForTest = null;
                    }
                }
                return outcome == SourceCopyOutcome.LowSpace && Directory.GetFiles(work).Length == 1 &&
                    NoFollowSourceCopy.StepBytes == 0 && NoFollowSourceCopy.LowSpaceSkips == 1;
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        // A write that throws refunds its reservation; the partial copy is removed and refunded too.
        private static bool NoFollowCopy_write_failure_refunds_reservation()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string source = Path.Combine(work, "Cookies");
                File.WriteAllBytes(source, new byte[200000]);
                string written, error;
                SourceCopyOutcome outcome;
                NoFollowSourceCopy.ResetStepCounters();
                NoFollowSourceCopy.BeforeWriteForTest = done => { if (done >= 65536) throw new IOException("forced write failure"); };
                try
                {
                    outcome = NoFollowSourceCopy.Copy(source, Path.Combine(work, "copy"), 1 << 20, 1 << 20, false, out written, out error);
                }
                finally { NoFollowSourceCopy.BeforeWriteForTest = null; }
                return outcome == SourceCopyOutcome.Failed && error == "forced write failure" &&
                    NoFollowSourceCopy.StepBytes == 0 && Directory.GetFiles(work).Length == 1;
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        // In a user profile (Browser, Jump Lists) a hard-linked source is still copied and counted, so adding a link
        // cannot hide a profile's History.
        private static bool NoFollowCopy_hard_link_copied_in_profile()
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string source = Path.Combine(work, "Login Data");
                File.WriteAllText(source, "linked");
                if (!CreateHardLinkW(Path.Combine(work, "elsewhere"), source, IntPtr.Zero)) return false;
                string written, error;
                SourceCopyOutcome outcome;
                NoFollowSourceCopy.ResetStepCounters();
                using (NoFollowSourceCopy.ForUser(@"C:\Users\one", NoFollowSourceCopy.BrowserUserBudget))
                    outcome = NoFollowSourceCopy.Copy(source, Path.Combine(work, "copy"), NoFollowSourceCopy.BrowserMaxBytes,
                        NoFollowSourceCopy.BrowserStepBudget, true, out written, out error);
                return outcome == SourceCopyOutcome.Copied && File.ReadAllText(written) == "linked" &&
                    NoFollowSourceCopy.HardLinkCopies == 1 && NoFollowSourceCopy.StepGapNote() == "" &&
                    NoFollowSourceCopy.StepInfoNote() == "Source copies: 1 copied files with more than one hard link.";
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetCompressedFileSizeW(string path, out uint high);

        // An NTFS-compressed file that claims 64 MiB but allocates almost nothing is skipped like a sparse file.
        private static bool NoFollowCopy_compressed_allocation_ratio(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectNoFollow_");
            try
            {
                string source = Path.Combine(work, "History");
                using (var stream = new FileStream(source, FileMode.CreateNew, FileAccess.ReadWrite))
                {
                    ushort format = 1; // COMPRESSION_FORMAT_DEFAULT
                    int returned;
                    // FSCTL_SET_COMPRESSION
                    if (!DeviceIoControl(stream.SafeFileHandle, 0x0009C040, ref format, 2, IntPtr.Zero, 0, out returned, IntPtr.Zero))
                    {
                        sb.AppendLine("NOTE: NoFollowCopy_compressed_allocation_ratio skipped: volume does not support compression");
                        return true;
                    }
                    var zeros = new byte[1024 * 1024];
                    for (int i = 0; i < 64; i++) stream.Write(zeros, 0, zeros.Length);
                    stream.Flush(true);
                }
                if ((File.GetAttributes(source) & FileAttributes.Compressed) == 0 || (File.GetAttributes(source) & FileAttributes.SparseFile) != 0)
                {
                    sb.AppendLine("NOTE: NoFollowCopy_compressed_allocation_ratio skipped: file is not plainly compressed");
                    return true;
                }
                string small = Path.Combine(work, "small");
                File.WriteAllBytes(small, new byte[100000]);
                string written, error;
                NoFollowSourceCopy.ResetStepCounters();
                SourceCopyOutcome skipped = NoFollowSourceCopy.Copy(source, Path.Combine(work, "copy"),
                    NoFollowSourceCopy.BrowserMaxBytes, NoFollowSourceCopy.BrowserStepBudget, true, out written, out error);
                SourceCopyOutcome copied = NoFollowSourceCopy.Copy(small, Path.Combine(work, "small.copy"),
                    NoFollowSourceCopy.BrowserMaxBytes, NoFollowSourceCopy.BrowserStepBudget, true, out written, out error);
                uint high;
                uint low = GetCompressedFileSizeW(source, out high);
                if (skipped != SourceCopyOutcome.Sparse)
                    sb.AppendLine("NOTE: compressed 64 MiB file outcome=" + skipped + " compressed size=" + (((long)high << 32) | low));
                return skipped == SourceCopyOutcome.Sparse && copied == SourceCopyOutcome.Copied && NoFollowSourceCopy.SparseOrBudget == 1;
            }
            finally
            {
                NoFollowSourceCopy.ResetStepCounters();
                TryDeleteDir(work);
            }
        }

        // The Windows 7 fallback walks the path relative to handles: nested folders work, a missing file is missing,
        // and a junction in the middle or at the end is refused.
        private static bool NoDontReparse_fallback_relative_walk()
        {
            string work = CreateTempDir("IRCollectNoReparse_");
            string middle = Path.Combine(work, "middle");
            SystemCollector.ForceNoDontReparseForTest = true;
            try
            {
                string deep = Directory.CreateDirectory(Path.Combine(work, "a", "b", "c")).FullName;
                string file = Path.Combine(deep, "x.pf");
                File.WriteAllText(file, "deep");
                if (!MakeCleanupJunction(middle, Path.Combine(work, "a"))) return false;
                string written, error;
                NoFollowSourceCopy.ResetStepCounters();
                SourceCopyOutcome nested = NoFollowSourceCopy.Copy(file, Path.Combine(work, "nested.pf"), 1 << 20,
                    NoFollowSourceCopy.NoStepBudget, false, out written, out error);
                bool nestedOk = nested == SourceCopyOutcome.Copied && File.ReadAllText(written) == "deep";
                SourceCopyOutcome missing = NoFollowSourceCopy.Copy(Path.Combine(deep, "none.pf"), Path.Combine(work, "none.pf"), 1 << 20,
                    NoFollowSourceCopy.NoStepBudget, false, out written, out error);
                SourceCopyOutcome viaMiddle = NoFollowSourceCopy.Copy(Path.Combine(middle, "b", "c", "x.pf"), Path.Combine(work, "via.pf"), 1 << 20,
                    NoFollowSourceCopy.NoStepBudget, false, out written, out error);
                SourceCopyOutcome atEnd = NoFollowSourceCopy.Copy(middle, Path.Combine(work, "end.pf"), 1 << 20,
                    NoFollowSourceCopy.NoStepBudget, false, out written, out error);
                return nestedOk && missing == SourceCopyOutcome.Missing && viaMiddle == SourceCopyOutcome.RefusedLink &&
                    atEnd == SourceCopyOutcome.RefusedLink && !File.Exists(Path.Combine(work, "via.pf"));
            }
            finally
            {
                SystemCollector.ForceNoDontReparseForTest = false;
                NoFollowSourceCopy.ResetStepCounters();
                try { if (Directory.Exists(middle)) Directory.Delete(middle, false); } catch { }
                TryDeleteDir(work);
            }
        }
    }
}
#endif
