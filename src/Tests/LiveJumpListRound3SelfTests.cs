#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Collectors;
using IR_Collect.Utils;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static byte[] LjlPattern(int length, byte seed)
        {
            var bytes = new byte[length];
            for (int i = 0; i < length; i++) bytes[i] = (byte)(seed + i * 7);
            return bytes;
        }

        // Runs the collector and swallows the "collection incomplete" error the forced failures cause; returns the gaps.
        private static List<string> LjlCollectExpectingErrors(string output, List<UserProfileInfo> profiles)
        {
            Directory.CreateDirectory(output);
            JumpListsCollector.ConsumeCoverageGaps();
            try { JumpListsCollector.Collect(output, profiles); }
            catch (InvalidOperationException) { }
            return JumpListsCollector.ConsumeCoverageGaps();
        }

        private static void LjlResetExactHooks()
        {
            NoFollowSourceCopy.DeleteThroughHandleForTest = null;
            NoFollowSourceCopy.BeforeWriteForTest = null;
            NoFollowSourceCopy.BeforeChangeCheckForTest = null;
            NoFollowSourceCopy.BeforeExactRetryForTest = null;
            NoFollowSourceCopy.BeforeReadBackForTest = null;
            JumpListsCollector.CopyCapForTest = null;
            JumpListsCollector.AfterCopyForTest = null;
            JumpListsCollector.FailListingForTest = null;
            JumpListsCollector.FailManifestRowForTest = null;
            JumpListsCollector.ContainsForTest = null;
            JumpListsCollector.FolderStatusForTest = null;
            NoFollowSourceCopy.PartialWriteForTest = null;
            NoFollowSourceCopy.LinkCountForTest = null;
        }

        private static bool LiveJumpList_exact_copy_removal_failure_is_reported(StringBuilder log)
        {
            string work = LjlTemp("ljl_x1_");
            Directory.CreateDirectory(work);
            try
            {
                string source = Path.Combine(work, "src.bin");
                File.WriteAllBytes(source, LjlPattern(100000, 3));
                ExactCopyResult result;
                string error;
                // Destination check fails and the removal through the handle fails: reported, the copy stays.
                NoFollowSourceCopy.DeleteThroughHandleForTest = h => false;
                string kept = Path.Combine(work, "a.bin");
                SourceCopyOutcome outside = NoFollowSourceCopy.CopyExact(source, kept, 1 << 20, 1L << 30, false, h => false, 1 << 20, out result, out error);
                if (outside != SourceCopyOutcome.OutsideFolder || !result.LeftBehind || !error.Contains("could not be removed") ||
                    error.Contains("was removed") || result.Written != null || !File.Exists(kept))
                    return LogFailCheck(log, "LiveJumpList_x1_outside", outside + " " + error);
                // A write failure after 64 KiB with a failed removal keeps those bytes charged to the budget.
                long before = NoFollowSourceCopy.StepBytes;
                NoFollowSourceCopy.BeforeWriteForTest = done => { if (done >= 65536) throw new IOException("forced write failure"); };
                SourceCopyOutcome failed = NoFollowSourceCopy.CopyExact(source, Path.Combine(work, "b.bin"), 1 << 20, 1L << 30, false, null, 1 << 20, out result, out error);
                if (failed != SourceCopyOutcome.Failed || !result.LeftBehind || !error.Contains("could not be removed") ||
                    NoFollowSourceCopy.StepBytes - before != 65536)
                    return LogFailCheck(log, "LiveJumpList_x1_write", failed + " " + error + " " + (NoFollowSourceCopy.StepBytes - before));
                LjlResetExactHooks();

                // Through the collector, cap 3: every copy fails to write and cannot be removed. Each copy left on disk
                // keeps its slot, so at most 3 copies ever exist, and the gap says they could not be removed.
                List<UserProfileInfo> profiles = LjlProfiles(work, "alice", 4);
                NoFollowSourceCopy.BeforeWriteForTest = done => { throw new IOException("forced write failure"); };
                NoFollowSourceCopy.DeleteThroughHandleForTest = h => false;
                JumpListsCollector.CopyCapForTest = 3;
                string output = Path.Combine(work, "out");
                List<string> gaps;
                try { gaps = LjlCollectExpectingErrors(output, profiles); }
                finally { LjlResetExactHooks(); }
                int onDisk = Directory.GetFiles(Path.Combine(output, ArtifactNames.JumpListsFolder)).Length;
                if (onDisk != 3 || !gaps.Any(g => g.Contains("3 failed copies could not be removed")) || gaps.Any(g => g.Contains("were removed")) ||
                    !gaps.Any(g => g.Contains("1 over the 3-copy cap")) ||
                    File.ReadAllLines(Path.Combine(output, ArtifactNames.JumpListFilesCsv)).Length != 1)
                    return LogFailCheck(log, "LiveJumpList_x1_collector", onDisk + " | " + string.Join(" || ", gaps));
                return true;
            }
            finally { LjlResetExactHooks(); TryDeleteDir(work); }
        }

        private static bool LiveJumpList_exact_copy_cleanup_goes_through_the_handle(StringBuilder log)
        {
            string work = LjlTemp("ljl_x2_");
            Directory.CreateDirectory(work);
            try
            {
                string source = Path.Combine(work, "src.bin");
                File.WriteAllBytes(source, LjlPattern(100000, 5));
                int removals = 0;
                NoFollowSourceCopy.DeleteThroughHandleForTest = h => { removals++; return UserActivityCollector.DeleteThroughHandle(h); };
                ExactCopyResult result;
                string error;
                // A write failure removes the partial copy through its handle and refunds its bytes.
                long before = NoFollowSourceCopy.StepBytes;
                string dest = Path.Combine(work, "w.bin");
                NoFollowSourceCopy.BeforeWriteForTest = done => { if (done >= 65536) throw new IOException("forced write failure"); };
                SourceCopyOutcome failed = NoFollowSourceCopy.CopyExact(source, dest, 1 << 20, 1L << 30, false, null, 1 << 20, out result, out error);
                NoFollowSourceCopy.BeforeWriteForTest = null;
                if (failed != SourceCopyOutcome.Failed || result.LeftBehind || removals != 1 || File.Exists(dest) ||
                    NoFollowSourceCopy.StepBytes != before || !error.Contains("forced write failure"))
                    return LogFailCheck(log, "LiveJumpList_x2_write", failed + " " + error + " " + removals);

                // The source changes while it is read: the first copy is removed through its handle, then a file that
                // someone else puts at the same path before the retry is never touched (the retry finds the name taken).
                removals = 0;
                string planted = Path.Combine(work, "p.bin"), retried = Path.Combine(work, "r.bin");
                SourceCopyOutcome taken, copied;
                ExactCopyResult retriedResult;
                using (var writer = new FileStream(source, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                {
                    Action grow = delegate
                    {
                        NoFollowSourceCopy.BeforeChangeCheckForTest = null;
                        writer.Seek(0, SeekOrigin.End);
                        writer.WriteByte(1);
                        writer.Flush(true);
                    };
                    NoFollowSourceCopy.BeforeChangeCheckForTest = grow;
                    NoFollowSourceCopy.BeforeExactRetryForTest = path => File.WriteAllText(path, "planted");
                    taken = NoFollowSourceCopy.CopyExact(source, planted, 1 << 20, 1L << 30, true, null, 1 << 20, out result, out error);
                    NoFollowSourceCopy.BeforeExactRetryForTest = null;
                    if (taken != SourceCopyOutcome.NameTaken || removals != 1 || File.ReadAllText(planted) != "planted" || result.LeftBehind)
                        return LogFailCheck(log, "LiveJumpList_x2_planted", taken + " " + error + " " + removals);
                    // Without a planted file the retry makes a fresh copy of the changed source.
                    removals = 0;
                    NoFollowSourceCopy.BeforeChangeCheckForTest = grow;
                    copied = NoFollowSourceCopy.CopyExact(source, retried, 1 << 20, 1L << 30, true, null, 1 << 20, out retriedResult, out error);
                }
                byte[] now = File.ReadAllBytes(source);
                if (copied != SourceCopyOutcome.Copied || removals != 1 || retriedResult.Data == null || !retriedResult.Data.SequenceEqual(now) ||
                    !File.ReadAllBytes(retried).SequenceEqual(now) || Directory.GetFiles(work).Length != 3)
                    return LogFailCheck(log, "LiveJumpList_x2_retry", copied + " " + error + " " + removals + " " + Directory.GetFiles(work).Length);
                return true;
            }
            finally { LjlResetExactHooks(); TryDeleteDir(work); }
        }

        private static bool LiveJumpList_exact_copy_reads_back_its_own_bytes(StringBuilder log)
        {
            string work = LjlTemp("ljl_x3_");
            Directory.CreateDirectory(work);
            try
            {
                string source = Path.Combine(work, "src.bin");
                byte[] bytes = LjlPattern(5000, 9);
                File.WriteAllBytes(source, bytes);
                string dest = Path.Combine(work, "copy.bin");
                bool opened = false, moved = false, linked = false;
                // While the copy is written and read back, nobody can open, rename or hard-link it.
                NoFollowSourceCopy.BeforeReadBackForTest = path =>
                {
                    try { using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete)) opened = true; }
                    catch (IOException) { }
                    try { File.Move(path, path + ".moved"); moved = true; }
                    catch (IOException) { }
                    linked = TryRunMklink("/H \"" + path + ".link\" \"" + path + "\"");
                };
                ExactCopyResult result;
                string error;
                SourceCopyOutcome outcome = NoFollowSourceCopy.CopyExact(source, dest, 1 << 20, 1L << 30, false, null, 1 << 20, out result, out error);
                NoFollowSourceCopy.BeforeReadBackForTest = null;
                if (opened || moved)
                    return LogFailCheck(log, "LiveJumpList_x3_locked", "opened=" + opened + " moved=" + moved);
                if (linked)
                {
                    // CreateHardLink needs only attribute access, which share 0 does not block. The link count catches
                    // it: this name is removed, the data stays under the other link and is reported as left behind.
                    if (outcome != SourceCopyOutcome.Failed || !error.Contains("another hard link") || !result.LeftBehind ||
                        File.Exists(dest) || !File.ReadAllBytes(dest + ".link").SequenceEqual(bytes))
                        return LogFailCheck(log, "LiveJumpList_x3_linked", outcome + " " + error);
                    log.Append("NOTE: LiveJumpList_x3: a hard link to the open copy was created; reported as left behind. ");
                    return true;
                }
                if (outcome != SourceCopyOutcome.Copied || result.Data == null || !result.Data.SequenceEqual(bytes))
                    return LogFailCheck(log, "LiveJumpList_x3_copied", outcome + " " + error);
                // Replacing the copy afterwards does not change what was read back.
                File.Delete(dest);
                File.WriteAllBytes(dest, LjlPattern(5000, 77));
                if (!result.Data.SequenceEqual(bytes) || result.Size != bytes.Length)
                    return LogFailCheck(log, "LiveJumpList_x3_replaced");
                return true;
            }
            finally { LjlResetExactHooks(); TryDeleteDir(work); }
        }

        private static bool LiveJumpList_collector_slots_and_folder_listing(StringBuilder log)
        {
            string work = LjlTemp("ljl_x4_");
            try
            {
                // Cap 3; listing or parsing the first copy fails after it exists: it keeps its slot.
                List<UserProfileInfo> profiles = LjlProfiles(work, "alice", 4);
                bool first = true;
                JumpListsCollector.AfterCopyForTest = path => { if (first) { first = false; throw new IOException("forced processing failure"); } };
                JumpListsCollector.CopyCapForTest = 3;
                string output = Path.Combine(work, "out");
                List<string> gaps;
                try { gaps = LjlCollectExpectingErrors(output, profiles); }
                finally { LjlResetExactHooks(); }
                int onDisk = Directory.GetFiles(Path.Combine(output, ArtifactNames.JumpListsFolder)).Length;
                if (onDisk != 3 || File.ReadAllLines(Path.Combine(output, ArtifactNames.JumpListFilesCsv)).Length != 3 ||
                    !gaps.Any(g => g.Contains("copied but not fully listed or parsed: 1")) || !gaps.Any(g => g.Contains("1 over the 3-copy cap")))
                    return LogFailCheck(log, "LiveJumpList_x4_slots", onDisk + " | " + string.Join(" || ", gaps));

                // A CustomDestinations folder that cannot be listed costs only its own files.
                var carol = LjlProfileWith(work, "carol",
                    LjlFile(@"AutomaticDestinations\a1.automaticDestinations-ms", DestinationContainer(4, 2)),
                    LjlFile(@"AutomaticDestinations\a2.automaticDestinations-ms", DestinationContainer(4, 2)),
                    LjlFile(@"CustomDestinations\c1.customDestinations-ms", LjlCustomUsb(4, @"E:\c.txt")));
                JumpListsCollector.FailListingForTest = dir => dir.EndsWith("CustomDestinations", StringComparison.OrdinalIgnoreCase);
                string output2 = Path.Combine(work, "out2");
                try { gaps = LjlCollectExpectingErrors(output2, new List<UserProfileInfo> { carol }); }
                finally { LjlResetExactHooks(); }
                var names = Directory.GetFiles(Path.Combine(output2, ArtifactNames.JumpListsFolder)).Select(Path.GetFileName).OrderBy(x => x, StringComparer.Ordinal).ToList();
                if (!names.SequenceEqual(new[] { "carol_AutomaticDestinations_a1.automaticDestinations-ms", "carol_AutomaticDestinations_a2.automaticDestinations-ms" }) ||
                    !gaps.Any(g => g.Contains("Jump List folders not listed (their files were not copied): 1") &&
                        g.Contains(@"carol\CustomDestinations: UnauthorizedAccessException")))
                    return LogFailCheck(log, "LiveJumpList_x4_listing", string.Join("|", names) + " | " + string.Join(" || ", gaps));

                // The SPEC example of an ambiguous name is real.
                string one = UserActivityCollector.BuildCopyName("alice_bob", "Recent", "x.lnk");
                if (one != "alice_bob_Recent_x.lnk" || UserActivityCollector.BuildCopyName("alice", "bob_Recent", "x.lnk") != one)
                    return LogFailCheck(log, "LiveJumpList_x4_ambiguous_name", one);
                return true;
            }
            finally { LjlResetExactHooks(); TryDeleteDir(work); }
        }
    }
}
#endif
