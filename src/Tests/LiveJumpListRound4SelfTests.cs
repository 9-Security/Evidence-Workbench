#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Collectors;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool LiveJumpList_exact_copy_left_behind_accounting(StringBuilder log)
        {
            string work = LjlTemp("ljl_y1_");
            Directory.CreateDirectory(work);
            try
            {
                string source = Path.Combine(work, "src.bin");
                File.WriteAllBytes(source, LjlPattern(100000, 11));
                ExactCopyResult result;
                string error;
                // Half of the second chunk reaches the file before the write throws, and the removal fails: the bytes
                // on disk (65,536 + 17,232) stay charged, not only the counted ones.
                NoFollowSourceCopy.DeleteThroughHandleForTest = h => false;
                NoFollowSourceCopy.PartialWriteForTest = done => done >= 65536;
                long before = NoFollowSourceCopy.StepBytes;
                string partial = Path.Combine(work, "partial.bin");
                SourceCopyOutcome failed = NoFollowSourceCopy.CopyExact(source, partial, 1 << 20, 1L << 30, false, null, 1 << 20, out result, out error);
                LjlResetExactHooks();
                long charged = NoFollowSourceCopy.StepBytes - before;
                if (failed != SourceCopyOutcome.Failed || !result.LeftBehind || charged != 82768 || new FileInfo(partial).Length != 82768 ||
                    result.LeftBehindPath == null || !result.LeftBehindPath.EndsWith("\\partial.bin", StringComparison.OrdinalIgnoreCase))
                    return LogFailCheck(log, "LiveJumpList_y1_partial", failed + " " + error + " charged=" + charged + " path=" + result.LeftBehindPath);

                // A second hard link (forced): this name is removed through the handle, the copy is reported as left
                // behind because the data could remain under the other link, and its bytes stay charged.
                int removals = 0;
                NoFollowSourceCopy.DeleteThroughHandleForTest = h => { removals++; return UserActivityCollector.DeleteThroughHandle(h); };
                NoFollowSourceCopy.LinkCountForTest = links => 2;
                before = NoFollowSourceCopy.StepBytes;
                string linked = Path.Combine(work, "linked.bin");
                SourceCopyOutcome extra = NoFollowSourceCopy.CopyExact(source, linked, 1 << 20, 1L << 30, false, null, 1 << 20, out result, out error);
                LjlResetExactHooks();
                charged = NoFollowSourceCopy.StepBytes - before;
                if (extra != SourceCopyOutcome.Failed || !error.Contains("another hard link") || removals != 1 || File.Exists(linked) ||
                    !result.LeftBehind || result.Data != null || charged != 100000)
                    return LogFailCheck(log, "LiveJumpList_y1_link_count", extra + " " + error + " removals=" + removals + " charged=" + charged);

                // A failure before the read-back (partial write) with another hard link: the name is removed through
                // the handle, but the bytes on disk stay charged and the copy is reported as left behind.
                removals = 0;
                NoFollowSourceCopy.DeleteThroughHandleForTest = h => { removals++; return UserActivityCollector.DeleteThroughHandle(h); };
                NoFollowSourceCopy.LinkCountForTest = links => 2;
                NoFollowSourceCopy.PartialWriteForTest = done => done >= 65536;
                before = NoFollowSourceCopy.StepBytes;
                string early = Path.Combine(work, "early.bin");
                SourceCopyOutcome earlyOutcome = NoFollowSourceCopy.CopyExact(source, early, 1 << 20, 1L << 30, false, null, 1 << 20, out result, out error);
                LjlResetExactHooks();
                charged = NoFollowSourceCopy.StepBytes - before;
                if (earlyOutcome != SourceCopyOutcome.Failed || removals != 1 || File.Exists(early) || !result.LeftBehind || charged != 82768)
                    return LogFailCheck(log, "LiveJumpList_y1_early_link", earlyOutcome + " " + error + " removals=" + removals + " charged=" + charged);
                return true;
            }
            finally { LjlResetExactHooks(); TryDeleteDir(work); }
        }

        private static bool LiveJumpList_collector_unlisted_outside_and_refused_folders(StringBuilder log)
        {
            string work = LjlTemp("ljl_y2_");
            try
            {
                // The manifest writer fails on the first row: every copy is counted once as having no row.
                JumpListsCollector.FailManifestRowForTest = rows => true;
                string output = Path.Combine(work, "out");
                List<string> gaps;
                try { gaps = LjlCollectExpectingErrors(output, LjlProfiles(work, "alice", 3)); }
                finally { LjlResetExactHooks(); }
                if (Directory.GetFiles(Path.Combine(output, ArtifactNames.JumpListsFolder)).Length != 3 ||
                    File.ReadAllLines(Path.Combine(output, ArtifactNames.JumpListFilesCsv)).Length != 1 ||
                    !gaps.Any(g => g.Contains("3 copies have no " + ArtifactNames.JumpListFilesCsv + " row")))
                    return LogFailCheck(log, "LiveJumpList_y2_unlisted", string.Join(" || ", gaps));

                // Copies that resolve outside the folder and cannot be removed are counted on their own.
                JumpListsCollector.ContainsForTest = h => false;
                NoFollowSourceCopy.DeleteThroughHandleForTest = h => false;
                string output2 = Path.Combine(work, "out2");
                try { gaps = LjlCollectExpectingErrors(output2, LjlProfiles(Path.Combine(work, "w2"), "bob", 2)); }
                finally { LjlResetExactHooks(); }
                if (!gaps.Any(g => g.Contains("2 copies resolved outside " + ArtifactNames.JumpListsFolder + " and could not be removed")) ||
                    gaps.Any(g => g.Contains("were removed") || g.Contains("failed copies could not be removed")))
                    return LogFailCheck(log, "LiveJumpList_y2_outside", string.Join(" || ", gaps));

                // A CustomDestinations folder that exists but fails the folder validation (forced status) is reported;
                // a missing one (erin's) is no gap.
                var dave = LjlProfileWith(work, "dave",
                    LjlFile(@"AutomaticDestinations\a1.automaticDestinations-ms", DestinationContainer(4, 2)),
                    LjlFile(@"CustomDestinations\c1.customDestinations-ms", LjlCustomUsb(5, @"E:\c.txt")));
                var erin = LjlProfileWith(work, "erin", LjlFile(@"AutomaticDestinations\e1.automaticDestinations-ms", DestinationContainer(4, 2)));
                string daveCustom = Path.Combine(dave.ProfilePath, @"AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations");
                JumpListsCollector.FolderStatusForTest = dir => string.Equals(dir, daveCustom, StringComparison.OrdinalIgnoreCase) ? "Remote-NotRead" : null;
                string output3 = Path.Combine(work, "out3");
                try { gaps = LjlCollectExpectingErrors(output3, new List<UserProfileInfo> { dave, erin }); }
                finally { LjlResetExactHooks(); }
                var names = Directory.GetFiles(Path.Combine(output3, ArtifactNames.JumpListsFolder)).Select(Path.GetFileName).OrderBy(x => x, StringComparer.Ordinal).ToList();
                if (!names.SequenceEqual(new[] { "dave_AutomaticDestinations_a1.automaticDestinations-ms", "erin_AutomaticDestinations_e1.automaticDestinations-ms" }) ||
                    !gaps.Any(g => g.Contains("Jump List folders not listed (their files were not copied): 1 ") &&
                        g.Contains(@"dave\CustomDestinations: refused (Remote-NotRead)")) || gaps.Any(g => g.Contains("erin")))
                    return LogFailCheck(log, "LiveJumpList_y2_refused", string.Join("|", names) + " | " + string.Join(" || ", gaps));
                return true;
            }
            finally
            {
                LjlResetExactHooks();
                TryDeleteDir(work);
            }
        }
    }
}
#endif
