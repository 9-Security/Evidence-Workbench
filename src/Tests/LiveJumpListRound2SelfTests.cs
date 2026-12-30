#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Collectors;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        // A profile folder with the given Jump List files (relative to Recent) and their bytes.
        private static UserProfileInfo LjlProfileWith(string work, string user, params KeyValuePair<string, byte[]>[] files)
        {
            string profile = Path.Combine(work, "profiles", user);
            foreach (var file in files)
            {
                string path = Path.Combine(profile, @"AppData\Roaming\Microsoft\Windows\Recent", file.Key);
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                File.WriteAllBytes(path, file.Value);
            }
            return new UserProfileInfo { UserName = user, ProfilePath = profile };
        }

        private static KeyValuePair<string, byte[]> LjlFile(string relative, byte[] bytes)
        {
            return new KeyValuePair<string, byte[]>(relative, bytes);
        }

        // Automatic file whose DestList declares two entries: the first is valid, the second runs past the stream.
        private static byte[] LjlTruncatedDestList()
        {
            byte[] bytes = DestinationContainer(4, 2);
            WriteCfbUInt16(bytes, 2560 + 174 + 128, 0x7FFF);
            return bytes;
        }

        private static string LjlCollectToCase(string work, string output, List<UserProfileInfo> profiles, out CaseData c, out FactStore store)
        {
            Directory.CreateDirectory(output);
            JumpListsCollector.ConsumeCoverageGaps();
            JumpListsCollector.Collect(output, profiles);
            c = LiveLnkCase(output, Path.Combine(work, "analysis_" + Path.GetFileName(output)));
            store = FactStore.BuildFromCase(c);
            return string.Join(" || ", c.LoadWarnings);
        }

        private static bool LiveJumpList_empty_and_damaged_copies_keep_csv_rows(StringBuilder log)
        {
            string work = LjlTemp("ljl_r1_");
            try
            {
                byte[] empty = new byte[12];
                empty[0] = 2;
                byte[] junk = Enumerable.Repeat((byte)0x5A, 64).ToArray();
                var profile = LjlProfileWith(work, "alice",
                    LjlFile(@"CustomDestinations\empty.customDestinations-ms", empty),
                    LjlFile(@"CustomDestinations\junk.customDestinations-ms", junk),
                    LjlFile(@"AutomaticDestinations\trunc.automaticDestinations-ms", LjlTruncatedDestList()),
                    LjlFile(@"AutomaticDestinations\good.automaticDestinations-ms", DestinationContainer(4, 2)));
                CaseData c;
                FactStore store;
                string all = LjlCollectToCase(work, Path.Combine(work, "out"), new List<UserProfileInfo> { profile }, out c, out store);
                var rows = File.ReadAllLines(Path.Combine(work, "out", ArtifactNames.JumpListsCsv)).Skip(1).Select(CsvUtils.SplitLine).ToList();
                var csv = LjlCsvFactsOf(store);
                Func<string, int> csvRows = app => rows.Count(r => r[2] == app);
                Func<string, int> csvFacts = app => csv.Count(f => LiveLnkEntity(f, "AppId") == app);
                // The empty container gives no fact (complete, no destination) and the junk file is not parsed completely:
                // both keep their one empty-path row. The truncated DestList gives its first entry but keeps all its rows.
                if (csvRows("empty") != 1 || csvFacts("empty") != 1 || csvRows("junk") != 1 || csvFacts("junk") != 1 ||
                    csvRows("trunc") == 0 || csvFacts("trunc") != csvRows("trunc"))
                    return LogFailCheck(log, "LiveJumpList_r2_kept_rows", "rows " + csvRows("empty") + "/" + csvRows("junk") + "/" + csvRows("trunc") +
                        " facts " + csvFacts("empty") + "/" + csvFacts("junk") + "/" + csvFacts("trunc") + " | " + all);
                var live = LjlFactsOf(store);
                if (!live.Any(f => LiveLnkEntity(f, "AppId") == "trunc" && LiveLnkEntity(f, "EntryNumber") == "10") ||
                    live.Any(f => LiveLnkEntity(f, "AppId") == "empty") || csvFacts("good") != 0 || csvRows("good") == 0)
                    return LogFailCheck(log, "LiveJumpList_r2_live", string.Join(" || ", live.Select(LjlEntities)) + " | " + all);
                string warning = c.LoadWarnings.FirstOrDefault(w => w.StartsWith(LiveJumpListFacts.CsvWarningPrefix));
                if (warning == null || !warning.Contains("its copy gave no facts: 1") ||
                    !warning.Contains("its copy was not parsed completely: " + (1 + csvRows("trunc"))))
                    return LogFailCheck(log, "LiveJumpList_r2_warning", all);
                if (!c.LoadWarnings.Any(w => w.StartsWith(LiveJumpListFacts.SkipsWarningPrefix) && w.Contains("truncated entries: 1") && w.Contains("malformed custom file: 1")))
                    return LogFailCheck(log, "LiveJumpList_r2_skips", all);
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveJumpList_copy_containment_and_read_back(StringBuilder log)
        {
            string work = LjlTemp("ljl_r3_");
            string junction = null;
            try
            {
                string output = Path.Combine(work, "out"), outside = Path.Combine(work, "outside");
                Directory.CreateDirectory(output);
                Directory.CreateDirectory(outside);
                string source = Path.Combine(work, "src.customDestinations-ms");
                byte[] bytes = LjlCustomUsb(9, @"E:\x.txt");
                File.WriteAllBytes(source, bytes);
                var stamp = new DateTime(2022, 2, 3, 4, 5, 6, DateTimeKind.Utc);
                File.SetLastWriteTimeUtc(source, stamp);
                UserActivityCollector.OwnedOutputFolder folder = UserActivityCollector.OwnedOutputFolder.Create(output, ArtifactNames.JumpListsFolder);
                try
                {
                    // A copy that fails the destination check is removed through its handle; nothing stays.
                    string error;
                    ExactCopyResult result;
                    SourceCopyOutcome refused = NoFollowSourceCopy.CopyExact(source, Path.Combine(folder.FullPath, "a.customDestinations-ms"),
                        1 << 20, 1L << 30, true, h => false, 1 << 20, out result, out error);
                    if (refused != SourceCopyOutcome.OutsideFolder || result.LeftBehind || result.Written != null || !error.Contains("was removed") ||
                        File.Exists(Path.Combine(folder.FullPath, "a.customDestinations-ms")) || !File.Exists(source))
                        return LogFailCheck(log, "LiveJumpList_r3_refused", refused + " " + error);
                    // A kept copy is read back through the handle that wrote it: bytes, size, times and file identity.
                    string b = Path.Combine(folder.FullPath, "b.customDestinations-ms");
                    SourceCopyOutcome ok = NoFollowSourceCopy.CopyExact(source, b, 1 << 20, 1L << 30, true, folder.Contains, 1 << 20, out result, out error);
                    if (ok != SourceCopyOutcome.Copied || result.Written != b || result.Data == null || !result.Data.SequenceEqual(bytes) ||
                        result.Size != bytes.Length || result.ModifiedUtc != stamp || result.FileIndex == 0 || result.LeftBehind ||
                        !File.ReadAllBytes(b).SequenceEqual(bytes) || File.GetLastWriteTimeUtc(b) != stamp)
                        return LogFailCheck(log, "LiveJumpList_r3_copied", ok + " " + error + " " + result.ModifiedUtc.ToString("o"));
                    // Over the read-back limit: kept with its metadata, no bytes.
                    SourceCopyOutcome big = NoFollowSourceCopy.CopyExact(source, Path.Combine(folder.FullPath, "c.customDestinations-ms"),
                        1 << 20, 1L << 30, true, folder.Contains, 4, out result, out error);
                    if (big != SourceCopyOutcome.Copied || result.Data != null || result.Size != bytes.Length)
                        return LogFailCheck(log, "LiveJumpList_r3_read_back_oversized", big + " " + error);
                    SourceCopyOutcome taken = NoFollowSourceCopy.CopyExact(source, b, 1 << 20, 1L << 30, true, folder.Contains, 1 << 20, out result, out error);
                    if (taken != SourceCopyOutcome.NameTaken || !File.ReadAllBytes(b).SequenceEqual(bytes))
                        return LogFailCheck(log, "LiveJumpList_r3_taken", taken + " " + error);
                    // A junction inside the folder is not "in" the folder.
                    File.WriteAllBytes(Path.Combine(outside, "c.customDestinations-ms"), bytes);
                    junction = Path.Combine(folder.FullPath, "j");
                    if (!TryRunMklink("/J \"" + junction + "\" \"" + outside + "\""))
                    {
                        junction = null;
                        return LogFailCheck(log, "LiveJumpList_r3_junction", "mklink /J failed; the containment check could not run");
                    }
                    using (var viaJunction = new FileStream(Path.Combine(junction, "c.customDestinations-ms"), FileMode.Open, FileAccess.Read))
                        if (folder.Contains(viaJunction.SafeFileHandle)) return LogFailCheck(log, "LiveJumpList_r3_contains");
                    SourceCopyOutcome redirected = NoFollowSourceCopy.CopyExact(source, Path.Combine(junction, "d.customDestinations-ms"),
                        1 << 20, 1L << 30, true, folder.Contains, 1 << 20, out result, out error);
                    if (redirected != SourceCopyOutcome.OutsideFolder || result.LeftBehind || File.Exists(Path.Combine(outside, "d.customDestinations-ms")))
                        return LogFailCheck(log, "LiveJumpList_r3_redirected", redirected + " " + error);
                }
                finally
                {
                    try { if (junction != null && Directory.Exists(junction)) Directory.Delete(junction, false); } catch (Exception) { }
                    junction = null;
                    folder.Handle.Dispose();
                }
                return true;
            }
            finally
            {
                try { if (junction != null && Directory.Exists(junction)) Directory.Delete(junction, false); } catch (Exception) { }
                TryDeleteDir(work);
            }
        }

        private static bool LiveJumpList_allocator_keeps_user_prefix(StringBuilder log)
        {
            // "alice_AutomaticDestinations_abcdef" (34) + ".automaticDestinations-ms" (25); the prefix keeps 28.
            const string name = "alice_AutomaticDestinations_abcdef.automaticDestinations-ms";
            int keep = UserActivityCollector.CopyNamePrefixLength("alice", "AutomaticDestinations");
            int clipped;
            bool lost;
            string first = new UserActivityCollector.LnkNameAllocator(53).Reserve(name, keep, out clipped, out lost);
            if (first != "alice_AutomaticDestinations_.automaticDestinations-ms" || clipped != 28 || lost)
                return LogFailCheck(log, "LiveJumpList_alloc_first_boundary", first + " " + clipped);
            if (new UserActivityCollector.LnkNameAllocator(52).Reserve(name, keep, out clipped, out lost) != null || !lost)
                return LogFailCheck(log, "LiveJumpList_alloc_first_lost");
            var at = new UserActivityCollector.LnkNameAllocator(59);
            at.Reserve(name, keep, out clipped, out lost);
            string second = at.Reserve(name, keep, out clipped, out lost);
            if (second != "alice_AutomaticDestinations__2.automaticDestinations-ms" || clipped != 28 || lost ||
                !UserActivityCollector.CopyNameMatches(second, name, "28", keep))
                return LogFailCheck(log, "LiveJumpList_alloc_collision_boundary", second + " " + clipped);
            var below = new UserActivityCollector.LnkNameAllocator(58);
            if (below.Reserve(name, keep, out clipped, out lost) == null || lost ||
                below.Reserve(name, keep, out clipped, out lost) != null || !lost)
                return LogFailCheck(log, "LiveJumpList_alloc_collision_lost");
            // Shortcuts use the same rule ("alice_", 6) and count such names as a gap (collision key at the boundary).
            var lnk = new UserActivityCollector.LnkNameAllocator(16);
            lnk.Reserve("alice_Recent_x.lnk", 6, out clipped, out lost);
            var lnkBelow = new UserActivityCollector.LnkNameAllocator(15);
            lnkBelow.Reserve("alice_Recent_x.lnk", 6, out clipped, out lost);
            if (lnk.Reserve("alice_Recent_x.lnk", 6, out clipped, out lost) != "alice__2.lnk" || lost ||
                lnkBelow.Reserve("alice_Recent_x.lnk", 6, out clipped, out lost) != null || !lost)
                return LogFailCheck(log, "LiveJumpList_alloc_lnk");
            var stats = new UserActivityCollector.LnkCopyStats { PrefixLost = 2 };
            if (stats.Lost != 2 || !stats.Gaps()[0].Contains("2 whose destination name could not keep the user prefix"))
                return LogFailCheck(log, "LiveJumpList_alloc_lnk_gap", string.Join(" | ", stats.Gaps()));

            // The collector does not copy a file whose name cannot keep the prefix (output path too long).
            string work = LjlTemp("ljl_r4_");
            try
            {
                var profile = LjlProfileWith(work, "alice", LjlFile(@"CustomDestinations\f0.customDestinations-ms", LjlCustomUsb(1, @"E:\a.txt")));
                // JumpLists\ path of 213 characters: budget 45 < 22 + 25 ("alice_CustomDestinations_").
                string output = Path.Combine(work, "o");
                output = Path.Combine(output, new string('d', 213 - output.Length - 1 - ArtifactNames.JumpListsFolder.Length - 1));
                Directory.CreateDirectory(output);
                JumpListsCollector.ConsumeCoverageGaps();
                JumpListsCollector.Collect(output, new List<UserProfileInfo> { profile });
                List<string> gaps = JumpListsCollector.ConsumeCoverageGaps();
                if (Directory.GetFiles(Path.Combine(output, ArtifactNames.JumpListsFolder)).Length != 0 ||
                    File.ReadAllLines(Path.Combine(output, ArtifactNames.JumpListFilesCsv)).Length != 1 ||
                    !gaps.Any(g => g.Contains("1 because the output path is too long to keep the user prefix") &&
                        g.Contains("alice_CustomDestinations_f0.customDestinations-ms")))
                    return LogFailCheck(log, "LiveJumpList_alloc_collector", string.Join(" || ", gaps));
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveJumpList_fallback_user_is_profile_folder(StringBuilder log)
        {
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify);
            string leaf = Path.GetFileName(profile.TrimEnd('\\', '/'));
            UserProfileInfo current = UserProfileHelper.CurrentProfileFallback();
            if (current == null || current.UserName != leaf || current.ProfilePath != profile)
                return LogFailCheck(log, "LiveJumpList_fallback_current");
            var roots = UserActivityCollector.BuildRecentRoots(new List<UserProfileInfo>());
            if (roots.Count != 2 || roots.Any(r => r.User != leaf)) return LogFailCheck(log, "LiveJumpList_fallback_roots", string.Join("|", roots.Select(r => r.User)));
            var list = UserProfileHelper.ProfilesOrCurrent(new List<UserProfileInfo>());
            var given = new List<UserProfileInfo> { new UserProfileInfo { UserName = "u", ProfilePath = @"C:\Users\u" } };
            if (list.Count != 1 || list[0].UserName != leaf || UserProfileHelper.ProfilesOrCurrent(given).Single().UserName != "u")
                return LogFailCheck(log, "LiveJumpList_fallback_profiles");
            return true;
        }

        private static bool LiveJumpList_collector_order_and_failed_slots(StringBuilder log)
        {
            string work = LjlTemp("ljl_r6_");
            try
            {
                // alice's first file is oversized and not copied: its slot goes to her next file, then a second round
                // gives the last free slot to her third file; bob gets his one file.
                List<UserProfileInfo> profiles = LjlProfiles(work, "alice", 4, "bob", 1);
                string big = Path.Combine(profiles[0].ProfilePath, @"AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\f0.customDestinations-ms");
                using (var stream = File.Open(big, FileMode.Create)) stream.SetLength(NoFollowSourceCopy.JumpListMaxBytes + 1);
                string output = Path.Combine(work, "out");
                Directory.CreateDirectory(output);
                JumpListsCollector.ConsumeCoverageGaps();
                JumpListsCollector.CopyCapForTest = 3;
                try { JumpListsCollector.Collect(output, profiles); }
                finally { JumpListsCollector.CopyCapForTest = null; }
                List<string> gaps = JumpListsCollector.ConsumeCoverageGaps();
                var names = Directory.GetFiles(Path.Combine(output, ArtifactNames.JumpListsFolder)).Select(Path.GetFileName).OrderBy(x => x, StringComparer.Ordinal).ToList();
                if (!names.SequenceEqual(new[] { "alice_CustomDestinations_f1.customDestinations-ms", "alice_CustomDestinations_f2.customDestinations-ms",
                    "bob_CustomDestinations_f0.customDestinations-ms" }))
                    return LogFailCheck(log, "LiveJumpList_slots_names", string.Join("|", names));
                if (!gaps.Any(g => g.Contains("1 over the 3-copy cap or the attempt limit")))
                    return LogFailCheck(log, "LiveJumpList_slots_gap", string.Join(" || ", gaps));

                // Automatic and Custom files take turns within a user's share, each in name order.
                var carol = LjlProfileWith(work, "carol",
                    LjlFile(@"AutomaticDestinations\b2.automaticDestinations-ms", DestinationContainer(4, 2)),
                    LjlFile(@"AutomaticDestinations\a1.automaticDestinations-ms", DestinationContainer(4, 2)),
                    LjlFile(@"CustomDestinations\d2.customDestinations-ms", LjlCustomUsb(3, @"E:\d.txt")),
                    LjlFile(@"CustomDestinations\c1.customDestinations-ms", LjlCustomUsb(4, @"E:\c.txt")));
                string output2 = Path.Combine(work, "out2");
                Directory.CreateDirectory(output2);
                JumpListsCollector.CopyCapForTest = 2;
                try { JumpListsCollector.Collect(output2, new List<UserProfileInfo> { carol }); }
                finally { JumpListsCollector.CopyCapForTest = null; }
                JumpListsCollector.ConsumeCoverageGaps();
                names = Directory.GetFiles(Path.Combine(output2, ArtifactNames.JumpListsFolder)).Select(Path.GetFileName).OrderBy(x => x, StringComparer.Ordinal).ToList();
                if (!names.SequenceEqual(new[] { "carol_AutomaticDestinations_a1.automaticDestinations-ms", "carol_CustomDestinations_c1.customDestinations-ms" }))
                    return LogFailCheck(log, "LiveJumpList_slots_interleave", string.Join("|", names));
                return true;
            }
            finally { JumpListsCollector.CopyCapForTest = null; TryDeleteDir(work); }
        }

        private static bool LiveJumpList_refund_through_load(StringBuilder log)
        {
            string work = LjlTemp("ljl_r9_");
            try
            {
                string root = Path.Combine(work, "case");
                string jl = Path.Combine(root, ArtifactNames.JumpListsFolder);
                Directory.CreateDirectory(jl);
                const string a = "alice_CustomDestinations_a.customDestinations-ms", b = "alice_CustomDestinations_b.customDestinations-ms";
                byte[] first = LjlCustomUsb(0x1111, @"E:\a.txt"), second = LjlCustomUsb(0x2222, @"E:\b.txt");
                File.WriteAllBytes(Path.Combine(jl, a), first);
                File.WriteAllBytes(Path.Combine(jl, b), second);
                LjlWriteManifest(root,
                    LjlRow(a, "alice", LjlRecent + @"CustomDestinations\a.customDestinations-ms", first.Length),
                    LjlRow(b, "alice", LjlRecent + @"CustomDestinations\b.customDestinations-ms", second.Length));
                CaseData c = LiveLnkCase(root, Path.Combine(work, "analysis"));
                // The first copy changes after loading (same size): it is admitted, not read, and its bytes go back,
                // so the second copy still fits a case limit one byte short of both.
                File.WriteAllBytes(Path.Combine(jl, a), LjlCustomUsb(0x3333, @"E:\a.txt"));
                TreeJumpListFacts.CaseBytesForTest = first.Length + second.Length - 1;
                FactStore store;
                try { store = FactStore.BuildFromCase(c); }
                finally { TreeJumpListFacts.CaseBytesForTest = null; }
                var facts = LjlFactsOf(store);
                string all = string.Join(" || ", c.LoadWarnings);
                if (facts.Count != 1 || LiveLnkEntity(facts[0], "Path") != @"E:\b.txt" ||
                    !c.LoadWarnings.Any(w => w.StartsWith(LiveJumpListFacts.WarningPrefix + "1 unreadable or changed")) ||
                    c.LoadWarnings.Any(w => w.Contains("case byte limit")))
                    return LogFailCheck(log, "LiveJumpList_refund_load", facts.Count + " | " + all);
                return true;
            }
            finally { TreeJumpListFacts.CaseBytesForTest = null; TryDeleteDir(work); }
        }

        // Collects the profiles and builds the store; per user: (jump_lists.csv rows, rows left out, live facts).
        private static Dictionary<string, int[]> LjlRunPerUser(string work, string tag, List<UserProfileInfo> profiles,
            out List<string[]> rows, out string warnings)
        {
            string output = Path.Combine(work, tag);
            Directory.CreateDirectory(output);
            JumpListsCollector.Collect(output, profiles);
            JumpListsCollector.ConsumeCoverageGaps();
            rows = File.ReadAllLines(Path.Combine(output, ArtifactNames.JumpListsCsv)).Skip(1).Select(CsvUtils.SplitLine).ToList();
            CaseData c = LiveLnkCase(output, Path.Combine(work, "analysis_" + tag));
            FactStore store = FactStore.BuildFromCase(c);
            warnings = string.Join(" || ", c.LoadWarnings);
            var csv = LjlCsvFactsOf(store);
            var live = LjlFactsOf(store);
            var counts = new Dictionary<string, int[]>();
            foreach (UserProfileInfo profile in profiles)
            {
                string user = profile.UserName;
                int total = rows.Count(r => r[4] == user);
                counts[user] = new[] { total, total - csv.Count(f => LiveLnkEntity(f, "User") == user), live.Count(f => LiveLnkEntity(f, "User") == user) };
            }
            return counts;
        }

        private static bool LiveJumpList_collector_injection_end_to_end(StringBuilder log)
        {
            string work = LjlTemp("ljl_r9b_");
            try
            {
                // alice's file name imitates a Copy= field naming bob's copy; both copies keep their manifest rows.
                const string evil = "x; Copy=bob_AutomaticDestinations_abc.automaticDestinations-ms; .automaticDestinations-ms";
                var alice = LjlProfileWith(work, "alice", LjlFile(@"AutomaticDestinations\" + evil, DestinationContainer(4, 2)));
                var bob = LjlProfileWith(work, "bob", LjlFile(@"AutomaticDestinations\abc.automaticDestinations-ms", DestinationContainer(4, 2)));
                List<string[]> rows, bobOnlyRows;
                string warnings, bobOnlyWarnings;
                Dictionary<string, int[]> both = LjlRunPerUser(work, "both", new List<UserProfileInfo> { alice, bob }, out rows, out warnings);
                Dictionary<string, int[]> bobOnly = LjlRunPerUser(work, "bob_only", new List<UserProfileInfo> { bob }, out bobOnlyRows, out bobOnlyWarnings);
                string aliceCopy = UserActivityCollector.BuildCopyName("alice", "AutomaticDestinations", evil), copy;
                if (rows.Count(r => r[4] == "alice") == 0 || rows.Where(r => r[4] == "alice").Any(r =>
                        !JumpListNormalizer.TryGetCopyName(r[5], out copy) || copy != aliceCopy || r[5].IndexOf("%3B Copy%3Dbob_", StringComparison.Ordinal) < 0))
                    return LogFailCheck(log, "LiveJumpList_injection_details", string.Join(" / ", rows.Select(r => r[5])));
                // bob's rows are decided exactly as without alice's file; alice's identical file is decided by her own
                // copy alone, so it gives the same counts as bob's.
                int[] b = both["bob"], a = both["alice"], solo = bobOnly["bob"];
                if (solo[0] == 0 || solo[1] == 0 || solo[2] == 0 || b[0] != solo[0] || b[1] != solo[1] || b[2] != solo[2] ||
                    a[0] != solo[0] || a[1] != solo[1] || a[2] != solo[2])
                    return LogFailCheck(log, "LiveJumpList_injection_rows", "alice " + string.Join("/", a) + " bob " + string.Join("/", b) +
                        " bob alone " + string.Join("/", solo) + " | " + warnings + " | " + bobOnlyWarnings);
                return true;
            }
            finally { TryDeleteDir(work); }
        }
    }
}
#endif
