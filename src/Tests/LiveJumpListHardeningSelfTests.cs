#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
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
        private const string LjlCsvHeader = "Time,Source,AppId,Path,User,Details";

        // One jump_lists.csv row as the collector writes it (Details built from encoded names unless given).
        private static string LjlCsvRow(string source, string appId, string path, string user, string details)
        {
            return string.Join(",", new[] { "2021-01-01 00:00:00", source, appId, path, user, details }.Select(CsvUtils.EscapeField).ToArray());
        }

        private static string LjlDetails(string fileName, string copy)
        {
            return JumpListNormalizer.FileDetailMarker + JumpListNormalizer.EncodeDetailValue(fileName) + JumpListNormalizer.CopyDetailMarker +
                JumpListNormalizer.EncodeDetailValue(copy) + "; Parser=OLE-CFB";
        }

        private static string LjlTemp(string tag)
        {
            return Path.Combine(Path.GetTempPath(), tag + Guid.NewGuid().ToString("N").Substring(0, 8));
        }

        private static bool LiveJumpList_csv_rows_replaced_only_when_covered(StringBuilder log)
        {
            string work = LjlTemp("ljl_b_");
            try
            {
                string root = Path.Combine(work, "case");
                string jl = Path.Combine(root, ArtifactNames.JumpListsFolder);
                Directory.CreateDirectory(jl);
                const string abcCopy = "alice_AutomaticDestinations_abc.automaticDestinations-ms";
                const string semiCopy = "alice_CustomDestinations_a;b.customDestinations-ms";
                const string commaCopy = "alice_CustomDestinations_a,b.customDestinations-ms";
                byte[] abc = DestinationContainer(4, 2), semi = LjlCustomUsb(10, @"E:\semi.txt"), comma = LjlCustomUsb(11, @"E:\comma.txt");
                File.WriteAllBytes(Path.Combine(jl, abcCopy), abc);
                File.WriteAllBytes(Path.Combine(jl, semiCopy), semi);
                File.WriteAllBytes(Path.Combine(jl, commaCopy), comma);
                // The comma copy has no row, so it is not parsed.
                LjlWriteManifest(root,
                    LjlRow(abcCopy, "alice", LjlRecent + @"AutomaticDestinations\abc.automaticDestinations-ms", abc.Length),
                    LjlRow(semiCopy, "alice", LjlRecent + @"CustomDestinations\a;b.customDestinations-ms", semi.Length));
                const string auto = "JumpList_Automatic", custom = "JumpList_Custom", abcFile = "abc.automaticDestinations-ms";
                string evil = "evil; Copy=" + abcCopy + ".customDestinations-ms";
                var rows = new List<string>
                {
                    LjlCsvRow(auto, "abc", @"E:\d", "alice", LjlDetails(abcFile, abcCopy)),                       // 2 replaced
                    LjlCsvRow(auto, "abc", @"E:\notthere.txt", "alice", LjlDetails(abcFile, abcCopy)),            // 3 kept: path
                    LjlCsvRow(auto, "abc", @"E:\d", "bob", LjlDetails(abcFile, abcCopy)),                         // 4 kept: user
                    LjlCsvRow(custom, "abc", @"E:\d", "alice", LjlDetails(abcFile, abcCopy)),                     // 5 kept: type
                    LjlCsvRow(auto, "abd", @"E:\d", "alice", LjlDetails("abd.automaticDestinations-ms", abcCopy)), // 6 kept: file name
                    LjlCsvRow(auto, "abc", "", "alice", LjlDetails(abcFile, abcCopy)),                            // 7 replaced
                    LjlCsvRow(auto, "abc", @"E:\d", "alice", "File: abc.automaticDestinations-ms; Copy=" + abcCopy + "; Copy=" + abcCopy), // 8 two fields
                    LjlCsvRow(auto, "abc", @"E:\d", "alice", "File: abc.automaticDestinations-ms; Copy=%ZZ; Parser=OLE-CFB"),          // 9 bad escape
                    LjlCsvRow(custom, "a;b", @"E:\semi.txt", "alice", "File: a;b.customDestinations-ms; Copy=alice_CustomDestinations_a%3bb.customDestinations-ms"), // 10 lower-case hex
                    LjlCsvRow(custom, "a;b", @"E:\semi.txt", "alice", LjlDetails("a;b.customDestinations-ms", semiCopy)),     // 11 replaced
                    LjlCsvRow(custom, "a,b", @"E:\comma.txt", "alice", LjlDetails("a,b.customDestinations-ms", commaCopy)),   // 12 not parsed
                    // 13: a source named to inject a Copy= field; encoded, the row names its own (unparsed) copy.
                    LjlCsvRow(auto, "abc", @"E:\d", "alice", LjlDetails(evil, "bob_CustomDestinations_" + evil)),
                    // 14: the same injection unencoded (not what the collector writes): two Copy= fields.
                    LjlCsvRow(auto, "abc", @"E:\d", "alice", "File: " + evil + "; Copy=bob_CustomDestinations_evil.customDestinations-ms; Parser=OLE-CFB"),
                    LjlCsvRow(auto, "abc", @"E:\d", "alice", "File: abc.automaticDestinations-ms; Parser=OLE-CFB")                     // 15 old format
                };
                File.WriteAllText(Path.Combine(root, ArtifactNames.JumpListsCsv), LjlCsvHeader + "\r\n" + string.Join("\r\n", rows) + "\r\n", new UTF8Encoding(false));
                CaseData c = LiveLnkCase(root, Path.Combine(work, "analysis"));
                FactStore store = FactStore.BuildFromCase(c);
                string all = string.Join(" || ", c.LoadWarnings);
                var lines = LjlCsvFactsOf(store).Select(f => int.Parse(f.RawRef.Substring(f.RawRef.LastIndexOf(':') + 1))).OrderBy(x => x).ToList();
                if (!lines.SequenceEqual(new[] { 3, 4, 5, 6, 8, 9, 10, 12, 13, 14, 15 }))
                    return LogFailCheck(log, "LiveJumpList_cover_rows", string.Join(",", lines) + " | " + all);
                if (LjlFactsOf(store).Count != 3 || !LjlFactsOf(store).Any(f => LiveLnkEntity(f, "AppId") == "a;b"))
                    return LogFailCheck(log, "LiveJumpList_cover_live", string.Join(" || ", LjlFactsOf(store).Select(LjlEntities)));
                string warning = c.LoadWarnings.FirstOrDefault(w => w.StartsWith(LiveJumpListFacts.CsvWarningPrefix));
                if (warning == null || !warning.StartsWith(LiveJumpListFacts.CsvWarningPrefix + "3 rows of ") ||
                    !warning.Contains("4 rows naming a parsed copy were kept") || !warning.Contains("its path is not a target path of the copy's facts: 1") ||
                    !warning.Contains("its user or Jump List type does not match the copy: 2") || !warning.Contains("its file name or AppId does not match the copy: 1") ||
                    !warning.Contains(ArtifactNames.JumpListsCsv + ":3") || !FactStoreBuildCoordinator.IsNormalizationWarning(warning))
                    return LogFailCheck(log, "LiveJumpList_cover_warning", all);

                // Encoding is reversible and only an exact, single field is accepted.
                string decoded;
                if (JumpListNormalizer.EncodeDetailValue("a;b=c%d\r") != "a%3Bb%3Dc%25d%0D" ||
                    !JumpListNormalizer.TryDecodeDetailValue("a%3Bb%3Dc%25d%0D", out decoded) || decoded != "a;b=c%d\r" ||
                    JumpListNormalizer.TryDecodeDetailValue("a%3bb", out decoded) || JumpListNormalizer.TryDecodeDetailValue("a%4", out decoded) ||
                    JumpListNormalizer.TryDecodeDetailValue("a%41", out decoded))
                    return LogFailCheck(log, "LiveJumpList_cover_encoding");
                string copy;
                if (JumpListNormalizer.TryGetCopyName("Copy=x; Parser=a", out copy) || JumpListNormalizer.TryGetCopyName("File: a;Copy=x", out copy) ||
                    JumpListNormalizer.TryGetCopyName("File: a; Copy=", out copy) || JumpListNormalizer.TryGetCopyName("File: a; Copy=x; copy=y", out copy) ||
                    !JumpListNormalizer.TryGetCopyName(LjlDetails(evil, semiCopy), out copy) || copy != semiCopy)
                    return LogFailCheck(log, "LiveJumpList_cover_field");
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveJumpList_emit_completeness_time_policy_and_refund(StringBuilder log)
        {
            // A file cut by the fact limit is incomplete: its rows are kept for coverage.
            var cut = new TreeJumpListFacts();
            typeof(TreeJumpListFacts).GetField("emitted", BindingFlags.NonPublic | BindingFlags.Instance).SetValue(cut, 49999);
            var store = new FactStore();
            var source = new TreeJumpListFacts.Source { Profile = "alice", OriginalPath = LjlRecent + @"AutomaticDestinations\abc.automaticDestinations-ms",
                AppId = "abc", Automatic = true, Modified = new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc), TimeSource = "t", UnknownWhenNoFileTime = true };
            TreeJumpListFacts.EmitResult partial = cut.Emit(DestinationContainer(4, 2), source, store, "x");
            TreeJumpListFacts.EmitResult whole = new TreeJumpListFacts().Emit(DestinationContainer(4, 2), source, new FactStore(), "x");
            if (partial.Complete || partial.Facts.Count != 1 || store.Facts.Count != 1 || !whole.Complete || whole.Facts.Count < 2)
                return LogFailCheck(log, "LiveJumpList_emit_complete", partial.Facts.Count + "/" + whole.Facts.Count);
            var row = new LiveLnkManifestRow { RawUser = "alice", RawOriginalPath = source.OriginalPath, OriginalParent = "AutomaticDestinations" };
            var copies = new LiveJumpListCopies();
            copies.Add("alice_AutomaticDestinations_abc.automaticDestinations-ms", row, partial);
            var csvRow = new JumpListCsvRow { Line = 2, Source = "JumpList_Automatic", AppId = "abc", User = "alice", Path = "",
                CopyName = "alice_AutomaticDestinations_abc.automaticDestinations-ms", FileName = "abc.automaticDestinations-ms" };
            if (copies.Decide(csvRow) != CopyRowDecision.KeptForCoverage) return LogFailCheck(log, "LiveJumpList_emit_incomplete_kept");
            var complete = new LiveJumpListCopies();
            complete.Add(csvRow.CopyName, row, whole);
            if (complete.Decide(csvRow) != CopyRowDecision.Replaced) return LogFailCheck(log, "LiveJumpList_emit_complete_replaced");
            csvRow.CopyName = csvRow.CopyName.ToUpperInvariant();
            if (complete.Decide(csvRow) != CopyRowDecision.Keep) return LogFailCheck(log, "LiveJumpList_emit_case_exact");

            // Tree output keeps its time policy when the file time is DateTime.MinValue; only live makes it unknown.
            byte[] customFile = LjlCustomUsb(5, @"E:\t.txt");
            var treeSource = new TreeJumpListFacts.Source { Profile = "alice", OriginalPath = "C/Users/alice/x.customDestinations-ms",
                Modified = DateTime.MinValue, TimeSource = "tree filesystem" };
            Fact tree = new TreeJumpListFacts().Emit(customFile, treeSource, new FactStore(), "x").Facts.Single();
            if (tree.TimeKind != "MetadataTime" || tree.TimeConfidence != "Unknown" || !tree.Id.StartsWith("TreeJumpList_") ||
                tree.ParserNote.IndexOf(" Time is the modification time of the file, not of the destination (tree filesystem).", StringComparison.Ordinal) < 0)
                return LogFailCheck(log, "LiveJumpList_tree_time_policy", tree.TimeKind + " " + tree.TimeConfidence + " | " + tree.ParserNote);
            treeSource.UnknownWhenNoFileTime = true;
            Fact live = new TreeJumpListFacts().Emit(customFile, treeSource, new FactStore(), "x").Facts.Single();
            if (live.TimeKind != FactTimeMetadata.UnknownTimeKind || live.TimeConfidence != FactTimeMetadata.LowConfidence ||
                live.ParserNote.IndexOf(" Time is unknown:", StringComparison.Ordinal) < 0)
                return LogFailCheck(log, "LiveJumpList_live_time_policy", live.TimeKind + " | " + live.ParserNote);

            // A file admitted but not read gives its case bytes back (17 x 15 MiB fit in 256 MiB, the 18th does not).
            var budget = new TreeJumpListFacts();
            const long size = 15L * 1024 * 1024;
            for (int i = 0; i < 17; i++) if (!budget.Admit(size, "f" + i)) return LogFailCheck(log, "LiveJumpList_refund_fill", i.ToString());
            if (budget.Admit(size, "over")) return LogFailCheck(log, "LiveJumpList_refund_limit");
            budget.Refund(size);
            if (!budget.Admit(size, "after")) return LogFailCheck(log, "LiveJumpList_refund_given_back");
            return true;
        }

        // Validates rows with LiveLnkManifest.Read; copySizes holds each copied name with size 10.
        private static LiveLnkManifest LjlReadManifest(string root, LiveManifestKind kind, params string[][] rows)
        {
            Directory.CreateDirectory(root);
            string path = Path.Combine(root, "m.csv");
            var sizes = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            var lines = new List<string> { LiveManifestHeader };
            foreach (string[] r in rows)
            {
                sizes[r[0]] = 10;
                lines.Add(LiveManifestLine(r[0], r[1], r[2], LjlTime, LjlTime, LjlTime, "10", r[3]));
            }
            File.WriteAllText(path, string.Join("\r\n", lines) + "\r\n", new UTF8Encoding(false));
            return LiveLnkManifest.Read(path, LiveLnkFacts.FolderFinalPath(root), new FileInfo(path).Length,
                EvidenceManifest.ComputeSha256(path), sizes, kind);
        }

        private static bool LiveManifest_clip_and_profile_checks(StringBuilder log)
        {
            string work = LjlTemp("ljl_d_");
            try
            {
                const string recent = @"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\";
                const string auto = recent + @"AutomaticDestinations\";
                var cases = new[]
                {
                    // Shortcuts (the user prefix is "alice_", 6 characters).
                    new { Kind = LiveManifestKind.Shortcuts, Row = new[] { "alice_Recent_lon.lnk", "alice", recent + "longname.lnk", "16" }, Reason = "" },
                    new { Kind = LiveManifestKind.Shortcuts, Row = new[] { "alice_sub_y.lnk", "alice", @"C:\Users\alice\Desktop\sub\y.lnk", "" }, Reason = "" },
                    new { Kind = LiveManifestKind.Shortcuts, Row = new[] { "a.lnk", "alice", recent + "abc.lnk", "1" }, Reason = "clipped into the user prefix" },
                    new { Kind = LiveManifestKind.Shortcuts, Row = new[] { "alice.lnk", "alice", recent + "abc.lnk", "5" }, Reason = "clipped into the user prefix" },
                    new { Kind = LiveManifestKind.Shortcuts, Row = new[] { "alice_Recent_x.lnk", "alice", @"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Recent\x.lnk", "" }, Reason = "claimed user's profile folder" },
                    new { Kind = LiveManifestKind.Shortcuts, Row = new[] { "alice_Docs_x.lnk", "alice", @"C:\Users\alice\Docs\x.lnk", "" }, Reason = "claimed user's profile folder" },
                    // Jump Lists (the prefix is "alice_AutomaticDestinations_", 28 characters).
                    new { Kind = LiveManifestKind.JumpLists, Row = new[] { "alice_AutomaticDestinations_123456.automaticDestinations-ms", "alice", auto + "1234567890abcdef.automaticDestinations-ms", "34" }, Reason = "" },
                    new { Kind = LiveManifestKind.JumpLists, Row = new[] { "alice_AutomaticDestinations_.automaticDestinations-ms", "alice", auto + "q1.automaticDestinations-ms", "28" }, Reason = "" },
                    new { Kind = LiveManifestKind.JumpLists, Row = new[] { "a.automaticDestinations-ms", "alice", auto + "q2.automaticDestinations-ms", "1" }, Reason = "clipped into the user prefix" },
                    new { Kind = LiveManifestKind.JumpLists, Row = new[] { "alice_Automatic.automaticDestinations-ms", "alice", auto + "q3.automaticDestinations-ms", "15" }, Reason = "clipped into the user prefix" },
                    new { Kind = LiveManifestKind.JumpLists, Row = new[] { "alice_AutomaticDestinations_q4.automaticDestinations-ms", "alice", @"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\q4.automaticDestinations-ms", "" }, Reason = "claimed user's profile folder" },
                    new { Kind = LiveManifestKind.JumpLists, Row = new[] { "alice_AutomaticDestinations_q5.automaticDestinations-ms", "alice", @"C:\Users\alice\Recent\AutomaticDestinations\q5.automaticDestinations-ms", "" }, Reason = "claimed user's profile folder" }
                };
                int n = 0;
                foreach (var item in cases)
                {
                    LiveLnkManifest manifest = LjlReadManifest(Path.Combine(work, "m" + n++), item.Kind, item.Row);
                    LiveLnkManifestRow row;
                    if (!manifest.Usable || !manifest.Rows.TryGetValue(item.Row[0], out row))
                        return LogFailCheck(log, "LiveManifest_clip_read", item.Row[0] + " | " + manifest.Problem);
                    bool ok = item.Reason.Length == 0 ? row.Trusted : !row.Trusted && row.Reason.Contains(item.Reason);
                    if (!ok) return LogFailCheck(log, "LiveManifest_clip_" + item.Row[0], row.Trusted + " " + row.Reason);
                }
                if (UserActivityCollector.CopyNamePrefixLength("alice", null) != 6 ||
                    UserActivityCollector.CopyNamePrefixLength("alice", "AutomaticDestinations") != 28)
                    return LogFailCheck(log, "LiveManifest_clip_prefix_length");
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        // Profiles with Custom Jump List files: name -> count.
        private static List<UserProfileInfo> LjlProfiles(string work, params object[] userCounts)
        {
            var profiles = new List<UserProfileInfo>();
            for (int i = 0; i < userCounts.Length; i += 2)
            {
                string user = (string)userCounts[i];
                string profile = Path.Combine(work, "profiles", user);
                string customDir = Path.Combine(profile, @"AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations");
                Directory.CreateDirectory(customDir);
                for (int j = 0; j < (int)userCounts[i + 1]; j++)
                    File.WriteAllBytes(Path.Combine(customDir, "f" + j + ".customDestinations-ms"), LjlCustomUsb((uint)(100 + j), @"E:\" + user + j + ".txt"));
                profiles.Add(new UserProfileInfo { UserName = user, ProfilePath = profile });
            }
            return profiles;
        }

        private static bool LiveJumpList_collector_cap_and_fair_share(StringBuilder log)
        {
            if (!JumpListsCollector.FairShares(new[] { 5, 1, 0, 10 }, 6).SequenceEqual(new[] { 3, 1, 0, 2 }) ||
                !JumpListsCollector.FairShares(new[] { 3, 3 }, 10).SequenceEqual(new[] { 3, 3 }) ||
                !JumpListsCollector.FairShares(new[] { 100, 1 }, 10).SequenceEqual(new[] { 9, 1 }) ||
                !JumpListsCollector.FairShares(new[] { 4, 4, 4 }, 0).SequenceEqual(new[] { 0, 0, 0 }))
                return LogFailCheck(log, "LiveJumpList_fair_shares");
            if (JumpListsCollector.MaxJumpListCopies >= LiveLnkManifest.MaxRows) return LogFailCheck(log, "LiveJumpList_cap_below_rows");
            string work = LjlTemp("ljl_e_");
            try
            {
                List<UserProfileInfo> profiles = LjlProfiles(work, "alice", 4, "bob", 1);
                string output = Path.Combine(work, "out");
                Directory.CreateDirectory(output);
                JumpListsCollector.ConsumeCoverageGaps();
                JumpListsCollector.CopyCapForTest = 3;
                try { JumpListsCollector.Collect(output, profiles); }
                finally { JumpListsCollector.CopyCapForTest = null; }
                List<string> gaps = JumpListsCollector.ConsumeCoverageGaps();
                var names = Directory.GetFiles(Path.Combine(output, ArtifactNames.JumpListsFolder)).Select(Path.GetFileName).ToList();
                string[] manifest = File.ReadAllLines(Path.Combine(output, ArtifactNames.JumpListFilesCsv));
                if (names.Count != 3 || names.Count(x => x.StartsWith("alice_")) != 2 || names.Count(x => x.StartsWith("bob_")) != 1 || manifest.Length != 4)
                    return LogFailCheck(log, "LiveJumpList_cap_copies", string.Join("|", names));
                if (gaps.Count != 1 || !gaps[0].Contains("2 over the 3-copy cap"))
                    return LogFailCheck(log, "LiveJumpList_cap_gap", string.Join(" || ", gaps));
                return true;
            }
            finally { JumpListsCollector.CopyCapForTest = null; TryDeleteDir(work); }
        }

        private static bool LiveJumpList_collector_taken_name_and_existing_folder(StringBuilder log)
        {
            string work = LjlTemp("ljl_f_");
            string junction = null;
            try
            {
                List<UserProfileInfo> profiles = LjlProfiles(work, "alice", 1);
                // A file appears under the allocated name just before the copy: the copy takes the allocator's next
                // name (never the copier's own "_1") and the manifest describes that name.
                string output = Path.Combine(work, "out");
                Directory.CreateDirectory(output);
                bool planted = false;
                JumpListsCollector.BeforeCopyForTest = dest => { if (!planted) { planted = true; File.WriteAllText(dest, "planted"); } };
                try { JumpListsCollector.Collect(output, profiles); }
                finally { JumpListsCollector.BeforeCopyForTest = null; }
                string folder = Path.Combine(output, ArtifactNames.JumpListsFolder);
                var names = Directory.GetFiles(folder).Select(Path.GetFileName).OrderBy(x => x, StringComparer.Ordinal).ToList();
                if (!names.SequenceEqual(new[] { "alice_CustomDestinations_f0.customDestinations-ms", "alice_CustomDestinations_f0_2.customDestinations-ms" }) ||
                    File.ReadAllText(Path.Combine(folder, names[0])) != "planted")
                    return LogFailCheck(log, "LiveJumpList_taken_names", string.Join("|", names));
                string[] rows = File.ReadAllLines(Path.Combine(output, ArtifactNames.JumpListFilesCsv));
                if (rows.Length != 2 || CsvUtils.SplitLine(rows[1])[0] != names[1] || CsvUtils.SplitLine(rows[1])[7] != "")
                    return LogFailCheck(log, "LiveJumpList_taken_row", string.Join(" / ", rows));
                CaseData c = LiveLnkCase(output, Path.Combine(work, "analysis"));
                var facts = LjlFactsOf(FactStore.BuildFromCase(c));
                if (facts.Count != 1 || LiveLnkEntity(facts[0], "User") != "alice")
                    return LogFailCheck(log, "LiveJumpList_taken_trusted", facts.Count + " | " + string.Join(" || ", c.LoadWarnings));

                // An existing JumpLists folder is never reused: nothing is copied and the step reports the gap.
                string existing = Path.Combine(work, "out2");
                Directory.CreateDirectory(Path.Combine(existing, ArtifactNames.JumpListsFolder));
                File.WriteAllText(Path.Combine(existing, ArtifactNames.JumpListsFolder, "marker.txt"), "x");
                string refused = LjlCollectRefused(existing, profiles);
                if (refused != null) return LogFailCheck(log, "LiveJumpList_existing_folder", refused);
                if (Directory.GetFiles(Path.Combine(existing, ArtifactNames.JumpListsFolder)).Length != 1)
                    return LogFailCheck(log, "LiveJumpList_existing_folder_untouched");

                // A junction named JumpLists is refused the same way; nothing is written to its target.
                string viaJunction = Path.Combine(work, "out3"), target = Path.Combine(work, "target");
                Directory.CreateDirectory(viaJunction);
                Directory.CreateDirectory(target);
                junction = Path.Combine(viaJunction, ArtifactNames.JumpListsFolder);
                if (!TryRunMklink("/J \"" + junction + "\" \"" + target + "\""))
                {
                    junction = null;
                    return LogFailCheck(log, "LiveJumpList_junction_folder", "mklink /J failed; the junction check could not run");
                }
                refused = LjlCollectRefused(viaJunction, profiles);
                if (refused != null) return LogFailCheck(log, "LiveJumpList_junction_folder", refused);
                if (Directory.GetFileSystemEntries(target).Length != 0) return LogFailCheck(log, "LiveJumpList_junction_target_written");
                return true;
            }
            finally
            {
                JumpListsCollector.BeforeCopyForTest = null;
                try { if (junction != null && Directory.Exists(junction)) Directory.Delete(junction, false); } catch (Exception) { }
                TryDeleteDir(work);
            }
        }

        // Runs the collector on an output whose JumpLists entry exists; null when it was refused as expected.
        private static string LjlCollectRefused(string output, List<UserProfileInfo> profiles)
        {
            JumpListsCollector.ConsumeCoverageGaps();
            bool threw = false;
            try { JumpListsCollector.Collect(output, profiles); }
            catch (InvalidOperationException) { threw = true; }
            List<string> gaps = JumpListsCollector.ConsumeCoverageGaps();
            if (!threw) return "no error";
            if (gaps.Count != 1 || !gaps[0].StartsWith("No Jump List file was copied and " + ArtifactNames.JumpListsCsv + " has no rows: The JumpLists folder already exists"))
                return "gaps: " + string.Join(" || ", gaps);
            if (File.Exists(Path.Combine(output, ArtifactNames.JumpListFilesCsv))) return "manifest written";
            return null;
        }

        private static bool LiveJumpList_cache_revalidates_changed_copy(StringBuilder log)
        {
            string work = LjlTemp("ljl_h_");
            try
            {
                string root = Path.Combine(work, "case");
                string jl = Path.Combine(root, ArtifactNames.JumpListsFolder);
                Directory.CreateDirectory(jl);
                const string copy = "alice_CustomDestinations_cus.customDestinations-ms";
                byte[] bytes = LjlCustomUsb(0x5C754D3E, @"E:\secret.xlsx");
                File.WriteAllBytes(Path.Combine(jl, copy), bytes);
                LjlWriteManifest(root, LjlRow(copy, "alice", LjlRecent + @"CustomDestinations\cus.customDestinations-ms", bytes.Length));
                string cache = Path.Combine(work, "cache");
                CaseData c = CreateFactStoreCacheCase(root, Path.Combine(work, "analysis"));
                FactStoreBuildResult first = FactStoreBuildCoordinator.Build(c, true, true, cache);
                FactStoreBuildResult second = FactStoreBuildCoordinator.Build(CreateFactStoreCacheCase(root, Path.Combine(work, "analysis2")), true, true, cache);
                if (first.BuildMode != "Full" || !first.CacheWritten || second.BuildMode != "Reused" || LjlFactsOf(second.Store).Count != 1)
                    return LogFailCheck(log, "LiveJumpList_cache_reuse", first.BuildMode + "/" + second.BuildMode);
                // The copy changes on disk (same size) while the first CaseData is used again: the evidence list is checked
                // again before the cache is consulted, so the old facts are never reused.
                File.WriteAllBytes(Path.Combine(jl, copy), LjlCustomUsb(0x11112222, @"E:\secret.xlsx"));
                try
                {
                    FactStoreBuildResult third = FactStoreBuildCoordinator.Build(c, true, true, cache);
                    return LogFailCheck(log, "LiveJumpList_cache_changed_copy", third.BuildMode);
                }
                catch (InvalidDataException ex)
                {
                    if (ex.Message.IndexOf("changed after the case was loaded", StringComparison.Ordinal) < 0)
                        return LogFailCheck(log, "LiveJumpList_cache_changed_message", ex.Message);
                }
                return true;
            }
            finally { TryDeleteDir(work); }
        }
    }
}
#endif
