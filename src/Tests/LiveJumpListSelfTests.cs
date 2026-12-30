#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Collectors;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private const string LjlRecent = @"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\";
        private const string LjlTime = "2024-05-06T07:08:09.0000000Z";

        private static List<Fact> LjlFactsOf(FactStore store)
        {
            return store.Facts.Where(f => (f.Id ?? "").StartsWith(LiveJumpListFacts.IdPrefix)).ToList();
        }

        private static List<Fact> LjlCsvFactsOf(FactStore store)
        {
            return store.Facts.Where(f => f.SourceFile == ArtifactNames.JumpListsCsv).ToList();
        }

        // Custom destinations file (version 2 header, footer) holding one shortcut to a removable volume.
        private static byte[] LjlCustomUsb(uint serial, string path)
        {
            var header = new byte[12];
            header[0] = 2;
            return header.Concat(BuildLiveVolumeLnk(2, serial, path)).Concat(BitConverter.GetBytes(0xBABFFBAB)).ToArray();
        }

        // Automatic destinations file whose first DestList entry has an item-list-only shortcut (IdListPath).
        private static byte[] LjlAutomaticIdList(bool destListName)
        {
            var bytes = DestinationContainer(4, destListName ? 2u : 1u);
            IdListDestinationLink().CopyTo(bytes, 2048);
            if (!destListName) WriteCfbUInt16(bytes, 2560 + 32 + 130 - 2, 0);
            return bytes;
        }

        private static string LjlRow(string copied, string user, string original, int size, string modified = LjlTime)
        {
            return LiveManifestLine(copied, user, original, LjlTime, modified, LjlTime, size.ToString());
        }

        private static void LjlWriteManifest(string root, params string[] rows)
        {
            File.WriteAllText(Path.Combine(root, ArtifactNames.JumpListFilesCsv),
                LiveManifestHeader + "\r\n" + string.Join("\r\n", rows) + (rows.Length > 0 ? "\r\n" : ""), new UTF8Encoding(false));
        }

        private static string LjlEntities(Fact f)
        {
            return string.Join("|", f.EntityRefs.Select(e => e.Type + "=" + e.Value));
        }

        private static bool LiveJumpList_collector_unique_names_and_manifest(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ljl_c_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                var profiles = new List<UserProfileInfo>();
                var modified = new DateTime(2023, 4, 5, 6, 7, 8, DateTimeKind.Utc);
                foreach (string user in new[] { "alice", "bob" })
                {
                    string profile = Path.Combine(work, "profiles", user);
                    string recent = Path.Combine(profile, @"AppData\Roaming\Microsoft\Windows\Recent");
                    Directory.CreateDirectory(Path.Combine(recent, "AutomaticDestinations"));
                    Directory.CreateDirectory(Path.Combine(recent, "CustomDestinations"));
                    // The same AppID file name for both users, with different bytes.
                    string auto = Path.Combine(recent, @"AutomaticDestinations\abc.automaticDestinations-ms");
                    File.WriteAllBytes(auto, user == "alice" ? DestinationContainer(4, 2) : LjlAutomaticIdList(true));
                    File.SetLastWriteTimeUtc(auto, modified);
                    if (user == "alice")
                        File.WriteAllBytes(Path.Combine(recent, @"CustomDestinations\def.customDestinations-ms"), LjlCustomUsb(0x5C754D3E, @"E:\secret.xlsx"));
                    profiles.Add(new UserProfileInfo { UserName = user, ProfilePath = profile });
                }
                string output = Path.Combine(work, "out");
                Directory.CreateDirectory(output);
                JumpListsCollector.Collect(output, profiles);

                var names = Directory.GetFiles(Path.Combine(output, ArtifactNames.JumpListsFolder)).Select(Path.GetFileName)
                    .OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
                var expected = new List<string> { "alice_AutomaticDestinations_abc.automaticDestinations-ms",
                    "alice_CustomDestinations_def.customDestinations-ms", "bob_AutomaticDestinations_abc.automaticDestinations-ms" };
                if (!names.SequenceEqual(expected, StringComparer.Ordinal)) return LogFailCheck(log, "LiveJumpList_collector_names", string.Join("|", names));
                string[] lines = File.ReadAllLines(Path.Combine(output, ArtifactNames.JumpListFilesCsv));
                if (lines.Length != 4 || lines[0] != LiveManifestHeader) return LogFailCheck(log, "LiveJumpList_collector_manifest_lines", string.Join(" / ", lines));
                var rows = lines.Skip(1).Select(CsvUtils.SplitLine).ToDictionary(r => r[0], StringComparer.Ordinal);
                string[] bob = rows["bob_AutomaticDestinations_abc.automaticDestinations-ms"];
                if (bob[1] != "bob" || !bob[2].EndsWith(@"\bob\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\abc.automaticDestinations-ms") ||
                    bob[4] != modified.ToString("o") || bob[6] != LjlAutomaticIdList(true).Length.ToString() || bob[7] != "")
                    return LogFailCheck(log, "LiveJumpList_collector_row", string.Join("|", bob));
                string csv = File.ReadAllText(Path.Combine(output, ArtifactNames.JumpListsCsv));
                if (csv.IndexOf("; Copy=bob_AutomaticDestinations_abc.automaticDestinations-ms", StringComparison.Ordinal) < 0 ||
                    csv.IndexOf("; Copy=alice_AutomaticDestinations_abc.automaticDestinations-ms", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "LiveJumpList_collector_csv_copy", csv);

                // The collection as a case: every copy is parsed with its user, and no jump_lists.csv row is a fact again.
                CaseData c = LiveLnkCase(output, Path.Combine(work, "analysis"));
                FactStore store = FactStore.BuildFromCase(c);
                var facts = LjlFactsOf(store);
                var users = facts.Select(f => LiveLnkEntity(f, "User")).Distinct().OrderBy(x => x).ToList();
                if (facts.Count != 5 || !users.SequenceEqual(new[] { "alice", "bob" }) ||
                    facts.Any(f => LiveLnkEntity(f, "AppId") != "abc" && LiveLnkEntity(f, "AppId") != "def"))
                    return LogFailCheck(log, "LiveJumpList_collector_case_facts", string.Join(" || ", facts.Select(LjlEntities)));
                // Rows covered by the parsed copies are left out. The collector's byte scan of bob's item-list-only
                // shortcut also recovered "C:\", which no parsed fact has as a path: that row stays for coverage.
                var csvFacts = LjlCsvFactsOf(store);
                if (csvFacts.Count != 1 || LiveLnkEntity(csvFacts[0], "User") != "bob" || LiveLnkEntity(csvFacts[0], "Path") != @"C:\" ||
                    store.NormalizationIncomplete)
                    return LogFailCheck(log, "LiveJumpList_collector_case_double", "csv facts=" + string.Join("|", csvFacts.Select(f => f.RawRef + " " + LjlEntities(f))) +
                        " | " + string.Join(" || ", c.LoadWarnings));
                string replaced = c.LoadWarnings.FirstOrDefault(w => w.StartsWith(LiveJumpListFacts.CsvWarningPrefix + "4 rows of "));
                if (replaced == null || !replaced.Contains("1 rows naming a parsed copy were kept as facts (its path is not a target path of the copy's facts: 1)") ||
                    !FactStoreBuildCoordinator.IsNormalizationWarning(replaced))
                    return LogFailCheck(log, "LiveJumpList_collector_case_warning", string.Join(" || ", c.LoadWarnings));
                Fact bobFact = facts.First(f => LiveLnkEntity(f, "User") == "bob");
                if (!bobFact.SourceFile.EndsWith(@"\bob\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\abc.automaticDestinations-ms") ||
                    LiveLnkEntity(bobFact, "IdListPath") != @"My Computer\C:\A.TXT")
                    return LogFailCheck(log, "LiveJumpList_collector_case_bob", bobFact.SourceFile + " | " + LjlEntities(bobFact));
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveJumpList_same_facts_as_tree_and_usb_rule(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ljl_t_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                var files = new[]
                {
                    new KeyValuePair<string, byte[]>("AutomaticDestinations/abc.automaticDestinations-ms", LjlAutomaticIdList(true)),
                    new KeyValuePair<string, byte[]>("AutomaticDestinations/abd.automaticDestinations-ms", LjlAutomaticIdList(false)),
                    new KeyValuePair<string, byte[]>("CustomDestinations/cus.customDestinations-ms", LjlCustomUsb(0x5C754D3E, @"E:\secret.xlsx"))
                };
                var stamp = new DateTime(2024, 5, 6, 7, 8, 9, DateTimeKind.Utc);
                // Live case: the copies with trusted rows.
                string root = Path.Combine(work, "case");
                string jl = Path.Combine(root, ArtifactNames.JumpListsFolder);
                Directory.CreateDirectory(jl);
                var rows = new List<string>();
                foreach (var file in files)
                {
                    string parent = file.Key.Split('/')[0], name = file.Key.Split('/')[1];
                    string copied = UserActivityCollector.BuildCopyName("alice", parent, name);
                    File.WriteAllBytes(Path.Combine(jl, copied), file.Value);
                    rows.Add(LjlRow(copied, "alice", LjlRecent + parent + "\\" + name, file.Value.Length));
                }
                LjlWriteManifest(root, rows.ToArray());
                CaseData c = LiveLnkCase(root, Path.Combine(work, "a1"));
                FactStore store = FactStore.BuildFromCase(c);
                var live = LjlFactsOf(store);

                // Tree case: the same bytes through the folder/ZIP loader.
                string treeRoot = Path.Combine(work, "tree");
                Directory.CreateDirectory(treeRoot);
                var tree = new WindowsTree();
                foreach (var file in files)
                {
                    string path = Path.Combine(treeRoot, file.Key.Replace('/', '_'));
                    File.WriteAllBytes(path, file.Value);
                    File.SetLastWriteTimeUtc(path, stamp);
                    string original = "C/Users/alice/AppData/Roaming/Microsoft/Windows/Recent/" + file.Key;
                    tree.JumpListFiles.Add(new TreeLnkFile { FilePath = path, OriginalPath = original, RelativePath = original.Substring(2), Profile = "alice" });
                }
                var treeFacts = FactStore.BuildFromCase(new CaseData { ExtractPath = treeRoot, WindowsTree = tree }).Facts
                    .Where(f => f.Id.StartsWith("TreeJumpList_")).ToList();
                if (live.Count != treeFacts.Count || live.Count != 4)
                    return LogFailCheck(log, "LiveJumpList_tree_count", live.Count + " vs " + treeFacts.Count + " | " + string.Join(" || ", c.LoadWarnings));
                for (int i = 0; i < live.Count; i++)
                {
                    Fact a = live[i], b = treeFacts[i];
                    string noteA = a.ParserNote.Replace("(" + ArtifactNames.JumpListFilesCsv + ", source file before the copy)", "(X)");
                    string noteB = b.ParserNote.Replace("(tree filesystem)", "(X)");
                    if (LjlEntities(a) != LjlEntities(b) || a.Time != b.Time || a.TimeKind != b.TimeKind || a.TimeConfidence != b.TimeConfidence ||
                        a.Source != b.Source || a.Action != b.Action || a.ParseLevel != b.ParseLevel || a.FallbackUsed != b.FallbackUsed ||
                        noteA != noteB || a.RawRef.Substring(a.RawRef.IndexOf('#')) != b.RawRef.Substring(b.RawRef.IndexOf('#')))
                        return LogFailCheck(log, "LiveJumpList_tree_fact_" + i, LjlEntities(a) + " / " + LjlEntities(b) + " | " + a.ParserNote + " / " + b.ParserNote);
                }
                Fact destList = live.First(f => LiveLnkEntity(f, "AppId") == "abc" && LiveLnkEntity(f, "EntryNumber") == "10");
                Fact noName = live.First(f => LiveLnkEntity(f, "AppId") == "abd");
                if (destList.Time != new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc) || destList.TimeKind != "EventTime" ||
                    LiveLnkEntity(destList, "Path") != @"E:\d" || LiveLnkEntity(destList, "IdListPath") != @"My Computer\C:\A.TXT" ||
                    LiveLnkEntity(destList, "DestListHost") != "A" || LiveLnkEntity(destList, "Pinned") != "true" ||
                    destList.SourceFile != LjlRecent + @"AutomaticDestinations\abc.automaticDestinations-ms" ||
                    LiveLnkEntity(noName, "Path") != @"C:\A.TXT" || !noName.ParserNote.Contains(TreeLnkParser.IdListPathNote))
                    return LogFailCheck(log, "LiveJumpList_tree_fields", LjlEntities(destList) + " / " + LjlEntities(noName));

                Fact usb = live.First(f => LiveLnkEntity(f, "DriveType") == "removable");
                if (usb.TimeKind != "MetadataTime" || usb.Time != stamp || LiveLnkEntity(usb, "JumpListType") != "Custom")
                    return LogFailCheck(log, "LiveJumpList_usb_fact", usb.TimeKind + " " + usb.Time.ToString("o"));
                var match = GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true).RuleMatches.FirstOrDefault(m => m.Id == "GH-USB-001");
                if (match == null || !match.FactIds.Contains(usb.Id) || match.Summary.IndexOf("5C754D3E", StringComparison.OrdinalIgnoreCase) < 0)
                    return LogFailCheck(log, "LiveJumpList_usb_rule");

                // Cache inputs: one selection token from the evidence list, and it changes with a copy's bytes.
                var inputs = FactStoreBuildCoordinator.BuildInputManifest(c);
                if (!inputs.Any(x => x.NormalizerName == LiveJumpListFacts.SelectionNormalizer && x.RelativePath == "evidence/JumpLists" && x.Size == 3))
                    return LogFailCheck(log, "LiveJumpList_cache_inputs", string.Join("|", inputs.Select(x => x.RelativePath + "/" + x.NormalizerName)));
                int count;
                string before = LiveJumpListFacts.SelectionFingerprint(c, out count);
                string usbCopy = Path.Combine(jl, UserActivityCollector.BuildCopyName("alice", "CustomDestinations", "cus.customDestinations-ms"));
                File.WriteAllBytes(usbCopy, LjlCustomUsb(0x11112222, @"E:\secret.xlsx"));
                string after = LiveJumpListFacts.SelectionFingerprint(LiveLnkCase(root, Path.Combine(work, "a2")), out count);
                if (before == null || after == null || before == after) return LogFailCheck(log, "LiveJumpList_cache_fingerprint");
                if (FactStoreBuildCoordinator.WindowsRulesRevision < 26) return LogFailCheck(log, "LiveJumpList_revision");
                // The copy changed after the case was loaded: it is not parsed and the build is not complete.
                FactStore stale = FactStore.BuildFromCase(c);
                if (!stale.NormalizationIncomplete || LjlFactsOf(stale).Any(f => LiveLnkEntity(f, "DriveType") == "removable"))
                    return LogFailCheck(log, "LiveJumpList_changed_copy");
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveJumpList_untrusted_rows_and_skipped_files(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ljl_u_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                string root = Path.Combine(work, "case");
                string jl = Path.Combine(root, ArtifactNames.JumpListsFolder);
                Directory.CreateDirectory(Path.Combine(jl, "sub"));
                Func<string, uint, int> put = (name, serial) =>
                {
                    byte[] bytes = LjlCustomUsb(serial, @"E:\f" + serial + ".txt");
                    File.WriteAllBytes(Path.Combine(jl, name), bytes);
                    return bytes.Length;
                };
                string auto = LjlRecent + @"AutomaticDestinations\";
                string custom = LjlRecent + @"CustomDestinations\";
                int good = put("alice_CustomDestinations_good.customDestinations-ms", 1);
                int size = put("alice_CustomDestinations_size.customDestinations-ms", 2);
                int swap = put("alice_CustomDestinations_swap.customDestinations-ms", 3);
                int parent = put("alice_Recent_par.customDestinations-ms", 4);
                int time = put("alice_CustomDestinations_time.customDestinations-ms", 5);
                put("bob_CustomDestinations_unlisted.customDestinations-ms", 6);
                put("sub/alice_CustomDestinations_nested.customDestinations-ms", 7);
                File.WriteAllText(Path.Combine(jl, "notes.txt"), "not a jump list");
                using (var big = File.Create(Path.Combine(jl, "alice_AutomaticDestinations_big.automaticDestinations-ms"))) big.SetLength(16 * 1024 * 1024 + 1);
                LjlWriteManifest(root,
                    LjlRow("alice_CustomDestinations_good.customDestinations-ms", "alice", custom + "good.customDestinations-ms", good),
                    LjlRow("alice_CustomDestinations_size.customDestinations-ms", "alice", custom + "size.customDestinations-ms", size + 1),
                    LjlRow("alice_CustomDestinations_swap.customDestinations-ms", "bob", custom + "swap.customDestinations-ms", swap),
                    LjlRow("alice_Recent_par.customDestinations-ms", "alice", LjlRecent + "par.customDestinations-ms", parent),
                    LjlRow("alice_CustomDestinations_time.customDestinations-ms", "alice", custom + "time.customDestinations-ms", time, "2024-05-06"),
                    LjlRow(@"..\escape.customDestinations-ms", "alice", custom + "escape.customDestinations-ms", 1),
                    LjlRow("alice_AutomaticDestinations_big.automaticDestinations-ms", "alice", auto + "big.automaticDestinations-ms", 16 * 1024 * 1024 + 1));
                // Rows of the parsed copy are replaced; rows of copies without a trusted row stay facts.
                File.WriteAllText(Path.Combine(root, ArtifactNames.JumpListsCsv), "Time,Source,AppId,Path,User,Details\r\n" +
                    "2021-01-01 00:00:00,JumpList_Custom,good,E:\\f1.txt,alice,File: good.customDestinations-ms; Copy=alice_CustomDestinations_good.customDestinations-ms; Parser=OLE-CFB\r\n" +
                    "2021-01-01 00:00:00,JumpList_Custom,size,E:\\f2.txt,alice,File: size.customDestinations-ms; Copy=alice_CustomDestinations_size.customDestinations-ms; Parser=OLE-CFB\r\n" +
                    "2021-01-01 00:00:00,JumpList_Custom,unlisted,E:\\f6.txt,bob,File: unlisted.customDestinations-ms; Copy=bob_CustomDestinations_unlisted.customDestinations-ms; Parser=OLE-CFB\r\n",
                    new UTF8Encoding(false));
                CaseData c = LiveLnkCase(root, Path.Combine(work, "analysis"));
                FactStore store = FactStore.BuildFromCase(c);
                var facts = LjlFactsOf(store);
                string all = string.Join(" || ", c.LoadWarnings);
                // Only the copy with a trusted row is parsed.
                if (facts.Count != 1 || store.NormalizationIncomplete)
                    return LogFailCheck(log, "LiveJumpList_untrusted_count", facts.Count + " | " + all);
                Fact trusted = facts[0];
                if (trusted.SourceFile != custom + "good.customDestinations-ms" || LiveLnkEntity(trusted, "AppId") != "good" ||
                    LiveLnkEntity(trusted, "User") != "alice")
                    return LogFailCheck(log, "LiveJumpList_untrusted_good", trusted.SourceFile);
                var csvPaths = LjlCsvFactsOf(store).Select(f => LiveLnkEntity(f, "Path")).OrderBy(x => x).ToList();
                if (!csvPaths.SequenceEqual(new[] { @"E:\f2.txt", @"E:\f6.txt" }))
                    return LogFailCheck(log, "LiveJumpList_untrusted_csv_rows", string.Join("|", csvPaths) + " | " + all);
                foreach (string reason in new[] { "size does not match the copy: 1", "not in the claimed user's profile folder: 1",
                    "not a Jump List file in its destinations folder: 1", "UTC round-trip value: 1" })
                    if (!c.LoadWarnings.Any(w => w.StartsWith(LiveJumpListFacts.ManifestWarningPrefix + "4 rows") && w.Contains(reason)))
                        return LogFailCheck(log, "LiveJumpList_untrusted_reason", reason + " | " + all);
                string skipped = c.LoadWarnings.FirstOrDefault(w => w.StartsWith(LiveJumpListFacts.WarningPrefix + "5 Jump List files in JumpLists without a trusted"));
                if (skipped == null || !skipped.Contains("JumpLists/bob_CustomDestinations_unlisted.customDestinations-ms") ||
                    !skipped.Contains("JumpLists/alice_CustomDestinations_size.customDestinations-ms") ||
                    !c.LoadWarnings.Any(w => w.StartsWith(LiveJumpListFacts.ManifestWarningPrefix + "1 rows naming no copied Jump List file")) ||
                    !c.LoadWarnings.Any(w => w.StartsWith(LiveJumpListFacts.SkipsWarningPrefix) && w.Contains("oversized: 1") &&
                        w.Contains("JumpLists/alice_AutomaticDestinations_big.automaticDestinations-ms")))
                    return LogFailCheck(log, "LiveJumpList_untrusted_warnings", all);
                if (!c.LoadWarnings.Any(w => w.StartsWith(LiveJumpListFacts.CsvWarningPrefix + "1 rows of " + ArtifactNames.JumpListsCsv)))
                    return LogFailCheck(log, "LiveJumpList_untrusted_csv_warning", all);
                if (!c.LoadWarnings.Where(w => w.StartsWith("Live Jump List")).All(FactStoreBuildCoordinator.IsNormalizationWarning) ||
                    all.IndexOf(work, StringComparison.OrdinalIgnoreCase) >= 0 || all.Contains("nested"))
                    return LogFailCheck(log, "LiveJumpList_untrusted_warning_text", all);

                // An unusable manifest (bad header): no copy is parsed, every jump_lists.csv row is a fact, one warning.
                File.WriteAllText(Path.Combine(root, ArtifactNames.JumpListFilesCsv), "CopiedName,User\r\n", new UTF8Encoding(false));
                CaseData bad = LiveLnkCase(root, Path.Combine(work, "analysis2"));
                FactStore badStore = FactStore.BuildFromCase(bad);
                var badWarnings = bad.LoadWarnings.Where(w => w.StartsWith("Live Jump List")).ToList();
                if (LjlFactsOf(badStore).Count != 0 || LjlCsvFactsOf(badStore).Count != 3 || badWarnings.Count != 1 ||
                    !badWarnings[0].StartsWith(LiveJumpListFacts.ManifestWarningPrefix + ArtifactNames.JumpListFilesCsv + " was not used because its header"))
                    return LogFailCheck(log, "LiveJumpList_unusable_manifest", LjlFactsOf(badStore).Count + "/" + LjlCsvFactsOf(badStore).Count + " | " + string.Join(" || ", badWarnings));
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveJumpList_old_collections_and_no_double_facts(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ljl_o_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            string junction = null;
            try
            {
                const string header = "Time,Source,AppId,Path,User,Details\r\n";
                // An older collection: copies without jump_list_files.csv are not parsed; jump_lists.csv rows stay facts.
                string old = Path.Combine(work, "old");
                Directory.CreateDirectory(Path.Combine(old, ArtifactNames.JumpListsFolder));
                File.WriteAllBytes(Path.Combine(old, ArtifactNames.JumpListsFolder, "abc.automaticDestinations-ms"), DestinationContainer(4, 2));
                File.WriteAllText(Path.Combine(old, ArtifactNames.JumpListsCsv), header +
                    "2021-01-01 00:00:00,JumpList_Automatic,abc,E:\\sample.txt,alice,File: abc.automaticDestinations-ms; Parser=OLE-CFB\r\n" +
                    "2021-01-01 00:00:00,JumpList_Automatic,abc,E:\\d,bob,File: abc.automaticDestinations-ms; Parser=OLE-CFB\r\n", new UTF8Encoding(false));
                CaseData oc = LiveLnkCase(old, Path.Combine(work, "a1"));
                FactStore oldStore = FactStore.BuildFromCase(oc);
                if (LjlFactsOf(oldStore).Count != 0 || LjlCsvFactsOf(oldStore).Count != 2 || oc.LoadWarnings.Any(w => w.StartsWith("Live Jump List")))
                    return LogFailCheck(log, "LiveJumpList_old_collection", LjlFactsOf(oldStore).Count + "/" + LjlCsvFactsOf(oldStore).Count);

                // A new collection: the row of a parsed copy is left out; rows of other copies and rows without Copy= stay.
                string root = Path.Combine(work, "new");
                string jl = Path.Combine(root, ArtifactNames.JumpListsFolder);
                Directory.CreateDirectory(jl);
                string parsedCopy = "alice_AutomaticDestinations_abc.automaticDestinations-ms";
                byte[] bytes = DestinationContainer(4, 2);
                File.WriteAllBytes(Path.Combine(jl, parsedCopy), bytes);
                LjlWriteManifest(root, LjlRow(parsedCopy, "alice", LjlRecent + @"AutomaticDestinations\abc.automaticDestinations-ms", bytes.Length));
                File.WriteAllText(Path.Combine(root, ArtifactNames.JumpListsCsv), header +
                    "2021-01-01 00:00:00,JumpList_Automatic,abc,E:\\sample.txt,alice,File: abc.automaticDestinations-ms; Copy=" + parsedCopy + "; Parser=OLE-CFB\r\n" +
                    "2021-01-01 00:00:00,JumpList_Automatic,abc,E:\\d,alice,File: abc.automaticDestinations-ms; Copy=" + parsedCopy + "; Parser=OLE-CFB\r\n" +
                    "2021-01-01 00:00:00,JumpList_Automatic,zzz,E:\\z,bob,File: zzz.automaticDestinations-ms; Copy=bob_AutomaticDestinations_zzz.automaticDestinations-ms; Parser=OLE-CFB\r\n" +
                    "2021-01-01 00:00:00,JumpList_Automatic,yyy,E:\\y,bob,File: yyy.automaticDestinations-ms; Parser=OLE-CFB\r\n", new UTF8Encoding(false));
                CaseData c = LiveLnkCase(root, Path.Combine(work, "a2"));
                FactStore store = FactStore.BuildFromCase(c);
                var csvFacts = LjlCsvFactsOf(store);
                if (LjlFactsOf(store).Count != 2 || csvFacts.Count != 2 ||
                    !csvFacts.Any(f => LiveLnkEntity(f, "AppId") == "zzz") || !csvFacts.Any(f => LiveLnkEntity(f, "AppId") == "yyy"))
                    return LogFailCheck(log, "LiveJumpList_no_double", LjlFactsOf(store).Count + " / " + string.Join("|", csvFacts.Select(f => f.RawRef)));
                if (!c.LoadWarnings.Any(w => w.StartsWith(LiveJumpListFacts.CsvWarningPrefix + "2 rows of " + ArtifactNames.JumpListsCsv)))
                    return LogFailCheck(log, "LiveJumpList_no_double_warning", string.Join(" || ", c.LoadWarnings));
                // Fact IDs of the remaining rows keep their row numbers.
                if (!csvFacts.Any(f => f.RawRef == ArtifactNames.JumpListsCsv + ":4"))
                    return LogFailCheck(log, "LiveJumpList_no_double_rawref", string.Join("|", csvFacts.Select(f => f.RawRef)));

                // A tree case, or a case without an evidence list, never reads JumpLists.
                var treeCase = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree(), EvidenceFiles = c.EvidenceFiles };
                if (LjlFactsOf(FactStore.BuildFromCase(treeCase)).Count != 0) return LogFailCheck(log, "LiveJumpList_tree_ignored");
                if (LjlFactsOf(FactStore.BuildFromCase(new CaseData { ExtractPath = root })).Count != 0) return LogFailCheck(log, "LiveJumpList_no_evidence_list");

                // JumpLists replaced by a junction after loading: nothing outside the evidence is read.
                string outside = Path.Combine(work, "outside");
                Directory.CreateDirectory(outside);
                File.WriteAllBytes(Path.Combine(outside, parsedCopy), bytes);
                Directory.Move(jl, Path.Combine(root, "moved"));
                junction = jl;
                if (!TryRunMklink("/J \"" + jl + "\" \"" + outside + "\""))
                {
                    junction = null;
                    return LogFailCheck(log, "LiveJumpList_junction", "mklink /J failed; the swapped-folder check could not run");
                }
                {
                    var c2 = new CaseData { ExtractPath = root, EvidencePath = root, AnalysisPath = Path.Combine(work, "a3"), EvidenceFiles = c.EvidenceFiles };
                    FactStore swapped = FactStore.BuildFromCase(c2);
                    string warning = c2.LoadWarnings.FirstOrDefault(w => w.StartsWith(LiveJumpListFacts.WarningPrefix + "1 Jump List files") &&
                        w.Contains("could not be opened inside the evidence folder"));
                    if (LjlFactsOf(swapped).Count != 0 || !swapped.NormalizationIncomplete || warning == null ||
                        !warning.Contains("JumpLists/" + parsedCopy) || warning.IndexOf(work, StringComparison.OrdinalIgnoreCase) >= 0)
                        return LogFailCheck(log, "LiveJumpList_junction", string.Join(" || ", c2.LoadWarnings));
                    // Its jump_lists.csv rows stay facts, because the copy was not parsed.
                    if (LjlCsvFactsOf(swapped).Count != 4) return LogFailCheck(log, "LiveJumpList_junction_csv", LjlCsvFactsOf(swapped).Count.ToString());
                }
                return true;
            }
            finally
            {
                try { if (junction != null && Directory.Exists(junction)) Directory.Delete(junction, false); } catch (Exception) { }
                TryDeleteDir(work);
            }
        }
    }
}
#endif
