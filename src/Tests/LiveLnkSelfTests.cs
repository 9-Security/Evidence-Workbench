#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Diagnostics;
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
        private const string LiveManifestHeader = "CopiedName,User,OriginalPath,CreatedUtc,ModifiedUtc,AccessedUtc,Size,NameClippedTo";

        // Minimal MS-SHLLINK shortcut with LinkInfo, a VolumeID (drive type, serial, label "VOL") and an ANSI local path.
        private static byte[] BuildLiveVolumeLnk(int driveType, uint serial, string path)
        {
            byte[] pathBytes = Encoding.ASCII.GetBytes(path + "\0");
            const int volumeOffset = 28, volumeSize = 24, pathOffset = volumeOffset + volumeSize;
            int suffixOffset = pathOffset + pathBytes.Length;
            int linkInfoSize = suffixOffset + 1;
            var b = new byte[76 + linkInfoSize];
            Action<int, uint> put = (p, v) => Array.Copy(BitConverter.GetBytes(v), 0, b, p, 4);
            put(0, 76);
            Array.Copy(new Guid("00021401-0000-0000-C000-000000000046").ToByteArray(), 0, b, 4, 16);
            put(20, 2);                                   // HasLinkInfo
            put(76, (uint)linkInfoSize); put(80, 28); put(84, 1);
            put(88, volumeOffset); put(92, pathOffset); put(100, (uint)suffixOffset);
            int vol = 76 + volumeOffset;
            put(vol, volumeSize); put(vol + 4, (uint)driveType); put(vol + 8, serial); put(vol + 12, 16);
            Array.Copy(Encoding.ASCII.GetBytes("VOL"), 0, b, vol + 16, 3);
            pathBytes.CopyTo(b, 76 + pathOffset);
            return b;
        }

        private static string LiveLnkEntity(Fact f, string type)
        {
            EntityRef e = f.EntityRefs.FirstOrDefault(x => x.Type == type);
            return e == null ? null : e.Value;
        }

        // Seven fields get an empty NameClippedTo (name not clipped).
        private static string LiveManifestLine(params string[] fields)
        {
            if (fields.Length == 7) fields = fields.Concat(new[] { "" }).ToArray();
            return string.Join(",", fields.Select(CsvUtils.EscapeField).ToArray());
        }

        private static CaseData LiveLnkCase(string root, string analysis)
        {
            return new CaseData
            {
                ExtractPath = root, EvidencePath = root, AnalysisPath = analysis,
                EvidenceFiles = EvidenceManifest.HashFolder(root).Files
            };
        }

        private static List<Fact> LiveLnkFactsOf(FactStore store)
        {
            return store.Facts.Where(f => (f.Id ?? "").StartsWith("LiveLnk_")).ToList();
        }

        private static List<UserActivityCollector.RecentScanRoot> LiveRoots(params object[] items)
        {
            var roots = new List<UserActivityCollector.RecentScanRoot>();
            for (int i = 0; i < items.Length; i += 3)
                roots.Add(new UserActivityCollector.RecentScanRoot { User = (string)items[i], Folder = (string)items[i + 1], RecentOnly = (bool)items[i + 2] });
            return roots;
        }

        private static bool LiveLnk_collector_skips_output_and_writes_manifest(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ll_c_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                string aliceDesktop = Path.Combine(work, "alice", "Desktop");
                string aliceRecent = Path.Combine(work, "alice", "Recent");
                string bobRecent = Path.Combine(work, "bob", "Recent");
                string output = Path.Combine(aliceDesktop, "out");
                foreach (string d in new[] { aliceRecent, bobRecent, output }) Directory.CreateDirectory(d);
                byte[] lnk = BuildLiveVolumeLnk(2, 0x1234ABCD, @"E:\report.docx");
                string desktopLink = Path.Combine(aliceDesktop, "a b.lnk");
                File.WriteAllBytes(desktopLink, lnk);
                File.WriteAllBytes(Path.Combine(aliceRecent, "doc.lnk"), lnk);
                string bobDoc = Path.Combine(bobRecent, "doc.lnk");
                File.WriteAllBytes(bobDoc, lnk);
                File.WriteAllBytes(Path.Combine(aliceDesktop, "huge.lnk"), new byte[1048577]);
                // A shortcut inside the output folder (e.g. a previous step's file) is never copied.
                File.WriteAllBytes(Path.Combine(output, "inside.lnk"), lnk);
                bool hardLinked = TryRunMklink("/H \"" + Path.Combine(bobRecent, "doc2.lnk") + "\" \"" + bobDoc + "\"");
                if (!hardLinked) log.AppendLine("  NOTE: LiveLnk_collector: mklink /H failed; the hard-link count is not checked.");
                var created = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                var modified = new DateTime(2020, 1, 2, 3, 4, 5, DateTimeKind.Utc);
                var accessed = new DateTime(2020, 1, 3, 0, 0, 0, DateTimeKind.Utc);
                File.SetCreationTimeUtc(desktopLink, created);
                File.SetLastWriteTimeUtc(desktopLink, modified);
                File.SetLastAccessTimeUtc(desktopLink, accessed);

                UserActivityCollector.CollectRecentFiles(output, LiveRoots(
                    "alice", aliceRecent, true, "alice", aliceDesktop, false, "bob", bobRecent, true));
                List<string> gaps;
                string detail;
                UserActivityCollector.ConsumeRecentFilesCoverage(out gaps, out detail);

                string lnkDir = Path.Combine(output, ArtifactNames.LnkFilesFolder);
                var names = Directory.GetFiles(lnkDir).Select(Path.GetFileName).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
                var expected = new List<string> { "alice_Desktop_a_b.lnk", "alice_Recent_doc.lnk", "bob_Recent_doc.lnk" };
                if (hardLinked) expected.Add("bob_Recent_doc2.lnk");
                expected.Sort(StringComparer.OrdinalIgnoreCase);
                if (!names.SequenceEqual(expected, StringComparer.OrdinalIgnoreCase))
                    return LogFailCheck(log, "LiveLnk_collector_copies", string.Join("|", names));
                string recentCsv = File.ReadAllText(Path.Combine(output, ArtifactNames.RecentFilesCsv));
                if (recentCsv.IndexOf(output, StringComparison.OrdinalIgnoreCase) >= 0) return LogFailCheck(log, "LiveLnk_collector_output_scanned");
                if (gaps.Count != 1 || gaps[0].IndexOf("1 over 1 MiB", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "LiveLnk_collector_gaps", string.Join("|", gaps));
                if (detail == null || detail.IndexOf(expected.Count + " shortcuts copied", StringComparison.Ordinal) < 0 ||
                    (hardLinked && detail.IndexOf("2 copied shortcuts have more than one hard link", StringComparison.Ordinal) < 0))
                    return LogFailCheck(log, "LiveLnk_collector_detail", detail);

                string[] lines = File.ReadAllLines(Path.Combine(output, ArtifactNames.LnkFilesCsv));
                if (lines.Length != expected.Count + 1 || lines[0] != LiveManifestHeader) return LogFailCheck(log, "LiveLnk_collector_manifest_lines");
                var rows = lines.Skip(1).Select(CsvUtils.SplitLine).ToDictionary(r => r[0], StringComparer.OrdinalIgnoreCase);
                string[] desk;
                if (!rows.TryGetValue("alice_Desktop_a_b.lnk", out desk)) return LogFailCheck(log, "LiveLnk_collector_row_missing");
                if (desk[1] != "alice" || !string.Equals(desk[2], desktopLink, StringComparison.OrdinalIgnoreCase) ||
                    desk[3] != created.ToString("o") || desk[4] != modified.ToString("o") || desk[5] != accessed.ToString("o") ||
                    desk[6] != lnk.Length.ToString() || desk[7] != "")
                    return LogFailCheck(log, "LiveLnk_collector_row", string.Join("|", desk));
                if (rows["bob_Recent_doc.lnk"][1] != "bob" || rows["alice_Recent_doc.lnk"][1] != "alice") return LogFailCheck(log, "LiveLnk_collector_users");

                string baseName = UserActivityCollector.BuildCopyName("u:s\"er", "p|a?r", new string('x', 300) + ".lnk");
                int clippedTo;
                string clipped = new UserActivityCollector.LnkNameAllocator(200).Reserve(baseName, out clippedTo);
                if (clipped == null || clipped.Length != 200 || clippedTo != 196 || !clipped.EndsWith(".lnk") || !clipped.StartsWith("u_s_er_p_a_r_") ||
                    clipped.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) return LogFailCheck(log, "LiveLnk_collector_copy_name");
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveLnk_scan_errors_are_coverage_gaps(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ll_se_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            string locked = Path.Combine(work, "u", "Desktop", "locked");
            var user = System.Security.Principal.WindowsIdentity.GetCurrent().User;
            var deny = new System.Security.AccessControl.FileSystemAccessRule(user,
                System.Security.AccessControl.FileSystemRights.ListDirectory, System.Security.AccessControl.AccessControlType.Deny);
            try
            {
                string desktop = Path.Combine(work, "u", "Desktop");
                Directory.CreateDirectory(locked);
                File.WriteAllBytes(Path.Combine(desktop, "a.lnk"), BuildLiveVolumeLnk(2, 1, @"E:\a.txt"));
                File.WriteAllBytes(Path.Combine(locked, "b.lnk"), BuildLiveVolumeLnk(2, 2, @"E:\b.txt"));
                var security = Directory.GetAccessControl(locked);
                security.AddAccessRule(deny);
                Directory.SetAccessControl(locked, security);
                Directory.CreateDirectory(Path.Combine(work, "out"));
                UserActivityCollector.CollectRecentFiles(Path.Combine(work, "out"), LiveRoots("u", desktop, false));
                List<string> gaps;
                string detail;
                UserActivityCollector.ConsumeRecentFilesCoverage(out gaps, out detail);
                // The unreadable subfolder hid b.lnk: coverage must not look complete.
                if (gaps == null || !gaps.Any(g => g.StartsWith("Not scanned: 1 access denied", StringComparison.Ordinal)))
                    return LogFailCheck(log, "LiveLnk_scan_error_gap", gaps == null ? "null" : string.Join(" || ", gaps.ToArray()) + " | " + detail);
                if (!File.Exists(Path.Combine(work, "out", ArtifactNames.LnkFilesFolder, "u_Desktop_a.lnk")))
                    return LogFailCheck(log, "LiveLnk_scan_error_copy");
                return true;
            }
            finally
            {
                try
                {
                    var security = Directory.GetAccessControl(locked);
                    security.RemoveAccessRule(deny);
                    Directory.SetAccessControl(locked, security);
                }
                catch (Exception) { }
                TryDeleteDir(work);
            }
        }

        private static bool LiveLnk_collector_existing_folder_alias_and_links(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ll_e_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                // An existing LnkFiles folder fails the step; nothing is written into it and no manifest is created.
                string output = Path.Combine(work, "out1");
                string existing = Path.Combine(output, ArtifactNames.LnkFilesFolder);
                string recent = Path.Combine(work, "u", "Recent");
                Directory.CreateDirectory(existing);
                Directory.CreateDirectory(recent);
                File.WriteAllBytes(Path.Combine(existing, "keep.bin"), new byte[] { 7 });
                File.WriteAllBytes(Path.Combine(recent, "a.lnk"), BuildLiveVolumeLnk(2, 1, @"E:\a.txt"));
                bool threw = false;
                try { UserActivityCollector.CollectRecentFiles(output, LiveRoots("u", recent, true)); }
                catch (IOException) { threw = true; }
                List<string> gaps;
                string detail;
                UserActivityCollector.ConsumeRecentFilesCoverage(out gaps, out detail);
                if (!threw || Directory.GetFiles(existing).Length != 1 || File.Exists(Path.Combine(output, ArtifactNames.LnkFilesCsv)))
                    return LogFailCheck(log, "LiveLnk_existing_folder", "threw=" + threw);

                // The output reached through a junction alias of its parent has the same volume serial and file ID.
                string real = Path.Combine(work, "real", "Desktop");
                string output2 = Path.Combine(real, "out");
                Directory.CreateDirectory(output2);
                string target = Path.Combine(real, "a.lnk");
                File.WriteAllBytes(target, BuildLiveVolumeLnk(2, 2, @"E:\b.txt"));
                File.WriteAllText(Path.Combine(output2, "inside.txt"), "x");
                string alias = Path.Combine(work, "alias");
                if (!TryRunMklink("/J \"" + alias + "\" \"" + real + "\""))
                    log.AppendLine("  NOTE: LiveLnk_alias: mklink /J failed; the identity check is not exercised.");
                else
                {
                    string viaAlias = Path.Combine(alias, "out");
                    string id = UserActivityCollector.FolderIdentity(output2);
                    if (id == null || id != UserActivityCollector.FolderIdentity(viaAlias) || id == UserActivityCollector.FolderIdentity(real))
                        return LogFailCheck(log, "LiveLnk_alias_identity", id);
                    UserActivityCollector.CollectRecentFiles(output2, LiveRoots("carol", alias, false));
                    UserActivityCollector.ConsumeRecentFilesCoverage(out gaps, out detail);
                    string listed = File.ReadAllText(Path.Combine(output2, ArtifactNames.RecentFilesCsv));
                    if (listed.IndexOf("inside.txt", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        Directory.GetFiles(Path.Combine(output2, ArtifactNames.LnkFilesFolder)).Length != 0)
                        return LogFailCheck(log, "LiveLnk_alias_self_copy", listed);
                    if (listed.IndexOf("a.lnk", StringComparison.OrdinalIgnoreCase) < 0)
                        log.AppendLine("  NOTE: LiveLnk_alias: the junction root was refused as a folder; only the identity match is checked.");
                }

                // A source that is a symbolic link is refused and reported; creating one may need a privilege.
                string links = Path.Combine(work, "links", "Recent");
                string output3 = Path.Combine(work, "out3");
                Directory.CreateDirectory(links);
                Directory.CreateDirectory(output3);
                if (!TryRunMklink("\"" + Path.Combine(links, "sym.lnk") + "\" \"" + target + "\""))
                    log.AppendLine("  NOTE: LiveLnk_symlink: a file symbolic link could not be created without the privilege; the refusal is not checked.");
                else
                {
                    UserActivityCollector.CollectRecentFiles(output3, LiveRoots("dave", links, true));
                    UserActivityCollector.ConsumeRecentFilesCoverage(out gaps, out detail);
                    if (Directory.GetFiles(Path.Combine(output3, ArtifactNames.LnkFilesFolder)).Length != 0 ||
                        !gaps.Any(g => g.Contains("1 refused as links")))
                        return LogFailCheck(log, "LiveLnk_symlink_refused", string.Join("|", gaps));
                }
                return true;
            }
            finally
            {
                try { string alias = Path.Combine(work, "alias"); if (Directory.Exists(alias)) Directory.Delete(alias, false); } catch (Exception) { }
                TryDeleteDir(work);
            }
        }

        private static bool LiveLnk_name_allocator_linear_and_budget(StringBuilder log)
        {
            var alloc = new UserActivityCollector.LnkNameAllocator(200);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var watch = Stopwatch.StartNew();
            string longPrefix = new string('p', 250);
            for (int i = 0; i < 10000; i++)
            {
                foreach (string name in new[] { "u_p_doc.lnk", "u_p_doc_" + (i + 2) + ".lnk", longPrefix + i + ".lnk" })
                {
                    int kept;
                    string got = alloc.Reserve(name, out kept);
                    if (got == null || got.Length > 200 || !got.EndsWith(".lnk") || !seen.Add(got))
                        return LogFailCheck(log, "LiveLnk_alloc_unique", name + " -> " + got);
                    // The analysis check accepts exactly what the allocator produced (shared helper).
                    if (!UserActivityCollector.CopyNameMatches(got, name, kept < 0 ? "" : kept.ToString()))
                        return LogFailCheck(log, "LiveLnk_alloc_verifiable", name + " -> " + got + " / " + kept);
                }
            }
            if (watch.ElapsedMilliseconds > 5000) return LogFailCheck(log, "LiveLnk_alloc_time", watch.ElapsedMilliseconds + " ms");

            string deep = "C:\\" + new string('d', 226);   // 229 characters
            int budget = UserActivityCollector.LnkNameAllocator.BudgetFor(deep);
            var small = new UserActivityCollector.LnkNameAllocator(budget);
            for (int i = 0; i < 50; i++)
            {
                int kept;
                string name = "user_Recent_" + new string('n', 80) + ".lnk";
                string got = small.Reserve(name, out kept);
                if (got == null || (deep + "\\" + got).Length >= 260 || (kept != 25 && kept != 19) ||
                    !UserActivityCollector.CopyNameMatches(got, name, kept.ToString()) || UserActivityCollector.CopyNameMatches(got, name, ""))
                    return LogFailCheck(log, "LiveLnk_alloc_budget", got + " / " + kept);
            }
            var none = new UserActivityCollector.LnkNameAllocator(UserActivityCollector.LnkNameAllocator.BudgetFor("C:\\" + new string('d', 247)));
            int unused;
            if (none.Reserve("a.lnk", out unused) != null) return LogFailCheck(log, "LiveLnk_alloc_no_room");

            // Clipping must be declared: a shorter prefix without NameClippedTo, a wrong length or a bad suffix fails.
            const string full = "alice_Recent_longer.lnk";
            if (UserActivityCollector.CopyNameMatches("alice_Recent_lo.lnk", full, "") ||
                !UserActivityCollector.CopyNameMatches("alice_Recent_lo.lnk", full, "15") ||
                UserActivityCollector.CopyNameMatches("alice_Recent_lo.lnk", full, "14") ||
                !UserActivityCollector.CopyNameMatches("alice_Recent_lo_2.lnk", full, "15") ||
                UserActivityCollector.CopyNameMatches("alice_Recent_lo_02.lnk", full, "15") ||
                UserActivityCollector.CopyNameMatches("alice_Recent_lo_1.lnk", full, "15") ||
                UserActivityCollector.CopyNameMatches("alice_Recent_longer.lnk", full, "19") ||
                !UserActivityCollector.CopyNameMatches("alice_Recent_longer_3.lnk", full, "") ||
                UserActivityCollector.CopyNameMatches("Alice_Recent_longer.lnk", full, ""))
                return LogFailCheck(log, "LiveLnk_copy_name_rule");

            // An incomplete copy is deleted through the handle that created it.
            string dir = Path.Combine(Path.GetTempPath(), "ll_d_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                Directory.CreateDirectory(dir);
                string target = Path.Combine(dir, "partial.lnk");
                using (FileStream stream = UserActivityCollector.CreateCopyStream(target))
                {
                    stream.Write(new byte[] { 1, 2, 3 }, 0, 3);
                    if (!UserActivityCollector.DeleteThroughHandle(stream.SafeFileHandle)) return LogFailCheck(log, "LiveLnk_delete_handle_call");
                }
                if (File.Exists(target)) return LogFailCheck(log, "LiveLnk_delete_handle_left_file");
                bool existsRefused = false;
                File.WriteAllBytes(target, new byte[] { 9 });
                try { using (UserActivityCollector.CreateCopyStream(target)) { } }
                catch (IOException) { existsRefused = true; }
                if (!existsRefused || File.ReadAllBytes(target).Length != 1) return LogFailCheck(log, "LiveLnk_copy_stream_create_new");
            }
            finally { TryDeleteDir(dir); }
            return true;
        }

        private static bool LiveLnk_analysis_uses_manifest_and_feeds_usb_rule(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ll_m_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                string root = Path.Combine(work, "case");
                string lnkDir = Path.Combine(root, ArtifactNames.LnkFilesFolder);
                Directory.CreateDirectory(lnkDir);
                byte[] usbBytes = BuildLiveVolumeLnk(2, 0x5C754D3E, @"E:\secret.xlsx");
                File.WriteAllBytes(Path.Combine(lnkDir, "alice_Recent_usb.lnk"), usbBytes);
                File.WriteAllBytes(Path.Combine(lnkDir, "bob_Desktop_other.lnk"), BuildLiveVolumeLnk(3, 0x0BADF00D, @"C:\other.txt"));
                string original = @"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\usb.lnk";
                File.WriteAllText(Path.Combine(root, ArtifactNames.LnkFilesCsv), LiveManifestHeader + "\r\n" +
                    LiveManifestLine("alice_Recent_usb.lnk", "alice", original, "2024-03-01T10:00:00.0000000Z",
                        "2024-03-02T11:00:00.0000000Z", "2024-03-03T12:00:00.0000000Z", usbBytes.Length.ToString()) + "\r\n",
                    new UTF8Encoding(false));
                CaseData c = LiveLnkCase(root, Path.Combine(work, "analysis"));
                FactStore store = FactStore.BuildFromCase(c);
                var facts = LiveLnkFactsOf(store);
                if (facts.Count != 2 || facts.Select(f => f.Id).Distinct().Count() != 2)
                    return LogFailCheck(log, "LiveLnk_manifest_count", "facts=" + facts.Count);
                if (store.NormalizationIncomplete) return LogFailCheck(log, "LiveLnk_manifest_incomplete_flag");
                Fact usb = facts.FirstOrDefault(f => LiveLnkEntity(f, "DriveType") == "removable");
                Fact other = facts.FirstOrDefault(f => LiveLnkEntity(f, "DriveType") == "fixed");
                if (usb == null || other == null) return LogFailCheck(log, "LiveLnk_manifest_types");
                if (usb.Source != "RecentFiles" || usb.Action != "Access" || usb.ParseLevel != "Structured" ||
                    usb.TimeKind != "MetadataTime" || usb.TimeConfidence != "Unknown" ||
                    usb.SourceFile != original || usb.RawRef != original ||
                    LiveLnkEntity(usb, "User") != "alice" || LiveLnkEntity(usb, "LnkFileName") != "usb.lnk" ||
                    LiveLnkEntity(usb, "LnkCreated") != "2024-03-01T10:00:00.0000000Z" ||
                    LiveLnkEntity(usb, "LnkModified") != "2024-03-02T11:00:00.0000000Z" ||
                    LiveLnkEntity(usb, "LnkAccessed") != "2024-03-03T12:00:00.0000000Z" ||
                    FactStore.ToComparableUtc(usb.Time) != new DateTime(2024, 3, 2, 11, 0, 0, DateTimeKind.Utc) ||
                    LiveLnkEntity(usb, "VolumeSerial") != "5C754D3E" || LiveLnkEntity(usb, "Path") != @"E:\secret.xlsx" ||
                    usb.ParserNote.IndexOf("does not prove target execution", StringComparison.Ordinal) < 0 ||
                    usb.ParserNote.IndexOf(ArtifactNames.LnkFilesCsv, StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "LiveLnk_manifest_usb", usb.SourceFile + " | " + usb.ParserNote);
                // Not listed in a manifest: no user, no analysis-side time, and a distinct warning.
                if (other.SourceFile != "LnkFiles/bob_Desktop_other.lnk" || LiveLnkEntity(other, "User") != null ||
                    LiveLnkEntity(other, "LnkModified") != null || other.TimeKind != FactTimeMetadata.UnknownTimeKind ||
                    FactTimeMetadata.HasUsableTime(other.Time) ||
                    other.ParserNote.IndexOf("not listed in", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "LiveLnk_manifest_unlisted", other.SourceFile + " | " + other.ParserNote);
                string unlisted = c.LoadWarnings.FirstOrDefault(w => w.StartsWith(LiveLnkFacts.ManifestWarningPrefix + "1 shortcuts") && w.Contains("not listed"));
                if (unlisted == null || !unlisted.Contains("LnkFiles/bob_Desktop_other.lnk") || !FactStoreBuildCoordinator.IsNormalizationWarning(unlisted))
                    return LogFailCheck(log, "LiveLnk_manifest_unlisted_warning", string.Join(" || ", c.LoadWarnings));
                foreach (Fact f in facts)
                {
                    string text = f.SourceFile + f.RawRef + f.ParserNote + string.Join("|", f.EntityRefs.Select(e => e.Value));
                    if (text.IndexOf(work, StringComparison.OrdinalIgnoreCase) >= 0) return LogFailCheck(log, "LiveLnk_manifest_host_path");
                }

                var match = GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true).RuleMatches.FirstOrDefault(m => m.Id == "GH-USB-001");
                if (match == null || !match.FactIds.Contains(usb.Id) || match.Summary.IndexOf("5C754D3E", StringComparison.OrdinalIgnoreCase) < 0)
                    return LogFailCheck(log, "LiveLnk_manifest_usb_rule");

                var inputs = FactStoreBuildCoordinator.BuildInputManifest(c);
                if (!inputs.Any(x => x.NormalizerName == LiveLnkFacts.SelectionNormalizer && x.RelativePath == "evidence/LnkFiles" && x.Size == 2) ||
                    inputs.Any(x => x.RelativePath.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) || x.RelativePath.EndsWith(ArtifactNames.LnkFilesCsv)))
                    return LogFailCheck(log, "LiveLnk_manifest_cache_inputs", string.Join("|", inputs.Select(x => x.RelativePath + "/" + x.NormalizerName)));
                if (FactStoreBuildCoordinator.WindowsRulesRevision < 24) return LogFailCheck(log, "LiveLnk_revision");

                // A tree case, or a case without an evidence list, never reads LnkFiles.
                var tree = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree(), EvidenceFiles = c.EvidenceFiles };
                if (LiveLnkFactsOf(FactStore.BuildFromCase(tree)).Count != 0) return LogFailCheck(log, "LiveLnk_tree_ignored");
                if (LiveLnkFactsOf(FactStore.BuildFromCase(new CaseData { ExtractPath = root })).Count != 0) return LogFailCheck(log, "LiveLnk_no_evidence_list");
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveLnk_manifest_rows_are_validated(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ll_v_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                string root = Path.Combine(work, "case");
                string lnkDir = Path.Combine(root, ArtifactNames.LnkFilesFolder);
                Directory.CreateDirectory(lnkDir);
                const string dir = @"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\";
                const string t = "2024-03-01T10:00:00.0000000Z";
                var sizes = new Dictionary<string, string>();
                uint serial = 100;
                foreach (string name in new[] { "alice_Recent_a.lnk", "alice_Recent_a_2.lnk", "alice_Recent_d.lnk", "alice_Recent_s1.lnk",
                    "alice_Recent_s2.lnk", "alice_Recent_z.lnk", "alice_Recent_t1.lnk", "alice_Recent_t2.lnk", "alice_Recent_t3.lnk",
                    "alice_Recent_t4.lnk", "bo\u200Bb_Recent_u.lnk", "alice_Recent_lon.lnk", "alice_Recent_l_2.lnk", "alice_Recent_lo.lnk",
                    "alice_Recent_x.lnk" })
                {
                    byte[] bytes = BuildLiveVolumeLnk(2, serial++, @"E:\f" + serial + ".txt");
                    File.WriteAllBytes(Path.Combine(lnkDir, name), bytes);
                    sizes[name] = bytes.Length.ToString();
                }
                var rows = new List<string>
                {
                    LiveManifestLine("alice_Recent_a.lnk", "alice", dir + "a.lnk", t, t, t, sizes["alice_Recent_a.lnk"]),
                    LiveManifestLine("alice_Recent_a_2.lnk", "alice", dir + "a.lnk", t, t, t, sizes["alice_Recent_a_2.lnk"]),
                    LiveManifestLine("alice_Recent_d.lnk", "alice", dir + "d.lnk", t, t, t, sizes["alice_Recent_d.lnk"]),
                    LiveManifestLine("alice_Recent_d.lnk", "alice", dir + "d.lnk", t, t, t, sizes["alice_Recent_d.lnk"]),
                    LiveManifestLine("alice_Recent_s1.lnk", "alice", dir + "s2.lnk", t, t, t, sizes["alice_Recent_s1.lnk"]),
                    LiveManifestLine("alice_Recent_s2.lnk", "alice", dir + "s1.lnk", t, t, t, sizes["alice_Recent_s2.lnk"]),
                    LiveManifestLine("alice_Recent_z.lnk", "alice", dir + "z.lnk", t, t, t, "1"),
                    LiveManifestLine("alice_Recent_t1.lnk", "alice", dir + "t1.lnk", "2024-03-01", t, t, sizes["alice_Recent_t1.lnk"]),
                    LiveManifestLine("alice_Recent_t2.lnk", "alice", dir + "t2.lnk", t, "12:00:00", t, sizes["alice_Recent_t2.lnk"]),
                    LiveManifestLine("alice_Recent_t3.lnk", "alice", dir + "t3.lnk", t, t, "2024-03-01T10:00:00.0000000+08:00", sizes["alice_Recent_t3.lnk"]),
                    LiveManifestLine("alice_Recent_t4.lnk", "alice", dir + "t4.lnk", "", t, t, sizes["alice_Recent_t4.lnk"]),
                    LiveManifestLine("bo\u200Bb_Recent_u.lnk", "bo\u200Bb", "C:\\Users\\bo\u200Bb\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\u.lnk", t, t, t, sizes["bo\u200Bb_Recent_u.lnk"]),
                    LiveManifestLine(@"..\..\evil.lnk", "alice", dir + "evil.lnk", t, t, t, "1"),
                    LiveManifestLine("LnkFiles/../alice_Recent_a.lnk", "alice", dir + "a.lnk", t, t, t, sizes["alice_Recent_a.lnk"]),
                    LiveManifestLine("alice_Recent_lon.lnk", "alice", dir + "longname.lnk", t, t, t, sizes["alice_Recent_lon.lnk"], "16"),
                    LiveManifestLine("alice_Recent_l_2.lnk", "alice", dir + "lzz.lnk", t, t, t, sizes["alice_Recent_l_2.lnk"], "14"),
                    LiveManifestLine("alice_Recent_lo.lnk", "alice", dir + "longer.lnk", t, t, t, sizes["alice_Recent_lo.lnk"]),
                    LiveManifestLine("alice_Recent_x.lnk", "alice", dir + "x.lnk", t, t, t, sizes["alice_Recent_x.lnk"], "14")
                };
                File.WriteAllText(Path.Combine(root, ArtifactNames.LnkFilesCsv), LiveManifestHeader + "\r\n" + string.Join("\r\n", rows) + "\r\n", new UTF8Encoding(false));
                CaseData c = LiveLnkCase(root, Path.Combine(work, "analysis"));
                var facts = LiveLnkFactsOf(FactStore.BuildFromCase(c));
                Func<string, Fact> byOriginal = p => facts.FirstOrDefault(f => string.Equals(f.SourceFile, p, StringComparison.OrdinalIgnoreCase));
                Func<string, Fact> byCopy = n => byOriginal("LnkFiles/" + n);
                string sources = string.Join("|", facts.Select(f => f.SourceFile));
                if (facts.Count != 15) return LogFailCheck(log, "LiveLnk_validate_count", sources);
                if (byOriginal(dir + "longname.lnk") == null || byOriginal(dir + "lzz.lnk") == null)
                    return LogFailCheck(log, "LiveLnk_validate_clipped_trusted", sources);
                Fact a = byOriginal(dir + "a.lnk");
                if (a == null || LiveLnkEntity(a, "User") != "alice" || facts.Count(f => f.SourceFile == dir + "a.lnk") != 2)
                    return LogFailCheck(log, "LiveLnk_validate_trusted_and_suffix", sources);
                Fact t4 = byOriginal(dir + "t4.lnk");
                if (t4 == null || LiveLnkEntity(t4, "LnkCreated") != null || LiveLnkEntity(t4, "LnkModified") != t ||
                    t4.ParserNote.IndexOf("could not read are unknown", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "LiveLnk_validate_empty_time", t4 == null ? "missing" : t4.ParserNote);
                // The user is the profile folder's name, so the folder in the original path carries the same character.
                Fact bob = byOriginal("C:\\Users\\bo\uFFFDb\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\u.lnk");
                if (bob == null || LiveLnkEntity(bob, "User") != "bo\uFFFDb") return LogFailCheck(log, "LiveLnk_validate_sanitized_user");
                var expectReasons = new Dictionary<string, string>
                {
                    { "alice_Recent_d.lnk", "more than once" },
                    { "alice_Recent_s1.lnk", "copied name does not match" },
                    { "alice_Recent_s2.lnk", "copied name does not match" },
                    { "alice_Recent_z.lnk", "size does not match" },
                    { "alice_Recent_t1.lnk", "UTC round-trip" },
                    { "alice_Recent_t2.lnk", "UTC round-trip" },
                    { "alice_Recent_t3.lnk", "UTC round-trip" },
                    { "alice_Recent_lo.lnk", "copied name does not match" },
                    { "alice_Recent_x.lnk", "copied name does not match" }
                };
                foreach (var pair in expectReasons)
                {
                    Fact f = byCopy(pair.Key);
                    if (f == null || LiveLnkEntity(f, "User") != null || LiveLnkEntity(f, "LnkModified") != null ||
                        f.ParserNote.IndexOf(pair.Value, StringComparison.Ordinal) < 0)
                        return LogFailCheck(log, "LiveLnk_validate_untrusted", pair.Key + ": " + (f == null ? "missing" : f.ParserNote));
                }
                string all = string.Join(" || ", c.LoadWarnings);
                if (!c.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.ManifestWarningPrefix + "1 copied names occur more than once")) ||
                    !c.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.ManifestWarningPrefix + "8 rows") && w.Contains("size does not match the copy: 1")) ||
                    !c.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.ManifestWarningPrefix + "2 rows naming no copied shortcut")))
                    return LogFailCheck(log, "LiveLnk_validate_warnings", all);
                if (all.IndexOf(work, StringComparison.OrdinalIgnoreCase) >= 0) return LogFailCheck(log, "LiveLnk_validate_host_path");
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveLnk_manifest_hostile_and_oversize(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ll_h_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                string root = Path.Combine(work, "case");
                string lnkDir = Path.Combine(root, ArtifactNames.LnkFilesFolder);
                Directory.CreateDirectory(lnkDir);
                File.WriteAllBytes(Path.Combine(lnkDir, "alice_Recent_a.lnk"), BuildLiveVolumeLnk(2, 7, @"E:\a.txt"));
                string bigPath = Path.Combine(lnkDir, "alice_Recent_big.lnk");
                File.WriteAllBytes(bigPath, new byte[1048577]);
                string manifestPath = Path.Combine(root, ArtifactNames.LnkFilesCsv);
                // Many columns in the header: the manifest is not used at all.
                File.WriteAllText(manifestPath, LiveManifestHeader + string.Concat(Enumerable.Range(0, 500).Select(i => ",X" + i)) + "\r\n", new UTF8Encoding(false));
                CaseData c = LiveLnkCase(root, Path.Combine(work, "analysis"));
                var facts = LiveLnkFactsOf(FactStore.BuildFromCase(c));
                if (facts.Count != 1 || LiveLnkEntity(facts[0], "LnkModified") != null ||
                    facts[0].ParserNote.IndexOf("header is not the expected one", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "LiveLnk_hostile_header", facts.Count == 1 ? facts[0].ParserNote : "facts=" + facts.Count);
                if (!c.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.ManifestWarningPrefix) && w.Contains("header")) ||
                    !c.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.WarningPrefix + "1 malformed") && w.Contains("LnkFiles/alice_Recent_big.lnk")))
                    return LogFailCheck(log, "LiveLnk_hostile_warnings", string.Join(" || ", c.LoadWarnings));
                if (string.Join("|", c.LoadWarnings).IndexOf(work, StringComparison.OrdinalIgnoreCase) >= 0) return LogFailCheck(log, "LiveLnk_hostile_host_path");

                // The oversize shortcut is never hashed by the cache: only the evidence list's values are used.
                var inputs = FactStoreBuildCoordinator.BuildInputManifest(c);
                if (inputs.Any(x => x.RelativePath.EndsWith("big.lnk", StringComparison.OrdinalIgnoreCase)) ||
                    !inputs.Any(x => x.NormalizerName == LiveLnkFacts.SelectionNormalizer))
                    return LogFailCheck(log, "LiveLnk_oversize_not_hashed");

                // A manifest cut short by the record or row limit trusts no row, even rows before the cut.
                string validRow = LiveManifestLine("alice_Recent_a.lnk", "alice", @"C:\Users\alice\Recent\a.lnk", "", "2024-01-01T00:00:00.0000000Z", "",
                    new FileInfo(Path.Combine(lnkDir, "alice_Recent_a.lnk")).Length.ToString());
                File.WriteAllText(manifestPath, LiveManifestHeader + "\r\n" + validRow + "\r\n" + new string('x', 20000) + "\r\n", new UTF8Encoding(false));
                c = LiveLnkCase(root, Path.Combine(work, "analysis2"));
                var cut = LiveLnkFactsOf(FactStore.BuildFromCase(c));
                if (!c.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.ManifestWarningPrefix) && w.Contains("records longer than")) ||
                    cut.Count != 1 || LiveLnkEntity(cut[0], "User") != null || LiveLnkEntity(cut[0], "LnkModified") != null)
                    return LogFailCheck(log, "LiveLnk_long_record", string.Join(" || ", c.LoadWarnings));
                // A malformed record (wrong field count), here for a listed name, makes the whole manifest unusable.
                File.WriteAllText(manifestPath, LiveManifestHeader + "\r\n" + validRow + "\r\nalice_Recent_a.lnk,mallory\r\n", new UTF8Encoding(false));
                c = LiveLnkCase(root, Path.Combine(work, "analysis2m"));
                cut = LiveLnkFactsOf(FactStore.BuildFromCase(c));
                if (!c.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.ManifestWarningPrefix) && w.Contains("1 malformed records")) ||
                    cut.Count != 1 || LiveLnkEntity(cut[0], "User") != null || LiveLnkEntity(cut[0], "LnkModified") != null)
                    return LogFailCheck(log, "LiveLnk_malformed_record", string.Join(" || ", c.LoadWarnings));
                // An unmatched quote still splits into 8 fields, but it is not the collector's encoding: not trusted.
                File.WriteAllText(manifestPath, LiveManifestHeader + "\r\n" + validRow + "\"\r\n", new UTF8Encoding(false));
                c = LiveLnkCase(root, Path.Combine(work, "analysis2q"));
                cut = LiveLnkFactsOf(FactStore.BuildFromCase(c));
                if (!LiveLnkManifest.IsCanonicalRecord(validRow, CsvUtils.SplitLine(validRow)) ||
                    !c.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.ManifestWarningPrefix) && w.Contains("1 malformed records")) ||
                    cut.Count != 1 || LiveLnkEntity(cut[0], "User") != null || LiveLnkEntity(cut[0], "LnkModified") != null)
                    return LogFailCheck(log, "LiveLnk_unmatched_quote", string.Join(" || ", c.LoadWarnings));
                var many = new StringBuilder(LiveManifestHeader + "\r\n" + validRow + "\r\n");
                for (int i = 0; i < LiveLnkManifest.MaxRows; i++) many.Append("n").Append(i).Append(",u,C:\\x\\y.lnk,,,,1,\r\n");
                File.WriteAllText(manifestPath, many.ToString(), new UTF8Encoding(false));
                c = LiveLnkCase(root, Path.Combine(work, "analysis2b"));
                cut = LiveLnkFactsOf(FactStore.BuildFromCase(c));
                if (!c.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.ManifestWarningPrefix) && w.Contains("more than 20,000 rows")) ||
                    cut.Count != 1 || LiveLnkEntity(cut[0], "User") != null || LiveLnkEntity(cut[0], "LnkModified") != null ||
                    cut[0].ParserNote.IndexOf("more than 20,000 rows", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "LiveLnk_row_limit", string.Join(" || ", c.LoadWarnings));
                using (var stream = new FileStream(manifestPath, FileMode.Create))
                {
                    byte[] head = Encoding.ASCII.GetBytes(LiveManifestHeader + "\r\n");
                    stream.Write(head, 0, head.Length);
                    stream.SetLength(LiveLnkManifest.MaxBytes + 1);
                }
                c = LiveLnkCase(root, Path.Combine(work, "analysis3"));
                FactStore.BuildFromCase(c);
                if (!c.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.ManifestWarningPrefix) && w.Contains("larger than 32 MiB")))
                    return LogFailCheck(log, "LiveLnk_manifest_too_large", string.Join(" || ", c.LoadWarnings));
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveLnk_selection_cap_is_deterministic(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ll_s_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                string root = Path.Combine(work, "case");
                string lnkDir = Path.Combine(root, ArtifactNames.LnkFilesFolder);
                Directory.CreateDirectory(lnkDir);
                for (int i = 0; i < 5003; i++)
                    File.WriteAllBytes(Path.Combine(lnkDir, "f" + i.ToString("D4") + ".lnk"), BuildLiveVolumeLnk(3, (uint)(1000 + i), @"C:\f.txt"));
                File.WriteAllBytes(Path.Combine(lnkDir, "LnkFiles_self.lnk"), BuildLiveVolumeLnk(3, 99, @"C:\s.txt"));
                byte[] zed = BuildLiveVolumeLnk(2, 42, @"E:\z.txt");
                File.WriteAllBytes(Path.Combine(lnkDir, "zed_Recent_last.lnk"), zed);
                File.WriteAllText(Path.Combine(root, ArtifactNames.LnkFilesCsv), LiveManifestHeader + "\r\n" +
                    LiveManifestLine("zed_Recent_last.lnk", "zed", @"C:\Users\zed\AppData\Roaming\Microsoft\Windows\Recent\last.lnk",
                        "", "2024-01-01T00:00:00.0000000Z", "", zed.Length.ToString()) + "\r\n", new UTF8Encoding(false));
                CaseData c = LiveLnkCase(root, Path.Combine(work, "a1"));
                var first = LiveLnkFactsOf(FactStore.BuildFromCase(c)).Select(f => f.SourceFile).OrderBy(x => x, StringComparer.Ordinal).ToList();
                if (first.Count != 5000 || !first.Contains(@"C:\Users\zed\AppData\Roaming\Microsoft\Windows\Recent\last.lnk") ||
                    !first.Contains("LnkFiles/f4998.lnk") || first.Contains("LnkFiles/f4999.lnk") || first.Contains("LnkFiles/LnkFiles_self.lnk"))
                    return LogFailCheck(log, "LiveLnk_cap_selection", "count=" + first.Count);
                if (!c.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.WarningPrefix + "5 shortcuts") && w.Contains("5,000-file limit")))
                    return LogFailCheck(log, "LiveLnk_cap_warning", string.Join(" || ", c.LoadWarnings));
                CaseData again = LiveLnkCase(root, Path.Combine(work, "a2"));
                var second = LiveLnkFactsOf(FactStore.BuildFromCase(again)).Select(f => f.SourceFile).OrderBy(x => x, StringComparer.Ordinal).ToList();
                if (!first.SequenceEqual(second)) return LogFailCheck(log, "LiveLnk_cap_deterministic");

                // A change beyond the cap still changes the cache identity.
                string before = FactStoreBuildCoordinator.BuildInputManifest(again).First(x => x.NormalizerName == LiveLnkFacts.SelectionNormalizer).Sha256;
                File.WriteAllBytes(Path.Combine(lnkDir, "f5002.lnk"), BuildLiveVolumeLnk(3, 77777, @"C:\changed.txt"));
                CaseData changed = LiveLnkCase(root, Path.Combine(work, "a3"));
                string after = FactStoreBuildCoordinator.BuildInputManifest(changed).First(x => x.NormalizerName == LiveLnkFacts.SelectionNormalizer).Sha256;
                if (before == after) return LogFailCheck(log, "LiveLnk_cap_cache_identity");
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveLnk_analysis_without_manifest_dedupes_and_warns(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ll_n_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                string lnkDir = Path.Combine(work, ArtifactNames.LnkFilesFolder);
                Directory.CreateDirectory(lnkDir);
                byte[] capa = BuildLiveVolumeLnk(3, 0xCA0C7A48, @"C:\Tools\capa.exe");
                string first = Path.Combine(lnkDir, "Desktop_capa.lnk");
                File.WriteAllBytes(first, capa);
                File.WriteAllBytes(Path.Combine(lnkDir, "LnkFiles_Desktop_capa.lnk"), capa);
                File.WriteAllBytes(Path.Combine(lnkDir, "bad.lnk"), Encoding.ASCII.GetBytes("not a shortcut"));
                var big = new byte[1048577];
                capa.CopyTo(big, 0);
                File.WriteAllBytes(Path.Combine(lnkDir, "big.lnk"), big);
                File.WriteAllBytes(Path.Combine(lnkDir, "note.lnkx"), capa);
                var modified = new DateTime(2021, 5, 6, 7, 8, 9, DateTimeKind.Utc);
                File.SetLastWriteTimeUtc(first, modified);

                CaseData c = LiveLnkCase(work, Path.Combine(Path.GetTempPath(), "ll_n_unused"));
                FactStore store = FactStore.BuildFromCase(c);
                var facts = LiveLnkFactsOf(store);
                if (facts.Count != 1) return LogFailCheck(log, "LiveLnk_nomanifest_count", "facts=" + facts.Count);
                Fact f0 = facts[0];
                if (f0.SourceFile != "LnkFiles/Desktop_capa.lnk" || f0.RawRef != f0.SourceFile ||
                    LiveLnkEntity(f0, "User") != null || LiveLnkEntity(f0, "LnkFileName") != "Desktop_capa.lnk" ||
                    LiveLnkEntity(f0, "LnkCreated") != null || LiveLnkEntity(f0, "LnkAccessed") != null ||
                    LiveLnkEntity(f0, "LnkModified") != modified.ToString("o") ||
                    FactStore.ToComparableUtc(f0.Time) != modified ||
                    f0.ParserNote.IndexOf("copied file", StringComparison.Ordinal) < 0 ||
                    f0.ParserNote.IndexOf("creation and access times are left out", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "LiveLnk_nomanifest_fact", f0.SourceFile + " | " + f0.ParserNote);
                string dup = c.LoadWarnings.FirstOrDefault(w => w.StartsWith(LiveLnkFacts.WarningPrefix + "1 shortcuts") && w.Contains("same bytes"));
                string bad = c.LoadWarnings.FirstOrDefault(w => w.StartsWith(LiveLnkFacts.WarningPrefix + "2 malformed"));
                if (dup == null || !dup.Contains("LnkFiles/LnkFiles_Desktop_capa.lnk") ||
                    bad == null || !bad.Contains("LnkFiles/bad.lnk") || !bad.Contains("LnkFiles/big.lnk"))
                    return LogFailCheck(log, "LiveLnk_nomanifest_warnings", string.Join(" || ", c.LoadWarnings));
                if (c.LoadWarnings.Any(w => w.IndexOf(work, StringComparison.OrdinalIgnoreCase) >= 0 && w.StartsWith("Live LNK")))
                    return LogFailCheck(log, "LiveLnk_nomanifest_host_path");
                if (!FactStoreBuildCoordinator.IsNormalizationWarning(dup) || !FactStoreBuildCoordinator.IsNormalizationWarning(bad))
                    return LogFailCheck(log, "LiveLnk_nomanifest_cacheable_warnings");
                // A fixed C: shortcut alone must not make GH-USB-001 match.
                if (GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true).RuleMatches.Any(m => m.Id == "GH-USB-001"))
                    return LogFailCheck(log, "LiveLnk_nomanifest_usb_rule");
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveLnk_integrity_changes_mark_incomplete(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ll_i_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                // A same-size manifest swapped after the evidence was hashed is not used, and the build is incomplete.
                string root = Path.Combine(work, "case");
                string lnkDir = Path.Combine(root, ArtifactNames.LnkFilesFolder);
                Directory.CreateDirectory(lnkDir);
                byte[] usb = BuildLiveVolumeLnk(2, 0x11112222, @"E:\a.txt");
                File.WriteAllBytes(Path.Combine(lnkDir, "alice_Recent_a.lnk"), usb);
                string manifestPath = Path.Combine(root, ArtifactNames.LnkFilesCsv);
                string original = @"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\a.lnk";
                string good = LiveManifestHeader + "\r\n" + LiveManifestLine("alice_Recent_a.lnk", "alice", original,
                    "2024-03-01T10:00:00.0000000Z", "2024-03-02T11:00:00.0000000Z", "2024-03-03T12:00:00.0000000Z", usb.Length.ToString()) + "\r\n";
                File.WriteAllText(manifestPath, good, new UTF8Encoding(false));
                CaseData c = LiveLnkCase(root, Path.Combine(work, "a1"));
                File.WriteAllText(manifestPath, good.Replace("2024-03-02T11", "2024-03-02T19"), new UTF8Encoding(false));
                if (new FileInfo(manifestPath).Length != c.EvidenceFiles.First(e => e.RelPath == ArtifactNames.LnkFilesCsv).SizeBytes)
                    return LogFailCheck(log, "LiveLnk_swap_same_size");
                FactStore store = FactStore.BuildFromCase(c);
                var facts = LiveLnkFactsOf(store);
                if (facts.Count != 1 || LiveLnkEntity(facts[0], "User") != null || LiveLnkEntity(facts[0], "LnkModified") != null ||
                    facts[0].ParserNote.IndexOf("changed after the case was loaded", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "LiveLnk_swap_not_trusted", facts.Count == 1 ? facts[0].ParserNote : "facts=" + facts.Count);
                if (!store.NormalizationIncomplete || !c.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.ManifestWarningPrefix) && w.Contains("changed after")))
                    return LogFailCheck(log, "LiveLnk_swap_incomplete", string.Join(" || ", c.LoadWarnings));

                // Legacy collection: a copy changed after hashing is rejected (incomplete build) and does not hide an
                // identical good copy that sorts after it.
                string legacy = Path.Combine(work, "legacy");
                string legacyDir = Path.Combine(legacy, ArtifactNames.LnkFilesFolder);
                Directory.CreateDirectory(legacyDir);
                byte[] same = BuildLiveVolumeLnk(2, 0x33334444, @"E:\b.txt");
                string first = Path.Combine(legacyDir, "a.lnk");
                File.WriteAllBytes(first, same);
                File.WriteAllBytes(Path.Combine(legacyDir, "b.lnk"), same);
                CaseData old = LiveLnkCase(legacy, Path.Combine(work, "a2"));
                byte[] changed = (byte[])same.Clone();
                changed[changed.Length - 1] ^= 0x5A;
                File.WriteAllBytes(first, changed);
                FactStore legacyStore = FactStore.BuildFromCase(old);
                var legacyFacts = LiveLnkFactsOf(legacyStore);
                if (legacyFacts.Count != 1 || legacyFacts[0].SourceFile != "LnkFiles/b.lnk" || !legacyStore.NormalizationIncomplete ||
                    old.LoadWarnings.Any(w => w.Contains("same bytes")))
                    return LogFailCheck(log, "LiveLnk_dedup_after_success", string.Join("|", legacyFacts.Select(f => f.SourceFile)) + " / " + string.Join(" || ", old.LoadWarnings));

                // The legacy fact time is the copy's modified time, so the cache identity follows it.
                File.WriteAllBytes(first, same);
                File.SetLastWriteTimeUtc(first, new DateTime(2021, 1, 1, 0, 0, 0, DateTimeKind.Utc));
                int count;
                string before = LiveLnkFacts.SelectionFingerprint(LiveLnkCase(legacy, Path.Combine(work, "a3")), out count);
                File.SetLastWriteTimeUtc(first, new DateTime(2022, 6, 1, 0, 0, 0, DateTimeKind.Utc));
                string after = LiveLnkFacts.SelectionFingerprint(LiveLnkCase(legacy, Path.Combine(work, "a4")), out count);
                if (before == null || before == after) return LogFailCheck(log, "LiveLnk_legacy_mtime_identity");
                CaseData clean = LiveLnkCase(legacy, Path.Combine(work, "a5"));
                if (FactStore.BuildFromCase(clean).NormalizationIncomplete) return LogFailCheck(log, "LiveLnk_legacy_clean_complete");

                // A legacy copy that is skipped as a duplicate but can no longer be opened still makes the build incomplete.
                string second = Path.Combine(legacyDir, "b.lnk");
                CaseData probe = LiveLnkCase(legacy, Path.Combine(work, "a6"));
                File.Delete(second);
                FactStore probeStore = FactStore.BuildFromCase(probe);
                if (LiveLnkFactsOf(probeStore).Count != 1 || !probeStore.NormalizationIncomplete ||
                    !probe.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.WarningPrefix + "parsing LnkFiles/b.lnk")) ||
                    string.Join("|", probe.LoadWarnings).IndexOf(work, StringComparison.OrdinalIgnoreCase) >= 0)
                    return LogFailCheck(log, "LiveLnk_skipped_refused_incomplete", string.Join(" || ", probe.LoadWarnings));
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveLnk_collector_manifest_limit_and_write_failure(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ll_w_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                string recent = Path.Combine(work, "u", "Recent");
                Directory.CreateDirectory(recent);
                foreach (string n in new[] { "a", "b", "c" })
                    File.WriteAllBytes(Path.Combine(recent, n + ".lnk"), BuildLiveVolumeLnk(2, (uint)n[0], @"E:\" + n + ".txt"));
                List<string> gaps;
                string detail;

                // The manifest limit is checked before a copy is made: nothing is copied past it.
                string out1 = Path.Combine(work, "out1");
                Directory.CreateDirectory(out1);
                UserActivityCollector.MaxLnkManifestBytesForTest = Encoding.UTF8.GetByteCount(LiveManifestHeader) + 2 + 10;
                try { UserActivityCollector.CollectRecentFiles(out1, LiveRoots("u", recent, true)); }
                finally { UserActivityCollector.MaxLnkManifestBytesForTest = null; }
                UserActivityCollector.ConsumeRecentFilesCoverage(out gaps, out detail);
                if (Directory.GetFiles(Path.Combine(out1, ArtifactNames.LnkFilesFolder)).Length != 0 ||
                    File.ReadAllLines(Path.Combine(out1, ArtifactNames.LnkFilesCsv)).Length != 1 ||
                    !gaps.Any(g => g.Contains("3 that would make " + ArtifactNames.LnkFilesCsv + " exceed 32 MiB")))
                    return LogFailCheck(log, "LiveLnk_manifest_limit", string.Join(" || ", gaps));

                // A manifest row that cannot be written removes its copy, stops copying and keeps the file list going.
                string out2 = Path.Combine(work, "out2");
                Directory.CreateDirectory(out2);
                UserActivityCollector.OnBeforeManifestRowForTest = row => { if (row == 2) throw new IOException("simulated manifest write failure"); };
                try { UserActivityCollector.CollectRecentFiles(out2, LiveRoots("u", recent, true)); }
                finally { UserActivityCollector.OnBeforeManifestRowForTest = null; }
                UserActivityCollector.ConsumeRecentFilesCoverage(out gaps, out detail);
                string[] copies = Directory.GetFiles(Path.Combine(out2, ArtifactNames.LnkFilesFolder)).Select(Path.GetFileName).ToArray();
                string[] manifestLines = File.ReadAllLines(Path.Combine(out2, ArtifactNames.LnkFilesCsv));
                string gap = string.Join(" || ", gaps);
                if (copies.Length != 1 || manifestLines.Length != 2 || CsvUtils.SplitLine(manifestLines[1])[0] != copies[0] ||
                    gap.IndexOf("1 copy failures", StringComparison.Ordinal) < 0 || gap.IndexOf("1 after copying stopped", StringComparison.Ordinal) < 0 ||
                    gap.IndexOf("could not be written", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "LiveLnk_manifest_write_failure", string.Join("|", copies) + " / " + gap);
                string listed = File.ReadAllText(Path.Combine(out2, ArtifactNames.RecentFilesCsv));
                if (new[] { "a.lnk", "b.lnk", "c.lnk" }.Any(n => listed.IndexOf("\"" + n + "\"", StringComparison.OrdinalIgnoreCase) < 0))
                    return LogFailCheck(log, "LiveLnk_manifest_write_failure_listing", listed);
                if (gap.IndexOf("was removed", StringComparison.Ordinal) < 0) return LogFailCheck(log, "LiveLnk_manifest_failure_removed_text", gap);

                // The coverage text follows the real outcome: a copy that could not be removed is reported as left.
                string out3 = Path.Combine(work, "out3");
                Directory.CreateDirectory(out3);
                UserActivityCollector.OnBeforeManifestRowForTest = row => { if (row == 2) throw new IOException("simulated manifest write failure"); };
                UserActivityCollector.FailHandleDeleteForTest = true;
                try { UserActivityCollector.CollectRecentFiles(out3, LiveRoots("u", recent, true)); }
                finally { UserActivityCollector.OnBeforeManifestRowForTest = null; UserActivityCollector.FailHandleDeleteForTest = false; }
                UserActivityCollector.ConsumeRecentFilesCoverage(out gaps, out detail);
                gap = string.Join(" || ", gaps);
                if (Directory.GetFiles(Path.Combine(out3, ArtifactNames.LnkFilesFolder)).Length != 2 ||
                    gap.IndexOf("could not be removed", StringComparison.Ordinal) < 0 || gap.IndexOf("was removed", StringComparison.Ordinal) >= 0)
                    return LogFailCheck(log, "LiveLnk_manifest_failure_left_text", gap);

                // A manifest that only fails to close claims no removal and no write failure.
                string out4 = Path.Combine(work, "out4");
                Directory.CreateDirectory(out4);
                UserActivityCollector.OnManifestCloseForTest = () => { throw new IOException("simulated close failure"); };
                try { UserActivityCollector.CollectRecentFiles(out4, LiveRoots("u", recent, true)); }
                finally { UserActivityCollector.OnManifestCloseForTest = null; }
                UserActivityCollector.ConsumeRecentFilesCoverage(out gaps, out detail);
                gap = string.Join(" || ", gaps);
                if (Directory.GetFiles(Path.Combine(out4, ArtifactNames.LnkFilesFolder)).Length != 3 ||
                    gap.IndexOf("could not be closed cleanly", StringComparison.Ordinal) < 0 || gap.IndexOf("removed", StringComparison.Ordinal) >= 0 ||
                    gap.IndexOf("could not be written", StringComparison.Ordinal) >= 0)
                    return LogFailCheck(log, "LiveLnk_manifest_close_text", gap);
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool LiveLnk_analysis_refuses_junction_swapped_after_load(StringBuilder log)
        {
            string work = Path.Combine(Path.GetTempPath(), "ll_j_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            string junction = null;
            try
            {
                string root = Path.Combine(work, "case");
                string lnkDir = Path.Combine(root, ArtifactNames.LnkFilesFolder);
                string outside = Path.Combine(work, "outside");
                Directory.CreateDirectory(lnkDir);
                Directory.CreateDirectory(outside);
                byte[] lnk = BuildLiveVolumeLnk(2, 0x55556666, @"E:\j.txt");
                File.WriteAllBytes(Path.Combine(lnkDir, "a.lnk"), lnk);
                // The same bytes outside the evidence: only the open itself can tell them apart.
                File.WriteAllBytes(Path.Combine(outside, "a.lnk"), lnk);
                CaseData c = LiveLnkCase(root, Path.Combine(work, "a1"));
                int unusedCount;
                string beforeSwap = LiveLnkFacts.SelectionFingerprint(c, out unusedCount);
                Directory.Move(lnkDir, Path.Combine(root, "moved"));
                junction = lnkDir;
                if (!TryRunMklink("/J \"" + lnkDir + "\" \"" + outside + "\""))
                {
                    log.AppendLine("  NOTE: LiveLnk_junction: mklink /J failed; the swapped-folder check is not exercised.");
                    junction = null;
                }
                else
                {
                    // The legacy fingerprint reads the copy's time through the guarded open: nothing outside is touched.
                    int count;
                    string outsideFile = Path.Combine(outside, "a.lnk");
                    File.SetLastWriteTimeUtc(outsideFile, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
                    string viaJunction = LiveLnkFacts.SelectionFingerprint(c, out count);
                    File.SetLastWriteTimeUtc(outsideFile, new DateTime(2023, 1, 1, 0, 0, 0, DateTimeKind.Utc));
                    if (viaJunction == null || viaJunction != LiveLnkFacts.SelectionFingerprint(c, out count) || viaJunction == beforeSwap)
                        return LogFailCheck(log, "LiveLnk_junction_fingerprint");
                    if (LiveLnkFacts.FolderFinalPath(outside) == null || LiveLnkFacts.FolderFinalPath(lnkDir) != null ||
                        LiveLnkFacts.FolderFinalPath(outsideFile) != null)
                        return LogFailCheck(log, "LiveLnk_root_final_path_refuses_links");
                    FactStore store = FactStore.BuildFromCase(c);
                    if (LiveLnkFactsOf(store).Count != 0 || !store.NormalizationIncomplete)
                        return LogFailCheck(log, "LiveLnk_junction_followed", "facts=" + LiveLnkFactsOf(store).Count);
                    string warning = c.LoadWarnings.FirstOrDefault(w => w.StartsWith(LiveLnkFacts.WarningPrefix + "1 shortcuts") && w.Contains("could not be opened inside the evidence folder"));
                    if (warning == null || !warning.Contains("LnkFiles/a.lnk") || warning.IndexOf(work, StringComparison.OrdinalIgnoreCase) >= 0)
                        return LogFailCheck(log, "LiveLnk_junction_warning", string.Join(" || ", c.LoadWarnings));
                }

                // A manifest that disappears after loading is not used and the build is incomplete.
                string root2 = Path.Combine(work, "case2");
                string lnkDir2 = Path.Combine(root2, ArtifactNames.LnkFilesFolder);
                Directory.CreateDirectory(lnkDir2);
                File.WriteAllBytes(Path.Combine(lnkDir2, "u_Recent_a.lnk"), lnk);
                string manifestPath = Path.Combine(root2, ArtifactNames.LnkFilesCsv);
                File.WriteAllText(manifestPath, LiveManifestHeader + "\r\n" + LiveManifestLine("u_Recent_a.lnk", "u", @"C:\Users\u\Recent\a.lnk",
                    "", "", "", lnk.Length.ToString()) + "\r\n", new UTF8Encoding(false));
                CaseData c2 = LiveLnkCase(root2, Path.Combine(work, "a2"));
                File.Delete(manifestPath);
                FactStore store2 = FactStore.BuildFromCase(c2);
                var facts2 = LiveLnkFactsOf(store2);
                string all2 = string.Join(" || ", c2.LoadWarnings);
                if (!store2.NormalizationIncomplete || facts2.Count != 1 || LiveLnkEntity(facts2[0], "User") != null ||
                    !c2.LoadWarnings.Any(w => w.StartsWith(LiveLnkFacts.ManifestWarningPrefix) && w.Contains("could not be opened inside the evidence folder")) ||
                    all2.IndexOf(work, StringComparison.OrdinalIgnoreCase) >= 0)
                    return LogFailCheck(log, "LiveLnk_manifest_open_refused", all2);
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
