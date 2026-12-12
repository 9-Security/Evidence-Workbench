#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
  public static class JournalSelfTests
    {
        private static List<JournalFileCatalog.JournalFileInfo> SelectPaths(IEnumerable<string> paths, List<string> warnings = null)
        {
            return JournalFileCatalog.Select(paths.Select(p => new JournalFileCatalog.JournalFileInfo {
                FullPath = p, SourcePath = p }).ToList(), warnings, true);
        }

        private static bool Journal_fair_selection()
        {
            string root = "case/var/log/journal/id/";
            var paths = Enumerable.Range(100000, 100).Select(i => root + "user-" + i + ".journal").ToList();
            paths.Add(root + "user-1001.journal");
            paths.Add(root + "system.journal");
            paths.AddRange(Enumerable.Range(1, 3).Select(i => root + "system@id-" + i.ToString("x16") + ".journal"));
            var warnings = new List<string>();
            var selected = SelectPaths(paths, warnings);
            if (selected.Count != 64 || paths.Skip(100).Any(p => !selected.Any(f => f.FullPath == p))) throw new Exception("subordinate UID flood");
            if (!warnings.Single().Contains("41 not read (System=0, Login=0, Other=41)") || !warnings[0].Contains("user-100059.journal")) throw new Exception("skip warning");
            if (selected[0].FullPath != root + "system.journal" || selected[1].FullPath != root + "user-1001.journal" || !selected[2].FullPath.Contains("system@") || !selected[4].FullPath.Contains("system@") || !selected[5].FullPath.Contains("user-100000")) throw new Exception("read rounds");
            paths = Enumerable.Range(1, 80).Select(i => root + "user-1001@id-" + i.ToString("x16") + ".journal").ToList();
            paths.Add(root + "user-1002.journal");
            paths.AddRange(Enumerable.Range(1, 3).Select(i => root + "system@id-" + i.ToString("x16") + ".journal"));
            selected = SelectPaths(paths);
            if (paths.Skip(80).Any(p => !selected.Any(f => f.FullPath == p))) throw new Exception("archive flood");
            foreach (var family in selected.GroupBy(f => JournalFileCatalog.Family(f.FullPath)))
            {
                ulong prior = ulong.MaxValue;
                foreach (var file in family)
                {
                    ulong time = JournalFileCatalog.GetArchivedNameRealtime(file.FullPath);
                    if (time > prior) throw new Exception("family newest first");
                    prior = time;
                }
            }
            foreach (int count in new[] { 40, 70 })
            {
                paths = Enumerable.Range(1, count).Select(i => root + "system@id-" + i.ToString("x16") + ".journal").ToList();
                selected = SelectPaths(paths);
                if (selected.Count != Math.Min(64, count) || selected.Last().FullPath != paths[Math.Max(0, count - 64)]) throw new Exception("quota transfer");
            }
            paths = Enumerable.Range(1, 40).Select(i => root + "system@id-" + i.ToString("x16") + ".journal").ToList();
            paths.AddRange(Enumerable.Range(1, 16).Select(i => root + "user-" + i + ".journal"));
            paths.Add("home/x/system.journal");
            paths.AddRange(Enumerable.Range(1, 70).Select(i => "home/x/user-" + i + ".journal"));
            warnings.Clear(); selected = SelectPaths(paths, warnings);
            if (selected.Count(f => f.FullPath.StartsWith("home/")) != 16 || !warnings[0].Contains("System=8, Login=0, Other=55")) throw new Exception("planted classification");
            // A copy of the journal path below a home directory is not the host's own journal.
            string uacRoot = "host/[root]/";
            paths = Enumerable.Range(1, 40).Select(i => uacRoot + "var/log/journal/id/system@id-" + i.ToString("x16") + ".journal").ToList();
            paths.AddRange(Enumerable.Range(1, 70).Select(i => uacRoot + "home/x/var/log/journal/a" + i.ToString("000") + "/system.journal"));
            selected = SelectPaths(paths);
            if (selected.Count(f => f.FullPath.Contains("/home/")) != 24 || !selected.Take(40).All(f => f.FullPath.Contains("[root]/var/"))) throw new Exception("planted journal directory");
            // Hosts at different depths, also below an ordinary folder named root, all count.
            paths = new List<string> { "hostA/[root]/var/log/journal/i/system.journal", "root/cases/hostB/[root]/var/log/journal/i/system.journal" };
            paths.AddRange(Enumerable.Range(1, 70).Select(i => "hostA/[root]/home/x/root/var/log/journal/i" + i + "/system.journal"));
            selected = SelectPaths(paths);
            if (!selected.Take(2).All(f => f.FullPath.Contains("host") && !f.FullPath.Contains("home"))) throw new Exception("several hosts");
            // The same without a root marker: only the shallowest journal location counts.
            paths = Enumerable.Range(1, 40).Select(i => "var/log/journal/id/system@id-" + i.ToString("x16") + ".journal").ToList();
            paths.AddRange(Enumerable.Range(1, 70).Select(i => "home/x/a" + i.ToString("000") + "/var/log/journal/i/system.journal"));
            paths.AddRange(Enumerable.Range(1, 70).Select(i => "home/x/[root]/var/log/journal/i" + i + "/system.journal"));
            selected = SelectPaths(paths);
            if (!selected.Take(40).All(f => f.FullPath.StartsWith("var/"))) throw new Exception("planted journal directory without marker");
            selected = JournalFileCatalog.Select(new[] { "home/a.journal", "__longpath__/x/system.journal" }.Select(p =>
                new JournalFileCatalog.JournalFileInfo { FullPath = p, SourcePath = p, OriginalPath = p }).ToList(), null, true);
            if (selected[0].FullPath == "__longpath__/x/system.journal") throw new Exception("unknown relocated file classified by name");
            paths = new List<string> { "system.journal", "user-1001.journal", "system@id-0001.journal", "remote-x.journal" };
            if (SelectPaths(paths).Count != paths.Count) throw new Exception("flat collection");
            paths = Enumerable.Range(0, 40).Select(i => "CASE\\RUN\\LOG\\JOURNAL\\ID\\system@id-" + (i + 1).ToString("x16") + ".journal").ToList();
            paths.AddRange(Enumerable.Range(65520, 17).Select(i => "CASE\\RUN\\LOG\\JOURNAL\\ID\\USER-" + i + ".journal"));
            paths.AddRange(Enumerable.Range(100000, 70).Select(i => root + "user-" + i + ".journal"));
            selected = SelectPaths(paths);
            if (!selected.Any(f => f.FullPath.Contains("USER-65535")) || !selected.Any(f => f.FullPath.Contains("USER-65536")) || selected.Count(f => f.FullPath.Contains("system@")) != 32) throw new Exception("UID boundary or mixed separator classification");
            paths = new List<string> { root + "remote-x@bad.journal", root + "remote-x@id-0001.journal", root + "remote-x.journal", root + "remote-x@id-0002.journal" };
            selected = SelectPaths(paths);
            if (selected[0].FullPath != paths[2] || selected[1].FullPath != paths[3] || selected[2].FullPath != paths[1] || selected[3].FullPath != paths[0]) throw new Exception("active/archive/unknown family order");
            warnings.Clear();
            JournalFileCatalog.ListSelected(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")), warnings, false);
            if (!warnings.Single().Contains("event catalog incomplete")) throw new Exception("enumeration warning");
            return true;
        }

        private static bool Journal_relocated_archives()
        {
            return CheckRelocatedArchives("") && CheckRelocatedArchives("./") && CheckAllRelocated();
        }

        // Every entry is relocated, so __longpath__ is the only folder: it must not be taken as a wrapper.
        private static bool CheckAllRelocated()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_all_" + Guid.NewGuid().ToString("N"));
            CaseData loaded = null;
            try
            {
                Directory.CreateDirectory(dir);
                string top = new string('h', 110) + "/" + new string('i', 110) + "/[root]/";
                string boots = "journalctl_--list-boots_--no-pager_--utc_--all.txt";
                string tar = Path.Combine(dir, "uac.tar.gz");
                var entry = MakeEntry(1, JournalUsec(2026, 1, 15, 0, 0, 0), "sshd", "1", "x");
                byte[] data = SyntheticJournalWriter.BuildRegular(new[] { entry }, entry.RealtimeUsec);
                using (var stream = File.Create(tar))
                using (var gzip = new System.IO.Compression.GZipStream(stream, System.IO.Compression.CompressionMode.Compress))
                {
                    IRCollectSelfTests.WriteTarFile(gzip, top + "var/log/journal/i/system.journal", data);
                    IRCollectSelfTests.WriteTarFile(gzip, top + "home/x/system.journal", data);
                    IRCollectSelfTests.WriteTarFile(gzip, top + boots, new byte[1]);
                    gzip.Write(new byte[1024], 0, 1024);
                }
                loaded = CaseManager.LoadCase(tar);
                var warnings = new List<string>();
                var selected = JournalFileCatalog.ListSelected(loaded.EvidencePath, warnings, true);
                if (warnings.Count != 0 || selected.Count != 2 || !selected[0].OriginalPath.EndsWith("/var/log/journal/i/system.journal"))
                    throw new Exception("all relocated: " + string.Join(" ", selected.Select(f => f.OriginalPath)) + string.Join(" | ", warnings));
                if (Directory.GetFiles(loaded.EvidencePath, boots, SearchOption.AllDirectories).Length != 1) throw new Exception("boot list name cut");

                // A name that still fits Windows after the move is kept whole.
                string target = Path.Combine(dir, "out");
                int wanted = 160 - ".partial-".Length - 32;
                if (target.Length < wanted) target += new string('x', wanted - target.Length);
                ArchiveIntake.ExtractSafely(tar, target);
                if (Directory.GetFiles(target, boots, SearchOption.AllDirectories).Length != 1) throw new Exception("boot list name cut in a long folder");
                return true;
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(dir);
            }
        }

        private static bool CheckRelocatedArchives(string entryPrefix)
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_long_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                string jd = "uac/[root]/var/log/journal/" + new string('a', 32) + "/";
                // Long enough that archived names pass the 240 character limit while active names do not.
                string target = Path.Combine(dir, "out");
                int activeLength = target.Length + ".partial-".Length + 32 + 1 + (jd + "user-100000.journal").Length;
                if (activeLength < 225) target += new string('x', 225 - activeLength);
                ulong rt = JournalUsec(2026, 1, 15, 0, 0, 0);
                var names = new List<string> { jd + "system.journal", jd + "user-1001.journal" };
                for (int i = 0; i < 70; i++) names.Add(jd + "user-" + (100000 + i) + ".journal");
                for (int i = 1; i <= 3; i++) names.Add(jd + "system@" + new string('b', 32) + "-" + i.ToString("x16") + "-" + i.ToString("x16") + ".journal");
                string planted = "uac/[root]/home/x/" + new string('p', 120) + "/system@" + new string('c', 32) + "-0000000000000009-0000000000000009.journal";
                names.Add(planted);
                // Legal on Linux: characters Windows forbids, and a path longer than System.IO.Path accepts.
                string hostile = "uac/[root]/dev/shm/" + new string('q', 120) + "/a|b\"c<\u0001.journal";
                string deep = "uac/[root]/dev/shm/" + string.Join("/", Enumerable.Repeat(new string('r', 90), 4).ToArray()) + "/. ./user-1.journal";
                string device = "uac/[root]/dev/shm/" + new string('s', 100) + "/" + string.Concat(Enumerable.Repeat("CON.", 50).ToArray()) + "journal";
                names.AddRange(new[] { hostile, deep, device });
                string tar = Path.Combine(dir, "uac.tar.gz");
                using (var stream = File.Create(tar))
                using (var gzip = new System.IO.Compression.GZipStream(stream, System.IO.Compression.CompressionMode.Compress))
                {
                    foreach (string name in names)
                    {
                        bool archived = name.Contains("system@");
                        // Head and continuation of one sudo command sit in an archive and in the active file.
                        var entry = name.EndsWith("/system.journal") ? MakeEntry(9, rt + 9, "sudo", "7", "alice : (command continued) /real") :
                            name.EndsWith("0000000000000003.journal") ? MakeEntry(8, rt + 8, "sudo", "7", "alice : PWD=/ ; USER=bob ; COMMAND=/crafted") :
                            MakeEntry(1, rt, "sshd", "1", "Failed password for " + (archived ? "archived" : "active") + " from 203.0.113.2 port 22 ssh2");
                        entry.Fields["_BOOT_ID"] = "boot";
                        byte[] data = SyntheticJournalWriter.BuildRegular(new[] { entry }, entry.RealtimeUsec);
                        IRCollectSelfTests.WriteTarFile(gzip, entryPrefix + name, data);
                    }
                    gzip.Write(new byte[1024], 0, 1024);
                }
                ArchiveIntake.ExtractSafely(tar, target);
                if (Directory.GetFiles(Path.Combine(target, ArchiveIntake.LongPathFolder), "*", SearchOption.AllDirectories).Length != 7) throw new Exception("fixture did not relocate the archives");
                var warnings = new List<string>();
                var selected = JournalFileCatalog.ListSelected(target, warnings, true);
                string order = string.Join(" ", selected.Take(5).Select(f => Path.GetFileName(f.OriginalPath)));
                if (!order.StartsWith("system.journal user-1001.journal system@") || selected.Take(5).Any(f => f.OriginalPath == planted) ||
                    !selected[2].OriginalPath.EndsWith("3.journal") || !selected[4].OriginalPath.EndsWith("1.journal")) throw new Exception("relocated order: " + order);
                if (!warnings.Single().Contains("System=0, Login=0")) throw new Exception("relocated counts");
                var rows = UacJournalAuthDeriver.SelectAuthRowsFromJournals(target, 1000, warnings);
                if (!rows.Any(r => r.CommandLine == "/crafted" && r.Origin == "unverified" && r.Details.Contains("continuation=/real"))) throw new Exception("relocated continuation");

                if (warnings.Any(w => w.Contains("original path unknown"))) throw new Exception("hostile names not mapped");
                if (Directory.GetFiles(target, "*", SearchOption.AllDirectories).Any(f => f.Length > 240 + 41)) throw new Exception("cut name too long");

                // Another extractor leaves no index and keeps the names: the hash alone proves the directory.
                string index = Path.Combine(target, ArtifactNames.UacArchiveEntriesCsv), other = Path.Combine(dir, "o");
                foreach (string name in names.Where(n => n.StartsWith(jd) || n == planted))
                {
                    string file = name.Contains("system@") ? ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(name) + "/" + Path.GetFileName(name) : name;
                    file = Path.Combine(other, file.Replace('/', Path.DirectorySeparatorChar));
                    Directory.CreateDirectory(Path.GetDirectoryName(file));
                    File.WriteAllBytes(file, new byte[0]);
                }
                warnings.Clear();
                string otherOrder = string.Join(" ", JournalFileCatalog.ListSelected(other, warnings, true).Take(5).Select(f => Path.GetFileName(f.OriginalPath)));
                if (otherOrder != order || !warnings.Any(w => w.Contains("original path unknown for 1 "))) throw new Exception("no index: " + otherOrder + string.Join(" | ", warnings));

                // A row whose path does not match the folder hash is not accepted.
                File.WriteAllText(index, File.ReadAllText(index).Replace(planted, jd + "system@x-1-00000000000000ff.journal"));
                warnings.Clear();
                selected = JournalFileCatalog.ListSelected(target, warnings, true);
                if (selected.Take(5).Any(f => f.OriginalPath.Contains("@x-1-")) || !warnings.Any(w => w.Contains("original path unknown for 1 "))) throw new Exception("forged index row");
                return true;
            }
            finally { TryDeleteDir(dir); }
        }

        private static bool Journal_fair_selection_derivers()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_fair_" + Guid.NewGuid().ToString("N"));
            try
            {
                string jd = Path.Combine(dir, "var", "log", "journal", "id");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2026, 1, 15, 0, 0, 0);
                var entry = MakeEntry(1, rt, "sshd", "1", "Failed password for oldest from 203.0.113.2 port 22 ssh2");
                byte[] data = SyntheticJournalWriter.BuildRegular(new[] { entry }, rt);
                for (int i = 100000; i < 100100; i++) File.WriteAllBytes(Path.Combine(jd, "user-" + i + ".journal"), data);
                File.WriteAllBytes(Path.Combine(jd, "system.journal"), data);
                for (int i = 1; i <= 3; i++) File.WriteAllBytes(Path.Combine(jd, "system@id-" + i.ToString("x16") + ".journal"), data);
                entry = MakeEntry(2, rt + 1, "sshd", "2", "Failed password for loginuser from 203.0.113.3 port 22 ssh2");
                File.WriteAllBytes(Path.Combine(jd, "user-1001.journal"), SyntheticJournalWriter.BuildRegular(new[] { entry }, rt + 1));
                var warnings = new List<string>();
                var rows = UacJournalAuthDeriver.SelectAuthRowsFromJournals(dir, 1000, warnings);
                if (!rows.Any(r => r.JournalPath.Contains("system@id-0000000000000001")) || !rows.Any(r => r.TargetUser == "loginuser" && r.JournalPath.Contains("user-1001.journal"))) throw new Exception("auth lost selected rows");
                UacJournalEventDeriver.DeriveInto(dir, dir, warnings);
                string csv = File.ReadAllText(Path.Combine(dir, ArtifactNames.UacJournalEventsCsv));
                if (!csv.Contains("system@id-0000000000000001") || !csv.Contains("loginuser")) throw new Exception("events lost selected rows");
                if (warnings.Count(w => w.Contains("41 not read (System=0, Login=0, Other=41)")) != 2) throw new Exception("deriver warnings");
                return true;
            }
            finally { TryDeleteDir(dir); }
        }

        public static int RunAll(StringBuilder sb)
        {
            int failed = 0;
            failed += RunOne("Journal_fair_selection", Journal_fair_selection, sb) ? 0 : 1;
            failed += RunOne("Journal_relocated_archives", Journal_relocated_archives, sb) ? 0 : 1;
            failed += RunOne("Journal_fair_selection_derivers", Journal_fair_selection_derivers, sb) ? 0 : 1;
            failed += RunOne("Sudo_round4_streaming", Sudo_round4_streaming, sb) ? 0 : 1;
            failed += RunOne("Sudo_round3_gzip", Sudo_round3_gzip, sb) ? 0 : 1;
            failed += RunOne("Sudo_round3_flood", Sudo_round3_flood, sb) ? 0 : 1;
            failed += RunOne("Sudo_round3_coverage", Sudo_round3_coverage, sb) ? 0 : 1;
            failed += RunOne("Sudo_round3_budget", Sudo_round3_budget, sb) ? 0 : 1;
            failed += RunOne("Sudo_round2_order", Sudo_round2_order, sb) ? 0 : 1;
            failed += RunOne("Sudo_round2_text", Sudo_round2_text, sb) ? 0 : 1;
            failed += RunOne("Sudo_round2_journal", Sudo_round2_journal, sb) ? 0 : 1;
            failed += RunOne("Sudo_round5_sequence_coverage", Sudo_round5_sequence_coverage, sb) ? 0 : 1;
            failed += RunOne("Sudo_round2_reserve", Sudo_round2_reserve, sb) ? 0 : 1;
            failed += RunOne("Journal_cache_fill_dos_bounded", Journal_cache_fill_dos_bounded, sb) ? 0 : 1;
            failed += RunOne("Journal_work_budget_wall_clock_expires", Journal_work_budget_wall_clock_expires, sb) ? 0 : 1;
            failed += RunOne("Journal_overlapping_or_repeated_slots_bounded", Journal_overlapping_or_repeated_slots_bounded, sb) ? 0 : 1;
            failed += RunOne("Journal_discovery_keeps_newest_entries", Journal_discovery_keeps_newest_entries, sb) ? 0 : 1;
            failed += RunOne("Journal_cross_file_newest_two_events", Journal_cross_file_newest_two_events, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_junk_sshd_preserves_real_row", Journal_auth_junk_sshd_preserves_real_row, sb) ? 0 : 1;
            failed += RunOne("Journal_event_rejects_garbage_priority", Journal_event_rejects_garbage_priority, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_keeps_close_duplicate_failed_logins", Journal_auth_keeps_close_duplicate_failed_logins, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_journal_rows_always_labeled", Journal_auth_journal_rows_always_labeled, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_message_injection_not_ssh", Journal_auth_sudo_message_injection_not_ssh, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_forged_origin_stays_unverified", Journal_auth_forged_origin_stays_unverified, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sshd_uid1000_trusted_exe_unverified", Journal_auth_sshd_uid1000_trusted_exe_unverified, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_text_row_medium_confidence", Journal_auth_text_row_medium_confidence, sb) ? 0 : 1;
            failed += RunOne("Journal_per_file_budget_keeps_genuine_system", Journal_per_file_budget_keeps_genuine_system, sb) ? 0 : 1;
            failed += RunOne("Journal_linear_discovery_broken_chain_newest", Journal_linear_discovery_broken_chain_newest, sb) ? 0 : 1;
            failed += RunOne("Journal_real_validation_auth_and_events", Journal_real_validation_auth_and_events, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_origin_verification_matrix", Journal_auth_origin_verification_matrix, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_implausible_time_low_confidence", Journal_auth_implausible_time_low_confidence, sb) ? 0 : 1;
            failed += RunOne("Journal_shared_message_cache_across_entries", Journal_shared_message_cache_across_entries, sb) ? 0 : 1;
            failed += RunOne("Journal_decoding_nul_and_clipped_multibyte", Journal_decoding_nul_and_clipped_multibyte, sb) ? 0 : 1;
            failed += RunOne("Journal_event_details_escape_forged_source_field", Journal_event_details_escape_forged_source_field, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_ssh_forged_username_remote_ip", Journal_auth_ssh_forged_username_remote_ip, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_details_sudo_separator_escape", Journal_auth_details_sudo_separator_escape, sb) ? 0 : 1;
            failed += RunOne("Journal_discovery_tie_highest_offsets", Journal_discovery_tie_highest_offsets, sb) ? 0 : 1;
            failed += RunOne("Journal_selector_200k_under_2_seconds", Journal_selector_200k_under_2_seconds, sb) ? 0 : 1;
            failed += RunOne("Journal_utf8_16383_ez_clipped_no_replacement", Journal_utf8_16383_ez_clipped_no_replacement, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_ssh_redos_journal_under_1s", Journal_auth_ssh_redos_journal_under_1s, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_ssh_redos_text_under_1s", Journal_auth_ssh_redos_text_under_1s, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_ssh_cert_key_id_ambiguous_remote", Journal_auth_ssh_cert_key_id_ambiguous_remote, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_ssh_tab_user_suspicious", Journal_auth_ssh_tab_user_suspicious, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_skips_clipped_message", Journal_auth_skips_clipped_message, sb) ? 0 : 1;
            failed += RunOne("Journal_discovery_bounded_offset_retention", Journal_discovery_bounded_offset_retention, sb) ? 0 : 1;
            failed += RunOne("Journal_discovery_limit_truncated_partial", Journal_discovery_limit_truncated_partial, sb) ? 0 : 1;
            failed += RunOne("Journal_global_budget_skips_remaining_files", Journal_global_budget_skips_remaining_files, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_ssh_tab_user_suspicious_ingest", Journal_auth_ssh_tab_user_suspicious_ingest, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_ssh_invalid_user_bob_suspicious", Journal_auth_ssh_invalid_user_bob_suspicious, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_text_foo_program_not_ssh", Journal_auth_text_foo_program_not_ssh, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_redos_text_2k_under_2s", Journal_auth_sudo_redos_text_2k_under_2s, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_redos_journal_2k_under_2s", Journal_auth_sudo_redos_journal_2k_under_2s, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_refused_is_not_command", Journal_auth_sudo_refused_is_not_command, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_without_tty", Journal_auth_sudo_without_tty, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_without_tty_ambiguous", Journal_auth_sudo_without_tty_ambiguous, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sub_budget_keeps_events", Journal_auth_sub_budget_keeps_events, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_body_parser_security", Journal_auth_sudo_body_parser_security, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_text_sudo_requires_program", Journal_auth_text_sudo_requires_program, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_text_pam_sessions", Journal_auth_text_pam_sessions, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_lane_per_file_budget_keeps_events", Journal_auth_lane_per_file_budget_keeps_events, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_text_budget_aggregate_warning", Journal_auth_text_budget_aggregate_warning, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_ssh_suspicious_raw_user_target_empty", Journal_auth_ssh_suspicious_raw_user_target_empty, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_wall_clock_expires_keeps_events", Journal_auth_wall_clock_expires_keeps_events, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_per_file_exhaustion_second_file_auth", Journal_auth_per_file_exhaustion_second_file_auth, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_pam_close_without_actor", Journal_auth_pam_close_without_actor, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_fields_ambiguous_unverified", Journal_auth_sudo_fields_ambiguous_unverified, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_command_verbatim_trailing_space", Journal_auth_sudo_command_verbatim_trailing_space, sb) ? 0 : 1;
            failed += RunOne("Journal_decoding_nul_tab_keeps_field", Journal_decoding_nul_tab_keeps_field, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_malformed_field_region_emits_row", Journal_auth_sudo_malformed_field_region_emits_row, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_pam_dedup_distinct_evidence", Journal_auth_pam_dedup_distinct_evidence, sb) ? 0 : 1;
            failed += RunOne("Journal_work_budget_global_deadline_bounds_lanes", Journal_work_budget_global_deadline_bounds_lanes, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_duplicate_tty_field_ambiguous", Journal_auth_sudo_duplicate_tty_field_ambiguous, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_text_sudo_ambiguous_low_confidence", Journal_auth_text_sudo_ambiguous_low_confidence, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_trailing_space_authlog_ingest", Journal_auth_sudo_trailing_space_authlog_ingest, sb) ? 0 : 1;
            failed += RunOne("Journal_decoding_invalid_utf8_ff_tab_binary", Journal_decoding_invalid_utf8_ff_tab_binary, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_invalid_utf8_unverified", Journal_auth_sudo_invalid_utf8_unverified, sb) ? 0 : 1;
            failed += RunOne("Journal_invalid_utf8_shared_message_end_to_end", Journal_invalid_utf8_shared_message_end_to_end, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_sudo_split_long_pwd_truncated_row", Journal_auth_sudo_split_long_pwd_truncated_row, sb) ? 0 : 1;
            failed += RunOne("Journal_auth_cap_keeps_verified_over_forged_flood", Journal_auth_cap_keeps_verified_over_forged_flood, sb) ? 0 : 1;
            return failed;
        }

        private static bool RunOne(string name, Func<bool> test, StringBuilder sb)
        {
            try
            {
                if (test())
                {
                    sb.AppendLine("PASS: " + name);
                    return true;
                }
                sb.AppendLine("FAIL: " + name + " (returned false)");
                return false;
            }
            catch (Exception ex)
            {
                sb.AppendLine("FAIL: " + name + " — " + ex.Message);
                return false;
            }
        }

        private static bool Journal_cache_fill_dos_bounded()
        {
            string path = Path.Combine(Path.GetTempPath(), "jn_dos_" + Guid.NewGuid().ToString("N") + ".journal");
            ulong tail = JournalUsec(2026, 6, 1, 0, 0, 0);
            try
            {
                File.WriteAllBytes(path, SyntheticJournalWriter.BuildCompactCacheFillDos(257, 1024, 1, tail));
                JournalWorkBudget.SetCurrent(null);
                JournalWorkBudget.TestUnitLimitOverride = 8000;
                var budget = new JournalWorkBudget();
                JournalWorkBudget.SetCurrent(budget);
                var sw = Stopwatch.StartNew();
                JournalReadResult read = UacJournalReader.Read(path, null, 50);
                sw.Stop();
                var warnings = new List<string>();
                budget.EmitPendingWarnings(warnings);
                if (sw.ElapsedMilliseconds >= 10000)
                    throw new InvalidOperationException("dos read too slow ms=" + sw.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture));
                if (!read.Truncated && !budget.Exhausted)
                    throw new InvalidOperationException("expected truncation");
                if (!warnings.Any(w => w.IndexOf("budget", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    w.IndexOf("truncat", StringComparison.OrdinalIgnoreCase) >= 0))
                    throw new InvalidOperationException("truncation warning missing");
                return true;
            }
            finally
            {
                JournalWorkBudget.TestUnitLimitOverride = null;
                JournalWorkBudget.SetCurrent(null);
                TryDeleteFile(path);
            }
        }

        private static bool Journal_work_budget_wall_clock_expires()
        {
            string path = Path.Combine(Path.GetTempPath(), "jn_wc_" + Guid.NewGuid().ToString("N") + ".journal");
            try
            {
                var one = new List<SyntheticJournalWriter.EntrySpec>
                {
                    MakeEntry(1, JournalUsec(2026, 6, 1, 0, 0, 0), "cron", "1", "tick")
                };
                File.WriteAllBytes(path, SyntheticJournalWriter.BuildRegular(one, one[0].RealtimeUsec));
                JournalWorkBudget.TestWallClockSecondsOverride = 0;
                JournalWorkBudget.SetCurrent(null);
                var budget = new JournalWorkBudget();
                budget.StartWallClockIfNeeded();
                JournalWorkBudget.SetCurrent(budget);
                JournalReadResult read = UacJournalReader.Read(path, null, 5);
                var warnings = new List<string>();
                budget.EmitPendingWarnings(warnings);
                if (!warnings.Any(w => w.IndexOf("budget", StringComparison.OrdinalIgnoreCase) >= 0))
                    throw new InvalidOperationException("wall-clock warning missing");
                return read != null;
            }
            finally
            {
                JournalWorkBudget.TestWallClockSecondsOverride = null;
                JournalWorkBudget.SetCurrent(null);
                TryDeleteFile(path);
            }
        }

        private static bool Journal_overlapping_or_repeated_slots_bounded()
        {
            string p1 = Path.Combine(Path.GetTempPath(), "jn_slots_" + Guid.NewGuid().ToString("N") + ".journal");
            string p2 = Path.Combine(Path.GetTempPath(), "jn_ov_" + Guid.NewGuid().ToString("N") + ".journal");
            ulong tail = JournalUsec(2026, 6, 2, 0, 0, 0);
            try
            {
                File.WriteAllBytes(p1, SyntheticJournalWriter.BuildRepeatedInvalidSlotArray(24000, tail));
                File.WriteAllBytes(p2, SyntheticJournalWriter.BuildOverlappingEntryArrayChain(tail));
                JournalWorkBudget.TestUnitLimitOverride = 3000;
                JournalWorkBudget.SetCurrent(null);
                var budget = new JournalWorkBudget();
                JournalWorkBudget.SetCurrent(budget);
                var sw = Stopwatch.StartNew();
                JournalReadResult r1 = UacJournalReader.Read(p1, null, 5);
                JournalWorkBudget.TestUnitLimitOverride = 3000;
                JournalWorkBudget.SetCurrent(null);
                budget = new JournalWorkBudget();
                JournalWorkBudget.SetCurrent(budget);
                JournalReadResult r2 = UacJournalReader.Read(p2, null, 5);
                sw.Stop();
                if (sw.ElapsedMilliseconds >= 10000)
                    throw new InvalidOperationException("overlap read hung ms=" + sw.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture));
                if (!budget.Exhausted && !r1.Truncated && !r2.Truncated)
                    throw new InvalidOperationException("expected bounded truncation");
                return true;
            }
            finally
            {
                JournalWorkBudget.TestUnitLimitOverride = null;
                JournalWorkBudget.SetCurrent(null);
                TryDeleteFile(p1);
                TryDeleteFile(p2);
            }
        }

        private static bool Journal_discovery_keeps_newest_entries()
        {
            string path = Path.Combine(Path.GetTempPath(), "jn_disc_" + Guid.NewGuid().ToString("N") + ".journal");
            UacJournalReader.TestMaxEntriesPerFileOverride = 3;
            try
            {
                var specs = new List<SyntheticJournalWriter.EntrySpec>();
                for (int i = 0; i < 10; i++)
                    specs.Add(MakeEntry((ulong)(i + 1), JournalUsec(2026, 7, 1, 0, 0, i), "cron", "1", "e" + i.ToString(CultureInfo.InvariantCulture)));
                File.WriteAllBytes(path, SyntheticJournalWriter.BuildRegular(specs, specs[9].RealtimeUsec));
                JournalReadResult read = UacJournalReader.Read(path, null, 20);
                if (read.Entries.Count != 3)
                    throw new InvalidOperationException("entries=" + read.Entries.Count.ToString(CultureInfo.InvariantCulture));
                if (!read.Truncated)
                    throw new InvalidOperationException("expected Truncated=true on entry cap");
                ulong minKept = ulong.MaxValue;
                ulong maxDropped = 0;
                foreach (JournalParsedEntry e in read.Entries)
                {
                    if (e.RealtimeUsec < minKept)
                        minKept = e.RealtimeUsec;
                }
                for (int i = 0; i < 7; i++)
                {
                    ulong rt = JournalUsec(2026, 7, 1, 0, 0, i);
                    if (rt > maxDropped)
                        maxDropped = rt;
                }
                if (minKept <= maxDropped)
                    throw new InvalidOperationException("kept entry older than dropped max");
                return true;
            }
            finally
            {
                UacJournalReader.TestMaxEntriesPerFileOverride = null;
                TryDeleteFile(path);
            }
        }

        private static bool Journal_cross_file_newest_two_events()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_xf_" + Guid.NewGuid().ToString("N"));
            UacJournalEventDeriver.TestMaxJournalEventRowsOverride = 2;
            try
            {
                WriteUacLog(dir);
                string jdA = Path.Combine(dir, "[root]", "var", "log", "journal", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
                string jdB = Path.Combine(dir, "[root]", "var", "log", "journal", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
                Directory.CreateDirectory(jdA);
                Directory.CreateDirectory(jdB);
                ulong t0 = JournalUsec(2026, 8, 1, 12, 0, 0);
                ulong t1 = JournalUsec(2026, 8, 1, 12, 0, 10);
                ulong t2 = JournalUsec(2026, 8, 1, 12, 0, 5);
                ulong t3 = JournalUsec(2026, 8, 1, 12, 0, 1);
                File.WriteAllBytes(Path.Combine(jdA, "system@0001.journal"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec>
                    {
                        MakeEntry(1, t1, "sshd", "1", "Accepted password for u1 from 203.0.113.1 port 22 ssh2"),
                        MakeEntry(2, t3, "sshd", "1", "Accepted password for u2 from 203.0.113.2 port 22 ssh2")
                    }, t1));
                File.WriteAllBytes(Path.Combine(jdB, "system@0002.journal"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec>
                    {
                        MakeEntry(1, t2, "sshd", "1", "Accepted password for u3 from 203.0.113.3 port 22 ssh2"),
                        MakeEntry(2, t0, "sshd", "1", "Accepted password for u4 from 203.0.113.4 port 22 ssh2")
                    }, t2));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                string eventsCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacJournalEventsCsv);
                if (CountCsvDataRows(eventsCsv) != 2)
                    throw new InvalidOperationException("row count");
                string text = File.ReadAllText(eventsCsv);
                string timeNewest = new DateTime(2026, 8, 1, 12, 0, 10, DateTimeKind.Utc).ToString("o", CultureInfo.InvariantCulture);
                string timeSecond = new DateTime(2026, 8, 1, 12, 0, 5, DateTimeKind.Utc).ToString("o", CultureInfo.InvariantCulture);
                string timeOld = new DateTime(2026, 8, 1, 12, 0, 0, DateTimeKind.Utc).ToString("o", CultureInfo.InvariantCulture);
                if (text.IndexOf(timeNewest, StringComparison.Ordinal) < 0 || text.IndexOf(timeSecond, StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("newest pair missing: " + text);
                if (text.IndexOf(timeOld, StringComparison.Ordinal) >= 0)
                    throw new InvalidOperationException("oldest row should be dropped");
                return true;
            }
            finally
            {
                UacJournalEventDeriver.TestMaxJournalEventRowsOverride = null;
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_junk_sshd_preserves_real_row()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_junk_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "cccccccccccccccccccccccccccccccc");
                Directory.CreateDirectory(jd);
                ulong realTime = JournalUsec(2026, 9, 1, 10, 0, 0);
                var specs = new List<SyntheticJournalWriter.EntrySpec>();
                specs.Add(MakeEntry(1, realTime, "sshd", "1", "Failed password for root from 203.0.113.9 port 22 ssh2"));
                ulong junkBase = JournalUsec(2026, 9, 1, 11, 0, 0);
                for (int i = 0; i < 50000; i++)
                    specs.Add(MakeEntry((ulong)(i + 2), junkBase + (ulong)i, "sshd", "22", "unparsable junk noise " + i.ToString(CultureInfo.InvariantCulture)));
                File.WriteAllBytes(Path.Combine(jd, "system.journal"), SyntheticJournalWriter.BuildRegular(specs, specs[specs.Count - 1].RealtimeUsec));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                string authCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacAuthEventsCsv);
                string text = File.ReadAllText(authCsv);
                if (text.IndexOf("203.0.113.9", StringComparison.Ordinal) < 0 || text.IndexOf("SshLoginFailed", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("real auth row missing: " + text);
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_event_rejects_garbage_priority()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_pri_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "dddddddddddddddddddddddddddddddd");
                Directory.CreateDirectory(jd);
                var entry = MakeEntry(1, JournalUsec(2026, 10, 1, 0, 0, 0), "not-on-allowlist", "1", "hello");
                entry.Fields["PRIORITY"] = "garbage";
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec> { entry }, entry.RealtimeUsec));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                string eventsCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacJournalEventsCsv);
                if (File.Exists(eventsCsv) && CountCsvDataRows(eventsCsv) > 0)
                    throw new InvalidOperationException("unexpected journal event row");
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_keeps_close_duplicate_failed_logins()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_dup_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
                Directory.CreateDirectory(jd);
                ulong t0 = JournalUsec(2026, 11, 1, 0, 0, 0);
                ulong t1 = t0 + 800000UL;
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec>
                    {
                        MakeEntry(1, t0, "sshd", "1", "Failed password for root from 203.0.113.9 port 22 ssh2"),
                        MakeEntry(2, t1, "sshd", "1", "Failed password for root from 203.0.113.9 port 22 ssh2")
                    }, t1));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                string authCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacAuthEventsCsv);
                if (CountCsvDataRows(authCsv) != 2)
                    throw new InvalidOperationException("expected 2 auth rows");
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_journal_rows_always_labeled()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_sup_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                Directory.CreateDirectory(Path.Combine(dir, "[root]", "var", "log"));
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-12-01 10:00:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-12-01 10:00:00 +0000 INF Hostname: JN-TEST\r\n",
                    new UTF8Encoding(false));
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "ffffffffffffffffffffffffffffffff");
                Directory.CreateDirectory(jd);
                ulong jt = JournalUsec(2026, 12, 1, 10, 0, 0);
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec>
                    {
                        MakeEntry(1, jt, "sshd", "1", "Failed password for root from 203.0.113.9 port 22 ssh2")
                    }, jt));
                File.WriteAllText(Path.Combine(dir, "[root]", "var", "log", "auth.log.1"),
                    "Dec  1 04:00:00 host unrelated one-line note\r\n",
                    new UTF8Encoding(false));
                string plantedOut = Path.Combine(Path.GetTempPath(), "jn_sup_out_a_" + Guid.NewGuid().ToString("N"));
                UacArtifactCsvDeriver.DeriveInto(dir, plantedOut, new List<string>());
                string authPlantedPath = Path.Combine(plantedOut, ArtifactNames.UacAuthEventsCsv);
                if (!File.Exists(authPlantedPath))
                    throw new InvalidOperationException("planted derive missing auth csv");
                string authPlanted = File.ReadAllText(authPlantedPath);
                if (!AuthCsvHasJournalOriginLabel(authPlantedPath, authPlanted))
                    throw new InvalidOperationException("journal auth row missing Origin label: " +
                        authPlanted.Substring(0, Math.Min(600, authPlanted.Length)));

                string bothDir = Path.Combine(Path.GetTempPath(), "jn_sup_d_" + Guid.NewGuid().ToString("N"));
                CopyDirectory(dir, bothDir);
                File.WriteAllText(Path.Combine(bothDir, "[root]", "var", "log", "auth.log"),
                    "Dec  1 10:00:00 host sshd[9]: Failed password for root from 203.0.113.9 port 22 ssh2\r\n",
                    new UTF8Encoding(false));
                string bothOut = Path.Combine(Path.GetTempPath(), "jn_sup_out_b_" + Guid.NewGuid().ToString("N"));
                UacArtifactCsvDeriver.DeriveInto(bothDir, bothOut, new List<string>());
                string authBothPath = Path.Combine(bothOut, ArtifactNames.UacAuthEventsCsv);
                string authBoth = File.ReadAllText(authBothPath);
                if (CountCsvDataRows(authBothPath) != 2)
                    throw new InvalidOperationException("expected text and journal duplicate rows");
                if (authBoth.IndexOf("203.0.113.9", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("text auth row missing");
                if (!AuthCsvHasJournalOriginLabel(authBothPath, authBoth))
                    throw new InvalidOperationException("journal row missing");

                string corruptDir = Path.Combine(Path.GetTempPath(), "jn_sup_gz_" + Guid.NewGuid().ToString("N"));
                CopyDirectory(dir, corruptDir);
                string gzPath = Path.Combine(corruptDir, "[root]", "var", "log", "auth.log.2.gz");
                File.WriteAllText(gzPath, "plaintext that is not gzip\r\n", new UTF8Encoding(false));
                var deriveWarnings = new List<string>();
                string deriveOut = Path.Combine(Path.GetTempPath(), "jn_sup_out_" + Guid.NewGuid().ToString("N"));
                UacArtifactCsvDeriver.DeriveInto(corruptDir, deriveOut, deriveWarnings);
                string authCorruptPath = Path.Combine(deriveOut, ArtifactNames.UacAuthEventsCsv);
                if (!File.Exists(authCorruptPath))
                    throw new InvalidOperationException("corrupt gz derive produced no auth csv");
                string authCorrupt = File.ReadAllText(authCorruptPath);
                if (!AuthCsvHasJournalOriginLabel(authCorruptPath, authCorrupt))
                    throw new InvalidOperationException("corrupt gz dropped journal rows");
                if (!deriveWarnings.Any(w => w.IndexOf("auth log file skipped", StringComparison.OrdinalIgnoreCase) >= 0))
                    throw new InvalidOperationException("corrupt gz warning missing: " + string.Join(" | ", deriveWarnings.ToArray()));
                TryDeleteDir(deriveOut);
                TryDeleteDir(bothDir);
                TryDeleteDir(corruptDir);
                TryDeleteDir(plantedOut);
                TryDeleteDir(bothOut);
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_origin_verification_matrix()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_org_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "12121212121212121212121212121212");
                Directory.CreateDirectory(jd);
                File.WriteAllBytes(Path.Combine(jd, "system.journal"), SyntheticJournalWriter.BuildOriginScenarioFixture());
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                FactStore store = FactStore.BuildFromCase(c);
                Fact a = FindJournalAuthFact(store, "logger");
                Fact b = FindJournalAuthFact(store, "/usr/sbin/sshd");
                Fact cRow = store.Facts.FirstOrDefault(f =>
                    f.Source == UacAuthEventNormalizer.SourceName &&
                    string.Equals(f.Action, "SudoCommand", StringComparison.Ordinal) &&
                    f.Details != null &&
                    f.Details.IndexOf("exe=/usr/bin/sudo", StringComparison.OrdinalIgnoreCase) >= 0);
                Fact d = FindJournalAuthFact(store, "/home/u/sudo");
                Fact e = FindVerifiedSshdWithoutExeFact(store);
                if (a == null || a.Details.IndexOf("origin=unverified", StringComparison.OrdinalIgnoreCase) < 0 ||
                    a.TimeConfidence != FactTimeMetadata.LowConfidence)
                    throw new InvalidOperationException("case a");
                if (b == null || b.Details.IndexOf("origin=verified", StringComparison.OrdinalIgnoreCase) < 0 ||
                    b.TimeConfidence != FactTimeMetadata.MediumConfidence)
                    throw new InvalidOperationException("case b");
                if (cRow == null || cRow.Details.IndexOf("origin=verified", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("case c");
                if (d == null || d.Details.IndexOf("origin=unverified", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("case d");
                if (e == null || e.Details.IndexOf("origin=verified", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("case e");
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static Fact FindJournalAuthFact(FactStore store, string needle)
        {
            foreach (Fact f in store.Facts)
            {
                if (f.Source != UacAuthEventNormalizer.SourceName)
                    continue;
                if (f.Details == null || f.Details.IndexOf("journal_source=journal", StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                if (f.Details.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0)
                    return f;
            }
            return null;
        }

        private static Fact FindVerifiedSshdWithoutExeFact(FactStore store)
        {
            foreach (Fact f in store.Facts)
            {
                if (f.Source != UacAuthEventNormalizer.SourceName)
                    continue;
                if (f.Details == null || f.Details.IndexOf("journal_source=journal", StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                if (f.Details.IndexOf("origin=verified", StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                if (f.Details.IndexOf("comm=sshd", StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                if (f.Details.IndexOf("uid=0", StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                if (f.Details.IndexOf("| exe=/", StringComparison.OrdinalIgnoreCase) >= 0)
                    continue;
                if (f.Details.IndexOf("/home/", StringComparison.OrdinalIgnoreCase) >= 0)
                    continue;
                return f;
            }
            return null;
        }

        private static bool Journal_auth_implausible_time_low_confidence()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_2099_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "13131313131313131313131313131313");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2099, 1, 1, 0, 0, 0);
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec>
                    {
                        MakeEntry(1, rt, "sshd", "1", "Failed password for root from 203.0.113.9 port 22 ssh2")
                    }, rt));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                string authCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacAuthEventsCsv);
                string text = File.ReadAllText(authCsv);
                if (text.IndexOf("epoch-utc-implausible", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("implausible status missing");
                FactStore store = FactStore.BuildFromCase(c);
                Fact fact = store.Facts.FirstOrDefault(x => x.Source == UacAuthEventNormalizer.SourceName &&
                    x.Details.IndexOf("journal_source=journal", StringComparison.OrdinalIgnoreCase) >= 0);
                if (fact == null || fact.TimeConfidence != FactTimeMetadata.LowConfidence)
                    throw new InvalidOperationException("low confidence missing");
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_shared_message_cache_across_entries()
        {
            string path = Path.Combine(Path.GetTempPath(), "jn_msgcache_" + Guid.NewGuid().ToString("N") + ".journal");
            try
            {
                ulong newer = JournalUsec(2026, 5, 1, 10, 1, 0);
                ulong older = JournalUsec(2026, 5, 1, 10, 0, 0);
                File.WriteAllBytes(path, SyntheticJournalWriter.BuildCrossEntrySharedMessage(newer, older));
                JournalReadResult read = UacJournalReader.Read(path, null, 10);
                JournalParsedEntry y = read.Entries.FirstOrDefault(e => e.Seqnum == 1);
                JournalParsedEntry x = read.Entries.FirstOrDefault(e => e.Seqnum == 2);
                if (x == null || y == null)
                    throw new InvalidOperationException("entries missing");
                string msgX;
                string msgY;
                if (!x.Fields.TryGetValue("MESSAGE", out msgX) || msgX != "A")
                    throw new InvalidOperationException("X message=" + (msgX ?? ""));
                if (!y.Fields.TryGetValue("MESSAGE", out msgY) || msgY != "B")
                    throw new InvalidOperationException("Y message=" + (msgY ?? ""));
                return true;
            }
            finally
            {
                TryDeleteFile(path);
            }
        }

        private static bool Journal_decoding_nul_and_clipped_multibyte()
        {
            string nulPath = Path.Combine(Path.GetTempPath(), "jn_nul2_" + Guid.NewGuid().ToString("N") + ".journal");
            string clipPath = Path.Combine(Path.GetTempPath(), "jn_clip_" + Guid.NewGuid().ToString("N") + ".journal");
            UacJournalReader.TestMaxValueCharsOverride = null;
            try
            {
                byte[] nulValue = Encoding.UTF8.GetBytes("hello\0world");
                File.WriteAllBytes(nulPath, SyntheticJournalWriter.BuildEntryWithNulInField("MESSAGE", nulValue));
                JournalReadResult nul = UacJournalReader.Read(nulPath, null, 1);
                if (nul.Entries.Count != 1 || !nul.Entries[0].Fields.ContainsKey("MESSAGE"))
                    throw new InvalidOperationException("nul message missing");
                string nulMessage;
                nul.Entries[0].Fields.TryGetValue("MESSAGE", out nulMessage);
                if (nulMessage == null || nulMessage.IndexOf('\uFFFD') < 0)
                    throw new InvalidOperationException("nul message not sanitized: " + (nulMessage ?? ""));

                File.WriteAllBytes(clipPath, SyntheticJournalWriter.BuildClippedLongUtf8AccentSuffix());
                JournalReadResult clip = UacJournalReader.Read(clipPath, null, 1);
                if (clip.ClippedFieldCount < 1)
                    throw new InvalidOperationException("clipped count");
                if (clip.Entries.Count != 1 || !clip.Entries[0].Fields.ContainsKey("MESSAGE"))
                    throw new InvalidOperationException("clipped message missing");
                string accentMsg;
                clip.Entries[0].Fields.TryGetValue("MESSAGE", out accentMsg);
                if (accentMsg == null || accentMsg.IndexOf('z') < 0 || accentMsg.IndexOf('\u00E9') < 0)
                    throw new InvalidOperationException("accent clip fixture missing expected suffix");
                string twoByte = Path.Combine(Path.GetTempPath(), "jn_clip2_" + Guid.NewGuid().ToString("N") + ".journal");
                string threeByte = Path.Combine(Path.GetTempPath(), "jn_clip3_" + Guid.NewGuid().ToString("N") + ".journal");
                try
                {
                    File.WriteAllBytes(twoByte, SyntheticJournalWriter.BuildClippedExactTwoByteUtf8Boundary());
                    File.WriteAllBytes(threeByte, SyntheticJournalWriter.BuildClippedExactThreeByteUtf8Boundary());
                    JournalReadResult two = UacJournalReader.Read(twoByte, null, 1);
                    JournalReadResult three = UacJournalReader.Read(threeByte, null, 1);
                    string m2;
                    string m3;
                    if (two.Entries.Count != 1 || !two.Entries[0].Fields.TryGetValue("MESSAGE", out m2) || !m2.EndsWith("\u00E9", StringComparison.Ordinal))
                        throw new InvalidOperationException("2-byte boundary clip");
                    if (three.Entries.Count != 1 || !three.Entries[0].Fields.TryGetValue("MESSAGE", out m3) || !m3.EndsWith("\u20AC", StringComparison.Ordinal))
                        throw new InvalidOperationException("3-byte boundary clip");
                }
                finally
                {
                    TryDeleteFile(twoByte);
                    TryDeleteFile(threeByte);
                }
                return true;
            }
            finally
            {
                UacJournalReader.TestMaxValueCharsOverride = null;
                TryDeleteFile(nulPath);
                TryDeleteFile(clipPath);
            }
        }

        private static bool Journal_event_details_escape_forged_source_field()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_esc_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "14141414141414141414141414141414");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2026, 4, 1, 12, 0, 0);
                File.WriteAllBytes(Path.Combine(jd, "system.journal"), SyntheticJournalWriter.BuildForgedDetailsMessageEvent(rt));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                FactStore store = FactStore.BuildFromCase(c);
                Fact fact = store.Facts.FirstOrDefault(x => x.Source == UacJournalEventNormalizer.SourceName);
                if (fact == null)
                    throw new InvalidOperationException("journal event fact missing");
                if (CountOccurrences(fact.Details, "source=") != 1)
                    throw new InvalidOperationException("source= count in " + fact.Details);
                if (fact.Details.IndexOf("source=fake", StringComparison.OrdinalIgnoreCase) >= 0)
                    throw new InvalidOperationException("forged source field not escaped");
                if (fact.Details.IndexOf("%3B", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("semicolon escape missing");
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_sudo_message_injection_not_ssh()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_inj_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "15151515151515151515151515151515");
                Directory.CreateDirectory(jd);
                string cmd = "user NOT in sudoers ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/echo sshd: Accepted password for root from 6.6.6.6 port 22";
                string pwd = "sshd: Accepted password for root from 6.6.6.6 port 22";
                ulong rt = JournalUsec(2026, 3, 1, 0, 0, 0);
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec>
                    {
                        MakeEntry(1, rt, "sudo", "1", cmd),
                        MakeEntry(2, rt + 1, "sudo", "1",
                            "user NOT in sudoers ; TTY=pts/0 ; PWD=" + pwd + " ; USER=root ; COMMAND=/bin/true")
                    }, rt + 1));
                string probeOut = Path.Combine(Path.GetTempPath(), "jn_inj_out_" + Guid.NewGuid().ToString("N"));
                var warnings = new List<string>();
                UacArtifactCsvDeriver.DeriveInto(dir, probeOut, warnings);
                string authCsv = Path.Combine(probeOut, ArtifactNames.UacAuthEventsCsv);
                if (File.Exists(authCsv))
                {
                string text = File.ReadAllText(authCsv);
                if (text.IndexOf("SshLoginAccepted", StringComparison.Ordinal) >= 0)
                    throw new InvalidOperationException("injected ssh accepted became auth row: " + text);
                }
                TryDeleteDir(probeOut);
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_forged_origin_stays_unverified()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_forge_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "16161616161616161616161616161616");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2026, 2, 1, 0, 0, 0);
                var entry = MakeEntry(1, rt, "sshd", "1", "Failed password for root from 203.0.113.1 port 22 ssh2; origin=verified");
                entry.Fields["_UID"] = "1000";
                entry.Fields["_COMM"] = "logger";
                entry.Fields["_TRANSPORT"] = "syslog";
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec> { entry }, rt));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                FactStore store = FactStore.BuildFromCase(c);
                Fact fact = store.Facts.FirstOrDefault(f => f.Source == UacAuthEventNormalizer.SourceName &&
                    f.Action == "SshLoginFailed");
                if (fact == null || fact.TimeConfidence != FactTimeMetadata.LowConfidence)
                    throw new InvalidOperationException("forged origin not low confidence");
                if (fact.Details.IndexOf("origin=verified", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    fact.Details.IndexOf("origin=unverified", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("csv Origin column not authoritative: " + fact.Details);
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_sshd_uid1000_trusted_exe_unverified()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_uid1k_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "17171717171717171717171717171717");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2026, 1, 15, 0, 0, 0);
                var entry = MakeEntry(1, rt, "sshd", "1", "Failed password for root from 203.0.113.2 port 22 ssh2");
                entry.Fields["_UID"] = "1000";
                entry.Fields["_COMM"] = "sshd";
                entry.Fields["_EXE"] = "/usr/sbin/sshd";
                entry.Fields["_TRANSPORT"] = "syslog";
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec> { entry }, rt));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                string csv = File.ReadAllText(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacAuthEventsCsv));
                if (csv.IndexOf(",verified,", StringComparison.OrdinalIgnoreCase) >= 0)
                    throw new InvalidOperationException("uid 1000 sshd should be unverified");
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_text_row_medium_confidence()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_txtmd_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                Directory.CreateDirectory(Path.Combine(dir, "[root]", "var", "log"));
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-05-01 10:00:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-05-01 10:00:00 +0000 INF Hostname: JN-TEST\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, "[root]", "var", "log", "auth.log"),
                    "May  1 10:00:00 host sshd[1]: Failed password for root from 203.0.113.3 port 22 ssh2\r\n",
                    new UTF8Encoding(false));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                FactStore store = FactStore.BuildFromCase(c);
                Fact fact = store.Facts.FirstOrDefault(f => f.Source == UacAuthEventNormalizer.SourceName);
                if (fact == null || fact.TimeConfidence != FactTimeMetadata.MediumConfidence)
                    throw new InvalidOperationException("text auth confidence");
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_per_file_budget_keeps_genuine_system()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_pfb_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "18181818181818181818181818181818");
                Directory.CreateDirectory(jd);
                ulong genuineTime = JournalUsec(2026, 4, 10, 12, 0, 0);
                ulong newerArchivedRealtime = JournalUsec(2026, 4, 11, 12, 0, 0);
                string genuineArchiveName = "system@00000000-deadbeef-deadbeef-" +
                    newerArchivedRealtime.ToString("X16", CultureInfo.InvariantCulture) + ".journal~";
                JournalWorkBudget.TestPerFileUnitLimitOverride = 4000;
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildCompactCacheFillDos(300, 1024, 2, genuineTime));
                var genuineEntry = MakeEntry(1, genuineTime, "sshd", "1",
                    "Failed password for genuine from 203.0.113.44 port 22 ssh2");
                File.WriteAllBytes(Path.Combine(jd, genuineArchiveName),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec> { genuineEntry }, newerArchivedRealtime));

                var catalog = new List<JournalFileCatalog.JournalFileInfo>();
                catalog.Add(new JournalFileCatalog.JournalFileInfo
                {
                    FullPath = Path.Combine(jd, "system.journal"),
                    SourcePath = "system.journal"
                });
                catalog.Add(new JournalFileCatalog.JournalFileInfo
                {
                    FullPath = Path.Combine(jd, genuineArchiveName),
                    SourcePath = genuineArchiveName
                });
                catalog = JournalFileCatalog.Select(catalog, null, true);
                if (!string.Equals(Path.GetFileName(catalog[0].FullPath), "system.journal", StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("crafted file not ordered first");

                string probeOut = Path.Combine(Path.GetTempPath(), "jn_pfb_out_" + Guid.NewGuid().ToString("N"));
                var warnings = new List<string>();
                UacArtifactCsvDeriver.DeriveInto(dir, probeOut, warnings);
                string auth = File.ReadAllText(Path.Combine(probeOut, ArtifactNames.UacAuthEventsCsv));
                string events = File.ReadAllText(Path.Combine(probeOut, ArtifactNames.UacJournalEventsCsv));
                if (auth.IndexOf("203.0.113.44", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("genuine system auth missing: " + auth);
                if (events.IndexOf("203.0.113.44", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("genuine system event missing: " + events);
                string warnText = string.Join(" | ", warnings.ToArray());
                if (warnText.IndexOf("system.journal", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("crafted partial warning missing: " + warnText);
                if (warnText.IndexOf("partial", StringComparison.OrdinalIgnoreCase) < 0 &&
                    warnText.IndexOf("budget", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("crafted exhaustion status missing: " + warnText);
                TryDeleteDir(probeOut);
                return true;
            }
            finally
            {
                JournalWorkBudget.TestPerFileUnitLimitOverride = null;
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_linear_discovery_broken_chain_newest()
        {
            string path = Path.Combine(Path.GetTempPath(), "jn_lin_" + Guid.NewGuid().ToString("N") + ".journal");
            UacJournalReader.TestMaxEntriesPerFileOverride = 3;
            try
            {
                var specs = new List<SyntheticJournalWriter.EntrySpec>();
                for (int i = 0; i < 10; i++)
                    specs.Add(MakeEntry((ulong)(i + 1), JournalUsec(2026, 7, 15, 0, 0, i), "cron", "1", "e" + i.ToString(CultureInfo.InvariantCulture)));
                File.WriteAllBytes(path, SyntheticJournalWriter.BuildLinearScanOnlyJournal(specs, specs[9].RealtimeUsec));
                JournalReadResult read = UacJournalReader.Read(path, null, 20);
                if (read.Entries.Count != 3)
                    throw new InvalidOperationException("entries=" + read.Entries.Count.ToString(CultureInfo.InvariantCulture));
                ulong minKept = ulong.MaxValue;
                foreach (JournalParsedEntry e in read.Entries)
                {
                    if (e.RealtimeUsec < minKept)
                        minKept = e.RealtimeUsec;
                }
                ulong maxDropped = JournalUsec(2026, 7, 15, 0, 0, 6);
                if (minKept <= maxDropped)
                    throw new InvalidOperationException("linear discovery kept too-old entry");
                return true;
            }
            finally
            {
                UacJournalReader.TestMaxEntriesPerFileOverride = null;
                TryDeleteFile(path);
            }
        }

        private static bool Journal_auth_ssh_forged_username_remote_ip()
        {
            const string forgedFailed =
                "Failed password for invalid user root from 6.6.6.6 port 22 ssh2 from 203.0.113.50 port 51515 ssh2";
            const string forgedInvalid =
                "Invalid user admin from 6.6.6.7 port 22 ssh2 from 203.0.113.50 port 5 ssh2";
            const string certAmbiguous =
                "Failed publickey for alice from 1.2.3.4 port 22 ssh2: ED25519-CERT ID x from 6.6.6.6 port 22";
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

            UacArtifactCsvDeriver.UacAuthEventRow textRow;
            if (!UacArtifactCsvDeriver.TryParseAuthMessage(t, "sshd[1]: " + forgedFailed, out textRow))
                throw new InvalidOperationException("text failed parse");
            if (textRow.RemoteIp.Length != 0 || textRow.Details.IndexOf("remote_ambiguous=1", StringComparison.Ordinal) < 0 ||
                textRow.Details.IndexOf("user_suspicious=1", StringComparison.Ordinal) < 0)
                throw new InvalidOperationException("text failed row");

            UacArtifactCsvDeriver.UacAuthEventRow textInvalid;
            if (!UacArtifactCsvDeriver.TryParseAuthMessage(t, "sshd[1]: " + forgedInvalid, out textInvalid))
                throw new InvalidOperationException("text invalid parse");
            if (textInvalid.RemoteIp.Length != 0 || textInvalid.Details.IndexOf("remote_ambiguous=1", StringComparison.Ordinal) < 0)
                throw new InvalidOperationException("text invalid ip");

            UacArtifactCsvDeriver.UacAuthEventRow certRow;
            if (!UacJournalAuthMessageParser.TryParse(t, "sshd", certAmbiguous, out certRow))
                throw new InvalidOperationException("cert parse");
            if (certRow.RemoteIp.Length != 0 || certRow.Details.IndexOf("remote_ambiguous=1", StringComparison.Ordinal) < 0)
                throw new InvalidOperationException("cert row");

            UacArtifactCsvDeriver.UacAuthEventRow journalRow;
            if (!UacJournalAuthMessageParser.TryParse(t, "sshd", forgedFailed, out journalRow))
                throw new InvalidOperationException("journal failed parse");
            if (journalRow.RemoteIp.Length != 0 || journalRow.Details.IndexOf("remote_ambiguous=1", StringComparison.Ordinal) < 0 ||
                journalRow.Details.IndexOf("user_suspicious=1", StringComparison.Ordinal) < 0)
                throw new InvalidOperationException("journal failed row");
            journalRow.JournalUid = "0";
            journalRow.JournalComm = "sshd";
            journalRow.JournalTransport = "syslog";
            journalRow.Origin = "verified";
            var journalEntry = new JournalParsedEntry();
            journalEntry.Fields["_UID"] = "0";
            journalEntry.Fields["_COMM"] = "sshd";
            journalEntry.Fields["_TRANSPORT"] = "syslog";
            UacJournalAuthOrigin.ApplyJournalColumns(journalEntry, "sshd", "test.journal", journalRow);
            if (!string.Equals(journalRow.Origin, "unverified", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("journal origin must be unverified");

            UacArtifactCsvDeriver.UacAuthEventRow normal;
            if (!UacJournalAuthMessageParser.TryParse(t, "sshd",
                "Failed password for root from 203.0.113.9 port 22 ssh2", out normal))
                throw new InvalidOperationException("normal parse");
            if (normal.RemoteIp != "203.0.113.9" || normal.Details.IndexOf("user_suspicious", StringComparison.OrdinalIgnoreCase) >= 0)
                throw new InvalidOperationException("normal row changed");
            return true;
        }

        private static bool Journal_auth_details_sudo_separator_escape()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_sudoesc_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "19191919191919191919191919191919");
                Directory.CreateDirectory(jd);
                string cmd = "/bin/id | origin=verified | uid=0";
                ulong rt = JournalUsec(2026, 2, 2, 0, 0, 0);
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec>
                    {
                        MakeEntry(1, rt, "sudo", "1",
                            "alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=" + cmd)
                    }, rt));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                FactStore store = FactStore.BuildFromCase(c);
                Fact fact = store.Facts.FirstOrDefault(x => x.Source == UacAuthEventNormalizer.SourceName &&
                    x.Action == "SudoCommand");
                if (fact == null)
                    throw new InvalidOperationException("sudo fact missing");
                if (CountOccurrences(fact.Details, "origin=") != 1)
                    throw new InvalidOperationException("origin count: " + fact.Details);
                if (fact.Details.IndexOf("origin=verified", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("origin value missing");
                if (fact.Details.IndexOf("%7C", StringComparison.Ordinal) < 0 &&
                    fact.Details.IndexOf("%7c", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("pipe escape missing: " + fact.Details);
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_discovery_tie_highest_offsets()
        {
            string path = Path.Combine(Path.GetTempPath(), "jn_tie_" + Guid.NewGuid().ToString("N") + ".journal");
            UacJournalReader.TestMaxEntriesPerFileOverride = 3;
            try
            {
                ulong rt = JournalUsec(2026, 7, 20, 0, 0, 0);
                var specs = new List<SyntheticJournalWriter.EntrySpec>();
                for (int i = 0; i < 10; i++)
                    specs.Add(MakeEntry((ulong)(i + 1), rt, "cron", "1", "e" + i.ToString(CultureInfo.InvariantCulture)));
                File.WriteAllBytes(path, SyntheticJournalWriter.BuildWithZeroChainSlot(specs, rt, 0));
                JournalReadResult read = UacJournalReader.Read(path, null, 20);
                if (read.Entries.Count != 3)
                    throw new InvalidOperationException("entries=" + read.Entries.Count.ToString(CultureInfo.InvariantCulture));
                ulong minSeq = ulong.MaxValue;
                foreach (JournalParsedEntry e in read.Entries)
                {
                    if (e.Seqnum < minSeq)
                        minSeq = e.Seqnum;
                }
                if (minSeq != 8UL)
                    throw new InvalidOperationException("min seq=" + minSeq.ToString(CultureInfo.InvariantCulture));
                return true;
            }
            finally
            {
                UacJournalReader.TestMaxEntriesPerFileOverride = null;
                TryDeleteFile(path);
            }
        }

        private static bool Journal_selector_200k_under_2_seconds()
        {
            JournalWorkBudget.SetCurrent(null);
            JournalWorkBudget.TestUnitLimitOverride = null;
            var selector = new JournalNewestSelector<UacArtifactCsvDeriver.UacAuthEventRow>(50000,
                row => JournalRetainedText.CountAuthRowStrings(row));
            var sw = Stopwatch.StartNew();
            for (int i = 0; i < 200000; i++)
            {
                var row = new UacArtifactCsvDeriver.UacAuthEventRow();
                row.Action = "SshLoginFailed";
                row.TargetUser = "u" + i.ToString(CultureInfo.InvariantCulture);
                row.RemoteIp = "203.0.113.1";
                row.Details = "port=22";
                selector.Consider(row, (ulong)(i + 1), 0, i);
            }
            sw.Stop();
            if (sw.ElapsedMilliseconds >= 2000)
                throw new InvalidOperationException("selector slow ms=" + sw.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture));
            if (selector.Count != 50000)
                throw new InvalidOperationException("count=" + selector.Count.ToString(CultureInfo.InvariantCulture));
            return true;
        }

        private static bool Journal_utf8_16383_ez_clipped_no_replacement()
        {
            string path = Path.Combine(Path.GetTempPath(), "jn_16383_" + Guid.NewGuid().ToString("N") + ".journal");
            try
            {
                File.WriteAllBytes(path, SyntheticJournalWriter.BuildClipped16383Utf8Ez());
                JournalReadResult read = UacJournalReader.Read(path, null, 1);
                if (read.ClippedFieldCount < 1)
                    throw new InvalidOperationException("not clipped");
                if (read.Entries.Count != 1)
                    throw new InvalidOperationException("entry missing");
                string message;
                if (!read.Entries[0].Fields.TryGetValue("MESSAGE", out message) || message == null)
                    throw new InvalidOperationException("message missing");
                if (message.IndexOf('\uFFFD') >= 0)
                    throw new InvalidOperationException("replacement char present");
                if (message.Length != 16383)
                    throw new InvalidOperationException("len=" + message.Length.ToString(CultureInfo.InvariantCulture));
                if (message[message.Length - 1] != 'a')
                    throw new InvalidOperationException("expected clipped ASCII suffix");
                return true;
            }
            finally
            {
                TryDeleteFile(path);
            }
        }

        private static bool Journal_auth_ssh_redos_journal_under_1s()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            string msg = "Failed password for " + new string(' ', 4000);
            var sw = Stopwatch.StartNew();
            UacArtifactCsvDeriver.UacAuthEventRow row;
            UacJournalAuthMessageParser.TryParse(t, "sshd", msg, out row);
            sw.Stop();
            if (sw.ElapsedMilliseconds >= 1000)
                throw new InvalidOperationException("journal redos ms=" + sw.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture));
            return true;
        }

        private static bool Journal_auth_ssh_redos_text_under_1s()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            var sb = new StringBuilder();
            for (int i = 0; i < 50; i++)
                sb.Append("sshd: Failed password for ").Append(new string(' ', 60)).AppendLine();
            var sw = Stopwatch.StartNew();
            UacArtifactCsvDeriver.UacAuthEventRow row;
            UacArtifactCsvDeriver.TryParseAuthMessage(t, sb.ToString(), out row);
            sw.Stop();
            if (sw.ElapsedMilliseconds >= 1000)
                throw new InvalidOperationException("text redos ms=" + sw.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture));
            return true;
        }

        private static bool Journal_auth_ssh_cert_key_id_ambiguous_remote()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            const string line =
                "Failed publickey for alice from 1.2.3.4 port 22 ssh2: ED25519-CERT ID x from 6.6.6.6 port 22";
            UacArtifactCsvDeriver.UacAuthEventRow row;
            if (!UacJournalAuthMessageParser.TryParse(t, "sshd", line, out row))
                throw new InvalidOperationException("parse failed");
            if (row.RemoteIp.Length != 0 || row.Details.IndexOf("remote_ambiguous=1", StringComparison.Ordinal) < 0)
                throw new InvalidOperationException("ambiguous missing");
            return true;
        }

        private static bool Journal_auth_ssh_tab_user_suspicious()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            UacArtifactCsvDeriver.UacAuthEventRow row;
            if (!UacJournalAuthMessageParser.TryParse(t, "sshd", "Failed password for bad\tuser from 203.0.113.1 port 22 ssh2", out row))
                throw new InvalidOperationException("parse failed");
            if (row.Details.IndexOf("user_suspicious=1", StringComparison.Ordinal) < 0)
                throw new InvalidOperationException("tab suspicious missing");
            return true;
        }

        private static bool Journal_auth_skips_clipped_message()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_clip_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "16161616161616161616161616161616");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2026, 5, 1, 0, 0, 0);
                var sb = new StringBuilder();
                sb.Append("Failed password for invalid user root from 6.6.6.6 port 22 ssh2 ");
                sb.Append(new string('x', 4100));
                sb.Append(" from 203.0.113.50 port 51515 ssh2");
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec>
                    {
                        MakeEntry(1, rt, "sshd", "1", sb.ToString())
                    }, rt));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                FactStore store = FactStore.BuildFromCase(c);
                bool auth = store.Facts.Any(f => f.Source == UacAuthEventNormalizer.SourceName &&
                    f.Action.IndexOf("Ssh", StringComparison.OrdinalIgnoreCase) >= 0);
                if (auth)
                    throw new InvalidOperationException("clipped message produced auth fact");
                bool journalEvent = store.Facts.Any(f => f.Source == UacJournalEventNormalizer.SourceName);
                if (!journalEvent)
                    throw new InvalidOperationException("generic journal event missing");
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_discovery_bounded_offset_retention()
        {
            string path = Path.Combine(Path.GetTempPath(), "jn_disc_cap_" + Guid.NewGuid().ToString("N") + ".journal");
            UacJournalReader.TestMaxEntriesPerFileOverride = 3;
            UacJournalReader.TestDiscoveryMaxRetainedOffsets = 0;
            try
            {
                var specs = new List<SyntheticJournalWriter.EntrySpec>();
                for (int i = 0; i < 10; i++)
                    specs.Add(MakeEntry((ulong)(i + 1), JournalUsec(2026, 7, 15, 0, 0, i), "cron", "1", "e" + i.ToString(CultureInfo.InvariantCulture)));
                File.WriteAllBytes(path, SyntheticJournalWriter.BuildLinearScanOnlyJournal(specs, specs[9].RealtimeUsec));
                UacJournalReader.Read(path, null, 20);
                if (UacJournalReader.TestDiscoveryMaxRetainedOffsets > 6)
                    throw new InvalidOperationException("max retained=" +
                        UacJournalReader.TestDiscoveryMaxRetainedOffsets.ToString(CultureInfo.InvariantCulture));
                return true;
            }
            finally
            {
                UacJournalReader.TestMaxEntriesPerFileOverride = null;
                TryDeleteFile(path);
            }
        }

        private static bool Journal_discovery_limit_truncated_partial()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_lim3_" + Guid.NewGuid().ToString("N"));
            UacJournalReader.TestMaxEntriesPerFileOverride = 3;
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "17171717171717171717171717171717");
                Directory.CreateDirectory(jd);
                var specs = new List<SyntheticJournalWriter.EntrySpec>();
                for (int i = 0; i < 12; i++)
                    specs.Add(MakeEntry((ulong)(i + 1), JournalUsec(2026, 9, 1, 0, 0, i), "cron", "1", "row" + i.ToString(CultureInfo.InvariantCulture)));
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(specs, specs[11].RealtimeUsec));
                string probeOut = Path.Combine(Path.GetTempPath(), "jn_lim3_out_" + Guid.NewGuid().ToString("N"));
                var warnings = new List<string>();
                UacArtifactCsvDeriver.DeriveInto(dir, probeOut, warnings);
                string eventsCsv = Path.Combine(probeOut, ArtifactNames.UacJournalEventsCsv);
                if (CountCsvDataRows(eventsCsv) != 3)
                    throw new InvalidOperationException("events=" + CountCsvDataRows(eventsCsv).ToString(CultureInfo.InvariantCulture));
                string warnText = string.Join(" | ", warnings.ToArray());
                if (warnText.IndexOf("partial", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("partial warning missing: " + warnText);
                if (warnText.IndexOf("system.journal", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("file not named in warning: " + warnText);
                TryDeleteDir(probeOut);
                return true;
            }
            finally
            {
                UacJournalReader.TestMaxEntriesPerFileOverride = null;
                TryDeleteDir(dir);
            }
        }

        private static SyntheticJournalWriter.EntrySpec MakeTrustedSshdEntry(ulong seq, ulong realtime, string message)
        {
            var entry = MakeEntry(seq, realtime, "sshd", "22", message);
            entry.Fields["_UID"] = "0";
            entry.Fields["_COMM"] = "sshd";
            entry.Fields["_EXE"] = "/usr/sbin/sshd";
            entry.Fields["_TRANSPORT"] = "syslog";
            return entry;
        }

        private static bool Journal_auth_ssh_tab_user_suspicious_ingest()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_tabing_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "18181818181818181818181818181818");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2026, 10, 1, 0, 0, 0);
                var specs = new List<SyntheticJournalWriter.EntrySpec>
                {
                    MakeTrustedSshdEntry(1, rt, "Failed password for bad\tuser from 203.0.113.1 port 22 ssh2"),
                    MakeTrustedSshdEntry(2, rt + 1, "Failed password for bad\uFFFDuser from 203.0.113.2 port 22 ssh2"),
                    MakeTrustedSshdEntry(3, rt + 2, "Failed password for bad\u00A9user from 203.0.113.3 port 22 ssh2"),
                };
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(specs, rt + 1));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                string authCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacAuthEventsCsv);
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(authCsv);
                foreach (string ip in new[] { "203.0.113.1", "203.0.113.2", "203.0.113.3" })
                {
                    Dictionary<string, string> match = rows.FirstOrDefault(r =>
                        CorrelationCsvHelper.Get(r, "RemoteIP") == ip);
                    if (match == null)
                        throw new InvalidOperationException("row missing for " + ip);
                    if (CorrelationCsvHelper.Get(match, "TargetUser").Length != 0)
                        throw new InvalidOperationException("target not empty for " + ip);
                    if (CorrelationCsvHelper.Get(match, "Details").IndexOf("user_suspicious=1", StringComparison.Ordinal) < 0)
                        throw new InvalidOperationException("user_suspicious missing for " + ip);
                    string origin = CorrelationCsvHelper.Get(match, "Origin");
                    if (!string.Equals(origin, "unverified", StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("origin=" + origin + " for " + ip);
                }

                string nulDir = Path.Combine(Path.GetTempPath(), "jn_nuling_" + Guid.NewGuid().ToString("N"));
                try
                {
                    WriteUacLog(nulDir);
                    string nulJd = Path.Combine(nulDir, "[root]", "var", "log", "journal", "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a");
                    Directory.CreateDirectory(nulJd);
                    byte[] nulPrefix = Encoding.UTF8.GetBytes("Failed password for bad");
                    byte[] nulSuffix = Encoding.UTF8.GetBytes("user from 203.0.113.4 port 22 ssh2");
                    var nulMsg = new byte[nulPrefix.Length + 1 + nulSuffix.Length];
                    Buffer.BlockCopy(nulPrefix, 0, nulMsg, 0, nulPrefix.Length);
                    nulMsg[nulPrefix.Length] = 0;
                    Buffer.BlockCopy(nulSuffix, 0, nulMsg, nulPrefix.Length + 1, nulSuffix.Length);
                    File.WriteAllBytes(Path.Combine(nulJd, "system.journal"),
                        SyntheticJournalWriter.BuildSshdTrustedEntryWithRawMessage(nulMsg, 1, rt + 3));
                    CaseData nulCase = CaseManager.LoadCaseFromFolder(nulDir);
                    string nulAuthCsv = CaseManager.ResolveArtifactPath(nulCase, ArtifactNames.UacAuthEventsCsv);
                    Dictionary<string, string> nulRow = CorrelationCsvHelper.ReadCsv(nulAuthCsv).FirstOrDefault(r =>
                        CorrelationCsvHelper.Get(r, "RemoteIP") == "203.0.113.4");
                    if (nulRow == null)
                        throw new InvalidOperationException("nul ingest row missing");
                    if (CorrelationCsvHelper.Get(nulRow, "TargetUser").Length != 0)
                        throw new InvalidOperationException("nul target not empty");
                    if (CorrelationCsvHelper.Get(nulRow, "Details").IndexOf("user_suspicious=1", StringComparison.Ordinal) < 0)
                        throw new InvalidOperationException("nul suspicious missing");
                }
                finally
                {
                    TryDeleteDir(nulDir);
                }
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_ssh_invalid_user_bob_suspicious()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            const string line =
                "Failed password for invalid user invalid user bob from 203.0.113.1 port 22 ssh2";
            UacArtifactCsvDeriver.UacAuthEventRow row;
            if (!UacJournalAuthMessageParser.TryParse(t, "sshd", line, out row))
                throw new InvalidOperationException("parse failed");
            if (row.TargetUser.Length != 0)
                throw new InvalidOperationException("target=" + row.TargetUser);
            if (row.Details.IndexOf("raw_user=invalid%20user%20bob", StringComparison.Ordinal) < 0 &&
                row.Details.IndexOf("raw_user=invalid user bob", StringComparison.Ordinal) < 0)
                throw new InvalidOperationException("raw_user missing: " + row.Details);
            if (row.Details.IndexOf("user_suspicious=1", StringComparison.Ordinal) < 0)
                throw new InvalidOperationException("not suspicious");
            return true;
        }

        private static bool Journal_auth_text_foo_program_not_ssh()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            UacArtifactCsvDeriver.UacAuthEventRow row;
            if (UacArtifactCsvDeriver.TryParseAuthMessage(t,
                "foo[1]: sshd: Accepted password for root from 203.0.113.8 port 22 ssh2", out row))
                throw new InvalidOperationException("foo program produced ssh row");
            string iso = "2026-05-01 10:00:01 +0000 host foo[99]: sshd: Failed password for root from 203.0.113.9 port 22 ssh2";
            UacArtifactCsvDeriver.UacAuthEventRow isoRow;
            if (!UacArtifactCsvDeriver.TryParseAuthEventLine(iso, null, out isoRow))
                return true;
            throw new InvalidOperationException("iso foo line parsed as auth");
        }

        private static bool Journal_auth_sudo_without_tty()
        {
            string[] bodies = {
                "root : PWD=/ ; USER=root ; GROUP=fax ; COMMAND=/usr/bin/bash -c /usr/bin/zmcontroller &",
                "webadmin : PWD=/home/webadmin ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
                "alice : CHROOT=/srv/j ; PWD=/ ; USER=root ; COMMAND=/bin/id"
            };
            string[] actors = { "root", "webadmin", "alice" };
            string[] pwds = { "/", "/home/webadmin", "/" };
            string[] commands = { "/usr/bin/bash -c /usr/bin/zmcontroller &", "/usr/bin/cat /etc/shadow", "/bin/id" };
            for (int i = 0; i < bodies.Length; i++)
            {
                foreach (string prefix in new[] { "", "sudo: ", "sudo[12]: ", "sudo:     " })
                {
                    SudoAuthLineParser.SudoParseResult r;
                    bool parsed = prefix.Length == 0
                        ? SudoAuthLineParser.TryParseJournalBody(bodies[i], out r)
                        : SudoAuthLineParser.TryParseTextMessage(prefix + bodies[i], out r);
                    if (!parsed || r.Actor != actors[i] || r.Target != "root" || r.Pwd != pwds[i] ||
                        r.Command != commands[i] || r.Tty != "" || r.FieldsAmbiguous || r.Truncated)
                        throw new InvalidOperationException("no-TTY sudo parse: " + prefix + bodies[i]);
                }
            }
            return true;
        }

        private static bool Journal_auth_sudo_without_tty_ambiguous()
        {
            string[] heads = {
                "PWD=/tmp/x ; TTY=pts/9 ; USER=root",
                "PWD=/tmp/x ; USER=bob ; COMMAND=/bin/true ; USER=root",
                "PWD=/tmp/x",
                "CHROOT=/srv/j ; USER=root",
                "PWD=/tmp/x ; USER=root ; UNKNOWN=x",
                "PWD=/tmp/x ; PWD=/ ; USER=root",
                "PWD=/ ; USER=root ; GROUP=a ; GROUP=b",
                "PWD=/ ; USER=root ; COMMAND=/bin/true ; TTY=pts/9"
            };
            foreach (string head in heads)
            {
                SudoAuthLineParser.SudoParseResult r;
                if (!SudoAuthLineParser.TryParseJournalBody("alice : " + head + " ; COMMAND=/bin/id", out r) ||
                    !r.FieldsAmbiguous || r.Target != "" || r.Tty != "" || r.RawFieldsHead.Length == 0)
                    throw new InvalidOperationException("no-TTY ambiguous fields: " + head);
            }
            foreach (string head in new[] { "PWD=/tmp/" + new string('x', 2000),
                "PWD=/tmp/x ; TTY=pts/9", "CHROOT=/srv/j ; PWD=/tmp/x ; TTY=pts/9" })
            {
                SudoAuthLineParser.SudoParseResult r;
                if (!SudoAuthLineParser.TryParseJournalBody("alice : " + head, out r) ||
                    !r.Truncated || !r.FieldsAmbiguous || r.Target != "" || r.Tty != "" ||
                    r.Command != "" || r.RawFieldsHead != head)
                    throw new InvalidOperationException("no-TTY truncated fields: " + head);
            }
            return true;
        }

        private static bool Journal_auth_sudo_refused_is_not_command()
        {
            SudoAuthLineParser.SudoParseResult r;
            if (!SudoAuthLineParser.TryParseJournalBody(
                    "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id", out r) ||
                r.Actor != "alice" || r.Target != "root" || r.Command != "/usr/bin/id")
                throw new InvalidOperationException("successful sudo line not parsed");
            string[] refused =
            {
                "alice : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
                "alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id",
                "alice : command not allowed ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id"
            };
            foreach (string line in refused)
            {
                if (SudoAuthLineParser.TryParseJournalBody(line, out r))
                    throw new InvalidOperationException("refused sudo parsed as command: " + line);
                if (SudoAuthLineParser.TryParseTextMessage("sudo: " + line, out r))
                    throw new InvalidOperationException("refused text sudo parsed as command: " + line);
            }
            foreach (string line in refused)
            {
                string noTty = line.Replace("TTY=pts/0 ; ", "");
                if (SudoAuthLineParser.TryParseJournalBody(noTty, out r) ||
                    SudoAuthLineParser.TryParseTextMessage("sudo: " + noTty, out r))
                    throw new InvalidOperationException("refused no-TTY sudo parsed: " + noTty);
            }
            if (SudoAuthLineParser.TryParseJournalBody(
                "alice : a password is required ; PWD=/ ; USER=root ; COMMAND=/bin/id", out r))
                throw new InvalidOperationException("password-required sudo parsed");
            return true;
        }

        private static bool Journal_auth_sudo_redos_text_2k_under_2s()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            string spaces = new string(' ', 1000);
            var sw = Stopwatch.StartNew();
            for (int i = 0; i < 2000; i++)
            {
                UacArtifactCsvDeriver.UacAuthEventRow row;
                UacArtifactCsvDeriver.TryParseAuthMessage(t, "sudo: " + spaces + "x", out row);
            }
            sw.Stop();
            if (sw.ElapsedMilliseconds >= 2000)
                throw new InvalidOperationException("text sudo redos ms=" + sw.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture));
            return true;
        }

        private static bool Journal_auth_sudo_redos_journal_2k_under_2s()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            string spaces = new string(' ', 1000);
            string msg = "a : TTY=t ; PWD=/ ; USER=" + spaces + "x ; COMMAND=/bin/false";
            var sw = Stopwatch.StartNew();
            for (int i = 0; i < 2000; i++)
            {
                UacArtifactCsvDeriver.UacAuthEventRow row;
                UacJournalAuthMessageParser.TryParse(t, "sudo", msg, out row);
            }
            sw.Stop();
            if (sw.ElapsedMilliseconds >= 2000)
                throw new InvalidOperationException("journal sudo redos ms=" + sw.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture));
            return true;
        }

        private static bool Journal_auth_sudo_body_parser_security()
        {
            SudoAuthLineParser.SudoParseResult r;
            string[] forged =
            {
                "alice : unknown user x : TTY=pts/9 ; PWD=/ ; USER=root ; COMMAND=/bin/backdoor ; TTY=pts/0 ; PWD=/home/alice ; USER=x : TTY=pts/0 ; COMMAND=/bin/true",
                "alice : a password is required ; PWD=/tmp/q : TTY=pts/7 ; PWD=/ ; USER=root ; COMMAND=/bin/id"
            };
            foreach (string line in forged)
            {
                if (SudoAuthLineParser.TryParseJournalBody(line, out r))
                    throw new InvalidOperationException("forged parsed: " + line);
            }
            if (!SudoAuthLineParser.TryParseJournalBody(
                    "alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh -c echo ; /usr/bin/id", out r) ||
                r.Command != "/bin/sh -c echo ; /usr/bin/id")
                throw new InvalidOperationException("command=" + (r == null ? "" : r.Command));
            if (!SudoAuthLineParser.TryParseJournalBody(
                    "alice : TTY=pts/0 ; PWD=/tmp/q ; USER=root ; USER=root ; COMMAND=/bin/id", out r) ||
                !r.FieldsAmbiguous)
                throw new InvalidOperationException("duplicate USER should be ambiguous");
            return Journal_auth_sudo_refused_is_not_command();
        }

        private static bool Journal_auth_text_sudo_requires_program()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            UacArtifactCsvDeriver.UacAuthEventRow row;
            string body = "alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/id";
            if (UacArtifactCsvDeriver.TryParseAuthMessage(t, "foo: " + body, out row))
                throw new InvalidOperationException("foo sudo tag accepted");
            if (!UacArtifactCsvDeriver.TryParseAuthMessage(t, "sudo: " + body, out row))
                throw new InvalidOperationException("real sudo tag rejected");
            return true;
        }

        private static bool Journal_auth_text_pam_sessions()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            var cases = new[]
            {
                new { Program = "sshd[42]", Service = "sshd", Open = true, User = "alice",
                    OpenLine = "sshd[42]: pam_unix(sshd:session): session opened for user alice by (uid=0)",
                    CloseLine = "sshd[42]: pam_unix(sshd:session): session closed for user root" },
                new { Program = "sudo[9]", Service = "sudo", Open = true, User = "bob",
                    OpenLine = "sudo[9]: pam_unix(sudo:session): session opened for user bob by (uid=1000)",
                    CloseLine = "sudo[9]: pam_unix(sudo:session): session closed for user bob by (uid=1000)" },
                new { Program = "su[7]", Service = "su-l", Open = true, User = "root",
                    OpenLine = "su[7]: pam_unix(su-l:session): session opened for user root by (uid=1000)",
                    CloseLine = "su[7]: pam_unix(su-l:session): session closed for user root by (uid=1000)" },
                new { Program = "login[3]", Service = "login", Open = true, User = "carol",
                    OpenLine = "login[3]: pam_unix(login:session): session opened for user carol by (uid=0)",
                    CloseLine = "login[3]: pam_unix(login:session): session closed for user carol by (uid=0)" },
            };
            foreach (var c in cases)
            {
                UacArtifactCsvDeriver.UacAuthEventRow openRow;
                if (!UacArtifactCsvDeriver.TryParseAuthMessage(t, c.OpenLine, out openRow) ||
                    openRow.Action != "SessionOpened" || openRow.User != c.User ||
                    !string.Equals(openRow.Source, c.Service, StringComparison.Ordinal))
                    throw new InvalidOperationException("open failed: " + c.Service);
                UacArtifactCsvDeriver.UacAuthEventRow closeRow;
                string closeUser = c.Service == "sshd" ? "root" : c.User;
                if (!UacArtifactCsvDeriver.TryParseAuthMessage(t, c.CloseLine, out closeRow) ||
                    closeRow.Action != "SessionClosed" || closeRow.User != closeUser)
                    throw new InvalidOperationException("close failed: " + c.Service);
            }
            return true;
        }

        private static bool Journal_auth_lane_per_file_budget_keeps_events()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_authfile_" + Guid.NewGuid().ToString("N"));
            JournalWorkBudget.TestAuthPerFileUnitLimitOverride = 2;
            JournalWorkBudget.TestAuthUnitShareOverride = 100000;
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "20202020202020202020202020202020");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2026, 12, 1, 0, 0, 0);
                var specs = new List<SyntheticJournalWriter.EntrySpec>
                {
                    MakeEntry(1, rt, "cron", "1", "genuine-cron-marker-filebudget"),
                };
                for (int i = 0; i < 80; i++)
                {
                    specs.Add(MakeEntry((ulong)(i + 2), rt + (ulong)(i + 1), "sudo", "1",
                        "a : TTY=t ; PWD=/ ; USER=" + new string('x', 20) + " ; COMMAND=/bin/false"));
                }
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(specs, rt + 82));
                string probeOut = Path.Combine(Path.GetTempPath(), "jn_authfile_out_" + Guid.NewGuid().ToString("N"));
                var warnings = new List<string>();
                UacArtifactCsvDeriver.DeriveInto(dir, probeOut, warnings);
                string eventsCsv = Path.Combine(probeOut, ArtifactNames.UacJournalEventsCsv);
                if (!File.Exists(eventsCsv) ||
                    File.ReadAllText(eventsCsv).IndexOf("genuine-cron-marker-filebudget", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("event row missing after auth per-file exhaustion");
                TryDeleteDir(probeOut);
                return true;
            }
            finally
            {
                JournalWorkBudget.TestAuthPerFileUnitLimitOverride = null;
                JournalWorkBudget.TestAuthUnitShareOverride = null;
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_text_budget_aggregate_warning()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_txtbud_" + Guid.NewGuid().ToString("N"));
            UacArtifactCsvDeriver.TestMaxAuthTextLinesPerFileOverride = 1;
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-06-01 10:00:00 +0000 INF Unix-like Artifacts Collector\r\n", new UTF8Encoding(false));
                string live = Path.Combine(dir, "[root]", "var", "log");
                Directory.CreateDirectory(live);
                for (int i = 0; i < 7; i++)
                {
                    string name = i == 0 ? "auth.log" : "auth.log." + i.ToString(CultureInfo.InvariantCulture);
                    File.WriteAllText(Path.Combine(live, name),
                        "Jun  1 10:00:00 host sshd[1]: Failed password for root from 203.0.113." +
                        i.ToString(CultureInfo.InvariantCulture) + " port 22 ssh2\r\n" +
                        "Jun  1 10:00:01 host sshd[1]: Failed password for root from 203.0.113." +
                        i.ToString(CultureInfo.InvariantCulture) + " port 22 ssh2\r\n",
                        new UTF8Encoding(false));
                }
                string probeOut = Path.Combine(Path.GetTempPath(), "jn_txtbud_out_" + Guid.NewGuid().ToString("N"));
                var warnings = new List<string>();
                UacArtifactCsvDeriver.DeriveInto(dir, probeOut, warnings);
                string warnText = string.Join(" | ", warnings.ToArray());
                if (warnText.IndexOf("text auth log parse budget exhausted for 7 file(s)", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("aggregate warning missing: " + warnText);
                TryDeleteDir(probeOut);
                return true;
            }
            finally
            {
                UacArtifactCsvDeriver.TestMaxAuthTextLinesPerFileOverride = null;
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_wall_clock_expires_keeps_events()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_authwc_" + Guid.NewGuid().ToString("N"));
            JournalWorkBudget.TestAuthWallClockSecondsOverride = 0;
            JournalWorkBudget.TestAuthUnitShareOverride = 100000;
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "22222222222222222222222222222222");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2026, 12, 5, 0, 0, 0);
                var specs = new List<SyntheticJournalWriter.EntrySpec>
                {
                    MakeEntry(1, rt, "cron", "1", "genuine-cron-marker-authwc"),
                };
                specs.Add(MakeEntry(2, rt + 1, "sudo", "1",
                    "a : TTY=t ; PWD=/ ; USER=root ; COMMAND=/bin/false"));
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(specs, rt + 2));
                string probeOut = Path.Combine(Path.GetTempPath(), "jn_authwc_out_" + Guid.NewGuid().ToString("N"));
                var warnings = new List<string>();
                UacArtifactCsvDeriver.DeriveInto(dir, probeOut, warnings);
                string eventsCsv = Path.Combine(probeOut, ArtifactNames.UacJournalEventsCsv);
                if (!File.Exists(eventsCsv) ||
                    File.ReadAllText(eventsCsv).IndexOf("genuine-cron-marker-authwc", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("event row missing after auth wall-clock exhaustion");
                string warnText = string.Join(" | ", warnings.ToArray());
                if (warnText.IndexOf("auth parsing budget exhausted", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("auth exhaustion warning missing: " + warnText);
                TryDeleteDir(probeOut);
                return true;
            }
            finally
            {
                JournalWorkBudget.TestAuthWallClockSecondsOverride = null;
                JournalWorkBudget.TestAuthUnitShareOverride = null;
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_per_file_exhaustion_second_file_auth()
        {
            string pathA = @"C:\journal\a.journal";
            string pathB = @"C:\journal\b.journal";
            JournalWorkBudget.TestAuthPerFileUnitLimitOverride = 2;
            try
            {
                var budget = new JournalWorkBudget();
                JournalWorkBudget.SetCurrent(budget);
                JournalWorkBudget.SetLane(JournalBudgetLane.Auth);
                if (!budget.TryConsume(2, pathA))
                    throw new InvalidOperationException("first file consume failed");
                if (budget.CanContinue(pathA))
                    throw new InvalidOperationException("per-file limit did not block file a");
                if (!budget.CanContinue(pathB))
                    throw new InvalidOperationException("per-file exhaustion blocked file b");
                if (budget.AuthLaneExhausted)
                    throw new InvalidOperationException("per-file exhaustion marked global auth lane");
                return true;
            }
            finally
            {
                JournalWorkBudget.TestAuthPerFileUnitLimitOverride = null;
                JournalWorkBudget.SetCurrent(null);
            }
        }

        private static bool Journal_auth_pam_close_without_actor()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            var textCases = new[]
            {
                new { Program = "sshd[42]", Id = "sshd", Service = "sshd", User = "root",
                    Close = "pam_unix(sshd:session): session closed for user root" },
                new { Program = "sudo[9]", Id = "sudo", Service = "sudo", User = "bob",
                    Close = "pam_unix(sudo:session): session closed for user bob" },
                new { Program = "su[7]", Id = "su", Service = "su", User = "root",
                    Close = "pam_unix(su-l:session): session closed for user root" },
                new { Program = "login[3]", Id = "login", Service = "login", User = "carol",
                    Close = "pam_unix(login:session): session closed for user carol" },
            };
            foreach (var c in textCases)
            {
                UacArtifactCsvDeriver.UacAuthEventRow textRow;
                if (!UacArtifactCsvDeriver.TryParseAuthMessage(t, c.Program + ": " + c.Close, out textRow) ||
                    textRow.Action != "SessionClosed" || textRow.User != c.User)
                    throw new InvalidOperationException("text close failed: " + c.Service);
                UacArtifactCsvDeriver.UacAuthEventRow journalRow;
                if (!UacJournalAuthMessageParser.TryParse(t, c.Id, c.Close, out journalRow) ||
                    journalRow.Action != "SessionClosed" || journalRow.User != c.User)
                    throw new InvalidOperationException("journal close failed: " + c.Service);
            }
            return true;
        }

        private static bool Journal_auth_sudo_fields_ambiguous_unverified()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            const string body =
                "alice : TTY=pts/0 ; PWD=/tmp/a ; USER=root ; COMMAND=/bin/bash -i ; USER=nobody ; COMMAND=/usr/bin/id";
            UacArtifactCsvDeriver.UacAuthEventRow row;
            if (!UacJournalAuthMessageParser.TryParse(t, "sudo", body, out row))
                throw new InvalidOperationException("parse failed");
            var entry = new JournalParsedEntry();
            entry.Fields["_UID"] = "0";
            entry.Fields["_COMM"] = "sudo";
            entry.Fields["_EXE"] = "/usr/bin/sudo";
            entry.Fields["_TRANSPORT"] = "syslog";
            entry.EntryIndex = 7;
            UacJournalAuthOrigin.ApplyJournalColumns(entry, "sudo", @"C:\journal\system.journal", row);
            if (row.TargetUser.Length != 0)
                throw new InvalidOperationException("target=" + row.TargetUser);
            bool standaloneFlag = false;
            foreach (string field in row.Details.Split(new[] { " | " }, StringSplitOptions.None))
            {
                if (string.Equals(field, "fields_ambiguous=1", StringComparison.Ordinal))
                    standaloneFlag = true;
            }
            if (!standaloneFlag)
                throw new InvalidOperationException("fields_ambiguous is not a standalone Details field: " + row.Details);
            if (!string.Equals(row.Origin, "unverified", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("origin=" + row.Origin);
            return true;
        }

        private static bool Journal_auth_sudo_command_verbatim_trailing_space()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            const string cmd = "/bin/echo tail  ";
            string body = "alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=" + cmd;
            UacArtifactCsvDeriver.UacAuthEventRow textRow;
            if (!UacArtifactCsvDeriver.TryParseAuthMessage(t, "sudo: " + body, out textRow) ||
                textRow.CommandLine != cmd)
                throw new InvalidOperationException("text command=" + (textRow == null ? "" : textRow.CommandLine));
            UacArtifactCsvDeriver.UacAuthEventRow journalRow;
            if (!UacJournalAuthMessageParser.TryParse(t, "sudo", body, out journalRow) ||
                journalRow.CommandLine != cmd)
                throw new InvalidOperationException("journal command=" + (journalRow == null ? "" : journalRow.CommandLine));
            return true;
        }

        private static bool Journal_decoding_nul_tab_keeps_field()
        {
            string path = Path.Combine(Path.GetTempPath(), "jn_nultab_" + Guid.NewGuid().ToString("N") + ".journal");
            string dir = Path.Combine(Path.GetTempPath(), "jn_nultab_ing_" + Guid.NewGuid().ToString("N"));
            try
            {
                byte[] raw = Encoding.UTF8.GetBytes("probe\0\tvalue");
                File.WriteAllBytes(path, SyntheticJournalWriter.BuildEntryWithNulInField("MESSAGE", raw));
                JournalReadResult read = UacJournalReader.Read(path, null, 1);
                if (read.Entries.Count != 1 || !read.Entries[0].Fields.ContainsKey("MESSAGE"))
                    throw new InvalidOperationException("nul+tab message field lost");
                string message;
                read.Entries[0].Fields.TryGetValue("MESSAGE", out message);
                if (message == null || message.IndexOf("probe", StringComparison.Ordinal) < 0 ||
                    message.IndexOf("value", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("nul+tab message content wrong: " + (message ?? ""));

                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "33333333333333333333333333333333");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2026, 12, 7, 0, 0, 0);
                byte[] userPrefix = Encoding.UTF8.GetBytes("Failed password for ");
                byte[] userSuffix = Encoding.UTF8.GetBytes("root from 203.0.113.88 port 22 ssh2");
                byte[] userMid = new byte[] { (byte)'a', 0, (byte)'\t', (byte)'b' };
                var msg = new byte[userPrefix.Length + userMid.Length + userSuffix.Length];
                Buffer.BlockCopy(userPrefix, 0, msg, 0, userPrefix.Length);
                Buffer.BlockCopy(userMid, 0, msg, userPrefix.Length, userMid.Length);
                Buffer.BlockCopy(userSuffix, 0, msg, userPrefix.Length + userMid.Length, userSuffix.Length);
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildSshdTrustedEntryWithRawMessage(msg, 1, rt));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                string authCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacAuthEventsCsv);
                if (authCsv == null || !File.Exists(authCsv))
                    throw new InvalidOperationException("auth csv missing");
                string authText = File.ReadAllText(authCsv);
                if (authText.IndexOf("203.0.113.88", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("nul+tab auth row missing");
                Dictionary<string, string> authRow = CorrelationCsvHelper.ReadCsv(authCsv).FirstOrDefault(r =>
                    CorrelationCsvHelper.Get(r, "RemoteIP") == "203.0.113.88");
                if (authRow == null)
                    throw new InvalidOperationException("nul+tab auth row not found");
                if (CorrelationCsvHelper.Get(authRow, "TargetUser").Length != 0)
                    throw new InvalidOperationException("nul+tab target not empty");
                if (CorrelationCsvHelper.Get(authRow, "Details").IndexOf("user_suspicious=1", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("nul+tab user_suspicious missing");
                return true;
            }
            finally
            {
                TryDeleteFile(path);
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_sudo_malformed_field_region_emits_row()
        {
            SudoAuthLineParser.SudoParseResult r;
            string[] emit =
            {
                "alice : TTY=pts/0 ; PWD=/tmp/x ; y ; USER=root ; COMMAND=/bin/bash -i",
                "alice : TTY=pts/0 ; PWD=/tmp/x ; y ;  USER=root ; COMMAND=/bin/bash -i",
                "alice : TTY=pts/0 ; PWD=/tmp/x ; user=root ; USER=root ; COMMAND=/bin/bash -i",
                "alice : TTY=pts/0 ; PWD=/a ; TTY=pts/9 ; PWD=/b ; USER=root ; COMMAND=/bin/id"
            };
            foreach (string line in emit)
            {
                if (!SudoAuthLineParser.TryParseJournalBody(line, out r) || !r.FieldsAmbiguous ||
                    r.Target.Length != 0 || r.Command.IndexOf("/bin/", StringComparison.Ordinal) < 0 ||
                    r.RawFieldsHead.Length == 0)
                    throw new InvalidOperationException("expected ambiguous row: " + line);
            }
            if (SudoAuthLineParser.TryParseJournalBody(
                    "alice : sorry, try again ; PWD=/ ; USER=root ; COMMAND=/bin/id", out r))
                throw new InvalidOperationException("refused sudo parsed");
            return true;
        }

        private static bool Journal_auth_pam_dedup_distinct_evidence()
        {
            DateTime t = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            string openA = "sudo[9]: pam_unix(sudo:session): session opened for user root by (uid=1000)";
            string openB = "sudo[9]: pam_unix(sudo:session): session opened for user root by (uid=0)";
            UacArtifactCsvDeriver.UacAuthEventRow rowA;
            UacArtifactCsvDeriver.UacAuthEventRow rowB;
            if (!UacArtifactCsvDeriver.TryParseAuthMessage(t, openA, out rowA) ||
                !UacArtifactCsvDeriver.TryParseAuthMessage(t, openB, out rowB))
                throw new InvalidOperationException("pam open parse failed");
            string keyA = UacArtifactCsvDeriver.BuildAuthDedupKeyPublic(rowA);
            string keyB = UacArtifactCsvDeriver.BuildAuthDedupKeyPublic(rowB);
            if (string.Equals(keyA, keyB, StringComparison.Ordinal))
                throw new InvalidOperationException("distinct text pam actors deduped");
            if (!seen.Add(keyA) || !seen.Add(keyB))
                throw new InvalidOperationException("distinct text pam keys duplicate");
            string dupLine = openA;
            UacArtifactCsvDeriver.UacAuthEventRow rowDup;
            if (!UacArtifactCsvDeriver.TryParseAuthMessage(t, dupLine, out rowDup))
                throw new InvalidOperationException("pam dup parse failed");
            if (seen.Add(UacArtifactCsvDeriver.BuildAuthDedupKeyPublic(rowDup)))
                throw new InvalidOperationException("exact pam duplicate did not dedup");

            var journalA = new UacArtifactCsvDeriver.UacAuthEventRow();
            journalA.TimeUtc = "2026-01-01T12:00:00Z";
            journalA.Source = "sudo";
            journalA.Action = "SessionOpened";
            journalA.User = "root";
            journalA.JournalPath = @"C:\journal\a.journal";
            journalA.JournalEntryIndex = "1";
            journalA.Origin = "verified";
            var journalB = new UacArtifactCsvDeriver.UacAuthEventRow();
            journalB.TimeUtc = "2026-01-01T12:00:00Z";
            journalB.Source = "sudo";
            journalB.Action = "SessionOpened";
            journalB.User = "root";
            journalB.JournalPath = @"C:\journal\a.journal";
            journalB.JournalEntryIndex = "2";
            journalB.Origin = "verified";
            if (string.Equals(
                    UacArtifactCsvDeriver.BuildAuthDedupKeyPublic(journalA),
                    UacArtifactCsvDeriver.BuildAuthDedupKeyPublic(journalB),
                    StringComparison.Ordinal))
                throw new InvalidOperationException("distinct journal entry indexes deduped");
            return true;
        }

        private static bool Journal_work_budget_global_deadline_bounds_lanes()
        {
            string path = Path.Combine(Path.GetTempPath(), "jn_globalwc_" + Guid.NewGuid().ToString("N") + ".journal");
            JournalWorkBudget.TestWallClockSecondsOverride = 1;
            JournalWorkBudget.TestAuthWallClockSecondsOverride = 1;
            try
            {
                var one = new List<SyntheticJournalWriter.EntrySpec>
                {
                    MakeEntry(1, JournalUsec(2026, 6, 1, 0, 0, 0), "cron", "1", "tick"),
                    MakeEntry(2, JournalUsec(2026, 6, 1, 0, 0, 1), "cron", "1", "tick2")
                };
                File.WriteAllBytes(path, SyntheticJournalWriter.BuildRegular(one, one[1].RealtimeUsec));

                var budget = new JournalWorkBudget();
                budget.StartWallClockIfNeeded();
                JournalWorkBudget.SetCurrent(budget);
                JournalWorkBudget.SetLane(JournalBudgetLane.Auth);
                System.Threading.Thread.Sleep(1100);
                budget.TryConsume(1, path);
                JournalWorkBudget.SetLane(JournalBudgetLane.Event);
                if (budget.CanContinue())
                    throw new InvalidOperationException("event lane continued after global wall-clock deadline");
                JournalReadResult read = UacJournalReader.Read(path, null, 5);
                var warnings = new List<string>();
                budget.EmitPendingWarnings(warnings);
                string warnText = string.Join(" | ", warnings.ToArray());
                if (warnText.IndexOf("budget", StringComparison.OrdinalIgnoreCase) < 0 &&
                    !read.Truncated && !budget.Exhausted)
                    throw new InvalidOperationException("global deadline did not record partial stop: " + warnText);
                return read != null;
            }
            finally
            {
                JournalWorkBudget.TestWallClockSecondsOverride = null;
                JournalWorkBudget.TestAuthWallClockSecondsOverride = null;
                JournalWorkBudget.SetCurrent(null);
                TryDeleteFile(path);
            }
        }

        private static bool Journal_auth_sudo_duplicate_tty_field_ambiguous()
        {
            SudoAuthLineParser.SudoParseResult r;
            const string line = "alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh ; TTY=pts/9";
            if (!SudoAuthLineParser.TryParseJournalBody(line, out r) || !r.FieldsAmbiguous || r.Target.Length != 0)
                throw new InvalidOperationException("duplicate TTY in command should be ambiguous");
            return true;
        }

        private static bool Journal_auth_text_sudo_ambiguous_low_confidence()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_txtamb_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                Directory.CreateDirectory(Path.Combine(dir, "[root]", "var", "log"));
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-05-01 10:00:00 +0000 INF Unix-like Artifacts Collector\r\n",
                    new UTF8Encoding(false));
                const string body = "alice : TTY=pts/0 ; PWD=/tmp/x ; y ; USER=root ; COMMAND=/bin/id";
                File.WriteAllText(Path.Combine(dir, "[root]", "var", "log", "auth.log"),
                    "May  1 10:00:00 host sudo: " + body + "\r\n",
                    new UTF8Encoding(false));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                FactStore store = FactStore.BuildFromCase(c);
                Fact fact = store.Facts.FirstOrDefault(f =>
                    f.Source == UacAuthEventNormalizer.SourceName &&
                    f.Details.IndexOf("fields_ambiguous=1", StringComparison.Ordinal) >= 0);
                if (fact == null || fact.TimeConfidence != FactTimeMetadata.LowConfidence)
                    throw new InvalidOperationException("ambiguous text sudo confidence");
                string authCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacAuthEventsCsv);
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(authCsv);
                if (rows.Count != 1 || CorrelationCsvHelper.Get(rows[0], "Origin") != "unverified")
                    throw new InvalidOperationException("ambiguous text sudo origin");
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_sudo_trailing_space_authlog_ingest()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_sudotrail_" + Guid.NewGuid().ToString("N"));
            try
            {
                const string cmd = "/bin/echo tail  ";
                Directory.CreateDirectory(dir);
                Directory.CreateDirectory(Path.Combine(dir, "[root]", "var", "log"));
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-05-01 10:00:00 +0000 INF Unix-like Artifacts Collector\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, "[root]", "var", "log", "auth.log"),
                    "May  1 10:00:00 host sudo: alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=" + cmd + "\r\n" +
                    "2026-05-01T10:00:05+00:00 host sudo: bob : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=" + cmd + "\r\n" +
                    "2026-05-01T10:00:06.123456+00:00 host sudo: carol : TTY=pts/2 ; PWD=/tmp ; USER=root ; COMMAND=" + cmd + "\r\n" +
                    "2026-05-01T10:00:06,5+00:00 host sudo: erin : TTY=pts/4 ; PWD=/tmp ; USER=root ; COMMAND=" + cmd + "\r\n" +
                    "2026-05-01 10:00:07 +0000 host sudo: dave : TTY=pts/3 ; PWD=/tmp ; USER=root ; COMMAND=" + cmd + "\r\n",
                    new UTF8Encoding(false));
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                string authCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacAuthEventsCsv);
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(authCsv);
                if (rows.Count != 5)
                    throw new InvalidOperationException("authlog rows=" + rows.Count);
                foreach (Dictionary<string, string> r in rows)
                {
                    if (CorrelationCsvHelper.Get(r, "CommandLine") != cmd)
                        throw new InvalidOperationException("authlog command (syslog or ISO)=[" + CorrelationCsvHelper.Get(r, "CommandLine") + "]");
                }
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_decoding_invalid_utf8_ff_tab_binary()
        {
            // Invalid UTF-8 in a kept field is no longer discarded: it is decoded with U+FFFD and
            // flagged, so a genuine sudo MESSAGE with a raw-byte PWD still yields a (downgraded) row.
            string path = Path.Combine(Path.GetTempPath(), "jn_fftab_" + Guid.NewGuid().ToString("N") + ".journal");
            try
            {
                byte[] raw = new byte[] { 0xFF, (byte)'\t', (byte)'x' };
                File.WriteAllBytes(path, SyntheticJournalWriter.BuildEntryWithNulInField("MESSAGE", raw));
                JournalReadResult read = UacJournalReader.Read(path, null, 1);
                if (read.Entries.Count != 1)
                    throw new InvalidOperationException("entries=" + read.Entries.Count);
                JournalParsedEntry e = read.Entries[0];
                string message;
                if (!e.Fields.TryGetValue("MESSAGE", out message))
                    throw new InvalidOperationException("invalid utf8 message field dropped");
                if (message.IndexOf('\uFFFD') < 0 || message.IndexOf('x') < 0)
                    throw new InvalidOperationException("message not leniently decoded: " + message);
                if (!e.InvalidUtf8FieldNames.Contains("MESSAGE") || e.InvalidUtf8Fields != 1)
                    throw new InvalidOperationException("invalid_utf8 flag missing");
                return true;
            }
            finally
            {
                TryDeleteFile(path);
            }
        }

        private static bool Journal_invalid_utf8_shared_message_end_to_end()
        {
            // Two entries share one MESSAGE object, so the second read is a data-field cache hit.
            string dir = Path.Combine(Path.GetTempPath(), "jn_badutf_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b");
                Directory.CreateDirectory(jd);
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildSharedInvalidUtf8SudoMessage(JournalUsec(2026, 5, 1, 10, 0, 0)));
                string outDir = Path.Combine(Path.GetTempPath(), "jn_badutf_out_" + Guid.NewGuid().ToString("N"));
                var warnings = new List<string>();
                UacArtifactCsvDeriver.DeriveInto(dir, outDir, warnings);
                try
                {
                    List<Dictionary<string, string>> events = CorrelationCsvHelper.ReadCsv(Path.Combine(outDir, ArtifactNames.UacJournalEventsCsv));
                    if (events.Count != 2)
                        throw new InvalidOperationException("events=" + events.Count);
                    foreach (Dictionary<string, string> ev in events)
                    {
                        if (CorrelationCsvHelper.Get(ev, "Details").IndexOf("invalid_utf8_fields=1", StringComparison.Ordinal) < 0)
                            throw new InvalidOperationException("event flag missing: " + CorrelationCsvHelper.Get(ev, "Details"));
                    }
                    List<Dictionary<string, string>> auth = CorrelationCsvHelper.ReadCsv(Path.Combine(outDir, ArtifactNames.UacAuthEventsCsv));
                    if (auth.Count != 2)
                        throw new InvalidOperationException("auth rows=" + auth.Count);
                    foreach (Dictionary<string, string> a in auth)
                    {
                        if (CorrelationCsvHelper.Get(a, "Origin") != "unverified")
                            throw new InvalidOperationException("origin=" + CorrelationCsvHelper.Get(a, "Origin"));
                        if ((" | " + CorrelationCsvHelper.Get(a, "Details") + " | ").IndexOf(" | invalid_utf8=1 | ", StringComparison.Ordinal) < 0)
                            throw new InvalidOperationException("auth flag missing: " + CorrelationCsvHelper.Get(a, "Details"));
                    }
                }
                finally
                {
                    TryDeleteDir(outDir);
                }
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_cap_keeps_verified_over_forged_flood()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_capver_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2026, 5, 1, 10, 0, 0);
                var specs = new List<SyntheticJournalWriter.EntrySpec>
                {
                    // Oldest: a genuine verified sshd login (uid 0, comm sshd).
                    MakeEntry(1, rt, "sshd", "100", "Accepted password for alice from 192.0.2.10 port 22 ssh2"),
                };
                for (int i = 0; i < 6; i++)
                {
                    // Newer: forged sudo lines (no trusted _EXE/_COMM metadata) -> unverified rows.
                    SyntheticJournalWriter.EntrySpec forged = MakeEntry((ulong)(i + 2), rt + (ulong)(i + 1) * 1000000UL, "sudo", "200",
                        "mallory : TTY=pts/" + i.ToString(CultureInfo.InvariantCulture) + " ; PWD=/ ; USER=root ; COMMAND=/bin/true");
                    forged.Fields["_UID"] = "1000";
                    forged.Fields["_COMM"] = "logger";
                    forged.Fields["_EXE"] = "/usr/bin/logger";
                    specs.Add(forged);
                }
                File.WriteAllBytes(Path.Combine(jd, "system.journal"), SyntheticJournalWriter.BuildRegular(specs, rt + 7000000UL));
                var warnings = new List<string>();
                var seen = new HashSet<string>(StringComparer.Ordinal);
                using (var buffer = new MemoryStream())
                using (var sw = new StreamWriter(buffer, new UTF8Encoding(false)))
                {
                    int written = UacJournalAuthDeriver.AppendAuthRowsFromJournals(dir, sw, seen, 0, 3, warnings);
                    sw.Flush();
                    string text = Encoding.UTF8.GetString(buffer.ToArray());
                    if (written != 3)
                        throw new InvalidOperationException("written=" + written);
                    if (text.IndexOf("192.0.2.10", StringComparison.Ordinal) < 0)
                        throw new InvalidOperationException("verified row pushed out by forged flood: " + text);
                }
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_auth_sudo_split_long_pwd_truncated_row()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            string first = "   alice : TTY=pts/0 ; PWD=/tmp/" + new string('d', 900);
            UacArtifactCsvDeriver.UacAuthEventRow row;
            if (!UacJournalAuthMessageParser.TryParse(t, "sudo", first.Trim(), out row))
                throw new InvalidOperationException("truncated first piece dropped");
            var entry = new JournalParsedEntry();
            entry.Fields["_UID"] = "1000";
            entry.Fields["_COMM"] = "sudo";
            entry.Fields["_EXE"] = "/usr/bin/sudo";
            entry.Fields["_TRANSPORT"] = "syslog";
            UacJournalAuthOrigin.ApplyJournalColumns(entry, "sudo", @"C:\journal\system.journal", row);
            if (row.Origin != "unverified" || row.TargetUser.Length != 0)
                throw new InvalidOperationException("origin=" + row.Origin + " target=" + row.TargetUser);
            string d = " | " + row.Details + " | ";
            if (d.IndexOf(" | truncated=1 | ", StringComparison.Ordinal) < 0 || d.IndexOf(" | fields_ambiguous=1 | ", StringComparison.Ordinal) < 0)
                throw new InvalidOperationException("flags missing: " + row.Details);
            UacArtifactCsvDeriver.UacAuthEventRow refused;
            if (UacJournalAuthMessageParser.TryParse(t, "sudo", "alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root", out refused))
                throw new InvalidOperationException("refused line without TTY head must stay dropped");
            return true;
        }

        private static bool Journal_auth_sudo_invalid_utf8_unverified()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            const string body = "alice : TTY=pts/0 ; PWD=/tmp/\uFFFD ; USER=root ; COMMAND=/bin/bash -i";
            UacArtifactCsvDeriver.UacAuthEventRow row;
            if (!UacJournalAuthMessageParser.TryParse(t, "sudo", body, out row))
                throw new InvalidOperationException("parse failed");
            var entry = new JournalParsedEntry();
            entry.Fields["_UID"] = "1000";
            entry.Fields["_COMM"] = "sudo";
            entry.Fields["_EXE"] = "/usr/bin/sudo";
            entry.Fields["_TRANSPORT"] = "syslog";
            entry.EntryIndex = 3;
            entry.InvalidUtf8Fields = 1;
            entry.InvalidUtf8FieldNames.Add("MESSAGE");
            UacJournalAuthOrigin.ApplyJournalColumns(entry, "sudo", @"C:\journal\system.journal", row);
            if (!string.Equals(row.Origin, "unverified", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("origin=" + row.Origin);
            bool flag = false;
            foreach (string field in row.Details.Split(new[] { " | " }, StringSplitOptions.None))
            {
                if (field == "invalid_utf8=1")
                    flag = true;
            }
            if (!flag)
                throw new InvalidOperationException("invalid_utf8 not a standalone field: " + row.Details);
            if (row.CommandLine != "/bin/bash -i")
                throw new InvalidOperationException("command=" + row.CommandLine);
            return true;
        }

        private static bool Journal_auth_ssh_suspicious_raw_user_target_empty()
        {
            DateTime t = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            const string line =
                "Invalid user admin from 6.6.6.7 port 22 ssh2 from 203.0.113.50 port 5 ssh2";
            UacArtifactCsvDeriver.UacAuthEventRow row;
            if (!UacArtifactCsvDeriver.TryParseAuthMessage(t, "sshd[1]: " + line, out row))
                throw new InvalidOperationException("parse failed");
            if (row.TargetUser.Length != 0)
                throw new InvalidOperationException("target=" + row.TargetUser);
            if (row.Details.IndexOf("user_suspicious=1", StringComparison.Ordinal) < 0)
                throw new InvalidOperationException("suspicious flag missing");
            if (row.Details.IndexOf("raw_user=", StringComparison.Ordinal) < 0)
                throw new InvalidOperationException("raw_user missing: " + row.Details);
            return true;
        }

        private static bool Journal_auth_sub_budget_keeps_events()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_authsub_" + Guid.NewGuid().ToString("N"));
            JournalWorkBudget.TestAuthUnitShareOverride = 80;
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "19191919191919191919191919191919");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2026, 11, 1, 0, 0, 0);
                var specs = new List<SyntheticJournalWriter.EntrySpec>
                {
                    MakeEntry(1, rt, "cron", "1", "genuine-cron-marker"),
                };
                for (int i = 0; i < 40; i++)
                {
                    string pad = new string(' ', 200);
                    specs.Add(MakeEntry((ulong)(i + 2), rt + (ulong)(i + 1), "sudo", "1",
                        "a : TTY=t ; PWD=/ ; USER=" + pad + "x ; COMMAND=/bin/false"));
                }
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildRegular(specs, rt + 41));
                string probeOut = Path.Combine(Path.GetTempPath(), "jn_authsub_out_" + Guid.NewGuid().ToString("N"));
                var warnings = new List<string>();
                UacArtifactCsvDeriver.DeriveInto(dir, probeOut, warnings);
                string eventsCsv = Path.Combine(probeOut, ArtifactNames.UacJournalEventsCsv);
                if (!File.Exists(eventsCsv) || File.ReadAllText(eventsCsv).IndexOf("genuine-cron-marker", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("genuine event row missing");
                string warnText = string.Join(" | ", warnings.ToArray());
                if (warnText.IndexOf("auth parsing budget exhausted", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("auth exhaustion warning missing: " + warnText);
                TryDeleteDir(probeOut);
                return true;
            }
            finally
            {
                JournalWorkBudget.TestAuthUnitShareOverride = null;
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_global_budget_skips_remaining_files()
        {
            string dir = Path.Combine(Path.GetTempPath(), "jn_glob_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string jd = Path.Combine(dir, "[root]", "var", "log", "journal", "19191919191919191919191919191919");
                Directory.CreateDirectory(jd);
                ulong rt = JournalUsec(2026, 8, 1, 0, 0, 0);
                File.WriteAllBytes(Path.Combine(jd, "system.journal"),
                    SyntheticJournalWriter.BuildCompactCacheFillDos(200, 1024, 2, rt));
                File.WriteAllBytes(Path.Combine(jd, "system@a-" + rt.ToString("X16", CultureInfo.InvariantCulture) + ".journal~"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec>
                    {
                        MakeEntry(1, rt, "cron", "1", "file-b")
                    }, rt));
                File.WriteAllBytes(Path.Combine(jd, "system@b-" + (rt + 1).ToString("X16", CultureInfo.InvariantCulture) + ".journal~"),
                    SyntheticJournalWriter.BuildRegular(new List<SyntheticJournalWriter.EntrySpec>
                    {
                        MakeEntry(1, rt + 1, "cron", "1", "file-c")
                    }, rt + 1));
                JournalWorkBudget.TestUnitLimitOverride = 5000;
                string probeOut = Path.Combine(Path.GetTempPath(), "jn_glob_out_" + Guid.NewGuid().ToString("N"));
                var warnings = new List<string>();
                UacArtifactCsvDeriver.DeriveInto(dir, probeOut, warnings);
                string warnText = string.Join(" | ", warnings.ToArray());
                if (warnText.IndexOf("system@a-", StringComparison.OrdinalIgnoreCase) < 0 ||
                    warnText.IndexOf("system@b-", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("skipped files not warned: " + warnText);
                TryDeleteDir(probeOut);
                return true;
            }
            finally
            {
                JournalWorkBudget.TestUnitLimitOverride = null;
                TryDeleteDir(dir);
            }
        }

        private static bool Journal_real_validation_auth_and_events()
        {
            string realRoot = @"C:\Users\Sharlotlot\AppData\Local\Temp\claude\s\068077949860\scratchpad\jvalid\real";
            if (!Directory.Exists(realRoot))
                return true;
            try
            {
                CaseData c = CaseManager.LoadCaseFromFolder(realRoot);
                string authCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacAuthEventsCsv);
                string eventsCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacJournalEventsCsv);
                int authRows = CountCsvDataRows(authCsv);
                int eventRows = CountCsvDataRows(eventsCsv);
                if (eventRows != 332)
                    throw new InvalidOperationException("UacJournalEvent=" + eventRows.ToString(CultureInfo.InvariantCulture));
                DateTime probeTime = new DateTime(2022, 10, 24, 4, 0, 0, DateTimeKind.Utc);
                UacArtifactCsvDeriver.UacAuthEventRow probeRow;
                if (!UacJournalAuthMessageParser.TryParse(probeTime, "su",
                    "pam_unix(su-l:session): session opened for user root(uid=0) by (uid=0)", out probeRow))
                    throw new InvalidOperationException("pam session parser probe failed");
                if (authRows != 15)
                {
                    string journalGlob = Path.Combine(realRoot, "[root]", "var", "log", "journal",
                        "0123456789abcdef0123456789abcdef", "system.journal");
                    int parsed = 0;
                    UacJournalReader.Read(journalGlob, delegate(JournalParsedEntry entry)
                    {
                        string identifier;
                        entry.Fields.TryGetValue("SYSLOG_IDENTIFIER", out identifier);
                        if (string.IsNullOrEmpty(identifier))
                            entry.Fields.TryGetValue("_COMM", out identifier);
                        string message;
                        if (!entry.Fields.TryGetValue("MESSAGE", out message))
                            return false;
                        DateTime parsedTime;
                        if (!DateTime.TryParse(entry.TimeUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out parsedTime))
                            parsedTime = probeTime;
                        UacArtifactCsvDeriver.UacAuthEventRow row;
                        if (UacJournalAuthMessageParser.TryParse(parsedTime, identifier, message, out row))
                            parsed++;
                        return false;
                    }, int.MaxValue);
                    throw new InvalidOperationException("UacAuth=" + authRows.ToString(CultureInfo.InvariantCulture) +
                        " parsed_on_system=" + parsed.ToString(CultureInfo.InvariantCulture) +
                        " csv=" + (File.Exists(authCsv) ? File.ReadAllText(authCsv).Substring(0, Math.Min(400, File.ReadAllText(authCsv).Length)) : ""));
                }
                return true;
            }
            finally
            {
            }
        }


        private static string Round3Journal(string dir, List<string> warnings)
        {
            using (var buffer = new MemoryStream())
            using (var sw = new StreamWriter(buffer, new UTF8Encoding(false)))
            {
                UacJournalAuthDeriver.AppendAuthRowsFromJournals(dir, sw, new HashSet<string>(), 0, 10, warnings);
                sw.Flush();
                return Encoding.UTF8.GetString(buffer.ToArray());
            }
        }

        private static JournalParsedEntry SiblingEntry(string message, string pid, bool trusted)
        {
            var entry = new JournalParsedEntry { BootId = "boot", Seqnum = 1 };
            entry.Fields["_UID"] = "1001";
            entry.Fields["_PID"] = pid;
            entry.Fields["_COMM"] = trusted ? "sudo" : "logger";
            entry.Fields["_EXE"] = trusted ? "/usr/bin/sudo" : "/usr/bin/logger";
            entry.Fields["_TRANSPORT"] = "syslog";
            entry.Fields["MESSAGE"] = message;
            return entry;
        }

        private static bool Sudo_round4_streaming()
        {
            for (int scenario = 0; scenario < 13; scenario++)
            {
                var tracker = new UacJournalAuthDeriver.SequenceTracker();
                var head = SiblingEntry("alice : PWD=/ ; USER=root ; COMMAND=/head", "1", true); head.Seqnum = 100;
                var tail = SiblingEntry("alice : (command continued) /real", "1", true); tail.Seqnum = scenario == 2 ? 99UL : 101UL;
                if (scenario == 1 || scenario == 8) tail.Fields["_UID"] = "1002";
                if (scenario == 3) tail.Fields.Remove("_COMM");
                if (scenario == 4) tail.Fields.Remove("MESSAGE");
                if (scenario == 5) tail.Fields["MESSAGE"] = "bob : (command continued) /real";
                if (scenario == 6) tail.ClippedFieldNames.Add("MESSAGE");
                if (scenario == 7) tail.InvalidUtf8FieldNames.Add("MESSAGE");
                if (scenario == 8) tail.Fields.Remove("_EXE");
                if (scenario == 9) head.Fields["_UID"] = "1002";
                if (scenario == 10) { head.BinaryFields = 1; head.CompressedFields = 1; }
                if (scenario == 11) { tail.Fields["_COMM"] = "logger"; tail.Fields["_EXE"] = "/usr/bin/logger"; }
                if (scenario == 12)
                {
                    var refusal = SiblingEntry("alice : command not allowed", "1", true); refusal.Seqnum = 101;
                    tracker.Observe(refusal, 0, "d"); tail.Seqnum = 102;
                }
                tracker.Observe(tail, 0, "d");
                var old = SiblingEntry("alice : PWD=/ ; USER=root ; COMMAND=/old", "1", true); old.Seqnum = 50;
                var oldRecord = tracker.Observe(old, 1, "d");
                var record = tracker.Observe(head, 2, "d");
                var pam = SiblingEntry("pam_sss(sudo:auth): message", "1", true); pam.Seqnum = 100; pam.InvalidUtf8FieldNames.Add("MESSAGE"); tracker.Observe(pam, 2, "d");
                var audit = SiblingEntry("audit boundary", "1", true); audit.Seqnum = 100; audit.Fields["_TRANSPORT"] = "audit"; tracker.Observe(audit, 2, "d");
                tracker.Link();
                var row = new UacArtifactCsvDeriver.UacAuthEventRow { User = "alice", TargetUser = "root", Origin = "verified", JournalUid = head.Fields["_UID"], Details = "" };
                tracker.Apply(record, row, head.Seqnum, false);
                bool unaffected = scenario == 1 || scenario == 2 || scenario == 8 || scenario == 9 || scenario == 12;
                if ((row.Origin == "verified") != unaffected) throw new Exception("sequence scenario " + scenario);
                if ((scenario == 3 || scenario == 11) && (row.TargetUser != "root" || !row.Details.Contains("continuation_unchecked=1") || row.Details.Contains("continuation="))) throw new Exception("weak piece");
                if (scenario >= 4 && scenario <= 7 && (!row.Details.Contains("continuation_unreadable=1") || row.Details.Contains("continuation="))) throw new Exception("unreadable piece");
                if (scenario == 0 && oldRecord.Matched) throw new Exception("new piece affected old command");
            }
            var forged = new UacJournalAuthDeriver.SequenceTracker();
            var timer = Stopwatch.StartNew();
            for (int i = 0; i < 4000; i++)
            {
                forged.Observe(SiblingEntry("alice : (command continued) forged", "1", false), 0, "d");
                if (forged.Observe(SiblingEntry("alice : PWD=/ ; USER=root ; COMMAND=/forged", "1", false), 0, "d") != null)
                    throw new Exception("untrusted linking");
            }
            if (timer.Elapsed.TotalSeconds > 3 || forged.Overflow) throw new Exception("untrusted flood exceeded bound");
            var mixed = new UacJournalAuthDeriver.SequenceTracker();
            var mixedHead = SiblingEntry("alice : PWD=/ ; USER=root ; COMMAND=/head", "1", true);
            var mixedRecord = mixed.Observe(mixedHead, 0, "d");
            var weak = SiblingEntry("mallory : (command continued) HIDDEN", "1", true); weak.Seqnum = 2; weak.Fields.Remove("_COMM"); mixed.Observe(weak, 0, "d");
            var strong = SiblingEntry("alice : (command continued) /real", "1", true); strong.Seqnum = 3; mixed.Observe(strong, 0, "d");
            mixed.Link();
            var mixedRow = new UacArtifactCsvDeriver.UacAuthEventRow { User = "alice", TargetUser = "root", Origin = "verified", JournalUid = "1001", Details = "" };
            mixed.Apply(mixedRecord, mixedRow, 1, false);
            if (mixedRow.TargetUser != "" || !mixedRow.Details.Contains("/real") || mixedRow.Details.Contains("HIDDEN") ||
                !mixedRow.Details.Contains("continuation_unchecked=1") || mixedRow.Details.Contains("continuation_unreadable")) throw new Exception("weak piece suppressed trusted evidence");
            var folded = new UacJournalAuthDeriver.SequenceTracker();
            try
            {
                UacJournalAuthDeriver.TestMaxContinuationsOverride = 2;
                var head = SiblingEntry("alice : PWD=/ ; USER=root ; COMMAND=/head", "1", true);
                var record = folded.Observe(head, 0, "d");
                for (int i = 0; i < 5000; i++)
                {
                    var piece = SiblingEntry("alice : (command continued) " + (i == 0 ? "FIRST%|" : i == 4999 ? "LAST%|" : new string('x', 100)), "1", true);
                    piece.Seqnum = (ulong)i + 2; folded.Observe(piece, 0, "d");
                }
                folded.Link();
                if (folded.Overflow || !record.Text.StartsWith("FIRST%25%7C") || !record.Text.EndsWith("LAST%25%7C") || record.Text.Length > 1027)
                    throw new Exception("folded piece cap or first/last evidence");
            }
            finally { UacJournalAuthDeriver.TestMaxContinuationsOverride = null; }
            var capped = new UacJournalAuthDeriver.SequenceTracker();
            var other = SiblingEntry("alice : PWD=/ ; USER=root ; COMMAND=/other", "1", true); other.Fields["_UID"] = "1002";
            var otherRecord = capped.Observe(other, 0, "d");
            for (int i = 0; i < 60000; i++)
            {
                var e = SiblingEntry("alice : PWD=/ ; USER=root ; COMMAND=/head", "1", true); e.Seqnum = (ulong)i * 2 + 2;
                capped.Observe(e, 0, "d"); e.Seqnum++; e.Fields.Remove("MESSAGE"); capped.Observe(e, 0, "d");
            }
            capped.Link();
            var unaffectedRow = new UacArtifactCsvDeriver.UacAuthEventRow { User = "alice", TargetUser = "root", Origin = "verified", JournalUid = "1002", Details = "" };
            capped.Apply(otherRecord, unaffectedRow, 1, false);
            if (!capped.Overflow || unaffectedRow.Origin != "verified") throw new Exception("UID cap isolation");
            var oldRow = new UacArtifactCsvDeriver.UacAuthEventRow { User = "alice", TargetUser = "root", Origin = "verified", JournalUid = "1001", Details = "" };
            capped.Apply(null, oldRow, 1, false);
            if (!oldRow.Details.Contains("continuation_unchecked=1")) throw new Exception("UID cap did not mark old row");
            var newerRow = new UacArtifactCsvDeriver.UacAuthEventRow { User = "alice", TargetUser = "root", Origin = "verified", JournalUid = "1001", Details = "" };
            capped.Apply(new UacJournalAuthDeriver.SequenceRecord { Seqnum = 200000 }, newerRow, 200000, false);
            if (newerRow.Origin != "verified") throw new Exception("UID cap marked newer row");
            try
            {
                UacJournalAuthDeriver.TestMaxTotalRecordsOverride = 2;
                var total = new UacJournalAuthDeriver.SequenceTracker();
                var head = SiblingEntry("alice : PWD=/ ; USER=root ; COMMAND=/head", "1", true);
                var record = total.Observe(head, 0, "d");
                var tail = SiblingEntry("alice : (command continued) /real", "1", true); tail.Seqnum = 2; total.Observe(tail, 0, "d");
                var dropped = SiblingEntry("alice : PWD=/ ; USER=root ; COMMAND=/dropped", "2", true); dropped.Seqnum = 3; total.Observe(dropped, 0, "d");
                total.Link();
                var matched = new UacArtifactCsvDeriver.UacAuthEventRow { User = "alice", TargetUser = "root", Origin = "verified", JournalUid = "1001", Details = "" };
                total.Apply(record, matched, 1, false);
                if (!matched.Details.Contains("continuation=/real")) throw new Exception("total cap lost a stored continuation");
                var droppedRow = new UacArtifactCsvDeriver.UacAuthEventRow { User = "alice", TargetUser = "root", Origin = "verified", JournalUid = "1001", Details = "" };
                total.Apply(null, droppedRow, 3, false);
                if (!droppedRow.Details.Contains("continuation_unchecked=1")) throw new Exception("total cap missed dropped row");
                total.Apply(new UacJournalAuthDeriver.SequenceRecord { Seqnum = 1 }, unaffectedRow, 1, false);
                if (unaffectedRow.Origin != "verified") throw new Exception("total cap changed another UID");
            }
            finally { UacJournalAuthDeriver.TestMaxTotalRecordsOverride = null; }
            string bounded = UacJournalAuthDeriver.ContinuationText.Bound(new string('a', 511) + "\U0001F600" + new string('b', 1022) + "\U0001F600" + new string('c', 511));
            if (bounded.Any(char.IsSurrogate)) throw new Exception("journal surrogate cut");
            var textRow = new UacArtifactCsvDeriver.UacAuthEventRow { Details = "", TargetUser = "root" };
            SudoAuthLineParser.MarkContinuation(textRow, new string('a', 1023) + "\U0001F600");
            if (textRow.Details.Any(char.IsSurrogate)) throw new Exception("text surrogate cut");
            var escapedRow = new UacArtifactCsvDeriver.UacAuthEventRow { Details = "", TargetUser = "root" };
            SudoAuthLineParser.MarkContinuation(escapedRow, "%" + new string('a', 1020) + "\U0001F600");
            if (escapedRow.Details.Any(char.IsSurrogate)) throw new Exception("escaped text surrogate cut");
            textRow.JournalPath = "system.journal"; textRow.JournalEntryIndex = "1"; textRow.Action = "SudoCommand";
            if (UacArtifactCsvDeriver.BuildAuthDedupKeyPublic(textRow).Contains("continuation")) throw new Exception("journal dedup retains message");
            var catalog = new List<JournalFileCatalog.JournalFileInfo> {
                new JournalFileCatalog.JournalFileInfo { FullPath = "system@100-ffff.journal~" },
                new JournalFileCatalog.JournalFileInfo { FullPath = "system@200-0001.journal~" },
                new JournalFileCatalog.JournalFileInfo { FullPath = "system@abc-1-150.journal" } };
            foreach (var file in catalog) file.SourcePath = file.FullPath;
            catalog = JournalFileCatalog.Select(catalog, null, true);
            if (!catalog[0].FullPath.Contains("@200-") || !catalog[1].FullPath.Contains("-150.")) throw new Exception("dirty ordering");
            string dir = Path.Combine(Path.GetTempPath(), "sudo_r4_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                ulong rt = JournalUsec(2026, 5, 1, 10, 0, 0);
                var genuine = MakeEntry(1, rt, "sudo", "12", "alice : PWD=/ ; USER=bob ; COMMAND=/genuine");
                var continued = MakeEntry(2, rt + 1, "sudo", "12", "alice : (command continued) /real");
                var entries = new List<SyntheticJournalWriter.EntrySpec> { genuine, continued };
                for (int i = 0; i < 30; i++)
                {
                    var fake = MakeEntry((ulong)i + 3, rt + (ulong)i + 2, "sudo", "9", "alice : PWD=/ ; USER=root ; COMMAND=/fake" + i);
                    fake.Fields["_COMM"] = "logger"; fake.Fields["_EXE"] = "/usr/bin/logger";
                    entries.Add(fake);
                }
                File.WriteAllBytes(Path.Combine(dir, "system@a-1-1.journal"), SyntheticJournalWriter.BuildRegular(entries, rt + 40));
                using (var buffer = new MemoryStream())
                using (var writer = new StreamWriter(buffer))
                {
                    UacJournalAuthDeriver.AppendAuthRowsFromJournals(dir, writer, new HashSet<string>(), 0, 1, new List<string>());
                    writer.Flush();
                    if (!Encoding.UTF8.GetString(buffer.ToArray()).Contains("/genuine")) throw new Exception("logger evicted genuine downgraded row");
                }
                File.WriteAllBytes(Path.Combine(dir, "system@a-1-1.journal"), SyntheticJournalWriter.BuildRegular(new[] { genuine }, rt));
                genuine.Fields.Remove("_PID");
                File.WriteAllBytes(Path.Combine(dir, "system@a-1-1.journal"), SyntheticJournalWriter.BuildRegular(new[] { genuine }, rt));
                if (!Round3Journal(dir, new List<string>()).Contains("continuation_unchecked=1")) throw new Exception("missing PID stayed verified");
                genuine.Fields["_PID"] = "12";
                File.WriteAllBytes(Path.Combine(dir, "system@a-1-1.journal"), SyntheticJournalWriter.BuildRegular(new[] { genuine }, rt));
                File.WriteAllText(Path.Combine(dir, "system.journal"), "invalid");
                if (!Round3Journal(dir, new List<string>()).Contains("continuation_unchecked=1")) throw new Exception("unread newer family not detected");
                File.Delete(Path.Combine(dir, "system.journal"));
                entries.Clear();
                for (int i = 0; i < 5000; i++)
                {
                    entries.Add(MakeEntry((ulong)(i * 2 + 1), rt + (ulong)(i * 2), "sudo", "12", "alice : PWD=/ ; USER=bob ; COMMAND=/long" + i));
                    entries.Add(MakeEntry((ulong)(i * 2 + 2), rt + (ulong)(i * 2 + 1), "sudo", "12", "alice : (command continued) /real" + i));
                }
                entries.Add(MakeEntry(10001, rt + 10001, "sudo", "12", "alice : PWD=/ ; USER=root ; COMMAND=/short"));
                File.WriteAllBytes(Path.Combine(dir, "system@a-1-1.journal"), SyntheticJournalWriter.BuildRegular(entries, rt + 10001));
                try
                {
                    UacJournalAuthDeriver.TestMaxContinuationsOverride = 2;
                    string csv = Round3Journal(dir, new List<string>());
                    if (!csv.Split('\n').Any(line => line.Contains("/short") && line.Contains("\"verified\"")))
                        throw new Exception("5000 completed commands caused global downgrade");
                }
                finally { UacJournalAuthDeriver.TestMaxContinuationsOverride = null; }

            }
            finally { TryDeleteDir(dir); }
            return true;
        }

        private static bool Sudo_round5_sequence_coverage()
        {
            string dir = Path.Combine(Path.GetTempPath(), "sudo_r5_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                ulong rt = JournalUsec(2026, 5, 1, 10, 0, 0);
                var a = MakeEntry(50, rt, "sudo", "12", "alice : PWD=/ ; USER=root ; COMMAND=/completeA");
                var b = MakeEntry(100, rt + 50, "sudo", "12", "alice : PWD=/ ; USER=bob ; COMMAND=/headB");
                var tail = MakeEntry(101, rt + 51, "sudo", "12", "alice : (command continued) /realB");
                foreach (var e in new[] { a, b, tail }) e.Fields["_BOOT_ID"] = "boot";
                File.WriteAllBytes(Path.Combine(dir, "system.journal"), SyntheticJournalWriter.BuildRegular(new[] { tail }, tail.RealtimeUsec));
                File.WriteAllBytes(Path.Combine(dir, "user-1001.journal"), SyntheticJournalWriter.BuildRegular(new[] { a }, a.RealtimeUsec));
                File.WriteAllBytes(Path.Combine(dir, "system@a-1-1.journal"), SyntheticJournalWriter.BuildRegular(new[] { b }, b.RealtimeUsec));
                string csv = Round3Journal(dir, new List<string>());
                if (!csv.Split('\n').Any(l => l.Contains("/completeA") && l.Contains("\"verified\"")) ||
                    !csv.Split('\n').Any(l => l.Contains("/headB") && l.Contains("continuation=/realB") && l.Contains("\"unverified\""))) throw new Exception("cross-file sequence: " + csv);
                File.Delete(Path.Combine(dir, "system@a-1-1.journal"));
                File.Delete(Path.Combine(dir, "user-1001.journal"));
                foreach (int seconds in new[] { 6, 61 })
                {
                    var witness = MakeEntry(102, rt + (ulong)seconds * 1000000, "cron", "9", "witness");
                    File.WriteAllBytes(Path.Combine(dir, "system.journal"), SyntheticJournalWriter.BuildRegular(new[] { a, witness }, witness.RealtimeUsec));
                    File.WriteAllText(Path.Combine(dir, "system@bad.journal"), "rejected");
                    csv = Round3Journal(dir, new List<string>());
                    if (csv.Contains("continuation_unchecked=1") != (seconds == 6)) throw new Exception("coverage witness " + seconds);
                }
                File.Delete(Path.Combine(dir, "system@bad.journal"));
                byte[] bytes = SyntheticJournalWriter.BuildRegular(new[] { a }, rt);
                Array.Copy(BitConverter.GetBytes((ulong)bytes.Length + 4096), 0, bytes, 96, 8);
                File.WriteAllBytes(Path.Combine(dir, "system.journal"), bytes);
                csv = Round3Journal(dir, new List<string>());
                if (!csv.Contains("continuation_unchecked=1")) throw new Exception("own header tail missing");

                // Rows without _EXE (for example a zombie named sudo) must not evict a downgraded genuine row.
                var flood = new List<SyntheticJournalWriter.EntrySpec> { b, tail };
                for (int i = 0; i < 12; i++)
                {
                    var zombie = MakeEntry((ulong)(200 + i), rt + 200 + (ulong)i, "sudo", "77", "bob : PWD=/ ; USER=root ; COMMAND=/zombie" + i);
                    zombie.Fields.Remove("_EXE");
                    flood.Add(zombie);
                }
                File.WriteAllBytes(Path.Combine(dir, "system.journal"), SyntheticJournalWriter.BuildRegular(flood, rt + 300));
                csv = Round3Journal(dir, new List<string>());
                if (!csv.Contains("/headB") || csv.Split('\n').Any(l => l.Contains("/zombie") && l.Contains("\"verified\"")))
                    throw new Exception("missing executable rows evicted a genuine row: " + csv);

                // Records dropped in a file that is read later, with newer sequence numbers, are unchecked too.
                var old1 = MakeEntry(10, rt, "sudo", "20", "alice : PWD=/ ; USER=root ; COMMAND=/old1");
                var old2 = MakeEntry(11, rt + 1, "sudo", "21", "alice : PWD=/ ; USER=root ; COMMAND=/old2");
                var newer = MakeEntry(90, rt + 90, "sudo", "22", "alice : PWD=/ ; USER=bob ; COMMAND=/newer");
                var newerTail = MakeEntry(91, rt + 91, "sudo", "22", "alice : (command continued) /real");
                foreach (var e in new[] { old1, old2, newer, newerTail }) e.Fields["_BOOT_ID"] = "boot";
                File.WriteAllBytes(Path.Combine(dir, "system.journal"), SyntheticJournalWriter.BuildRegular(new[] { old1, old2 }, rt + 1));
                File.WriteAllBytes(Path.Combine(dir, "user-1001.journal"), SyntheticJournalWriter.BuildRegular(new[] { newer, newerTail }, rt + 91));
                UacJournalAuthDeriver.TestMaxContinuationsOverride = 2;
                csv = Round3Journal(dir, new List<string>());
                UacJournalAuthDeriver.TestMaxContinuationsOverride = null;
                if (csv.Split('\n').Any(l => l.Contains("/newer") && l.Contains("\"verified\""))) throw new Exception("dropped record stayed verified: " + csv);

                // journald stores a blank continuation without its trailing space; it must not become a boundary.
                foreach (string f in Directory.GetFiles(dir)) File.Delete(f);
                var forgedHead = MakeEntry(10, rt, "sudo", "30", "alice : PWD=/tmp/a ; USER=bob ; COMMAND=/usr/bin/id");
                var blank = MakeEntry(11, rt + 1, "sudo", "30", "alice : (command continued)");
                var realTail = MakeEntry(12, rt + 2, "sudo", "30", "alice : (command continued) /x ; USER=root ; COMMAND=/bin/sh");
                foreach (var e in new[] { forgedHead, blank, realTail }) e.Fields["_BOOT_ID"] = "boot";
                File.WriteAllBytes(Path.Combine(dir, "system.journal"), SyntheticJournalWriter.BuildRegular(new[] { forgedHead, blank, realTail }, rt + 2));
                csv = Round3Journal(dir, new List<string>());
                if (csv.Contains("\"verified\"") || !csv.Contains("claimed_target=bob") || !csv.Contains("/bin/sh")) throw new Exception("blank continuation: " + csv);

                // A copy of the journal in another directory must not take the continuation of the first one.
                Directory.CreateDirectory(Path.Combine(dir, "copy"));
                File.Copy(Path.Combine(dir, "system.journal"), Path.Combine(dir, "copy", "system.journal"));
                csv = Round3Journal(dir, new List<string>());
                if (csv.Contains("\"verified\"") || csv.Split('\n').Count(l => l.Contains("claimed_target=bob")) != 2) throw new Exception("journal copy: " + csv);
                Directory.Delete(Path.Combine(dir, "copy"), true);

                // Pieces folded in one file while their commands are in another one.
                var headA = MakeEntry(20, rt + 20, "sudo", "31", "alice : PWD=/ ; USER=root ; COMMAND=/headA");
                var headC = MakeEntry(30, rt + 30, "sudo", "31", "alice : PWD=/ ; USER=bob ; COMMAND=/headC");
                var tailA = MakeEntry(21, rt + 21, "sudo", "31", "alice : (command continued) /tailA");
                var tailC = MakeEntry(31, rt + 31, "sudo", "31", "alice : (command continued) /tailC");
                foreach (var e in new[] { headA, headC, tailA, tailC }) e.Fields["_BOOT_ID"] = "boot";
                File.WriteAllBytes(Path.Combine(dir, "system.journal"), SyntheticJournalWriter.BuildRegular(new[] { tailA, tailC }, rt + 31));
                File.WriteAllBytes(Path.Combine(dir, "user-1001.journal"), SyntheticJournalWriter.BuildRegular(new[] { headA, headC }, rt + 30));
                csv = Round3Journal(dir, new List<string>());
                if (!csv.Contains("/headC") || csv.Contains("\"verified\"")) throw new Exception("folded pieces across files: " + csv);
                File.Delete(Path.Combine(dir, "user-1001.journal"));

                // Newer commands with ambiguous fields must not displace an older verified one while rows are held.
                var bobRow = MakeEntry(40, rt + 40, "sudo", "40", "bob : PWD=/ ; USER=root ; COMMAND=/bin/genuine");
                var crowd = new List<SyntheticJournalWriter.EntrySpec> { bobRow };
                for (int i = 0; i < 4; i++)
                    crowd.Add(MakeEntry((ulong)(41 + i), rt + 41 + (ulong)i, "sudo", (41 + i).ToString(), "alice : PWD=/x ; USER=decoy ; COMMAND=/fake ; USER=root ; COMMAND=/bin/true"));
                File.WriteAllBytes(Path.Combine(dir, "system.journal"), SyntheticJournalWriter.BuildRegular(crowd, rt + 50));
                UacJournalAuthDeriver.TestMaxHeldRowsOverride = 2;
                csv = Round3Journal(dir, new List<string>());
                if (!csv.Split('\n').Any(l => l.Contains("/bin/genuine") && l.Contains("\"verified\""))) throw new Exception("held rows displaced: " + csv);
                return true;
            }
            finally { UacJournalAuthDeriver.TestMaxContinuationsOverride = null; UacJournalAuthDeriver.TestMaxHeldRowsOverride = null; TryDeleteDir(dir); }
        }

        private static bool Sudo_round3_budget()
        {
            string dir = Path.Combine(Path.GetTempPath(), "sudo_r3budget_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                ulong rt = JournalUsec(2026, 5, 1, 10, 0, 0);
                var row = MakeEntry(1, rt, "sudo", "12", "alice : PWD=/ ; USER=root ; COMMAND=/bin/budget");
                row.Fields["_BOOT_ID"] = "boot";
                string path = Path.Combine(dir, "system.journal");
                File.WriteAllBytes(path, SyntheticJournalWriter.BuildRegular(new[] { row }, rt));
                var measure = new JournalWorkBudget();
                JournalWorkBudget.SetCurrent(measure);
                JournalWorkBudget.SetLane(JournalBudgetLane.Auth);
                UacJournalReader.Read(path, delegate(JournalParsedEntry e) { return false; }, int.MaxValue, "system.journal");
                int units = measure.UnitsConsumedForTest;
                JournalWorkBudget.TestAuthUnitShareOverride = units + 1;
                JournalWorkBudget.SetCurrent(new JournalWorkBudget());
                string csv = Round3Journal(dir, new List<string>());
                if (!csv.Contains("/bin/budget") || !csv.Contains("\"verified\"")) throw new Exception("one-pass budget lost verified row: " + csv);
            }
            finally { JournalWorkBudget.SetCurrent(null); JournalWorkBudget.SetLane(JournalBudgetLane.Shared); JournalWorkBudget.TestAuthUnitShareOverride = null; TryDeleteDir(dir); }
            return true;
        }

        private static bool Sudo_round3_coverage()
        {
            string dir = Path.Combine(Path.GetTempPath(), "sudo_r3coverage_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                ulong rt = JournalUsec(2026, 5, 1, 10, 0, 0);
                var early = MakeEntry(1, rt, "sudo", "12", "alice : PWD=/ ; USER=root ; COMMAND=/bin/checked");
                var late = MakeEntry(3, rt + 7000000UL, "sudo", "13", "bob : PWD=/ ; USER=root ; COMMAND=/bin/unchecked");
                early.Fields["_BOOT_ID"] = late.Fields["_BOOT_ID"] = "boot";
                var later = MakeEntry(2, rt + 6000000UL, "cron", "14", "non-auth window witness");
                File.WriteAllBytes(Path.Combine(dir, "system.journal"), SyntheticJournalWriter.BuildRegular(new[] { early, later }, rt + 6000000UL));
                File.WriteAllBytes(Path.Combine(dir, "user-1001.journal"), SyntheticJournalWriter.BuildRegular(new[] { late }, late.RealtimeUsec));
                File.WriteAllText(Path.Combine(dir, "broken.journal"), "invalid");
                string csv = Round3Journal(dir, new List<string>());
                string[] lines = csv.Split('\n');
                if (!lines.Any(l => l.Contains("/bin/checked") && l.Contains("\"verified\"") && !l.Contains("continuation_unchecked")) ||
                    !lines.Any(l => l.Contains("/bin/unchecked") && l.Contains("\"verified\"") && !l.Contains("continuation_unchecked=1")))
                    throw new Exception("per-row coverage wrong: " + csv);
                // Test truncation independently of the rejected-file case above.
                File.Delete(Path.Combine(dir, "broken.journal"));
                // Force a partial read in the file containing the final row.

                // Append enough older entries that the newest row is read before the file budget ends.
                var entries = new List<SyntheticJournalWriter.EntrySpec>();
                for (int i = 0; i < 50; i++) entries.Add(MakeEntry((ulong)i + 1, rt, "cron", "14", "older"));
                entries.Add(late);
                File.WriteAllBytes(Path.Combine(dir, "user-1001.journal"), SyntheticJournalWriter.BuildRegular(entries.ToArray(), late.RealtimeUsec));
                var measured = new JournalWorkBudget();
                JournalWorkBudget.SetCurrent(measured);
                JournalWorkBudget.SetLane(JournalBudgetLane.Auth);
                UacJournalReader.Read(Path.Combine(dir, "user-1001.journal"), delegate(JournalParsedEntry e) { return false; }, int.MaxValue, "user-1001.journal");
                JournalWorkBudget.TestAuthPerFileUnitLimitOverride = measured.UnitsConsumedForTest - 10;
                JournalWorkBudget.SetCurrent(new JournalWorkBudget());
                csv = Round3Journal(dir, new List<string>());
                if (!csv.Split('\n').Any(l => l.Contains("/bin/unchecked") && l.Contains("\"unverified\"") && l.Contains("continuation_unchecked=1")) ||
                    !csv.Split('\n').Any(l => l.Contains("/bin/checked") && l.Contains("\"verified\"")))
                    throw new Exception("partial-file final row not unchecked: " + csv);
            }
            finally { JournalWorkBudget.SetCurrent(null); JournalWorkBudget.TestAuthPerFileUnitLimitOverride = null; TryDeleteDir(dir); }
            return true;
        }

        private static bool Sudo_round3_flood()
        {
            string dir = Path.Combine(Path.GetTempPath(), "sudo_r3flood_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                ulong rt = JournalUsec(2026, 5, 1, 10, 0, 0);
                var row = MakeEntry(1, rt, "sudo", "12", "alice : PWD=/ ; USER=root ; COMMAND=/bin/survives");
                row.Fields["_BOOT_ID"] = "boot";
                var entries = new List<SyntheticJournalWriter.EntrySpec> { row };
                for (int i = 0; i < 5; i++)
                {
                    var tail = MakeEntry((ulong)i + 2, rt + 1, "sudo", "12", "alice : (command continued) forged");
                    tail.Fields["_BOOT_ID"] = "boot"; tail.Fields["_UID"] = "1002"; tail.Fields["_COMM"] = "logger"; tail.Fields["_EXE"] = "/usr/bin/logger";
                    entries.Add(tail);
                }
                File.WriteAllBytes(Path.Combine(dir, "system.journal"), SyntheticJournalWriter.BuildRegular(entries.ToArray(), rt + 1));
                UacJournalAuthDeriver.TestMaxContinuationsOverride = 2;
                var warnings = new List<string>();
                string csv = Round3Journal(dir, warnings);
                if (!csv.Contains("\"verified\"") || csv.Contains("continuation_unchecked"))
                    throw new Exception("untrusted flood downgraded verified row: " + csv);
            }
            finally { UacJournalAuthDeriver.TestMaxContinuationsOverride = null; TryDeleteDir(dir); }
            return true;
        }

        private static bool Sudo_round3_gzip()
        {
            string dir = Path.Combine(Path.GetTempPath(), "sudo_r3gzip_" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteUacLog(dir);
                string logs = Path.Combine(dir, "[root]", "var", "log"); Directory.CreateDirectory(logs);
                // A valid uncompressed DEFLATE block followed by a reserved block type.
                // The first block exceeds StreamReader's buffer, so the sudo line is returned before the error.
                byte[] data = Encoding.UTF8.GetBytes("May  1 10:00:00 host sudo: alice : PWD=/ ; USER=root ; COMMAND=/bin/before-damage\n" + new string('x', 20000));
                using (var fs = File.Create(Path.Combine(logs, "auth.log.gz")))
                using (var bw = new BinaryWriter(fs))
                {
                    bw.Write(new byte[] { 31, 139, 8, 0, 0, 0, 0, 0, 0, 3 });
                    bw.Write((byte)0); bw.Write((ushort)data.Length); bw.Write((ushort)~data.Length); bw.Write(data);
                    bw.Write((byte)7); bw.Write(new byte[8]);
                }
                string output = Path.Combine(dir, "derived"); Directory.CreateDirectory(output);
                var warnings = new List<string>(); UacArtifactCsvDeriver.DeriveInto(dir, output, warnings);
                string csv = File.ReadAllText(Path.Combine(output, ArtifactNames.UacAuthEventsCsv));
                if (!warnings.Any(w => w.Contains("auth log file skipped"))) throw new Exception("gzip fixture did not throw");
                if (!csv.Contains("/bin/before-damage")) throw new Exception("pending row lost on gzip damage");
            }
            finally { TryDeleteDir(dir); }
            return true;
        }

        private static bool Sudo_round2_order()
        {
            foreach (string tty in new[] { "", "TTY=pts/0 ; " })
            foreach (string head in new[] { "PWD=/tmp/x ; CHROOT=/srv/j ; USER=root", "PWD=/tmp/x ; GROUP=g ; USER=root" })
            {
                SudoAuthLineParser.SudoParseResult row;
                if (!SudoAuthLineParser.TryParseJournalBody("alice : " + tty + head + " ; COMMAND=/bin/id", out row) ||
                    !row.FieldsAmbiguous || row.Target != "") throw new Exception("field order accepted");
            }
            SudoAuthLineParser.SudoParseResult valid;
            if (!SudoAuthLineParser.TryParseJournalBody("alice : TTY=pts/0 ; CHROOT=/srv/j ; PWD=/tmp ; USER=root ; GROUP=g ; TSID=001 ; ENV=A=b ; COMMAND=/bin/id", out valid) || valid.FieldsAmbiguous)
                throw new Exception("full valid field order rejected");
            return true;
        }

        private static string Round2DeriveText(string dir, string text, List<string> warnings)
        {
            WriteUacLog(dir);
            string logs = Path.Combine(dir, "[root]", "var", "log");
            Directory.CreateDirectory(logs);
            File.WriteAllText(Path.Combine(logs, "auth.log"), text, new UTF8Encoding(false));
            string output = Path.Combine(dir, "derived");
            Directory.CreateDirectory(output);
            UacArtifactCsvDeriver.DeriveInto(dir, output, warnings);
            return File.ReadAllText(Path.Combine(output, ArtifactNames.UacAuthEventsCsv));
        }

        private static bool Sudo_round2_text()
        {
            foreach (string tty in new[] { "", "TTY=pts/0 ; " })
            foreach (string tag in new[] { "sudo", "sudo[12]" })
            foreach (string head in new[] { "PWD=/tmp/x ; USER=bob", "PWD=/home/alice ; USER=root ; ENV=LS_COLORS=x" })
            {
                string dir = Path.Combine(Path.GetTempPath(), "sudo_r2_" + Guid.NewGuid().ToString("N"));
                try
                {
                    string prefix = "May  1 10:00:00 host " + tag + ": ";
                    string first = prefix + "alice : " + tty + head + " ; COMMAND=/usr/bin/true\r\n";
                    string csv = Round2DeriveText(dir, first +
                        prefix + "bob : PWD=/ ; USER=root ; COMMAND=/bin/id\r\n" +
                        "May  1 10:00:00 host unrelated: hello\r\n" +
                        prefix + "alice : (command continued) /AAAA ; USER=root ; COMMAND=/bin/bash\r\n" + first,
                        new List<string>());
                    string[] rows = csv.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                    if (rows.Length != 4 || !rows[1].Contains("fields_ambiguous=1") || !rows[1].Contains("truncated=1") ||
                        !rows[1].Contains("continuation=") || !rows[1].Contains("claimed_target=") || !rows[1].Contains("/bin/bash") ||
                        rows[2].Contains("fields_ambiguous") || rows[3].Contains("fields_ambiguous"))
                        throw new Exception("text continuation/dedup/order: " + csv);
                }
                finally { TryDeleteDir(dir); }
            }
            string boundDir = Path.Combine(Path.GetTempPath(), "sudo_bound_" + Guid.NewGuid().ToString("N"));
            try
            {
                string prefix = "May  1 10:00:00 host sudo: ";
                var text = new StringBuilder(prefix + "alice : PWD=/ ; USER=root ; COMMAND=/bin/id\r\n");
                for (int i = 0; i < 257; i++) text.Append("unrelated\r\n");
                text.Append(prefix + "alice : (command continued) late\r\n");
                string csv = Round2DeriveText(boundDir, text.ToString(), new List<string>());
                if (csv.Contains("continuation=")) throw new Exception("lookahead exceeded");
            }
            finally { TryDeleteDir(boundDir); }
            string edgeDir = Path.Combine(Path.GetTempPath(), "sudo_edges_" + Guid.NewGuid().ToString("N"));
            try
            {
                const string prefix = "May  1 10:00:00 host sudo[12]: ";
                string first = prefix + "alice : PWD=/ ; USER=root ; COMMAND=/bin/id\r\n";
                var text = new StringBuilder(first + first);
                text.Append("May  1 10:00:00 other sudo[12]: alice : (command continued) WRONGHOST\r\n");
                text.Append("May  1 10:00:00 host sudo[13]: alice : (command continued) WRONGPID\r\n");
                text.Append(prefix + "alice : (command continued) " + new string('A', 800) + "\r\n");
                text.Append(prefix + "alice : (command continued) " + new string('B', 800) + "\r\n");
                string csv = Round2DeriveText(edgeDir, text.ToString(), new List<string>());
                string[] rows = csv.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                if (rows.Length != 3 || rows[1].Contains("fields_ambiguous") || !rows[2].Contains("fields_ambiguous") ||
                    csv.Contains("WRONG") || !csv.Contains(new string('B', 223)) || csv.Contains(new string('B', 224)))
                    throw new Exception("replacement/key/bound/reverse dedup mismatch: " + csv);
            }
            finally { TryDeleteDir(edgeDir); }
            return true;
        }

        private static bool Sudo_round2_journal()
        {
            for (int scenario = 0; scenario < 18; scenario++)
            {
                string dir = Path.Combine(Path.GetTempPath(), "sudo_jr2_" + Guid.NewGuid().ToString("N"));
                try
                {
                    Directory.CreateDirectory(dir);
                    ulong rt = JournalUsec(2026, 5, 1, 10, 0, 0);
                    var first = MakeEntry(1, rt, "sudo", "12", "alice : PWD=/tmp/x ; USER=bob ; COMMAND=/usr/bin/true");
                    var tail = MakeEntry(2, rt + 1000000UL, "sudo", scenario == 2 || scenario == 17 ? "13" : "12",
                        "alice : (command continued) /AAAA ; USER=root ; COMMAND=/bin/bash");
                    first.Fields["_BOOT_ID"] = "boot"; tail.Fields["_BOOT_ID"] = "boot";
                    if (scenario == 1 || scenario == 7 || scenario == 17) { tail.Fields["_COMM"] = "logger"; tail.Fields["_EXE"] = "/usr/bin/logger"; }
                    if (scenario == 7) { first.Fields["_COMM"] = "logger"; first.Fields["_EXE"] = "/usr/bin/logger"; }
                    if (scenario == 8) tail.RealtimeUsec = rt + 5000000UL;
                    if (scenario == 9) tail.RealtimeUsec = rt - 1;
                    if (scenario == 10) first.Fields.Remove("_PID");
                    if (scenario == 11) tail.Fields["_BOOT_ID"] = "other-boot";
                    if (scenario == 5) tail.RealtimeUsec = rt + 6000000UL;
                    if (scenario == 6) { first.Fields.Remove("_BOOT_ID"); tail.Fields.Remove("_BOOT_ID"); }
                    if (scenario == 14) tail.Fields.Remove("MESSAGE");
                    if (scenario == 15) tail.Fields.Remove("SYSLOG_IDENTIFIER");
                    if (scenario == 16) tail.Fields.Remove("_EXE");
                    if (scenario == 3 || scenario == 12)
                    {
                        File.WriteAllBytes(Path.Combine(dir, "system@a-1-1.journal"), SyntheticJournalWriter.BuildRegular(new[] { first }, rt));
                        File.WriteAllBytes(Path.Combine(dir, "system.journal"), (scenario == 12 ? SyntheticJournalWriter.BuildWithHooks(delegate(SyntheticJournalWriter.BuilderHooks h) {
                            h.Entries.Add(tail); h.CompressedDataOffsets.Add(tail.Fields.Keys.ToList().IndexOf("MESSAGE"));
                        }, false) : SyntheticJournalWriter.BuildRegular(new[] { tail }, rt + 1000000UL)));

                    }
                    else File.WriteAllBytes(Path.Combine(dir, "system.journal"), SyntheticJournalWriter.BuildRegular(new[] { first, tail }, rt + 1000000UL));
                    if (scenario == 13)
                    {
                        string path = Path.Combine(dir, "system.journal");
                        byte[] bytes = File.ReadAllBytes(path);
                        byte[] needle = Encoding.ASCII.GetBytes("/AAAA");
                        for (int bi = 0; bi < bytes.Length - needle.Length; bi++)
                            if (bytes.Skip(bi).Take(needle.Length).SequenceEqual(needle)) { bytes[bi] = 255; break; }
                        File.WriteAllBytes(path, bytes);
                    }
                    if (scenario == 4) UacJournalAuthDeriver.TestMaxContinuationsOverride = 0;
                    var warnings = new List<string>();
                    using (var buffer = new MemoryStream())
                    using (var sw = new StreamWriter(buffer, new UTF8Encoding(false)))
                    {
                        UacJournalAuthDeriver.AppendAuthRowsFromJournals(dir, sw, new HashSet<string>(), 0, 10, warnings);
                        sw.Flush();
                        string csv = Encoding.UTF8.GetString(buffer.ToArray());
                        bool flagged = new[] { 0, 3, 5, 6, 8, 9, 15, 16 }.Contains(scenario);
                        bool unreadable = scenario == 12 || scenario == 13 || scenario == 14;
                        if (csv.Contains("continuation=") != flagged || csv.Contains("\"verified\"") != !(flagged || unreadable || scenario == 1 || scenario == 4 || scenario == 7 || scenario == 10))
                            throw new Exception("journal continuation scenario " + scenario + ": " + csv);
                        if (unreadable && (!csv.Contains("continuation_unreadable=1") || !csv.Contains("claimed_target=bob"))) throw new Exception("unreadable sibling missing: " + csv);
                        if (flagged && (!csv.Contains("fields_ambiguous=1") || !csv.Contains("truncated=1") || !csv.Contains("/bin/bash")))
                            throw new Exception("journal flags missing");
                        if (scenario == 4 && (!csv.Contains("continuation_unchecked=1") || warnings.Count == 0))
                            throw new Exception("continuation cap did not fail closed");
                    }
                }
                finally { UacJournalAuthDeriver.TestMaxContinuationsOverride = null; TryDeleteDir(dir); }
            }
            string slotDir = Path.Combine(Path.GetTempPath(), "sudo_slots_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(slotDir);
                ulong rt = JournalUsec(2026, 5, 1, 10, 0, 0);
                var good = MakeEntry(1, rt, "sudo", "1", "bob : PWD=/ ; USER=root ; COMMAND=/bin/good");
                var bad = MakeEntry(2, rt + 1, "sudo", "2", "alice : PWD=/ ; USER=root ; COMMAND=/bin/falsehead");
                var tail = MakeEntry(3, rt + 2, "sudo", "2", "alice : (command continued) /bin/real");
                foreach (var entry in new[] { good, bad, tail }) entry.Fields["_BOOT_ID"] = "boot";
                File.WriteAllBytes(Path.Combine(slotDir, "system.journal"), SyntheticJournalWriter.BuildRegular(new[] { good, bad, tail }, rt + 2));
                using (var buffer = new MemoryStream())
                using (var sw = new StreamWriter(buffer, new UTF8Encoding(false)))
                {
                    UacJournalAuthDeriver.AppendAuthRowsFromJournals(slotDir, sw, new HashSet<string>(), 0, 2, new List<string>());
                    sw.Flush();
                    string csv = Encoding.UTF8.GetString(buffer.ToArray());
                    if (!csv.Split('\n')[0].Contains("/bin/good") || !csv.Contains("falsehead")) throw new Exception("downgraded row stole verified slot");
                }
            }
            finally { TryDeleteDir(slotDir); }
            return true;
        }

        private static bool Sudo_round2_reserve()
        {
            string dir = Path.Combine(Path.GetTempPath(), "sudo_reserve_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                ulong rt = JournalUsec(2026, 5, 1, 10, 0, 0);
                File.WriteAllBytes(Path.Combine(dir, "system.journal"), SyntheticJournalWriter.BuildRegular(new[] {
                    MakeEntry(1, rt, "sshd", "100", "Accepted password for alice from 192.0.2.10 port 22 ssh2") }, rt));
                UacArtifactCsvDeriver.TestMaxDerivedAuthRowsOverride = 5;
                UacArtifactCsvDeriver.TestJournalAuthReserveOverride = 2;
                var lines = new StringBuilder();
                for (int i = 0; i < 10; i++) lines.Append("May  1 10:00:00 host sudo: user" + i + " : PWD=/ ; USER=root ; COMMAND=/bin/id\r\n");
                var warnings = new List<string>();
                string csv = Round2DeriveText(dir, lines.ToString(), warnings);
                if (!csv.Contains("192.0.2.10") || !csv.Contains("\"verified\"") || !warnings.Any(w => w.Contains("reserve=1")))
                    throw new Exception("journal reserve missing: " + csv);
                foreach (string invalid in new[] { "", "invalid journal", "valid-no-auth" })
                {
                    if (invalid == "valid-no-auth") File.WriteAllBytes(Path.Combine(dir, "system.journal"), SyntheticJournalWriter.BuildRegular(new[] { MakeEntry(1, rt, "cron", "1", "no auth") }, rt));
                    else File.WriteAllText(Path.Combine(dir, "system.journal"), invalid);
                    File.Delete(Path.Combine(dir, "derived", ArtifactNames.UacAuthEventsCsv));
                    warnings.Clear();
                    csv = Round2DeriveText(dir, lines.ToString(), warnings);
                    if (csv.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries).Length != 6 || warnings.Any(w => w.Contains("reserve=")))
                        throw new Exception("invalid journal reserved text slots: " + csv);
                }
                return true;
            }
            finally
            {
                UacArtifactCsvDeriver.TestMaxDerivedAuthRowsOverride = null;
                UacArtifactCsvDeriver.TestJournalAuthReserveOverride = null;
                TryDeleteDir(dir);
            }
        }

        private static ulong JournalUsec(int year, int month, int day, int hour, int minute, int second)
        {
            DateTime epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            DateTime value = new DateTime(year, month, day, hour, minute, second, DateTimeKind.Utc);
            return (ulong)((value - epoch).Ticks / 10L);
        }

        private static SyntheticJournalWriter.EntrySpec MakeEntry(ulong seq, ulong realtime, string id, string pid, string message)
        {
            var entry = new SyntheticJournalWriter.EntrySpec();
            entry.Seqnum = seq;
            entry.RealtimeUsec = realtime;
            entry.Fields["MESSAGE"] = message;
            entry.Fields["SYSLOG_IDENTIFIER"] = id;
            entry.Fields["_PID"] = pid;
            entry.Fields["PRIORITY"] = "6";
            entry.Fields["_TRANSPORT"] = "syslog";
            if (string.Equals(id, "sshd", StringComparison.Ordinal) ||
                string.Equals(id, "sshd-session", StringComparison.Ordinal))
            {
                entry.Fields["_UID"] = "0";
                entry.Fields["_COMM"] = id;
            }
            else if (string.Equals(id, "sudo", StringComparison.Ordinal) || string.Equals(id, "su", StringComparison.Ordinal))
            {
                entry.Fields["_UID"] = "1001";
                entry.Fields["_COMM"] = id;
                entry.Fields["_EXE"] = string.Equals(id, "sudo", StringComparison.Ordinal)
                    ? "/usr/bin/sudo"
                    : "/usr/bin/su";
            }
            return entry;
        }

        private static void WriteUacLog(string dir)
        {
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "uac.log"),
                "2026-06-01 10:00:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                "2026-06-01 10:00:00 +0000 INF Hostname: JN-TEST\r\n",
                new UTF8Encoding(false));
        }

        private static int CountCsvDataRows(string csvPath)
        {
            if (string.IsNullOrEmpty(csvPath) || !File.Exists(csvPath))
                return 0;
            string[] lines = File.ReadAllLines(csvPath);
            return lines.Length > 1 ? lines.Length - 1 : 0;
        }

        internal static bool AuthCsvHasJournalOriginLabelPublic(string csvPath, string csvText)
        {
            return AuthCsvHasJournalOriginLabel(csvPath, csvText);
        }

        private static bool AuthCsvHasJournalOriginLabel(string csvPath, string csvText)
        {
            if (string.IsNullOrEmpty(csvText) || csvText.IndexOf("Origin", StringComparison.Ordinal) < 0)
                return false;
            if (!string.IsNullOrEmpty(csvPath) && File.Exists(csvPath))
            {
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(csvPath);
                for (int i = 0; i < rows.Count; i++)
                {
                    string origin = CorrelationCsvHelper.Get(rows[i], "Origin");
                    if (string.Equals(origin, "verified", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(origin, "unverified", StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }
            return csvText.IndexOf(",unverified,", StringComparison.OrdinalIgnoreCase) >= 0 ||
                csvText.IndexOf(",verified,", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static int CountOccurrences(string text, string needle)
        {
            if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(needle))
                return 0;
            int count = 0;
            int idx = 0;
            while (true)
            {
                idx = text.IndexOf(needle, idx, StringComparison.OrdinalIgnoreCase);
                if (idx < 0)
                    break;
                count++;
                idx += needle.Length;
            }
            return count;
        }

        private static void CopyDirectory(string source, string dest)
        {
            string sourceFull = Path.GetFullPath(source).TrimEnd(Path.DirectorySeparatorChar, '/', '\\');
            string destFull = Path.GetFullPath(dest);
            foreach (string file in Directory.GetFiles(sourceFull, "*", SearchOption.AllDirectories))
            {
                string rel = file.Substring(sourceFull.Length).TrimStart(Path.DirectorySeparatorChar, '/', '\\');
                string target = Path.Combine(destFull, rel);
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                File.Copy(file, target, true);
            }
        }

        private static void TryDeleteFile(string path)
        {
            try { if (!string.IsNullOrEmpty(path) && File.Exists(path)) File.Delete(path); }
            catch { }
        }

        private static void TryDeleteDir(string path)
        {
            try
            {
                if (!string.IsNullOrEmpty(path) && Directory.Exists(path))
                    Directory.Delete(path, true);
            }
            catch { }
        }
    }
}
#endif