using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using IR_Collect.Utils;

namespace IR_Collect.Analysis
{
    internal static class UacJournalAuthDeriver
    {
        private const int MaxJournalFiles = 64;

        private static readonly HashSet<string> AuthIdentifiers = new HashSet<string>(StringComparer.Ordinal)
        {
            "sshd", "sshd-session", "sudo", "su", "login"
        };

#if INCLUDE_TESTS
        internal static int? TestMaxJournalAuthRowsOverride;
        internal static int? TestMaxContinuationsOverride;
        internal static int? TestMaxTotalRecordsOverride;
        internal static int? TestMaxHeldRowsOverride;
#endif

        public static int AppendAuthRowsFromJournals(string sourceRoot, StreamWriter sw,
            HashSet<string> seen, int rowsWritten, int maxRows, List<string> warnings)
        {
            var rows = SelectAuthRowsFromJournals(sourceRoot, maxRows - rowsWritten, warnings);
            foreach (var row in rows)
                if (rowsWritten < maxRows && seen.Add(UacArtifactCsvDeriver.BuildAuthDedupKeyPublic(row)))
                { UacArtifactCsvDeriver.WriteAuthEventRow(sw, row); rowsWritten++; }
            return rowsWritten;
        }

        internal static List<UacArtifactCsvDeriver.UacAuthEventRow> SelectAuthRowsFromJournals(
            string sourceRoot, int maxRows, List<string> warnings)
        {
            int rowBudget = Math.Max(0, maxRows);
            // Verified rows get their own newest-N selector so a flood of forged (unverified) rows,
            // for example from `logger -t sudo`, cannot push genuine verified rows past the cap.
            var selector = new JournalNewestSelector<PendingAuthRow>(rowBudget, EstimateAuthRowChars);
            var verifiedSelector = new JournalNewestSelector<PendingAuthRow>(rowBudget, EstimateAuthRowChars);
            var downgradedSelector = new JournalNewestSelector<PendingAuthRow>(rowBudget, EstimateAuthRowChars);
            var incompleteFamilies = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<JournalFileCandidate> files = ListJournalFiles(sourceRoot, warnings, incompleteFamilies);
            if (JournalWorkBudget.Current != null)
                JournalWorkBudget.Current.RegisterPlannedFiles(files.ConvertAll(f => f.SourcePath));
            // Rows that arrive unverified are held apart, so they cannot displace verified candidates.
            int maxHeld = 50000;
#if INCLUDE_TESTS
            maxHeld = TestMaxHeldRowsOverride ?? maxHeld;
#endif
            var held = new JournalNewestSelector<PendingAuthRow>(maxHeld, EstimateAuthRowChars);
            var heldUnverified = new JournalNewestSelector<PendingAuthRow>(maxHeld, EstimateAuthRowChars);
            var continuations = new SequenceTracker();
            bool anyUnchecked = false;
            JournalWorkBudget.SetLane(JournalBudgetLane.Auth);
            try
            {
            for (int fileIndex = 0; fileIndex < files.Count; fileIndex++)
            {
                JournalFileCandidate file = files[fileIndex];
                if (JournalWorkBudget.Current != null && JournalWorkBudget.Current.AuthLaneExhausted)
                    break;
                if (JournalWorkBudget.Current != null && !JournalWorkBudget.Current.CanContinue())
                    break;

                if (JournalWorkBudget.Current != null)
                    JournalWorkBudget.Current.RegisterPendingFile(file.SourcePath);

                var pendingSeen = new HashSet<string>(StringComparer.Ordinal);
                JournalReadResult read = UacJournalReader.Read(file.FullPath, delegate(JournalParsedEntry entry)
                {
                    if (entry.RealtimeUsec > file.MaxReadTime) file.MaxReadTime = entry.RealtimeUsec;
                    AcceptAuthCandidate(fileIndex, entry, file, pendingSeen, selector, verifiedSelector,
                        downgradedSelector, continuations, held, heldUnverified);
                    return false;
                }, int.MaxValue, file.SourcePath);

                if (read.Truncated || !string.IsNullOrEmpty(read.RejectionReason))
                    incompleteFamilies.Add(JournalFileCatalog.Family(file.FullPath));
                if (!string.IsNullOrEmpty(read.RejectionReason))
                {
                    if (JournalWorkBudget.Current != null)
                        JournalWorkBudget.Current.MarkFileRejected(file.SourcePath, read.RejectionReason);
                    continue;
                }
                if (read.Truncated && JournalWorkBudget.Current != null)
                    JournalWorkBudget.Current.NotePartialFile(file.SourcePath);
                if (JournalWorkBudget.Current != null && !read.Truncated)
                    JournalWorkBudget.Current.MarkFileCompleted(file.SourcePath);
            }

            if (JournalWorkBudget.Current != null)
                JournalWorkBudget.Current.FinalizePlannedFiles();
            }
            finally
            {
                JournalWorkBudget.SetLane(JournalBudgetLane.Shared);
            }

            continuations.Link();
            // Already charged while holding: classification must survive an exhausted read budget.
            foreach (var pending in held.ToSortedListDescending().Concat(heldUnverified.ToSortedListDescending()))
            {
                var file = files[pending.FileOrdinal];
                bool coverage = incompleteFamilies.Contains(JournalFileCatalog.Family(file.FullPath)) &&
                    !(file.MaxReadTime > pending.RealtimeUsec && file.MaxReadTime - pending.RealtimeUsec > 60000000UL);
                continuations.Apply(pending.Record, pending.Row, pending.Seqnum, coverage || pending.MissingKey);
                if (pending.Row.Details.Contains("continuation_unchecked=1")) anyUnchecked = true;
                Select(pending, selector, verifiedSelector, downgradedSelector, true, false);
            }
            held.EmitRetainedTextWarningIfNeeded(warnings);
            heldUnverified.EmitRetainedTextWarningIfNeeded(warnings);
            selector.EmitRetainedTextWarningIfNeeded(warnings);
            verifiedSelector.EmitRetainedTextWarningIfNeeded(warnings);
            downgradedSelector.EmitRetainedTextWarningIfNeeded(warnings);
            if ((anyUnchecked || continuations.Overflow) && warnings != null)
                warnings.Add("UAC journal auth continuation check incomplete or record cap reached; affected SudoCommand rows downgraded: continuation_unchecked=1.");
            var chosen = verifiedSelector.ToSortedListDescending();
            chosen.AddRange(downgradedSelector.ToSortedListDescending());
            chosen.AddRange(selector.ToSortedListDescending());
            if (chosen.Count >= maxRows && warnings != null)
                warnings.Add("UAC derive: journal auth capped at " + maxRows.ToString(CultureInfo.InvariantCulture) + " rows.");
            return chosen.Take(maxRows).Select(x => x.Row).ToList();
        }

        private static void Select(PendingAuthRow pending, JournalNewestSelector<PendingAuthRow> selector,
            JournalNewestSelector<PendingAuthRow> verified, JournalNewestSelector<PendingAuthRow> downgraded, bool trusted, bool consumeBudget = true)
        {
            var target = pending.Row.Origin == "verified" ? verified : (trusted ? downgraded : selector);
            target.Consider(pending, pending.RealtimeUsec, pending.FileOrdinal, pending.EntryOffset, consumeBudget);
        }

        private static int EstimateAuthRowChars(PendingAuthRow row)
        {
            if (row == null || row.Row == null)
                return 0;
            return JournalRetainedText.CountAuthRowStrings(row.Row);
        }

        private static void AcceptAuthCandidate(int fileOrdinal, JournalParsedEntry entry, JournalFileCandidate file,
            HashSet<string> pendingSeen, JournalNewestSelector<PendingAuthRow> selector,
            JournalNewestSelector<PendingAuthRow> verifiedSelector,
            JournalNewestSelector<PendingAuthRow> downgradedSelector, SequenceTracker continuations,
            JournalNewestSelector<PendingAuthRow> held, JournalNewestSelector<PendingAuthRow> heldUnverified)
        {
            if (entry == null)
                return;
            SequenceRecord record = continuations.Observe(entry, fileOrdinal, Path.GetDirectoryName(file.FullPath));
            if (!AcceptJournalAuthEntry(entry))
                return;

            string identifier;
            entry.Fields.TryGetValue("SYSLOG_IDENTIFIER", out identifier);
            if (string.IsNullOrEmpty(identifier))
                entry.Fields.TryGetValue("_COMM", out identifier);

            string message;
            if (!entry.Fields.TryGetValue("MESSAGE", out message) || string.IsNullOrWhiteSpace(message))
                return;
            if (entry.ClippedFieldNames.Contains("MESSAGE"))
                return;

            DateTime parsedTime;
            if (!TryParseEntryTimeUtc(entry, out parsedTime))
                return;

            UacArtifactCsvDeriver.UacAuthEventRow row;
            if (!UacJournalAuthMessageParser.TryParse(parsedTime, identifier, message, out row))
                return;

            row.TimeText = parsedTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            row.TimeUtc = entry.TimeUtc ?? "";
            row.TimeParseStatus = entry.TimeParseStatus ?? "";
            row.Source = identifier ?? "";

            UacJournalAuthOrigin.ApplyJournalColumns(entry, identifier, file.SourcePath, row);

            // Strict here: rows without _EXE are unverified and must not compete with genuine rows.
            bool trusted = UacJournalAuthOrigin.IsTrustedSudoProcess(entry, false);
            if (!pendingSeen.Add(UacArtifactCsvDeriver.BuildAuthDedupKeyPublic(row))) return;
            var pending = new PendingAuthRow { Row = row, RealtimeUsec = entry.RealtimeUsec,
                FileOrdinal = fileOrdinal, EntryOffset = entry.EntryOffset, Record = record,
                Seqnum = entry.Seqnum, MissingKey = SequenceTracker.Key(entry) == null };
            if (trusted && row.Action == "SudoCommand")
                (row.Origin == "verified" ? held : heldUnverified).Consider(pending, entry.RealtimeUsec, fileOrdinal, entry.EntryOffset);
            else Select(pending, selector, verifiedSelector, downgradedSelector, trusted);
        }

        internal static bool AcceptJournalAuthEntry(JournalParsedEntry entry)
        {
            if (entry == null)
                return false;
            string identifier;
            entry.Fields.TryGetValue("SYSLOG_IDENTIFIER", out identifier);
            if (string.IsNullOrEmpty(identifier))
                entry.Fields.TryGetValue("_COMM", out identifier);
            if (string.IsNullOrEmpty(identifier) || !AuthIdentifiers.Contains(identifier))
                return false;
            string message;
            if (!entry.Fields.TryGetValue("MESSAGE", out message) || string.IsNullOrWhiteSpace(message))
                return false;
            return true;
        }

        private static bool TryParseEntryTimeUtc(JournalParsedEntry entry, out DateTime parsedTime)
        {
            parsedTime = DateTime.MinValue;
            if (entry == null || string.IsNullOrWhiteSpace(entry.TimeUtc))
                return false;
            if (!DateTime.TryParse(entry.TimeUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out parsedTime))
                return false;
            if (parsedTime.Kind == DateTimeKind.Unspecified)
                parsedTime = DateTime.SpecifyKind(parsedTime, DateTimeKind.Utc);
            return true;
        }

        private static List<JournalFileCandidate> ListJournalFiles(string sourceRoot, List<string> warnings, HashSet<string> incompleteFamilies)
        {
            var catalog = new List<JournalFileCatalog.JournalFileInfo>();
            try
            {
                foreach (string path in Directory.EnumerateFiles(sourceRoot, "*", SearchOption.AllDirectories))
                {
                    if (!UacJournalDeriver.IsJournalFilePath(path))
                        continue;
                    if (!JournalFileCatalog.CanOrder(path)) incompleteFamilies.Add(JournalFileCatalog.Family(path));
                    catalog.Add(new JournalFileCatalog.JournalFileInfo
                    {
                        FullPath = path,
                        SourcePath = UacJournalDeriver.ToRelativeSourcePath(sourceRoot, path)
                    });
                }
            }
            catch (Exception ex)
            {
                if (warnings != null) warnings.Add("UAC journal auth catalog incomplete: " + ex.Message);
                foreach (var file in catalog) incompleteFamilies.Add(JournalFileCatalog.Family(file.FullPath));
            }

            JournalFileCatalog.SortNewestFirst(catalog);

            var files = new List<JournalFileCandidate>();
            for (int i = 0; i < catalog.Count; i++)
            {
                files.Add(new JournalFileCandidate
                {
                    FullPath = catalog[i].FullPath,
                    SourcePath = catalog[i].SourcePath
                });
            }

            if (files.Count > MaxJournalFiles)
            {
                int extra = files.Count - MaxJournalFiles;
                var skipped = files.Skip(MaxJournalFiles).Take(5).Select(x => x.SourcePath).ToArray();
                if (warnings != null)
                {
                    warnings.Add("UAC derive: journal auth file budget keeps newest " + MaxJournalFiles.ToString(CultureInfo.InvariantCulture) +
                        " file(s); " + extra.ToString(CultureInfo.InvariantCulture) + " not read" +
                        (skipped.Length > 0 ? ": " + string.Join(", ", skipped) : "") + ".");
                }
                for (int si = MaxJournalFiles; si < files.Count; si++)
                {
                    if (JournalWorkBudget.Current != null)
                        JournalWorkBudget.Current.MarkFileSkipped(files[si].SourcePath);
                }
                files = files.Take(MaxJournalFiles).ToList();
            }
            return files;
        }

        internal static class ContinuationText
        {
            internal static string Bound(string text)
            {
                if (text.Length <= 1024) return text;
                int head = 512, tail = text.Length - 512;
                while (head > 0 && text.LastIndexOf('%', head - 1, Math.Min(3, head)) >= head - 2 &&
                    text.LastIndexOf('%', head - 1, Math.Min(3, head)) >= 0) head--;
                for (int i = Math.Max(0, tail - 2); i < tail; i++)
                    if (text[i] == '%' && i + 3 > tail) { tail = i + 3; break; }
                if (head > 0 && char.IsHighSurrogate(text[head - 1])) head--;
                if (tail < text.Length && char.IsLowSurrogate(text[tail])) tail++;
                return text.Substring(0, head) + "..." + text.Substring(tail);
            }
        }

        internal sealed class SequenceRecord
        {
            internal ulong Seqnum, StrongLast, WeakLast;
            internal int File;
            internal string Uid, Actor, Text = "";
            internal bool Piece, Weak, Unreadable, Matched, HasStrong;
        }

        internal sealed class SequenceTracker
        {
            private readonly Dictionary<string, List<SequenceRecord>> records = new Dictionary<string, List<SequenceRecord>>(StringComparer.Ordinal);
            private readonly Dictionary<string, int> counts = new Dictionary<string, int>(StringComparer.Ordinal);
            private readonly Dictionary<string, ulong> dropped = new Dictionary<string, ulong>(StringComparer.Ordinal);
            private int count, laxCount;
            internal bool Overflow;

            internal static string Key(JournalParsedEntry entry)
            {
                string boot, pid, uid, transport;
                entry.Fields.TryGetValue("_BOOT_ID", out boot);
                if (string.IsNullOrEmpty(boot)) boot = entry.BootId;
                entry.Fields.TryGetValue("_PID", out pid);
                entry.Fields.TryGetValue("_UID", out uid);
                entry.Fields.TryGetValue("_TRANSPORT", out transport);
                if (string.IsNullOrEmpty(boot) || string.IsNullOrEmpty(pid) || string.IsNullOrEmpty(uid) ||
                    (transport != "syslog" && transport != "journal")) return null;
                foreach (string field in new[] { "_BOOT_ID", "_PID", "_UID", "_TRANSPORT" })
                    if (entry.ClippedFieldNames.Contains(field) || entry.InvalidUtf8FieldNames.Contains(field)) return null;
                return boot + "\n" + pid + "\n" + uid;
            }

            // Only light records are retained here; held rows own references to their boundary.
            // The directory keeps copies and unrelated journals in a collection apart.
            internal SequenceRecord Observe(JournalParsedEntry entry, int file, string directory)
            {
                string key = Key(entry);
                if (key == null) return null;
                key = directory + "\n" + key;
                string message, actor, tail;
                entry.Fields.TryGetValue("MESSAGE", out message);
                bool continuation = SudoAuthLineParser.TryContinuation(message, out actor, out tail);
                bool trusted = UacJournalAuthOrigin.IsTrustedSudoProcess(entry, true);
                // The PID may already belong to the command that sudo started. The key holds the caller UID,
                // so any other sender can only affect its own rows.
                bool weak = continuation && !trusted;
                if (!trusted && !weak) return null;
                if (System.Text.RegularExpressions.Regex.IsMatch(message ?? "", @"^\s*pam_[^\s(]+\(sudo")) return null;
                bool unreadable = string.IsNullOrEmpty(message) || entry.ClippedFieldNames.Contains("MESSAGE") || entry.InvalidUtf8FieldNames.Contains("MESSAGE");
                bool strict = UacJournalAuthOrigin.IsTrustedSudoProcess(entry, false);
                if (!continuation && !unreadable && !strict) return null;
                var record = new SequenceRecord { Seqnum = entry.Seqnum, File = file, Uid = entry.Fields["_UID"],
                    Actor = actor, Piece = continuation || unreadable, Weak = weak, Unreadable = unreadable,
                    HasStrong = trusted && (continuation || unreadable) };
                if (record.HasStrong) record.StrongLast = record.Seqnum;
                if (record.Weak) record.WeakLast = record.Seqnum;
                if (continuation && !unreadable && !weak) record.Text = ContinuationText.Bound(UacAuthDetailEscape.EscapeValue(tail));
                List<SequenceRecord> list;
                if (records.TryGetValue(key, out list) && list.Count > 0)
                {
                    var previous = list[list.Count - 1];
                    if (record.Piece && previous.Piece && previous.File == file)
                    {
                        previous.Text = ContinuationText.Bound(record.Seqnum < previous.Seqnum ? record.Text + " " + previous.Text : previous.Text + " " + record.Text);
                        previous.Seqnum = Math.Min(previous.Seqnum, record.Seqnum);
                        if (record.HasStrong)
                        {
                            previous.Unreadable |= unreadable || (previous.HasStrong && previous.Actor != actor);
                            if (!previous.HasStrong) previous.Actor = actor;
                            previous.HasStrong = true;
                        }
                        previous.Weak |= weak;
                        previous.StrongLast = Math.Max(previous.StrongLast, record.StrongLast);
                        previous.WeakLast = Math.Max(previous.WeakLast, record.WeakLast);
                        return previous;
                    }
                }
                int perUid = 50000, total = 200000;
#if INCLUDE_TESTS
                perUid = TestMaxContinuationsOverride ?? perUid;
                total = TestMaxTotalRecordsOverride ?? total;
#endif
                int uidCount; counts.TryGetValue(record.Uid, out uidCount);
                // Records that any process can create have their own pool, so they cannot use up the one for sudo.
                if ((strict ? count >= total : laxCount >= perUid) || uidCount >= perUid)
                {
                    Overflow = true;
                    if (list != null && list.Count > 0) list[list.Count - 1].File = -1;
                    // Files are not read in sequence order, so keep the newest dropped position.
                    ulong newest; dropped.TryGetValue(record.Uid, out newest);
                    dropped[record.Uid] = Math.Max(newest, record.Seqnum);
                    return null;
                }
                if (list == null) { list = new List<SequenceRecord>(); records.Add(key, list); }
                list.Add(record); counts[record.Uid] = uidCount + 1;
                if (strict) count++; else laxCount++;
                return record;
            }

            internal void Link()
            {
                foreach (var list in records.Values)
                {
                    list.Sort((a, b) => a.Seqnum.CompareTo(b.Seqnum));
                    SequenceRecord boundary = null;
                    ulong strongLast = 0, weakLast = 0;
                    foreach (var record in list)
                    {
                        if (!record.Piece)
                        {
                            boundary = record;
                            // Folded pieces can span commands from another file; which piece belongs here is unknown.
                            if (record.Seqnum < strongLast) boundary.Matched = boundary.HasStrong = boundary.Unreadable = true;
                            if (record.Seqnum < weakLast) boundary.Matched = boundary.Weak = true;
                            continue;
                        }
                        strongLast = Math.Max(strongLast, record.StrongLast);
                        weakLast = Math.Max(weakLast, record.WeakLast);
                        if (boundary == null) continue;
                        boundary.Matched = true;
                        boundary.Weak |= record.Weak;
                        if (!record.HasStrong) continue;
                        boundary.Unreadable |= record.Unreadable || (boundary.HasStrong && boundary.Actor != record.Actor);
                        if (!boundary.HasStrong) boundary.Actor = record.Actor;
                        boundary.HasStrong = true;
                        boundary.Text = ContinuationText.Bound(boundary.Text + (boundary.Text.Length == 0 ? "" : " ") + record.Text);
                    }
                }
            }

            internal void Apply(SequenceRecord record, UacArtifactCsvDeriver.UacAuthEventRow row, ulong seq, bool coverage)
            {
                ulong uidDrop; dropped.TryGetValue(row.JournalUid ?? "", out uidDrop);
                bool matched = record != null && record.Matched;
                if (matched && record.HasStrong)
                {
                    SudoAuthLineParser.MarkContinuation(row, null);
                    row.Details += record.Unreadable || record.Actor != row.User ? " | continuation_unreadable=1" : " | continuation=" + record.Text;
                }
                // No record means a cap dropped it, so its continuation was never looked up.
                if (coverage || record == null || (matched && record.Weak) || seq < uidDrop)
                {
                    row.Origin = "unverified";
                    row.Details += " | continuation_unchecked=1";
                }
            }
        }

        private sealed class JournalFileCandidate
        {
            public ulong MaxReadTime;
            public string FullPath = "";
            public string SourcePath = "";
        }

        private sealed class PendingAuthRow
        {
            public SequenceRecord Record;
            public ulong Seqnum;
            public bool MissingKey;
            public UacArtifactCsvDeriver.UacAuthEventRow Row;
            public ulong RealtimeUsec;
            public int FileOrdinal;
            public long EntryOffset;
        }
    }
}