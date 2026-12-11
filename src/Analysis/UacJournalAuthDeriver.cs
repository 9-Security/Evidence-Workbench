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
#endif

        public static int AppendAuthRowsFromJournals(string sourceRoot, StreamWriter sw,
            HashSet<string> seen, int rowsWritten, int maxRows, List<string> warnings)
        {
            if (rowsWritten >= maxRows)
                return rowsWritten;

            int rowBudget = maxRows;
            // Verified rows get their own newest-N selector so a flood of forged (unverified) rows,
            // for example from `logger -t sudo`, cannot push genuine verified rows past the cap.
            var selector = new JournalNewestSelector<PendingAuthRow>(rowBudget - rowsWritten, EstimateAuthRowChars);
            var verifiedSelector = new JournalNewestSelector<PendingAuthRow>(rowBudget - rowsWritten, EstimateAuthRowChars);
            List<JournalFileCandidate> files = ListJournalFiles(sourceRoot, warnings);
            if (JournalWorkBudget.Current != null)
                JournalWorkBudget.Current.RegisterPlannedFiles(files.ConvertAll(f => f.SourcePath));
            string minimumTimeWritten = "";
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
                    AcceptAuthCandidate(fileIndex, entry, file, pendingSeen, selector, verifiedSelector, rowBudget, rowsWritten);
                    return false;
                }, int.MaxValue, file.SourcePath);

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

            selector.EmitRetainedTextWarningIfNeeded(warnings);
            verifiedSelector.EmitRetainedTextWarningIfNeeded(warnings);

            List<PendingAuthRow> chosen = verifiedSelector.ToSortedListDescending();
            chosen.AddRange(selector.ToSortedListDescending());
            for (int i = 0; i < chosen.Count && rowsWritten < maxRows; i++)
            {
                PendingAuthRow pending = chosen[i];
                string key = UacArtifactCsvDeriver.BuildAuthDedupKeyPublic(pending.Row);
                if (!seen.Add(key))
                    continue;
                UacArtifactCsvDeriver.WriteAuthEventRow(sw, pending.Row);
                string kept = pending.Row.TimeUtc ?? pending.Row.TimeText ?? "";
                if (minimumTimeWritten.Length == 0 || string.Compare(kept, minimumTimeWritten, StringComparison.Ordinal) < 0)
                    minimumTimeWritten = kept;
                rowsWritten++;
            }

            if (rowsWritten >= maxRows && warnings != null)
            {
                warnings.Add("UAC derive: journal auth capped at " + maxRows.ToString(CultureInfo.InvariantCulture) +
                    " rows" + (minimumTimeWritten.Length > 0 ? "; oldest kept TimeUtc=" + minimumTimeWritten : "") + ".");
            }

            return rowsWritten;
        }

        private static int EstimateAuthRowChars(PendingAuthRow row)
        {
            if (row == null || row.Row == null)
                return 0;
            return JournalRetainedText.CountAuthRowStrings(row.Row);
        }

        private static void AcceptAuthCandidate(int fileOrdinal, JournalParsedEntry entry, JournalFileCandidate file,
            HashSet<string> pendingSeen, JournalNewestSelector<PendingAuthRow> selector,
            JournalNewestSelector<PendingAuthRow> verifiedSelector, int rowBudget, int rowsWritten)
        {
            if (entry == null)
                return;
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

            string dedup = UacArtifactCsvDeriver.BuildAuthDedupKeyPublic(row);
            if (!pendingSeen.Add(dedup))
                return;

            JournalNewestSelector<PendingAuthRow> target =
                string.Equals(row.Origin, "verified", StringComparison.OrdinalIgnoreCase) ? verifiedSelector : selector;
            target.Consider(
                new PendingAuthRow { Row = row, RealtimeUsec = entry.RealtimeUsec },
                entry.RealtimeUsec,
                fileOrdinal,
                entry.EntryOffset);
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

        private static List<JournalFileCandidate> ListJournalFiles(string sourceRoot, List<string> warnings)
        {
            var catalog = new List<JournalFileCatalog.JournalFileInfo>();
            try
            {
                foreach (string path in Directory.EnumerateFiles(sourceRoot, "*", SearchOption.AllDirectories))
                {
                    if (!UacJournalDeriver.IsJournalFilePath(path))
                        continue;
                    catalog.Add(new JournalFileCatalog.JournalFileInfo
                    {
                        FullPath = path,
                        SourcePath = UacJournalDeriver.ToRelativeSourcePath(sourceRoot, path)
                    });
                }
            }
            catch { }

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

        private sealed class JournalFileCandidate
        {
            public string FullPath = "";
            public string SourcePath = "";
        }

        private sealed class PendingAuthRow
        {
            public UacArtifactCsvDeriver.UacAuthEventRow Row;
            public ulong RealtimeUsec;
        }
    }
}