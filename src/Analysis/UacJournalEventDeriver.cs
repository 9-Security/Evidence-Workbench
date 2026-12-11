using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Utils;

namespace IR_Collect.Analysis
{
    public static class UacJournalEventDeriver
    {
        private const int MaxJournalFiles = 64;
        private const int MaxJournalEventRows = 100000;
#if INCLUDE_TESTS
        internal static int? TestMaxJournalEventRowsOverride;
#endif

        private static readonly HashSet<string> IdentifierAllowlist = new HashSet<string>(StringComparer.Ordinal)
        {
            "sshd", "sshd-session", "sudo", "su", "login", "systemd-logind",
            "adduser", "addgroup", "useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel",
            "passwd", "chpasswd", "chage", "gpasswd", "newusers",
            "polkitd", "pkexec", "cron", "CRON", "crond", "anacron", "atd", "at", "systemd-sysusers"
        };

        public static void DeriveInto(string sourceRoot, string outputRoot, List<string> warnings)
        {
            if (string.IsNullOrWhiteSpace(sourceRoot) || !Directory.Exists(sourceRoot))
                return;
            if (string.IsNullOrWhiteSpace(outputRoot))
                return;

            string output = Path.Combine(outputRoot, ArtifactNames.UacJournalEventsCsv);
            if (File.Exists(output))
                return;

            List<JournalFileCandidate> files = ListJournalFiles(sourceRoot, warnings);
            if (files.Count == 0)
                return;

            int rowBudget = MaxJournalEventRows;
#if INCLUDE_TESTS
            if (TestMaxJournalEventRowsOverride.HasValue)
                rowBudget = TestMaxJournalEventRowsOverride.Value;
#endif

            var selector = new JournalNewestSelector<JournalEventRow>(rowBudget, EstimateEventRowChars);

            if (JournalWorkBudget.Current != null)
                JournalWorkBudget.Current.RegisterPlannedFiles(files.ConvertAll(f => f.SourcePath));

            JournalWorkBudget.SetLane(JournalBudgetLane.Event);
            try
            {
            for (int fileIndex = 0; fileIndex < files.Count; fileIndex++)
            {
                JournalFileCandidate file = files[fileIndex];
                if (JournalWorkBudget.Current != null && !JournalWorkBudget.Current.CanContinue())
                {
                    JournalWorkBudget.Current.MarkFileSkipped(file.SourcePath);
                    for (int skip = fileIndex + 1; skip < files.Count; skip++)
                        JournalWorkBudget.Current.MarkFileSkipped(files[skip].SourcePath);
                    break;
                }

                if (JournalWorkBudget.Current != null && !JournalWorkBudget.Current.CanContinue(file.SourcePath))
                {
                    JournalWorkBudget.Current.MarkFileSkipped(file.SourcePath);
                    continue;
                }

                if (JournalWorkBudget.Current != null)
                    JournalWorkBudget.Current.RegisterPendingFile(file.SourcePath);

                JournalReadResult read = UacJournalReader.Read(file.FullPath, delegate(JournalParsedEntry entry)
                {
                    if (!AcceptJournalEventEntry(entry))
                        return false;
                    JournalEventRow row;
                    if (!TryMapEventRow(entry, file.SourcePath, out row))
                        return false;
                    selector.Consider(row, entry.RealtimeUsec, fileIndex, entry.EntryOffset);
                    return false;
                }, int.MaxValue, file.SourcePath);
                if (!string.IsNullOrEmpty(read.RejectionReason))
                {
                    if (JournalWorkBudget.Current != null)
                        JournalWorkBudget.Current.MarkFileRejected(file.SourcePath, read.RejectionReason);
                    Warn(warnings, "journal not parsed: " + file.SourcePath + ": " + read.RejectionReason);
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

            List<JournalEventRow> collected = selector.ToSortedListDescending();
            collected.Sort(delegate(JournalEventRow a, JournalEventRow b)
            {
                int time = string.Compare(a.TimeUtc, b.TimeUtc, StringComparison.Ordinal);
                if (time != 0) return time;
                return string.Compare(a.SourcePath, b.SourcePath, StringComparison.OrdinalIgnoreCase);
            });

            if (collected.Count == 0)
                return;

            string oldestKeptUtc = collected[0].TimeUtc ?? "";

            AtomicFile.WriteText(output, new UTF8Encoding(false), delegate(StreamWriter sw)
            {
                sw.WriteLine("TimeUtc,TimeParseStatus,Host,Identifier,ProcessId,Uid,Unit,Priority,Transport,Executable,CommandLine,Message,BootId,Seqnum,SourcePath,EntryIndex,Details,JournalExe,JournalComm");
                foreach (JournalEventRow row in collected)
                {
                    sw.WriteLine(string.Join(",", new string[]
                    {
                        CsvUtils.EscapeField(row.TimeUtc),
                        CsvUtils.EscapeField(row.TimeParseStatus),
                        CsvUtils.EscapeField(row.Host),
                        CsvUtils.EscapeField(row.Identifier),
                        CsvUtils.EscapeField(row.ProcessId),
                        CsvUtils.EscapeField(row.Uid),
                        CsvUtils.EscapeField(row.Unit),
                        CsvUtils.EscapeField(row.Priority),
                        CsvUtils.EscapeField(row.Transport),
                        CsvUtils.EscapeField(row.Executable),
                        CsvUtils.EscapeField(row.CommandLine),
                        CsvUtils.EscapeField(row.Message),
                        CsvUtils.EscapeField(row.BootId),
                        CsvUtils.EscapeField(row.Seqnum),
                        CsvUtils.EscapeField(row.SourcePath),
                        row.EntryIndex.ToString(CultureInfo.InvariantCulture),
                        CsvUtils.EscapeField(row.Details),
                        CsvUtils.EscapeField(row.JournalExe),
                        CsvUtils.EscapeField(row.JournalComm)
                    }));
                }
            });

            if (collected.Count >= rowBudget)
            {
                Warn(warnings, "journal events capped at " + rowBudget.ToString(CultureInfo.InvariantCulture) +
                    " rows" + (oldestKeptUtc.Length > 0 ? "; oldest kept TimeUtc=" + oldestKeptUtc : "") + ".");
            }

            Logger.Info("Derived " + ArtifactNames.UacJournalEventsCsv + " (" +
                collected.Count.ToString(CultureInfo.InvariantCulture) + " rows).");
        }

        private static int EstimateEventRowChars(JournalEventRow row)
        {
            return JournalRetainedText.CountEventRowStrings(row);
        }

        internal static bool AcceptJournalEventEntry(JournalParsedEntry entry)
        {
            if (entry == null)
                return false;

            string identifier;
            entry.Fields.TryGetValue("SYSLOG_IDENTIFIER", out identifier);
            if (string.IsNullOrEmpty(identifier))
                entry.Fields.TryGetValue("_COMM", out identifier);

            bool highPriority = false;
            string priText;
            if (entry.Fields.TryGetValue("PRIORITY", out priText))
            {
                int priority;
                if (int.TryParse(priText, NumberStyles.Integer, CultureInfo.InvariantCulture, out priority))
                    highPriority = priority >= 0 && priority <= 3;
            }

            bool allowlisted = !string.IsNullOrEmpty(identifier) && IdentifierAllowlist.Contains(identifier);
            return allowlisted || highPriority;
        }

        internal static bool TryMapEventRow(JournalParsedEntry entry, string sourcePath, out JournalEventRow row)
        {
            row = null;
            if (entry == null)
                return false;
            if (!AcceptJournalEventEntry(entry))
                return false;

            string identifier;
            entry.Fields.TryGetValue("SYSLOG_IDENTIFIER", out identifier);
            if (string.IsNullOrEmpty(identifier))
                entry.Fields.TryGetValue("_COMM", out identifier);

            string priText;
            entry.Fields.TryGetValue("PRIORITY", out priText);

            row = new JournalEventRow();
            row.TimeUtc = entry.TimeUtc ?? "";
            row.TimeParseStatus = entry.TimeParseStatus ?? "";
            entry.Fields.TryGetValue("_HOSTNAME", out row.Host);
            row.Identifier = identifier ?? "";
            string pid;
            if (!entry.Fields.TryGetValue("_PID", out pid) || string.IsNullOrEmpty(pid))
                entry.Fields.TryGetValue("SYSLOG_PID", out pid);
            row.ProcessId = pid ?? "";
            entry.Fields.TryGetValue("_UID", out row.Uid);
            entry.Fields.TryGetValue("_SYSTEMD_UNIT", out row.Unit);
            row.Priority = priText ?? "";
            entry.Fields.TryGetValue("_EXE", out row.JournalExe);
            entry.Fields.TryGetValue("_COMM", out row.JournalComm);
            entry.Fields.TryGetValue("_TRANSPORT", out row.Transport);
            entry.Fields.TryGetValue("_EXE", out row.Executable);
            if (string.IsNullOrEmpty(row.Executable))
                entry.Fields.TryGetValue("_COMM", out row.Executable);
            entry.Fields.TryGetValue("_CMDLINE", out row.CommandLine);
            entry.Fields.TryGetValue("MESSAGE", out row.Message);
            row.BootId = entry.BootId ?? "";
            row.Seqnum = entry.Seqnum.ToString(CultureInfo.InvariantCulture);
            row.SourcePath = sourcePath ?? "";
            row.EntryIndex = entry.EntryIndex;
            if (entry.CompressedFields > 0 || entry.BinaryFields > 0 || entry.ClippedFields > 0 || entry.InvalidUtf8Fields > 0)
                row.Details = "compressed_fields=" + entry.CompressedFields.ToString(CultureInfo.InvariantCulture) +
                    ";binary_fields=" + entry.BinaryFields.ToString(CultureInfo.InvariantCulture) +
                    ";clipped_fields=" + entry.ClippedFields.ToString(CultureInfo.InvariantCulture) +
                    (entry.InvalidUtf8Fields > 0
                        ? ";invalid_utf8_fields=" + entry.InvalidUtf8Fields.ToString(CultureInfo.InvariantCulture)
                        : "");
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
                Warn(warnings, "journal file budget keeps newest " + MaxJournalFiles.ToString(CultureInfo.InvariantCulture) +
                    " file(s); " + extra.ToString(CultureInfo.InvariantCulture) + " not read" +
                    (skipped.Length > 0 ? ": " + string.Join(", ", skipped) : "") + ".");
                for (int si = MaxJournalFiles; si < files.Count; si++)
                {
                    if (JournalWorkBudget.Current != null)
                        JournalWorkBudget.Current.MarkFileSkipped(files[si].SourcePath);
                }
                files = files.Take(MaxJournalFiles).ToList();
            }
            return files;
        }

        private static void Warn(List<string> warnings, string message)
        {
            if (warnings != null) warnings.Add("UAC derive: " + message);
        }

        private sealed class JournalFileCandidate
        {
            public string FullPath = "";
            public string SourcePath = "";
        }

        internal sealed class JournalEventRow
        {
            public string TimeUtc = "";
            public string TimeParseStatus = "";
            public string Host = "";
            public string Identifier = "";
            public string ProcessId = "";
            public string Uid = "";
            public string Unit = "";
            public string Priority = "";
            public string Transport = "";
            public string Executable = "";
            public string JournalExe = "";
            public string JournalComm = "";
            public string CommandLine = "";
            public string Message = "";
            public string BootId = "";
            public string Seqnum = "";
            public string SourcePath = "";
            public int EntryIndex;
            public string Details = "";
        }
    }
}