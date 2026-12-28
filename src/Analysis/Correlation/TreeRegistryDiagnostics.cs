using System;
using System.Collections.Generic;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Analysis.Correlation
{
    internal sealed partial class TreeRegistryFacts
    {
        private const int MaxExamplePaths = 5;

#if INCLUDE_TESTS
        internal static int FormatWarningPathCallsForTest;
#endif

        private int _corruptHives;
        private int _tooLargeHives;
        private int _unreadableHives;
        private int _readErrorHives;
        private int _unexpectedErrorHives;
        private int _checksumMismatchHives;
        private int _missingControlSetHives;
        private int _workLimitHives;
        private long _corruptEntries;
        private int _corruptEntryHives;
        private long _subkeyLimitKeys;
        private long _valueLimitKeys;
        private long _valueDataLimitKeys;
        private long _keysNotRead;
        private int _keysNotReadHives;
        private long _oversizedValues;
        private int _oversizedValueHives;
        private long _nonTextValues;
        private int _nonTextValueHives;
        private long _factLimitSkipped;
        private long _textBudgetSkipped;
        private bool _factLimitHit;
        private bool _textBudgetHit;
        private bool _diagnosticsTruncated;
        private int _hivesNotRead;

        private string _currentHiveOrigPath;
        private string _currentHiveWarningPath;
        private bool _currentHiveExampleRecorded;
        private bool _currentHiveHadNonText;
        private bool _currentHiveHadKeysNotRead;

        private sealed class DirtyReasonGroup
        {
            internal readonly string Reason;
            internal readonly List<string> Paths = new List<string>();

            internal DirtyReasonGroup(string reason)
            {
                Reason = reason;
            }
        }

        private readonly List<string> _examples = new List<string>();
        private int _logsAppliedCount;
        private readonly List<string> _logsAppliedPaths = new List<string>();
        private int _dirtyCount;
        private int _partlyCompletedCount;
        private int _dirtyPathsCollected;
        private readonly List<DirtyReasonGroup> _dirtyReasonGroups = new List<DirtyReasonGroup>();

        internal bool HasIncompleteNormalization
        {
            get { return _readErrorHives > 0 || _unexpectedErrorHives > 0; }
        }

        private void BeginHiveDiagnostics(string origPath)
        {
            _currentHiveOrigPath = origPath ?? "";
            _currentHiveWarningPath = null;
            _currentHiveExampleRecorded = false;
            _currentHiveHadNonText = false;
            _currentHiveHadKeysNotRead = false;
        }

        private void EndHiveDiagnostics()
        {
            _currentHiveOrigPath = null;
            _currentHiveWarningPath = null;
            _currentHiveExampleRecorded = false;
        }

        private void RecordHiveDiagnostics(RegfHive hive, string origPath)
        {
            if (hive.WorkLimitHit) { _workLimitHives++; AddExample(origPath); }
            if (hive.ReadErrorHit) { _readErrorHives++; AddExample(origPath); }
            if (hive.DiagnosticsTruncated) { _diagnosticsTruncated = true; AddExample(origPath); }
            if (hive.CorruptEntriesSkipped > 0) { _corruptEntries += hive.CorruptEntriesSkipped; _corruptEntryHives++; AddExample(origPath); }
            if (hive.SubkeyLimitKeys > 0) { _subkeyLimitKeys += hive.SubkeyLimitKeys; AddExample(origPath); }
            if (hive.ValueLimitKeys > 0) { _valueLimitKeys += hive.ValueLimitKeys; AddExample(origPath); }
            if (hive.ValueDataLimitKeys > 0) { _valueDataLimitKeys += hive.ValueDataLimitKeys; AddExample(origPath); }
            if (hive.OversizedValuesSkipped > 0) { _oversizedValues += hive.OversizedValuesSkipped; _oversizedValueHives++; AddExample(origPath); }
        }

        private void RecordNonTextValue(string origPath)
        {
            _nonTextValues++;
            if (!_currentHiveHadNonText)
            {
                _currentHiveHadNonText = true;
                _nonTextValueHives++;
                AddExample(origPath);
            }
        }

        private void RecordKeysNotRead(string origPath, long count)
        {
            if (count <= 0L) return;
            _keysNotRead += count;
            if (!_currentHiveHadKeysNotRead)
            {
                _currentHiveHadKeysNotRead = true;
                _keysNotReadHives++;
                AddExample(origPath);
            }
        }

        private void RecordMissingControlSet(string origPath)
        {
            _missingControlSetHives++;
            AddExample(origPath);
        }

        private void RecordFactLimitSkipped(string origPath, long count = 1L)
        {
            _factLimitHit = true;
            _factLimitSkipped += count > 0L ? count : 1L;
            AddExample(origPath);
        }

        private void AddLogsAppliedPath(string origPath)
        {
            if (_logsAppliedPaths.Count >= MaxExamplePaths)
                return;
            string safe = GetWarningPathForHive(origPath);
            if (safe.Length > 0 && !_logsAppliedPaths.Contains(safe))
                _logsAppliedPaths.Add(safe);
        }

        private void AddDirtyEntry(string reason, string origPath)
        {
            string normalizedReason = string.IsNullOrEmpty(reason) ? RegfLogReplay.ReasonNoLogs : reason;
            DirtyReasonGroup group = FindOrCreateDirtyGroup(normalizedReason);
            if (_dirtyPathsCollected >= MaxExamplePaths)
                return;
            string safe = GetWarningPathForHive(origPath);
            if (safe.Length > 0 && !ContainsDirtyPath(safe))
            {
                group.Paths.Add(safe);
                _dirtyPathsCollected++;
            }
        }

        private DirtyReasonGroup FindOrCreateDirtyGroup(string reason)
        {
            for (int i = 0; i < _dirtyReasonGroups.Count; i++)
            {
                if (string.Equals(_dirtyReasonGroups[i].Reason, reason, StringComparison.Ordinal))
                    return _dirtyReasonGroups[i];
            }
            var created = new DirtyReasonGroup(reason);
            _dirtyReasonGroups.Add(created);
            return created;
        }

        private bool ContainsDirtyPath(string path)
        {
            for (int i = 0; i < _dirtyReasonGroups.Count; i++)
            {
                if (_dirtyReasonGroups[i].Paths.Contains(path))
                    return true;
            }
            return false;
        }

        private void AddExample(string origPath)
        {
            if (_examples.Count >= MaxExamplePaths)
                return;
            bool isCurrent = IsCurrentHivePath(origPath);
            if (isCurrent && _currentHiveExampleRecorded)
                return;
            string name = GetWarningPathForHive(origPath);
            if (isCurrent)
                _currentHiveExampleRecorded = true;
            if (name.Length > 0 && !_examples.Contains(name))
                _examples.Add(name);
        }

        private bool IsCurrentHivePath(string origPath)
        {
            if (_currentHiveOrigPath == null) return false;
            string candidate = origPath ?? "";
            return ReferenceEquals(candidate, _currentHiveOrigPath) ||
                string.Equals(candidate, _currentHiveOrigPath, StringComparison.Ordinal);
        }

        private string GetWarningPathForHive(string origPath)
        {
            if (IsCurrentHivePath(origPath))
            {
                if (_currentHiveWarningPath == null)
                    _currentHiveWarningPath = FormatWarningPath(origPath);
                return _currentHiveWarningPath;
            }
            return FormatWarningPath(origPath);
        }

        /// <summary>
        /// Renders a readable path for load warnings (decoding ArchiveIntake %0025 and Velociraptor %XX
        /// escapes per segment, then sanitizing control/format characters) without modifying fact fields.
        /// </summary>
        internal static string FormatWarningPath(string origPath)
        {
#if INCLUDE_TESTS
            FormatWarningPathCallsForTest++;
#endif
            if (string.IsNullOrEmpty(origPath)) return "";
            string[] segments = origPath.Replace('\\', '/').Split('/');
            for (int i = 0; i < segments.Length; i++)
            {
                string seg = segments[i];
                if (seg.IndexOf('%') < 0) continue;
                string unescaped = seg.Replace("%0025", "%");
                string decoded;
                segments[i] = TreeTaskPath.TryDecodeVelociraptorEscapes(unescaped, out decoded)
                    ? decoded
                    : unescaped;
            }
            return UntrustedText.SanitizeUtf8String(string.Join("/", segments));
        }

        internal static bool IsLoaderWarning(string warning)
        {
            if (string.IsNullOrEmpty(warning)) return false;
            if (warning == SamWarning || warning.StartsWith(SkipsWarningPrefix, StringComparison.OrdinalIgnoreCase) ||
                warning.StartsWith(LogsAppliedWarningPrefix, StringComparison.OrdinalIgnoreCase))
                return true;
            int i = 0;
            while (i < warning.Length && warning[i] >= '0' && warning[i] <= '9') i++;
            if (i == 0 || warning.Length - i < DirtyHiveWarningMarker.Length)
                return false;
            return string.Compare(warning, i, DirtyHiveWarningMarker, 0, DirtyHiveWarningMarker.Length,
                StringComparison.OrdinalIgnoreCase) == 0;
        }

        private static void ClearPreviousWarnings(CaseData data)
        {
            if (data == null || data.LoadWarnings == null)
                return;
            lock (data.LoadWarnings)
            {
                for (int i = data.LoadWarnings.Count - 1; i >= 0; i--)
                {
                    if (IsLoaderWarning(data.LoadWarnings[i]))
                        data.LoadWarnings.RemoveAt(i);
                }
            }
        }

        private void EmitLoadWarnings(CaseData data)
        {
            if (data == null || data.LoadWarnings == null)
                return;
            string logsAppliedNotice = BuildLogsAppliedNotice();
            string dirtyWarning = BuildDirtyWarning();
            string summary = BuildSummaryWarning();
            if (!_samIncomplete && logsAppliedNotice == null && dirtyWarning == null && string.IsNullOrEmpty(summary))
                return;
            lock (data.LoadWarnings)
            {
                if (_samIncomplete) data.LoadWarnings.Add(SamWarning);
                if (logsAppliedNotice != null)
                    data.LoadWarnings.Add(logsAppliedNotice);
                if (dirtyWarning != null)
                    data.LoadWarnings.Add(dirtyWarning);
                if (!string.IsNullOrEmpty(summary))
                    data.LoadWarnings.Add(summary);
            }
        }

        private string BuildLogsAppliedNotice()
        {
            if (_logsAppliedCount <= 0)
                return null;
            if (_logsAppliedPaths.Count > 0)
                return LogsAppliedWarningPrefix + _logsAppliedCount + " registry hive(s): " +
                    string.Join(", ", _logsAppliedPaths.ToArray()) + ".";
            return LogsAppliedWarningPrefix + _logsAppliedCount + " registry hive(s).";
        }

        private string BuildDirtyWarning()
        {
            if (_dirtyCount <= 0)
                return null;
            var clauses = new List<string>(_dirtyReasonGroups.Count);
            for (int i = 0; i < _dirtyReasonGroups.Count; i++)
            {
                DirtyReasonGroup group = _dirtyReasonGroups[i];
                if (group.Paths.Count > 0)
                    clauses.Add(group.Reason + " for " + string.Join(", ", group.Paths.ToArray()));
                else
                    clauses.Add(group.Reason);
            }
            string detail = clauses.Count > 0 ? string.Join("; ", clauses.ToArray()) : RegfLogReplay.ReasonNoLogs;
            if (_partlyCompletedCount > 0)
            {
                string partialSuffix = _partlyCompletedCount == _dirtyCount
                    ? "); partly completed in memory; changes still in the logs are not read."
                    : "); " + _partlyCompletedCount + " partly completed in memory; changes still in the logs are not read.";
                return _dirtyCount + DirtyHiveWarningMarker + detail + partialSuffix;
            }
            return _dirtyCount + DirtyHiveWarningMarker + detail + "); changes still in the logs are not read.";
        }

        private string BuildSummaryWarning()
        {
            var parts = new List<string>();
            if (_corruptHives > 0) parts.Add("corrupt hive " + _corruptHives);
            AddUnitPart(parts, "too large", _tooLargeHives, "hive", "hives");
            AddUnitPart(parts, "unreadable", _unreadableHives, "hive", "hives");
            AddUnitPart(parts, "read error", _readErrorHives, "hive", "hives");
            AddUnitPart(parts, "unexpected error", _unexpectedErrorHives, "hive", "hives");
            AddUnitPart(parts, "checksum mismatch", _checksumMismatchHives, "hive", "hives");
            AddUnitPart(parts, "missing control set", _missingControlSetHives, "hive", "hives");
            AddInHivesPart(parts, "corrupt entries", _corruptEntries, _corruptEntryHives);
            AddUnitPart(parts, "work limit", _workLimitHives, "hive", "hives");
            AddUnitPart(parts, "subkey limit", _subkeyLimitKeys, "key", "keys");
            AddUnitPart(parts, "value limit", _valueLimitKeys, "key", "keys");
            AddUnitPart(parts, "value data limit", _valueDataLimitKeys, "key", "keys");
            if (_usbBudgetStopped || _usbDeviceBudgetStopped)
                parts.Add("USB fact budget reached (2000 facts or 2 MiB)");
            AddInHivesPart(parts, "keys not read", _keysNotRead, _keysNotReadHives);
            AddInHivesPart(parts, "value too large", _oversizedValues, _oversizedValueHives);
            AddInHivesPart(parts, "non-text values", _nonTextValues, _nonTextValueHives);
            if (_factLimitSkipped > 0) parts.Add("fact limit " + _factLimitSkipped);
            else if (_factLimitHit) parts.Add("fact limit");
            if (_textBudgetSkipped > 0) parts.Add("text budget " + _textBudgetSkipped);
            else if (_textBudgetHit) parts.Add("text budget");
            if (_hivesNotRead > 0) parts.Add("hives not read " + _hivesNotRead);

            if (parts.Count == 0 && !_diagnosticsTruncated)
                return null;

            string summary = SkipsWarningPrefix + string.Join("; ", parts.ToArray());
            if (_diagnosticsTruncated)
                summary += (parts.Count > 0 ? " " : "") + "(diagnostics truncated)";
            if (_examples.Count > 0)
                summary += " (examples: " + string.Join(", ", _examples.ToArray()) + ")";
            return summary + ".";
        }

        private static void AddUnitPart(List<string> parts, string label, long count, string singular, string plural)
        {
            if (count <= 0) return;
            parts.Add(label + " " + count + " " + (count == 1 ? singular : plural));
        }

        private static void AddInHivesPart(List<string> parts, string label, long count, int hives)
        {
            if (count <= 0) return;
            parts.Add(label + " " + count + " in " + hives + " " + (hives == 1 ? "hive" : "hives"));
        }
    }
}
