using System;
using System.Collections.Generic;
using System.Globalization;

namespace IR_Collect.Analysis
{
    internal enum JournalBudgetLane
    {
        Shared = 0,
        Auth = 1,
        Event = 2
    }

    /// <summary>Shared work budget for journal parsing during one UAC derive pass.</summary>
    internal sealed class JournalWorkBudget
    {
        public const int GlobalUnitLimit = 40000000;
        public const int PerFileUnitLimit = 8000000;
        public const int WallClockSeconds = 120;
        public const int AuthUnitShare = GlobalUnitLimit / 4;
        public const int AuthLaneSharePercent = 40;

        [ThreadStatic]
        private static JournalWorkBudget _current;

        [ThreadStatic]
        private static JournalBudgetLane _lane;

        private bool _clockStarted;
        private DateTime _activeSinceUtc;
        private bool _clockRunning;
        private double _accumulatedActiveSeconds;
        private double _authLaneSeconds;
        private double _eventLaneSeconds;
        private int _unitsConsumed;
        private readonly Dictionary<string, int> _perFileAuthUnits = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, int> _perFileEventUnits = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _notFullyRead = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _pendingFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _completedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _skippedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _plannedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _rejectedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _rejectedReasons = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private int _authUnitsConsumed;
        private bool _authLaneExhausted;
        private bool _authLaneExhaustionWarned;
        private bool _exhaustionWarned;
        private bool _partialAggregateWarned;

        public bool Exhausted { get; private set; }

#if INCLUDE_TESTS
        internal static int? TestUnitLimitOverride;
        internal static int? TestWallClockSecondsOverride;
        internal static int? TestPerFileUnitLimitOverride;
        internal static int? TestAuthUnitShareOverride;
        internal static int? TestAuthPerFileUnitLimitOverride;
        internal static int? TestAuthWallClockSecondsOverride;
#endif

        public static JournalWorkBudget Current
        {
            get { return _current; }
        }

        public static void SetCurrent(JournalWorkBudget budget)
        {
            _current = budget;
        }

        public static void SetLane(JournalBudgetLane lane)
        {
            if (_current != null)
                _current.SwitchLane(_lane, lane);
            _lane = lane;
        }

        public static JournalBudgetLane Lane
        {
            get { return _lane; }
        }

        public int AuthUnitShareLimit
        {
            get
            {
#if INCLUDE_TESTS
                if (TestAuthUnitShareOverride.HasValue)
                    return TestAuthUnitShareOverride.Value;
#endif
                return AuthUnitShare;
            }
        }

        public bool AuthLaneExhausted
        {
            get { return _authLaneExhausted; }
        }

        public JournalWorkBudget()
        {
        }

        public void StartWallClockIfNeeded()
        {
            if (!_clockStarted)
                _clockStarted = true;
            ResumeWallClock();
        }

        public void ResumeWallClock()
        {
            if (_clockRunning)
                return;
            _clockRunning = true;
            _activeSinceUtc = DateTime.UtcNow;
        }

        public void PauseWallClock()
        {
            if (!_clockRunning)
                return;
            AccumulateLaneSeconds(_lane, (DateTime.UtcNow - _activeSinceUtc).TotalSeconds);
            _clockRunning = false;
        }

        private void SwitchLane(JournalBudgetLane from, JournalBudgetLane to)
        {
            if (!_clockRunning || from == to)
                return;
            AccumulateLaneSeconds(from, (DateTime.UtcNow - _activeSinceUtc).TotalSeconds);
            _activeSinceUtc = DateTime.UtcNow;
        }

        private void AccumulateLaneSeconds(JournalBudgetLane lane, double elapsed)
        {
            if (elapsed <= 0)
                return;
            _accumulatedActiveSeconds += elapsed;
            if (lane == JournalBudgetLane.Auth)
                _authLaneSeconds += elapsed;
            else if (lane == JournalBudgetLane.Event)
                _eventLaneSeconds += elapsed;
        }

        public int UnitLimit
        {
            get
            {
#if INCLUDE_TESTS
                if (TestUnitLimitOverride.HasValue)
                    return TestUnitLimitOverride.Value;
#endif
                return GlobalUnitLimit;
            }
        }

        public int PerFileLimit
        {
            get
            {
#if INCLUDE_TESTS
                if (TestPerFileUnitLimitOverride.HasValue)
                    return TestPerFileUnitLimitOverride.Value;
#endif
                return PerFileUnitLimit;
            }
        }

        public int AuthPerFileUnitLimit
        {
            get
            {
#if INCLUDE_TESTS
                if (TestAuthPerFileUnitLimitOverride.HasValue)
                    return TestAuthPerFileUnitLimitOverride.Value;
#endif
                return PerFileLimit * AuthLaneSharePercent / 100;
            }
        }

        public bool IsExpired()
        {
            if (!_clockStarted)
                return false;
            return GlobalElapsedSeconds() >= GlobalWallClockLimit();
        }

        private double GlobalElapsedSeconds()
        {
            double elapsed = _accumulatedActiveSeconds;
            if (_clockRunning)
                elapsed += (DateTime.UtcNow - _activeSinceUtc).TotalSeconds;
            return elapsed;
        }

        private double AuthLaneElapsedSeconds()
        {
            double elapsed = _authLaneSeconds;
            if (_clockRunning && _lane == JournalBudgetLane.Auth)
                elapsed += (DateTime.UtcNow - _activeSinceUtc).TotalSeconds;
            return elapsed;
        }

        private int GlobalWallClockLimit()
        {
            int limit = WallClockSeconds;
#if INCLUDE_TESTS
            if (TestWallClockSecondsOverride.HasValue)
                limit = TestWallClockSecondsOverride.Value;
#endif
            return limit;
        }

        private int AuthLaneWallClockShare()
        {
#if INCLUDE_TESTS
            if (TestAuthWallClockSecondsOverride.HasValue)
                return TestAuthWallClockSecondsOverride.Value;
#endif
            return GlobalWallClockLimit() * AuthLaneSharePercent / 100;
        }

        private bool AuthLaneTimeShareExpired()
        {
            return AuthLaneElapsedSeconds() >= AuthLaneWallClockShare();
        }

        public bool CanContinue()
        {
            if (Exhausted || _unitsConsumed >= UnitLimit)
                return false;
            if (_lane == JournalBudgetLane.Auth)
                return !_authLaneExhausted && _authUnitsConsumed < AuthUnitShareLimit;
            return !IsExpired();
        }

        public bool CanContinue(string sourcePath)
        {
            if (!CanContinue())
                return false;
            if (_lane == JournalBudgetLane.Auth && _authLaneExhausted)
                return false;
            if (string.IsNullOrEmpty(sourcePath))
                return true;
            int fileUsed;
            if (_lane == JournalBudgetLane.Auth)
            {
                _perFileAuthUnits.TryGetValue(sourcePath, out fileUsed);
                return fileUsed < AuthPerFileUnitLimit;
            }
            _perFileEventUnits.TryGetValue(sourcePath, out fileUsed);
            return fileUsed < PerFileLimit;
        }

        public void RegisterPlannedFiles(IEnumerable<string> sourcePaths)
        {
            if (sourcePaths == null)
                return;
            foreach (string path in sourcePaths)
            {
                if (!string.IsNullOrEmpty(path))
                    _plannedFiles.Add(path);
            }
        }

        public void RegisterPendingFile(string sourcePath)
        {
            if (!string.IsNullOrEmpty(sourcePath))
            {
                _plannedFiles.Add(sourcePath);
                _pendingFiles.Add(sourcePath);
            }
        }

        public void MarkFileCompleted(string sourcePath)
        {
            if (string.IsNullOrEmpty(sourcePath))
                return;
            if (_notFullyRead.Contains(sourcePath) || _skippedFiles.Contains(sourcePath))
                return;
            _pendingFiles.Remove(sourcePath);
            _completedFiles.Add(sourcePath);
        }

        public void MarkFileSkipped(string sourcePath)
        {
            if (string.IsNullOrEmpty(sourcePath))
                return;
            _pendingFiles.Remove(sourcePath);
            _skippedFiles.Add(sourcePath);
            _notFullyRead.Add(sourcePath);
        }

        public void NotePartialFile(string sourcePath)
        {
            if (!string.IsNullOrEmpty(sourcePath))
                _notFullyRead.Add(sourcePath);
        }

        public void MarkFileRejected(string sourcePath, string reason)
        {
            if (string.IsNullOrEmpty(sourcePath))
                return;
            _pendingFiles.Remove(sourcePath);
            _rejectedFiles.Add(sourcePath);
            _notFullyRead.Add(sourcePath);
            if (!string.IsNullOrEmpty(reason))
                _rejectedReasons[sourcePath] = reason;
        }

        public void FinalizePlannedFiles()
        {
            foreach (string path in _plannedFiles)
            {
                if (string.IsNullOrEmpty(path))
                    continue;
                if (_completedFiles.Contains(path))
                    continue;
                if (_notFullyRead.Contains(path))
                    continue;
                MarkFileSkipped(path);
            }
        }

        public void MarkAuthLaneExhausted()
        {
            if (_authLaneExhausted)
                return;
            _authLaneExhausted = true;
        }

        public bool TryConsume(int units, string sourcePathForPartial)
        {
            if (units <= 0)
                return CanContinue(sourcePathForPartial);
            JournalBudgetLane lane = _lane;
            if (lane == JournalBudgetLane.Auth)
            {
                if (_authLaneExhausted || _authUnitsConsumed >= AuthUnitShareLimit)
                {
                    MarkAuthLaneExhausted();
                    return false;
                }
                if (AuthLaneTimeShareExpired() || IsExpired())
                {
                    MarkAuthLaneExhausted();
                    return false;
                }
            }
            if (Exhausted || _unitsConsumed >= UnitLimit)
            {
                TransitionToExhausted(sourcePathForPartial);
                return false;
            }
            if (lane != JournalBudgetLane.Auth && IsExpired())
            {
                TransitionToExhausted(sourcePathForPartial);
                return false;
            }
            if (!string.IsNullOrEmpty(sourcePathForPartial))
            {
                if (lane == JournalBudgetLane.Auth)
                {
                    int fileUsed;
                    _perFileAuthUnits.TryGetValue(sourcePathForPartial, out fileUsed);
                    if (fileUsed >= AuthPerFileUnitLimit || fileUsed + units > AuthPerFileUnitLimit)
                        return false;
                    _perFileAuthUnits[sourcePathForPartial] = fileUsed + units;
                }
                else
                {
                    int fileUsed;
                    _perFileEventUnits.TryGetValue(sourcePathForPartial, out fileUsed);
                    int fileLimit = PerFileLimit;
                    if (fileUsed >= fileLimit || fileUsed + units > fileLimit)
                    {
                        NotePartialFile(sourcePathForPartial);
                        return false;
                    }
                    _perFileEventUnits[sourcePathForPartial] = fileUsed + units;
                }
            }
            if (_unitsConsumed + units > UnitLimit)
            {
                _unitsConsumed = Math.Min(_unitsConsumed + units, UnitLimit);
                TransitionToExhausted(sourcePathForPartial);
                return false;
            }
            _unitsConsumed += units;
            if (lane == JournalBudgetLane.Auth)
                _authUnitsConsumed += units;
            if (_unitsConsumed >= UnitLimit)
                TransitionToExhausted(sourcePathForPartial);
            if (lane == JournalBudgetLane.Auth && _authUnitsConsumed >= AuthUnitShareLimit)
                MarkAuthLaneExhausted();
            return true;
        }

        public void TransitionToExhausted(string sourcePathForPartial)
        {
            if (!string.IsNullOrEmpty(sourcePathForPartial))
                NotePartialFile(sourcePathForPartial);
            Exhausted = true;
            foreach (string path in _pendingFiles)
                _notFullyRead.Add(path);
        }

        public void EmitPendingWarnings(List<string> warnings)
        {
            if (warnings == null)
                return;
            if (IsExpired() && !Exhausted)
                TransitionToExhausted(null);
            if ((Exhausted || IsExpired()) && !_exhaustionWarned)
            {
                _exhaustionWarned = true;
                string files = BuildNotFullyReadList(8);
                warnings.Add("UAC derive: journal parsing budget exhausted" +
                    (files.Length > 0 ? "; not fully read: " + files : "") + ".");
            }
            EmitAuthLaneExhaustionWarning(warnings);
            EmitPartialOrSkippedAggregateWarning(warnings);
        }

        public void EmitAuthLaneExhaustionWarning(List<string> warnings)
        {
            if (warnings == null || !_authLaneExhausted || _authLaneExhaustionWarned)
                return;
            _authLaneExhaustionWarned = true;
            warnings.Add("UAC derive: journal auth parsing budget exhausted; remaining auth entries skipped.");
        }

        public void EmitPartialOrSkippedAggregateWarning(List<string> warnings)
        {
            if (warnings == null || _partialAggregateWarned)
                return;
            if (_notFullyRead.Count == 0)
                return;
            _partialAggregateWarned = true;
            var list = new List<string>(_notFullyRead);
            list.Sort(StringComparer.OrdinalIgnoreCase);
            int extra = list.Count - 10;
            int take = list.Count < 10 ? list.Count : 10;
            var labeled = new List<string>();
            for (int i = 0; i < take; i++)
            {
                string path = list[i];
                string rejectReason;
                if (_rejectedFiles.Contains(path) && _rejectedReasons.TryGetValue(path, out rejectReason) &&
                    rejectReason.Length > 0)
                    labeled.Add(path + " (" + rejectReason + ")");
                else if (_skippedFiles.Contains(path))
                    labeled.Add(path + " (skipped)");
                else
                    labeled.Add(path + " (partial)");
            }
            string named = string.Join(", ", labeled.ToArray());
            string suffix = extra > 0
                ? " and " + extra.ToString(CultureInfo.InvariantCulture) + " more"
                : "";
            warnings.Add("UAC derive: journal files partial, skipped, or rejected: " + named + suffix + ".");
        }

        private string BuildNotFullyReadList(int maxNamed)
        {
            if (_notFullyRead.Count == 0)
                return "";
            var list = new List<string>(_notFullyRead);
            list.Sort(StringComparer.OrdinalIgnoreCase);
            if (list.Count > maxNamed)
                return string.Join(", ", list.GetRange(0, maxNamed).ToArray()) + ", ...";
            return string.Join(", ", list.ToArray());
        }

#if INCLUDE_TESTS
        public int UnitsConsumedForTest
        {
            get { return _unitsConsumed; }
        }
#endif
    }
}