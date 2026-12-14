using System;
using System.Collections.Generic;

namespace IR_Collect.Utils
{
    /// <summary>What one filtered export read, and what it left out.</summary>
    internal sealed class EventLogExportStats
    {
        public string Label;
        public int DaysBack;
        public long EventsInWindow;
        public long EventsOutsideWindow;
        public long EventsWithoutTime;
        public long Skipped;
        public long Lost;
        public DateTime? OldestSkippedUtc;
        public DateTime? NewestSkippedUtc;
    }

    /// <summary>
    /// Chooses which events of a log stay when it has more than the limit: the newest ones, plus the newest
    /// key events of each id. The limit used to keep the oldest events, so a busy log lost the incident.
    /// Memory is bounded by the limit.
    /// </summary>
    internal sealed class EventLogSelector
    {
        private struct Item
        {
            public long Key;
            public int EventId;
            public bool IsKeyEvent;
            public DateTime TimeUtc;
        }

        private readonly int _max;
        private readonly int _maxPerKeyId;
        private readonly Queue<Item> _newest = new Queue<Item>();
        private readonly Dictionary<int, Queue<Item>> _olderKeyEvents = new Dictionary<int, Queue<Item>>();
        private readonly EventLogExportStats _stats;
        private int _olderKeyCount;

        public EventLogSelector(int max, EventLogExportStats stats)
        {
            _max = Math.Max(1, max);
            _maxPerKeyId = _max / 100;
            _stats = stats;
        }

        /// <summary>Events must come in log order, oldest first.</summary>
        public void Add(long key, int eventId, bool isKeyEvent, DateTime timeUtc)
        {
            _newest.Enqueue(new Item { Key = key, EventId = eventId, IsKeyEvent = isKeyEvent, TimeUtc = timeUtc });
            while (_newest.Count + _olderKeyCount > _max)
                Retire(_newest.Dequeue());
        }

        public HashSet<long> GetSelectedKeys()
        {
            var keys = new HashSet<long>();
            foreach (Item item in _newest) keys.Add(item.Key);
            foreach (Queue<Item> queue in _olderKeyEvents.Values)
                foreach (Item item in queue) keys.Add(item.Key);
            return keys;
        }

        private void Retire(Item item)
        {
            if (!item.IsKeyEvent || _maxPerKeyId == 0)
            {
                Skip(item);
                return;
            }
            Queue<Item> queue;
            if (!_olderKeyEvents.TryGetValue(item.EventId, out queue))
                _olderKeyEvents[item.EventId] = queue = new Queue<Item>();
            queue.Enqueue(item);
            _olderKeyCount++;
            if (queue.Count <= _maxPerKeyId) return;
            Skip(queue.Dequeue());
            _olderKeyCount--;
        }

        private void Skip(Item item)
        {
            _stats.Skipped++;
            if (!_stats.OldestSkippedUtc.HasValue || item.TimeUtc < _stats.OldestSkippedUtc.Value) _stats.OldestSkippedUtc = item.TimeUtc;
            if (!_stats.NewestSkippedUtc.HasValue || item.TimeUtc > _stats.NewestSkippedUtc.Value) _stats.NewestSkippedUtc = item.TimeUtc;
        }
    }

    /// <summary>One bounded sentence about events that were left out, for load warnings and coverage.</summary>
    internal static class EventLogLimitNote
    {
        public const string Prefix = "Event logs were read in part:";
        /// <summary>Marks cases whose collector kept the newest events; older collectors kept the oldest.</summary>
        public const string NewestPolicy = "filtered CSV keeps the newest events";
        private const int MaxLogs = 5;

        public static string Build(IEnumerable<EventLogExportStats> stats)
        {
            var limited = new List<EventLogExportStats>();
            var lost = new List<EventLogExportStats>();
            long outside = 0, undated = 0;
            int outsideLogs = 0, days = 0;
            foreach (EventLogExportStats s in stats ?? new EventLogExportStats[0])
            {
                if (s == null) continue;
                if (s.Skipped > 0) limited.Add(s);
                if (s.Lost > 0) lost.Add(s);
                undated += s.EventsWithoutTime;
                if (s.EventsOutsideWindow > 0) { outside += s.EventsOutsideWindow; outsideLogs++; days = s.DaysBack; }
            }
            if (limited.Count == 0 && lost.Count == 0 && outside == 0 && undated == 0) return "";

            var parts = new List<string>();
            limited.Sort(delegate(EventLogExportStats a, EventLogExportStats b)
            {
                int order = b.Skipped.CompareTo(a.Skipped);
                return order != 0 ? order : string.CompareOrdinal(a.Label, b.Label);
            });
            for (int i = 0; i < limited.Count && i < MaxLogs; i++)
            {
                EventLogExportStats s = limited[i];
                parts.Add(string.Format("{0} skipped {1} of {2} events, between {3} and {4}", CleanLabel(s.Label), s.Skipped,
                    s.EventsInWindow, FormatTime(s.OldestSkippedUtc), FormatTime(s.NewestSkippedUtc)));
            }
            if (limited.Count > MaxLogs) parts.Add((limited.Count - MaxLogs) + " more log(s) skipped events");
            if (limited.Count > 0) parts.Add("raise EventLogMaxEvents to read more");
            for (int i = 0; i < lost.Count && i < MaxLogs; i++)
                parts.Add(string.Format("{0} lost {1} events while it was read (cleared, rolled over or unreadable)", CleanLabel(lost[i].Label), lost[i].Lost));
            if (lost.Count > MaxLogs) parts.Add((lost.Count - MaxLogs) + " more log(s) lost events");
            if (undated > 0) parts.Add(undated + " events without a time were not read");
            if (outside > 0)
                parts.Add(string.Format("{0} events in {1} log(s) are older than the {2}-day window (EventLogDays)", outside, outsideLogs, days));
            return Prefix + " " + string.Join("; ", parts.ToArray()) + ".";
        }

        private static string FormatTime(DateTime? time)
        {
            return time.HasValue
                ? time.Value.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture) + "Z"
                : "unknown";
        }

        // The label of an offline log is a file name from the evidence.
        private static string CleanLabel(string label)
        {
            var text = new System.Text.StringBuilder();
            foreach (char c in label ?? "")
            {
                if (text.Length >= 80) { text.Append("..."); break; }
                text.Append(char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format ? '?' : c);
            }
            return text.ToString();
        }
    }
}
