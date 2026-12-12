using System;
using System.Collections.Generic;

namespace IR_Collect.Analysis
{
    internal sealed class JournalNewestSelector<T>
    {
        public const long RetainedTextCharLimit = 128L * 1024 * 1024;

        private readonly int _capacity;
        private readonly SortedSet<SelectKey> _keys = new SortedSet<SelectKey>();
        private readonly Dictionary<SelectKey, Slot> _slots = new Dictionary<SelectKey, Slot>();
        private long _retainedChars;
        private bool _textBudgetWarned;

        private struct SelectKey : IComparable<SelectKey>
        {
            public ulong RealtimeUsec;
            public int FileOrdinal;
            public long EntryOffset;

            public int CompareTo(SelectKey other)
            {
                int cmp = RealtimeUsec.CompareTo(other.RealtimeUsec);
                if (cmp != 0) return cmp;
                cmp = FileOrdinal.CompareTo(other.FileOrdinal);
                if (cmp != 0) return cmp;
                return EntryOffset.CompareTo(other.EntryOffset);
            }
        }

        private struct Slot
        {
            public T Item;
            public int Chars;
        }

        public JournalNewestSelector(int capacity)
            : this(capacity, null)
        {
        }

        public JournalNewestSelector(int capacity, Func<T, int> estimateChars)
        {
            _capacity = capacity < 0 ? 0 : capacity;
            _estimateChars = estimateChars;
        }

        private readonly Func<T, int> _estimateChars;

        public int Count
        {
            get { return _slots.Count; }
        }

        public bool RetainedTextBudgetFull { get; private set; }

        public void Consider(T item, ulong realtimeUsec, int fileOrdinal, long entryOffset, bool consumeBudget = true)
        {
            if (_capacity <= 0 || item == null)
                return;

            JournalWorkBudget budget = JournalWorkBudget.Current;
            if (consumeBudget && budget != null && !budget.TryConsume(1, null))
                return;

            int chars = _estimateChars != null ? _estimateChars(item) : 0;
            var key = new SelectKey
            {
                RealtimeUsec = realtimeUsec,
                FileOrdinal = fileOrdinal,
                EntryOffset = entryOffset
            };

            if (_slots.ContainsKey(key))
                return;

            if (_slots.Count >= _capacity)
            {
                SelectKey min = _keys.Min;
                if (key.CompareTo(min) <= 0)
                    return;
                RemoveKey(min);
            }

            AddKey(key, item, chars);
            EnforceRetainedTextBudget();
        }

        public List<T> ToSortedListDescending()
        {
            var list = new List<T>(_slots.Count);
            foreach (SelectKey key in _keys)
            {
                Slot slot;
                if (_slots.TryGetValue(key, out slot))
                    list.Add(slot.Item);
            }
            list.Reverse();
            return list;
        }

        public ulong OldestKeptRealtimeUsec()
        {
            if (_keys.Count == 0)
                return 0;
            return _keys.Min.RealtimeUsec;
        }

        public void EmitRetainedTextWarningIfNeeded(List<string> warnings)
        {
            if (warnings == null || !_textBudgetWarned)
                return;
            warnings.Add("UAC derive: journal retained text budget reached; oldest journal rows were evicted.");
        }

        private void AddKey(SelectKey key, T item, int chars)
        {
            _keys.Add(key);
            _slots[key] = new Slot { Item = item, Chars = chars };
            if (chars > 0)
                _retainedChars += chars;
        }

        private void RemoveKey(SelectKey key)
        {
            Slot slot;
            if (_slots.TryGetValue(key, out slot))
            {
                if (slot.Chars > 0)
                    _retainedChars -= slot.Chars;
                if (_retainedChars < 0)
                    _retainedChars = 0;
                _slots.Remove(key);
            }
            _keys.Remove(key);
        }

        private void EnforceRetainedTextBudget()
        {
            while (_retainedChars > RetainedTextCharLimit && _keys.Count > 0)
            {
                SelectKey oldest = _keys.Min;
                RemoveKey(oldest);
                RetainedTextBudgetFull = true;
                _textBudgetWarned = true;
            }
        }
    }
}