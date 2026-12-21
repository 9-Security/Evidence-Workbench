using System.Collections.Generic;

namespace IR_Collect.Utils.Regf
{
    public sealed partial class RegfHive
    {
        private const int MaxStoredNotes = 64;
        internal const int MaxTrackedDiagKeys = 131072;

        private readonly List<string> _notes = new List<string>();
        // Tree-backed sets avoid hashing attacker-controlled cell offsets while deduplicating per-key diagnostics.
        private readonly SortedSet<uint> _subkeyLimitKeyOffsets = new SortedSet<uint>();
        private readonly SortedSet<uint> _valueLimitKeyOffsets = new SortedSet<uint>();
        private readonly SortedSet<uint> _valueDataLimitKeyOffsets = new SortedSet<uint>();
        private readonly SortedSet<uint> _subkeyListDiagnosedKeys = new SortedSet<uint>();
        private readonly SortedSet<uint> _valueListDiagnosedKeys = new SortedSet<uint>();
        private readonly SortedDictionary<uint, int> _maxDiagnosedValueSlot = new SortedDictionary<uint, int>();
        private readonly SortedSet<ulong> _diagnosedCorruptChildren = new SortedSet<ulong>();
        private readonly SortedSet<ulong> _diagnosedValueData = new SortedSet<ulong>();

        public int SubkeyLimitKeys { get; private set; }
        public int ValueLimitKeys { get; private set; }
        public int ValueDataLimitKeys { get; private set; }
        public int OversizedValuesSkipped { get; private set; }
        public int CorruptEntriesSkipped { get; private set; }
        public bool DiagnosticsTruncated { get; private set; }
        public IList<string> Notes { get { return _notes.AsReadOnly(); } }

        internal void RecordSubkeyLimitHit(uint keyOffset)
        {
            if (IsStopped || !TryTrackKey(_subkeyLimitKeyOffsets, keyOffset)) return;
            SubkeyLimitKeys++;
            AddNote("Subkey limit (65536) reached.");
        }

        internal void RecordValueLimitHit(uint keyOffset)
        {
            if (IsStopped || !TryTrackKey(_valueLimitKeyOffsets, keyOffset)) return;
            ValueLimitKeys++;
            AddNote("Value limit (16384) reached.");
        }

        internal void RecordValueDataLimitHit(uint keyOffset)
        {
            if (IsStopped || !TryTrackKey(_valueDataLimitKeyOffsets, keyOffset)) return;
            ValueDataLimitKeys++;
            AddNote("Per-key value data limit (8 MiB) reached.");
        }

        internal bool HasSubkeyListDiagnosed(uint keyOffset)
        {
            return _subkeyListDiagnosedKeys.Contains(keyOffset);
        }

        internal bool TryMarkSubkeyListDiagnosed(uint keyOffset)
        {
            return TryTrackKey(_subkeyListDiagnosedKeys, keyOffset);
        }

        internal bool HasValueListDiagnosed(uint keyOffset)
        {
            return _valueListDiagnosedKeys.Contains(keyOffset);
        }

        internal bool TryMarkValueListDiagnosed(uint keyOffset)
        {
            return TryTrackKey(_valueListDiagnosedKeys, keyOffset);
        }

        internal bool TryMarkValueSlotDiagnosed(uint keyOffset, int slotIndex)
        {
            if (IsStopped) return false;
            // Once the tracker is full, stop counting value-slot diagnostics altogether, also for keys already tracked.
            if (_maxDiagnosedValueSlot.Count >= MaxTrackedDiagKeys)
            {
                MarkDiagnosticsTruncated();
                return false;
            }
            int prevMax;
            if (_maxDiagnosedValueSlot.TryGetValue(keyOffset, out prevMax))
            {
                if (slotIndex <= prevMax) return false;
                _maxDiagnosedValueSlot[keyOffset] = slotIndex;
                return true;
            }
            _maxDiagnosedValueSlot[keyOffset] = slotIndex;
            return true;
        }

        internal bool TryMarkCorruptChildDiagnosed(uint parentOffset, uint childOffset)
        {
            return TryTrackPair(_diagnosedCorruptChildren, PackPair(parentOffset, childOffset));
        }

        internal bool TryMarkValueDataDiagnosed(uint keyOffset, uint vkOffset)
        {
            return TryTrackPair(_diagnosedValueData, PackPair(keyOffset, vkOffset));
        }

        internal void RecordOversizedValue()
        {
            if (IsStopped) return;
            OversizedValuesSkipped++;
            AddNote("Value data exceeded 1 MiB limit and was skipped.");
        }

        internal void RecordCorruptEntry()
        {
            if (IsStopped) return;
            CorruptEntriesSkipped++;
            AddNote("Corrupt cell or list entry skipped.");
        }

        private bool TryTrackKey(SortedSet<uint> set, uint key)
        {
            if (IsStopped) return false;
            if (set.Contains(key)) return false;
            if (set.Count >= MaxTrackedDiagKeys)
            {
                MarkDiagnosticsTruncated();
                return false;
            }
            set.Add(key);
            return true;
        }

        private bool TryTrackPair(SortedSet<ulong> set, ulong key)
        {
            if (IsStopped) return false;
            if (set.Contains(key)) return false;
            if (set.Count >= MaxTrackedDiagKeys)
            {
                MarkDiagnosticsTruncated();
                return false;
            }
            set.Add(key);
            return true;
        }

        private void MarkDiagnosticsTruncated()
        {
            if (DiagnosticsTruncated) return;
            DiagnosticsTruncated = true;
            AddNote("Diagnostic tracking cap reached; further entries of that kind were not counted.");
        }

        private static ulong PackPair(uint a, uint b)
        {
            return ((ulong)a << 32) | (uint)b;
        }

        private void AddNote(string note)
        {
            if (_notes.Count < MaxStoredNotes && !_notes.Contains(note))
                _notes.Add(note);
        }
    }
}
