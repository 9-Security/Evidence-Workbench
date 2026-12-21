using System;
using System.Collections.Generic;

namespace IR_Collect.Utils.Regf
{
    internal sealed class RegfKeyRecord
    {
        internal uint CellOffset;
        internal ushort Flags;
        internal DateTime LastWritten;
        internal uint ParentOffset;
        internal uint SubkeyCount;
        internal uint SubkeyListOffset;
        internal uint ValueCount;
        internal uint ValueListOffset;
        internal string Name;
    }

    /// <summary>Bounded LRU cache of decoded nk key records (at most 4,096 entries and 8 MiB).</summary>
    internal sealed class RegfNodeCache
    {
        internal const int MaxEntries = 4096;
        internal const long MaxBytes = 8L * 1024L * 1024L;
        private const long FixedEntryOverheadBytes = 160L;

        private struct Entry
        {
            internal uint Offset;
            internal RegfKeyRecord Record;
            internal long Bytes;
        }

        private readonly Dictionary<uint, LinkedListNode<Entry>> _map;
        private readonly LinkedList<Entry> _lru;
        private readonly int _capacity;
        private readonly long _maxBytes;
        private long _currentBytes;

        internal RegfNodeCache(int capacity = MaxEntries, long maxBytes = MaxBytes)
        {
            _capacity = capacity > 0 ? capacity : MaxEntries;
            _maxBytes = maxBytes > 0L ? maxBytes : MaxBytes;
            _map = new Dictionary<uint, LinkedListNode<Entry>>(Math.Min(_capacity, 256));
            _lru = new LinkedList<Entry>();
        }

        internal int Count { get { return _map.Count; } }
        internal long CurrentBytes { get { return _currentBytes; } }

        internal bool TryGet(uint offset, out RegfKeyRecord record)
        {
            LinkedListNode<Entry> node;
            if (_map.TryGetValue(offset, out node))
            {
                if (!ReferenceEquals(node, _lru.First))
                {
                    _lru.Remove(node);
                    _lru.AddFirst(node);
                }
                record = node.Value.Record;
                return true;
            }
            record = null;
            return false;
        }

        internal void Put(uint offset, RegfKeyRecord record)
        {
            if (record == null) return;
            long bytes = EstimateBytes(record);
            if (bytes > _maxBytes) return;

            LinkedListNode<Entry> existing;
            if (_map.TryGetValue(offset, out existing))
            {
                _currentBytes -= existing.Value.Bytes;
                _lru.Remove(existing);
                _map.Remove(offset);
            }

            while ((_map.Count >= _capacity || _currentBytes + bytes > _maxBytes) && _lru.Last != null)
            {
                LinkedListNode<Entry> oldest = _lru.Last;
                _lru.RemoveLast();
                _map.Remove(oldest.Value.Offset);
                _currentBytes -= oldest.Value.Bytes;
            }

            if (_map.Count >= _capacity || _currentBytes + bytes > _maxBytes)
                return;

            var node = new LinkedListNode<Entry>(new Entry { Offset = offset, Record = record, Bytes = bytes });
            _lru.AddFirst(node);
            _map[offset] = node;
            _currentBytes += bytes;
        }

        private static long EstimateBytes(RegfKeyRecord record)
        {
            int nameLen = record != null && record.Name != null ? record.Name.Length : 0;
            return FixedEntryOverheadBytes + 2L * (long)nameLen;
        }
    }
}
