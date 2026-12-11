using System;
using System.Collections.Generic;

namespace IR_Collect.Analysis
{
    internal sealed class JournalDataFieldCache
    {
        private const int MaxEntries = 262144;
        private const int MaxCachedChars = 32 * 1024 * 1024;

        public sealed class CachedData
        {
            public bool Known;
            public bool Compressed;
            public bool Binary;
            public bool Invalid;
            public string FieldName = "";
            public string Value = "";
            public bool HasValue;
            public bool Clipped;
            public bool InvalidUtf8;
        }

        private readonly Dictionary<long, CachedData> _map = new Dictionary<long, CachedData>();
        private int _cachedChars;

        public bool TryGet(long offset, out CachedData data)
        {
            return _map.TryGetValue(offset, out data);
        }

        public void Store(long offset, CachedData data)
        {
            if (data == null || !data.Known || data.Invalid)
                return;
            if (_map.ContainsKey(offset))
                return;

            int addChars = 0;
            if (data.HasValue && data.Value != null)
                addChars = data.Value.Length;
            if (_map.Count >= MaxEntries || _cachedChars + addChars > MaxCachedChars)
            {
                _map.Clear();
                _cachedChars = 0;
            }
            if (_map.Count >= MaxEntries || _cachedChars + addChars > MaxCachedChars)
                return;

            _map[offset] = data;
            _cachedChars += addChars;
        }
    }
}