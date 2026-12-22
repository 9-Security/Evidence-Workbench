using System;
using System.Collections.Generic;

namespace IR_Collect.Utils.Regf
{
    public sealed partial class RegfKey
    {
        internal const int MaxSubkeysPerKey = 65536;
        internal const int MaxValuesPerKey = 16384;
        internal const int MaxKeyNameChars = 255;
        internal const long MaxValueDataBytesPerKey = 8L * 1024L * 1024L;
        private const int NkHeaderSize = 0x4C;
        private const ushort KeyCompNameFlag = 0x0020;

        internal const byte SubkeyKindLi = 0;
        internal const byte SubkeyKindLf = 1;
        internal const byte SubkeyKindLh = 2;

        internal struct RegfSubkeyEntry
        {
            internal uint Offset;
            internal uint Hint;
            internal byte Kind;
        }

        private readonly RegfHive _hive;
        private readonly RegfKeyRecord _record;
        private long _valueDataBytesRead;
        private bool _valueDataLimitHit;
        private bool _valueOffsetsLoaded;
        private uint[] _valueOffsets;

        internal RegfKey(RegfHive hive, RegfKeyRecord record)
        {
            _hive = hive;
            _record = record;
        }

        internal uint CellOffset { get { return _record.CellOffset; } }
        internal uint ValueCount { get { return _record.ValueCount; } }
        internal bool ValueDataLimitHit { get { return _valueDataLimitHit; } }
        public string Name { get { return _record.Name; } }
        public DateTime LastWritten { get { return _record.LastWritten; } }

        internal bool TryConsumeValueDataBytes(long bytes)
        {
            if (bytes <= 0L) return true;
            if (_valueDataLimitHit) return false;
            if (_valueDataBytesRead > MaxValueDataBytesPerKey - bytes)
            {
                _valueDataLimitHit = true;
                _hive.RecordValueDataLimitHit(_record.CellOffset);
                return false;
            }
            _valueDataBytesRead += bytes;
            return true;
        }

        internal static bool TryReadKeyRecord(
            RegfHive hive,
            uint cellOffset,
            out RegfKeyRecord record)
        {
            record = null;
            if (hive.IsStopped) return false;
            if (hive.Cache.TryGet(cellOffset, out record))
                return true;

            long payloadOffset, payloadSize;
            if (!hive.Storage.TryReadAllocatedCellHeader(cellOffset, out payloadOffset, out payloadSize) ||
                payloadSize < NkHeaderSize)
                return false;

            var header = new byte[NkHeaderSize];
            if (!hive.Storage.TryReadBins(payloadOffset, header, 0, NkHeaderSize))
                return false;

            if (header[0] != (byte)'n' || header[1] != (byte)'k')
                return false;

            ushort flags = RegfBinary.ReadUInt16LE(header, 0x02);
            long lastWrittenFt = RegfBinary.ReadInt64LE(header, 0x04);
            uint parentOffset = RegfBinary.ReadUInt32LE(header, 0x10);
            uint subkeyCount = RegfBinary.ReadUInt32LE(header, 0x14);
            uint subkeyListOffset = RegfBinary.ReadUInt32LE(header, 0x1C);
            uint valueCount = RegfBinary.ReadUInt32LE(header, 0x24);
            uint valueListOffset = RegfBinary.ReadUInt32LE(header, 0x28);
            ushort nameLength = RegfBinary.ReadUInt16LE(header, 0x48);

            bool isCompressed = (flags & KeyCompNameFlag) != 0;
            if (!RegfBinary.ValidateNameLength(nameLength, isCompressed, MaxKeyNameChars) ||
                (long)NkHeaderSize + (long)nameLength > payloadSize)
                return false;

            string name = "";
            if (nameLength > 0)
            {
                var nameBytes = new byte[nameLength];
                if (!hive.Storage.TryReadBins(payloadOffset + NkHeaderSize, nameBytes, 0, nameLength))
                    return false;
                if (!RegfBinary.TryDecodeName(nameBytes, 0, nameLength, isCompressed, MaxKeyNameChars, out name))
                    return false;
            }

            record = new RegfKeyRecord
            {
                CellOffset = cellOffset,
                Flags = flags,
                LastWritten = RegfBinary.FromFileTimeUtcOrMin(lastWrittenFt),
                ParentOffset = parentOffset,
                SubkeyCount = subkeyCount,
                SubkeyListOffset = subkeyListOffset,
                ValueCount = valueCount,
                ValueListOffset = valueListOffset,
                Name = name
            };
            hive.Cache.Put(cellOffset, record);
            return true;
        }

        private bool TryReadChildRecord(uint childOffset, out RegfKeyRecord child)
        {
            child = null;
            if (!TryReadKeyRecord(_hive, childOffset, out child))
            {
                if (!_hive.IsStopped && _hive.TryMarkCorruptChildDiagnosed(_record.CellOffset, childOffset))
                    _hive.RecordCorruptEntry();
                return false;
            }
            if (child.ParentOffset != _record.CellOffset)
            {
                if (!_hive.IsStopped && _hive.TryMarkCorruptChildDiagnosed(_record.CellOffset, childOffset))
                    _hive.RecordCorruptEntry();
                child = null;
                return false;
            }
            return true;
        }

        public List<string> GetSubkeyNames()
        {
            var names = new List<string>();
            List<RegfSubkeyEntry> entries = ReadSubkeyEntries();
            for (int i = 0; i < entries.Count; i++)
            {
                if (_hive.IsStopped) break;
                RegfKeyRecord child;
                if (TryReadChildRecord(entries[i].Offset, out child))
                    names.Add(child.Name);
            }
            return names;
        }

        internal uint[] ReadSubkeyOffsets(int maxCount, out int skippedByCallerLimit)
        {
            skippedByCallerLimit = 0;
            List<RegfSubkeyEntry> entries = ReadSubkeyEntries();
            int limit = maxCount > 0 ? Math.Min(entries.Count, maxCount) : entries.Count;
            if (entries.Count > limit)
                skippedByCallerLimit = entries.Count - limit;

            var offsets = new uint[limit];
            for (int i = 0; i < limit; i++)
                offsets[i] = entries[i].Offset;
            return offsets;
        }

        internal RegfSubkeyEntry[] ReadSubkeyEntriesWithHints(int maxCount, out int skippedByCallerLimit)
        {
            skippedByCallerLimit = 0;
            List<RegfSubkeyEntry> entries = ReadSubkeyEntries();
            int limit = maxCount > 0 ? Math.Min(entries.Count, maxCount) : entries.Count;
            if (entries.Count > limit)
                skippedByCallerLimit = entries.Count - limit;

            var result = new RegfSubkeyEntry[limit];
            for (int i = 0; i < limit; i++)
                result[i] = entries[i];
            return result;
        }

        internal bool TryOpenChildByOffset(uint childOffset, out RegfKey subkey)
        {
            subkey = null;
            if (_hive.IsStopped) return false;
            RegfKeyRecord child;
            if (!TryReadChildRecord(childOffset, out child))
                return false;
            subkey = new RegfKey(_hive, child);
            return true;
        }

        public bool TryOpenSubkey(string name, out RegfKey subkey)
        {
            subkey = null;
            if (string.IsNullOrEmpty(name) || _hive.IsStopped) return false;
            List<RegfSubkeyEntry> entries = ReadSubkeyEntries();
            bool useAsciiHints = RegfBinary.IsPureAscii(name);
            uint targetLhHash = useAsciiHints ? RegfBinary.ComputeLhHash(name) : 0u;
            for (int i = 0; i < entries.Count; i++)
            {
                if (_hive.IsStopped) return false;
                RegfSubkeyEntry entry = entries[i];
                if (useAsciiHints)
                {
                    if (entry.Kind == SubkeyKindLh && entry.Hint != targetLhHash)
                        continue;
                    if (entry.Kind == SubkeyKindLf && !RegfBinary.LfHintMayMatchAscii(entry.Hint, name))
                        continue;
                }

                RegfKeyRecord child;
                if (!TryReadChildRecord(entry.Offset, out child))
                    continue;
                if (string.Equals(child.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    subkey = new RegfKey(_hive, child);
                    return true;
                }
            }
            return false;
        }

        /// <summary>Streams value headers one at a time without retaining decoded value names in memory.</summary>
        public IEnumerable<RegfValue> EnumerateValues()
        {
            uint[] offsets;
            if (!TryGetValueOffsets(out offsets))
                yield break;

            for (int i = 0; i < offsets.Length; i++)
            {
                if (_hive.IsStopped) yield break;
                RegfValue val;
                if (RegfValueReader.TryReadValueHeader(_hive, this, offsets[i], i, out val))
                    yield return val;
            }
        }

        /// <summary>Finds the first value matching <paramref name="name"/> while streaming value headers.</summary>
        public bool TryFindValue(string name, out RegfValue header)
        {
            header = null;
            if (_hive.IsStopped) return false;
            uint[] offsets;
            if (!TryGetValueOffsets(out offsets))
                return false;

            string target = string.IsNullOrEmpty(name) ? RegfValue.DefaultValueName : name;
            bool matchDefault = string.Equals(target, RegfValue.DefaultValueName, StringComparison.OrdinalIgnoreCase);
            for (int i = 0; i < offsets.Length; i++)
            {
                if (_hive.IsStopped) return false;
                RegfValue val;
                if (RegfValueReader.TryReadMatchingValueHeader(_hive, this, offsets[i], i, target, matchDefault, out val))
                {
                    header = val;
                    return true;
                }
            }
            return false;
        }

        public List<RegfValue> GetValues()
        {
            return new List<RegfValue>(EnumerateValues());
        }

        private bool TryGetValueOffsets(out uint[] offsets)
        {
            if (_valueOffsetsLoaded)
            {
                offsets = _valueOffsets;
                return offsets != null && offsets.Length > 0;
            }

            _valueOffsetsLoaded = true;
            _valueOffsets = null;
            offsets = null;
            if (_hive.IsStopped || _record.ValueCount == 0u)
                return false;

            bool canRecordListDiag = !_hive.HasValueListDiagnosed(_record.CellOffset);
            bool claimedListDiag = false;
            if (_record.ValueListOffset == RegfBinary.NilOffset)
            {
                RecordValueListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                return false;
            }

            long payloadOffset, payloadSize;
            if (!_hive.Storage.TryReadAllocatedCellHeader(_record.ValueListOffset, out payloadOffset, out payloadSize))
            {
                RecordValueListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                return false;
            }

            if ((long)_record.ValueCount * 4L > payloadSize)
            {
                RecordValueListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                return false;
            }

            int countToRead = _record.ValueCount > (uint)MaxValuesPerKey ? MaxValuesPerKey : (int)_record.ValueCount;
            if (_record.ValueCount > (uint)MaxValuesPerKey)
                _hive.RecordValueLimitHit(_record.CellOffset);

            var listBytes = new byte[countToRead * 4];
            if (!_hive.Storage.TryReadBins(payloadOffset, listBytes, 0, listBytes.Length))
            {
                RecordValueListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                return false;
            }

            var rawOffsets = new uint[countToRead];
            for (int i = 0; i < countToRead; i++)
                rawOffsets[i] = RegfBinary.ReadUInt32LE(listBytes, i * 4);

            bool[] dupFlags = RegfBinary.FindDuplicateIndices(rawOffsets, countToRead);
            int validCount = 0;
            for (int i = 0; i < countToRead; i++)
            {
                uint vkOffset = rawOffsets[i];
                if (vkOffset == _record.ValueListOffset || vkOffset == _record.CellOffset ||
                    (dupFlags != null && dupFlags[i]))
                {
                    RecordValueListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                    continue;
                }
                rawOffsets[validCount++] = vkOffset;
            }

            if (validCount != countToRead)
                Array.Resize(ref rawOffsets, validCount);
            _valueOffsets = rawOffsets;
            offsets = _valueOffsets;
            return validCount > 0;
        }

        private void RecordValueListCorruptEntry(ref bool canRecordListDiag, ref bool claimedListDiag)
        {
            if (!canRecordListDiag || _hive.IsStopped)
                return;
            if (!claimedListDiag)
            {
                claimedListDiag = true;
                if (!_hive.TryMarkValueListDiagnosed(_record.CellOffset))
                {
                    canRecordListDiag = false;
                    return;
                }
            }
            _hive.RecordCorruptEntry();
        }
    }
}
