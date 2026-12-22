using System.Collections.Generic;

namespace IR_Collect.Utils.Regf
{
    public sealed partial class RegfKey
    {
        private List<RegfSubkeyEntry> ReadSubkeyEntries()
        {
            var entries = new List<RegfSubkeyEntry>();
            // A key with declared subkey count 0 is valid regardless of what SubkeyListOffset holds.
            if (_hive.IsStopped || _record.SubkeyCount == 0u)
                return entries;

            bool canRecordListDiag = !_hive.HasSubkeyListDiagnosed(_record.CellOffset);
            bool claimedListDiag = false;
            if (_record.SubkeyListOffset == RegfBinary.NilOffset)
            {
                RecordSubkeyListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                return entries;
            }

            bool hitSubkeyCap = _record.SubkeyCount > (uint)MaxSubkeysPerKey;
            int maxSlots = hitSubkeyCap ? MaxSubkeysPerKey : (int)_record.SubkeyCount;
            long flattenedCount = 0L;
            int slotsRead = 0;
            bool stoppedAtCap = false;
            bool listHadCorruptLeaf = false;

            ReadSubkeyListCell(
                _record.SubkeyListOffset,
                true,
                maxSlots,
                hitSubkeyCap,
                ref canRecordListDiag,
                ref claimedListDiag,
                entries,
                ref flattenedCount,
                ref slotsRead,
                ref stoppedAtCap,
                ref listHadCorruptLeaf);

            if (entries.Count >= 2)
                DeduplicateSubkeyEntries(entries, ref canRecordListDiag, ref claimedListDiag);

            if (hitSubkeyCap)
                _hive.RecordSubkeyLimitHit(_record.CellOffset);

            if (!_hive.IsStopped && !listHadCorruptLeaf)
            {
                if (flattenedCount > (long)_record.SubkeyCount ||
                    (!stoppedAtCap && flattenedCount != (long)_record.SubkeyCount))
                {
                    RecordSubkeyListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                }
            }

            return entries;
        }

        private void RecordSubkeyListCorruptEntry(ref bool canRecordListDiag, ref bool claimedListDiag)
        {
            if (!canRecordListDiag || _hive.IsStopped)
                return;
            if (!claimedListDiag)
            {
                claimedListDiag = true;
                if (!_hive.TryMarkSubkeyListDiagnosed(_record.CellOffset))
                {
                    canRecordListDiag = false;
                    return;
                }
            }
            _hive.RecordCorruptEntry();
        }

        private void DeduplicateSubkeyEntries(List<RegfSubkeyEntry> entries, ref bool canRecordListDiag, ref bool claimedListDiag)
        {
            int count = entries.Count;
            var offsets = new uint[count];
            for (int i = 0; i < count; i++)
                offsets[i] = entries[i].Offset;

            bool[] dupFlags = RegfBinary.FindDuplicateIndices(offsets, count);
            if (dupFlags == null)
                return;

            int writeIdx = 0;
            for (int i = 0; i < count; i++)
            {
                if (dupFlags[i])
                {
                    RecordSubkeyListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                    continue;
                }
                if (writeIdx != i)
                    entries[writeIdx] = entries[i];
                writeIdx++;
            }
            if (writeIdx < count)
                entries.RemoveRange(writeIdx, count - writeIdx);
        }

        private void ReadSubkeyListCell(
            uint listOffset,
            bool allowRi,
            int maxSlots,
            bool hitSubkeyCap,
            ref bool canRecordListDiag,
            ref bool claimedListDiag,
            List<RegfSubkeyEntry> entries,
            ref long flattenedCount,
            ref int slotsRead,
            ref bool stoppedAtCap,
            ref bool listHadCorruptLeaf)
        {
            if (_hive.IsStopped) return;

            long payloadOffset, payloadSize;
            if (!_hive.Storage.TryReadAllocatedCellHeader(listOffset, out payloadOffset, out payloadSize) ||
                payloadSize < 4L)
            {
                RecordSubkeyListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                listHadCorruptLeaf = true;
                return;
            }

            var header = new byte[4];
            if (!_hive.Storage.TryReadBins(payloadOffset, header, 0, 4))
            {
                RecordSubkeyListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                listHadCorruptLeaf = true;
                return;
            }

            byte s0 = header[0], s1 = header[1];
            ushort count = RegfBinary.ReadUInt16LE(header, 2);

            if (s0 == (byte)'r' && s1 == (byte)'i')
            {
                if (!allowRi || 4L + (long)count * 4L > payloadSize)
                {
                    RecordSubkeyListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                    listHadCorruptLeaf = true;
                    return;
                }
                if (count == 0) return;

                var riBytes = new byte[count * 4];
                if (!_hive.Storage.TryReadBins(payloadOffset + 4L, riBytes, 0, riBytes.Length))
                {
                    RecordSubkeyListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                    listHadCorruptLeaf = true;
                    return;
                }

                var leafOffsets = new uint[count];
                for (int i = 0; i < count; i++)
                    leafOffsets[i] = RegfBinary.ReadUInt32LE(riBytes, i * 4);
                bool[] dupLeaves = RegfBinary.FindDuplicateIndices(leafOffsets, count);

                for (int i = 0; i < count; i++)
                {
                    if (_hive.IsStopped) break;
                    if (hitSubkeyCap && slotsRead >= maxSlots)
                    {
                        stoppedAtCap = true;
                        break;
                    }
                    if (!hitSubkeyCap && flattenedCount > (long)_record.SubkeyCount)
                        break;

                    uint leafOffset = leafOffsets[i];
                    if (leafOffset == listOffset || leafOffset == _record.CellOffset ||
                        (dupLeaves != null && dupLeaves[i]))
                    {
                        RecordSubkeyListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                        listHadCorruptLeaf = true;
                        continue;
                    }
                    ReadSubkeyListCell(
                        leafOffset,
                        false,
                        maxSlots,
                        hitSubkeyCap,
                        ref canRecordListDiag,
                        ref claimedListDiag,
                        entries,
                        ref flattenedCount,
                        ref slotsRead,
                        ref stoppedAtCap,
                        ref listHadCorruptLeaf);
                }
                return;
            }

            byte kind;
            int entrySize;
            if (s0 == (byte)'l' && s1 == (byte)'h') { kind = SubkeyKindLh; entrySize = 8; }
            else if (s0 == (byte)'l' && s1 == (byte)'f') { kind = SubkeyKindLf; entrySize = 8; }
            else if (s0 == (byte)'l' && s1 == (byte)'i') { kind = SubkeyKindLi; entrySize = 4; }
            else
            {
                RecordSubkeyListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                listHadCorruptLeaf = true;
                return;
            }

            if (4L + (long)count * (long)entrySize > payloadSize)
            {
                RecordSubkeyListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                listHadCorruptLeaf = true;
                return;
            }
            if (count == 0) return;

            flattenedCount += (long)count;
            int remaining = maxSlots - slotsRead;
            if (remaining <= 0)
            {
                if (hitSubkeyCap) stoppedAtCap = true;
                return;
            }

            int toRead = count;
            if (toRead > remaining)
            {
                toRead = remaining;
                if (hitSubkeyCap) stoppedAtCap = true;
            }

            var rawEntries = new byte[toRead * entrySize];
            if (!_hive.Storage.TryReadBins(payloadOffset + 4L, rawEntries, 0, rawEntries.Length))
            {
                RecordSubkeyListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                listHadCorruptLeaf = true;
                return;
            }

            slotsRead += toRead;
            for (int i = 0; i < toRead; i++)
            {
                int pos = i * entrySize;
                uint childOffset = RegfBinary.ReadUInt32LE(rawEntries, pos);
                if (childOffset == _record.CellOffset || childOffset == listOffset)
                {
                    RecordSubkeyListCorruptEntry(ref canRecordListDiag, ref claimedListDiag);
                    continue;
                }
                uint hint = entrySize == 8 ? RegfBinary.ReadUInt32LE(rawEntries, pos + 4) : 0u;
                entries.Add(new RegfSubkeyEntry { Offset = childOffset, Hint = hint, Kind = kind });
            }
        }
    }
}
