using System;
using System.Collections.Generic;

namespace IR_Collect.Utils.Regf
{
    /// <summary>
    /// Lazily walks hive bin (<c>hbin</c>) headers and validates per-hbin cell boundary chains on first
    /// reference. A cell reference must match an allocated cell start lying wholly inside a valid hbin;
    /// a broken size chain invalidates only that hbin so the rest of the hive still works.
    /// </summary>
    internal sealed class RegfHbinIndex
    {
        private const int HbinHeaderSize = 32;

        private enum HbinScanState : byte
        {
            Unscanned = 0,
            Valid = 1,
            Corrupt = 2
        }

        private sealed class HbinEntry
        {
            internal readonly long StartOffset;
            internal readonly long Size;
            internal HbinScanState State;
            internal uint[] AllocatedStarts;
            internal int[] AllocatedSizes;

            internal HbinEntry(long startOffset, long size)
            {
                StartOffset = startOffset;
                Size = size;
            }

            internal long EndOffset { get { return StartOffset + Size; } }
        }

        private readonly RegfStorage _storage;
        private readonly List<HbinEntry> _hbins = new List<HbinEntry>();
        private readonly byte[] _headerBuf = new byte[HbinHeaderSize];
        private long _nextHbinOffset;
        private bool _hbinWalkStopped;

        internal RegfHbinIndex(RegfStorage storage)
        {
            _storage = storage;
        }

        internal bool TryEnsureFirstHbinValid()
        {
            HbinEntry first;
            return TryFindHbin(0L, out first) && first.StartOffset == 0L;
        }

        /// <summary>
        /// Validates that <paramref name="cellOffset"/> is an allocated cell boundary inside a valid hbin
        /// and returns its payload offset (<paramref name="cellOffset"/> + 4) and payload byte size.
        /// </summary>
        internal bool TryResolveAllocatedCell(uint cellOffset, out long payloadOffset, out long payloadSize)
        {
            payloadOffset = 0;
            payloadSize = 0;

            if ((cellOffset & 7u) != 0u)
                return false;

            long off = (long)cellOffset;
            if (off < HbinHeaderSize || off >= _storage.HiveBinsDataSize)
                return false;

            HbinEntry hbin;
            if (!TryFindHbin(off, out hbin))
                return false;

            if (off < hbin.StartOffset + HbinHeaderSize)
                return false;

            if (!EnsureScanned(hbin))
                return false;

            int idx = Array.BinarySearch(hbin.AllocatedStarts, cellOffset);
            if (idx < 0)
                return false;

            int absSize = hbin.AllocatedSizes[idx];
            payloadOffset = off + 4L;
            payloadSize = (long)absSize - 4L;
            return true;
        }

        private bool TryFindHbin(long binsOffset, out HbinEntry found)
        {
            found = null;
            if (binsOffset < 0L || binsOffset >= _storage.HiveBinsDataSize)
                return false;

            while (!_hbinWalkStopped && _nextHbinOffset <= binsOffset && _nextHbinOffset < _storage.HiveBinsDataSize)
            {
                if (_storage.IsStopped)
                    return false;
                if (!_storage.TryReadBins(_nextHbinOffset, _headerBuf, 0, HbinHeaderSize))
                {
                    if (!_storage.IsStopped)
                        _hbinWalkStopped = true;
                    break;
                }

                if (_headerBuf[0] != (byte)'h' || _headerBuf[1] != (byte)'b' ||
                    _headerBuf[2] != (byte)'i' || _headerBuf[3] != (byte)'n')
                {
                    _hbinWalkStopped = true;
                    break;
                }

                uint fieldOffset = RegfBinary.ReadUInt32LE(_headerBuf, 0x04);
                uint fieldSize = RegfBinary.ReadUInt32LE(_headerBuf, 0x08);
                if ((long)fieldOffset != _nextHbinOffset ||
                    fieldSize < (uint)RegfBinary.PageSize ||
                    (fieldSize & ((uint)RegfBinary.PageSize - 1u)) != 0u ||
                    (long)fieldSize > _storage.HiveBinsDataSize - _nextHbinOffset)
                {
                    _hbinWalkStopped = true;
                    break;
                }

                _hbins.Add(new HbinEntry(_nextHbinOffset, (long)fieldSize));
                _nextHbinOffset += (long)fieldSize;
            }

            int lo = 0;
            int hi = _hbins.Count - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                HbinEntry candidate = _hbins[mid];
                if (binsOffset < candidate.StartOffset)
                    hi = mid - 1;
                else if (binsOffset >= candidate.EndOffset)
                    lo = mid + 1;
                else
                {
                    found = candidate;
                    return true;
                }
            }
            return false;
        }

        private bool EnsureScanned(HbinEntry hbin)
        {
            if (hbin.State == HbinScanState.Valid) return true;
            if (hbin.State == HbinScanState.Corrupt) return false;

            long pos = hbin.StartOffset + HbinHeaderSize;
            long end = hbin.EndOffset;
            long maxCells = hbin.Size / 8L;
            var starts = new List<uint>();
            var sizes = new List<int>();
            var pageBuf = new byte[RegfBinary.PageSize];
            long loadedPage = -1L;
            long cellsWalked = 0L;

            while (pos < end)
            {
                if (cellsWalked >= maxCells)
                {
                    hbin.State = HbinScanState.Corrupt;
                    return false;
                }
                if (!_storage.TryConsumeCellReads(1L))
                    return false; // Work budget exhausted; caller stops hive.
                cellsWalked++;

                long pageOffset = pos & ~((long)RegfBinary.PageSize - 1L);
                if (pageOffset != loadedPage)
                {
                    if (!_storage.TryReadBins(pageOffset, pageBuf, 0, RegfBinary.PageSize))
                    {
                        if (!_storage.IsStopped)
                            hbin.State = HbinScanState.Corrupt;
                        return false;
                    }
                    loadedPage = pageOffset;
                }

                int inPage = (int)(pos - pageOffset);
                int rawSize = RegfBinary.ReadInt32LE(pageBuf, inPage);
                if (rawSize == 0)
                {
                    hbin.State = HbinScanState.Corrupt;
                    return false;
                }

                long absSize = rawSize < 0 ? -(long)rawSize : (long)rawSize;
                if (absSize < 8L || (absSize & 7L) != 0L || absSize > end - pos)
                {
                    hbin.State = HbinScanState.Corrupt;
                    return false;
                }

                if (rawSize < 0)
                {
                    starts.Add((uint)pos);
                    sizes.Add((int)absSize);
                }
                pos += absSize;
            }

            if (pos != end)
            {
                hbin.State = HbinScanState.Corrupt;
                return false;
            }

            hbin.AllocatedStarts = starts.ToArray();
            hbin.AllocatedSizes = sizes.ToArray();
            hbin.State = HbinScanState.Valid;
            return true;
        }
    }
}
