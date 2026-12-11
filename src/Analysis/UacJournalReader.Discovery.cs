using System;
using System.Collections.Generic;

namespace IR_Collect.Analysis
{
    public static partial class UacJournalReader
    {
#if INCLUDE_TESTS
        internal static int TestDiscoveryMaxRetainedOffsets;
#endif

        private sealed class RetainedOffsetQueue
        {
            private readonly Queue<long> _order = new Queue<long>();
            private readonly HashSet<long> _offsets = new HashSet<long>();
            private readonly int _cap;
            internal bool Evicted;

            internal RetainedOffsetQueue(int cap)
            {
                _cap = cap > 0 ? cap : 1;
            }

            internal int Count
            {
                get { return _order.Count; }
            }

            internal bool Contains(long offset)
            {
                return _offsets.Contains(offset);
            }

            internal void Enqueue(long offset)
            {
                if (_offsets.Contains(offset))
                    return;
                while (_order.Count >= _cap)
                {
                    Evicted = true;
                    long removed = _order.Dequeue();
                    _offsets.Remove(removed);
                }
                _offsets.Add(offset);
                _order.Enqueue(offset);
            }

            internal IEnumerable<long> EnumerateOffsets()
            {
                return _order;
            }
        }

        private static List<long> DiscoverEntryOffsets(UacJournalBufferedRead reader, long regionStart, long regionEnd,
            ulong entryArrayOffset, bool compact, JournalReadResult result, JournalWorkBudget budget, string sourcePath)
        {
            int retainCap = MaxEntriesPerFileLimit;
            var chainQueue = new RetainedOffsetQueue(retainCap);
            var linearQueue = new RetainedOffsetQueue(retainCap);
            int maxRetained = 0;
            UpdateDiscoveryRetainMetric(chainQueue.Count + linearQueue.Count, ref maxRetained);

            CollectFromEntryArrayChain(reader, regionStart, regionEnd, (long)entryArrayOffset, compact,
                chainQueue, result, budget, sourcePath, ref maxRetained);
            if (!BudgetBlocks(budget, sourcePath))
                CollectFromLinearScan(reader, regionStart, regionEnd, compact, linearQueue, result, budget, sourcePath, ref maxRetained);

            var mergeSet = new HashSet<long>();
            foreach (long offset in chainQueue.EnumerateOffsets())
                mergeSet.Add(offset);
            foreach (long offset in linearQueue.EnumerateOffsets())
                mergeSet.Add(offset);
            UpdateDiscoveryRetainMetric(chainQueue.Count + linearQueue.Count, ref maxRetained);

            var offsetList = new List<long>(mergeSet);
            offsetList.Sort();
            if (chainQueue.Evicted || linearQueue.Evicted)
                result.Truncated = true;
            if (offsetList.Count > retainCap)
            {
                offsetList = offsetList.GetRange(offsetList.Count - retainCap, retainCap);
                result.Truncated = true;
            }

#if INCLUDE_TESTS
            TestDiscoveryMaxRetainedOffsets = maxRetained;
#endif
            return offsetList;
        }

        private static void UpdateDiscoveryRetainMetric(int count, ref int maxRetained)
        {
            if (count > maxRetained)
                maxRetained = count;
        }

        private static bool BudgetBlocks(JournalWorkBudget budget, string sourcePath)
        {
            return budget != null && !budget.CanContinue(sourcePath);
        }

        private static void CollectFromEntryArrayChain(UacJournalBufferedRead reader, long regionStart, long regionEnd,
            long arrayOffset, bool compact, RetainedOffsetQueue queue, JournalReadResult result,
            JournalWorkBudget budget, string sourcePath, ref int maxRetained)
        {
            var visitedArraysOffsets = new HashSet<long>();
            long current = arrayOffset;
            int arrays = 0;
            while (current > 0 && !BudgetBlocks(budget, sourcePath))
            {
                if (arrays++ >= MaxEntryArrays)
                    break;
                if (!visitedArraysOffsets.Add(current))
                    break;
                if (!IsValidObjectOffset(current, regionStart, regionEnd))
                    break;
                if (budget != null && !budget.TryConsume(1, sourcePath))
                    break;

                ObjectHeader hdr;
                if (!TryReadObjectHeader(reader, current, regionEnd, out hdr))
                    break;
                if (hdr.Type != ObjectEntryArray || hdr.Size < 24)
                    break;

                ulong next;
                if (!reader.ReadDataUInt64(current + 16, out next))
                    break;
                long itemStart = current + 24;
                long itemEnd = current + (long)hdr.Size;
                int itemSize = compact ? 4 : 8;
                for (long itemOffset = itemStart; itemOffset + itemSize <= itemEnd && !BudgetBlocks(budget, sourcePath); itemOffset += itemSize)
                {
                    if (budget != null && !budget.TryConsume(1, sourcePath))
                        break;
                    long entryOffset;
                    if (compact)
                    {
                        uint u;
                        if (!reader.ReadItemUInt32(itemOffset, out u)) break;
                        entryOffset = (long)u;
                    }
                    else
                    {
                        ulong u;
                        if (!reader.ReadItemUInt64(itemOffset, out u)) break;
                        entryOffset = (long)u;
                    }
                    if (entryOffset == 0)
                        break;
                    if (queue.Contains(entryOffset))
                        continue;
                    if (TryAddValidEntryOffset(reader, entryOffset, regionStart, regionEnd, compact, queue, result, budget, sourcePath, ref maxRetained))
                        UpdateDiscoveryRetainMetric(queue.Count, ref maxRetained);
                }
                current = (long)next;
            }
        }

        private static void CollectFromLinearScan(UacJournalBufferedRead reader, long regionStart, long regionEnd,
            bool compact, RetainedOffsetQueue queue, JournalReadResult result, JournalWorkBudget budget,
            string sourcePath, ref int maxRetained)
        {
            long offset = regionStart;
            int objects = 0;
            while (offset + 16 <= regionEnd && objects < MaxLinearScanObjects && !BudgetBlocks(budget, sourcePath))
            {
                objects++;
                if (budget != null && !budget.TryConsume(1, sourcePath))
                    break;
                ObjectHeader hdr;
                if (!TryReadObjectHeader(reader, offset, regionEnd, out hdr))
                    break;
                if (hdr.Type == 0)
                {
                    offset += 8;
                    continue;
                }
                if (hdr.Size < 16)
                    break;
                if (hdr.Type == ObjectEntry)
                {
                    if (queue.Contains(offset))
                    {
                        long advanceSkip = ((long)hdr.Size + 7L) & ~7L;
                        if (advanceSkip <= 0) break;
                        offset += advanceSkip;
                        continue;
                    }
                    if (TryAddValidEntryOffset(reader, offset, regionStart, regionEnd, compact, queue, result, budget, sourcePath, ref maxRetained))
                        UpdateDiscoveryRetainMetric(queue.Count, ref maxRetained);
                }
                long advance = ((long)hdr.Size + 7L) & ~7L;
                if (advance <= 0) break;
                offset += advance;
            }
            if (objects >= MaxLinearScanObjects)
                result.Truncated = true;
        }

        private static bool TryAddValidEntryOffset(UacJournalBufferedRead reader, long offset, long regionStart, long regionEnd,
            bool compact, RetainedOffsetQueue queue, JournalReadResult result, JournalWorkBudget budget,
            string sourcePath, ref int maxRetained)
        {
            if (BudgetBlocks(budget, sourcePath))
            {
                result.Truncated = true;
                return false;
            }
            if (!IsValidObjectOffset(offset, regionStart, regionEnd))
                return false;

            ObjectHeader hdr;
            if (!TryReadObjectHeader(reader, offset, regionEnd, out hdr))
                return false;
            if (hdr.Type != ObjectEntry || hdr.Size < 64)
                return false;
            if (!EntryHasResolvableItem(reader, offset, regionEnd, compact, hdr))
                return false;

            queue.Enqueue(offset);
            UpdateDiscoveryRetainMetric(queue.Count, ref maxRetained);
            return true;
        }
    }
}