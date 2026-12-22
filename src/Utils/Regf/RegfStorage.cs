using System;
using System.Collections.Generic;
using System.IO;

namespace IR_Collect.Utils.Regf
{
    /// <summary>
    /// Random-access read-only storage for a regf hive. All hive-bins byte reads pass through
    /// <see cref="TryReadBins"/> / <see cref="TryReadBinsPrecharged"/> (single page-overlay and
    /// byte-budget seam), and all cell header reads pass through <see cref="TryReadAllocatedCellHeader"/>
    /// (single cell-read budget and hbin cell-boundary validation seam).
    /// </summary>
    internal sealed class RegfStorage : IDisposable
    {
        internal const long MaxCellReadsPerHive = 2000000L;
        internal const long MaxBytesReadPerHive = 256L * 1024L * 1024L;

#if INCLUDE_TESTS
        internal static Action<string, long, int> OnBeforeReadRawForTest;
#endif

        private FileStream _stream;
        private readonly string _sourcePath;
        private readonly long _fileLength;
        private readonly long _hiveBinsDataSize;
        private readonly Dictionary<long, byte[]> _pageOverlay;
        private readonly RegfHbinIndex _hbinIndex;
        private long _cellReads;
        private long _hiveBytesRead;
        private readonly long _logBytesRead;
        private bool _workLimitHit;
        private bool _readErrorHit;
        private bool _disposed;

        internal RegfStorage(
            FileStream stream,
            string sourcePath,
            long fileLength,
            long hiveBinsDataSize,
            Dictionary<long, byte[]> pageOverlay)
            : this(stream, sourcePath, fileLength, hiveBinsDataSize, pageOverlay, 0L, 0L)
        {
        }

        internal RegfStorage(
            FileStream stream,
            string sourcePath,
            long fileLength,
            long hiveBinsDataSize,
            Dictionary<long, byte[]> pageOverlay,
            long initialCellReads,
            long initialLogBytesRead)
        {
            _stream = stream;
            _sourcePath = sourcePath ?? "";
            _fileLength = fileLength;
            _hiveBinsDataSize = hiveBinsDataSize;
            _pageOverlay = pageOverlay;
            _cellReads = initialCellReads > 0L ? initialCellReads : 0L;
            _logBytesRead = initialLogBytesRead > 0L ? initialLogBytesRead : 0L;
            _hbinIndex = new RegfHbinIndex(this);
        }

        internal long HiveBinsDataSize { get { return _hiveBinsDataSize; } }
        internal long CellReads { get { return _cellReads; } }
        internal long BytesRead { get { return _logBytesRead + _hiveBytesRead; } }
        internal bool WorkLimitHit { get { return _workLimitHit; } }
        internal bool ReadErrorHit { get { return _readErrorHit; } }
        internal bool IsStopped { get { return _disposed || _workLimitHit || _readErrorHit; } }

        internal bool TryEnsureFirstHbinValid()
        {
            return !IsStopped && _hbinIndex.TryEnsureFirstHbinValid();
        }

        internal bool TryConsumeCellReads(long count)
        {
            if (IsStopped) return false;
            if (count <= 0L) return true;
            if (_cellReads > MaxCellReadsPerHive - count)
            {
                _workLimitHit = true;
                return false;
            }
            _cellReads += count;
            return true;
        }

        internal bool TryConsumeBytes(long count)
        {
            if (IsStopped) return false;
            if (count <= 0L) return true;
            if (_hiveBytesRead > MaxBytesReadPerHive - count)
            {
                _workLimitHit = true;
                return false;
            }
            _hiveBytesRead += count;
            return true;
        }

        internal bool TryReadRaw(long fileOffset, byte[] buffer, int destOffset, int count)
        {
            if (_disposed || _stream == null || _readErrorHit) return false;
            if (fileOffset < 0 || count < 0 || destOffset < 0) return false;
            if (buffer == null || destOffset > buffer.Length || count > buffer.Length - destOffset) return false;
            if (count == 0) return true;
            if (fileOffset > _fileLength || count > _fileLength - fileOffset) return false;

            try
            {
#if INCLUDE_TESTS
                if (OnBeforeReadRawForTest != null)
                    OnBeforeReadRawForTest(_sourcePath, fileOffset, count);
#endif
                _stream.Seek(fileOffset, SeekOrigin.Begin);
                int total = 0;
                while (total < count)
                {
                    int read = _stream.Read(buffer, destOffset + total, count - total);
                    if (read <= 0) return false;
                    total += read;
                }
                return true;
            }
            catch (IOException)
            {
                _readErrorHit = true;
                return false;
            }
            catch (ObjectDisposedException) { return false; }
            catch (NotSupportedException) { return false; }
        }

        /// <summary>Reads bytes from the hive bins data region (offset 0 = file offset 4096) and charges the byte budget.</summary>
        internal bool TryReadBins(long binsOffset, byte[] buffer, int destOffset, int count)
        {
            return TryReadBinsCore(binsOffset, buffer, destOffset, count, true);
        }

        /// <summary>
        /// Reads bytes from the hive bins data region when the caller has already charged the full
        /// allocation size via <see cref="TryConsumeBytes"/> before allocating the destination buffer.
        /// </summary>
        internal bool TryReadBinsPrecharged(long binsOffset, byte[] buffer, int destOffset, int count)
        {
            return TryReadBinsCore(binsOffset, buffer, destOffset, count, false);
        }

        private bool TryReadBinsCore(long binsOffset, byte[] buffer, int destOffset, int count, bool chargeBudget)
        {
            if (_stream == null || IsStopped) return false;
            if (binsOffset < 0 || count < 0 || destOffset < 0) return false;
            if (buffer == null || destOffset > buffer.Length || count > buffer.Length - destOffset) return false;
            if (count == 0) return true;
            if (binsOffset > _hiveBinsDataSize || count > _hiveBinsDataSize - binsOffset) return false;
            if (chargeBudget && !TryConsumeBytes(count)) return false;

            if (_pageOverlay == null || _pageOverlay.Count == 0)
                return TryReadRaw(RegfBinary.BaseBlockSize + binsOffset, buffer, destOffset, count);

            long current = binsOffset;
            int remaining = count;
            int dst = destOffset;
            while (remaining > 0)
            {
                long pageOffset = current & ~((long)RegfBinary.PageSize - 1L);
                int inPage = (int)(current - pageOffset);
                int chunk = Math.Min(remaining, RegfBinary.PageSize - inPage);
                byte[] page;
                if (_pageOverlay.TryGetValue(pageOffset, out page) && page != null && page.Length == RegfBinary.PageSize)
                {
                    Buffer.BlockCopy(page, inPage, buffer, dst, chunk);
                }
                else if (!TryReadRaw(RegfBinary.BaseBlockSize + current, buffer, dst, chunk))
                {
                    return false;
                }
                current += chunk;
                dst += chunk;
                remaining -= chunk;
            }
            return true;
        }

        /// <summary>
        /// Validates an allocated cell boundary at <paramref name="cellOffset"/> inside its hbin,
        /// charges the per-hive cell-read work budget, and returns its payload offset and size.
        /// </summary>
        internal bool TryReadAllocatedCellHeader(uint cellOffset, out long payloadOffset, out long payloadSize)
        {
            payloadOffset = 0;
            payloadSize = 0;
            if (IsStopped) return false;
            if (!TryConsumeCellReads(1L)) return false;
            return _hbinIndex.TryResolveAllocatedCell(cellOffset, out payloadOffset, out payloadSize);
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            if (_stream != null)
            {
                try { _stream.Dispose(); } catch { }
                _stream = null;
            }
        }
    }
}
