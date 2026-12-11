using System;
using System.IO;

namespace IR_Collect.Analysis
{
    internal sealed class UacJournalBufferedRead
    {
        private const int DataWindowSize = 64 * 1024;
        private const int ItemWindowSize = 8 * 1024;

        private readonly FileStream _stream;
        private readonly JournalWorkBudget _budget;
        private readonly string _sourcePath;
        private byte[] _dataWindow = new byte[DataWindowSize];
        private long _dataWindowStart = -1;
        private int _dataWindowLength;
        private byte[] _itemWindow = new byte[ItemWindowSize];
        private long _itemWindowStart = -1;
        private int _itemWindowLength;

        public UacJournalBufferedRead(FileStream stream, JournalWorkBudget budget, string sourcePath)
        {
            _stream = stream;
            _budget = budget;
            _sourcePath = sourcePath ?? "";
        }

        public bool ReadDataBytes(long offset, int count, byte[] dest, int destOffset)
        {
            return ReadBytesCore(offset, count, dest, destOffset, false);
        }

        public bool ReadItemBytes(long offset, int count, byte[] dest, int destOffset)
        {
            return ReadBytesCore(offset, count, dest, destOffset, true);
        }

        public bool ReadDataUInt32(long offset, out uint value)
        {
            value = 0;
            byte[] buf = new byte[4];
            if (!ReadDataBytes(offset, 4, buf, 0))
                return false;
            value = (uint)(buf[0] | (buf[1] << 8) | (buf[2] << 16) | (buf[3] << 24));
            return true;
        }

        public bool ReadDataUInt64(long offset, out ulong value)
        {
            value = 0;
            byte[] buf = new byte[8];
            if (!ReadDataBytes(offset, 8, buf, 0))
                return false;
            for (int i = 7; i >= 0; i--)
                value = (value << 8) | buf[i];
            return true;
        }

        public bool ReadItemUInt32(long offset, out uint value)
        {
            value = 0;
            byte[] buf = new byte[4];
            if (!ReadItemBytes(offset, 4, buf, 0))
                return false;
            value = (uint)(buf[0] | (buf[1] << 8) | (buf[2] << 16) | (buf[3] << 24));
            return true;
        }

        public bool ReadItemUInt64(long offset, out ulong value)
        {
            value = 0;
            byte[] buf = new byte[8];
            if (!ReadItemBytes(offset, 8, buf, 0))
                return false;
            for (int i = 7; i >= 0; i--)
                value = (value << 8) | buf[i];
            return true;
        }

        private bool ReadBytesCore(long offset, int count, byte[] dest, int destOffset, bool itemWindow)
        {
            if (count <= 0) return true;
            if (dest == null || destOffset < 0 || destOffset + count > dest.Length)
                return false;

            int written = 0;
            while (written < count)
            {
                if (itemWindow)
                {
                    if (!EnsureItemWindowContains(offset + written))
                        return false;
                }
                else
                {
                    if (!EnsureDataWindowContains(offset + written))
                        return false;
                }

                long windowStart;
                int windowLength;
                byte[] window;
                if (itemWindow)
                {
                    windowStart = _itemWindowStart;
                    windowLength = _itemWindowLength;
                    window = _itemWindow;
                }
                else
                {
                    windowStart = _dataWindowStart;
                    windowLength = _dataWindowLength;
                    window = _dataWindow;
                }

                long rel = (offset + written) - windowStart;
                if (rel < 0 || rel >= windowLength)
                    return false;
                int available = windowLength - (int)rel;
                int toCopy = Math.Min(count - written, available);
                Buffer.BlockCopy(window, (int)rel, dest, destOffset + written, toCopy);
                written += toCopy;
            }
            return true;
        }

        private bool EnsureDataWindowContains(long offset)
        {
            if (_dataWindowStart >= 0 && offset >= _dataWindowStart && offset < _dataWindowStart + _dataWindowLength)
                return true;
            long aligned = offset - (offset % DataWindowSize);
            if (_budget != null && !_budget.TryConsume(1, _sourcePath))
                return false;
            _dataWindowStart = aligned;
            _stream.Seek(_dataWindowStart, SeekOrigin.Begin);
            _dataWindowLength = 0;
            while (_dataWindowLength < DataWindowSize)
            {
                int n = _stream.Read(_dataWindow, _dataWindowLength, DataWindowSize - _dataWindowLength);
                if (n <= 0)
                    break;
                _dataWindowLength += n;
            }
            return _dataWindowLength > 0 && offset < _dataWindowStart + _dataWindowLength;
        }

        private bool EnsureItemWindowContains(long offset)
        {
            if (_itemWindowStart >= 0 && offset >= _itemWindowStart && offset < _itemWindowStart + _itemWindowLength)
                return true;
            long aligned = offset - (offset % ItemWindowSize);
            if (_budget != null && !_budget.TryConsume(1, _sourcePath))
                return false;
            _itemWindowStart = aligned;
            _stream.Seek(_itemWindowStart, SeekOrigin.Begin);
            _itemWindowLength = 0;
            while (_itemWindowLength < ItemWindowSize)
            {
                int n = _stream.Read(_itemWindow, _itemWindowLength, ItemWindowSize - _itemWindowLength);
                if (n <= 0)
                    break;
                _itemWindowLength += n;
            }
            return _itemWindowLength > 0 && offset < _itemWindowStart + _itemWindowLength;
        }
    }
}