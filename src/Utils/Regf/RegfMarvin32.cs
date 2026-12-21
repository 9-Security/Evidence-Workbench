using System;

namespace IR_Collect.Utils.Regf
{
    /// <summary>
    /// 64-bit Marvin32 hash used by Windows 8.1+ registry transaction logs (<c>HvLE</c> Hash-1 and Hash-2),
    /// matching Microsoft SymCrypt's <c>SymCryptMarvin32</c> 8-byte output (<c>((ulong)p1 &lt;&lt; 32) | p0</c>).
    /// Supports both one-shot and streaming updates so large log entries do not require whole-entry buffering.
    /// </summary>
    internal struct RegfMarvin32
    {
        internal const ulong RegistrySeed = 0x82EF4D887A4E55C5UL;

        private uint _p0;
        private uint _p1;
        private uint _tail;
        private int _tailCount;

        internal static RegfMarvin32 Create(ulong seed)
        {
            var state = new RegfMarvin32();
            state._p0 = unchecked((uint)seed);
            state._p1 = unchecked((uint)(seed >> 32));
            state._tail = 0u;
            state._tailCount = 0;
            return state;
        }

        internal static ulong Compute(byte[] data, int offset, int count, ulong seed)
        {
            RegfMarvin32 state = Create(seed);
            state.Update(data, offset, count);
            return state.Finish();
        }

        internal void Update(byte[] data, int offset, int count)
        {
            if (count <= 0 || data == null) return;
            if (offset < 0 || offset > data.Length || count > data.Length - offset)
                throw new ArgumentOutOfRangeException("count");

            int pos = offset;
            int rem = count;

            if (_tailCount > 0)
            {
                while (_tailCount < 4 && rem > 0)
                {
                    _tail |= ((uint)data[pos++]) << (_tailCount * 8);
                    _tailCount++;
                    rem--;
                }
                if (_tailCount == 4)
                {
                    Mix(_tail);
                    _tail = 0u;
                    _tailCount = 0;
                }
            }

            while (rem >= 4)
            {
                uint word = (uint)data[pos] |
                    ((uint)data[pos + 1] << 8) |
                    ((uint)data[pos + 2] << 16) |
                    ((uint)data[pos + 3] << 24);
                Mix(word);
                pos += 4;
                rem -= 4;
            }

            while (rem > 0)
            {
                _tail |= ((uint)data[pos++]) << (_tailCount * 8);
                _tailCount++;
                rem--;
            }
        }

        internal ulong Finish()
        {
            uint finalWord = _tail | (0x80u << (_tailCount * 8));
            Mix(finalWord);
            Mix(0u);
            return ((ulong)_p1 << 32) | (ulong)_p0;
        }

        private void Mix(uint word)
        {
            uint p0 = unchecked(_p0 + word);
            uint p1 = _p1;

            p1 ^= p0;
            p0 = RotateLeft(p0, 20);
            p0 = unchecked(p0 + p1);
            p1 = RotateLeft(p1, 9);
            p1 ^= p0;
            p0 = RotateLeft(p0, 27);
            p0 = unchecked(p0 + p1);
            p1 = RotateLeft(p1, 19);

            _p0 = p0;
            _p1 = p1;
        }

        private static uint RotateLeft(uint value, int bits)
        {
            return (value << bits) | (value >> (32 - bits));
        }
    }
}
