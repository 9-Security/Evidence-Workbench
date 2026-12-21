using System;
using System.Text;

namespace IR_Collect.Utils.Regf
{
    public enum RegfOpenStatus
    {
        Ok = 0,
        Unreadable = 1,
        TooLarge = 2,
        Corrupt = 3,
        UnexpectedError = 4,
        WorkLimit = 5,
        ReadError = 6
    }

    internal static class RegfBinary
    {
        internal const int BaseBlockSize = 4096;
        internal const int PageSize = 4096;
        internal const int MinHiveBytes = BaseBlockSize + PageSize;
        internal const long MaxHiveBytes = 512L * 1024 * 1024;
        internal const uint NilOffset = 0xFFFFFFFFu;
        internal const long MaxValidFileTime = 2650467743999999999L;

        internal static ushort ReadUInt16LE(byte[] data, int offset)
        {
            return (ushort)(data[offset] | (data[offset + 1] << 8));
        }

        internal static uint ReadUInt32LE(byte[] data, int offset)
        {
            return (uint)data[offset] |
                ((uint)data[offset + 1] << 8) |
                ((uint)data[offset + 2] << 16) |
                ((uint)data[offset + 3] << 24);
        }

        internal static int ReadInt32LE(byte[] data, int offset)
        {
            return unchecked((int)ReadUInt32LE(data, offset));
        }

        internal static uint ReadUInt32BE(byte[] data, int offset)
        {
            return ((uint)data[offset] << 24) |
                ((uint)data[offset + 1] << 16) |
                ((uint)data[offset + 2] << 8) |
                (uint)data[offset + 3];
        }

        internal static uint SwapBytes32(uint value)
        {
            return ((value & 0x000000FFu) << 24) |
                ((value & 0x0000FF00u) << 8) |
                ((value & 0x00FF0000u) >> 8) |
                ((value & 0xFF000000u) >> 24);
        }

        internal static ulong ReadUInt64LE(byte[] data, int offset)
        {
            return (ulong)ReadUInt32LE(data, offset) |
                ((ulong)ReadUInt32LE(data, offset + 4) << 32);
        }

        internal static long ReadInt64LE(byte[] data, int offset)
        {
            return unchecked((long)ReadUInt64LE(data, offset));
        }

        internal static uint ComputeBaseBlockChecksum(byte[] baseBlock)
        {
            uint xor = 0;
            for (int i = 0; i < 127; i++)
                xor ^= ReadUInt32LE(baseBlock, i * 4);
            if (xor == 0xFFFFFFFFu) return 0xFFFFFFFEu;
            if (xor == 0u) return 1u;
            return xor;
        }

        internal static bool IsPureAscii(string text)
        {
            if (string.IsNullOrEmpty(text)) return true;
            for (int i = 0; i < text.Length; i++)
            {
                if (text[i] >= 0x80)
                    return false;
            }
            return true;
        }

        internal static uint ComputeLhHash(string name)
        {
            if (string.IsNullOrEmpty(name)) return 0u;
            uint hash = 0u;
            for (int i = 0; i < name.Length; i++)
            {
                char c = name[i];
                if (c >= 'a' && c <= 'z') c = (char)(c - 32);
                else if (c >= 0x80) c = char.ToUpperInvariant(c);
                hash = unchecked(hash * 37u + (uint)c);
            }
            return hash;
        }

        internal static uint ComputeLfHint(string name)
        {
            if (string.IsNullOrEmpty(name)) return 0u;
            uint hint = 0u;
            int len = Math.Min(4, name.Length);
            for (int i = 0; i < len; i++)
            {
                char c = name[i];
                if (c > 0xFF) break;
                hint |= ((uint)(byte)c) << (i * 8);
            }
            return hint;
        }

        /// <summary>
        /// Checks whether an <c>lf</c> 4-byte hint can match an ASCII target name.
        /// Callers must check <see cref="IsPureAscii"/> first and bypass filtering for non-ASCII targets.
        /// </summary>
        internal static bool LfHintMayMatchAscii(uint hint, string targetName)
        {
            if (hint == 0u || string.IsNullOrEmpty(targetName)) return true;
            for (int i = 0; i < 4; i++)
            {
                byte hb = (byte)((hint >> (i * 8)) & 0xFFu);
                if (i >= targetName.Length)
                {
                    if (hb != 0) return false;
                    continue;
                }
                if (hb == 0 || hb >= 0x80)
                    return false;
                char hc = (char)hb;
                char tc = targetName[i];
                if (hc >= 'a' && hc <= 'z') hc = (char)(hc - 32);
                if (tc >= 'a' && tc <= 'z') tc = (char)(tc - 32);
                if (hc != tc)
                    return false;
            }
            return true;
        }

        /// <summary>
        /// Sort-based duplicate check for attacker-controlled offsets (avoids hashing uint keys).
        /// Preserves the caller's array order.
        /// </summary>
        internal static bool HasDuplicateOffsets(uint[] offsets)
        {
            if (offsets == null || offsets.Length < 2) return false;
            var sorted = new uint[offsets.Length];
            Array.Copy(offsets, sorted, offsets.Length);
            Array.Sort(sorted);
            for (int i = 1; i < sorted.Length; i++)
            {
                if (sorted[i] == sorted[i - 1])
                    return true;
            }
            return false;
        }

        /// <summary>
        /// Sort-based duplicate detector that keeps the first occurrence of each offset and marks
        /// subsequent repeats in original index order. Returns null when all offsets are distinct.
        /// </summary>
        internal static bool[] FindDuplicateIndices(uint[] offsets, int count)
        {
            if (offsets == null || count < 2) return null;
            var keys = new ulong[count];
            for (int i = 0; i < count; i++)
                keys[i] = ((ulong)offsets[i] << 32) | (uint)i;
            Array.Sort(keys);

            bool[] isDuplicate = null;
            for (int i = 1; i < count; i++)
            {
                if ((keys[i] >> 32) == (keys[i - 1] >> 32))
                {
                    if (isDuplicate == null) isDuplicate = new bool[count];
                    isDuplicate[(int)(keys[i] & 0xFFFFFFFFUL)] = true;
                }
            }
            return isDuplicate;
        }

        internal static DateTime FromFileTimeUtcOrMin(long fileTime)
        {
            if (fileTime <= 0 || fileTime > MaxValidFileTime)
                return DateTime.MinValue;
            try
            {
                return DateTime.FromFileTimeUtc(fileTime);
            }
            catch (ArgumentOutOfRangeException)
            {
                return DateTime.MinValue;
            }
        }

        internal static string DecodeLatin1(byte[] data, int offset, int count)
        {
            if (count <= 0) return "";
            var chars = new char[count];
            for (int i = 0; i < count; i++)
                chars[i] = (char)data[offset + i];
            return new string(chars);
        }

        internal static string DecodeUtf16LE(byte[] data, int offset, int byteCount)
        {
            int even = byteCount & ~1;
            if (even <= 0) return "";
            return Encoding.Unicode.GetString(data, offset, even);
        }

        internal static bool ValidateNameLength(int byteCount, bool isCompressedLatin1, int maxChars)
        {
            if (byteCount < 0) return false;
            if (byteCount == 0) return true;
            if (!isCompressedLatin1 && (byteCount & 1) != 0) return false;
            int charCount = isCompressedLatin1 ? byteCount : (byteCount / 2);
            return charCount <= maxChars;
        }

        internal static bool TryDecodeName(
            byte[] data, int offset, int byteCount, bool isCompressedLatin1, int maxChars, out string name)
        {
            name = "";
            if (!ValidateNameLength(byteCount, isCompressedLatin1, maxChars))
                return false;
            if (byteCount == 0)
                return true;
            name = isCompressedLatin1
                ? DecodeLatin1(data, offset, byteCount)
                : Encoding.Unicode.GetString(data, offset, byteCount);
            return true;
        }
    }
}
