using System;
using System.Globalization;
using System.Text;

namespace IR_Collect.Utils.Regf
{
    public enum RegfValueType : uint
    {
        None = 0,
        Sz = 1,
        ExpandSz = 2,
        Binary = 3,
        Dword = 4,
        DwordBigEndian = 5,
        Link = 6,
        MultiSz = 7,
        ResourceList = 8,
        FullResourceDescriptor = 9,
        ResourceRequirementsList = 10,
        Qword = 11
    }

    /// <summary>
    /// Lazy handle to a registry value (<c>vk</c>). Construction reads only the header and name;
    /// value data is loaded on demand by <see cref="TryReadText"/> / <see cref="TryGetDword"/>.
    /// </summary>
    public sealed class RegfValue
    {
        internal const string DefaultValueName = "(Default)";
        private static readonly byte[] EmptyBytes = new byte[0];

        private readonly RegfHive _hive;
        private readonly RegfKey _ownerKey;
        private readonly uint _vkOffset;
        private readonly bool _isResident;
        private readonly uint _actualSize;
        private readonly uint _dataOffset;

        private bool _dataLoaded;
        private bool _dataAvailable;
        private byte[] _rawData;
        private bool _textLoaded;
        private bool _textAvailable;
        private string _cachedText;

        internal RegfValue(
            RegfHive hive,
            RegfKey ownerKey,
            uint vkOffset,
            string name,
            RegfValueType type,
            bool isResident,
            uint actualSize,
            uint dataOffset)
        {
            _hive = hive;
            _ownerKey = ownerKey;
            _vkOffset = vkOffset;
            Name = string.IsNullOrEmpty(name) ? DefaultValueName : name;
            Type = type;
            _isResident = isResident;
            _actualSize = actualSize;
            _dataOffset = dataOffset;
        }

        public string Name { get; private set; }
        public RegfValueType Type { get; private set; }
        public int DataLength { get { return (int)_actualSize; } }

        public string Text
        {
            get
            {
                string text;
                return TryReadText(out text) ? text : "";
            }
        }

        public bool IsTextType
        {
            get
            {
                return Type == RegfValueType.Sz ||
                    Type == RegfValueType.ExpandSz ||
                    Type == RegfValueType.MultiSz ||
                    Type == RegfValueType.Dword ||
                    Type == RegfValueType.DwordBigEndian ||
                    Type == RegfValueType.Qword;
            }
        }

        public bool TryGetDword(out uint value)
        {
            value = 0;
            if (Type != RegfValueType.Dword && Type != RegfValueType.DwordBigEndian)
                return false;
            if (_actualSize < 4u)
                return false;

            byte[] data;
            if (!TryEnsureData(out data) || data.Length < 4)
                return false;

            value = Type == RegfValueType.Dword
                ? RegfBinary.ReadUInt32LE(data, 0)
                : RegfBinary.ReadUInt32BE(data, 0);
            return true;
        }

        // Cache only validated cell locations, never the surrounding value data.
        private long[] _rangeSegments;

#if INCLUDE_TESTS
        internal static System.Action WholeValueRead;
        internal static System.Action<string, int, int> RangeRead;
#endif
        internal byte[] ReadRange(int start, int count)
        {
            const int segment = RegfValueReader.BigDataSegmentMaxBytes;
            if (_isResident || _hive.IsStopped || _ownerKey == null || _ownerKey.ValueDataLimitHit ||
                _actualSize > RegfValueReader.MaxValueDataBytes || start < 0 || count < 0 ||
                start > DataLength - count)
                return null;

            bool segmented = _hive.MinorVersion >= 4 && DataLength > segment;
            long offset = 0, size;
            if (segmented)
            {
                int[] chunks;
                long[] map;
                if (_rangeSegments == null)
                {
                    if (!RegfValueReader.TryMapSegments(_hive, _ownerKey.CellOffset, _vkOffset,
                        _dataOffset, DataLength, out map, out chunks)) return null;
                    _rangeSegments = map;
                }
            }
            else if (!_hive.Storage.TryReadAllocatedCellHeader(_dataOffset, out offset, out size) ||
                size < DataLength) return null;

            if (!_ownerKey.TryConsumeValueDataBytes(count) || !_hive.Storage.TryConsumeBytes(count))
                return null;
            var bytes = new byte[count];
            for (int done = 0; done < count; )
            {
                int pos = start + done;
                int n = segmented ? Math.Min(count - done, segment - pos % segment) : count;
                long location = segmented ? _rangeSegments[pos / segment] + pos % segment : offset + pos;
                if (!_hive.Storage.TryReadBinsPrecharged(location, bytes, done, n)) return null;
#if INCLUDE_TESTS
                if (RangeRead != null) RangeRead(Name, pos, n);
#endif
                done += n;
            }
            return bytes;
        }

        public bool TryReadBytes(out byte[] data)
        {
            return TryEnsureData(out data);
        }

        public bool TryReadText(out string text)
        {
#if INCLUDE_TESTS
            if (WholeValueRead != null) WholeValueRead();
#endif
            text = "";
            if (!IsTextType)
                return false;
            if (_textLoaded)
            {
                if (!_textAvailable) return false;
                text = _cachedText;
                return true;
            }

            _textLoaded = true;
            byte[] data;
            if (!TryEnsureData(out data))
                return false;

            _cachedText = DecodeText(Type, data);
            _textAvailable = true;
            if (Type == RegfValueType.Sz || Type == RegfValueType.ExpandSz || Type == RegfValueType.MultiSz)
                _rawData = null; // Release raw buffer once decoded string is cached.
            text = _cachedText;
            return true;
        }

        public string ToText()
        {
            string text;
            return TryReadText(out text) ? text : "";
        }

        private bool TryEnsureData(out byte[] data)
        {
#if INCLUDE_TESTS
            if (WholeValueRead != null) WholeValueRead();
#endif
            data = null;
            if (_dataLoaded)
            {
                if (!_dataAvailable || _rawData == null) return false;
                data = _rawData;
                return true;
            }

            _dataLoaded = true;
            if (_hive == null || _hive.IsStopped)
                return false;

            byte[] read;
            if (!RegfValueReader.TryReadValueData(_hive, _ownerKey, _vkOffset, _isResident, _actualSize, _dataOffset, out read))
                return false;

            _rawData = read ?? EmptyBytes;
            _dataAvailable = true;
            data = _rawData;
            return true;
        }

        private static string DecodeText(RegfValueType type, byte[] data)
        {
            switch (type)
            {
                case RegfValueType.Sz:
                case RegfValueType.ExpandSz:
                    return DecodeSingleString(data);
                case RegfValueType.MultiSz:
                    return DecodeMultiString(data);
                case RegfValueType.Dword:
                    return data.Length >= 4
                        ? RegfBinary.ReadUInt32LE(data, 0).ToString(CultureInfo.InvariantCulture)
                        : "";
                case RegfValueType.DwordBigEndian:
                    return data.Length >= 4
                        ? RegfBinary.ReadUInt32BE(data, 0).ToString(CultureInfo.InvariantCulture)
                        : "";
                case RegfValueType.Qword:
                    return data.Length >= 8
                        ? RegfBinary.ReadUInt64LE(data, 0).ToString(CultureInfo.InvariantCulture)
                        : "";
                default:
                    return "";
            }
        }

        private static string DecodeSingleString(byte[] data)
        {
            if (data == null || data.Length < 2) return "";
            string text = RegfBinary.DecodeUtf16LE(data, 0, data.Length);
            int nul = text.IndexOf('\0');
            return nul >= 0 ? text.Substring(0, nul) : text;
        }

        internal static string DecodeMultiString(byte[] data)
        {
            if (data == null || data.Length < 2) return "";
            int maxBytes = Math.Min(data.Length & ~1, RegfValueReader.MaxValueDataBytes);
            int charCount = maxBytes >> 1;
            if (charCount <= 0) return "";

            var sb = new StringBuilder(Math.Min(charCount, 256), charCount);
            bool inComponent = false;
            bool needSpace = false;

            for (int i = 0; i < charCount; i++)
            {
                int off = i << 1;
                char c = (char)(data[off] | (data[off + 1] << 8));
                if (c == '\0')
                {
                    if (!inComponent)
                        break; // Leading NUL or double NUL terminates REG_MULTI_SZ.
                    inComponent = false;
                    needSpace = true;
                    continue;
                }

                if (needSpace)
                {
                    sb.Append(' ');
                    needSpace = false;
                }
                inComponent = true;

                if (char.IsHighSurrogate(c))
                {
                    if (i + 1 < charCount)
                    {
                        int nextOff = (i + 1) << 1;
                        char next = (char)(data[nextOff] | (data[nextOff + 1] << 8));
                        if (char.IsLowSurrogate(next))
                        {
                            sb.Append(c);
                            sb.Append(next);
                            i++;
                            continue;
                        }
                    }
                    sb.Append('\uFFFD');
                }
                else if (char.IsLowSurrogate(c))
                {
                    sb.Append('\uFFFD');
                }
                else
                {
                    sb.Append(c);
                }
            }

            return sb.Length == 0 ? "" : sb.ToString();
        }
    }
}
