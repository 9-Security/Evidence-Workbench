using System;
using System.IO;
using System.Text;

namespace IR_Collect.Analysis.Correlation
{
    /// <summary>
    /// Streams the lines of a setupapi log without holding the file in memory. The encoding comes from the BOM
    /// (UTF-16 LE/BE, UTF-8); without one each line is read as UTF-8, or as Windows-1252 when it is not valid
    /// UTF-8, so the result never depends on the code page of the analysis machine. Only lines whose first three
    /// characters are <c>&gt;&gt;&gt;</c> or <c>&lt;&lt;&lt;</c> (section markers) are decoded; such lines longer
    /// than the limit are reported as <see cref="Kind.Overlong"/> with their decoded prefix and otherwise skipped.
    /// Decoding never throws per line: UTF-8 is validated by hand before it is decoded.
    /// </summary>
    internal sealed class TreeSetupApiLineReader
    {
        internal enum Kind { Eof, Line, Overlong, Ignored }

        /// <summary>Bytes of an overlong line returned as its prefix.</summary>
        internal const int OverlongPrefixBytes = 64;
        private const int MarkerChars = 3;

        private static readonly Encoding Ansi = Encoding.GetEncoding(1252);

        private readonly Stream _stream;
        private readonly byte[] _buffer = new byte[64 * 1024];
        private readonly byte[] _line;
        private int _pos, _len, _lineLen, _pending = -1;
        private bool _eof, _inLine, _overlong, _skip;
        private readonly int _unit;
        private readonly bool _bigEndian;

        /// <summary>Number of the line last returned, counted from 1.</summary>
        internal long LineNumber { get; private set; }

        internal TreeSetupApiLineReader(Stream stream, int maxLineBytes)
        {
            if (stream == null) throw new ArgumentNullException("stream");
            _stream = stream;
            _line = new byte[Math.Max(OverlongPrefixBytes, maxLineBytes)];
            while (_len < 3 && !_eof)
            {
                int read = _stream.Read(_buffer, _len, _buffer.Length - _len);
                if (read <= 0) _eof = true;
                else _len += read;
            }
            _unit = 1;
            if (_len >= 2 && _buffer[0] == 0xFF && _buffer[1] == 0xFE) { _unit = 2; _pos = 2; }
            else if (_len >= 2 && _buffer[0] == 0xFE && _buffer[1] == 0xFF) { _unit = 2; _bigEndian = true; _pos = 2; }
            else if (_len >= 3 && _buffer[0] == 0xEF && _buffer[1] == 0xBB && _buffer[2] == 0xBF) _pos = 3;
        }

        /// <summary>
        /// The next line. <paramref name="text"/> is the decoded line for <see cref="Kind.Line"/>, the decoded first
        /// <see cref="OverlongPrefixBytes"/> bytes for <see cref="Kind.Overlong"/>, and null otherwise.
        /// </summary>
        internal Kind Next(out string text)
        {
            text = null;
            while (true)
            {
                if (_pos >= _len && !Fill())
                    return _inLine ? Complete(out text) : Kind.Eof;
                byte b = _buffer[_pos++];
                if (_unit == 1)
                {
                    if (b == 0x0A) return Complete(out text);
                    Append(b, 0, 1);
                    continue;
                }
                if (_pending < 0) { _pending = b; _inLine = true; continue; }
                byte first = (byte)_pending;
                _pending = -1;
                int unit = _bigEndian ? (first << 8) | b : first | (b << 8);
                if (unit == 0x0A) return Complete(out text);
                Append(first, b, 2);
            }
        }

        private bool Fill()
        {
            if (_eof) return false;
            _pos = 0;
            _len = _stream.Read(_buffer, 0, _buffer.Length);
            if (_len > 0) return true;
            _len = 0;
            _eof = true;
            return false;
        }

        private void Append(byte a, byte b, int count)
        {
            _inLine = true;
            if (_skip || _overlong) return;
            if (_lineLen + count > _line.Length) { _overlong = true; return; }
            _line[_lineLen++] = a;
            if (count == 2) _line[_lineLen++] = b;
            if (_lineLen == MarkerChars * _unit && !IsMarker()) _skip = true;
        }

        private bool IsMarker()
        {
            int c = CharAt(0);
            if (c != '>' && c != '<') return false;
            for (int i = 1; i < MarkerChars; i++)
                if (CharAt(i) != c) return false;
            return true;
        }

        private int CharAt(int index)
        {
            if (_unit == 1) return _line[index];
            int at = index * 2;
            return _bigEndian ? (_line[at] << 8) | _line[at + 1] : _line[at] | (_line[at + 1] << 8);
        }

        private Kind Complete(out string text)
        {
            text = null;
            LineNumber++;
            Kind kind = _overlong ? Kind.Overlong : (_skip || _lineLen < MarkerChars * _unit) ? Kind.Ignored : Kind.Line;
            if (kind == Kind.Line)
                text = Decode(_lineLen, true);
            else if (kind == Kind.Overlong)
                text = Decode(Math.Min(_lineLen, OverlongPrefixBytes), false);
            _lineLen = 0;
            _pending = -1;
            _inLine = _overlong = _skip = false;
            return kind;
        }

        private string Decode(int length, bool stripCr)
        {
            if (_unit == 2)
            {
                length -= length % 2;
                int last = length >= 2 ? (_bigEndian ? (_line[length - 2] << 8) | _line[length - 1] : _line[length - 2] | (_line[length - 1] << 8)) : -1;
                if (stripCr && last == 0x0D) length -= 2;
                return (_bigEndian ? Encoding.BigEndianUnicode : Encoding.Unicode).GetString(_line, 0, length);
            }
            if (stripCr && length > 0 && _line[length - 1] == 0x0D) length--;
            bool ascii = true;
            for (int i = 0; i < length && ascii; i++) ascii = _line[i] < 0x80;
            if (ascii) return Encoding.ASCII.GetString(_line, 0, length);
            return IsValidUtf8(_line, 0, length)
                ? Encoding.UTF8.GetString(_line, 0, length)
                : Ansi.GetString(_line, 0, length);
        }

        /// <summary>Strict UTF-8 check without exceptions: no overlong forms, surrogates or values above U+10FFFF.</summary>
        internal static bool IsValidUtf8(byte[] data, int offset, int count)
        {
            int i = offset, end = offset + count;
            while (i < end)
            {
                int b = data[i];
                if (b < 0x80) { i++; continue; }
                int need, min;
                if (b >= 0xC2 && b <= 0xDF) { need = 1; min = 0x80; b &= 0x1F; }
                else if (b >= 0xE0 && b <= 0xEF) { need = 2; min = 0x800; b &= 0x0F; }
                else if (b >= 0xF0 && b <= 0xF4) { need = 3; min = 0x10000; b &= 0x07; }
                else return false;
                if (end - i <= need) return false;
                int value = b;
                for (int k = 1; k <= need; k++)
                {
                    int c = data[i + k];
                    if ((c & 0xC0) != 0x80) return false;
                    value = (value << 6) | (c & 0x3F);
                }
                if (value < min || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF)) return false;
                i += need + 1;
            }
            return true;
        }
    }
}
