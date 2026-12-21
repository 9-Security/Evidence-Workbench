using System;
using System.Collections.Generic;
using System.Text;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    internal static class TreeTaskPath
    {
        private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);

        internal static string BuildFallbackTaskName(string pathBelowTasks)
        {
            string normalized = (pathBelowTasks ?? "").Replace('/', '\\').TrimStart('\\');
            return normalized.Length == 0 ? "" : "\\" + normalized;
        }

        internal static bool IsUriMismatch(string uri, string pathBelowTasks)
        {
            string expected = (pathBelowTasks ?? "").Replace('/', '\\').TrimStart('\\');
            if (expected.Length == 0) return false;
            string actual = (uri ?? "").Trim();
            if (actual.Length > 0 && actual[0] == '\\') actual = actual.Substring(1);
            if (string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase)) return false;
            string unescaped = expected.Replace("%0025", "%");
            if (string.Equals(actual, unescaped, StringComparison.OrdinalIgnoreCase)) return false;
            string decoded;
            if (!TryDecodeVelociraptorEscapes(unescaped, out decoded))
                return true;
            return !string.Equals(actual, decoded, StringComparison.OrdinalIgnoreCase);
        }

        internal static bool TryDecodeVelociraptorEscapes(string text, out string decoded)
        {
            decoded = null;
            if (string.IsNullOrEmpty(text) || text.IndexOf('%') < 0)
                return false;

            var sb = new StringBuilder(text.Length);
            var bytes = new List<byte>();
            bool changed = false;
            for (int i = 0; i < text.Length; i++)
            {
                byte value;
                if (text[i] == '%' && i + 2 < text.Length &&
                    TryParseHexByte(text[i + 1], text[i + 2], out value) &&
                    value != 0 && value != (byte)'/' && value != (byte)'\\')
                {
                    bytes.Add(value);
                    changed = true;
                    i += 2;
                    continue;
                }
                if (bytes.Count > 0)
                {
                    if (!TryAppendStrictUtf8(sb, bytes)) return false;
                    bytes.Clear();
                }
                sb.Append(text[i]);
            }
            if (bytes.Count > 0 && !TryAppendStrictUtf8(sb, bytes))
                return false;
            if (!changed)
                return false;
            decoded = sb.ToString();
            return true;
        }

        private static bool TryAppendStrictUtf8(StringBuilder sb, List<byte> bytes)
        {
            try
            {
                sb.Append(StrictUtf8.GetString(bytes.ToArray()));
                return true;
            }
            catch (DecoderFallbackException)
            {
                return false;
            }
            catch (ArgumentException)
            {
                return false;
            }
        }

        private static bool TryParseHexByte(char hi, char lo, out byte value)
        {
            int h = HexValue(hi);
            int l = HexValue(lo);
            if (h < 0 || l < 0)
            {
                value = 0;
                return false;
            }
            value = (byte)((h << 4) | l);
            return true;
        }

        private static int HexValue(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }
    }
}
