using System;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    internal enum TaskXmlStatus
    {
        Ok,
        Empty,
        InvalidEncoding,
        UnsupportedEncoding,
        MalformedOrProhibitedXml,
        NotTaskRoot
    }

    internal static class TreeTaskXmlDecoder
    {
        private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);
        private static readonly Encoding StrictUtf16Le = new UnicodeEncoding(false, false, true);
        private static readonly Encoding StrictUtf16Be = new UnicodeEncoding(true, false, true);

        private enum WireEncoding { Utf8, Utf16Le, Utf16Be, Unsupported }

        internal static TaskXmlStatus TryParseSingleTaskXml(byte[] bytes, long maxCharacters, out XElement taskRoot)
        {
            taskRoot = null;
            if (bytes == null || bytes.Length == 0) return TaskXmlStatus.Empty;
            string xml;
            TaskXmlStatus decodeStatus = TryDecodeTreeXmlBytes(bytes, out xml);
            if (decodeStatus != TaskXmlStatus.Ok) return decodeStatus;
            if (string.IsNullOrWhiteSpace(xml)) return TaskXmlStatus.MalformedOrProhibitedXml;
            try
            {
                XDocument doc = ScheduledTaskXmlReader.ParseSafeXml(xml, maxCharacters);
                if (doc.Root == null || doc.Root.Name.LocalName != "Task")
                    return TaskXmlStatus.NotTaskRoot;
                taskRoot = doc.Root;
                return TaskXmlStatus.Ok;
            }
            catch (XmlException)
            {
                return TaskXmlStatus.MalformedOrProhibitedXml;
            }
            catch (Exception)
            {
                return TaskXmlStatus.MalformedOrProhibitedXml;
            }
        }

        internal static TaskXmlStatus TryDecodeTreeXmlBytes(byte[] bytes, out string xml)
        {
            xml = null;
            if (bytes == null || bytes.Length == 0) return TaskXmlStatus.Empty;

            int bomLen;
            WireEncoding wire = DetectTreeWireEncoding(bytes, out bomLen);
            if (wire == WireEncoding.Unsupported) return TaskXmlStatus.UnsupportedEncoding;

            string declared;
            if (TryReadXmlDeclarationEncoding(bytes, bomLen, wire, out declared))
            {
                if (declared.Length == 0)
                    return TaskXmlStatus.MalformedOrProhibitedXml;
                if (!IsSupportedTreeEncodingName(declared))
                    return TaskXmlStatus.UnsupportedEncoding;
                if (!IsCompatibleDeclaredEncoding(wire, declared))
                    return TaskXmlStatus.InvalidEncoding;
            }

            int payloadLen = bytes.Length - bomLen;
            if ((wire == WireEncoding.Utf16Le || wire == WireEncoding.Utf16Be) && (payloadLen & 1) != 0)
                return TaskXmlStatus.InvalidEncoding;

            Encoding decoder = wire == WireEncoding.Utf16Le ? StrictUtf16Le
                : (wire == WireEncoding.Utf16Be ? StrictUtf16Be : StrictUtf8);
            try
            {
                xml = decoder.GetString(bytes, bomLen, payloadLen);
                return TaskXmlStatus.Ok;
            }
            catch (DecoderFallbackException)
            {
                return TaskXmlStatus.InvalidEncoding;
            }
            catch (ArgumentException)
            {
                return TaskXmlStatus.InvalidEncoding;
            }
        }

        private static WireEncoding DetectTreeWireEncoding(byte[] bytes, out int bomLen)
        {
            bomLen = 0;
            if (bytes.Length >= 4 && bytes[0] == 0xFF && bytes[1] == 0xFE && bytes[2] == 0x00 && bytes[3] == 0x00)
                return WireEncoding.Unsupported;
            if (bytes.Length >= 4 && bytes[0] == 0x00 && bytes[1] == 0x00 && bytes[2] == 0xFE && bytes[3] == 0xFF)
                return WireEncoding.Unsupported;
            if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            {
                bomLen = 2;
                return WireEncoding.Utf16Le;
            }
            if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            {
                bomLen = 2;
                return WireEncoding.Utf16Be;
            }
            if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            {
                bomLen = 3;
                return WireEncoding.Utf8;
            }
            if (bytes.Length >= 4 && bytes[0] == 0x00 && bytes[1] != 0x00 && bytes[2] == 0x00 && bytes[3] != 0x00)
                return WireEncoding.Utf16Be;
            if (bytes.Length >= 4 && bytes[0] != 0x00 && bytes[1] == 0x00 && bytes[2] != 0x00 && bytes[3] == 0x00)
                return WireEncoding.Utf16Le;
            return WireEncoding.Utf8;
        }

        private static bool TryReadXmlDeclarationEncoding(byte[] bytes, int offset, WireEncoding wire, out string encoding)
        {
            encoding = null;
            int stride = wire == WireEncoding.Utf8 ? 1 : 2;
            int pos = offset;
            const string prefix = "<?xml";
            for (int i = 0; i < prefix.Length; i++)
            {
                char c;
                if (!TryReadAsciiChar(bytes, pos, wire, out c) || c != prefix[i])
                    return false;
                pos += stride;
            }
            char afterPrefix;
            if (!TryReadAsciiChar(bytes, pos, wire, out afterPrefix) || !IsXmlSpace(afterPrefix))
                return false;
            pos += stride;

            bool needSpace = false;
            while (pos < bytes.Length)
            {
                int beforeSpace = pos;
                SkipXmlSpace(bytes, ref pos, wire, stride);
                char c;
                if (!TryReadAsciiChar(bytes, pos, wire, out c)) return false;
                if (c == '?')
                {
                    char next;
                    if (TryReadAsciiChar(bytes, pos + stride, wire, out next) && next == '>')
                        return encoding != null;
                    return false;
                }
                if (needSpace && pos == beforeSpace) return false;

                string attrName;
                string attrVal;
                if (!TryReadDeclAttribute(bytes, ref pos, wire, stride, out attrName, out attrVal))
                    return false;
                if (string.Equals(attrName, "encoding", StringComparison.Ordinal))
                {
                    if (encoding != null) return false;
                    encoding = attrVal;
                }
                needSpace = true;
            }
            return false;
        }

        private static bool TryReadDeclAttribute(byte[] bytes, ref int pos, WireEncoding wire, int stride,
            out string name, out string value)
        {
            name = null;
            value = null;
            var nameSb = new StringBuilder();
            char c;
            while (TryReadAsciiChar(bytes, pos, wire, out c) &&
                ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
            {
                nameSb.Append(c);
                pos += stride;
            }
            if (nameSb.Length == 0) return false;

            SkipXmlSpace(bytes, ref pos, wire, stride);
            if (!TryReadAsciiChar(bytes, pos, wire, out c) || c != '=') return false;
            pos += stride;
            SkipXmlSpace(bytes, ref pos, wire, stride);

            char quote;
            if (!TryReadAsciiChar(bytes, pos, wire, out quote) || (quote != '"' && quote != '\''))
                return false;
            pos += stride;

            var valSb = new StringBuilder();
            while (pos < bytes.Length)
            {
                if (!TryReadAsciiChar(bytes, pos, wire, out c)) return false;
                pos += stride;
                if (c == quote)
                {
                    name = nameSb.ToString();
                    value = valSb.ToString();
                    return true;
                }
                valSb.Append(c);
            }
            return false;
        }

        private static bool TryReadAsciiChar(byte[] bytes, int pos, WireEncoding wire, out char ch)
        {
            ch = '\0';
            if (wire == WireEncoding.Utf8)
            {
                if (pos >= bytes.Length || bytes[pos] > 0x7F) return false;
                ch = (char)bytes[pos];
                return true;
            }
            if (pos + 1 >= bytes.Length) return false;
            if (wire == WireEncoding.Utf16Le)
            {
                if (bytes[pos + 1] != 0 || bytes[pos] > 0x7F) return false;
                ch = (char)bytes[pos];
                return true;
            }
            if (bytes[pos] != 0 || bytes[pos + 1] > 0x7F) return false;
            ch = (char)bytes[pos + 1];
            return true;
        }

        private static bool IsXmlSpace(char c)
        {
            return c == ' ' || c == '\t' || c == '\r' || c == '\n';
        }

        private static void SkipXmlSpace(byte[] bytes, ref int pos, WireEncoding wire, int stride)
        {
            char c;
            while (TryReadAsciiChar(bytes, pos, wire, out c) && IsXmlSpace(c))
                pos += stride;
        }

        private static bool IsSupportedTreeEncodingName(string name)
        {
            return string.Equals(name, "utf-8", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "utf-16", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "utf-16le", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "utf-16be", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsCompatibleDeclaredEncoding(WireEncoding wire, string declared)
        {
            if (string.Equals(declared, "utf-8", StringComparison.OrdinalIgnoreCase))
                return wire == WireEncoding.Utf8;
            if (string.Equals(declared, "utf-16", StringComparison.OrdinalIgnoreCase))
                return wire == WireEncoding.Utf16Le || wire == WireEncoding.Utf16Be;
            if (string.Equals(declared, "utf-16le", StringComparison.OrdinalIgnoreCase))
                return wire == WireEncoding.Utf16Le;
            if (string.Equals(declared, "utf-16be", StringComparison.OrdinalIgnoreCase))
                return wire == WireEncoding.Utf16Be;
            return false;
        }
    }
}
