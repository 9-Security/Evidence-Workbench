using System;
using System.Collections.Generic;
using System.Text;

namespace IR_Collect.Utils
{
    /// <summary>
    /// Minimal DER reader for an X.500 Name (the subject of a certificate). It returns every attribute as an
    /// (OID, value) pair, including each member of a multi-valued RDN, so callers can check attributes by OID
    /// instead of parsing a display string. Any malformed encoding, unsupported string type, or control
    /// character in a value makes the whole name unreadable (fail closed).
    /// </summary>
    internal static class X500NameReader
    {
        internal const string OidCommonName = "2.5.4.3";
        internal const string OidSerialNumber = "2.5.4.5";
        internal const string OidOrganization = "2.5.4.10";
        internal const string OidJurisdictionState = "1.3.6.1.4.1.311.60.2.1.2";
        internal const string OidJurisdictionCountry = "1.3.6.1.4.1.311.60.2.1.3";

        internal static bool TryRead(byte[] der, out List<KeyValuePair<string, string>> attributes)
        {
            attributes = new List<KeyValuePair<string, string>>();
            if (der == null || der.Length == 0) return false;
            try
            {
                int pos = 0;
                int nameEnd;
                if (!TryReadHeader(der, ref pos, 0x30, out nameEnd) || nameEnd != der.Length) return false; // Name ::= SEQUENCE
                while (pos < nameEnd)
                {
                    int rdnEnd;
                    if (!TryReadHeader(der, ref pos, 0x31, out rdnEnd)) return false; // RelativeDistinguishedName ::= SET
                    if (rdnEnd == pos) return false;
                    while (pos < rdnEnd)
                    {
                        int atvEnd;
                        if (!TryReadHeader(der, ref pos, 0x30, out atvEnd)) return false; // AttributeTypeAndValue ::= SEQUENCE
                        int oidEnd;
                        if (!TryReadHeader(der, ref pos, 0x06, out oidEnd)) return false;
                        string oid = DecodeOid(der, pos, oidEnd - pos);
                        if (oid == null) return false;
                        pos = oidEnd;
                        if (pos >= atvEnd) return false;
                        byte tag = der[pos];
                        int valueEnd;
                        if (!TryReadHeader(der, ref pos, tag, out valueEnd) || valueEnd != atvEnd) return false;
                        string value = DecodeString(tag, der, pos, valueEnd - pos);
                        if (value == null || ContainsControlCharacter(value)) return false;
                        attributes.Add(new KeyValuePair<string, string>(oid, value));
                        pos = valueEnd;
                    }
                    if (pos != rdnEnd) return false;
                }
                return pos == nameEnd;
            }
            catch
            {
                attributes = new List<KeyValuePair<string, string>>();
                return false;
            }
        }

        /// <summary>The single value of <paramref name="oid"/>, or null when it is absent or appears more than once.</summary>
        internal static string SingleValue(IList<KeyValuePair<string, string>> attributes, string oid)
        {
            string found = null;
            if (attributes == null) return null;
            foreach (var attribute in attributes)
            {
                if (!string.Equals(attribute.Key, oid, StringComparison.Ordinal)) continue;
                if (found != null) return null;
                found = attribute.Value;
            }
            return found;
        }

        private static bool TryReadHeader(byte[] der, ref int pos, byte expectedTag, out int end)
        {
            end = -1;
            if (pos >= der.Length || der[pos] != expectedTag) return false;
            pos++;
            if (pos >= der.Length) return false;
            int length = der[pos++];
            if ((length & 0x80) != 0)
            {
                int count = length & 0x7F;
                if (count == 0 || count > 3) return false; // no indefinite length; names are far below 16 MiB
                length = 0;
                for (int i = 0; i < count; i++)
                {
                    if (pos >= der.Length) return false;
                    length = (length << 8) | der[pos++];
                }
            }
            if (length > der.Length - pos) return false;
            end = pos + length;
            return true;
        }

        private static string DecodeOid(byte[] der, int start, int length)
        {
            if (length <= 0) return null;
            var parts = new List<string>();
            long value = 0;
            bool first = true;
            for (int i = start; i < start + length; i++)
            {
                byte b = der[i];
                if (value == 0 && b == 0x80) return null; // non-minimal encoding
                value = (value << 7) | (uint)(b & 0x7F);
                if (value > int.MaxValue) return null;
                if ((b & 0x80) != 0) continue;
                if (first)
                {
                    long arc0 = value < 40 ? 0 : (value < 80 ? 1 : 2);
                    parts.Add(arc0.ToString());
                    parts.Add((value - arc0 * 40).ToString());
                    first = false;
                }
                else
                {
                    parts.Add(value.ToString());
                }
                value = 0;
            }
            if ((der[start + length - 1] & 0x80) != 0) return null; // truncated arc
            return string.Join(".", parts.ToArray());
        }

        private static string DecodeString(byte tag, byte[] der, int start, int length)
        {
            switch (tag)
            {
                case 0x0C: // UTF8String
                    return new UTF8Encoding(false, true).GetString(der, start, length);
                case 0x13: // PrintableString
                case 0x16: // IA5String
                    for (int i = start; i < start + length; i++)
                        if (der[i] > 0x7E) return null;
                    return Encoding.ASCII.GetString(der, start, length);
                case 0x1E: // BMPString
                    if (length % 2 != 0) return null;
                    return Encoding.BigEndianUnicode.GetString(der, start, length);
                default:
                    return null;
            }
        }

        private static bool ContainsControlCharacter(string value)
        {
            foreach (char c in value)
            {
                if (char.IsControl(c)) return true;
            }
            return false;
        }
    }
}
