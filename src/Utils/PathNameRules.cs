using System;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Utils
{
    /// <summary>
    /// Strict Windows file system name rules for a Path built from shell items (LNK shell item lists and ShellBags).
    /// Strings here come from evidence, so every rule refuses rather than repairs.
    /// </summary>
    internal static class PathNameRules
    {
        internal const int MaxSegmentChars = 255;
        private const int MaxHostChars = 255;
        private const int MaxHostLabelChars = 63;

        private static readonly char[] ForbiddenSegmentChars = { ':', '*', '?', '"', '<', '>', '|', '/', '\\', '\uFFFD' };

        // A host name of dot-separated labels (1 to 63 ASCII letters, digits, '-' or '_'; no empty label), or a plain
        // dotted-quad IPv4 address. A name that the IP parser would read as an address (2130706433, 0x7f000001, 127.1,
        // 010.0.0.1) must be written exactly as that dotted quad, so the RemoteIP entity matches the evidence text.
        internal static bool IsHostName(string host)
        {
            if (string.IsNullOrEmpty(host) || host.Length > MaxHostChars) return false;
            string[] labels = host.Split('.');
            foreach (string label in labels)
            {
                if (label.Length == 0 || label.Length > MaxHostLabelChars) return false;
                for (int i = 0; i < label.Length; i++)
                {
                    char c = label[i];
                    if (!(IsAsciiLetter(c) || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
                }
            }
            System.Net.IPAddress address;
            if (System.Net.IPAddress.TryParse(host, out address))
                return address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                    string.Equals(address.ToString(), host, StringComparison.Ordinal);
            // All-numeric names that are no valid address (1.2.3.256) are refused too: they are neither name nor address.
            foreach (string label in labels)
                for (int i = 0; i < label.Length; i++)
                    if (label[i] < '0' || label[i] > '9') return true;
            return false;
        }

        // A file or folder name: not empty, "." or "..", not ending in a space or dot, at most 255 characters, no
        // reserved character (: * ? " < > |), separator, control or unsafe character, or U+FFFD, and no DOS device name.
        internal static bool IsStrictSegment(string segment)
        {
            if (string.IsNullOrEmpty(segment) || segment.Length > MaxSegmentChars) return false;
            if (segment == "." || segment == "..") return false;
            char last = segment[segment.Length - 1];
            if (last == ' ' || last == '.') return false;
            if (segment.IndexOfAny(ForbiddenSegmentChars) >= 0) return false;
            if (IsReservedDeviceName(segment)) return false;
            return !HasControlOrUnsafe(segment);
        }

        // CON, PRN, AUX, NUL, COM0-9 and LPT0-9 (also with the superscript digits 1, 2 and 3) open a device, with or
        // without an extension (NUL.txt, "nul .log"); CONIN$ and CONOUT$ open the console in CreateFile and are refused
        // the same way.
        internal static bool IsReservedDeviceName(string segment)
        {
            int dot = segment.IndexOf('.');
            string stem = (dot < 0 ? segment : segment.Substring(0, dot)).TrimEnd(' ').ToUpperInvariant();
            if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || stem == "CONIN$" || stem == "CONOUT$") return true;
            return stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal)) &&
                ((stem[3] >= '0' && stem[3] <= '9') || stem[3] == '\u00B9' || stem[3] == '\u00B2' || stem[3] == '\u00B3');
        }

        internal static bool HasControlOrUnsafe(string text)
        {
            for (int i = 0; i < text.Length; i++)
                if (char.IsControl(text[i])) return true;
            return ShellItemHelpers.ContainsUnsafeChar(text);
        }

        internal static bool IsAsciiLetter(char c)
        {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        }
    }
}
