using System;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Analysis
{
    /// <summary>
    /// Final check for a Path taken from a shortcut's shell item list. Every candidate must pass it, whichever rule produced
    /// it; the route-specific checks in <see cref="TreeLnkIdList"/> still run first. Strings here come from evidence.
    /// </summary>
    internal static class TreeLnkIdListValidator
    {
        internal enum Route
        {
            FileSystem,
            Uri,
            ServerRoot,
            Display
        }

        internal const int MaxSegmentChars = 255;
        private const int MaxHostChars = 255;
        private const int MaxHostLabelChars = 63;
        private const int MaxSchemeChars = 32;

        internal static bool IsValid(string candidate, Route route)
        {
            if (string.IsNullOrEmpty(candidate) || candidate.Length > TreeLnkIdList.MaxPathChars) return false;
            switch (route)
            {
                case Route.FileSystem:
                    return IsDrivePath(candidate) || IsUncPath(candidate, false);
                case Route.ServerRoot:
                    return IsUncPath(candidate, true) && candidate.IndexOf('\\', 2) < 0;
                case Route.Uri:
                    return IsUri(candidate);
                default:
                    return IsDisplayPath(candidate);
            }
        }

        // "X:\" followed by strict segments.
        internal static bool IsDrivePath(string path)
        {
            if (path.Length < 3 || !IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\') return false;
            if (path.Length == 3) return true;
            string[] parts = path.Substring(3).Split('\\');
            for (int i = 0; i < parts.Length; i++)
                if (!IsStrictSegment(parts[i])) return false;
            return true;
        }

        // "\\server\share[\...]", or "\\server" when allowed. The server is a host name or IPv4 address, so device and
        // long-path prefixes ("\\?\", "\\.\", "\\?\UNC\") never pass.
        internal static bool IsUncPath(string path, bool allowServerOnly)
        {
            if (path.Length < 3 || path[0] != '\\' || path[1] != '\\') return false;
            string[] parts = path.Substring(2).Split('\\');
            if (!IsHostName(parts[0])) return false;
            if (parts.Length == 1) return allowServerOnly;
            for (int i = 1; i < parts.Length; i++)
                if (!IsStrictSegment(parts[i])) return false;
            return true;
        }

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

        // CON, PRN, AUX, NUL, COM0-9 and LPT0-9 (also with the superscript digits 1, 2 and 3) open a device, with or without an extension (NUL.txt, "nul .log").
        private static bool IsReservedDeviceName(string segment)
        {
            int dot = segment.IndexOf('.');
            string stem = (dot < 0 ? segment : segment.Substring(0, dot)).TrimEnd(' ').ToUpperInvariant();
            if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL") return true;
            return stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal)) &&
                ((stem[3] >= '0' && stem[3] <= '9') || stem[3] == '\u00B9' || stem[3] == '\u00B2' || stem[3] == '\u00B3');
        }

        // A file or folder name: not empty, "." or "..", not ending in a space or dot, at most 255 characters, no
        // reserved character (: * ? " < > |), separator, control or unsafe character, or U+FFFD, and no DOS device name.
        internal static bool IsStrictSegment(string segment)
        {
            if (string.IsNullOrEmpty(segment) || segment.Length > MaxSegmentChars) return false;
            if (segment == "." || segment == "..") return false;
            char last = segment[segment.Length - 1];
            if (last == ' ' || last == '.') return false;
            if (segment.IndexOfAny(new[] { ':', '*', '?', '"', '<', '>', '|', '/', '\\', '\uFFFD' }) >= 0) return false;
            if (IsReservedDeviceName(segment)) return false;
            return !HasControlOrUnsafe(segment);
        }

        // scheme ":" rest, the scheme [A-Za-z][A-Za-z0-9+.-]* of 2 to 32 characters (so "C:" is no URI); no control or
        // unsafe character, U+FFFD, space or backslash anywhere.
        internal static bool IsUri(string uri)
        {
            int colon = uri.IndexOf(':');
            if (colon < 2 || colon > MaxSchemeChars || !IsAsciiLetter(uri[0])) return false;
            for (int i = 1; i < colon; i++)
            {
                char c = uri[i];
                if (!(IsAsciiLetter(c) || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.')) return false;
            }
            if (uri.IndexOfAny(new[] { ' ', '\\', '\uFFFD' }) >= 0) return false;
            return !HasControlOrUnsafe(uri);
        }

        // A shell path such as "Control Panel\Windows Update", "The Internet" or an app ID: segments that are not empty,
        // "." or "..", and hold no '/', ':' (a drive root "X:" excepted), control or unsafe character, or U+FFFD.
        // A shell path that starts like a drive path must also be a valid drive path.
        internal static bool IsDisplayPath(string path)
        {
            if (path.Length >= 2 && IsAsciiLetter(path[0]) && path[1] == ':' && !IsDrivePath(path)) return false;
            string[] parts = path.Split('\\');
            for (int i = 0; i < parts.Length; i++)
            {
                string part = parts[i];
                if (part.Length == 2 && IsAsciiLetter(part[0]) && part[1] == ':') continue;
                if (part.Length == 0 || part == "." || part == ".." || part.IndexOfAny(new[] { '/', ':', '\uFFFD' }) >= 0 ||
                    HasControlOrUnsafe(part)) return false;
            }
            return true;
        }

        private static bool HasControlOrUnsafe(string text)
        {
            for (int i = 0; i < text.Length; i++)
                if (char.IsControl(text[i])) return true;
            return ShellItemHelpers.ContainsUnsafeChar(text);
        }

        private static bool IsAsciiLetter(char c)
        {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        }
    }
}
