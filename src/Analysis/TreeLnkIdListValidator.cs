using System;
using IR_Collect.Utils;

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

        internal const int MaxSegmentChars = PathNameRules.MaxSegmentChars;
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

        // Server names follow the shared rules (ShellBags uses the same ones): host name labels or a canonical IPv4
        // dotted quad.
        internal static bool IsHostName(string host)
        {
            return PathNameRules.IsHostName(host);
        }

        // A file or folder name under the shared strict rules (see PathNameRules.IsStrictSegment).
        internal static bool IsStrictSegment(string segment)
        {
            return PathNameRules.IsStrictSegment(segment);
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
            return PathNameRules.HasControlOrUnsafe(text);
        }

        private static bool IsAsciiLetter(char c)
        {
            return PathNameRules.IsAsciiLetter(c);
        }
    }
}
