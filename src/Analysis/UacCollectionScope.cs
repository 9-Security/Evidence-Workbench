using System;
using System.IO;

namespace IR_Collect.Analysis
{
    internal static class UacCollectionScope
    {
        public static string ForRelativePath(string relativePath)
        {
            string[] segments = Normalize(relativePath).ToLowerInvariant()
                .Split(new char[] { '/' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < segments.Length; i++)
            {
                if (IsRootMarkerSegment(segments[i]))
                    return string.Join("/", segments, 0, i);
            }
            return "\u0000no-scope";
        }

        public static string ForFile(string root, string file)
        {
            return ForRelativePath(RelativePath(root, file));
        }

        private static bool IsRootMarkerSegment(string segment)
        {
            return string.Equals(segment, "root", StringComparison.Ordinal) ||
                string.Equals(segment, "[root]", StringComparison.Ordinal);
        }

        private static string Normalize(string relativePath)
        {
            return (relativePath ?? "").Replace('\\', '/').Trim('/');
        }

        private static string RelativePath(string root, string file)
        {
            try
            {
                string rootFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, '/', '\\') + Path.DirectorySeparatorChar;
                string full = Path.GetFullPath(file);
                return (full.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase)
                    ? full.Substring(rootFull.Length)
                    : Path.GetFileName(full)).Replace('\\', '/');
            }
            catch { return Path.GetFileName(file) ?? ""; }
        }
    }
}