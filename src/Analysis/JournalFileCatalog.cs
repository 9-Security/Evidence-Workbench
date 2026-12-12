using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;

namespace IR_Collect.Analysis
{
    internal static class JournalFileCatalog
    {
        internal sealed class JournalFileInfo
        {
            public string FullPath = "";
            public string SourcePath = "";
        }

        public static void SortNewestFirst(List<JournalFileInfo> files)
        {
            if (files == null)
                return;
            files.Sort(Compare);
        }

        private static int Compare(JournalFileInfo a, JournalFileInfo b)
        {
            int tierA = GetSortTier(a != null ? a.FullPath : "");
            int tierB = GetSortTier(b != null ? b.FullPath : "");
            if (tierA != tierB)
                return tierA.CompareTo(tierB);
            if (tierA == 0)
            {
                int priA = GetActiveFilePriority(a != null ? a.FullPath : "");
                int priB = GetActiveFilePriority(b != null ? b.FullPath : "");
                if (priA != priB)
                    return priA.CompareTo(priB);
            }
            if (tierA == 1)
            {
                ulong rtA = GetArchivedNameRealtime(a.FullPath);
                ulong rtB = GetArchivedNameRealtime(b.FullPath);
                int cmp = rtB.CompareTo(rtA);
                if (cmp != 0)
                    return cmp;
            }
            return string.Compare(a != null ? a.SourcePath : "", b != null ? b.SourcePath : "", StringComparison.OrdinalIgnoreCase);
        }

        private static int GetActiveFilePriority(string path)
        {
            string name = Path.GetFileName((path ?? "").Replace('/', Path.DirectorySeparatorChar)) ?? "";
            if (string.Equals(name, "system.journal", StringComparison.OrdinalIgnoreCase))
                return 0;
            if (name.StartsWith("user-", StringComparison.OrdinalIgnoreCase) &&
                (name.EndsWith(".journal", StringComparison.OrdinalIgnoreCase) ||
                name.EndsWith(".journal~", StringComparison.OrdinalIgnoreCase)))
                return 1;
            return 2;
        }

        private static int GetSortTier(string path)
        {
            string name = Path.GetFileName((path ?? "").Replace('/', Path.DirectorySeparatorChar)) ?? "";
            if (string.Equals(name, "system.journal", StringComparison.OrdinalIgnoreCase))
                return 0;
            if (name.StartsWith("user-", StringComparison.OrdinalIgnoreCase) &&
                name.EndsWith(".journal", StringComparison.OrdinalIgnoreCase) &&
                name.IndexOf('@') < 0)
                return 0;
            return 1;
        }

        internal static string Family(string path)
        {
            string name = Path.GetFileName(path);
            int end = name.IndexOf('@');
            if (end < 0) end = name.IndexOf(".journal", StringComparison.OrdinalIgnoreCase);
            return Path.Combine(Path.GetDirectoryName(path) ?? "", end < 0 ? name : name.Substring(0, end));
        }

        internal static bool CanOrder(string path)
        {
            return GetSortTier(path) == 0 || GetArchivedNameRealtime(path) != 0;
        }

        internal static ulong GetArchivedNameRealtime(string path)
        {
            string name = Path.GetFileName((path ?? "").Replace('/', Path.DirectorySeparatorChar)) ?? "";
            int at = name.IndexOf('@');
            if (at < 0)
                return 0;
            int dash = name.LastIndexOf('-');
            if (dash <= at || dash >= name.Length - 1)
                return 0;
            string hex = name.EndsWith(".journal~", StringComparison.OrdinalIgnoreCase)
                ? name.Substring(at + 1, name.IndexOf('-', at) - at - 1) : name.Substring(dash + 1);
            int dot = hex.IndexOf('.');
            if (dot >= 0)
                hex = hex.Substring(0, dot);
            if (hex.EndsWith("~", StringComparison.Ordinal))
                hex = hex.Substring(0, hex.Length - 1);
            ulong value;
            if (ulong.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value))
                return value;
            return 0;
        }
    }
}