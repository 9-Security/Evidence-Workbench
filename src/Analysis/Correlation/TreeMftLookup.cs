using System;
using System.Linq;
using MftEntry = IR_Collect.MFT.MftParser.MftEntry;

namespace IR_Collect.Analysis.Correlation
{
    internal static class TreeMftLookup
    {
        private static string Normalize(string path)
        {
            string normalized = (path ?? "").Replace('/', '\\');
            if (normalized.StartsWith(@"\\?\", StringComparison.Ordinal)) normalized = normalized.Substring(4);
            if (normalized.Length >= 2 && char.IsLetter(normalized[0]) && normalized[1] == ':') normalized = normalized.Substring(2);
            return normalized.TrimStart('\\');
        }

        internal static Func<string,MftEntry> CreatePathLookup(CaseData data)
        {
            var index = data.MftEntries.Where(entry => entry.InUse && !string.IsNullOrEmpty(entry.FullPath))
                .GroupBy(entry => Normalize(entry.FullPath), StringComparer.OrdinalIgnoreCase)
                .ToDictionary(group => group.Key, group => group.Count() == 1 ? group.First() : null, StringComparer.OrdinalIgnoreCase);
            return path => {
                MftEntry match;
                index.TryGetValue(Normalize(path), out match);
                return match;
            };
        }
    }
}
