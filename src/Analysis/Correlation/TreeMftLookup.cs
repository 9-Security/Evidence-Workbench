using System;
using System.Collections.Generic;
using System.Linq;
using MftEntry = IR_Collect.MFT.MftParser.MftEntry;

namespace IR_Collect.Analysis.Correlation
{
    internal sealed class TreeMftIndex
    {
        private readonly Dictionary<string, MftEntry> index;

        internal TreeMftIndex(Dictionary<string, MftEntry> index)
        {
            this.index = index;
        }

        internal MftEntry FindUnique(string path)
        {
            MftEntry match;
            index.TryGetValue(TreeMftLookup.Normalize(path), out match);
            return match;
        }

        internal bool TryFind(string path, out MftEntry match)
        {
            return index.TryGetValue(TreeMftLookup.Normalize(path), out match);
        }
    }

    internal static class TreeMftLookup
    {
        internal static string Normalize(string path)
        {
            string normalized = (path ?? "").Replace('/', '\\');
            if (normalized.StartsWith(@"\\?\", StringComparison.Ordinal)) normalized = normalized.Substring(4);
            if (normalized.Length >= 2 && char.IsLetter(normalized[0]) && normalized[1] == ':') normalized = normalized.Substring(2);
            return normalized.TrimStart('\\');
        }

        internal static TreeMftIndex CreateIndex(CaseData data)
        {
            var entries = data != null && data.MftEntries != null
                ? data.MftEntries
                : Enumerable.Empty<MftEntry>();
            var index = entries.Where(entry => entry.InUse && !string.IsNullOrEmpty(entry.FullPath))
                .GroupBy(entry => Normalize(entry.FullPath), StringComparer.OrdinalIgnoreCase)
                .ToDictionary(group => group.Key, group => group.Count() == 1 ? group.First() : null, StringComparer.OrdinalIgnoreCase);
            return new TreeMftIndex(index);
        }

        internal static Func<string, MftEntry> CreatePathLookup(CaseData data)
        {
            return CreateIndex(data).FindUnique;
        }
    }
}
