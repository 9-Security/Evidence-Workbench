using System;
using System.Collections.Generic;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        private enum SideLoadMatchKind
        {
            None = 0,
            Path = 1,
            Name = 2
        }

        private sealed class StrongPrefetchSideLoadEntry
        {
            internal Fact Fact;
            internal HashSet<string> ExeNames;
            internal HashSet<string> FullDrivePaths;
        }

        private static List<StrongPrefetchSideLoadEntry> BuildStrongPrefetchSideLoadEntries(List<Fact> facts)
        {
            var entries = new List<StrongPrefetchSideLoadEntry>();
            for (int i = 0; i < facts.Count; i++)
            {
                Fact fact = facts[i];
                if (!IsStrongPrefetchSideLoadFact(fact))
                    continue;

                var exeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var fullDrivePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (string pathValue in GetEntityValues(fact, "Path"))
                {
                    string fullPath;
                    string fileName;
                    if (TryNormalizeFullDrivePath(pathValue, out fullPath, out fileName))
                        fullDrivePaths.Add(fullPath);
                    string name = ExtractExeFileName(pathValue);
                    if (name.Length > 0)
                        exeNames.Add(name);
                }

                foreach (string fileNameValue in GetEntityValues(fact, "FileName"))
                {
                    string fullPath;
                    string fileName;
                    if (TryNormalizeFullDrivePath(fileNameValue, out fullPath, out fileName))
                        fullDrivePaths.Add(fullPath);
                    string name = ExtractExeFileName(fileNameValue);
                    if (name.Length > 0)
                        exeNames.Add(name);
                }

                // If a ReferencedFile entry carries a full drive-letter path matching the executable name,
                // retain it for full-path comparison. NT volume paths (\VOLUME{...}\ and \DEVICE\HARDDISKVOLUME<n>\)
                // have no volume-to-drive mapping and are not full drive paths.
                if (fullDrivePaths.Count == 0 && exeNames.Count > 0)
                {
                    foreach (string refFile in GetEntityValues(fact, "ReferencedFile"))
                    {
                        string fullPath;
                        string refFileName;
                        if (TryNormalizeFullDrivePath(refFile, out fullPath, out refFileName) &&
                            exeNames.Contains(refFileName))
                        {
                            fullDrivePaths.Add(fullPath);
                        }
                    }
                }

                if (exeNames.Count == 0 && fullDrivePaths.Count == 0)
                    continue;

                entries.Add(new StrongPrefetchSideLoadEntry
                {
                    Fact = fact,
                    ExeNames = exeNames,
                    FullDrivePaths = fullDrivePaths
                });
            }
            return entries;
        }

        private static SideLoadMatchKind MatchStrongPrefetchSideLoad(
            string procPath,
            string procName,
            List<StrongPrefetchSideLoadEntry> entries,
            out List<Fact> matchedFacts)
        {
            matchedFacts = null;
            if (entries == null || entries.Count == 0)
                return SideLoadMatchKind.None;

            string procFullPath;
            string procPathFileName;
            bool procHasFullPath = TryNormalizeFullDrivePath(procPath, out procFullPath, out procPathFileName);
            string procExeName = procHasFullPath ? procPathFileName : ExtractExeFileName(procPath);
            if (procExeName.Length == 0)
                procExeName = NormalizeProcessNameFallback(procName);
            if (!procHasFullPath && procExeName.Length == 0)
                return SideLoadMatchKind.None;

            var pathMatches = new List<Fact>();
            var nameMatches = new List<Fact>();

            for (int i = 0; i < entries.Count; i++)
            {
                StrongPrefetchSideLoadEntry entry = entries[i];
                bool pfHasFullPath = entry.FullDrivePaths != null && entry.FullDrivePaths.Count > 0;
                if (procHasFullPath && pfHasFullPath)
                {
                    if (entry.FullDrivePaths.Contains(procFullPath))
                        pathMatches.Add(entry.Fact);
                }
                else if (procExeName.Length > 0 && entry.ExeNames.Contains(procExeName))
                {
                    nameMatches.Add(entry.Fact);
                }
            }

            if (pathMatches.Count > 0)
            {
                pathMatches.Sort(CompareSupportingPrefetchFacts);
                matchedFacts = pathMatches;
                return SideLoadMatchKind.Path;
            }
            if (nameMatches.Count > 0)
            {
                nameMatches.Sort(CompareSupportingPrefetchFacts);
                matchedFacts = nameMatches;
                return SideLoadMatchKind.Name;
            }
            return SideLoadMatchKind.None;
        }

        private static int CompareSupportingPrefetchFacts(Fact a, Fact b)
        {
            DateTime ta = a != null && FactTimeMetadata.HasUsableTime(a.Time) ? FactStore.ToComparableUtc(a.Time) : DateTime.MinValue;
            DateTime tb = b != null && FactTimeMetadata.HasUsableTime(b.Time) ? FactStore.ToComparableUtc(b.Time) : DateTime.MinValue;
            int timeCmp = tb.CompareTo(ta);
            if (timeCmp != 0)
                return timeCmp;
            string idA = a != null ? (a.Id ?? "") : "";
            string idB = b != null ? (b.Id ?? "") : "";
            return string.CompareOrdinal(idA, idB);
        }

        // Only drive-letter paths (X:\...) after trimming quotes, normalizing '/' to '\', and stripping an optional \\?\ prefix qualify as full paths.
        // NT volume paths (\VOLUME{...}\, \DEVICE\HARDDISKVOLUME<n>\), UNC paths (including \\?\UNC\...), root-relative paths, and paths escaping above the drive root return false.
        private static bool TryNormalizeFullDrivePath(string rawPath, out string normalizedPath, out string fileName)
        {
            normalizedPath = "";
            fileName = "";
            if (string.IsNullOrWhiteSpace(rawPath))
                return false;

            const string extPrefix = "\\\\?\\";
            string text = rawPath.Trim().Trim('"').Trim().Replace('/', '\\');
            if (text.StartsWith(extPrefix, StringComparison.Ordinal))
                text = text.Substring(extPrefix.Length);

            if (text.Length < 4 || text.EndsWith("\\", StringComparison.Ordinal))
                return false;

            char drive = text[0];
            if (!((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')) ||
                text[1] != ':' || text[2] != '\\')
            {
                return false;
            }

            string[] rawParts = text.Substring(3).Split('\\');
            if (rawParts.Length == 0)
                return false;
            string lastRaw = rawParts[rawParts.Length - 1];
            if (lastRaw == "." || lastRaw == "..")
                return false;

            var parts = new List<string>();
            for (int i = 0; i < rawParts.Length; i++)
            {
                string part = rawParts[i];
                if (part.Length == 0 || part == ".")
                    continue;
                if (part == "..")
                {
                    if (parts.Count == 0)
                        return false;
                    parts.RemoveAt(parts.Count - 1);
                    continue;
                }
                parts.Add(part);
            }

            if (parts.Count == 0)
                return false;

            fileName = parts[parts.Count - 1];
            normalizedPath = char.ToUpperInvariant(drive).ToString() + ":\\" + string.Join("\\", parts.ToArray());
            return true;
        }

        private static string NormalizeProcessNameFallback(string procName)
        {
            string name = ExtractExeFileName(procName);
            if (name.Length == 0)
                return "";
            if (name.IndexOf('.') < 0)
                return name + ".exe";
            return name;
        }

        private static string ExtractExeFileName(string pathOrName)
        {
            string text = (pathOrName ?? "").Trim().Trim('"').Replace('/', '\\');
            if (text.Length == 0)
                return "";
            string name = text.Substring(text.LastIndexOf('\\') + 1).Trim();
            if (name == "." || name == "..")
                return "";
            return name;
        }
    }
}
