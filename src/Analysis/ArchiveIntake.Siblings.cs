using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using IR_Collect.Utils;

namespace IR_Collect.Analysis
{
    public static partial class ArchiveIntake
    {
        private static readonly Dictionary<string, string> ConfigHiveCanonicalNames =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { "SYSTEM", "SYSTEM" },
                { "SOFTWARE", "SOFTWARE" },
                { "SAM", "SAM" },
                { "SECURITY", "SECURITY" },
                { "DEFAULT", "DEFAULT" }
            };

        private static readonly Dictionary<string, string> AnyFolderHiveCanonicalNames =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { "NTUSER.DAT", "NTUSER.DAT" },
                { "UsrClass.dat", "UsrClass.dat" },
                { "Amcache.hve", "Amcache.hve" }
            };

        private static readonly string[] CompanionHiveLogSuffixes = { ".LOG1", ".LOG2", ".LOG" };

        /// <summary>
        /// Returns the canonical companion group key input
        /// (&lt;folder upper-cased with ToUpperInvariant after ./empty-segment normalization&gt; + "/" + &lt;canonical name&gt;)
        /// for Windows registry hive/log sets and SRUM sets, or null for every other path:
        /// - Any path containing a <c>[root]</c> component (UAC) returns null.
        /// - <c>SYSTEM</c>, <c>SOFTWARE</c>, <c>SAM</c>, <c>SECURITY</c>, <c>DEFAULT</c> and their
        ///   <c>.LOG</c>/<c>.LOG1</c>/<c>.LOG2</c> logs require parent folder <c>config</c> or <c>RegBack</c>.
        /// - <c>NTUSER.DAT</c>, <c>UsrClass.dat</c>, <c>Amcache.hve</c> and their logs match in any folder
        ///   outside <c>[root]</c>.
        /// - SRUM sets (<c>SRUDB.dat</c> and sidecars) require parent folder <c>sru</c>.
        /// </summary>
        internal static string CompanionBase(string originalPath)
        {
            if (string.IsNullOrEmpty(originalPath)) return null;
            if (originalPath.StartsWith("/", StringComparison.Ordinal) ||
                originalPath.StartsWith("\\", StringComparison.Ordinal) ||
                originalPath.EndsWith("/", StringComparison.Ordinal) ||
                (originalPath.Length >= 2 && char.IsLetter(originalPath[0]) && originalPath[1] == ':'))
                return null;

            string[] rawParts = originalPath.Split('/');
            if (rawParts.Length == 0) return null;
            string lastRaw = rawParts[rawParts.Length - 1];
            if (string.IsNullOrEmpty(lastRaw) || lastRaw == "." || lastRaw == "..") return null;

            var clean = new List<string>(rawParts.Length);
            for (int i = 0; i < rawParts.Length; i++)
            {
                string part = rawParts[i];
                if (part.Length == 0 || part == ".") continue;
                if (part == "..") return null;
                if (string.Equals(part, "[root]", StringComparison.OrdinalIgnoreCase)) return null;
                clean.Add(part);
            }
            if (clean.Count == 0) return null;

            string fileName = clean[clean.Count - 1];
            string parentFolder = clean.Count >= 2 ? clean[clean.Count - 2] : null;
            string canonicalBaseName = ResolveCompanionCanonicalName(fileName, parentFolder);
            if (canonicalBaseName == null) return null;

            if (clean.Count == 1) return canonicalBaseName;

            var upperFolder = new string[clean.Count - 1];
            for (int i = 0; i < clean.Count - 1; i++)
                upperFolder[i] = clean[i].ToUpperInvariant();
            return string.Join("/", upperFolder) + "/" + canonicalBaseName;
        }

        private static string ResolveCompanionCanonicalName(string fileName, string parentFolder)
        {
            if (string.IsNullOrEmpty(fileName)) return null;

            string canonical;
            if (TryGetCanonicalHiveName(fileName, parentFolder, out canonical))
                return canonical;

            for (int i = 0; i < CompanionHiveLogSuffixes.Length; i++)
            {
                string suffix = CompanionHiveLogSuffixes[i];
                if (fileName.Length > suffix.Length &&
                    fileName.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    string stem = fileName.Substring(0, fileName.Length - suffix.Length);
                    if (TryGetCanonicalHiveName(stem, parentFolder, out canonical))
                        return canonical;
                    break;
                }
            }

            if (string.Equals(parentFolder, "sru", StringComparison.OrdinalIgnoreCase) &&
                TreeSrumRecovery.ClassifySruFile(fileName) != TreeSrumRecovery.SruFileKind.None)
                return "SRUDB.dat";

            return null;
        }

        private static bool TryGetCanonicalHiveName(string hiveName, string parentFolder, out string canonical)
        {
            if (AnyFolderHiveCanonicalNames.TryGetValue(hiveName, out canonical))
                return true;

            if ((string.Equals(parentFolder, "config", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(parentFolder, "RegBack", StringComparison.OrdinalIgnoreCase)) &&
                ConfigHiveCanonicalNames.TryGetValue(hiveName, out canonical))
                return true;

            canonical = null;
            return false;
        }

        private static string LastDiskComponent(string diskPath)
        {
            if (string.IsNullOrEmpty(diskPath)) return "";
            int slash = diskPath.LastIndexOf('/');
            return slash >= 0 ? diskPath.Substring(slash + 1) : diskPath;
        }

        /// <summary>
        /// Validates a __longpath__/&lt;folderKey&gt;/&lt;extractedFileName&gt; index row against
        /// <paramref name="originalPath"/>. Whenever the row targets a companion path, the extracted
        /// disk file name must equal <c>SanitizeWindowsComponent(last component of DiskPath(original))</c>
        /// whichever key matched (companion key or legacy per-file key).
        /// </summary>
        internal static bool MatchesRelocationIndexRow(string folderKey, string extractedFileName, string originalPath)
        {
            return MatchesRelocationIndexRow(folderKey, extractedFileName, originalPath, false);
        }

        internal static bool MatchesRelocationIndexRow(
            string folderKey,
            string extractedFileName,
            string originalPath,
            bool inWrapper)
        {
            if (string.IsNullOrEmpty(folderKey) ||
                string.IsNullOrEmpty(extractedFileName) ||
                string.IsNullOrEmpty(originalPath))
                return false;

            string companionBase = CompanionBase(originalPath);
            bool keyMatches = (companionBase != null &&
                string.Equals(folderKey, RelocationKey(companionBase), StringComparison.Ordinal)) ||
                string.Equals(folderKey, RelocationKey(originalPath), StringComparison.Ordinal);
            if (!keyMatches)
                return false;

            string diskPath = DiskPath(originalPath);
            string effectivePath = inWrapper ? diskPath.Substring(diskPath.IndexOf('/') + 1) : diskPath;
            if (companionBase != null ||
                CompanionBase(diskPath) != null ||
                (inWrapper && CompanionBase(effectivePath) != null))
            {
                string lastDisk = LastDiskComponent(diskPath);
                if (string.IsNullOrEmpty(lastDisk) ||
                    !string.Equals(extractedFileName, SanitizeWindowsComponent(lastDisk), StringComparison.Ordinal))
                    return false;
            }

            return true;
        }

        /// <summary>
        /// Shared single-wrapper predicate used by <see cref="CaseManager.FindEvidenceRoot"/> and
        /// <see cref="ReserveWrapperLongPathIfUnwrappable"/>: returns true when <paramref name="root"/>
        /// has exactly one top-level folder (ignoring <see cref="LongPathFolder"/>), no other
        /// top-level files (ignoring the entry index when <paramref name="ignoreEntryIndex"/> is true),
        /// and that folder is not named <c>[root]</c>.
        /// </summary>
        internal static bool TryGetUnwrappableWrapperFolder(
            string root,
            bool ignoreEntryIndex,
            out string wrapperDir,
            out string[] nonRelocatedFolders)
        {
            wrapperDir = null;
            string index = Path.Combine(root, ArtifactNames.UacArchiveEntriesCsv);
            nonRelocatedFolders = Directory.GetDirectories(root)
                .Where(d => !string.Equals(Path.GetFileName(d), LongPathFolder, StringComparison.Ordinal))
                .ToArray();
            bool otherFiles = Directory.GetFiles(root)
                .Any(f => !ignoreEntryIndex || !string.Equals(f, index, StringComparison.OrdinalIgnoreCase));
            bool isWrapped = nonRelocatedFolders.Length == 1 &&
                !otherFiles &&
                !string.Equals(Path.GetFileName(nonRelocatedFolders[0]), "[root]", StringComparison.Ordinal);
            if (isWrapped)
                wrapperDir = nonRelocatedFolders[0];
            return isWrapped;
        }

        /// <summary>
        /// Runs after extraction and before regroup/index write: if <paramref name="staging"/> would
        /// be unwrapped by <see cref="CaseManager.FindEvidenceRoot"/> and that lone top folder has a
        /// child named <c>__longpath__</c> (case-insensitive), renames that child to
        /// <c>%005F__longpath__</c> after rechecking reparse state on both ends and rewrites affected
        /// index entries. Any failure aborts extraction so archive content cannot occupy the
        /// relocation namespace after unwrap.
        /// </summary>
        private static void ReserveWrapperLongPathIfUnwrappable(
            string staging,
            ArchiveExtractionResult result,
            CancellationToken cancellationToken)
        {
            if (string.IsNullOrEmpty(staging) || result == null || result.Entries == null)
                return;

            cancellationToken.ThrowIfCancellationRequested();
            string stagingFull = Path.GetFullPath(staging).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string stagingPrefix = stagingFull + Path.DirectorySeparatorChar;
            if (!IsSafeDirectory(stagingFull))
                throw new IOException("Refused to inspect unsafe archive staging directory.");

            string wrapperDir;
            string[] ignoredFolders;
            if (!TryGetUnwrappableWrapperFolder(stagingFull, true, out wrapperDir, out ignoredFolders))
                return;

            string wrapperFull = Path.GetFullPath(wrapperDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (!wrapperFull.StartsWith(stagingPrefix, StringComparison.OrdinalIgnoreCase) ||
                !IsSafeDirectory(wrapperFull))
                throw new IOException("Refused to inspect unsafe wrapper directory in archive staging.");

            string wrapperName = Path.GetFileName(wrapperFull);
            if (string.IsNullOrEmpty(wrapperName))
                throw new IOException("Wrapper directory name could not be determined.");

            string matchedChild = null;
            string[] children = Directory.GetFileSystemEntries(wrapperFull);
            for (int i = 0; i < children.Length; i++)
            {
                if (string.Equals(Path.GetFileName(children[i]), LongPathFolder, StringComparison.OrdinalIgnoreCase))
                {
                    matchedChild = children[i];
                    break;
                }
            }
            if (matchedChild == null)
                return;
            if (!WrapperWouldBeUnwrapped(stagingFull, wrapperFull, wrapperName, result))
                return;

            cancellationToken.ThrowIfCancellationRequested();
            string reservedName = "%005F" + LongPathFolder;
            string sourceFull = Path.GetFullPath(matchedChild);
            string targetCombined = Path.Combine(wrapperFull, reservedName);
            string targetFull = Path.GetFullPath(targetCombined);
            string wrapperPrefix = wrapperFull + Path.DirectorySeparatorChar;
            if (!sourceFull.StartsWith(wrapperPrefix, StringComparison.OrdinalIgnoreCase) ||
                !targetFull.StartsWith(wrapperPrefix, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Wrapper relocation reservation escaped the wrapper directory.");

            // Recheck reparse state of staging, wrapper, source, and destination just before moving.
            if (!IsSafeDirectory(stagingFull) || !IsSafeDirectory(wrapperFull))
                throw new IOException("Refused to rename wrapper __longpath__: unsafe staging or wrapper directory.");
            if (PathExistsOrReparse(targetFull))
                throw new IOException("Refused to rename wrapper __longpath__: reserved target already exists or cannot be verified.");

            FileAttributes sourceAttrs = File.GetAttributes(sourceFull);
            if ((sourceAttrs & FileAttributes.ReparsePoint) != 0 || (sourceAttrs & FileAttributes.Device) != 0)
                throw new IOException("Refused to rename wrapper __longpath__: source is a reparse point or device.");

            if ((sourceAttrs & FileAttributes.Directory) != 0)
            {
                if (targetCombined.Length > 247)
                    throw new PathTooLongException("Reserved wrapper __longpath__ directory path exceeds Windows limit.");
                Directory.Move(sourceFull, targetFull);
            }
            else
            {
                if (targetCombined.Length > MaxWindowsPath)
                    throw new PathTooLongException("Reserved wrapper __longpath__ file path exceeds Windows limit.");
                File.Move(sourceFull, targetFull);
            }

            for (int i = 0; i < result.Entries.Count; i++)
            {
                ArchiveEntryRecord entry = result.Entries[i];
                if (entry == null) continue;
                string rewritten;
                if (TryRewriteWrapperReservedPath(entry.ExtractedPath, wrapperName, reservedName, out rewritten))
                {
                    entry.ExtractedPath = rewritten;
                    if (string.Equals(entry.Status, "extracted", StringComparison.Ordinal) ||
                        string.Equals(entry.Status, "indexed", StringComparison.Ordinal))
                        entry.Status = "renamed-for-windows";
                }
            }
        }

        // FindEvidenceRoot unwraps a wrapper only if there are no relocated files at the staging root, or if
        // TryMoveIntoWrapper succeeds. These are TryMoveIntoWrapper's checks that need no change on disk (keep
        // them in step with it); the wrapper's own __longpath__ child is left out because the rename clears it.
        // When the wrapper stays wrapped, its __longpath__ child is never at the evidence root and keeps its name.
        private static bool WrapperWouldBeUnwrapped(string stagingFull, string wrapperFull, string wrapperName,
            ArchiveExtractionResult result)
        {
            if (!Directory.Exists(Path.Combine(stagingFull, LongPathFolder)))
                return true;
            string wrapperIndex = Path.Combine(wrapperFull, ArtifactNames.UacArchiveEntriesCsv);
            if (wrapperName.Length + 1 > StagingSuffixLength || File.Exists(wrapperIndex) || Directory.Exists(wrapperIndex))
                return false;
            for (int i = 0; i < result.Entries.Count; i++)
            {
                ArchiveEntryRecord entry = result.Entries[i];
                if (entry == null || entry.ExtractedPath == null ||
                    !entry.ExtractedPath.StartsWith(LongPathFolder + "/", StringComparison.Ordinal))
                    continue;
                if (!DiskPath(entry.OriginalPath ?? "").StartsWith(wrapperName + "/", StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            return true;
        }

        private static bool TryRewriteWrapperReservedPath(
            string extractedPath,
            string wrapperName,
            string reservedChildName,
            out string rewritten)
        {
            rewritten = null;
            if (string.IsNullOrEmpty(extractedPath)) return false;
            int firstSlash = extractedPath.IndexOf('/');
            if (firstSlash <= 0) return false;
            string firstSeg = extractedPath.Substring(0, firstSlash);
            if (!string.Equals(firstSeg, wrapperName, StringComparison.OrdinalIgnoreCase)) return false;

            int secondStart = firstSlash + 1;
            int secondSlash = extractedPath.IndexOf('/', secondStart);
            string secondSeg = secondSlash < 0
                ? extractedPath.Substring(secondStart)
                : extractedPath.Substring(secondStart, secondSlash - secondStart);
            if (!string.Equals(secondSeg, LongPathFolder, StringComparison.OrdinalIgnoreCase)) return false;

            rewritten = secondSlash < 0
                ? firstSeg + "/" + reservedChildName
                : firstSeg + "/" + reservedChildName + extractedPath.Substring(secondSlash);
            return true;
        }

        /// <summary>
        /// Moves normally-extracted companion files (registry hive/log sets and SRUM sets only)
        /// into the __longpath__/&lt;RelocationKey(base)&gt;/ folder when at least one extracted
        /// member of the same companion group was relocated there, updating each moved entry's
        /// ExtractedPath before the entry index is written.
        /// </summary>
        private static void RegroupRelocatedCompanions(
            string staging,
            ArchiveExtractionResult result,
            CancellationToken cancellationToken)
        {
            if (string.IsNullOrEmpty(staging) || result == null || result.Entries == null || result.Entries.Count == 0)
                return;

            string longPathPrefix = LongPathFolder + "/";
            var relocatedBases = new Dictionary<string, string>(StringComparer.Ordinal);
            for (int i = 0; i < result.Entries.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                ArchiveEntryRecord entry = result.Entries[i];
                if (!IsExtractedFileEntry(entry)) continue;
                if (!entry.ExtractedPath.StartsWith(longPathPrefix, StringComparison.Ordinal)) continue;

                string companionBase = CompanionBase(entry.OriginalPath);
                if (companionBase == null) continue;
                string key = RelocationKey(companionBase);
                if (IsInRelocatedFolder(entry.ExtractedPath, key) && !relocatedBases.ContainsKey(companionBase))
                    relocatedBases[companionBase] = key;
            }

            if (relocatedBases.Count == 0)
                return;

            string stagingFull = Path.GetFullPath(staging).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string stagingPrefix = stagingFull + Path.DirectorySeparatorChar;
            string longPathDir = Path.Combine(stagingFull, LongPathFolder);

            int failedMoves = 0;
            for (int i = 0; i < result.Entries.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                ArchiveEntryRecord entry = result.Entries[i];
                if (!IsExtractedFileEntry(entry)) continue;
                if (entry.ExtractedPath.StartsWith(longPathPrefix, StringComparison.Ordinal)) continue;

                string companionBase = CompanionBase(entry.OriginalPath);
                if (companionBase == null) continue;
                string companionKey;
                if (!relocatedBases.TryGetValue(companionBase, out companionKey)) continue;
                // A member stored under another name (for example a ~dup- name after a case clash) would fail the
                // index file-name check once moved, so it stays where it can still be read.
                string lastDisk = LastDiskComponent(DiskPath(entry.OriginalPath));
                if (string.IsNullOrEmpty(lastDisk) ||
                    !string.Equals(Path.GetFileName(entry.ExtractedPath), SanitizeWindowsComponent(lastDisk), StringComparison.Ordinal))
                    continue;

                string movedRelative;
                if (TryMoveCompanionFile(
                    stagingFull, stagingPrefix, longPathDir, companionKey,
                    entry.ExtractedPath, out movedRelative))
                {
                    entry.ExtractedPath = movedRelative;
                    if (string.Equals(entry.Status, "extracted", StringComparison.Ordinal))
                        entry.Status = "renamed-for-windows";
                }
                else
                {
                    failedMoves++;
                }
            }

            if (failedMoves > 0)
            {
                result.RegroupFailedMoves = failedMoves;
                string warning = "Archive: " + failedMoves.ToString(CultureInfo.InvariantCulture) +
                    " companion file(s) could not be moved into " + LongPathFolder +
                    " beside relocated companion files and were left at their extracted paths.";
                result.Warnings.Add(warning);
                Logger.Warning(warning);
            }
        }

        private static bool IsExtractedFileEntry(ArchiveEntryRecord entry)
        {
            if (entry == null || string.IsNullOrEmpty(entry.ExtractedPath)) return false;
            if (!string.Equals(entry.EntryType, "file", StringComparison.Ordinal)) return false;
            return string.Equals(entry.Status, "extracted", StringComparison.Ordinal) ||
                string.Equals(entry.Status, "renamed-for-windows", StringComparison.Ordinal);
        }

        private static bool IsInRelocatedFolder(string extractedPath, string folderKey)
        {
            if (string.IsNullOrEmpty(extractedPath) || string.IsNullOrEmpty(folderKey)) return false;
            string prefix = LongPathFolder + "/" + folderKey + "/";
            if (!extractedPath.StartsWith(prefix, StringComparison.Ordinal)) return false;
            if (extractedPath.Length <= prefix.Length) return false;
            return extractedPath.IndexOf('/', prefix.Length) < 0;
        }

        private static bool TryMoveCompanionFile(
            string stagingFull,
            string stagingPrefix,
            string longPathDir,
            string companionKey,
            string extractedRelative,
            out string movedRelative)
        {
            movedRelative = null;
            if (string.IsNullOrEmpty(extractedRelative) || string.IsNullOrEmpty(companionKey))
                return false;

            string[] segments = extractedRelative.Split('/');
            if (segments.Length == 0) return false;
            for (int i = 0; i < segments.Length; i++)
            {
                string seg = segments[i];
                if (string.IsNullOrEmpty(seg) || seg == "." || seg == ".." ||
                    seg.IndexOf('\\') >= 0 || seg.IndexOf(':') >= 0)
                    return false;
            }
            string fileName = segments[segments.Length - 1];

            try
            {
                string sourceRel = string.Join(Path.DirectorySeparatorChar.ToString(), segments);
                string sourceCombined = Path.Combine(stagingFull, sourceRel);
                if (sourceCombined.Length > MaxWindowsPath)
                    return false;
                string sourceFull = Path.GetFullPath(sourceCombined);
                if (!sourceFull.StartsWith(stagingPrefix, StringComparison.OrdinalIgnoreCase))
                    return false;
                string sourceParent = Path.GetDirectoryName(sourceFull);
                if (string.IsNullOrEmpty(sourceParent) ||
                    (!string.Equals(sourceParent, stagingFull, StringComparison.OrdinalIgnoreCase) &&
                     !sourceParent.StartsWith(stagingPrefix, StringComparison.OrdinalIgnoreCase)))
                    return false;

                string targetDir = Path.Combine(longPathDir, companionKey);
                if (targetDir.Length > 247)
                    return false;
                string targetDirFull = Path.GetFullPath(targetDir);
                if (!targetDirFull.StartsWith(stagingPrefix, StringComparison.OrdinalIgnoreCase))
                    return false;

                string destCombined = Path.Combine(targetDirFull, fileName);
                if (destCombined.Length > MaxWindowsPath)
                    return false;
                string destFull = Path.GetFullPath(destCombined);
                string targetPrefix = targetDirFull.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) +
                    Path.DirectorySeparatorChar;
                if (!destFull.StartsWith(targetPrefix, StringComparison.OrdinalIgnoreCase))
                    return false;
                // Recheck every component from the staging root to the source file and to the target
                // folder immediately before probing destination and calling File.Move (no ancestor cache).
                if (!AreDirectoryAncestorsSafe(stagingFull, segments) ||
                    !IsSafeRegularFile(sourceFull) ||
                    !IsSafeDirectory(stagingFull) ||
                    !IsSafeDirectory(longPathDir) ||
                    !IsSafeDirectory(targetDirFull) ||
                    PathExistsOrReparse(destFull))
                    return false;

                File.Move(sourceFull, destFull);
                movedRelative = LongPathFolder + "/" + companionKey + "/" + fileName;
                return true;
            }
            catch (Exception ex)
            {
                if (ex is IOException || ex is UnauthorizedAccessException ||
                    ex is PathTooLongException || ex is NotSupportedException || ex is ArgumentException)
                    return false;
                throw;
            }
        }

        private static bool AreDirectoryAncestorsSafe(string stagingFull, string[] segments)
        {
            if (!IsSafeDirectory(stagingFull))
                return false;
            string current = stagingFull;
            for (int i = 0; i < segments.Length - 1; i++)
            {
                current = Path.Combine(current, segments[i]);
                if (!IsSafeDirectory(current))
                    return false;
            }
            return true;
        }

        private static bool PathExistsOrReparse(string fullPath)
        {
            if (File.Exists(fullPath) || Directory.Exists(fullPath))
                return true;
            try
            {
                File.GetAttributes(fullPath);
                return true;
            }
            catch (FileNotFoundException)
            {
                return false;
            }
            catch (DirectoryNotFoundException)
            {
                return false;
            }
            catch
            {
                return true;
            }
        }

        private static bool IsSafeDirectory(string fullPath)
        {
            try
            {
                FileAttributes attrs = File.GetAttributes(fullPath);
                return (attrs & FileAttributes.ReparsePoint) == 0 &&
                    (attrs & FileAttributes.Directory) != 0;
            }
            catch
            {
                return false;
            }
        }

        private static bool IsSafeRegularFile(string fullPath)
        {
            try
            {
                FileAttributes attrs = File.GetAttributes(fullPath);
                return (attrs & FileAttributes.ReparsePoint) == 0 &&
                    (attrs & FileAttributes.Directory) == 0 &&
                    (attrs & FileAttributes.Device) == 0;
            }
            catch
            {
                return false;
            }
        }
    }
}
