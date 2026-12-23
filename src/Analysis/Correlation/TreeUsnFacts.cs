using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Analysis.Correlation
{
    /// <summary>
    /// Emits <c>USN</c> facts from a Windows folder tree or ZIP's raw <c>$J</c> change journal,
    /// reusing <see cref="UsnNormalizer"/>'s schema, action mapping and Details layout, and resolving
    /// parent FRNs against the same volume's <c>$MFT</c> when present.
    /// </summary>
    internal static class TreeUsnFacts
    {
        internal const string WarningPrefix = "USN journal: ";
        internal const long MaxEmittedPathChars = 64L * 1024L * 1024L;
        private const int MaxRawRefChars = 1024;

#if INCLUDE_TESTS
        internal static long? MaxEmittedPathCharsForTest;
        internal static int? ThrowAtNewestIndexForTest;
        internal static int? ThrowAtOlderIndexForTest;
#endif

        internal static bool IsLoaderWarning(string warning)
        {
            return !string.IsNullOrEmpty(warning) &&
                warning.StartsWith(WarningPrefix, StringComparison.OrdinalIgnoreCase);
        }

        internal static void Load(CaseData data, FactStore store)
        {
            if (data == null || data.WindowsTree == null || store == null)
                return;

            ClearPreviousWarnings(data);

            WindowsTree tree = data.WindowsTree;
            if (string.IsNullOrEmpty(tree.UsnJournalPath))
                return;

            string origPath = ResolveOriginalPath(data, tree.UsnJournalOriginalPath, tree.UsnJournalPath);
            string displayPath = TreeRegistryFacts.FormatWarningPath(origPath);

            TreeUsnReadResult scan;
            try
            {
                scan = TreeUsnJournalReader.ReadFile(tree.UsnJournalPath);
            }
            catch (Exception ex)
            {
                Logger.Warning("TreeUsnFacts.Load unexpected error: " + (ex.Message ?? ex.GetType().Name));
                store.NormalizationIncomplete = true;
                AddWarning(data, WarningPrefix + "unexpected error while reading " + displayPath + ".");
                return;
            }

            if (scan.OpenFailed)
            {
                AddWarning(data, WarningPrefix + "could not be read (" + (scan.OpenFailureReason ?? "unreadable") + "): " + displayPath + ".");
                return;
            }

            if (scan.ReadError)
            {
                store.NormalizationIncomplete = true;
                AddWarning(data, WarningPrefix + "read error while scanning " + displayPath + "; facts may be incomplete.");
            }

            if (scan.SkippedPrefixBytes > 0L)
            {
                AddWarning(data, WarningPrefix + "skipped the first " + FormatByteSize(scan.SkippedPrefixBytes) +
                    " (" + scan.SkippedPrefixBytes.ToString(CultureInfo.InvariantCulture) + " bytes) to stay within the 1 GiB read limit.");
            }

            if (scan.OlderRecords > 0)
            {
                string notice = string.Format(CultureInfo.InvariantCulture,
                    "{0:N0} older record(s) beyond the newest {1:N0}; {2:N0} older create/delete/rename record(s) were kept and {3:N0} other older record(s) were not retained.",
                    scan.OlderRecords, scan.Records.Count - scan.KeptOlderKeys, scan.KeptOlderKeys,
                    scan.OlderRecords - scan.KeptOlderKeys - scan.DroppedOlderKeys);
                if (scan.DroppedOlderKeys > 0)
                    notice += " " + scan.DroppedOlderKeys.ToString("N0", CultureInfo.InvariantCulture) +
                        " older create/delete/rename record(s) were dropped due to the limit.";
                AddWarning(data, WarningPrefix + notice);
            }

            if (scan.ResyncCount > 0L)
            {
                AddWarning(data, WarningPrefix + "resynced past " + scan.ResyncCount.ToString(CultureInfo.InvariantCulture) +
                    " invalid header position(s).");
            }

            if (scan.Records.Count == 0)
                return;

            bool hasMft = !string.IsNullOrEmpty(tree.MftPath);
            TreeUsnMftPathResolver resolver = null;
            string mftOpenError = null;
            if (hasMft)
            {
                resolver = TreeUsnMftPathResolver.TryOpen(tree.MftPath, tree.DriveLetter, out mftOpenError);
                if (resolver == null)
                {
                    AddWarning(data, WarningPrefix + "$MFT could not be read for path resolution (" +
                        (mftOpenError ?? "unreadable") + "); facts were emitted with FileName only.");
                }
            }

            try
            {
                // Resolve in the original window order before older keys consume shared budgets.
                int split = scan.KeptOlderKeys;
                var recent = split == 0 ? store.Facts : new List<Fact>(scan.Records.Count - split);
                bool pathCharBudgetHit = false;
                long emittedPathChars = 0;
                int recentLost = 0, lost = 0;
                int recentStart = recent.Count;
                int olderStart = store.Facts.Count;
                Exception newestError = null, olderError = null;
                if (split > 0)
                {
                    int required = store.Facts.Count + scan.Records.Count;
                    if (store.Facts.Capacity < required)
                        store.Facts.Capacity = required;
                }
                try
                {
                    EmitFacts(scan.Records, split, scan.Records.Count, "TreeUsn_", origPath, hasMft,
                        resolver, recent, ref emittedPathChars, ref pathCharBudgetHit, ref recentLost);
                }
                catch (Exception ex)
                {
                    store.NormalizationIncomplete = true;
                    newestError = ex;
                }
                bool recordLimit = resolver != null && resolver.RecordReadBudgetHit;
                bool byteLimit = resolver != null && resolver.ByteReadBudgetHit;
                if (split > 0)
                {
                    try
                    {
                        EmitFacts(scan.Records, 0, split, "TreeUsnOld_", origPath, hasMft,
                            resolver, store.Facts, ref emittedPathChars, ref pathCharBudgetHit, ref lost);
                    }
                    catch (Exception ex)
                    {
                        store.NormalizationIncomplete = true;
                        olderError = ex;
                    }
                    finally
                    {
                        store.Facts.AddRange(recent);
                    }
                }
                int newestCount = recent.Count - recentStart;
                if (newestError != null)
                    ReportFailure(data, "newest", scan.Records.Count - split - newestCount, newestError);
                if (olderError != null)
                    ReportFailure(data, "older", split - (store.Facts.Count - olderStart - newestCount), olderError);
                if (lost > 0)
                    AddWarning(data, WarningPrefix + lost.ToString("N0", CultureInfo.InvariantCulture) +
                        " older create/delete/rename record(s) have FileName only due to Path or $MFT read limits.");
                if (recentLost > 0)
                {
                    AddWarning(data, WarningPrefix + recentLost.ToString("N0", CultureInfo.InvariantCulture) +
                        " newest record(s) have FileName only due to the 64 Mi character Path limit or $MFT read limits.");
                }
                if (recordLimit || byteLimit)
                {
                    if (recordLimit)
                    {
                        AddWarning(data, WarningPrefix + "stopped resolving paths from $MFT after reaching the 1,000,000 record read limit; remaining facts have FileName only.");
                    }
                    else
                    {
                        AddWarning(data, WarningPrefix + "stopped resolving paths from $MFT after reaching the 1 GiB MFT read limit; remaining facts have FileName only.");
                    }
                }
                if (resolver != null)
                {
                    if (resolver.ReadErrorHit)
                    {
                        store.NormalizationIncomplete = true;
                        AddWarning(data, WarningPrefix + "read error while reading $MFT for path resolution; some facts have FileName only.");
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("TreeUsnFacts.EmitFacts unexpected error: " + (ex.Message ?? ex.GetType().Name));
                store.NormalizationIncomplete = true;
                AddWarning(data, WarningPrefix + "unexpected error while normalizing " + displayPath + ".");
            }
            finally
            {
                if (resolver != null)
                    resolver.Dispose();
            }
        }

        private static void ReportFailure(CaseData data, string window, int missing, Exception error)
        {
            AddWarning(data, WarningPrefix + missing.ToString("N0", CultureInfo.InvariantCulture) +
                " " + window + " record(s) were not emitted due to a normalization error.");
            Logger.Warning("TreeUsnFacts " + window + " records: " + error.GetType().Name);
        }

        private static void EmitFacts(
            List<TreeUsnRecord> records, int start, int end, string idPrefix,
            string origPath,
            bool hasMft,
            TreeUsnMftPathResolver resolver,
            List<Fact> destination,
            ref long emittedPathChars, ref bool pathCharBudgetHit, ref int lost)
        {
            long maxEmittedPathChars = MaxEmittedPathChars;
#if INCLUDE_TESTS
            if (MaxEmittedPathCharsForTest.HasValue && MaxEmittedPathCharsForTest.Value >= 0L)
                maxEmittedPathChars = MaxEmittedPathCharsForTest.Value;
#endif

            string safeSourceFile = ShellItemHelpers.BoundAndSanitize(origPath, MaxRawRefChars);
            for (int i = start; i < end; i++)
            {
#if INCLUDE_TESTS
                if (idPrefix == "TreeUsn_" && ThrowAtNewestIndexForTest == i - start)
                    throw new InvalidOperationException("Injected newest pass failure");
                if (idPrefix == "TreeUsnOld_" && ThrowAtOlderIndexForTest == i)
                    throw new InvalidOperationException("Injected older pass failure");
#endif
                TreeUsnRecord rec = records[i];
                DateTime time = TreeUsnJournalReader.DecodeUsnFileTime(rec.FileTime);
                bool hasTime = time != DateTime.MinValue;

                string reason = TreeUsnJournalReader.FormatReasonFlags(rec.Reason);
                string attributes = TreeUsnJournalReader.FormatFileAttributes(rec.FileAttributes);
                string fileRef = TreeUsnJournalReader.FormatFileReference(rec.Frn);
                string parentRef = TreeUsnJournalReader.FormatFileReference(rec.ParentFrn);
                string fileName = rec.FileName ?? "";

                string fullPath = "";
                string parentPathNote = null;
                bool resolvedWithoutDrive = false;
                bool limited = false;
                if (hasMft)
                {
                    if (!rec.IsCleanPathName || resolver == null)
                    {
                        parentPathNote = "<unknown>";
                    }
                    else if (pathCharBudgetHit)
                    {
                        limited = true;
                    }
                    else
                    {
                        string parentDir;
                        if (resolver.TryResolveDirectory(rec.ParentFrn, out parentDir))
                        {
                            if (!resolver.HasDriveLetter)
                            {
                                if (parentDir.Length <= maxEmittedPathChars - emittedPathChars)
                                {
                                    parentPathNote = parentDir;
                                    emittedPathChars += parentDir.Length;
                                    resolvedWithoutDrive = true;
                                }
                                else
                                {
                                    pathCharBudgetHit = true;
                                    limited = true;
                                }
                            }
                            else if (parentDir.Length + 1 + fileName.Length <= TreeUsnMftPathResolver.MaxResolvedPathChars)
                            {
                                string candidatePath = parentDir + "\\" + fileName;
                                if (emittedPathChars <= maxEmittedPathChars &&
                                    (long)candidatePath.Length <= maxEmittedPathChars - emittedPathChars)
                                {
                                    fullPath = candidatePath;
                                    emittedPathChars += candidatePath.Length;
                                }
                                else
                                {
                                    pathCharBudgetHit = true;
                                    limited = true;
                                    parentPathNote = "<unknown>";
                                }
                            }
                            else
                            {
                                parentPathNote = "<unknown>";
                            }
                        }
                        else
                        {
                            limited = resolver.LastLookupBlockedByBudget;
                            parentPathNote = "<unknown>";
                        }
                    }
                }
                if (limited)
                    parentPathNote = "<unknown>";

                var fact = new Fact(
                    idPrefix + (i - start).ToString(CultureInfo.InvariantCulture),
                    time,
                    UsnNormalizer.SourceName,
                    UsnNormalizer.MapReasonToAction(reason));
                FactTimeMetadata.Apply(
                    fact,
                    hasTime ? FactTimeMetadata.EventTimeKind : FactTimeMetadata.UnknownTimeKind,
                    hasTime ? FactTimeMetadata.HighConfidence : FactTimeMetadata.LowConfidence);
                fact.SourceFile = safeSourceFile;
                string offsetSuffix = "@0x" + rec.FileOffset.ToString("x", CultureInfo.InvariantCulture);
                int maxPrefix = Math.Max(0, MaxRawRefChars - offsetSuffix.Length);
                fact.RawRef = ShellItemHelpers.BoundAndSanitize(origPath, maxPrefix) + offsetSuffix;
                fact.ParseLevel = FactProvenanceMetadata.MetadataDerivedParseLevel;
                fact.Details = UsnNormalizer.BuildDetails(
                    EscapeDetailsValue(fullPath),
                    EscapeDetailsValue(fileName),
                    reason,
                    attributes,
                    fileRef,
                    parentRef,
                    EscapeDetailsValue(parentPathNote),
                    true);

                if (!rec.IsCleanPathName)
                {
                    fact.FallbackUsed = true;
                    fact.ParserNote = "USN record file name contains path separators, dot segments, or control/format characters; it is kept sanitized in Details without Path or FileName entities.";
                }
                else if (!string.IsNullOrWhiteSpace(fullPath))
                {
                    // The parent folder can have been renamed or moved after this record was written.
                    fact.ParserNote = "Parent folder path is its location in $MFT when the evidence was collected.";
                    fact.AddEntity("Path", fullPath);
                }
                else if (resolvedWithoutDrive)
                {
                    fact.FallbackUsed = true;
                    fact.ParserNote = "Parent folder path is its location in $MFT when the evidence was collected, but the volume drive letter is unknown; no Path entity was emitted.";
                }
                else if (limited && pathCharBudgetHit)
                {
                    fact.FallbackUsed = true;
                    fact.ParserNote = "USN emitted path text limit was reached; this fact is linked at FileName level.";
                }
                else if (!string.IsNullOrWhiteSpace(fileName))
                {
                    fact.FallbackUsed = true;
                    fact.ParserNote = hasMft
                        ? "USN record parent path could not be resolved from $MFT; this fact is linked at FileName level."
                        : "USN row did not include a full path; this fact is linked at FileName level.";
                }

                if (rec.IsCleanPathName && !string.IsNullOrWhiteSpace(fileName))
                    fact.AddEntity("FileName", fileName.Trim());
                if (!string.IsNullOrWhiteSpace(reason))
                    fact.AddEntity("UsnReason", reason);
                fact.AddEntity("FileReference", fileRef);

                destination.Add(fact);
                if (limited) lost++;
            }
        }

        private static string EscapeDetailsValue(string value)
        {
            if (string.IsNullOrEmpty(value) || value.IndexOf('|') < 0)
                return value;
            return value.Replace('|', '\u00A6');
        }

        private static string ResolveOriginalPath(CaseData data, string originalPath, string filePath)
        {
            if (!string.IsNullOrEmpty(originalPath))
                return originalPath;
            if (string.IsNullOrEmpty(filePath))
                return "";
            string root = data != null ? (!string.IsNullOrEmpty(data.EvidencePath) ? data.EvidencePath : data.ExtractPath) : "";
            if (!string.IsNullOrEmpty(root))
            {
                try
                {
                    string rootFull = Path.GetFullPath(root).TrimEnd('\\', '/') + Path.DirectorySeparatorChar;
                    string fileFull = Path.GetFullPath(filePath);
                    if (fileFull.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase))
                        return fileFull.Substring(rootFull.Length).Replace('\\', '/');
                }
                catch { }
            }
            return filePath.Replace('\\', '/');
        }

        private static void ClearPreviousWarnings(CaseData data)
        {
            if (data == null || data.LoadWarnings == null)
                return;
            lock (data.LoadWarnings)
            {
                for (int i = data.LoadWarnings.Count - 1; i >= 0; i--)
                {
                    if (IsLoaderWarning(data.LoadWarnings[i]))
                        data.LoadWarnings.RemoveAt(i);
                }
            }
        }

        private static void AddWarning(CaseData data, string warning)
        {
            if (data == null || data.LoadWarnings == null || string.IsNullOrWhiteSpace(warning))
                return;
            lock (data.LoadWarnings)
            {
                data.LoadWarnings.Add(warning);
            }
        }

        private static string FormatByteSize(long bytes)
        {
            const long mib = 1024L * 1024L;
            const long gib = 1024L * 1024L * 1024L;
            if (bytes >= gib)
                return ((double)bytes / (double)gib).ToString("0.##", CultureInfo.InvariantCulture) + " GiB";
            if (bytes >= mib)
                return ((double)bytes / (double)mib).ToString("0.##", CultureInfo.InvariantCulture) + " MiB";
            if (bytes >= 1024L)
                return ((double)bytes / 1024.0).ToString("0.##", CultureInfo.InvariantCulture) + " KiB";
            return bytes.ToString(CultureInfo.InvariantCulture) + " B";
        }
    }
}
