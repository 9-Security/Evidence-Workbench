using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using Microsoft.Win32.SafeHandles;
using IR_Collect.Collectors;

namespace IR_Collect.Utils
{
    internal static partial class TreeSrumRecovery
    {
        internal enum SruFileKind
        {
            None = 0,
            Database = 1,
            Checkpoint = 2,
            ActiveLog = 3,
            GenerationLog = 4,
            TempLog = 5,
            ReservedJrs = 6,
            FlushMap = 7
        }

        internal enum SrumSelectionStatus
        {
            Eligible = 0,
            Rejected = 1,
            Incomplete = 2
        }

        internal sealed class SelectedSruFile : IDisposable
        {
            internal string Leaf;
            internal string FullPath;
            internal SruFileKind Kind;
            internal long Size;
            internal DateTime WriteUtc;
            internal string NtVolume;
            internal string ProbeStatus;
            internal bool IsUnreadable;
            internal SafeFileHandle HeldHandle;

            public void Dispose()
            {
                if (HeldHandle != null)
                {
                    HeldHandle.Dispose();
                    HeldHandle = null;
                }
            }
        }

        internal sealed class SrumSelectionResult : IDisposable
        {
            internal string FullDbPath;
            internal string SruDir;
            internal SrumSelectionStatus Status;
            internal string EligibilityToken;
            internal string SkipReason;
            internal bool DatabaseMissing;
            internal SelectedSruFile Database;
            internal readonly List<SelectedSruFile> Sidecars = new List<SelectedSruFile>();
            internal long TotalBytes;
            internal int MatchedLogJrsCount;

            internal void DisposeHandlesOnly()
            {
                if (Database != null)
                    Database.Dispose();
                for (int i = 0; i < Sidecars.Count; i++)
                {
                    if (Sidecars[i] != null)
                        Sidecars[i].Dispose();
                }
            }

            public void Dispose()
            {
                DisposeHandlesOnly();
            }
        }

        private sealed class RawSruEntry
        {
            internal string Leaf;
            internal string FullPath;
            internal SruFileKind Kind;
        }

        /// <summary>
        /// Single shared selection routine used by both private-copy recovery and Fact Store
        /// cache fingerprinting. Enforces identical listing limits, base-name and foreign
        /// checkpoint rules, count/size limits, non-reparse/regular-file checks, same-volume
        /// checks, and hard-link rejection (<c>NumberOfLinks &gt; 1</c>).
        /// </summary>
        internal static SrumSelectionResult SelectSrumRecoverySet(string dbPath, bool keepHandles)
        {
            var result = new SrumSelectionResult();
            if (string.IsNullOrWhiteSpace(dbPath))
            {
                result.Status = SrumSelectionStatus.Rejected;
                result.EligibilityToken = "rejected:invalid_path";
                result.DatabaseMissing = true;
                return result;
            }

            if (dbPath.EndsWith(".") || dbPath.EndsWith(" "))
            {
                result.Status = SrumSelectionStatus.Rejected;
                result.EligibilityToken = "rejected:unsafe_path";
                result.SkipReason = "recovery skipped: unsafe SRUDB.dat path";
                return result;
            }

            string fullDbPath;
            string sruDir;
            try
            {
                fullDbPath = Path.GetFullPath(dbPath);
                sruDir = Path.GetDirectoryName(fullDbPath);
            }
            catch (Exception)
            {
                result.Status = SrumSelectionStatus.Rejected;
                result.EligibilityToken = "rejected:invalid_path";
                result.SkipReason = "recovery skipped: invalid SRUDB.dat path";
                return result;
            }

            result.FullDbPath = fullDbPath;
            result.SruDir = sruDir;

            if (string.IsNullOrEmpty(sruDir) || !Directory.Exists(sruDir))
            {
                result.Status = SrumSelectionStatus.Rejected;
                result.EligibilityToken = "rejected:missing_dir";
                result.DatabaseMissing = true;
                return result;
            }

            long maxDbBytes = GetEffectiveMaxDatabaseBytes();
            long maxTotalBytes = GetEffectiveMaxTotalCopyBytes();
            int maxLogJrs = GetEffectiveMaxLogAndJrsFiles();
            int maxEntries = GetEffectiveMaxDirectoryEntriesScanned();

            SelectedSruFile dbFile = ProbeSruCandidate(fullDbPath, "SRUDB.dat", SruFileKind.Database, null, keepHandles);
            if (dbFile == null)
            {
                result.Status = SrumSelectionStatus.Rejected;
                result.EligibilityToken = "rejected:missing_db";
                result.DatabaseMissing = true;
                return result;
            }
            result.Database = dbFile;

            var rawMatched = new List<RawSruEntry>();
            var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int scanned = 0;
            int logJrsCount = 0;
            bool hasSruChk = false;
            bool hasReplayableLog = false;
            bool hasForeignChk = false;
            bool hasAnyForeignChkOrLog = false;
            bool hasDuplicateName = false;

            try
            {
                IEnumerable<string> entries = EnumerateSruDirectory(sruDir);
                foreach (string entry in entries)
                {
                    scanned++;
                    if (scanned > maxEntries)
                    {
                        result.DisposeHandlesOnly();
                        result.Status = SrumSelectionStatus.Incomplete;
                        result.EligibilityToken = "incomplete:entry_limit";
                        result.SkipReason = "recovery skipped: SRU directory exceeds entry limit";
                        return result;
                    }

                    string leaf = Path.GetFileName(entry);
                    if (string.IsNullOrEmpty(leaf))
                        continue;

                    SruFileKind kind = ClassifySruFile(leaf);
                    if (kind == SruFileKind.Database)
                        continue;

                    if (kind != SruFileKind.None)
                    {
                        if (!seenNames.Add(leaf))
                            hasDuplicateName = true;
                        if (kind == SruFileKind.Checkpoint)
                            hasSruChk = true;
                        if (IsReplayableLog(kind))
                            hasReplayableLog = true;
                        if (IsLogOrJrs(kind))
                            logJrsCount++;
                        rawMatched.Add(new RawSruEntry
                        {
                            Leaf = leaf,
                            FullPath = entry,
                            Kind = kind
                        });
                    }
                    else
                    {
                        if (leaf.EndsWith(".chk", StringComparison.OrdinalIgnoreCase))
                        {
                            hasAnyForeignChkOrLog = true;
                            hasForeignChk = true;
                        }
                        else if (leaf.EndsWith(".log", StringComparison.OrdinalIgnoreCase))
                        {
                            hasAnyForeignChkOrLog = true;
                        }
                    }
                }
            }
            catch (Exception)
            {
                result.DisposeHandlesOnly();
                result.Status = SrumSelectionStatus.Incomplete;
                result.EligibilityToken = "incomplete:enumeration_error";
                result.SkipReason = "recovery skipped: could not enumerate SRU directory";
                return result;
            }

            rawMatched.Sort(delegate(RawSruEntry a, RawSruEntry b)
            {
                return string.Compare(a.Leaf, b.Leaf, StringComparison.OrdinalIgnoreCase);
            });

            var boundedRaw = new List<RawSruEntry>();
            int logJrsKept = 0;
            int logJrsCap = maxLogJrs + 1;
            for (int i = 0; i < rawMatched.Count; i++)
            {
                RawSruEntry raw = rawMatched[i];
                if (IsLogOrJrs(raw.Kind))
                {
                    if (logJrsKept >= logJrsCap)
                        continue;
                    logJrsKept++;
                }
                boundedRaw.Add(raw);
            }
            result.MatchedLogJrsCount = logJrsCount;

            string earlyRejectToken = null;
            string earlySkipReason = null;

            if (dbFile.ProbeStatus != null)
            {
                earlyRejectToken = MapProbeFailureToToken(dbFile.ProbeStatus, dbFile.IsUnreadable, true);
                earlySkipReason = "recovery skipped: SRUDB.dat could not be opened safely (" +
                    SanitizeWarningText(dbFile.ProbeStatus, 64) + ")";
            }
            else if (dbFile.Size > maxDbBytes)
            {
                earlyRejectToken = "rejected:db_size_limit";
                earlySkipReason = "recovery skipped: SRUDB.dat exceeds 1 GiB limit";
            }
            else if (dbFile.Size > maxTotalBytes)
            {
                earlyRejectToken = "rejected:total_size_limit";
                earlySkipReason = "recovery skipped: SRU files exceed 2 GiB total limit";
            }
            else if (hasDuplicateName)
            {
                earlyRejectToken = "rejected:duplicate_name";
                earlySkipReason = "recovery skipped: duplicate SRU file name";
            }
            else if (logJrsCount > maxLogJrs)
            {
                earlyRejectToken = "rejected:log_count_limit";
                earlySkipReason = "recovery skipped: more than " +
                    maxLogJrs.ToString(CultureInfo.InvariantCulture) + " SRU log/jrs files";
            }
            else if (!hasReplayableLog)
            {
                if (hasAnyForeignChkOrLog)
                {
                    earlyRejectToken = "rejected:base_name";
                    earlySkipReason = "recovery skipped: transaction logs do not use base name " + BaseName;
                }
                else if (hasSruChk)
                {
                    earlyRejectToken = "rejected:no_replayable_logs";
                    earlySkipReason = "recovery skipped: no " + BaseName + " transaction log files beside SRUDB.dat";
                }
                else
                {
                    earlyRejectToken = "rejected:no_logs";
                    earlySkipReason = null;
                }
            }
            else if (hasForeignChk)
            {
                earlyRejectToken = "rejected:foreign_checkpoint";
                earlySkipReason = "recovery skipped: checkpoint file does not use base name " + BaseName;
            }

            if (earlyRejectToken != null)
            {
                result.DisposeHandlesOnly();
                result.Status = SrumSelectionStatus.Rejected;
                result.EligibilityToken = earlyRejectToken;
                result.SkipReason = earlySkipReason;
                if (!keepHandles)
                    PopulateRejectedSidecarMetadata(boundedRaw, result.Sidecars);
                return result;
            }

            long totalBytes = dbFile.Size;
            string sideRejectToken = null;
            string sideSkipReason = null;

            for (int i = 0; i < boundedRaw.Count; i++)
            {
                RawSruEntry raw = boundedRaw[i];
                if (sideRejectToken != null)
                {
                    if (keepHandles)
                        break;
                    SelectedSruFile metaOnly = ProbeMetadataOnlyCandidate(raw.FullPath, raw.Leaf, raw.Kind);
                    if (metaOnly != null)
                        result.Sidecars.Add(metaOnly);
                    continue;
                }

                SelectedSruFile side = ProbeSruCandidate(raw.FullPath, raw.Leaf, raw.Kind, dbFile.NtVolume, keepHandles);
                if (side == null)
                    continue;

                if (side.ProbeStatus != null)
                {
                    sideRejectToken = MapProbeFailureToToken(side.ProbeStatus, side.IsUnreadable, false);
                    if (string.Equals(side.ProbeStatus, "DifferentVolume", StringComparison.Ordinal))
                    {
                        sideSkipReason = "recovery skipped: SRU file on different volume (" +
                            SanitizeWarningText(side.Leaf, 64) + ")";
                    }
                    else
                    {
                        sideSkipReason = "recovery skipped: unsafe or unreadable SRU file " +
                            SanitizeWarningText(side.Leaf, 64) + " (" +
                            SanitizeWarningText(side.ProbeStatus, 64) + ")";
                    }
                    side.Dispose();
                    result.DisposeHandlesOnly();
                }
                else if (side.Size > maxTotalBytes - totalBytes)
                {
                    sideRejectToken = "rejected:total_size_limit";
                    sideSkipReason = "recovery skipped: SRU files exceed 2 GiB total limit";
                    side.Dispose();
                    result.DisposeHandlesOnly();
                }
                else
                {
                    totalBytes += side.Size;
                }

                result.Sidecars.Add(side);
            }

            result.TotalBytes = totalBytes;
            if (sideRejectToken != null)
            {
                result.DisposeHandlesOnly();
                result.Status = SrumSelectionStatus.Rejected;
                result.EligibilityToken = sideRejectToken;
                result.SkipReason = sideSkipReason;
                return result;
            }

            result.Status = SrumSelectionStatus.Eligible;
            result.EligibilityToken = "eligible";
            result.SkipReason = null;
            return result;
        }

        internal static SruFileKind ClassifySruFile(string fileName)
        {
            if (string.IsNullOrEmpty(fileName))
                return SruFileKind.None;
            if (string.Equals(fileName, "SRUDB.dat", StringComparison.OrdinalIgnoreCase))
                return SruFileKind.Database;
            if (string.Equals(fileName, "SRU.chk", StringComparison.OrdinalIgnoreCase))
                return SruFileKind.Checkpoint;
            if (string.Equals(fileName, "SRU.log", StringComparison.OrdinalIgnoreCase))
                return SruFileKind.ActiveLog;
            if (string.Equals(fileName, "SRUtmp.log", StringComparison.OrdinalIgnoreCase))
                return SruFileKind.TempLog;
            if (string.Equals(fileName, "SRUDB.jfm", StringComparison.OrdinalIgnoreCase))
                return SruFileKind.FlushMap;

            if (fileName.StartsWith("SRU", StringComparison.OrdinalIgnoreCase) &&
                fileName.EndsWith(".log", StringComparison.OrdinalIgnoreCase))
            {
                int hexLen = fileName.Length - 3 - 4;
                if ((hexLen == 5 || hexLen == 8) && IsAsciiHexRange(fileName, 3, hexLen))
                    return SruFileKind.GenerationLog;
                return SruFileKind.None;
            }

            if (fileName.StartsWith("SRUres", StringComparison.OrdinalIgnoreCase) &&
                fileName.EndsWith(".jrs", StringComparison.OrdinalIgnoreCase))
            {
                int hexLen = fileName.Length - 6 - 4;
                if ((hexLen == 0 || hexLen == 1 || hexLen == 5 || hexLen == 8) &&
                    IsAsciiHexRange(fileName, 6, hexLen))
                    return SruFileKind.ReservedJrs;
                return SruFileKind.None;
            }

            return SruFileKind.None;
        }

        internal static bool IsLogOrJrs(SruFileKind kind)
        {
            return kind == SruFileKind.ActiveLog ||
                kind == SruFileKind.GenerationLog ||
                kind == SruFileKind.TempLog ||
                kind == SruFileKind.ReservedJrs;
        }

        internal static bool IsReplayableLog(SruFileKind kind)
        {
            return kind == SruFileKind.ActiveLog || kind == SruFileKind.GenerationLog;
        }

        internal static bool TryOpenRegularReadOnly(
            string path,
            out SafeFileHandle handle,
            out long size,
            out DateTime writeUtc,
            out string ntVolume,
            out string failureStatus)
        {
            handle = null;
            size = -1L;
            writeUtc = DateTime.MinValue;
            ntVolume = null;
            failureStatus = "Unreadable";

            if (string.IsNullOrWhiteSpace(path) || path.EndsWith(".") || path.EndsWith(" "))
            {
                failureStatus = "UnsafePath";
                return false;
            }

            string fullPath;
            try { fullPath = Path.GetFullPath(path); }
            catch (Exception)
            {
                failureStatus = "InvalidPath";
                return false;
            }

            string pathStatus = SystemCollector.ModulePathReadStatus(fullPath);
            if (pathStatus != null)
            {
                failureStatus = pathStatus;
                return false;
            }

            string openStatus;
            SafeFileHandle h = null;
            try
            {
                h = SystemCollector.OpenModuleFile(fullPath, out openStatus, true, false, true);
                if (h == null)
                {
                    failureStatus = ClassifyOpenFailure(fullPath, openStatus);
                    return false;
                }

                uint attrs;
                uint numberOfLinks;
                if (!SystemCollector.TryGetModuleHandleMetadata(h, out size, out writeUtc, out attrs, out numberOfLinks))
                {
                    failureStatus = "MetadataUnavailable";
                    h.Dispose();
                    return false;
                }

                if ((attrs & (uint)FileAttributes.ReparsePoint) != 0)
                {
                    failureStatus = "ReparsePoint";
                    h.Dispose();
                    return false;
                }

                if ((attrs & (uint)(FileAttributes.Directory | FileAttributes.Device)) != 0)
                {
                    failureStatus = (attrs & (uint)FileAttributes.Directory) != 0 ? "Directory" : "NonRegularFile";
                    h.Dispose();
                    return false;
                }

                if (numberOfLinks > 1u)
                {
                    failureStatus = "HardLinked";
                    h.Dispose();
                    return false;
                }

                if (!SystemCollector.TryGetModuleNtVolumePrefix(h, out ntVolume))
                {
                    failureStatus = "Redirected-NotRead";
                    h.Dispose();
                    return false;
                }

                handle = h;
                h = null;
                failureStatus = null;
                return true;
            }
            catch (Exception)
            {
                if (h != null) h.Dispose();
                failureStatus = "Unreadable";
                return false;
            }
        }

        private static SelectedSruFile ProbeSruCandidate(
            string path,
            string leaf,
            SruFileKind kind,
            string expectedVolume,
            bool keepHandle)
        {
            SafeFileHandle h = null;
            try
            {
                long size;
                DateTime writeUtc;
                string ntVolume;
                string failureStatus;
                if (TryOpenRegularReadOnly(path, out h, out size, out writeUtc, out ntVolume, out failureStatus))
                {
                    if (expectedVolume != null &&
                        !string.Equals(expectedVolume, ntVolume, StringComparison.OrdinalIgnoreCase))
                    {
                        h.Dispose();
                        return new SelectedSruFile
                        {
                            Leaf = leaf,
                            FullPath = path,
                            Kind = kind,
                            Size = size,
                            WriteUtc = writeUtc,
                            NtVolume = ntVolume,
                            ProbeStatus = "DifferentVolume",
                            IsUnreadable = false
                        };
                    }

                    var ok = new SelectedSruFile
                    {
                        Leaf = leaf,
                        FullPath = path,
                        Kind = kind,
                        Size = size,
                        WriteUtc = writeUtc,
                        NtVolume = ntVolume,
                        ProbeStatus = null,
                        IsUnreadable = false,
                        HeldHandle = keepHandle ? h : null
                    };
                    if (!keepHandle)
                        h.Dispose();
                    h = null;
                    return ok;
                }

                if (string.Equals(failureStatus, "Missing", StringComparison.Ordinal))
                    return null;

                long fallbackSize;
                DateTime fallbackWriteUtc;
                TryReadFallbackMetadataNoReparse(path, out fallbackSize, out fallbackWriteUtc);
                return new SelectedSruFile
                {
                    Leaf = leaf,
                    FullPath = path,
                    Kind = kind,
                    Size = fallbackSize,
                    WriteUtc = fallbackWriteUtc,
                    NtVolume = null,
                    ProbeStatus = string.IsNullOrEmpty(failureStatus) ? "Unreadable" : failureStatus,
                    IsUnreadable = IsTransientOrUnreadableStatus(failureStatus)
                };
            }
            catch (Exception)
            {
                if (h != null) h.Dispose();
                if (!File.Exists(path) && !Directory.Exists(path))
                    return null;
                long fallbackSize;
                DateTime fallbackWriteUtc;
                TryReadFallbackMetadataNoReparse(path, out fallbackSize, out fallbackWriteUtc);
                return new SelectedSruFile
                {
                    Leaf = leaf,
                    FullPath = path,
                    Kind = kind,
                    Size = fallbackSize,
                    WriteUtc = fallbackWriteUtc,
                    ProbeStatus = "ProbeError",
                    IsUnreadable = true
                };
            }
        }

        private static SelectedSruFile ProbeMetadataOnlyCandidate(string path, string leaf, SruFileKind kind)
        {
            int err;
            using (SafeFileHandle h = OpenPathHandle(path, FILE_READ_ATTRIBUTES, false, out err))
            {
                if (h == null)
                {
                    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                        return null;
                    long fallbackSize;
                    DateTime fallbackWriteUtc;
                    TryReadFallbackMetadataNoReparse(path, out fallbackSize, out fallbackWriteUtc);
                    return new SelectedSruFile
                    {
                        Leaf = leaf,
                        FullPath = path,
                        Kind = kind,
                        Size = fallbackSize,
                        WriteUtc = fallbackWriteUtc,
                        ProbeStatus = "Unreadable",
                        IsUnreadable = true
                    };
                }

                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(h, out info))
                {
                    return new SelectedSruFile
                    {
                        Leaf = leaf,
                        FullPath = path,
                        Kind = kind,
                        Size = -1L,
                        WriteUtc = DateTime.MinValue,
                        ProbeStatus = "MetadataUnavailable",
                        IsUnreadable = true
                    };
                }

                bool isReparse = (info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0;
                bool isDir = (info.FileAttributes & (uint)FileAttributes.Directory) != 0;
                long size = (isReparse || isDir) ? -1L : (((long)info.FileSizeHigh << 32) | (long)info.FileSizeLow);
                DateTime writeUtc = FileTimeToUtc(info.LastWriteTime);
                string status = isReparse ? "ReparsePoint" : (isDir ? "Directory" : (info.NumberOfLinks > 1u ? "HardLinked" : null));

                return new SelectedSruFile
                {
                    Leaf = leaf,
                    FullPath = path,
                    Kind = kind,
                    Size = size,
                    WriteUtc = writeUtc,
                    ProbeStatus = status,
                    IsUnreadable = false
                };
            }
        }

        private static void PopulateRejectedSidecarMetadata(List<RawSruEntry> boundedRaw, List<SelectedSruFile> target)
        {
            for (int i = 0; i < boundedRaw.Count; i++)
            {
                RawSruEntry raw = boundedRaw[i];
                SelectedSruFile meta = ProbeMetadataOnlyCandidate(raw.FullPath, raw.Leaf, raw.Kind);
                if (meta != null)
                    target.Add(meta);
            }
        }

        private static string MapProbeFailureToToken(string status, bool isUnreadable, bool isDatabase)
        {
            if (string.Equals(status, "HardLinked", StringComparison.Ordinal))
                return "rejected:hard_link";
            if (string.Equals(status, "ReparsePoint", StringComparison.Ordinal))
                return "rejected:reparse_point";
            if (string.Equals(status, "Directory", StringComparison.Ordinal) ||
                string.Equals(status, "NonRegularFile", StringComparison.Ordinal))
                return "rejected:non_regular";
            if (string.Equals(status, "DifferentVolume", StringComparison.Ordinal))
                return "rejected:different_volume";
            if (string.Equals(status, "Remote-NotRead", StringComparison.Ordinal) ||
                string.Equals(status, "Redirected-NotRead", StringComparison.Ordinal))
                return "rejected:redirected";
            if (string.Equals(status, "UnsafePath", StringComparison.Ordinal) ||
                string.Equals(status, "InvalidPath", StringComparison.Ordinal))
                return "rejected:unsafe_path";
            if (isUnreadable)
                return "rejected:unreadable";
            return isDatabase ? "rejected:unsafe_db" : "rejected:unsafe_file";
        }

        private static IEnumerable<string> EnumerateSruDirectory(string sruDir)
        {
#if INCLUDE_TESTS
            if (EnumerateSruDirectoryForTest != null)
                return EnumerateSruDirectoryForTest(sruDir);
#endif
            return Directory.EnumerateFileSystemEntries(sruDir, "*", SearchOption.TopDirectoryOnly);
        }

        private static bool IsTransientOrUnreadableStatus(string status)
        {
            if (string.IsNullOrEmpty(status))
                return true;
            return string.Equals(status, "Unreadable", StringComparison.Ordinal) ||
                string.Equals(status, "MetadataUnavailable", StringComparison.Ordinal) ||
                string.Equals(status, "ProbeError", StringComparison.Ordinal);
        }

        private static string ClassifyOpenFailure(string fullPath, string openStatus)
        {
            if (string.Equals(openStatus, "Missing", StringComparison.Ordinal))
                return "Missing";
            try
            {
                uint attrs = GetFileAttributesW(fullPath);
                if (attrs != INVALID_FILE_ATTRIBUTES)
                {
                    if ((attrs & (uint)FileAttributes.ReparsePoint) != 0)
                        return "ReparsePoint";
                    if ((attrs & (uint)FileAttributes.Directory) != 0)
                        return "Directory";
                }
            }
            catch { }
            return string.IsNullOrEmpty(openStatus) ? "Unreadable" : openStatus;
        }

        private static bool IsAsciiHexRange(string value, int start, int length)
        {
            for (int i = 0; i < length; i++)
            {
                char c = value[start + i];
                bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!hex) return false;
            }
            return true;
        }
    }
}
