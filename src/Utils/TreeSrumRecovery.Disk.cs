using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using IR_Collect.MFT;

namespace IR_Collect.Utils
{
    internal static partial class TreeSrumRecovery
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetDiskFreeSpaceExW(
            string lpDirectoryName,
            out ulong lpFreeBytesAvailableToCaller,
            out ulong lpTotalNumberOfBytes,
            out ulong lpTotalNumberOfFreeBytes);

        internal static long ComputeRequiredFreeSpaceBytes(long bytesToCopy)
        {
            if (bytesToCopy < 0L) bytesToCopy = 0L;
            long cap = ComputeEffectiveGrowthCapBytes(bytesToCopy);
            long growthMargin = cap > bytesToCopy ? (cap - bytesToCopy) : 0L;
            long copyPlusGrowth = bytesToCopy > long.MaxValue - growthMargin
                ? long.MaxValue
                : bytesToCopy + growthMargin;
            return copyPlusGrowth > long.MaxValue - MinFreeSpaceMarginBytes
                ? long.MaxValue
                : copyPlusGrowth + MinFreeSpaceMarginBytes;
        }

        internal static long ComputeRequiredFreeSpaceBeforeEsentutlBytes(long actualCopiedBytes, long growthCapBytes)
        {
            if (actualCopiedBytes < 0L) actualCopiedBytes = 0L;
            if (growthCapBytes < 0L) growthCapBytes = 0L;
            long remainingGrowthMargin = growthCapBytes > actualCopiedBytes ? (growthCapBytes - actualCopiedBytes) : 0L;
            return remainingGrowthMargin > long.MaxValue - MinFreeSpaceMarginBytes
                ? long.MaxValue
                : remainingGrowthMargin + MinFreeSpaceMarginBytes;
        }

        private static Stream OpenCopySourceStream(SafeFileHandle sourceHandle, string sourcePath)
        {
            Stream baseStream = new FileStream(sourceHandle, FileAccess.Read);
#if INCLUDE_TESTS
            if (WrapCopySourceStreamForTest != null)
            {
                try
                {
                    Stream wrapped = WrapCopySourceStreamForTest(sourcePath, baseStream);
                    if (wrapped != null)
                        return wrapped;
                }
                catch
                {
                    baseStream.Dispose();
                    throw;
                }
            }
#endif
            return baseStream;
        }

        private static bool CopyFromHeldHandle(
            SafeFileHandle sourceHandle,
            string sourcePath,
            long expectedSize,
            string destinationPath,
            long maxThisFileBytes,
            ref long remainingTotalBytes,
            out long bytesWritten,
            out string errorReason)
        {
            bytesWritten = 0L;
            errorReason = null;
            if (sourceHandle == null || sourceHandle.IsInvalid)
            {
                errorReason = "recovery skipped: source handle unavailable";
                return false;
            }
            if (expectedSize < 0L)
            {
                errorReason = "recovery skipped: source size unavailable";
                return false;
            }
            if (expectedSize > maxThisFileBytes)
            {
                errorReason = "recovery skipped: SRU file exceeds size limit";
                return false;
            }
            if (expectedSize > remainingTotalBytes)
            {
                errorReason = "recovery skipped: SRU files exceed 2 GiB total limit";
                return false;
            }
            try
            {
#if INCLUDE_TESTS
                if (OnBeforeCopySourceFileForTest != null)
                    OnBeforeCopySourceFileForTest(sourcePath);
#endif
                using (Stream input = OpenCopySourceStream(sourceHandle, sourcePath))
                {
                    if (input.CanSeek)
                    {
                        long currentLength = input.Length;
                        if (currentLength > expectedSize)
                        {
                            errorReason = "recovery stopped: source changed during copy";
                            return false;
                        }
                        if (currentLength > maxThisFileBytes)
                        {
                            errorReason = "recovery skipped: SRU file exceeds size limit";
                            return false;
                        }
                        if (currentLength > remainingTotalBytes)
                        {
                            errorReason = "recovery skipped: SRU files exceed 2 GiB total limit";
                            return false;
                        }
                    }

                    using (var output = new FileStream(destinationPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        byte[] buffer = new byte[65536];
                        long fileWritten = 0L;
                        while (fileWritten < expectedSize)
                        {
                            long remainingExpected = expectedSize - fileWritten;
                            int toRead = remainingExpected < (long)buffer.Length ? (int)remainingExpected : buffer.Length;
                            int count = input.Read(buffer, 0, toRead);
                            if (count <= 0)
                                break;
                            if (count > toRead)
                            {
                                errorReason = "recovery stopped: source changed during copy";
                                return false;
                            }
                            fileWritten += count;
                            if (fileWritten > maxThisFileBytes)
                            {
                                errorReason = "recovery skipped: SRU file exceeds size limit";
                                return false;
                            }
                            if (count > remainingTotalBytes)
                            {
                                errorReason = "recovery skipped: SRU files exceed 2 GiB total limit";
                                return false;
                            }
                            remainingTotalBytes -= count;
                            output.Write(buffer, 0, count);
                        }

                        // A source that ended before the size recorded at selection was truncated
                        // during the copy: the copy would not be the selected evidence.
                        if (fileWritten < expectedSize)
                        {
                            errorReason = "recovery stopped: source changed during copy";
                            return false;
                        }

                        // Read at most 1 extra byte past expectedSize (total <= expectedSize + 1)
                        // to detect a source that grew beyond the size recorded at selection.
                        if (fileWritten == expectedSize)
                        {
                            byte[] probe = new byte[1];
                            if (input.Read(probe, 0, 1) > 0)
                            {
                                errorReason = "recovery stopped: source changed during copy";
                                return false;
                            }
                        }

                        bytesWritten = fileWritten;
                    }
                }
                return true;
            }
            catch (Exception ex)
            {
                errorReason = "recovery skipped: copy failed (" + SanitizeWarningText(ex.Message, 120) + ")";
                return false;
            }
        }

        internal static string FormatByteSize(long bytes)
        {
            if (bytes < 0L) bytes = 0L;
            const long KiB = 1024L;
            const long MiB = 1024L * 1024L;
            const long GiB = 1024L * 1024L * 1024L;
            if (bytes >= GiB)
                return ((double)bytes / (double)GiB).ToString("0.##", CultureInfo.InvariantCulture) + " GiB";
            if (bytes >= MiB)
                return ((double)bytes / (double)MiB).ToString("0.##", CultureInfo.InvariantCulture) + " MiB";
            if (bytes >= KiB)
                return ((double)bytes / (double)KiB).ToString("0.##", CultureInfo.InvariantCulture) + " KiB";
            return bytes.ToString(CultureInfo.InvariantCulture) + " bytes";
        }

        internal static long ComputeEffectiveGrowthCapBytes(long copiedBytes)
        {
            if (copiedBytes < 0L) copiedBytes = 0L;
            long hardCap = GetEffectiveMaxPrivateDirGrowthCapBytes();
            long overCopy = GetEffectiveMaxPrivateDirGrowthOverCopyBytes();
            long copyPlusMargin = copiedBytes > long.MaxValue - overCopy
                ? long.MaxValue
                : copiedBytes + overCopy;
            return copyPlusMargin < hardCap ? copyPlusMargin : hardCap;
        }

        private static bool TryGetAvailableFreeSpaceBytes(string directoryPath, out long availableBytes)
        {
            availableBytes = -1L;
#if INCLUDE_TESTS
            if (GetAvailableFreeSpaceBytesForTest != null)
            {
                long? testVal = GetAvailableFreeSpaceBytesForTest(directoryPath);
                if (!testVal.HasValue || testVal.Value < 0L)
                    return false;
                availableBytes = testVal.Value;
                return true;
            }
#endif
            try
            {
                ulong freeToCaller;
                ulong totalBytes;
                ulong totalFreeBytes;
                if (!GetDiskFreeSpaceExW(directoryPath, out freeToCaller, out totalBytes, out totalFreeBytes))
                    return false;
                availableBytes = freeToCaller > (ulong)long.MaxValue ? long.MaxValue : (long)freeToCaller;
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        internal static bool TryMeasurePrivateDirectorySize(
            string privateDir,
            PrivateDirIdentity expectedIdentity,
            SafeFileHandle privateDirHandle,
            long stopAboveBytes,
            out long totalBytes)
        {
            return TryMeasurePrivateDirectorySize(
                privateDir,
                expectedIdentity,
                privateDirHandle,
                stopAboveBytes,
                null,
                out totalBytes);
        }

        internal static bool TryMeasurePrivateDirectorySize(
            string privateDir,
            PrivateDirIdentity expectedIdentity,
            SafeFileHandle privateDirHandle,
            long stopAboveBytes,
            HashSet<string> retriedTransientEntries,
            out long totalBytes)
        {
            totalBytes = 0L;
            if (string.IsNullOrEmpty(privateDir) || expectedIdentity == null ||
                string.IsNullOrEmpty(expectedIdentity.FinalPath) ||
                privateDirHandle == null || privateDirHandle.IsInvalid)
                return false;

            BY_HANDLE_FILE_INFORMATION heldInfo;
            if (!GetFileInformationByHandle(privateDirHandle, out heldInfo))
                return false;

            string currentFinal = ResolveFinalPath(privateDir, privateDirHandle);
            if (!expectedIdentity.MatchesInfo(heldInfo, currentFinal))
                return false;

#if INCLUDE_TESTS
            if (MeasurePrivateDirSizeForTest != null)
            {
                long? testBytes = MeasurePrivateDirSizeForTest(privateDir);
                if (!testBytes.HasValue || testBytes.Value < 0L)
                    return false;
                totalBytes = testBytes.Value;
                return true;
            }
#endif

            int entriesSeen = 0;
            return MeasureDirectoryRecursive(
                privateDir,
                expectedIdentity.FinalPath,
                0,
                stopAboveBytes,
                retriedTransientEntries,
                ref entriesSeen,
                ref totalBytes);
        }

        private static string NormalizeMeasureEntryKey(string entry)
        {
            if (string.IsNullOrEmpty(entry))
                return null;
            try { return Path.GetFullPath(entry).TrimEnd('\\', '/'); }
            catch (Exception) { return entry.TrimEnd('\\', '/'); }
        }

        private static SafeFileHandle OpenMeasureEntryHandle(string entry, out int win32Error)
        {
#if INCLUDE_TESTS
            if (FailMeasureEntryOpenWin32ErrorForTest != null)
            {
                int? injected = FailMeasureEntryOpenWin32ErrorForTest(entry);
                if (injected.HasValue)
                {
                    win32Error = injected.Value;
                    return null;
                }
            }
#endif
            return OpenPathHandle(entry, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, false, out win32Error);
        }

        private static bool MeasureDirectoryRecursive(
            string dirPath,
            string expectedPrivateFinalPath,
            int depth,
            long stopAboveBytes,
            HashSet<string> retriedTransientEntries,
            ref int entriesSeen,
            ref long totalBytes)
        {
            if (depth > MaxPrivateCleanupDepth)
                return false;

            try
            {
                foreach (string entry in Directory.EnumerateFileSystemEntries(dirPath, "*", SearchOption.TopDirectoryOnly))
                {
                    entriesSeen++;
                    if (entriesSeen > MaxDirectoryEntriesScanned)
                        return false;

                    int err;
                    using (SafeFileHandle h = OpenMeasureEntryHandle(entry, out err))
                    {
                        if (h == null)
                        {
                            // Ignore only an entry that disappeared between enumeration and open.
                            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                                continue;

                            // During polling (retriedTransientEntries != null), tolerate a single
                            // ERROR_ACCESS_DENIED or ERROR_DELETE_PENDING per entry name so it is
                            // retried on the next tick; a second failure stops replay. Post-exit
                            // final measurement passes null (strict, no exceptions).
                            if (retriedTransientEntries != null &&
                                (err == ERROR_ACCESS_DENIED || err == ERROR_DELETE_PENDING))
                            {
                                string entryKey = NormalizeMeasureEntryKey(entry);
                                if (string.IsNullOrEmpty(entryKey) ||
                                    retriedTransientEntries.Contains(entryKey) ||
                                    retriedTransientEntries.Count >= MaxDirectoryEntriesScanned)
                                    return false;
                                retriedTransientEntries.Add(entryKey);
                                continue;
                            }

                            return false;
                        }

                        BY_HANDLE_FILE_INFORMATION info;
                        if (!GetFileInformationByHandle(h, out info))
                            return false;
                        if ((info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0)
                            return false;

                        string entryFinal = ResolveFinalPath(entry, h);
                        if (!IsStrictlyInsideFinalPath(entryFinal, expectedPrivateFinalPath))
                            return false;

                        if ((info.FileAttributes & (uint)FileAttributes.Directory) != 0)
                        {
                            if (!MeasureDirectoryRecursive(
                                entry,
                                expectedPrivateFinalPath,
                                depth + 1,
                                stopAboveBytes,
                                retriedTransientEntries,
                                ref entriesSeen,
                                ref totalBytes))
                                return false;
                            if (totalBytes > stopAboveBytes)
                                return true;
                        }
                        else
                        {
                            long len;
                            if (!NativeMethods.GetFileSizeEx(h, out len) || len < 0L)
                                return false;
                            if (len > 0L)
                            {
                                totalBytes = len > long.MaxValue - totalBytes ? long.MaxValue : totalBytes + len;
                                if (totalBytes > stopAboveBytes)
                                    return true;
                            }
                        }
                    }
                }
                return true;
            }
            catch (DirectoryNotFoundException)
            {
                return depth > 0;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static void TryReadFallbackMetadataNoReparse(string path, out long size, out DateTime writeUtc)
        {
            size = -1L;
            writeUtc = DateTime.MinValue;
            try
            {
                int err;
                using (SafeFileHandle h = OpenPathHandle(path, FILE_READ_ATTRIBUTES, false, out err))
                {
                    if (h != null)
                    {
                        BY_HANDLE_FILE_INFORMATION info;
                        if (GetFileInformationByHandle(h, out info))
                        {
                            writeUtc = FileTimeToUtc(info.LastWriteTime);
                            bool isReparseOrDir = (info.FileAttributes & (uint)(FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0;
                            if (!isReparseOrDir)
                                size = ((long)info.FileSizeHigh << 32) | (long)info.FileSizeLow;
                        }
                    }
                }
            }
            catch { }
        }

        private static DateTime FileTimeToUtc(System.Runtime.InteropServices.ComTypes.FILETIME ft)
        {
            long raw = ((long)(uint)ft.dwHighDateTime << 32) | (long)(uint)ft.dwLowDateTime;
            if (raw <= 0L)
                return DateTime.MinValue;
            try { return DateTime.FromFileTimeUtc(raw); }
            catch (ArgumentOutOfRangeException) { return DateTime.MinValue; }
        }

        private static long GetEffectiveMaxDatabaseBytes()
        {
#if INCLUDE_TESTS
            if (MaxDatabaseBytesForTest.HasValue) return MaxDatabaseBytesForTest.Value;
#endif
            return MaxDatabaseBytes;
        }

        private static long GetEffectiveMaxTotalCopyBytes()
        {
#if INCLUDE_TESTS
            if (MaxTotalCopyBytesForTest.HasValue) return MaxTotalCopyBytesForTest.Value;
#endif
            return MaxTotalCopyBytes;
        }

        private static int GetEffectiveMaxLogAndJrsFiles()
        {
#if INCLUDE_TESTS
            if (MaxLogAndJrsFilesForTest.HasValue) return MaxLogAndJrsFilesForTest.Value;
#endif
            return MaxLogAndJrsFiles;
        }

        private static int GetEffectiveMaxDirectoryEntriesScanned()
        {
#if INCLUDE_TESTS
            if (MaxDirectoryEntriesScannedForTest.HasValue) return MaxDirectoryEntriesScannedForTest.Value;
#endif
            return MaxDirectoryEntriesScanned;
        }

        private static int GetEffectiveEsentutlTimeoutMs()
        {
#if INCLUDE_TESTS
            if (EsentutlTimeoutMsForTest.HasValue) return EsentutlTimeoutMsForTest.Value;
#endif
            return EsentutlTimeoutMs;
        }

        private static int GetEffectiveGrowthPollIntervalMs()
        {
#if INCLUDE_TESTS
            if (GrowthPollIntervalMsForTest.HasValue) return GrowthPollIntervalMsForTest.Value;
#endif
            return GrowthPollIntervalMs;
        }

        private static int GetEffectiveStopConfirmTimeoutMs()
        {
#if INCLUDE_TESTS
            if (StopConfirmTimeoutMsForTest.HasValue) return StopConfirmTimeoutMsForTest.Value;
#endif
            return StopConfirmTimeoutMs;
        }

        private static long GetEffectiveMaxPrivateDirGrowthCapBytes()
        {
#if INCLUDE_TESTS
            if (MaxPrivateDirGrowthCapBytesForTest.HasValue) return MaxPrivateDirGrowthCapBytesForTest.Value;
#endif
            return MaxPrivateDirGrowthCapBytes;
        }

        private static long GetEffectiveMaxPrivateDirGrowthOverCopyBytes()
        {
#if INCLUDE_TESTS
            if (MaxPrivateDirGrowthOverCopyBytesForTest.HasValue) return MaxPrivateDirGrowthOverCopyBytesForTest.Value;
#endif
            return MaxPrivateDirGrowthOverCopyBytes;
        }
    }
}
