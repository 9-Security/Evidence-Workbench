using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Utils
{
    internal static partial class TreeSrumRecovery
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_BASIC_INFO
        {
            public long CreationTime;
            public long LastAccessTime;
            public long LastWriteTime;
            public long ChangeTime;
            public uint FileAttributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_DISPOSITION_INFO
        {
            public byte DeleteFile;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(
            SafeFileHandle hFile,
            int fileInformationClass,
            ref FILE_BASIC_INFO lpFileInformation,
            uint dwBufferSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(
            SafeFileHandle hFile,
            int fileInformationClass,
            ref FILE_DISPOSITION_INFO lpFileInformation,
            uint dwBufferSize);

        private sealed class IdentityChangedException : IOException
        {
            internal IdentityChangedException(string message) : base(message) { }
        }

        private sealed class HardLinkAttributeRefusedException : IOException
        {
            internal HardLinkAttributeRefusedException(string message) : base(message) { }
        }

        internal static string SanitizeWarningText(string text, int maxChars)
        {
            if (string.IsNullOrEmpty(text))
                return "";

            var sb = new StringBuilder(text.Length);
            bool lastSpace = false;
            for (int i = 0; i < text.Length; i++)
            {
                char ch = text[i];
                if (ch == '\r' || ch == '\n' || ch == '\t' || ch == ' ')
                {
                    if (!lastSpace && sb.Length > 0)
                    {
                        sb.Append(' ');
                        lastSpace = true;
                    }
                    continue;
                }
                lastSpace = false;

                if (char.IsHighSurrogate(ch))
                {
                    if (i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
                    {
                        UnicodeCategory cat = CharUnicodeInfo.GetUnicodeCategory(text, i);
                        if (IsUnsafeCategory(cat))
                            sb.Append('\uFFFD');
                        else
                        {
                            sb.Append(ch);
                            sb.Append(text[i + 1]);
                        }
                        i++;
                    }
                    else
                    {
                        sb.Append('\uFFFD');
                    }
                    continue;
                }
                if (char.IsLowSurrogate(ch))
                {
                    sb.Append('\uFFFD');
                    continue;
                }

                if (IsUnsafeCategory(char.GetUnicodeCategory(ch)))
                    sb.Append('\uFFFD');
                else
                    sb.Append(ch);
            }

            string clean = sb.ToString().Trim();
            if (maxChars <= 0 || clean.Length <= maxChars)
                return clean;

            int cut = maxChars > 3 ? maxChars - 3 : maxChars;
            if (cut > 0 && cut < clean.Length && char.IsHighSurrogate(clean[cut - 1]))
                cut--;
            return maxChars > 3 ? clean.Substring(0, cut) + "..." : clean.Substring(0, cut);
        }

        private static bool IsUnsafeCategory(UnicodeCategory category)
        {
            return category == UnicodeCategory.Control ||
                category == UnicodeCategory.Format ||
                category == UnicodeCategory.LineSeparator ||
                category == UnicodeCategory.ParagraphSeparator;
        }

        /// <summary>
        /// Cleanup used before DACL read-back and isolation verification have both passed.
        /// Never enumerates or deletes directory contents; only removes the folder itself
        /// through the identity-verified held handle if it is still empty.
        /// </summary>
        private static string CleanupUntrustedEmptyPrivateDirectory(
            string privateDir,
            ref SafeFileHandle privateDirHandle,
            PrivateDirIdentity expectedIdentity)
        {
            try
            {
                if (string.IsNullOrEmpty(privateDir))
                    return null;

                if (expectedIdentity == null || string.IsNullOrEmpty(expectedIdentity.FinalPath) ||
                    privateDirHandle == null || privateDirHandle.IsInvalid)
                {
                    string msg = "SRUM private recovery folder cleanup skipped (identity handle unavailable; not deleting): " +
                        SanitizeWarningText(privateDir, 260);
                    Logger.Warning("TreeSrumRecovery: " + msg);
                    return msg;
                }

                string identityReason;
                bool alreadyGone;
                if (!VerifyPrivateDirectoryIdentity(privateDir, privateDirHandle, expectedIdentity, true, out alreadyGone, out identityReason))
                {
                    string msg = "SRUM private recovery folder cleanup skipped: identity changed (" +
                        SanitizeWarningText(identityReason, 120) + "); not deleting " +
                        SanitizeWarningText(privateDir, 260);
                    Logger.Warning("TreeSrumRecovery: " + msg);
                    return msg;
                }
                if (alreadyGone)
                    return null;

                var disp = new FILE_DISPOSITION_INFO { DeleteFile = 1 };
                if (!SetFileInformationByHandle(
                    privateDirHandle,
                    FileDispositionInfo,
                    ref disp,
                    (uint)Marshal.SizeOf(typeof(FILE_DISPOSITION_INFO))))
                {
                    int win32 = Marshal.GetLastWin32Error();
                    string detail = win32 == ERROR_DIR_NOT_EMPTY
                        ? "folder is not empty; contents left untouched"
                        : ("Win32=" + win32.ToString(CultureInfo.InvariantCulture));
                    string msg = "SRUM private recovery folder was left behind (" + detail + "): " +
                        SanitizeWarningText(privateDir, 260);
                    Logger.Warning("TreeSrumRecovery: " + msg);
                    return msg;
                }

                privateDirHandle.Dispose();
                privateDirHandle = null;
                return null;
            }
            catch (Exception ex)
            {
                string msg = "SRUM private recovery folder was left behind (empty-only cleanup failed: " +
                    SanitizeWarningText(ex.Message, 120) + "): " + SanitizeWarningText(privateDir, 260);
                Logger.Warning("TreeSrumRecovery: " + msg);
                return msg;
            }
            finally
            {
                if (privateDirHandle != null)
                {
                    privateDirHandle.Dispose();
                    privateDirHandle = null;
                }
            }
        }

        private static string CleanupPrivateDirectory(
            string privateDir,
            ref SafeFileHandle privateDirHandle,
            PrivateDirIdentity expectedIdentity)
        {
            try
            {
                if (string.IsNullOrEmpty(privateDir))
                    return null;

                if (expectedIdentity == null || string.IsNullOrEmpty(expectedIdentity.FinalPath))
                {
                    string msg = "SRUM private recovery copy was left behind (identity handle unavailable; not deleting): " +
                        SanitizeWarningText(privateDir, 260);
                    Logger.Warning("TreeSrumRecovery: " + msg);
                    return msg;
                }

                for (int attempt = 0; attempt < 4; attempt++)
                {
                    try
                    {
                        // If a prior retry closed the handle, re-acquire with DELETE and without
                        // FILE_SHARE_DELETE before verifying identity and emptying remaining files.
                        if (privateDirHandle == null || privateDirHandle.IsInvalid)
                        {
                            int reopenErr;
                            SafeFileHandle reacquired = OpenPathHandle(
                                privateDir,
                                DELETE | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                                FILE_SHARE_READ_WRITE,
                                false,
                                out reopenErr);
                            if (reacquired == null)
                            {
                                if (reopenErr == ERROR_FILE_NOT_FOUND || reopenErr == ERROR_PATH_NOT_FOUND)
                                    return null;
                                throw new IOException("Could not re-open private directory for cleanup (Win32=" + reopenErr + ").");
                            }
                            privateDirHandle = reacquired;
                        }

                        string identityReason;
                        bool alreadyGone;
                        if (!VerifyPrivateDirectoryIdentity(privateDir, privateDirHandle, expectedIdentity, true, out alreadyGone, out identityReason))
                        {
                            string msg = "SRUM private recovery folder cleanup skipped: identity changed (" +
                                SanitizeWarningText(identityReason, 120) + "); not deleting " +
                                SanitizeWarningText(privateDir, 260);
                            Logger.Warning("TreeSrumRecovery: " + msg);
                            return msg;
                        }
                        if (alreadyGone)
                            return null;

                        // 1. Delete all files and subdirectories inside first (identity-checked, through handles).
                        bool rootReadOnly;
                        DeleteDirectoryContentsVerified(privateDir, privateDir, privateDirHandle, expectedIdentity, 0, out rootReadOnly);

                        if (rootReadOnly)
                        {
                            ClearReadOnlyOnVerifiedHandle(
                                privateDir,
                                expectedIdentity.VolumeSerialNumber,
                                expectedIdentity.FileIndexHigh,
                                expectedIdentity.FileIndexLow,
                                expectedIdentity.FinalPath,
                                expectedIdentity.FinalPath,
                                true,
                                true);
                        }

                        // 2. Re-verify identity and mark the now-empty root folder for deletion directly
                        //    through the held handle (which already holds DELETE without FILE_SHARE_DELETE),
                        //    then close it so deletion completes without any reopen window.
                        if (!VerifyPrivateDirectoryIdentity(privateDir, privateDirHandle, expectedIdentity, true, out alreadyGone, out identityReason))
                            throw new IdentityChangedException("private folder identity changed before handle deletion (" + identityReason + ")");
                        if (alreadyGone)
                            return null;

                        var disp = new FILE_DISPOSITION_INFO { DeleteFile = 1 };
                        if (!SetFileInformationByHandle(
                            privateDirHandle,
                            FileDispositionInfo,
                            ref disp,
                            (uint)Marshal.SizeOf(typeof(FILE_DISPOSITION_INFO))))
                        {
                            throw new IOException("SetFileInformationByHandle(FileDispositionInfo) failed removing private folder (Win32=" + Marshal.GetLastWin32Error() + ").");
                        }

                        privateDirHandle.Dispose();
                        privateDirHandle = null;
                        return null;
                    }
                    catch (IdentityChangedException ex)
                    {
                        string msg = "SRUM private recovery folder cleanup skipped: " +
                            SanitizeWarningText(ex.Message, 160) + "; not deleting " +
                            SanitizeWarningText(privateDir, 260);
                        Logger.Warning("TreeSrumRecovery: " + msg);
                        return msg;
                    }
                    catch (HardLinkAttributeRefusedException ex)
                    {
                        string msg = "SRUM private recovery copy was left behind (" +
                            SanitizeWarningText(ex.Message, 160) + "): " +
                            SanitizeWarningText(privateDir, 260);
                        Logger.Warning("TreeSrumRecovery: " + msg);
                        return msg;
                    }
                    catch (Exception ex)
                    {
                        if (attempt < 3)
                        {
                            Thread.Sleep(100);
                            continue;
                        }
                        string safeDir = SanitizeWarningText(privateDir, 260);
                        string safeErr = SanitizeWarningText(ex.Message, 120);
                        string msg = "SRUM private recovery copy was left behind (cleanup failed after retries: " +
                            safeErr + "): " + safeDir;
                        Logger.Warning("TreeSrumRecovery: " + msg);
                        return msg;
                    }
                }
                return null;
            }
            finally
            {
                if (privateDirHandle != null)
                {
                    privateDirHandle.Dispose();
                    privateDirHandle = null;
                }
            }
        }

        private static bool VerifyPrivateDirectoryIdentity(
            string privateDir,
            SafeFileHandle privateDirHandle,
            PrivateDirIdentity expected,
            bool allowMissing,
            out bool alreadyGone,
            out string reason)
        {
            alreadyGone = false;
            reason = null;

            if (expected == null || string.IsNullOrEmpty(expected.FinalPath))
            {
                reason = "recorded private directory identity is missing";
                return false;
            }

            if (privateDirHandle == null || privateDirHandle.IsInvalid)
            {
                reason = "held directory handle is unavailable";
                return false;
            }

            BY_HANDLE_FILE_INFORMATION heldInfo;
            if (!GetFileInformationByHandle(privateDirHandle, out heldInfo))
            {
                reason = "could not read held directory metadata";
                return false;
            }
            if ((heldInfo.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0 ||
                (heldInfo.FileAttributes & (uint)FileAttributes.Directory) == 0)
            {
                reason = "held directory attributes changed";
                return false;
            }
            if (heldInfo.VolumeSerialNumber != expected.VolumeSerialNumber ||
                heldInfo.FileIndexHigh != expected.FileIndexHigh ||
                heldInfo.FileIndexLow != expected.FileIndexLow)
            {
                reason = "held directory file identity changed";
                return false;
            }

            string handleFinal = ResolveFinalPath(privateDir, privateDirHandle);
            if (string.IsNullOrEmpty(handleFinal) ||
                !string.Equals(handleFinal, expected.FinalPath, StringComparison.OrdinalIgnoreCase))
            {
                reason = "held directory final path changed";
                return false;
            }

            int err;
            using (SafeFileHandle fresh = OpenPathHandle(privateDir, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, false, out err))
            {
                if (fresh == null)
                {
                    if (allowMissing && (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND))
                    {
                        alreadyGone = true;
                        return true;
                    }
                    reason = (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                        ? "private directory disappeared"
                        : "could not re-open private directory";
                    return false;
                }

                BY_HANDLE_FILE_INFORMATION freshInfo;
                if (!GetFileInformationByHandle(fresh, out freshInfo))
                {
                    reason = "could not read private directory metadata";
                    return false;
                }
                if ((freshInfo.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0 ||
                    (freshInfo.FileAttributes & (uint)FileAttributes.Directory) == 0)
                {
                    reason = "private directory became a reparse point or non-directory";
                    return false;
                }
                if (freshInfo.VolumeSerialNumber != expected.VolumeSerialNumber ||
                    freshInfo.FileIndexHigh != expected.FileIndexHigh ||
                    freshInfo.FileIndexLow != expected.FileIndexLow)
                {
                    reason = "private directory file identity changed";
                    return false;
                }

                string freshFinal = ResolveFinalPath(privateDir, fresh);
                if (string.IsNullOrEmpty(freshFinal) ||
                    !string.Equals(freshFinal, expected.FinalPath, StringComparison.OrdinalIgnoreCase))
                {
                    reason = "private directory path identity changed";
                    return false;
                }
            }

            return true;
        }

        private static void DeleteDirectoryContentsVerified(
            string currentDir,
            string rootPrivateDir,
            SafeFileHandle privateDirHandle,
            PrivateDirIdentity expectedIdentity,
            int depth,
            out bool currentReadOnly)
        {
            currentReadOnly = false;
            if (depth > MaxPrivateCleanupDepth)
                throw new IdentityChangedException("directory depth exceeded limit");

            EnsureRootIdentityUnchanged(rootPrivateDir, privateDirHandle, expectedIdentity);

            int err;
            using (SafeFileHandle dirHandle = OpenPathHandle(currentDir, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, false, out err))
            {
                if (dirHandle == null)
                {
                    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                        return;
                    throw new IOException("Could not open directory for verified cleanup.");
                }

                BY_HANDLE_FILE_INFORMATION dirInfo;
                if (!GetFileInformationByHandle(dirHandle, out dirInfo))
                    throw new IOException("Could not read directory metadata during cleanup.");
                if ((dirInfo.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0)
                    throw new IdentityChangedException("reparse point encountered in private SRUM folder");
                if ((dirInfo.FileAttributes & (uint)FileAttributes.Directory) == 0)
                    throw new IdentityChangedException("directory changed to non-directory in private SRUM folder");

                string dirFinal = ResolveFinalPath(currentDir, dirHandle);
                bool pathMatches = depth == 0
                    ? expectedIdentity.MatchesInfo(dirInfo, dirFinal)
                    : IsStrictlyInsideFinalPath(dirFinal, expectedIdentity.FinalPath);
                if (!pathMatches)
                    throw new IdentityChangedException("directory final path is outside private SRUM folder");

                currentReadOnly = (dirInfo.FileAttributes & (uint)FileAttributes.ReadOnly) != 0;
            }

            foreach (string entryPath in Directory.EnumerateFileSystemEntries(currentDir, "*", SearchOption.TopDirectoryOnly))
            {
                EnsureRootIdentityUnchanged(rootPrivateDir, privateDirHandle, expectedIdentity);

                bool isDir;
                bool isReadOnly;
                uint entryVol;
                uint entryIdxHi;
                uint entryIdxLo;
                string entryFinal;

                using (SafeFileHandle entryHandle = OpenPathHandle(entryPath, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, false, out err))
                {
                    if (entryHandle == null)
                    {
                        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                            continue;
                        throw new IOException("Could not verify entry identity during cleanup.");
                    }

                    BY_HANDLE_FILE_INFORMATION entryInfo;
                    if (!GetFileInformationByHandle(entryHandle, out entryInfo))
                        throw new IOException("Could not read entry metadata during cleanup.");
                    if ((entryInfo.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0)
                        throw new IdentityChangedException("reparse point encountered in private SRUM folder");

                    entryFinal = ResolveFinalPath(entryPath, entryHandle);
                    if (!IsStrictlyInsideFinalPath(entryFinal, expectedIdentity.FinalPath))
                        throw new IdentityChangedException("entry final path is outside private SRUM folder");

                    isDir = (entryInfo.FileAttributes & (uint)FileAttributes.Directory) != 0;
                    isReadOnly = (entryInfo.FileAttributes & (uint)FileAttributes.ReadOnly) != 0;
                    entryVol = entryInfo.VolumeSerialNumber;
                    entryIdxHi = entryInfo.FileIndexHigh;
                    entryIdxLo = entryInfo.FileIndexLow;
                }

                if (isDir)
                {
                    bool subReadOnly;
                    DeleteDirectoryContentsVerified(entryPath, rootPrivateDir, privateDirHandle, expectedIdentity, depth + 1, out subReadOnly);
                    if (isReadOnly || subReadOnly)
                    {
                        ClearReadOnlyOnVerifiedHandle(
                            entryPath,
                            entryVol,
                            entryIdxHi,
                            entryIdxLo,
                            entryFinal,
                            expectedIdentity.FinalPath,
                            false,
                            true);
                    }
                    EnsureRootIdentityUnchanged(rootPrivateDir, privateDirHandle, expectedIdentity);
                    DeleteEntryByVerifiedHandle(
                        entryPath,
                        entryVol,
                        entryIdxHi,
                        entryIdxLo,
                        entryFinal,
                        expectedIdentity.FinalPath,
                        true);
                }
                else
                {
                    if (isReadOnly)
                    {
                        ClearReadOnlyOnVerifiedHandle(
                            entryPath,
                            entryVol,
                            entryIdxHi,
                            entryIdxLo,
                            entryFinal,
                            expectedIdentity.FinalPath,
                            false,
                            false);
                    }
                    EnsureRootIdentityUnchanged(rootPrivateDir, privateDirHandle, expectedIdentity);
                    DeleteEntryByVerifiedHandle(
                        entryPath,
                        entryVol,
                        entryIdxHi,
                        entryIdxLo,
                        entryFinal,
                        expectedIdentity.FinalPath,
                        false);
                }
            }
        }

        private static void EnsureRootIdentityUnchanged(
            string rootPrivateDir,
            SafeFileHandle privateDirHandle,
            PrivateDirIdentity expectedIdentity)
        {
            if (privateDirHandle == null || privateDirHandle.IsInvalid || expectedIdentity == null)
                throw new IdentityChangedException("private folder handle unavailable during cleanup");

            BY_HANDLE_FILE_INFORMATION heldInfo;
            if (!GetFileInformationByHandle(privateDirHandle, out heldInfo))
                throw new IdentityChangedException("could not verify held private folder metadata during cleanup");

            string currentFinal = ResolveFinalPath(rootPrivateDir, privateDirHandle);
            if (!expectedIdentity.MatchesInfo(heldInfo, currentFinal))
                throw new IdentityChangedException("private folder final path or identity changed during cleanup");
        }

        private static void ClearReadOnlyOnVerifiedHandle(
            string targetPath,
            uint expectedVolumeSerial,
            uint expectedFileIndexHigh,
            uint expectedFileIndexLow,
            string expectedEntryFinalPath,
            string expectedRootFinalPath,
            bool isPrivateRootDir,
            bool expectDirectory)
        {
            int err;
            using (SafeFileHandle h = OpenPathHandle(targetPath, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, FILE_SHARE_ALL, false, out err))
            {
                if (h == null)
                {
                    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                        return;
                    throw new IOException("Could not open verified handle to clear ReadOnly attribute.");
                }

                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(h, out info))
                    throw new IOException("Could not read attributes on verified handle.");
                if ((info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0)
                    throw new IdentityChangedException("reparse point encountered before attribute change");

                bool isDir = (info.FileAttributes & (uint)FileAttributes.Directory) != 0;
                if (isDir != expectDirectory)
                    throw new IdentityChangedException("entry type changed before attribute change");
                if (info.VolumeSerialNumber != expectedVolumeSerial ||
                    info.FileIndexHigh != expectedFileIndexHigh ||
                    info.FileIndexLow != expectedFileIndexLow)
                    throw new IdentityChangedException("entry identity changed before attribute change");

                string finalPath = ResolveFinalPath(targetPath, h);
                bool inside = isPrivateRootDir
                    ? string.Equals(finalPath, expectedRootFinalPath, StringComparison.OrdinalIgnoreCase)
                    : (string.Equals(finalPath, expectedEntryFinalPath, StringComparison.OrdinalIgnoreCase) &&
                        IsStrictlyInsideFinalPath(finalPath, expectedRootFinalPath));
                if (!inside)
                    throw new IdentityChangedException("refused to change attributes of entry outside private SRUM folder");

                if ((info.FileAttributes & (uint)FileAttributes.ReadOnly) == 0)
                    return;

                if (!isDir && info.NumberOfLinks > 1u)
                {
                    throw new HardLinkAttributeRefusedException(
                        "refused to change attributes of hard-linked file (" +
                        info.NumberOfLinks.ToString(CultureInfo.InvariantCulture) + " links)");
                }

                uint newAttrs = info.FileAttributes & ~(uint)FileAttributes.ReadOnly;
                if (newAttrs == 0u)
                    newAttrs = (uint)FileAttributes.Normal;

                var basic = new FILE_BASIC_INFO();
                basic.FileAttributes = newAttrs;
                if (!SetFileInformationByHandle(h, FileBasicInfo, ref basic, (uint)Marshal.SizeOf(typeof(FILE_BASIC_INFO))))
                    throw new IOException("SetFileInformationByHandle failed clearing ReadOnly attribute (Win32=" + Marshal.GetLastWin32Error() + ").");
            }
        }

        private static void DeleteEntryByVerifiedHandle(
            string entryPath,
            uint expectedVolumeSerial,
            uint expectedFileIndexHigh,
            uint expectedFileIndexLow,
            string expectedEntryFinalPath,
            string expectedRootFinalPath,
            bool expectDirectory)
        {
            int err;
            using (SafeFileHandle h = OpenPathHandle(entryPath, FILE_READ_ATTRIBUTES | DELETE, FILE_SHARE_READ_WRITE, false, out err))
            {
                if (h == null)
                {
                    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                        return;
                    throw new IOException("Could not open entry for handle deletion (Win32=" + err + ").");
                }

                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(h, out info))
                    throw new IOException("Could not read entry metadata before deletion.");
                if ((info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0)
                    throw new IdentityChangedException("reparse point encountered before deletion");
                bool isDir = (info.FileAttributes & (uint)FileAttributes.Directory) != 0;
                if (isDir != expectDirectory)
                    throw new IdentityChangedException("entry type changed before deletion");
                if (info.VolumeSerialNumber != expectedVolumeSerial ||
                    info.FileIndexHigh != expectedFileIndexHigh ||
                    info.FileIndexLow != expectedFileIndexLow)
                    throw new IdentityChangedException("entry identity changed before deletion");

                string finalPath = ResolveFinalPath(entryPath, h);
                if (string.IsNullOrEmpty(finalPath) ||
                    !string.Equals(finalPath, expectedEntryFinalPath, StringComparison.OrdinalIgnoreCase) ||
                    !IsStrictlyInsideFinalPath(finalPath, expectedRootFinalPath))
                    throw new IdentityChangedException("entry final path changed or escaped private SRUM folder before deletion");

                var disp = new FILE_DISPOSITION_INFO { DeleteFile = 1 };
                if (!SetFileInformationByHandle(h, FileDispositionInfo, ref disp, (uint)Marshal.SizeOf(typeof(FILE_DISPOSITION_INFO))))
                    throw new IOException("SetFileInformationByHandle(FileDispositionInfo) failed (Win32=" + Marshal.GetLastWin32Error() + ").");
            }
        }
    }
}
