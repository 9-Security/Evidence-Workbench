using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using IR_Collect.MFT;

namespace IR_Collect.Utils
{
    internal static partial class TreeSrumRecovery
    {
        private const uint FILE_LIST_DIRECTORY = 0x00000001u;
        private const uint FILE_READ_ATTRIBUTES = 0x00000080u;
        private const uint FILE_WRITE_ATTRIBUTES = 0x00000100u;
        private const uint DELETE = 0x00010000u;
        private const uint READ_CONTROL = 0x00020000u;
        private const uint SYNCHRONIZE = 0x00100000u;
        private const uint FILE_SHARE_READ = 0x00000001u;
        private const uint FILE_SHARE_WRITE = 0x00000002u;
        private const uint FILE_SHARE_DELETE = 0x00000004u;
        private const uint FILE_SHARE_READ_WRITE = FILE_SHARE_READ | FILE_SHARE_WRITE;
        private const uint FILE_SHARE_ALL = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        private const uint OPEN_EXISTING = 3u;
        private const uint FILE_CREATE = 0x00000002u;
        private const uint FILE_DIRECTORY_FILE = 0x00000001u;
        private const uint FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020u;
        private const uint FILE_OPEN_REPARSE_POINT = 0x00200000u;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000u;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000u;
        private const uint FILE_ATTRIBUTE_DIRECTORY_FLAG = 0x00000010u;
        private const uint OBJ_CASE_INSENSITIVE = 0x00000040u;
        private const uint OBJ_DONT_REPARSE = 0x00001000u;
        private const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFFu;
        private const uint STATUS_SUCCESS = 0x00000000u;
        private const uint STATUS_INVALID_PARAMETER = 0xC000000Du;
        private const uint STATUS_OBJECT_NAME_COLLISION = 0xC0000035u;
        private const uint STATUS_REPARSE_POINT_ENCOUNTERED = 0xC000050Bu;
        private const int FileBasicInfo = 0;
        private const int FileDispositionInfo = 4;
        private const int ERROR_FILE_NOT_FOUND = 2;
        private const int ERROR_PATH_NOT_FOUND = 3;
        private const int ERROR_ACCESS_DENIED = 5;
        private const int ERROR_INSUFFICIENT_BUFFER = 122;
        private const int ERROR_DIR_NOT_EMPTY = 145;
        private const int ERROR_DELETE_PENDING = 303;
        private const int MaxPrivateCleanupDepth = 16;

        [StructLayout(LayoutKind.Sequential)]
        internal struct BY_HANDLE_FILE_INFORMATION
        {
            public uint FileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(
            SafeFileHandle hFile,
            out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFileAttributesW(string lpFileName);

        internal sealed class PrivateDirIdentity
        {
            internal readonly uint VolumeSerialNumber;
            internal readonly uint FileIndexHigh;
            internal readonly uint FileIndexLow;
            internal readonly string FinalPath;

            internal PrivateDirIdentity(
                uint volumeSerialNumber,
                uint fileIndexHigh,
                uint fileIndexLow,
                string finalPath)
            {
                VolumeSerialNumber = volumeSerialNumber;
                FileIndexHigh = fileIndexHigh;
                FileIndexLow = fileIndexLow;
                FinalPath = finalPath;
            }

            internal bool MatchesInfo(BY_HANDLE_FILE_INFORMATION info, string finalPath)
            {
                if ((info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0)
                    return false;
                if ((info.FileAttributes & (uint)FileAttributes.Directory) == 0)
                    return false;
                if (info.VolumeSerialNumber != VolumeSerialNumber ||
                    info.FileIndexHigh != FileIndexHigh ||
                    info.FileIndexLow != FileIndexLow)
                    return false;
                return !string.IsNullOrEmpty(finalPath) &&
                    string.Equals(finalPath, FinalPath, StringComparison.OrdinalIgnoreCase);
            }
        }

        internal static string NormalizeFinalPath(string finalPath)
        {
            if (string.IsNullOrWhiteSpace(finalPath))
                return null;
            string norm = finalPath.Replace('/', '\\');
            if (norm.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                norm = @"\\" + norm.Substring(8);
            else if (norm.StartsWith(@"\\?\", StringComparison.Ordinal))
                norm = norm.Substring(4);
            norm = norm.TrimEnd('\\');
            return norm.Length == 0 ? null : norm;
        }

        internal static bool IsSameOrChildFinalPath(string candidateFinal, string rootFinal)
        {
            string cand = NormalizeFinalPath(candidateFinal);
            string root = NormalizeFinalPath(rootFinal);
            if (string.IsNullOrEmpty(cand) || string.IsNullOrEmpty(root))
                return true;
            if (string.Equals(cand, root, StringComparison.OrdinalIgnoreCase))
                return true;
            return cand.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase);
        }

        internal static bool IsStrictlyInsideFinalPath(string candidateFinal, string rootFinal)
        {
            string cand = NormalizeFinalPath(candidateFinal);
            string root = NormalizeFinalPath(rootFinal);
            if (string.IsNullOrEmpty(cand) || string.IsNullOrEmpty(root))
                return false;
            return cand.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase);
        }

        internal static string GetRealFinalPathByHandle(SafeFileHandle handle)
        {
            if (handle == null || handle.IsInvalid)
                return null;
            var sb = new StringBuilder(32768);
            uint n = NativeMethods.GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 2u);
            if (n == 0u || n >= (uint)sb.Capacity)
                return null;
            return NormalizeFinalPath(sb.ToString());
        }

        private static string ResolveFinalPath(string logicalPath, SafeFileHandle handle)
        {
#if INCLUDE_TESTS
            if (GetFinalPathForTest != null)
                return NormalizeFinalPath(GetFinalPathForTest(logicalPath, handle));
#endif
            return GetRealFinalPathByHandle(handle);
        }

        private static SafeFileHandle OpenPathHandle(string path, uint desiredAccess, bool followReparse, out int win32Error)
        {
            return OpenPathHandle(path, desiredAccess, FILE_SHARE_ALL, followReparse, out win32Error);
        }

        private static SafeFileHandle OpenPathHandle(
            string path,
            uint desiredAccess,
            uint shareMode,
            bool followReparse,
            out int win32Error)
        {
            win32Error = 0;
            uint flags = FILE_FLAG_BACKUP_SEMANTICS | (followReparse ? 0u : FILE_FLAG_OPEN_REPARSE_POINT);
            SafeFileHandle handle = CreateFileW(
                path,
                desiredAccess,
                shareMode,
                IntPtr.Zero,
                OPEN_EXISTING,
                flags,
                IntPtr.Zero);
            if (handle == null || handle.IsInvalid)
            {
                win32Error = Marshal.GetLastWin32Error();
                if (handle != null) handle.Dispose();
                return null;
            }
            return handle;
        }

        private static bool TryResolveEvidenceFinalPaths(
            string sourceRoot,
            string sruDir,
            out string evidenceRootFinal,
            out string sruDirFinal,
            out string errorReason)
        {
            evidenceRootFinal = null;
            sruDirFinal = null;
            errorReason = null;

            int err;
            using (SafeFileHandle sruHandle = OpenPathHandle(sruDir, FILE_READ_ATTRIBUTES, true, out err))
            {
                if (sruHandle == null)
                {
                    errorReason = "recovery skipped: could not verify SRU evidence directory identity";
                    return false;
                }
                sruDirFinal = ResolveFinalPath(sruDir, sruHandle);
                if (string.IsNullOrEmpty(sruDirFinal))
                {
                    errorReason = "recovery skipped: could not resolve SRU evidence directory final path";
                    return false;
                }
            }

            if (!string.IsNullOrWhiteSpace(sourceRoot))
            {
                string fullSourceRoot;
                try { fullSourceRoot = Path.GetFullPath(sourceRoot); }
                catch (Exception)
                {
                    errorReason = "recovery skipped: invalid evidence root path";
                    return false;
                }
                using (SafeFileHandle evHandle = OpenPathHandle(fullSourceRoot, FILE_READ_ATTRIBUTES, true, out err))
                {
                    if (evHandle == null)
                    {
                        errorReason = "recovery skipped: could not verify evidence root directory identity";
                        return false;
                    }
                    evidenceRootFinal = ResolveFinalPath(fullSourceRoot, evHandle);
                    if (string.IsNullOrEmpty(evidenceRootFinal))
                    {
                        errorReason = "recovery skipped: could not resolve evidence root directory final path";
                        return false;
                    }
                }
            }

            return true;
        }

        private static bool TryValidateAndPrepareParentDirectory(
            string outputRoot,
            string evidenceRootFinal,
            string sruDirFinal,
            out string chosenParent,
            out string errorReason)
        {
            chosenParent = null;
            errorReason = null;

            string rawParent = !string.IsNullOrWhiteSpace(outputRoot) ? outputRoot : Path.GetTempPath();
            if (string.IsNullOrWhiteSpace(rawParent))
            {
                errorReason = "recovery skipped: private workspace parent directory is unavailable";
                return false;
            }

            string fullParent;
            try
            {
                fullParent = Path.GetFullPath(rawParent).TrimEnd('\\', '/');
                if (fullParent.Length == 2 && fullParent[1] == ':')
                    fullParent += "\\";
            }
            catch (Exception)
            {
                errorReason = "recovery skipped: invalid private workspace parent directory";
                return false;
            }

            if (fullParent.Length < 3 || !char.IsLetter(fullParent[0]) || fullParent[1] != ':' || fullParent[2] != '\\')
            {
                errorReason = "recovery skipped: private workspace parent must be on a local drive path";
                return false;
            }

            string root = fullParent.Substring(0, 3);
            string rest = fullParent.Length > 3 ? fullParent.Substring(3) : "";
            string[] segments = rest.Length > 0
                ? rest.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries)
                : new string[0];

            string current = root;
            string deepestExistingFinal = null;
            bool parentExists = false;

            for (int i = -1; i < segments.Length; i++)
            {
                if (i >= 0)
                    current = Path.Combine(current, segments[i]);

                int err;
                using (SafeFileHandle h = OpenPathHandle(current, FILE_READ_ATTRIBUTES, false, out err))
                {
                    if (h != null)
                    {
                        BY_HANDLE_FILE_INFORMATION info;
                        if (!GetFileInformationByHandle(h, out info))
                        {
                            errorReason = "recovery skipped: could not inspect private workspace parent metadata";
                            return false;
                        }
                        if ((info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0)
                        {
                            errorReason = "recovery skipped: private workspace parent or ancestor is a reparse point";
                            return false;
                        }
                        if ((info.FileAttributes & (uint)FileAttributes.Directory) == 0)
                        {
                            errorReason = "recovery skipped: private workspace parent or ancestor is not a directory";
                            return false;
                        }

                        deepestExistingFinal = ResolveFinalPath(current, h);
                        if (i == segments.Length - 1)
                            parentExists = true;
                    }
                    else if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                    {
                        break;
                    }
                    else if (err == ERROR_ACCESS_DENIED && i < segments.Length - 1)
                    {
                        uint attrs = GetFileAttributesW(current);
                        if (attrs == INVALID_FILE_ATTRIBUTES)
                        {
                            errorReason = "recovery skipped: could not verify private workspace ancestor attributes";
                            return false;
                        }
                        if ((attrs & (uint)FileAttributes.ReparsePoint) != 0)
                        {
                            errorReason = "recovery skipped: private workspace parent or ancestor is a reparse point";
                            return false;
                        }
                        if ((attrs & (uint)FileAttributes.Directory) == 0)
                        {
                            errorReason = "recovery skipped: private workspace parent or ancestor is not a directory";
                            return false;
                        }
                    }
                    else
                    {
                        errorReason = "recovery skipped: could not open private workspace parent or ancestor";
                        return false;
                    }
                }
            }

            if (string.IsNullOrEmpty(deepestExistingFinal))
            {
                errorReason = "recovery skipped: could not verify private workspace parent identity";
                return false;
            }

            if (IsSameOrChildFinalPath(deepestExistingFinal, sruDirFinal) ||
                (!string.IsNullOrEmpty(evidenceRootFinal) && IsSameOrChildFinalPath(deepestExistingFinal, evidenceRootFinal)))
            {
                errorReason = "recovery skipped: private workspace is not isolated from evidence";
                return false;
            }

            if (!parentExists)
            {
                try { Directory.CreateDirectory(fullParent); }
                catch (Exception ex)
                {
                    errorReason = "recovery skipped: could not create private workspace parent (" +
                        SanitizeWarningText(ex.Message, 120) + ")";
                    return false;
                }

                int err;
                using (SafeFileHandle h = OpenPathHandle(fullParent, FILE_READ_ATTRIBUTES, false, out err))
                {
                    if (h == null)
                    {
                        errorReason = "recovery skipped: could not verify created private workspace parent";
                        return false;
                    }
                    BY_HANDLE_FILE_INFORMATION info;
                    if (!GetFileInformationByHandle(h, out info) ||
                        (info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0 ||
                        (info.FileAttributes & (uint)FileAttributes.Directory) == 0)
                    {
                        errorReason = "recovery skipped: private workspace parent is not a valid local directory";
                        return false;
                    }
                    string parentFinal = ResolveFinalPath(fullParent, h);
                    if (string.IsNullOrEmpty(parentFinal) ||
                        IsSameOrChildFinalPath(parentFinal, sruDirFinal) ||
                        (!string.IsNullOrEmpty(evidenceRootFinal) && IsSameOrChildFinalPath(parentFinal, evidenceRootFinal)))
                    {
                        errorReason = "recovery skipped: private workspace is not isolated from evidence";
                        return false;
                    }
                }
            }

            chosenParent = fullParent;
            return true;
        }

        private static bool CreatePrivateDirectoryAtomic(
            string candidateDir,
            byte[] securityDescriptorBytes,
            out SafeFileHandle handle,
            out uint ntStatus)
        {
            handle = null;
            ntStatus = STATUS_INVALID_PARAMETER;

            if (string.IsNullOrWhiteSpace(candidateDir) || securityDescriptorBytes == null || securityDescriptorBytes.Length == 0)
                return false;

            string fullCandidate;
            try { fullCandidate = Path.GetFullPath(candidateDir).TrimEnd('\\', '/'); }
            catch (Exception) { return false; }

            if (fullCandidate.Length < 4 || !char.IsLetter(fullCandidate[0]) || fullCandidate[1] != ':' || fullCandidate[2] != '\\')
                return false;

            string ntPath = @"\??\" + fullCandidate;
            if (ntPath.Length > 32766)
                return false;

            IntPtr textPtr = IntPtr.Zero;
            IntPtr namePtr = IntPtr.Zero;
            IntPtr sdPtr = IntPtr.Zero;
            try
            {
                textPtr = Marshal.StringToHGlobalUni(ntPath);
                var unicode = new NativeMethods.ModuleUnicode
                {
                    Length = (ushort)(ntPath.Length * 2),
                    MaximumLength = (ushort)(ntPath.Length * 2 + 2),
                    Buffer = textPtr
                };
                namePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeMethods.ModuleUnicode)));
                Marshal.StructureToPtr(unicode, namePtr, false);

                sdPtr = Marshal.AllocHGlobal(securityDescriptorBytes.Length);
                Marshal.Copy(securityDescriptorBytes, 0, sdPtr, securityDescriptorBytes.Length);

                uint desiredAccess = DELETE | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
                uint createOptions = FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;

                uint status = InvokeNtCreateDirectory(
                    namePtr,
                    sdPtr,
                    OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
                    desiredAccess,
                    createOptions,
                    out handle);

                // No retry without OBJ_DONT_REPARSE: where the flag is not supported the create fails
                // and recovery is skipped with a warning (fail closed), as in the live module reader.

                ntStatus = status;
                if (status != STATUS_SUCCESS || handle == null || handle.IsInvalid)
                {
                    if (handle != null)
                    {
                        handle.Dispose();
                        handle = null;
                    }
                    return false;
                }
                return true;
            }
            finally
            {
                if (sdPtr != IntPtr.Zero) Marshal.FreeHGlobal(sdPtr);
                if (namePtr != IntPtr.Zero) Marshal.FreeHGlobal(namePtr);
                if (textPtr != IntPtr.Zero) Marshal.FreeHGlobal(textPtr);
            }
        }

        private static uint InvokeNtCreateDirectory(
            IntPtr namePtr,
            IntPtr sdPtr,
            uint objFlags,
            uint desiredAccess,
            uint createOptions,
            out SafeFileHandle handle)
        {
            var attrs = new NativeMethods.ModuleAttributes
            {
                Length = Marshal.SizeOf(typeof(NativeMethods.ModuleAttributes)),
                Root = IntPtr.Zero,
                Name = namePtr,
                Flags = objFlags,
                Security = sdPtr,
                Quality = IntPtr.Zero
            };
            NativeMethods.ModuleIo io;
            uint status = NativeMethods.NtCreateFile(
                out handle,
                desiredAccess,
                ref attrs,
                out io,
                IntPtr.Zero,
                FILE_ATTRIBUTE_DIRECTORY_FLAG,
                FILE_SHARE_READ_WRITE,
                FILE_CREATE,
                createOptions,
                IntPtr.Zero,
                0u);
            if (status != STATUS_SUCCESS && handle != null)
            {
                handle.Dispose();
                handle = null;
            }
            return status;
        }

        private static bool TryCreateAndVerifyPrivateDirectory(
            string parentDir,
            string evidenceRootFinal,
            string sruDirFinal,
            out string privateDir,
            out SafeFileHandle privateDirHandle,
            out PrivateDirIdentity privateDirIdentity,
            out bool privateDirCreated,
            out bool privateDirTrusted,
            out string errorReason)
        {
            privateDir = null;
            privateDirHandle = null;
            privateDirIdentity = null;
            privateDirCreated = false;
            privateDirTrusted = false;
            errorReason = null;

            string candidateDir = Path.Combine(parentDir, "srum_recovery_" + Guid.NewGuid().ToString("N"));

            SecurityIdentifier currentUserSid;
            List<SecurityIdentifier> expectedSids;
            byte[] sdBytes;
            try
            {
                expectedSids = GetExpectedPrivateDirectorySids(out currentUserSid);
                DirectorySecurity security = CreatePrivateDirectorySecurity(expectedSids);
                sdBytes = security.GetSecurityDescriptorBinaryForm();
            }
            catch (Exception ex)
            {
                errorReason = "recovery skipped: could not build protected private folder ACL (" +
                    SanitizeWarningText(ex.Message, 120) + ")";
                return false;
            }

#if INCLUDE_TESTS
            if (OnBeforeCreatePrivateDirForTest != null)
                OnBeforeCreatePrivateDirForTest(candidateDir);
#endif

            // Atomically create the private folder and acquire its held handle in a single NtCreateFile
            // call (FILE_CREATE fails if the name exists; no FILE_SHARE_DELETE prevents rename/delete).
            SafeFileHandle handle;
            uint ntStatus;
            if (!CreatePrivateDirectoryAtomic(candidateDir, sdBytes, out handle, out ntStatus))
            {
                if (ntStatus == STATUS_OBJECT_NAME_COLLISION)
                    errorReason = "recovery skipped: private recovery folder already exists";
                else if (ntStatus == STATUS_REPARSE_POINT_ENCOUNTERED)
                    errorReason = "recovery skipped: private workspace parent or ancestor is a reparse point";
                else
                    errorReason = "recovery skipped: could not create protected private folder (NTSTATUS=0x" +
                        ntStatus.ToString("X8", CultureInfo.InvariantCulture) + ")";
                return false;
            }

            privateDir = candidateDir;
            privateDirHandle = handle;
            privateDirCreated = true;

            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, out info) ||
                (info.FileAttributes & (uint)FileAttributes.ReparsePoint) != 0 ||
                (info.FileAttributes & (uint)FileAttributes.Directory) == 0)
            {
                errorReason = "recovery skipped: private folder is a reparse point or not a directory";
                return false;
            }

            string privFinal = ResolveFinalPath(candidateDir, handle);
            if (string.IsNullOrEmpty(privFinal))
            {
                errorReason = "recovery skipped: could not resolve private folder final path";
                return false;
            }

            privateDirIdentity = new PrivateDirIdentity(
                info.VolumeSerialNumber,
                info.FileIndexHigh,
                info.FileIndexLow,
                privFinal);

#if INCLUDE_TESTS
            if (OnAfterCreatePrivateDirForTest != null)
                OnAfterCreatePrivateDirForTest(candidateDir);
#endif

            if (IsSameOrChildFinalPath(privFinal, sruDirFinal) ||
                (!string.IsNullOrEmpty(evidenceRootFinal) && IsSameOrChildFinalPath(privFinal, evidenceRootFinal)))
            {
                errorReason = "recovery skipped: private workspace is not isolated from evidence";
                return false;
            }

            string daclReason;
            if (!VerifyPrivateDirectoryDacl(candidateDir, handle, currentUserSid, expectedSids, out daclReason))
            {
                errorReason = "recovery skipped: private folder ACL verification failed (" +
                    SanitizeWarningText(daclReason, 120) + ")";
                return false;
            }

            privateDirTrusted = true;
            return true;
        }
    }
}
