using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Utils
{
    /// <summary>
    /// Creates and publishes collection output files (ZIP, hash file) that only the output principals
    /// (<see cref="PrivateDirectory.OutputPrincipals"/>) can open. The protected DACL is part of the create call, so no
    /// other account can open the file first; the ZIP is published by renaming the handle that was hashed.
    /// </summary>
    internal static class PrivateOutputFile
    {
        private const uint GenericRead = 0x80000000, GenericWrite = 0x40000000;
        private const uint DeleteAccess = 0x10000, Synchronize = 0x100000, ReadAttributes = 0x80;
        private const uint CreateNewDisposition = 1, OpenExistingDisposition = 3;
        private const uint FileAttributeNormal = 0x80, OpenReparsePoint = 0x00200000;
        private const int FileRenameInfo = 3;

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            internal int Length;
            internal IntPtr Descriptor;
            internal int InheritHandle;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct HandleInfo
        {
            internal uint Attributes;
            internal uint CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
            internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            ref SecurityAttributes security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true, EntryPoint = "CreateFileW")]
        private static extern SafeFileHandle OpenFileW(string path, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out HandleInfo info);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, IntPtr info, uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, ref byte deleteFile, uint size);

        private const int FileDispositionInfo = 4;
        private const int SharingViolationError = 32;
        internal const int FileExistsError = 80, AlreadyExistsError = 183;
#if INCLUDE_TESTS
        internal static Action<string> BeforeRenameForTest;
        internal static int OpenForPublishSharingFailuresForTest;
        internal static bool FailSameFileForTest;
#endif

        internal static FileSecurity CreateFileSecurity()
        {
            bool elevated = PrivateDirectory.IsElevated();
            SecurityIdentifier owner;
            List<SecurityIdentifier> allowed = PrivateDirectory.OutputPrincipals(elevated, out owner);
            var security = new FileSecurity();
            security.SetAccessRuleProtection(true, false);
            foreach (SecurityIdentifier sid in allowed)
                security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
            if (elevated) security.SetOwner(owner);
            return security;
        }

        private static string Native(string full)
        {
            if (full.Length < 260) return full;
            return full.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + full.Substring(2) : @"\\?\" + full;
        }

        private static IOException Win32Failure(string what, string path, int error)
        {
            return new IOException(what + " (Win32 " + error + "): " + path, unchecked((int)0x80070000 | (error & 0xFFFF)));
        }

        /// <summary>Creates a new file for writing; fails when the name exists (never overwrites).</summary>
        internal static FileStream CreateNew(string path)
        {
            string full = Path.GetFullPath(path);
            byte[] descriptor = CreateFileSecurity().GetSecurityDescriptorBinaryForm();
            var pin = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
            SafeFileHandle handle;
            try
            {
                var security = new SecurityAttributes {
                    Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = pin.AddrOfPinnedObject()
                };
                handle = CreateFileW(Native(full), GenericWrite, 0, ref security, CreateNewDisposition, FileAttributeNormal, IntPtr.Zero);
            }
            finally { pin.Free(); }
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw Win32Failure("Cannot create private output file", full, error);
            }
            try { return new FileStream(handle, FileAccess.Write); }
            catch
            {
                handle.Dispose();
                throw;
            }
        }

        /// <summary>
        /// Replaces the DACL (and, when elevated, the owner) of a file that sits in a private folder with the protected
        /// private descriptor, so it keeps it after it is moved out of the folder.
        /// </summary>
#if INCLUDE_TESTS
        internal static bool FailProtectForTest;
#endif
        internal static void Protect(string path)
        {
#if INCLUDE_TESTS
            if (FailProtectForTest) throw new UnauthorizedAccessException("forced ZIP permission failure");
#endif
#if ANALYSIS_ONLY
            // .NET (Core) has no static File.SetAccessControl; FileSystemAclExtensions is its equivalent.
            new FileInfo(path).SetAccessControl(CreateFileSecurity());
#else
            File.SetAccessControl(path, CreateFileSecurity());
#endif
        }

        /// <summary>
        /// Opens a file to hash and publish it: read and DELETE access, sharing read only, so nobody can write, rename
        /// or delete it while the handle is open. Rename it with <see cref="RenameNoReplace"/>.
        /// </summary>
        internal static SafeFileHandle OpenForPublish(string path)
        {
            string full = Path.GetFullPath(path);
            // Antivirus or the indexer may still have the new file open: retry a sharing violation a few times.
            for (int attempt = 0; ; attempt++)
            {
                int error;
                SafeFileHandle handle = OpenFileW(Native(full), GenericRead | DeleteAccess | Synchronize, (uint)FileShare.Read,
                    IntPtr.Zero, OpenExistingDisposition, OpenReparsePoint, IntPtr.Zero);
                error = handle.IsInvalid ? Marshal.GetLastWin32Error() : 0;
#if INCLUDE_TESTS
                if (error == 0 && OpenForPublishSharingFailuresForTest > 0)
                {
                    OpenForPublishSharingFailuresForTest--;
                    handle.Dispose();
                    handle = new SafeFileHandle(new IntPtr(-1), true);
                    error = SharingViolationError;
                }
#endif
                if (error == 0) return handle;
                handle.Dispose();
                if (error != SharingViolationError || attempt >= 4) throw Win32Failure("Cannot open file to publish", full, error);
                System.Threading.Thread.Sleep(200);
            }
        }

        /// <summary>
        /// Creates a new private file for publishing by handle: write, read-attributes and DELETE access, no sharing.
        /// Write through <see cref="WriteAll"/>, then rename with <see cref="RenameNoReplace"/>.
        /// </summary>
        internal static SafeFileHandle CreateNewForPublish(string path)
        {
            string full = Path.GetFullPath(path);
            byte[] descriptor = CreateFileSecurity().GetSecurityDescriptorBinaryForm();
            var pin = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
            SafeFileHandle handle;
            try
            {
                var security = new SecurityAttributes {
                    Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = pin.AddrOfPinnedObject()
                };
                handle = CreateFileW(Native(full), GenericWrite | ReadAttributes | DeleteAccess, 0, ref security,
                    CreateNewDisposition, FileAttributeNormal, IntPtr.Zero);
            }
            finally { pin.Free(); }
            if (!handle.IsInvalid) return handle;
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw Win32Failure("Cannot create private output file", full, error);
        }

        /// <summary>Writes the bytes through a non-owning stream, so the handle stays open for the rename.</summary>
        internal static void WriteAll(SafeFileHandle handle, byte[] data)
        {
            using (var stream = new FileStream(new SafeFileHandle(handle.DangerousGetHandle(), false), FileAccess.Write))
            {
                stream.Write(data, 0, data.Length);
                stream.Flush(true);
            }
        }

        /// <summary>Marks the opened file or empty folder for deletion (needs DELETE access); false with a log line on failure.</summary>
        internal static bool TryDeleteByHandle(SafeFileHandle handle, string what)
        {
            if (handle == null || handle.IsInvalid) return false;
            byte delete = 1;
            if (SetFileInformationByHandle(handle, FileDispositionInfo, ref delete, 1)) return true;
            Logger.Warning("Could not remove " + what + " (Win32 " + Marshal.GetLastWin32Error() + ").");
            return false;
        }

        /// <summary>The Win32 error carried by an IOException from this class, or 0.</summary>
        internal static int Win32Error(Exception ex)
        {
            var io = ex as IOException;
            return io != null && (io.HResult & unchecked((int)0xFFFF0000)) == unchecked((int)0x80070000) ? io.HResult & 0xFFFF : 0;
        }

        /// <summary>Renames the opened file to <paramref name="target"/> on the same volume; fails when the name exists.</summary>
        internal static void RenameNoReplace(SafeFileHandle handle, string target)
        {
            string full = Path.GetFullPath(target);
#if INCLUDE_TESTS
            if (BeforeRenameForTest != null) BeforeRenameForTest(full);
#endif
            string nt = full.StartsWith(@"\\", StringComparison.Ordinal) ? @"\??\UNC\" + full.Substring(2) : @"\??\" + full;
            int error = Rename(handle, nt);
            // Some kernel32 versions expect a Win32 path here.
            if (error == 87 || error == 123) error = Rename(handle, full);
            if (error != 0) throw Win32Failure("Cannot publish file", full, error);
        }

        private static int Rename(SafeFileHandle handle, string name)
        {
            // FILE_RENAME_INFO: BOOLEAN ReplaceIfExists; HANDLE RootDirectory; DWORD FileNameLength; WCHAR FileName[].
            int rootOffset = IntPtr.Size, lengthOffset = 2 * IntPtr.Size, nameOffset = 2 * IntPtr.Size + 4;
            int nameBytes = name.Length * 2;
            int size = nameOffset + nameBytes + 2;
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                for (int i = 0; i < size; i++) Marshal.WriteByte(buffer, i, 0);
                Marshal.WriteIntPtr(buffer, rootOffset, IntPtr.Zero);
                Marshal.WriteInt32(buffer, lengthOffset, nameBytes);
                Marshal.Copy(name.ToCharArray(), 0, IntPtr.Add(buffer, nameOffset), name.Length);
                return SetFileInformationByHandle(handle, FileRenameInfo, buffer, (uint)size) ? 0 : Marshal.GetLastWin32Error();
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        /// <summary>True when <paramref name="path"/> names the same file (volume serial and file ID) as the open handle.</summary>
        internal static bool IsSameFile(SafeFileHandle handle, string path)
        {
            HandleInfo opened, published;
#if INCLUDE_TESTS
            if (FailSameFileForTest) return false;
#endif
            if (!GetFileInformationByHandle(handle, out opened)) return false;
            using (SafeFileHandle other = OpenFileW(Native(Path.GetFullPath(path)), ReadAttributes, 7, IntPtr.Zero,
                OpenExistingDisposition, OpenReparsePoint, IntPtr.Zero))
            {
                if (other.IsInvalid || !GetFileInformationByHandle(other, out published)) return false;
            }
            return opened.Volume == published.Volume && opened.IndexHigh == published.IndexHigh &&
                opened.IndexLow == published.IndexLow;
        }
    }
}
