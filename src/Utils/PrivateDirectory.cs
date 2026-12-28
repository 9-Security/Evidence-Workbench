using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Utils
{
    internal static class PrivateDirectory
    {
        private const uint PersistentAcls = 8;
        private static readonly Dictionary<string, string> ParentWarnings =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
#if INCLUDE_TESTS
        internal static bool NoPersistentAclsForTest;
        internal static bool FlagsUnavailableForTest;
#endif

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool GetVolumeInformationByHandleW(SafeFileHandle handle,
            IntPtr name, uint size, IntPtr serial, IntPtr maxComponent, out uint flags,
            IntPtr fileSystem, uint fileSystemSize);

        internal static string Create(string path)
        {
            path = Path.GetFullPath(path);
            string parent = Path.GetDirectoryName(path);
            if (!Directory.Exists(parent)) Directory.CreateDirectory(parent);
            SecurityIdentifier user;
            var allowed = TreeSrumRecovery.GetExpectedPrivateDirectorySids(out user);
            byte[] descriptor = TreeSrumRecovery.CreatePrivateDirectorySecurity(allowed).GetSecurityDescriptorBinaryForm();
            string warning = ParentWarning(parent, allowed);
            using (var handle = CreateAndOpen(path, descriptor))
            {
                try
                {
                    HandleTreeDelete.CheckDirectoryHandle(handle, path);
                    warning = (PermissionWarning(path, handle, user, allowed) + " " + warning).Trim();
                    if (warning.Length != 0) Logger.Warning(warning);
                    return warning;
                }
                catch (Exception ex)
                {
                    string message = HandleTreeDelete.SafeMessage(ex);
                    if (!HandleTreeDelete.MarkEmptyDirectoryForDeletion(handle))
                        message += " Could not remove " + HandleTreeDelete.SafeText(path);
                    throw new IOException(message, ex);
                }
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            internal int Length;
            internal IntPtr Descriptor;
            internal int InheritHandle;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool CreateDirectoryW(string path, ref SecurityAttributes security);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool RemoveDirectoryW(string path);

        private static SafeFileHandle CreateAndOpen(string path, byte[] descriptor)
        {
            string native = path;
            if (path.Length >= 248)
                native = path.StartsWith(@"\\", StringComparison.Ordinal)
                    ? @"\\?\UNC\" + path.Substring(2) : @"\\?\" + path;
            var pin = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
            try
            {
                var security = new SecurityAttributes {
                    Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = pin.AddrOfPinnedObject()
                };
                if (!CreateDirectoryW(native, ref security))
                    throw new IOException("Cannot create private folder (Win32 " + Marshal.GetLastWin32Error() +
                        ") " + HandleTreeDelete.SafeText(path));
            }
            finally { pin.Free(); }

            const uint delete = 0x10000, readControl = 0x20000, readAttributes = 0x80, synchronize = 0x100000;
            const uint backupSemantics = 0x02000000, openReparsePoint = 0x00200000;
            var handle = CreateFileW(native, delete | readControl | readAttributes | synchronize,
                (uint)FileShare.ReadWrite, IntPtr.Zero, (uint)FileMode.Open, backupSemantics | openReparsePoint, IntPtr.Zero);
            if (!handle.IsInvalid) return handle;
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            bool removed = RemoveDirectoryW(native);
            throw new IOException("Cannot open private folder (Win32 " + error + ") " +
                HandleTreeDelete.SafeText(path) + (removed ? "" : ". Could not remove the empty folder."));
        }

        private static string PermissionWarning(string path, SafeFileHandle handle,
            SecurityIdentifier user, List<SecurityIdentifier> allowed)
        {
            bool? persistent = KeepsPermissions(handle);
            if (persistent == false)
                return "Volume does not keep permissions (e.g. FAT/exFAT); evidence copies in TEMP are not protected.";
            string reason;
            if (TreeSrumRecovery.VerifyPrivateDirectoryDacl(path, handle, user, allowed, out reason)) return "";
            if (persistent == true) throw new IOException(reason);
            return "Could not confirm private permissions on the TEMP volume; evidence copies may not be protected.";
        }

        private static bool? KeepsPermissions(SafeFileHandle handle)
        {
#if INCLUDE_TESTS
            if (FlagsUnavailableForTest) return null;
            if (NoPersistentAclsForTest) return false;
#endif
            uint flags;
            if (!GetVolumeInformationByHandleW(handle, IntPtr.Zero, 0, IntPtr.Zero, IntPtr.Zero,
                out flags, IntPtr.Zero, 0))
                return null;
            return (flags & PersistentAcls) != 0;
        }

        internal static string ParentWarning(string parent, List<SecurityIdentifier> allowed)
        {
            lock (ParentWarnings)
            {
                string warning;
                if (ParentWarnings.TryGetValue(parent, out warning)) return warning;
                return ParentWarnings[parent] = CheckParents(parent, allowed);
            }
        }

        private static string CheckParents(string parent, List<SecurityIdentifier> allowed)
        {
            string display = HandleTreeDelete.SafeText(parent);
            string folder = parent;
            try
            {
                while (true)
                {
                    string next = Path.GetDirectoryName(folder);
                    var security = Directory.GetAccessControl(folder, AccessControlSections.Owner | AccessControlSections.Access);
                    var sd = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
                    if (IsDangerous(sd, next == null, allowed))
                        return "TEMP folder " + display + " can be replaced by other accounts (permissions on " +
                            HandleTreeDelete.SafeText(folder) + "); set TEMP to a private folder.";
                    if (next == null) return "";
                    folder = next;
                }
            }
            catch (Exception)
            {
                return "TEMP folder " + display + ": could not check permissions on " + HandleTreeDelete.SafeText(folder);
            }
        }

        private static bool TrustedParentSid(SecurityIdentifier sid, List<SecurityIdentifier> allowed)
        {
            return sid != null && (allowed.Contains(sid) ||
                sid.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        }

        internal static bool IsDangerous(RawSecurityDescriptor sd, bool isRoot, List<SecurityIdentifier> allowed)
        {
            if (!TrustedParentSid(sd.Owner, allowed) || sd.DiscretionaryAcl == null) return true;
            int dangerous = 0x10000000 | (int)(FileSystemRights.DeleteSubdirectoriesAndFiles |
                FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership);
            if (!isRoot) dangerous |= (int)FileSystemRights.Delete;
            const int writeAndDelete = 0x40000000 | (int)FileSystemRights.Delete;
            foreach (GenericAce entry in sd.DiscretionaryAcl)
            {
                var ace = entry as QualifiedAce;
                if (ace == null || ace.AceQualifier != AceQualifier.AccessAllowed ||
                    (ace.AceFlags & AceFlags.InheritOnly) != 0) continue;
                if ((ace.AccessMask & dangerous) == 0 && (ace.AccessMask & writeAndDelete) != writeAndDelete) continue;
                var sid = ace.SecurityIdentifier;
                if (sid.IsWellKnown(WellKnownSidType.CreatorOwnerSid) || sid.Value == "S-1-3-4")
                    sid = sd.Owner;
                if (!TrustedParentSid(sid, allowed)) return true;
            }
            return false;
        }
    }
}
