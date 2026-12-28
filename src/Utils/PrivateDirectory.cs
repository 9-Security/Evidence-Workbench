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
        #if INCLUDE_TESTS
        [ThreadStatic] internal static Action<string> BeforeOpenForTest;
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
            string warning = CheckParents(parent, allowed);
            using (var handle = CreateAndOpen(path, descriptor))
            {
                try
                {
                    HandleTreeDelete.CheckDirectoryHandle(handle, path);
                    if (!HandleTreeDelete.IsEmptyDirectory(handle, path))
                        throw new PrivateCheckException("new folder is not empty");
                    warning = (PermissionWarning(path, handle, user, allowed) + " " + warning).Trim();
                    if (warning.Length != 0) Logger.Warning(warning + " " + HandleTreeDelete.SafeText(path));
                    return warning;
                }
                catch (Exception ex)
                {
                    // Never delete here: the opened object may not be the folder we created.
                    // Paths go to the log only; the message can reach parser notes and reports.
                    Logger.Warning("Private TEMP folder check failed: " + HandleTreeDelete.SafeMessage(ex) +
                        "; left behind " + HandleTreeDelete.SafeText(path));
                    string detail = ex is PrivateCheckException ? ex.Message : "see log";
                    throw new IOException("Private TEMP folder check failed (" + detail + "); folder left behind.", ex);
                }
            }
        }

        // Carries only fixed text without paths.
        private sealed class PrivateCheckException : IOException
        {
            internal PrivateCheckException(string message) : base(message) { }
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
                {
                    int createError = Marshal.GetLastWin32Error();
                    Logger.Warning("Cannot create private TEMP folder (Win32 " + createError + ") " + HandleTreeDelete.SafeText(path));
                    throw new IOException("Cannot create private TEMP folder (Win32 " + createError + ").");
                }
            }
            finally { pin.Free(); }

#if INCLUDE_TESTS
            if (BeforeOpenForTest != null) BeforeOpenForTest(path);
#endif
            const uint listDirectory = 1;
            const uint delete = 0x10000, readControl = 0x20000, readAttributes = 0x80, synchronize = 0x100000;
            const uint backupSemantics = 0x02000000, openReparsePoint = 0x00200000;
            var handle = CreateFileW(native, listDirectory | delete | readControl | readAttributes | synchronize,
                (uint)FileShare.ReadWrite, IntPtr.Zero, (uint)FileMode.Open, backupSemantics | openReparsePoint, IntPtr.Zero);
            if (!handle.IsInvalid) return handle;
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            Logger.Warning("Cannot open private TEMP folder (Win32 " + error + "); left behind " + HandleTreeDelete.SafeText(path));
            throw new IOException("Cannot open private TEMP folder (Win32 " + error + "); folder left behind.");
        }

        private static string PermissionWarning(string path, SafeFileHandle handle,
            SecurityIdentifier user, List<SecurityIdentifier> allowed)
        {
            bool? persistent = KeepsPermissions(handle);
            if (persistent == false)
                return VolumeWarning;
            string reason;
            if (TreeSrumRecovery.VerifyPrivateDirectoryDacl(path, handle, user, allowed, out reason)) return "";
            if (persistent == true) throw new PrivateCheckException(reason);
            return UnknownWarning;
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

        private const string VolumeWarning = "Volume does not keep permissions (e.g. FAT/exFAT); evidence copies in TEMP are not protected.";
        private const string UnknownWarning = "Could not confirm private permissions on the TEMP volume; evidence copies may not be protected.";
        private const string CheckWarning = "Could not check TEMP folder permissions. Set TEMP to a private folder.";
        private const string Risk = "The TEMP folder may be replaceable by other accounts (permissions on ";
        private const string Advice = "); set TEMP to a private folder.";

        internal static bool IsTempWarning(string text)
        {
            if (String.IsNullOrEmpty(text)) return false;
            foreach (string prefix in new[] { VolumeWarning, UnknownWarning })
            {
                if (text == prefix) return true;
                if (text.StartsWith(prefix + " ", StringComparison.Ordinal))
                {
                    text = text.Substring(prefix.Length + 1);
                    break;
                }
            }
            if (text == CheckWarning) return true;
            if (!text.StartsWith(Risk, StringComparison.Ordinal)) return false;
            for (int i = -1; i < 64; i++)
                if (text == Risk + Location(i) + Advice) return true;
            return false;
        }

        private static string Location(int level)
        {
            if (level < 0) return "a linked folder";
            if (level == 0) return "the TEMP folder itself";
            return "a folder " + level + (level == 1 ? " level" : " levels") + " above TEMP";
        }

        private static SafeFileHandle OpenParent(string path, bool follow)
        {
            const uint backup = 0x02000000, noFollow = 0x00200000;
            var handle = CreateFileW(path, follow ? 0x80u : 0x20080u, 7, IntPtr.Zero,
                (uint)FileMode.Open, follow ? backup : backup | noFollow, IntPtr.Zero);
            if (!handle.IsInvalid) return handle;
            handle.Dispose();
            throw new IOException();
        }

        private static RawSecurityDescriptor ReadPermissions(SafeFileHandle handle)
        {
            const uint ownerAndDacl = 5;
            uint size;
            TreeSrumRecovery.GetKernelObjectSecurity(handle, ownerAndDacl, null, 0, out size);
            if (size == 0 || size > 131072) throw new IOException();
            byte[] data = new byte[size];
            if (!TreeSrumRecovery.GetKernelObjectSecurity(handle, ownerAndDacl, data, size, out size))
                throw new IOException();
            return new RawSecurityDescriptor(data, 0);
        }

        private static string ResolveFolder(string folder)
        {
            using (var target = OpenParent(folder, true))
            {
                string path = HandleTreeDelete.FinalPath(target, 0, false);
                if (path == null) throw new IOException();
                return path.Length == 2 && path[1] == ':' ? path + "\\" : path;
            }
        }

        private static string CheckParents(string parent, List<SecurityIdentifier> allowed)
        {
            var pending = new Stack<Tuple<string, int>>();
            var visited = new HashSet<string>(StringComparer.Ordinal);
            pending.Push(Tuple.Create(parent, 0));
            string folder = parent;
            try
            {
                while (pending.Count > 0)
                {
                    var item = pending.Pop();
                    folder = item.Item1;
                    int level = item.Item2;
                    if (!visited.Add(folder)) continue;
                    if (visited.Count > 64) throw new IOException();
                    string next = Path.GetDirectoryName(folder);
                    if (next != null) pending.Push(Tuple.Create(next, level < 0 ? -1 : level + 1));
                    using (var handle = OpenParent(folder, false))
                    {
                        if (IsDangerous(ReadPermissions(handle), next == null, allowed))
                        {
                            string warning = Risk + Location(level) + Advice;
                            Logger.Warning(warning + " " + HandleTreeDelete.SafeText(folder));
                            return warning;
                        }
                        if (level == 0 || HandleTreeDelete.IsReparsePoint(handle, folder))
                            pending.Push(Tuple.Create(ResolveFolder(folder), -1));
                    }
                }
                return "";
            }
            catch (Exception)
            {
                Logger.Warning(CheckWarning + " " + HandleTreeDelete.SafeText(folder));
                return CheckWarning;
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
