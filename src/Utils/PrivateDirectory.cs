using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Utils
{
    internal static partial class PrivateDirectory
    {
        private const uint PersistentAcls = 8;
        #if INCLUDE_TESTS
        [ThreadStatic] internal static Action<string> BeforeOpenForTest;
        internal static bool NoPersistentAclsForTest;
        internal static bool FlagsUnavailableForTest;
        internal static bool? ElevatedForTest;
        internal static bool RejectLiveWorkSiblingForTest;
        internal static string LiveWorkFallbackBaseForTest;
#endif

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool GetVolumeInformationByHandleW(SafeFileHandle handle,
            IntPtr name, uint size, IntPtr serial, IntPtr maxComponent, out uint flags,
            IntPtr fileSystem, uint fileSystemSize);

        internal const string Protected = "protected";
        internal const string NotProtected = "not_protected";
        internal const string Unconfirmed = "unconfirmed";
        internal const string ReplaceableParent = "replaceable_parent";

        /// <summary>
        /// Outcome of creating a private folder: whether its own DACL is protected, any warning, and (when asked for)
        /// the verified folder handle. The handle has DELETE access and shares read/write but not delete, so while it
        /// is open nobody can rename or delete the folder or rename a folder above it. Dispose closes it.
        /// </summary>
        internal sealed class Outcome : IDisposable
        {
            internal string Status;
            internal string Warning;
            internal SafeFileHandle Handle;
            /// <summary>Volume serial and file ID of the held folder, to check a later open by name.</summary>
            internal uint Volume;
            internal ulong FileId;

            public void Dispose()
            {
                if (Handle == null) return;
                Handle.Dispose();
                Handle = null;
            }
        }

        // Fixed texts for one kind of private folder. Messages never carry paths; paths go to the log only.
        private sealed class Wording
        {
            internal string Name;
            internal string CheckFailed;
            internal Func<string, int, string> CreateFailed;
            internal string Volume, Unknown, Check, Risk, Advice;
            internal Func<int, string> Location;
            // A share decides its own owner and ACL mapping, so a mismatch there is reported, not fatal.
            internal bool RemoteMismatchIsWarning;
            // Collection output: elevated runs leave the user's own SID out, and every ACE must reach files and folders.
            internal bool CollectionOutput;
        }

        private static readonly Wording TempWording = new Wording {
            Name = "private TEMP folder",
            CheckFailed = "Private TEMP folder check failed",
            CreateFailed = (path, error) => "Cannot create private TEMP folder (Win32 " + error + ").",
            Volume = VolumeWarning, Unknown = UnknownWarning, Check = CheckWarning, Risk = Risk, Advice = Advice,
            Location = Location
        };

        private static readonly Wording OutputWording = new Wording {
            Name = "collection output folder",
            CheckFailed = "Collection output folder check failed",
            // Kept from the collector: the operator sees which name is taken.
            CreateFailed = (path, error) => "Collection output directory could not be claimed without overwrite: " +
                path + " (Win32 error " + error + ").",
            Volume = "Output volume does not keep permissions (e.g. FAT/exFAT); the collection output is not access-protected.",
            Unknown = "Could not confirm private permissions on the output volume; the collection output may not be access-protected.",
            Check = "Could not check the permissions of the folders that hold the collection output.",
            Risk = "The collection output may be replaceable by other accounts (permissions on ",
            Advice = "); run the collection from a folder that only administrators can change.",
            Location = level => level < 0 ? "a linked folder" : level == 0 ? "the folder that holds the output" :
                "a folder " + level + (level == 1 ? " level" : " levels") + " above the output",
            RemoteMismatchIsWarning = true,
            CollectionOutput = true
        };

        // Elevated working folders: the same checks as the collection output folder (link walk, final path, DACL).
        private static readonly Wording LiveWorkWording = new Wording {
            Name = "elevated working folder",
            CheckFailed = "Elevated working folder check failed",
            CreateFailed = (path, error) => "Cannot create the elevated working folder (Win32 " + error + ").",
            Volume = OutputWording.Volume, Unknown = OutputWording.Unknown, Check = OutputWording.Check,
            Risk = OutputWording.Risk, Advice = OutputWording.Advice, Location = OutputWording.Location,
            RemoteMismatchIsWarning = true,
            CollectionOutput = true
        };

        internal static string Create(string path)
        {
#if ANALYSIS_ONLY
            if (!OperatingSystem.IsWindows()) return CreatePosix(path);
#endif
            using (Outcome outcome = Create(path, TempWording, true, false, false))
                return outcome.Warning;
        }

        /// <summary>
        /// A private TEMP folder for working copies made during live collection (Amcache, SRUM): when the process is
        /// elevated it gets the elevated principal set (<see cref="OutputPrincipals"/>); otherwise it is the same as
        /// <see cref="Create(string)"/>.
        /// </summary>
        internal static string CreateForLiveCopy(string path)
        {
            using (Outcome outcome = Create(path, TempWording, true, false, true))
                return outcome.Warning;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr info, int length, out int returned);

        private const int TokenIntegrityLevel = 25;
        private const int HighIntegrityRid = 0x3000;

        /// <summary>
        /// True when the process token's integrity level is High or System: an elevated administrator, an elevated
        /// Backup Operators token, or SYSTEM. With UAC off or for the built-in Administrator account every process of
        /// that user is already a full administrator, so there is no unelevated half to keep out.
        /// </summary>
        internal static bool IsElevated()
        {
#if INCLUDE_TESTS
            if (ElevatedForTest.HasValue) return ElevatedForTest.Value;
#endif
            int rid = CurrentIntegrityRid();
            if (rid >= 0) return IsHighIntegrity(rid);
            // The token query failed: fall back to the Administrators group check.
            return AdministratorsEnabled();
        }

        internal static bool IsHighIntegrity(int rid) { return rid >= HighIntegrityRid; }

        /// <summary>The mandatory integrity RID of the process token, or -1 when it cannot be read.</summary>
        internal static int CurrentIntegrityRid()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                int length;
                GetTokenInformation(identity.Token, TokenIntegrityLevel, IntPtr.Zero, 0, out length);
                if (length <= 0) return -1;
                IntPtr buffer = Marshal.AllocHGlobal(length);
                try
                {
                    if (!GetTokenInformation(identity.Token, TokenIntegrityLevel, buffer, length, out length)) return -1;
                    // TOKEN_MANDATORY_LABEL: SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }; the RID is the last sub-authority.
                    string sid = new SecurityIdentifier(Marshal.ReadIntPtr(buffer)).Value;
                    int rid;
                    return int.TryParse(sid.Substring(sid.LastIndexOf('-') + 1), out rid) ? rid : -1;
                }
                catch (Exception) { return -1; }
                finally { Marshal.FreeHGlobal(buffer); }
            }
        }

        private static bool AdministratorsEnabled()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }

        /// <summary>
        /// Principals of the collection output DACL. Elevated with the Administrators group enabled: SYSTEM and
        /// Administrators only, owner Administrators; the unelevated (medium integrity) half of the same account carries
        /// the same user SID, so that SID must not get access. Otherwise the current user, SYSTEM and Administrators:
        /// an elevated token without the Administrators group (for example Backup Operators) would lock itself out of
        /// its own output without the user SID, because the collectors write with ordinary file calls.
        /// <paramref name="owner"/> is the owner the folder gets and the verification accepts.
        /// </summary>
        internal static List<SecurityIdentifier> OutputPrincipals(bool elevated, out SecurityIdentifier owner)
        {
            return OutputPrincipals(elevated, elevated && AdministratorsEnabled(), out owner);
        }

        internal static List<SecurityIdentifier> OutputPrincipals(bool elevated, bool administratorsEnabled, out SecurityIdentifier owner)
        {
            if (!elevated || !administratorsEnabled) return TreeSrumRecovery.GetExpectedPrivateDirectorySids(out owner);
            owner = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            return new List<SecurityIdentifier> { new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), owner };
        }

        /// <summary>
        /// Creates a new collection output folder (never an existing one) with a protected DACL (see
        /// <see cref="OutputPrincipals"/>). Subfolders and files created inside inherit that DACL.
        /// With <paramref name="checkParents"/>, also warns when a folder above can be replaced by other accounts.
        /// With <paramref name="keepHandle"/>, the caller owns <see cref="Outcome.Handle"/> and must dispose the outcome.
        /// </summary>
        internal static Outcome CreateCollectionOutput(string path, bool checkParents, bool keepHandle)
        {
            return Create(path, OutputWording, checkParents, keepHandle, true);
        }

        /// <summary>The parent warning for a planned output folder (empty when its parents are safe), for a prompt before collection.</summary>
        internal static string CheckCollectionOutputParents(string path)
        {
            SecurityIdentifier owner;
            return CheckCollectionOutputParents(path, OutputPrincipals(IsElevated(), out owner));
        }

        internal static string CheckCollectionOutputParents(string path, List<SecurityIdentifier> principals)
        {
            string parent = Path.GetDirectoryName(Path.GetFullPath(path));
            // The prompt runs before the folder exists, so the parents are checked as named.
            return CheckParents(parent, principals, OutputWording);
        }

        private static Outcome Create(string path, Wording words, bool checkParents, bool keepHandle, bool elevatedPrincipals)
        {
            if (words.CollectionOutput) RefuseRewrittenNames(path);
            path = Path.GetFullPath(path);
            if (words.CollectionOutput)
            {
                RefuseRewrittenNames(path);
                RefuseLoopback(path);
            }
            string parent = Path.GetDirectoryName(path);
            if (!Directory.Exists(parent)) Directory.CreateDirectory(parent);
            SecurityIdentifier user;
            bool elevated = elevatedPrincipals && IsElevated();
            var allowed = elevatedPrincipals ? OutputPrincipals(elevated, out user) : TreeSrumRecovery.GetExpectedPrivateDirectorySids(out user);
            DirectorySecurity security = TreeSrumRecovery.CreatePrivateDirectorySecurity(allowed);
            if (elevated && user.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) security.SetOwner(user);
            byte[] descriptor = security.GetSecurityDescriptorBinaryForm();
            string parentWarning = checkParents ? CheckParents(parent, allowed, words) : "";
            SafeFileHandle handle = CreateAndOpen(path, descriptor, words);
            try
            {
                HandleTreeDelete.CheckDirectoryHandle(handle, path);
                if (!HandleTreeDelete.IsEmptyDirectory(handle, path))
                    throw new PrivateCheckException("new folder is not empty");
                if (words.CollectionOutput && !IsRemote(path)) RefuseLinkedPath(handle, path);
                string permission = PermissionWarning(path, handle, user, allowed, words);
                var outcome = new Outcome();
                outcome.Status = permission.Length != 0 ? (permission == words.Volume ? NotProtected : Unconfirmed)
                    : parentWarning.Length != 0 ? ReplaceableParent : Protected;
                outcome.Warning = (permission + " " + parentWarning).Trim();
                if (words.CollectionOutput && IsRemote(path))
                {
                    // Links and permissions on a share are not verified: never reported as protected.
                    if (outcome.Status == Protected) outcome.Status = Unconfirmed;
                    outcome.Warning = (outcome.Warning + " " + NetworkOutputWarning).Trim();
                }
                if (outcome.Warning.Length != 0) Logger.Warning(outcome.Warning + " " + HandleTreeDelete.SafeText(path));
                if (keepHandle)
                {
                    RecordHeldFolder(outcome, handle);
                    outcome.Handle = handle;
                    handle = null;
                }
                return outcome;
            }
            catch (OutputPathRefusedException)
            {
                throw;
            }
            catch (Exception ex)
            {
                // Never delete here: the opened object may not be the folder we created.
                // Paths go to the log only; the message can reach parser notes and reports.
                Logger.Warning(words.CheckFailed + ": " + HandleTreeDelete.SafeMessage(ex) +
                    "; left behind " + HandleTreeDelete.SafeText(path));
                string detail = ex is PrivateCheckException ? ex.Message : "see log";
                throw new IOException(words.CheckFailed + " (" + detail + "); folder left behind.", ex);
            }
            finally
            {
                if (handle != null) handle.Dispose();
            }
        }

        private static void RecordHeldFolder(Outcome outcome, SafeFileHandle handle)
        {
            if (!HandleTreeDelete.TryGetIdentity(handle, out outcome.Volume, out outcome.FileId))
                throw new PrivateCheckException("cannot read the identity of the new folder");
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

        private static SafeFileHandle CreateAndOpen(string path, byte[] descriptor, Wording words)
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
                    Logger.Warning("Cannot create " + words.Name + " (Win32 " + createError + ") " + HandleTreeDelete.SafeText(path));
                    throw new IOException(words.CreateFailed(path, createError));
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
            Logger.Warning("Cannot open " + words.Name + " (Win32 " + error + "); left behind " + HandleTreeDelete.SafeText(path));
            throw new IOException("Cannot open " + words.Name + " (Win32 " + error + "); folder left behind.");
        }

        private static string PermissionWarning(string path, SafeFileHandle handle,
            SecurityIdentifier user, List<SecurityIdentifier> allowed, Wording words)
        {
            bool? persistent = KeepsPermissions(handle);
            if (persistent == false)
                return words.Volume;
            string reason;
            if (TreeSrumRecovery.VerifyPrivateDirectoryDacl(path, handle, user, allowed, out reason))
            {
                reason = words.CollectionOutput ? InheritanceProblem(handle) : null;
                if (reason == null) return "";
            }
            if (persistent == true && !(words.RemoteMismatchIsWarning && IsRemote(path)))
                throw new PrivateCheckException(reason);
            if (persistent == true) Logger.Warning("Private DACL not confirmed on a network folder: " + reason);
            return words.Unknown;
        }

        // Every ACE of the output folder must reach files and subfolders at every depth.
        private static string InheritanceProblem(SafeFileHandle handle)
        {
            RawSecurityDescriptor sd;
            try { sd = ReadPermissions(handle); }
            catch (Exception) { return "could not read private folder DACL"; }
            return InheritanceProblem(sd);
        }

        internal static string InheritanceProblem(RawSecurityDescriptor sd)
        {
            if (sd.DiscretionaryAcl == null) return "private folder has no DACL";
            const AceFlags both = AceFlags.ObjectInherit | AceFlags.ContainerInherit;
            foreach (GenericAce ace in sd.DiscretionaryAcl)
            {
                if ((ace.AceFlags & both) != both || (ace.AceFlags & (AceFlags.InheritOnly | AceFlags.NoPropagateInherit)) != 0)
                    return "private folder ACE is not inherited by files and folders";
            }
            return null;
        }

        internal static bool IsRemote(string path)
        {
            if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return true;
            if (path.StartsWith(@"\\", StringComparison.Ordinal))
                return !path.StartsWith(@"\\?\", StringComparison.Ordinal) && !path.StartsWith(@"\\.\", StringComparison.Ordinal);
            try
            {
                string root = Path.GetPathRoot(path);
                return root != null && root.Length >= 2 && root[1] == ':' && new DriveInfo(root).DriveType == DriveType.Network;
            }
            catch (Exception) { return false; }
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

        private static string CheckParents(string parent, List<SecurityIdentifier> allowed, Wording words)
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
                            string warning = words.Risk + words.Location(level) + words.Advice;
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
                Logger.Warning(words.Check + " " + HandleTreeDelete.SafeText(folder));
                return words.Check;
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
