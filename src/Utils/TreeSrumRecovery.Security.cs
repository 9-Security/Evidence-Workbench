using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Utils
{
    internal static partial class TreeSrumRecovery
    {
        private const uint OWNER_SECURITY_INFORMATION = 0x00000001u;
        private const uint DACL_SECURITY_INFORMATION = 0x00000004u;
        private const uint MaxSecurityDescriptorBytes = 262144u;
        private const FileSystemRights PrivateDirAccessRights = FileSystemRights.FullControl;
        private const int ExpectedPrivateDirAccessMask = (int)PrivateDirAccessRights;

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool GetKernelObjectSecurity(
            SafeFileHandle handle,
            uint requestedInformation,
            [Out] byte[] pSecurityDescriptor,
            uint nLength,
            out uint lpnLengthNeeded);

        private static List<SecurityIdentifier> GetExpectedPrivateDirectorySids()
        {
            SecurityIdentifier currentUserSid;
            return GetExpectedPrivateDirectorySids(out currentUserSid);
        }

        internal static List<SecurityIdentifier> GetExpectedPrivateDirectorySids(out SecurityIdentifier currentUserSid)
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                currentUserSid = identity != null ? identity.User : null;
            }
            if (currentUserSid == null)
                throw new InvalidOperationException("Current Windows user identity is unavailable.");

            var allowedSids = new List<SecurityIdentifier>();
            allowedSids.Add(currentUserSid);

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            if (!allowedSids.Contains(systemSid))
                allowedSids.Add(systemSid);

            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            if (!allowedSids.Contains(adminsSid))
                allowedSids.Add(adminsSid);

            return allowedSids;
        }

        internal static DirectorySecurity CreatePrivateDirectorySecurity()
        {
            return CreatePrivateDirectorySecurity(GetExpectedPrivateDirectorySids());
        }

        internal static DirectorySecurity CreatePrivateDirectorySecurity(List<SecurityIdentifier> allowedSids)
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);

            InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            for (int i = 0; i < allowedSids.Count; i++)
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    allowedSids[i],
                    PrivateDirAccessRights,
                    inherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            return security;
        }

        internal static bool VerifyPrivateDirectorySecurityDescriptor(
            RawSecurityDescriptor sd,
            SecurityIdentifier currentUserSid,
            List<SecurityIdentifier> expectedSids,
            out string reason)
        {
            reason = null;
            if (sd == null)
            {
                reason = "private folder security descriptor unavailable";
                return false;
            }
            if (currentUserSid == null || expectedSids == null || expectedSids.Count == 0)
            {
                reason = "expected SID set unavailable";
                return false;
            }

            if (sd.Owner == null)
            {
                reason = "private folder owner is missing";
                return false;
            }
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            if (!sd.Owner.Equals(currentUserSid) && !sd.Owner.Equals(adminsSid))
            {
                reason = "private folder owner is unexpected";
                return false;
            }

            if ((sd.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0)
            {
                reason = "private folder DACL is not protected";
                return false;
            }
            if ((sd.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 ||
                sd.DiscretionaryAcl == null || sd.DiscretionaryAcl.Count == 0)
            {
                reason = "private folder DACL is missing or empty";
                return false;
            }

            var expectedSet = new HashSet<SecurityIdentifier>(expectedSids);
            var observedSet = new HashSet<SecurityIdentifier>();
            for (int i = 0; i < sd.DiscretionaryAcl.Count; i++)
            {
                GenericAce ace = sd.DiscretionaryAcl[i];
                if (ace == null)
                {
                    reason = "private folder DACL contains null ACE";
                    return false;
                }
                if ((ace.AceFlags & AceFlags.Inherited) != 0)
                {
                    reason = "private folder DACL contains inherited ACE";
                    return false;
                }
                CommonAce commonAce = ace as CommonAce;
                if (commonAce == null)
                {
                    reason = "private folder DACL contains unsupported ACE type";
                    return false;
                }
                if (commonAce.AceType != AceType.AccessAllowed)
                {
                    reason = "private folder DACL contains non-allow ACE";
                    return false;
                }
                if (commonAce.AccessMask != ExpectedPrivateDirAccessMask)
                {
                    reason = "private folder DACL ACE has unexpected rights";
                    return false;
                }
                SecurityIdentifier sid = commonAce.SecurityIdentifier;
                if (sid == null || !expectedSet.Contains(sid))
                {
                    reason = "private folder DACL contains unexpected SID";
                    return false;
                }
                observedSet.Add(sid);
            }

            if (observedSet.Count != expectedSet.Count)
            {
                reason = "private folder DACL is missing expected SID";
                return false;
            }

            return true;
        }

        internal static bool VerifyPrivateDirectoryDacl(
            string privateDir,
            SafeFileHandle handle,
            SecurityIdentifier currentUserSid,
            List<SecurityIdentifier> expectedSids,
            out string reason)
        {
            reason = null;
#if INCLUDE_TESTS
            if (FailDaclVerificationForTest != null)
            {
                string injected = FailDaclVerificationForTest(privateDir);
                if (!string.IsNullOrEmpty(injected))
                {
                    reason = injected;
                    return false;
                }
            }
#endif
            if (handle == null || handle.IsInvalid)
            {
                reason = "private folder handle unavailable";
                return false;
            }
            if (currentUserSid == null || expectedSids == null || expectedSids.Count == 0)
            {
                reason = "expected SID set unavailable";
                return false;
            }

            uint securityInfo = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
            uint needed = 0u;
            bool firstOk = GetKernelObjectSecurity(handle, securityInfo, null, 0u, out needed);
            int firstErr = Marshal.GetLastWin32Error();
            if (firstOk || firstErr != ERROR_INSUFFICIENT_BUFFER || needed == 0u || needed > MaxSecurityDescriptorBytes)
            {
                reason = "could not query private folder DACL (Win32=" +
                    firstErr.ToString(CultureInfo.InvariantCulture) + ")";
                return false;
            }

            byte[] sdBytes = new byte[needed];
            uint actual = 0u;
            if (!GetKernelObjectSecurity(handle, securityInfo, sdBytes, needed, out actual))
            {
                reason = "could not read private folder DACL (Win32=" +
                    Marshal.GetLastWin32Error().ToString(CultureInfo.InvariantCulture) + ")";
                return false;
            }

            RawSecurityDescriptor sd;
            try
            {
                sd = new RawSecurityDescriptor(sdBytes, 0);
            }
            catch (Exception)
            {
                reason = "could not parse private folder DACL";
                return false;
            }

            return VerifyPrivateDirectorySecurityDescriptor(sd, currentUserSid, expectedSids, out reason);
        }
    }
}
