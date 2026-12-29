#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.AccessControl;
using System.Security.Principal;
using IR_Collect.Analysis;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool HasPrivateRules(string path, bool folder)
        {
            return HasPrivateRules(path, folder, false);
        }

        /// <summary>With <paramref name="liveCopy"/>, expects the principal set live working copies use for this token.</summary>
        private static bool HasPrivateRules(string path, bool folder, bool liveCopy)
        {
            FileSystemSecurity acl = folder ? (FileSystemSecurity)Directory.GetAccessControl(path) : File.GetAccessControl(path);
            if (acl.AreAccessRulesProtected != folder) return false;
            var expected = new HashSet<SecurityIdentifier>();
            if (liveCopy)
            {
                SecurityIdentifier ignoredOwner;
                foreach (var sid in PrivateDirectory.OutputPrincipals(PrivateDirectory.IsElevated(), out ignoredOwner)) expected.Add(sid);
            }
            else
            {
                using (var identity = WindowsIdentity.GetCurrent()) expected.Add(identity.User);
                expected.Add(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
                expected.Add(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            }
            if (folder)
            {
                var owner = (SecurityIdentifier)acl.GetOwner(typeof(SecurityIdentifier));
                using (var identity = WindowsIdentity.GetCurrent())
                    if (!owner.Equals(identity.User) && !owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
                        return false;
            }
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow || rule.IsInherited == folder ||
                    rule.FileSystemRights != FileSystemRights.FullControl ||
                    !expected.Remove((SecurityIdentifier)rule.IdentityReference)) return false;
                if (folder && rule.InheritanceFlags != (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit))
                    return false;
            }
            return expected.Count == 0;
        }

        private static bool InPrivateTestFolder(Func<string, bool> check)
        {
            string root = Path.Combine(Path.GetTempPath(), "Acl_" + Guid.NewGuid().ToString("N"));
            PrivateDirectory.Create(root);
            try { return check(root); }
            finally { HandleTreeDelete.DeleteTree(root); }
        }

        private static bool PrivateDirectory_permissions()
        {
            return InPrivateTestFolder(root => {
                string file = Path.Combine(root, "sample");
                File.WriteAllText(file, "test");
                string nested = Path.Combine(Directory.CreateDirectory(Path.Combine(root, "sub")).FullName, "child");
                File.WriteAllText(nested, "test");
                return HasPrivateRules(nested, false) && HasPrivateRules(root, true) && HasPrivateRules(file, false);
            });
        }

        private static bool PrivateDirectory_collision()
        {
            return InPrivateTestFolder(root => {
                string path = Directory.CreateDirectory(Path.Combine(root, "existing")).FullName;
                string before = Directory.GetAccessControl(path).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
                try { PrivateDirectory.Create(path); }
                catch (IOException)
                {
                    return before == Directory.GetAccessControl(path).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
                }
                return false;
            });
        }

        private static bool PrivateDirectory_missing_parent()
        {
            return InPrivateTestFolder(root => {
                string parent = Path.Combine(root, "missing");
                string child = Path.Combine(parent, "child");
                PrivateDirectory.Create(child);
                return HasPrivateRules(child, true);
            });
        }

        private static bool PrivateDirectory_junction(System.Text.StringBuilder sb)
        {
            return InPrivateTestFolder(root => {
                string link = Path.Combine(root, "link");
                string shared = Directory.CreateDirectory(Path.Combine(root, "shared")).FullName;
                string target = Directory.CreateDirectory(Path.Combine(shared, "target")).FullName;
                var acl = Directory.GetAccessControl(shared);
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                    FileSystemRights.Delete, AccessControlType.Allow));
                Directory.SetAccessControl(shared, acl);
                if (!MakeCleanupJunction(link, target))
                {
                    sb.AppendLine("SKIP: PrivateDirectory_junction could not create junction");
                    return true;
                }
                try
                {
                    string warning = PrivateDirectory.Create(Path.Combine(link, "child"));
                    if (!warning.Contains("a linked folder") || warning.Contains(root)) return false;
                    return HasPrivateRules(Path.Combine(target, "child"), true);
                }
                finally { Directory.Delete(link, false); }
            });
        }

        private static bool PrivateDirectory_unc(System.Text.StringBuilder sb)
        {
            return InPrivateTestFolder(root => {
                string unc = @"\\localhost\" + root[0] + "$" + root.Substring(2);
                if (root[1] != ':' || !Directory.Exists(unc))
                {
                    sb.AppendLine("SKIP: PrivateDirectory_unc administrative share unavailable");
                    return true;
                }
                PrivateDirectory.Create(Path.Combine(unc, "child"));
                return HasPrivateRules(Path.Combine(root, "child"), true);
            });
        }

        private static bool PrivateDirectory_unknown_flags()
        {
            return InPrivateTestFolder(root => {
                var previous = TreeSrumRecovery.FailDaclVerificationForTest;
                PrivateDirectory.FlagsUnavailableForTest = true;
                try
                {
                    string good = Path.Combine(root, "verified");
                    if (PrivateDirectory.Create(good).Contains("may not be protected") || !HasPrivateRules(good, true)) return false;
                    TreeSrumRecovery.FailDaclVerificationForTest = p => "forced verification failure";
                    string other = Path.Combine(root, "unverified");
                    return PrivateDirectory.Create(other).Contains("may not be protected") && Directory.Exists(other);
                }
                finally
                {
                    PrivateDirectory.FlagsUnavailableForTest = false;
                    TreeSrumRecovery.FailDaclVerificationForTest = previous;
                }
            });
        }

        private static bool PrivateDirectory_verification()
        {
            return InPrivateTestFolder(root => {
                string child = Path.Combine(root, "child");
                var previous = TreeSrumRecovery.FailDaclVerificationForTest;
                try
                {
                    TreeSrumRecovery.FailDaclVerificationForTest = p => "forced verification failure";
                    try { PrivateDirectory.Create(child); return false; }
                    catch (IOException ex)
                    {
                        // Left behind on purpose, and the message carries no path.
                        if (!ex.Message.Contains("forced verification failure") || !ex.Message.Contains("left behind") ||
                            ex.Message.Contains(root) || !Directory.Exists(child)) return false;
                        Directory.Delete(child, false);
                    }
                    PrivateDirectory.NoPersistentAclsForTest = true;
                    return PrivateDirectory.Create(child).Contains("not protected") && Directory.Exists(child);
                }
                finally
                {
                    PrivateDirectory.NoPersistentAclsForTest = false;
                    TreeSrumRecovery.FailDaclVerificationForTest = previous;
                }
            });
        }

        private static bool PrivateDirectory_shared()
        {
            return CheckSharedFolder(FileSystemRights.DeleteSubdirectoriesAndFiles, false);
        }

        private static bool CheckSharedFolder(FileSystemRights rights, bool ancestor)
        {
            return InPrivateTestFolder(root => {
                var acl = Directory.GetAccessControl(root);
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                    rights, AccessControlType.Allow));
                Directory.SetAccessControl(root, acl);
                string temp = root;
                if (ancestor)
                {
                    temp = Path.Combine(root, "private");
                    PrivateDirectory.Create(temp);
                    if (!HasPrivateRules(temp, true)) return false;
                }
                return PrivateDirectory.Create(Path.Combine(temp, "child")) ==
                    "The TEMP folder may be replaceable by other accounts (permissions on " +
                    (ancestor ? "a folder 1 level above TEMP" : "the TEMP folder itself") + "); set TEMP to a private folder.";
            });
        }

        private static bool PrivateDirectory_parent_rules()
        {
            SecurityIdentifier user;
            var allowed = TreeSrumRecovery.GetExpectedPrivateDirectorySids(out user);
            const string installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
            Func<string, bool, bool> risk = (sddl, root) =>
                PrivateDirectory.IsDangerous(new RawSecurityDescriptor(sddl), root, allowed);
            return !risk("O:SYD:(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;" + user.Value + ")", false)
                && !risk("O:" + installer + "D:(A;;FA;;;" + installer + ")", false)
                && !risk("O:SYD:(A;;SD;;;BU)", true)
                && risk("O:SYD:(A;;SD;;;BU)", false)
                && risk("O:SYD:(A;;GWSD;;;BU)", true)
                && !risk("O:SYD:(A;;GW;;;BU)", false)
                && risk("O:SYD:(A;;0x40;;;BU)", true)
                && !risk("O:SYD:(A;CIIO;FA;;;BU)(A;CIIO;FA;;;CO)", false)
                && !risk("O:SYD:(A;;FA;;;S-1-3-4)(A;;FA;;;CO)", false)
                && risk("O:BUD:(A;;FA;;;SY)", false)
                && risk("O:SYD:(D;;SD;;;BU)(A;;SD;;;BU)", false);
        }

        private static bool CheckPrivateSwap(bool file)
        {
            return InPrivateTestFolder(root => {
                string path = Path.Combine(root, "candidate");
                string marker = file ? path : Path.Combine(path, "marker");
                PrivateDirectory.BeforeOpenForTest = created => {
                    if (file) Directory.Delete(created, false);
                    File.WriteAllText(marker, "keep");
                };
                try { PrivateDirectory.Create(path); return false; }
                catch (IOException ex)
                {
                    return ex.Message.Contains("left behind") && !ex.Message.Contains(root) &&
                        File.ReadAllText(marker) == "keep";
                }
                finally { PrivateDirectory.BeforeOpenForTest = null; }
            });
        }

        private static bool PrivateDirectory_archive()
        {
            return InPrivateTestFolder(root => {
                string zip = Path.Combine(root, "case.zip");
                string dest = Path.Combine(root, "Case_" + Guid.NewGuid().ToString("N"));
                using (var stream = File.Create(zip))
                using (var archive = new ZipArchive(stream, ZipArchiveMode.Create))
                using (var writer = new StreamWriter(archive.CreateEntry("sample.txt").Open()))
                    writer.Write("test");
                ArchiveIntake.ExtractSafely(zip, dest);
                CaseManager.CacheDirectoryForTest = dest;
                try { CaseManager.LoadCase(zip); return false; }
                catch (IOException ex)
                {
                    if ((ex.HResult & 65535) != 183 ||
                        !(ex.StackTrace.Contains("Directory.InternalMove") || ex.StackTrace.Contains("Directory.Move"))) return false;
                    if (File.ReadAllText(Path.Combine(dest, "sample.txt")) != "test") return false;
                }
                finally { CaseManager.CacheDirectoryForTest = null; }
                return HasPrivateRules(dest, true) && HasPrivateRules(Path.Combine(dest, "sample.txt"), false);
            });
        }

        private static bool PrivateDirectory_hive()
        {
            return InPrivateTestFolder(root => {
                string source = Path.Combine(root, "SYSTEM");
                File.WriteAllText(source, "test");
                var copy = OfflineHiveCopy.Create(source, new List<string>());
                if (copy == null) return false;
                try { return HasPrivateRules(copy.DirectoryPath, true, true) && HasPrivateRules(copy.HivePath, false, true); }
                finally { HandleTreeDelete.DeleteTree(copy.DirectoryPath); }
            });
        }

        private static bool PrivateDirectory_analysis()
        {
            var data = new CaseData();
            string path;
            PrivateDirectory.NoPersistentAclsForTest = true;
            try { path = CaseManager.CreateAnalysisWorkspace(data); }
            finally { PrivateDirectory.NoPersistentAclsForTest = false; }
            try
            {
                return HasPrivateRules(path, true) && data.LoadWarnings.Count == 1 &&
                    PrivateDirectory.IsTempWarning(data.LoadWarnings[0]) &&
                    !data.LoadWarnings[0].Contains("\\");
            }
            finally { HandleTreeDelete.DeleteTree(path); }
        }

        private static bool PrivateDirectory_ese()
        {
            PrivateDirectory.LiveCopyFolder folder = EseReader.CreateTempDirectory();
            try { return !folder.CheckIdentity && HasPrivateRules(folder.FolderPath, true, true); }
            finally { folder.Delete(); }
        }
    }
}
#endif
