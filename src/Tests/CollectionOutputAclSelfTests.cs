#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using IR_Collect.Collectors;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        // Returns BOOLEAN (one byte), not BOOL.
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.I1)]
        private static extern bool CreateSymbolicLinkW(string link, string target, int flags);

        private static HashSet<SecurityIdentifier> ExpectedOutputSids()
        {
            SecurityIdentifier owner;
            return new HashSet<SecurityIdentifier>(PrivateDirectory.OutputPrincipals(PrivateDirectory.IsElevated(), out owner));
        }

        // The status a clean new output folder gets here: the test folder's own parents may be replaceable.
        private static string ExpectedCleanStatus(string output)
        {
            return PrivateDirectory.CheckCollectionOutputParents(output).Length == 0
                ? PrivateDirectory.Protected : PrivateDirectory.ReplaceableParent;
        }

        // Output folder: protected, own ACEs only, CI|OI FullControl for the output principals.
        // Inside it: only inherited ACEs for the same principals (folders also CI|OI without NoPropagate).
        private static bool HasOutputRules(string path, bool folder, bool top)
        {
            FileSystemSecurity acl = folder ? (FileSystemSecurity)Directory.GetAccessControl(path) : File.GetAccessControl(path);
            if (acl.AreAccessRulesProtected != top) return false;
            var expected = ExpectedOutputSids();
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow || rule.IsInherited == top ||
                    rule.FileSystemRights != FileSystemRights.FullControl ||
                    !expected.Remove((SecurityIdentifier)rule.IdentityReference)) return false;
                if (folder && (rule.InheritanceFlags != (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit) ||
                    rule.PropagationFlags != PropagationFlags.None)) return false;
            }
            return expected.Count == 0;
        }

        // Protected DACL with exactly the output principals (FullControl), no inherited ACE.
        private static bool HasProtectedFileRules(string path)
        {
            FileSecurity acl = File.GetAccessControl(path);
            if (!acl.AreAccessRulesProtected) return false;
            var expected = ExpectedOutputSids();
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow || rule.IsInherited ||
                    rule.FileSystemRights != FileSystemRights.FullControl ||
                    !expected.Remove((SecurityIdentifier)rule.IdentityReference)) return false;
            }
            return expected.Count == 0;
        }

        private static bool CollectionOutput_private_dacl()
        {
            return InPrivateTestFolder(root => {
                string output = Path.Combine(root, "IR_Output_CASE-ACL");
                using (PrivateDirectory.Outcome outcome = Collector.CreateCollectionOutputDirectory(output))
                {
                    if (outcome.Status != ExpectedCleanStatus(output) || outcome.Warning.Contains("TEMP") ||
                        outcome.Warning.Contains(root) || outcome.Handle == null || outcome.Handle.IsInvalid) return false;
                    // Collectors create their subfolders and files with ordinary calls; they must inherit the DACL.
                    string sub = Directory.CreateDirectory(Path.Combine(output, "JumpLists")).FullName;
                    string nested = Path.Combine(sub, "sample.bin");
                    File.WriteAllText(nested, "test");
                    string top = Path.Combine(output, "system_info.txt");
                    File.WriteAllText(top, "test");
                    return HasOutputRules(output, true, true) && HasOutputRules(nested, false, false) && HasOutputRules(top, false, false);
                }
            });
        }

        private static bool CollectionOutput_existing_refused()
        {
            return InPrivateTestFolder(root => {
                string output = Directory.CreateDirectory(Path.Combine(root, "IR_Output_CASE-OLD")).FullName;
                string marker = Path.Combine(output, "existing.txt");
                File.WriteAllText(marker, "existing");
                string before = Directory.GetAccessControl(output).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
                try { Collector.CreateCollectionOutputDirectory(output).Dispose(); return false; }
                catch (IOException ex)
                {
                    return ex.Message.Contains("could not be claimed without overwrite") && !ex.Message.Contains("TEMP") &&
                        File.ReadAllText(marker) == "existing" &&
                        before == Directory.GetAccessControl(output).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
                }
            });
        }

        private static bool CollectionOutput_no_persistent_acl_reported()
        {
            return InPrivateTestFolder(root => {
                string output = Path.Combine(root, "IR_Output_CASE-FAT");
                PrivateDirectory.Outcome outcome;
                PrivateDirectory.NoPersistentAclsForTest = true;
                try { outcome = Collector.CreateCollectionOutputDirectory(output); }
                finally { PrivateDirectory.NoPersistentAclsForTest = false; }
                outcome.Dispose();
                if (outcome.Status != PrivateDirectory.NotProtected || !outcome.Warning.Contains("not access-protected") ||
                    outcome.Warning.Contains("TEMP") || outcome.Warning.Contains(root) || !Directory.Exists(output)) return false;

                var context = new CollectionRunContext();
                context.OutputAccessProtection = outcome.Status;
                context.OutputAccessWarning = outcome.Warning;
                CollectionCoverageReport report = Collector.BuildCollectionCoverageReportForPolicy(output, "CASE-FAT", new List<string>(), context);
                string json = CollectionCoverageSerializer.Serialize(report);
                string path = Path.Combine(output, "collection_coverage.json");
                CollectionCoverageSerializer.SaveToFile(report, path);
                CollectionCoverageReport loaded = CollectionCoverageSerializer.LoadFromFile(path);
                CollectionCoverageReport legacy = Collector.BuildCollectionCoverageReportForPolicy(output, "CASE-OLD", new List<string>(), new CollectionRunContext());
                return report.OutputAccessProtection == "not_protected" &&
                    json.Contains("\"output_access_protection\":\"not_protected\"") &&
                    json.Contains("not access-protected") &&
                    loaded != null && loaded.OutputAccessProtection == "not_protected" &&
                    loaded.OutputAccessWarning == outcome.Warning &&
                    legacy.OutputAccessProtection == "unknown" && legacy.OutputAccessWarning == "";
            });
        }

        private static bool CollectionOutput_zip_and_hash_private()
        {
            // The target folder is an ordinary (inheriting) folder, so a private result can only come from creation.
            string work = CreateTempDir("IRCollectZipAcl_");
            try
            {
                string source = Directory.CreateDirectory(Path.Combine(work, "IR_Output_CASE-ZIP")).FullName;
                Directory.CreateDirectory(Path.Combine(source, "Prefetch"));
                File.WriteAllText(Path.Combine(source, "system_info.txt"), "zip test", new UTF8Encoding(false));
                string zipPath = Path.Combine(work, "CASE-ZIP.zip");
                string shaPath = zipPath + ".sha256";
                Collector.PackResult pack = Collector.PackDir(source, zipPath);
                if (pack.ZipPath != zipPath || pack.Sha256.Length != 64 || pack.Sha256 != Collector.ComputeSha256(zipPath) ||
                    pack.HashFileWarning != "") return false;
                // The sidecar is published by PackDir, next to the ZIP, with the same private DACL.
                if (!HasProtectedFileRules(zipPath) || !HasProtectedFileRules(shaPath)) return false;
                if (File.ReadAllText(shaPath) != pack.Sha256) return false;
                using (ZipArchive archive = ZipFile.OpenRead(zipPath))
                {
                    var entry = archive.Entries.FirstOrDefault(e => e.Name == "system_info.txt");
                    if (entry == null) return false;
                    using (var reader = new StreamReader(entry.Open())) if (reader.ReadToEnd() != "zip test") return false;
                }
                // No staging folder or partial file is left next to the ZIP.
                var leftovers = Directory.GetFileSystemEntries(work).Select(Path.GetFileName)
                    .Where(n => n.StartsWith(".", StringComparison.Ordinal)).ToList();
                if (leftovers.Count != 0) return false;
                // A taken name is never overwritten: the next ZIP gets a suffix and its own sidecar.
                byte[] firstZip = File.ReadAllBytes(zipPath);
                Collector.PackResult second = Collector.PackDir(source, zipPath);
                bool shaRejected = false;
                try { Collector.WriteNewTextAtomic(shaPath, "OTHER"); } catch (IOException) { shaRejected = true; }
                return second.ZipPath == Path.Combine(work, "CASE-ZIP_1.zip") && File.ReadAllBytes(zipPath).SequenceEqual(firstZip) &&
                    File.ReadAllText(second.ZipPath + ".sha256") == second.Sha256 && shaRejected &&
                    File.ReadAllText(shaPath) == pack.Sha256;
            }
            finally
            {
                TryDeleteDir(work);
            }
        }

        private static bool CollectionOutput_remote_mismatch_is_warning(StringBuilder sb)
        {
            return InPrivateTestFolder(root => {
                var previous = TreeSrumRecovery.FailDaclVerificationForTest;
                TreeSrumRecovery.FailDaclVerificationForTest = p => "forced verification failure";
                try
                {
                    // Local NTFS stays strict: a DACL that cannot be confirmed stops the collection.
                    string local = Path.Combine(root, "IR_Output_LOCAL");
                    try { Collector.CreateCollectionOutputDirectory(local).Dispose(); return false; }
                    catch (IOException ex) { if (!ex.Message.Contains("Collection output folder check failed")) return false; }
                    // A share on this computer is refused before anything is created (use the local path instead).
                    string unc = @"\\localhost\" + root[0] + "$" + root.Substring(2);
                    return RefusedOutputMessage(Path.Combine(unc, "IR_Output_SHARE")) == PrivateDirectory.LoopbackError &&
                        !Directory.Exists(Path.Combine(root, "IR_Output_SHARE"));
                }
                finally { TreeSrumRecovery.FailDaclVerificationForTest = previous; }
            });
        }

        private static bool CollectionOutput_gui_message_repeats_warning()
        {
            var report = new CollectionCoverageReport { OverallStatus = "complete", OutputAccessProtection = "not_protected",
                OutputAccessWarning = "Output volume does not keep permissions (e.g. FAT/exFAT); the collection output is not access-protected." };
            var result = new Collector.CollectionResult { FailedSteps = new List<string>(), CoverageReport = report };
            string withWarning = MainForm.BuildCollectionCompletionMessage(false, false, result);
            report.OutputAccessWarning = "";
            string clean = MainForm.BuildCollectionCompletionMessage(false, false, result);
            return withWarning.StartsWith("Collection Complete.", StringComparison.Ordinal) &&
                withWarning.Contains("Output permissions: Output volume does not keep permissions") &&
                clean == "Collection Complete.";
        }

        // While the verified handle is held, the output folder cannot be renamed away or deleted.
        private static bool CollectionOutput_held_handle_blocks_rename()
        {
            return InPrivateTestFolder(root => {
                string output = Path.Combine(root, "IR_Output_CASE-HOLD");
                string moved = Path.Combine(root, "moved");
                bool renameFailed = false, deleteFailed = false;
                using (PrivateDirectory.Outcome outcome = Collector.CreateCollectionOutputDirectory(output))
                {
                    try { Directory.Move(output, moved); } catch (IOException) { renameFailed = true; } catch (UnauthorizedAccessException) { renameFailed = true; }
                    try { Directory.Delete(output, false); } catch (IOException) { deleteFailed = true; } catch (UnauthorizedAccessException) { deleteFailed = true; }
                    if (!renameFailed || !deleteFailed || !Directory.Exists(output)) return false;
                }
                // Closed: the same rename now works, so the failures above came from the handle.
                Directory.Move(output, moved);
                return Directory.Exists(moved) && !Directory.Exists(output);
            });
        }

        // Elevated: SYSTEM + Administrators only (the unelevated half of the account has the same user SID).
        // The user's own folder is then not a trusted parent.
        private static bool CollectionOutput_elevated_principals()
        {
            SecurityIdentifier system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            SecurityIdentifier admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            SecurityIdentifier user;
            using (var identity = WindowsIdentity.GetCurrent()) user = identity.User;
            SecurityIdentifier elevatedOwner, plainOwner;
            SecurityIdentifier tokenOwner;
            List<SecurityIdentifier> elevated = PrivateDirectory.OutputPrincipals(true, true, out elevatedOwner);
            List<SecurityIdentifier> backupOperator = PrivateDirectory.OutputPrincipals(true, false, out tokenOwner);
            List<SecurityIdentifier> plain = PrivateDirectory.OutputPrincipals(false, out plainOwner);
            if (elevated.Count != 2 || !elevated.Contains(system) || !elevated.Contains(admins) || elevated.Contains(user) ||
                !admins.Equals(elevatedOwner)) return false;
            // An elevated token without the Administrators group (Backup Operators) keeps the user SID: without it the
            // collector could not open its own output.
            if (backupOperator.Count != 3 || !backupOperator.Contains(user) || !user.Equals(tokenOwner)) return false;
            if (plain.Count != 3 || !plain.Contains(user) || !plain.Contains(system) || !plain.Contains(admins)) return false;
            return InPrivateTestFolder(root => {
                string output = Path.Combine(root, "IR_Output_CASE-ELEV");
                // The elevated administrator set is passed directly: this test token may not hold Administrators.
                string asElevated = PrivateDirectory.CheckCollectionOutputParents(output, elevated);
                string asPlain = PrivateDirectory.CheckCollectionOutputParents(output, plain);
                // The test folder belongs to the user: a replace risk only when the user SID is not an output principal.
                return asElevated.Contains("the folder that holds the output") && !asPlain.Contains("the folder that holds the output");
            });
        }

        // A nested file and a grandchild folder get exactly the protected ACEs, inherited.
        private static bool CollectionOutput_inheritance_reaches_grandchildren()
        {
            return InPrivateTestFolder(root => {
                string output = Path.Combine(root, "IR_Output_CASE-INH");
                using (Collector.CreateCollectionOutputDirectory(output))
                {
                    string child = Directory.CreateDirectory(Path.Combine(output, "Browser")).FullName;
                    string grandchild = Directory.CreateDirectory(Path.Combine(child, "Chrome")).FullName;
                    string nested = Path.Combine(child, "History");
                    string deep = Path.Combine(grandchild, "History");
                    File.WriteAllText(nested, "x");
                    File.WriteAllText(deep, "x");
                    return HasOutputRules(output, true, true) && HasOutputRules(child, true, false) &&
                        HasOutputRules(grandchild, true, false) && HasOutputRules(nested, false, false) && HasOutputRules(deep, false, false);
                }
            });
        }

        private static RawSecurityDescriptor OutputDescriptor(InheritanceFlags inheritance, PropagationFlags propagation)
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            foreach (SecurityIdentifier sid in ExpectedOutputSids())
                security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, inheritance, propagation, AccessControlType.Allow));
            return new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        }

        private static bool CollectionOutput_noninheritable_ace_rejected()
        {
            const InheritanceFlags both = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            return PrivateDirectory.InheritanceProblem(OutputDescriptor(both, PropagationFlags.None)) == null &&
                PrivateDirectory.InheritanceProblem(OutputDescriptor(InheritanceFlags.ContainerInherit, PropagationFlags.None)) != null &&
                PrivateDirectory.InheritanceProblem(OutputDescriptor(InheritanceFlags.ObjectInherit, PropagationFlags.None)) != null &&
                PrivateDirectory.InheritanceProblem(OutputDescriptor(both, PropagationFlags.NoPropagateInherit)) != null &&
                PrivateDirectory.InheritanceProblem(OutputDescriptor(InheritanceFlags.None, PropagationFlags.None)) != null;
        }

        // A parent that other accounts can change gives status replaceable_parent, and the pre-collection check sees it.
        private static bool CollectionOutput_replaceable_parent_status()
        {
            return InPrivateTestFolder(root => {
                string open = Directory.CreateDirectory(Path.Combine(root, "open")).FullName;
                DirectorySecurity acl = Directory.GetAccessControl(open);
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                    FileSystemRights.Modify, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
                Directory.SetAccessControl(open, acl);
                string output = Path.Combine(open, "IR_Output_CASE-OPEN");
                string before = Collector.CheckCollectionOutputLocation(output);
                using (PrivateDirectory.Outcome outcome = Collector.CreateCollectionOutputDirectory(output))
                {
                    var context = new CollectionRunContext();
                    context.OutputAccessProtection = outcome.Status;
                    context.OutputAccessWarning = outcome.Warning;
                    string json = CollectionCoverageSerializer.Serialize(
                        Collector.BuildCollectionCoverageReportForPolicy(output, "CASE-OPEN", new List<string>(), context));
                    return before.Contains("the folder that holds the output") && outcome.Status == PrivateDirectory.ReplaceableParent &&
                        outcome.Warning.Contains("replaceable by other accounts") && !outcome.Warning.Contains(root) &&
                        json.Contains("\"output_access_protection\":\"replaceable_parent\"") &&
                        HasOutputRules(output, true, true);
                }
            });
        }

        // The returned hash is the published file's; a taken .sha256 name is a warning that keeps the ZIP and the hash;
        // a ZIP permission failure on local NTFS stops packaging and keeps the staged copy.
        // The returned hash is the published file's; a sidecar that cannot be published is a warning that keeps the ZIP
        // and the hash; a ZIP permission failure on local NTFS or a publish failure keeps the staged ZIP.
        private static bool CollectionOutput_zip_hash_from_handle(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectZipHash_");
            try
            {
                string source = Directory.CreateDirectory(Path.Combine(work, "IR_Output_CASE-H")).FullName;
                File.WriteAllText(Path.Combine(source, "system_info.txt"), "hash test", new UTF8Encoding(false));
                string zipPath = Path.Combine(work, "CASE-H.zip");
                Collector.PackResult pack;
                // A name taken between the check and the rename (here: the sidecar name).
                PrivateOutputFile.BeforeRenameForTest = target => {
                    if (target.EndsWith(".sha256", StringComparison.OrdinalIgnoreCase)) File.WriteAllText(target, "taken");
                };
                // Two sharing violations (antivirus, indexer) are retried.
                PrivateOutputFile.OpenForPublishSharingFailuresForTest = 2;
                try { pack = Collector.PackDir(source, zipPath); }
                finally
                {
                    PrivateOutputFile.BeforeRenameForTest = null;
                    PrivateOutputFile.OpenForPublishSharingFailuresForTest = 0;
                }
                if (pack.Sha256 != Collector.ComputeSha256(zipPath) || !pack.HashFileWarning.Contains(pack.Sha256) ||
                    File.ReadAllText(zipPath + ".sha256") != "taken") { sb.AppendLine("NOTE: sidecar race not reported"); return false; }
                if (Directory.GetDirectories(work, ".*").Length != 0) { sb.AppendLine("NOTE: staging left after sidecar race"); return false; }

                if (!PackKeepsStaged(source, Path.Combine(work, "CASE-F.zip"), delegate { PrivateOutputFile.FailProtectForTest = true; },
                    delegate { PrivateOutputFile.FailProtectForTest = false; }, sb)) return false;
                return PackKeepsStaged(source, Path.Combine(work, "CASE-S.zip"),
                    delegate { PrivateOutputFile.OpenForPublishSharingFailuresForTest = 10; },
                    delegate { PrivateOutputFile.OpenForPublishSharingFailuresForTest = 0; }, sb);
            }
            finally { TryDeleteDir(work); }
        }

        private static bool PackKeepsStaged(string source, string zip, Action arrange, Action restore, StringBuilder sb)
        {
            bool failed = false;
            arrange();
            try { Collector.PackDir(source, zip); }
            catch (IOException ex) { failed = ex.Message.Contains("packaged ZIP is kept in"); }
            finally { restore(); }
            string[] staged = Directory.GetDirectories(Path.GetDirectoryName(zip), "." + Path.GetFileName(zip) + ".staging-*");
            bool kept = staged.Length == 1 && File.Exists(Path.Combine(staged[0], Path.GetFileName(zip)));
            if (failed && kept && !File.Exists(zip)) return true;
            sb.AppendLine("NOTE: staged ZIP not kept for " + Path.GetFileName(zip) + ": failed=" + failed + " kept=" + kept);
            return false;
        }

        // Cleanup by name deletes only the folder whose identity was captured from the held handle.
        private static bool CollectionOutput_cleanup_checks_identity()
        {
            return InPrivateTestFolder(root => {
                string a = Path.Combine(root, "IR_Output_A"), b = Path.Combine(root, "IR_Output_B");
                PrivateDirectory.Outcome first = Collector.CreateCollectionOutputDirectory(a);
                PrivateDirectory.Outcome second = Collector.CreateCollectionOutputDirectory(b);
                try
                {
                    File.WriteAllText(Path.Combine(b, "evidence.txt"), "x");
                    bool released = false, refused = false;
                    try { HandleTreeDelete.DeleteTree(b, delegate { released = true; second.Dispose(); }, first.Volume, first.FileId, true); }
                    catch (UnsafeTreeEntryException ex) { refused = ex.Message.Contains("not the folder created for this collection"); }
                    if (!released || !refused || !File.Exists(Path.Combine(b, "evidence.txt"))) return false;
                    // The check is decided by the explicit flag, not by whether a handle is released first.
                    bool refusedWithoutRelease = false;
                    try { HandleTreeDelete.DeleteTree(b, null, first.Volume, first.FileId, true); }
                    catch (UnsafeTreeEntryException) { refusedWithoutRelease = true; }
                    if (!refusedWithoutRelease || !File.Exists(Path.Combine(b, "evidence.txt"))) return false;
                    HandleTreeDelete.DeleteTree(a, first.Dispose, first.Volume, first.FileId, true);
                    return !Directory.Exists(a) && Directory.Exists(b) && first.Handle == null && first.FileId != 0;
                }
                finally
                {
                    first.Dispose();
                    second.Dispose();
                }
            });
        }

        private static bool CollectionOutput_integrity_level_decides_elevation()
        {
            int rid = PrivateDirectory.CurrentIntegrityRid();
            return !PrivateDirectory.IsHighIntegrity(0x2000) && !PrivateDirectory.IsHighIntegrity(0x2100) &&
                PrivateDirectory.IsHighIntegrity(0x3000) && PrivateDirectory.IsHighIntegrity(0x4000) &&
                rid >= 0x1000 && PrivateDirectory.IsElevated() == PrivateDirectory.IsHighIntegrity(rid);
        }

        // A folder with the ZIP or the sidecar name makes the name taken; a published ZIP that cannot be verified is
        // reported at its published path, not as kept in staging.
        private static bool CollectionOutput_publish_name_checks(StringBuilder sb)
        {
            string work = CreateTempDir("IRCollectZipName_");
            try
            {
                string source = Directory.CreateDirectory(Path.Combine(work, "IR_Output_CASE-N")).FullName;
                File.WriteAllText(Path.Combine(source, "system_info.txt"), "name test", new UTF8Encoding(false));
                Directory.CreateDirectory(Path.Combine(work, "CASE-N.zip.sha256"));
                Directory.CreateDirectory(Path.Combine(work, "CASE-N_1.zip"));
                Collector.PackResult pack = Collector.PackDir(source, Path.Combine(work, "CASE-N.zip"));
                if (!string.Equals(pack.ZipPath, Path.Combine(work, "CASE-N_2.zip"), StringComparison.OrdinalIgnoreCase) ||
                    !File.Exists(pack.ZipPath + ".sha256") || File.Exists(Path.Combine(work, "CASE-N.zip")))
                {
                    sb.AppendLine("NOTE: folder names not treated as taken: " + pack.ZipPath);
                    return false;
                }
                string message = null;
                string unverified = Path.Combine(work, "CASE-U.zip");
                PrivateOutputFile.FailSameFileForTest = true;
                try { Collector.PackDir(source, unverified); }
                catch (IOException ex) { message = ex.Message; }
                finally { PrivateOutputFile.FailSameFileForTest = false; }
                if (message != null && message.Contains("published as " + unverified) && message.Contains("could not be verified") &&
                    !message.Contains("kept in") && File.Exists(unverified) && Directory.GetDirectories(work, ".*").Length == 0)
                    return true;
                sb.AppendLine("NOTE: unverified publish reported as: " + (message ?? "(no error)"));
                return false;
            }
            finally { TryDeleteDir(work); }
        }
    }
}
#endif
