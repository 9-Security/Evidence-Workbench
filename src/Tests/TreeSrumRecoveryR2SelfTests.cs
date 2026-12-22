#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using IR_Collect.Analysis;
using IR_Collect.Collectors;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateHardLinkW(string lpFileName, string lpExistingFileName, IntPtr lpSecurityAttributes);

        private static bool TreeSrum_R2_IsolationJunctionAclAndCleanupIdentity(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumR2Iso_");
            string juncParent = Path.Combine(root, "junc_parent");
            string evAlias = Path.Combine(root, "ev_alias");
            var dirsToCleanWithReadOnly = new List<string>();
            try
            {
                string evDir = Path.Combine(root, "ev_real");
                string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruDir);
                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                File.WriteAllBytes(dbPath, Encoding.ASCII.GetBytes("db-r2"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.chk"), Encoding.ASCII.GetBytes("chk-r2"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.log"), Encoding.ASCII.GetBytes("log-r2"));

                int esentutlCalls = 0;
                TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbPath);
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    esentutlCalls++;
                    return new EsentutlRunResult { ExitCode = 0 };
                };

                // 1. Parent that is a junction -> refused BEFORE anything is created.
                string realTarget = Path.Combine(root, "real_parent_target");
                Directory.CreateDirectory(realTarget);
                if (!TryRunMklink("/J \"" + juncParent + "\" \"" + realTarget + "\""))
                    return LogFailCheck(log, "TreeSrum_R2_CreateParentJunction", "mklink /J failed");

                TreeSrumRecoveryResult rJunc = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, juncParent);
                if (rJunc.Recovered || esentutlCalls != 0 ||
                    Directory.GetFileSystemEntries(realTarget).Length != 0 ||
                    string.IsNullOrEmpty(rJunc.FailureReason) ||
                    rJunc.FailureReason.IndexOf("reparse point", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R2_ParentJunctionRefused",
                        "calls=" + esentutlCalls + ", entries=" + Directory.GetFileSystemEntries(realTarget).Length +
                        ", reason=" + (rJunc.FailureReason ?? "<null>"));
                }

                // Ancestor of non-existent parent is a junction -> also refused before creating child.
                TreeSrumRecoveryResult rAncJunc = TreeSrumRecovery.TryRecoverAndExport(
                    dbPath, evDir, Path.Combine(juncParent, "nonexistent_child"));
                if (rAncJunc.Recovered || esentutlCalls != 0 ||
                    Directory.GetFileSystemEntries(realTarget).Length != 0 ||
                    string.IsNullOrEmpty(rAncJunc.FailureReason) ||
                    rAncJunc.FailureReason.IndexOf("reparse point", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R2_AncestorJunctionRefused",
                        "entries=" + Directory.GetFileSystemEntries(realTarget).Length +
                        ", reason=" + (rAncJunc.FailureReason ?? "<null>"));
                }

                // 2a. Private folder resolved inside evidence root through a different spelling (real junction on evidence root).
                string outInsideEv = Path.Combine(evDir, "inside_workspace");
                Directory.CreateDirectory(outInsideEv);
                if (!TryRunMklink("/J \"" + evAlias + "\" \"" + evDir + "\""))
                    return LogFailCheck(log, "TreeSrum_R2_CreateEvAliasJunction", "mklink /J failed");

                TreeSrumRecoveryResult rAlias = TreeSrumRecovery.TryRecoverAndExport(dbPath, evAlias, outInsideEv);
                if (rAlias.Recovered || esentutlCalls != 0 ||
                    Directory.GetDirectories(outInsideEv).Length != 0 ||
                    string.IsNullOrEmpty(rAlias.FailureReason) ||
                    rAlias.FailureReason.IndexOf("not isolated", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R2_DifferentSpellingJunctionRefused",
                        "calls=" + esentutlCalls + ", dirs=" + Directory.GetDirectories(outInsideEv).Length +
                        ", reason=" + (rAlias.FailureReason ?? "<null>"));
                }

                // 2b. Private folder resolved inside evidence root through injected GetFinalPathForTest -> refused and deleted.
                string outSeparate = Path.Combine(root, "out_separate");
                Directory.CreateDirectory(outSeparate);
                try
                {
                    TreeSrumRecovery.GetFinalPathForTest = delegate(string logicalPath, SafeFileHandle handle)
                    {
                        string realFinal = TreeSrumRecovery.GetRealFinalPathByHandle(handle);
                        if (!string.IsNullOrEmpty(logicalPath) &&
                            logicalPath.IndexOf("srum_recovery_", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            return Path.Combine(@"\\?\C:\synthetic_ev_root", "srum_recovery_aliased");
                        }
                        if (!string.IsNullOrEmpty(logicalPath) &&
                            string.Equals(Path.GetFullPath(logicalPath).TrimEnd('\\'), Path.GetFullPath(evDir).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                        {
                            return @"\\?\C:\synthetic_ev_root";
                        }
                        return realFinal;
                    };
                    TreeSrumRecoveryResult rInject = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outSeparate);
                    if (rInject.Recovered || esentutlCalls != 0 ||
                        Directory.GetDirectories(outSeparate).Length != 0 ||
                        string.IsNullOrEmpty(rInject.FailureReason) ||
                        rInject.FailureReason.IndexOf("not isolated", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        return LogFailCheck(log, "TreeSrum_R2_InjectedFinalPathInsideEvRefused",
                            "calls=" + esentutlCalls + ", dirs=" + Directory.GetDirectories(outSeparate).Length +
                            ", reason=" + (rInject.FailureReason ?? "<null>"));
                    }
                }
                finally
                {
                    TreeSrumRecovery.GetFinalPathForTest = null;
                }

                // 3. Protected ACL present on private folder (no inherited ACEs, only expected SIDs) + ReadOnly file inside private dir cleaned up via SetFileInformationByHandle.
                string outAcl = Path.Combine(root, "out_acl");
                Directory.CreateDirectory(outAcl);
                bool aclVerified = false;
                string aclDiag = "";
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    aclVerified = VerifyProtectedPrivateAcl(wd, out aclDiag);
                    string insideRo = Path.Combine(wd, "inside_ro.tmp");
                    File.WriteAllBytes(insideRo, new byte[] { 7, 7 });
                    File.SetAttributes(insideRo, FileAttributes.ReadOnly);
                    return new EsentutlRunResult { ExitCode = 0 };
                };
                TreeSrumRecoveryResult rAcl = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outAcl);
                if (!rAcl.Recovered || !aclVerified || Directory.GetDirectories(outAcl).Length != 0 ||
                    !string.IsNullOrEmpty(rAcl.CleanupWarning))
                    return LogFailCheck(log, "TreeSrum_R2_ProtectedAcl",
                        "recovered=" + rAcl.Recovered + ", aclOk=" + aclVerified + ", diag=" + aclDiag +
                        ", cleanupWarn=" + (rAcl.CleanupWarning ?? "<null>"));

                // 4. Cleanup identity changed -> do NOT delete, do NOT clear ReadOnly attributes, warn.
                string outId = Path.Combine(root, "out_id_change");
                Directory.CreateDirectory(outId);
                string capturedIdDir = null;
                string roFileInIdDir = null;
                bool flipIdentityNow = false;
                try
                {
                    TreeSrumRecovery.GetFinalPathForTest = delegate(string logicalPath, SafeFileHandle handle)
                    {
                        string realFinal = TreeSrumRecovery.GetRealFinalPathByHandle(handle);
                        if (flipIdentityNow && !string.IsNullOrEmpty(capturedIdDir) &&
                            !string.IsNullOrEmpty(logicalPath) &&
                            string.Equals(Path.GetFullPath(logicalPath).TrimEnd('\\'), Path.GetFullPath(capturedIdDir).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                        {
                            return @"\Device\HarddiskVolume99\moved_somewhere_else";
                        }
                        return realFinal;
                    };
                    TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                    {
                        capturedIdDir = wd;
                        roFileInIdDir = Path.Combine(wd, "readonly_guard.tmp");
                        File.WriteAllBytes(roFileInIdDir, new byte[] { 1, 2, 3 });
                        File.SetAttributes(roFileInIdDir, FileAttributes.ReadOnly);
                        flipIdentityNow = true;
                        return new EsentutlRunResult { ExitCode = 0 };
                    };
                    TreeSrumRecoveryResult rId = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outId);
                    if (!string.IsNullOrEmpty(capturedIdDir))
                        dirsToCleanWithReadOnly.Add(capturedIdDir);
                    bool stillExists = !string.IsNullOrEmpty(capturedIdDir) && Directory.Exists(capturedIdDir);
                    bool roUntouched = !string.IsNullOrEmpty(roFileInIdDir) && File.Exists(roFileInIdDir) &&
                        (File.GetAttributes(roFileInIdDir) & FileAttributes.ReadOnly) != 0;
                    if (!stillExists || !roUntouched || string.IsNullOrEmpty(rId.CleanupWarning) ||
                        rId.CleanupWarning.IndexOf("identity changed", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        return LogFailCheck(log, "TreeSrum_R2_CleanupIdentityChangedNoDelete",
                            "exists=" + stillExists + ", roUntouched=" + roUntouched + ", warn=" + (rId.CleanupWarning ?? "<null>"));
                    }
                }
                finally
                {
                    TreeSrumRecovery.GetFinalPathForTest = null;
                }

                // 5. Cleanup file whose final path resolves outside private dir -> never change its ReadOnly attribute, warn.
                string outEsc = Path.Combine(root, "out_file_outside");
                Directory.CreateDirectory(outEsc);
                string capturedEscDir = null;
                string escapedRoFile = null;
                try
                {
                    TreeSrumRecovery.GetFinalPathForTest = delegate(string logicalPath, SafeFileHandle handle)
                    {
                        if (!string.IsNullOrEmpty(escapedRoFile) && !string.IsNullOrEmpty(logicalPath) &&
                            string.Equals(Path.GetFullPath(logicalPath), Path.GetFullPath(escapedRoFile), StringComparison.OrdinalIgnoreCase))
                        {
                            return @"\Device\HarddiskVolume99\outside_target\secret.txt";
                        }
                        return TreeSrumRecovery.GetRealFinalPathByHandle(handle);
                    };
                    TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                    {
                        capturedEscDir = wd;
                        escapedRoFile = Path.Combine(wd, "escaped_ro.tmp");
                        File.WriteAllBytes(escapedRoFile, new byte[] { 9, 8, 7 });
                        File.SetAttributes(escapedRoFile, FileAttributes.ReadOnly);
                        return new EsentutlRunResult { ExitCode = 0 };
                    };
                    TreeSrumRecoveryResult rEsc = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outEsc);
                    if (!string.IsNullOrEmpty(capturedEscDir))
                        dirsToCleanWithReadOnly.Add(capturedEscDir);
                    bool escRoUntouched = !string.IsNullOrEmpty(escapedRoFile) && File.Exists(escapedRoFile) &&
                        (File.GetAttributes(escapedRoFile) & FileAttributes.ReadOnly) != 0;
                    if (!escRoUntouched || string.IsNullOrEmpty(rEsc.CleanupWarning))
                    {
                        return LogFailCheck(log, "TreeSrum_R2_CleanupNoAttrChangeOutside",
                            "roUntouched=" + escRoUntouched + ", warn=" + (rEsc.CleanupWarning ?? "<null>"));
                    }
                }
                finally
                {
                    TreeSrumRecovery.GetFinalPathForTest = null;
                }

                return true;
            }
            finally
            {
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TreeSrumRecovery.GetFinalPathForTest = null;
                foreach (string d in dirsToCleanWithReadOnly)
                    ClearReadOnlyRecursiveForTestCleanup(d);
                if (Directory.Exists(juncParent)) { try { Directory.Delete(juncParent, false); } catch { } }
                if (Directory.Exists(evAlias)) { try { Directory.Delete(evAlias, false); } catch { } }
                TryDeleteDir(root);
            }
        }

        private static bool VerifyProtectedPrivateAcl(string privateDir, out string diag)
        {
            diag = "";
            if (string.IsNullOrEmpty(privateDir) || !Directory.Exists(privateDir))
            {
                diag = "directory missing";
                return false;
            }

            DirectorySecurity sec = Directory.GetAccessControl(privateDir);
            if (!sec.AreAccessRulesProtected)
            {
                diag = "AreAccessRulesProtected=false";
                return false;
            }

            var expected = new HashSet<SecurityIdentifier>();
            using (WindowsIdentity me = WindowsIdentity.GetCurrent())
            {
                if (me != null && me.User != null) expected.Add(me.User);
            }
            expected.Add(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
            expected.Add(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));

            var observed = new HashSet<SecurityIdentifier>();
            AuthorizationRuleCollection rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier));
            if (rules == null || rules.Count == 0)
            {
                diag = "no access rules";
                return false;
            }

            foreach (FileSystemAccessRule rule in rules)
            {
                if (rule.IsInherited)
                {
                    diag = "found inherited ACE for " + rule.IdentityReference.Value;
                    return false;
                }
                if (rule.AccessControlType != AccessControlType.Allow)
                {
                    diag = "unexpected non-Allow ACE";
                    return false;
                }
                var sid = rule.IdentityReference as SecurityIdentifier;
                if (sid == null || !expected.Contains(sid))
                {
                    diag = "unexpected SID " + (rule.IdentityReference != null ? rule.IdentityReference.Value : "<null>");
                    return false;
                }
                observed.Add(sid);
            }

            if (observed.Count != expected.Count)
            {
                diag = "missing expected SIDs: observed=" + observed.Count + ", expected=" + expected.Count;
                return false;
            }

            string copiedDb = Path.Combine(privateDir, "SRUDB.dat");
            if (File.Exists(copiedDb))
            {
                FileSecurity fileSec = File.GetAccessControl(copiedDb);
                AuthorizationRuleCollection fileRules = fileSec.GetAccessRules(true, true, typeof(SecurityIdentifier));
                foreach (FileSystemAccessRule fr in fileRules)
                {
                    var sid = fr.IdentityReference as SecurityIdentifier;
                    if (sid == null || !expected.Contains(sid))
                    {
                        diag = "unexpected file SID " + (fr.IdentityReference != null ? fr.IdentityReference.Value : "<null>");
                        return false;
                    }
                }
            }

            return true;
        }

        private static bool TreeSrum_R2_HardLinkRejectedAndMetadataOverload(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumR2HL_");
            try
            {
                string evDir = Path.Combine(root, "ev");
                string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
                string outDir = Path.Combine(root, "out");
                Directory.CreateDirectory(sruDir);
                Directory.CreateDirectory(outDir);

                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                string chkPath = Path.Combine(sruDir, "SRU.chk");
                string logPath = Path.Combine(sruDir, "SRU.log");
                File.WriteAllBytes(dbPath, Encoding.ASCII.GetBytes("db-hl"));
                File.WriteAllBytes(chkPath, Encoding.ASCII.GetBytes("chk-hl"));
                File.WriteAllBytes(logPath, Encoding.ASCII.GetBytes("log-hl"));

                // 1. Create a hard link to SRU.log and verify SystemCollector metadata helper exposes NumberOfLinks == 2.
                string extraLink = Path.Combine(root, "hardlink_to_sru_log.bin");
                if (!CreateHardLinkW(extraLink, logPath, IntPtr.Zero))
                    return LogFailCheck(log, "TreeSrum_R2_CreateHardLink", "CreateHardLinkW failed win32=" + Marshal.GetLastWin32Error());

                string openStatus;
                using (SafeFileHandle h = SystemCollector.OpenModuleFile(logPath, out openStatus, true, false, true))
                {
                    if (h == null)
                        return LogFailCheck(log, "TreeSrum_R2_OpenHardLinked", "open failed: " + openStatus);
                    long sz1, sz2, sz3;
                    DateTime wt1, wt2, wt3;
                    uint attrs2, attrs3, links3;
                    bool ok1 = SystemCollector.TryGetModuleHandleMetadata(h, out sz1, out wt1);
                    bool ok2 = SystemCollector.TryGetModuleHandleMetadata(h, out sz2, out wt2, out attrs2);
                    bool ok3 = SystemCollector.TryGetModuleHandleMetadata(h, out sz3, out wt3, out attrs3, out links3);
                    if (!ok1 || !ok2 || !ok3 || sz1 != sz3 || links3 != 2u)
                        return LogFailCheck(log, "TreeSrum_R2_MetadataOverloads",
                            "ok=" + ok1 + "/" + ok2 + "/" + ok3 + ", links=" + links3);
                }

                // 2. Recovery rejects hard-linked sidecar SRU.log.
                int calls = 0;
                TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbPath);
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    calls++;
                    return new EsentutlRunResult { ExitCode = 0 };
                };

                var wLog = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outDir, wLog, new WindowsTree { SrumPath = dbPath });
                if (calls != 0 || wLog.Count != 1 || wLog[0].IndexOf("HardLinked", StringComparison.Ordinal) < 0 ||
                    Directory.GetDirectories(outDir).Length != 0)
                {
                    return LogFailCheck(log, "TreeSrum_R2_HardLinkedLogRejected",
                        "calls=" + calls + ", warn=" + string.Join(" | ", wLog.ToArray()));
                }

                // Fingerprint reports rejected:hard_link and hashes nothing.
                var hashed = new List<string>();
                TreeSrumRecovery.OnHashFingerprintFileForTest = delegate(string p) { hashed.Add(p); };
                try
                {
                    List<SrumFingerprintCandidate> fps = TreeSrumRecovery.EnumerateCandidateInputsForFingerprint(dbPath, true).ToList();
                    SrumFingerprintCandidate sel = fps.FirstOrDefault(x => x.IsSelectionToken);
                    if (sel == null || sel.Sha256OrToken != "rejected:hard_link" || hashed.Count != 0)
                        return LogFailCheck(log, "TreeSrum_R2_HardLinkedFingerprint",
                            "token=" + (sel != null ? sel.Sha256OrToken : "<null>") + ", hashed=" + hashed.Count);
                }
                finally
                {
                    TreeSrumRecovery.OnHashFingerprintFileForTest = null;
                }

                // 3. Remove sidecar hard link, add hard link to SRUDB.dat -> SRUDB.dat rejected as well.
                File.Delete(extraLink);
                string dbLink = Path.Combine(root, "hardlink_to_srudb.bin");
                if (!CreateHardLinkW(dbLink, dbPath, IntPtr.Zero))
                    return LogFailCheck(log, "TreeSrum_R2_CreateDbHardLink", "CreateHardLinkW failed");

                string outDir2 = Path.Combine(root, "out2");
                var wDb = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outDir2, wDb, new WindowsTree { SrumPath = dbPath });
                if (calls != 0 || wDb.Count != 1 || wDb[0].IndexOf("HardLinked", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "TreeSrum_R2_HardLinkedDbRejected",
                        "calls=" + calls + ", warn=" + string.Join(" | ", wDb.ToArray()));

                return true;
            }
            finally
            {
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TreeSrumRecovery.OnHashFingerprintFileForTest = null;
                TryDeleteDir(root);
            }
        }

        private static void ClearReadOnlyRecursiveForTestCleanup(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !Directory.Exists(path))
                    return;
                foreach (string f in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        FileAttributes a = File.GetAttributes(f);
                        if ((a & FileAttributes.ReadOnly) != 0)
                            File.SetAttributes(f, a & ~FileAttributes.ReadOnly);
                    }
                    catch { }
                }
                foreach (string d in Directory.EnumerateDirectories(path, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        FileAttributes a = File.GetAttributes(d);
                        if ((a & FileAttributes.ReadOnly) != 0)
                            File.SetAttributes(d, a & ~FileAttributes.ReadOnly);
                    }
                    catch { }
                }
                FileAttributes ra = File.GetAttributes(path);
                if ((ra & FileAttributes.ReadOnly) != 0)
                    File.SetAttributes(path, ra & ~FileAttributes.ReadOnly);
            }
            catch { }
        }
    }
}
#endif
