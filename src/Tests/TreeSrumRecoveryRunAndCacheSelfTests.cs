#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeSrum_CommandLineSuccessFailureTimeoutAndCleanup(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumRun_");
            string evDir = Path.Combine(root, "evidence_host");
            string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
            Directory.CreateDirectory(sruDir);

            string[] files = { "SRUDB.dat", "SRU.chk", "SRU.log", "SRU00001.log", "SRUres00001.jrs", "SRUtmp.log", "SRUDB.jfm" };
            var beforeSize = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            var beforeSha = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string name in files)
            {
                string full = Path.Combine(sruDir, name);
                File.WriteAllBytes(full, Encoding.UTF8.GetBytes("synthetic-evidence-" + name));
                File.SetAttributes(full, FileAttributes.ReadOnly);
                beforeSize[full] = new FileInfo(full).Length;
                beforeSha[full] = EvidenceManifest.ComputeSha256(full);
            }

            string dbPath = Path.Combine(sruDir, "SRUDB.dat");
            var tree = new WindowsTree { SrumPath = dbPath };

            try
            {
                // 1. Success path: verify command line, working dir, export on copy, tagged facts, notice, cleanup, unchanged evidence.
                string outOk = Path.Combine(root, "analysis_ok");
                Directory.CreateDirectory(outOk);
                string capturedExe = null;
                string capturedArgs = null;
                string capturedWorkDir = null;
                int capturedTimeout = 0;
                string exportedCopyPath = null;

                TreeSrumRecovery.ExportSrumForTest = delegate(string path)
                {
                    if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(dbPath), StringComparison.OrdinalIgnoreCase))
                        return MakeDirtyExport();
                    exportedCopyPath = Path.GetFullPath(path);
                    return MakeSyntheticSrumExport();
                };
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    capturedExe = exe;
                    capturedArgs = args;
                    capturedWorkDir = wd;
                    capturedTimeout = timeout;
                    if (!Directory.Exists(wd) || !File.Exists(Path.Combine(wd, "SRUDB.dat")))
                        throw new InvalidOperationException("Private copy missing during esentutl call");
                    return new EsentutlRunResult { ExitCode = 0, StdOut = "Operation completed successfully." };
                };

                var warnOk = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outOk, warnOk, tree);

                string expectedArgs = "/r SRU /l \"" + capturedWorkDir + "\" /s \"" + capturedWorkDir + "\" /d \"" + capturedWorkDir + "\" /i /o";
                bool cmdOk = !string.IsNullOrEmpty(capturedExe) &&
                    capturedExe.EndsWith("\\esentutl.exe", StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrEmpty(capturedWorkDir) &&
                    CaseManager.IsPathUnderRoot(capturedWorkDir, outOk) &&
                    !CaseManager.IsPathUnderRoot(capturedWorkDir, evDir) &&
                    capturedArgs == expectedArgs &&
                    capturedArgs.IndexOf(evDir, StringComparison.OrdinalIgnoreCase) < 0 &&
                    capturedArgs.IndexOf(sruDir, StringComparison.OrdinalIgnoreCase) < 0 &&
                    capturedTimeout == 120000;
                if (!cmdOk)
                    return LogFailCheck(log, "TreeSrum_CommandLine", "exe=" + capturedExe + ", args=" + capturedArgs + ", wd=" + capturedWorkDir);

                if (Directory.Exists(capturedWorkDir) || Directory.GetDirectories(outOk).Length != 0)
                    return LogFailCheck(log, "TreeSrum_SuccessCleanup", "private dir still exists: " + capturedWorkDir);

                if (string.IsNullOrEmpty(exportedCopyPath) ||
                    !string.Equals(exportedCopyPath, Path.Combine(capturedWorkDir, "SRUDB.dat"), StringComparison.OrdinalIgnoreCase))
                    return LogFailCheck(log, "TreeSrum_ExportOnCopy", "exported=" + (exportedCopyPath ?? "<null>"));

                if (warnOk.Count != 1 || warnOk[0] != TreeSrumRecovery.RecoveryLoadNotice)
                    return LogFailCheck(log, "TreeSrum_SuccessNotice", "warnings=" + string.Join(" | ", warnOk.ToArray()));

                string netCsv = Path.Combine(outOk, ArtifactNames.SrumNetworkUsageCsv);
                string appCsv = Path.Combine(outOk, ArtifactNames.SrumAppUsageCsv);
                if (!File.Exists(netCsv) || !File.Exists(appCsv))
                    return LogFailCheck(log, "TreeSrum_SuccessCsvs", "missing derived CSVs");

                List<Fact> netFacts = SrumNetworkNormalizer.ToFacts(netCsv);
                List<Fact> appFacts = SrumAppNormalizer.ToFacts(appCsv);
                if (netFacts.Count != 1 || appFacts.Count != 1 ||
                    !netFacts[0].ParserNote.Contains(TreeSrumRecovery.RecoveredRowParserNote) ||
                    !appFacts[0].ParserNote.Contains(TreeSrumRecovery.RecoveredRowParserNote))
                    return LogFailCheck(log, "TreeSrum_TaggedFacts",
                        "net=" + netFacts.Count + ", app=" + appFacts.Count + ", note=" + (netFacts.Count > 0 ? netFacts[0].ParserNote : ""));

                if (!VerifyEvidenceFilesUnchanged(beforeSize, beforeSha, log, "TreeSrum_EvidenceAfterSuccess"))
                    return false;

                // 2. Failure path (non-zero exit code -515 + long/unsafe output).
                string outFail = Path.Combine(root, "analysis_fail");
                Directory.CreateDirectory(outFail);
                string failWorkDir = null;
                TreeSrumRecovery.ExportSrumForTest = delegate(string path) { return MakeDirtyExport(); };
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    failWorkDir = wd;
                    return new EsentutlRunResult
                    {
                        ExitCode = -515,
                        StdOut = "Initiating RECOVERY mode...\r\nOperation terminated with error -515 \x00\u202E" + new string('Z', 400) + "\r\nsecond line"
                    };
                };

                var warnFail = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outFail, warnFail, tree);
                bool failOk = !string.IsNullOrEmpty(failWorkDir) && !Directory.Exists(failWorkDir) &&
                    Directory.GetDirectories(outFail).Length == 0 &&
                    !File.Exists(Path.Combine(outFail, ArtifactNames.SrumAppUsageCsv)) &&
                    warnFail.Count == 1 &&
                    warnFail[0].Contains("JET_err -550") &&
                    warnFail[0].Contains("esentutl exited with -515: Operation terminated with error -515") &&
                    warnFail[0].IndexOf('\0') < 0 &&
                    warnFail[0].IndexOf('\u202E') < 0 &&
                    warnFail[0].EndsWith("...", StringComparison.Ordinal) &&
                    warnFail[0].Length < 550;
                if (!failOk)
                    return LogFailCheck(log, "TreeSrum_EsentutlFailure", "warn=" + string.Join(" | ", warnFail.ToArray()));

                if (!VerifyEvidenceFilesUnchanged(beforeSize, beforeSha, log, "TreeSrum_EvidenceAfterFailure"))
                    return false;

                // 3. Timeout path.
                string outTo = Path.Combine(root, "analysis_timeout");
                Directory.CreateDirectory(outTo);
                string timeoutWorkDir = null;
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    timeoutWorkDir = wd;
                    return new EsentutlRunResult
                    {
                        TimedOut = true,
                        ExitCode = -1,
                        StdErr = "hung\x1B" + new string('Q', 400) + "\r\nline2"
                    };
                };

                var warnTo = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outTo, warnTo, tree);
                bool timeoutOk = !string.IsNullOrEmpty(timeoutWorkDir) && !Directory.Exists(timeoutWorkDir) &&
                    Directory.GetDirectories(outTo).Length == 0 &&
                    !File.Exists(Path.Combine(outTo, ArtifactNames.SrumAppUsageCsv)) &&
                    warnTo.Count == 1 &&
                    warnTo[0].Contains("JET_err -550") &&
                    warnTo[0].Contains("esentutl timed out after 120s: hung") &&
                    warnTo[0].IndexOf('\x1B') < 0 &&
                    warnTo[0].EndsWith("...", StringComparison.Ordinal) &&
                    warnTo[0].Length < 550;
                if (!timeoutOk)
                    return LogFailCheck(log, "TreeSrum_EsentutlTimeout", "warn=" + string.Join(" | ", warnTo.ToArray()));

                return VerifyEvidenceFilesUnchanged(beforeSize, beforeSha, log, "TreeSrum_EvidenceAfterTimeout");
            }
            finally
            {
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                foreach (string name in files)
                {
                    string full = Path.Combine(sruDir, name);
                    try { if (File.Exists(full)) File.SetAttributes(full, FileAttributes.Normal); } catch { }
                }
                TryDeleteDir(root);
            }
        }

        private static bool TreeSrum_CacheFingerprintRevision14AndOversizeSkip(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumCache_");
            CaseData c1 = null, c2 = null, c3 = null, c4 = null, c5 = null;
            try
            {
                if (TreeSrumRecovery.MaxFingerprintHashBytes != 256L * 1024L * 1024L)
                    return LogFailCheck(log, "TreeSrum_MaxHashLimit", "expected 256 MiB");

                string treeDir = Path.Combine(root, "tree");
                string cacheRoot = Path.Combine(root, "cache");
                string sruDir = Path.Combine(treeDir, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruDir);

                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                string log1Path = Path.Combine(sruDir, "SRU00001.log");
                File.WriteAllBytes(dbPath, Encoding.ASCII.GetBytes("synthetic-db"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.chk"), Encoding.ASCII.GetBytes("chk-v1"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.log"), Encoding.ASCII.GetBytes("log-v1"));
                File.WriteAllBytes(log1Path, Encoding.ASCII.GetBytes("gen1-v1"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRUres00001.jrs"), Encoding.ASCII.GetBytes("res1"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRUtmp.log"), Encoding.ASCII.GetBytes("tmp1"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRUDB.jfm"), Encoding.ASCII.GetBytes("jfm1"));
                File.WriteAllBytes(Path.Combine(sruDir, "notes.txt"), Encoding.ASCII.GetBytes("ignore-me"));

                TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbPath);
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    return new EsentutlRunResult { ExitCode = 0 };
                };

                c1 = CaseManager.LoadCaseFromFolder(treeDir);
                if (FactStoreBuildCoordinator.WindowsRulesRevision != 14 ||
                    string.Equals(FactStoreBuildCoordinator.BuildConfigFingerprint(c1, 13),
                        FactStoreBuildCoordinator.BuildConfigFingerprint(c1), StringComparison.Ordinal))
                    return LogFailCheck(log, "TreeSrum_CacheRev14", "WindowsRulesRevision != 14");

                // 1. Cold build: SRUM logs included in fingerprint, decoy excluded.
                FactStoreBuildResult b1 = FactStoreBuildCoordinator.Build(c1, true, true, cacheRoot);
                bool coldOk = b1.BuildMode == "Full" && b1.CacheWritten &&
                    b1.Inputs.Any(x => (x.RelativePath ?? "").EndsWith("SRUDB.dat", StringComparison.OrdinalIgnoreCase)) &&
                    b1.Inputs.Any(x => (x.RelativePath ?? "").EndsWith("SRU.chk", StringComparison.OrdinalIgnoreCase)) &&
                    b1.Inputs.Any(x => (x.RelativePath ?? "").EndsWith("SRU.log", StringComparison.OrdinalIgnoreCase)) &&
                    b1.Inputs.Any(x => (x.RelativePath ?? "").EndsWith("SRU00001.log", StringComparison.OrdinalIgnoreCase)) &&
                    b1.Inputs.Any(x => (x.RelativePath ?? "").EndsWith("SRUres00001.jrs", StringComparison.OrdinalIgnoreCase)) &&
                    b1.Inputs.Any(x => (x.RelativePath ?? "").EndsWith("SRUtmp.log", StringComparison.OrdinalIgnoreCase)) &&
                    b1.Inputs.Any(x => (x.RelativePath ?? "").EndsWith("SRUDB.jfm", StringComparison.OrdinalIgnoreCase)) &&
                    !b1.Inputs.Any(x => (x.RelativePath ?? "").EndsWith("notes.txt", StringComparison.OrdinalIgnoreCase)) &&
                    b1.Store.Facts.Any(f => f.Source == SrumNetworkNormalizer.SourceName && f.ParserNote.Contains(TreeSrumRecovery.RecoveredRowParserNote)) &&
                    b1.Store.Facts.Any(f => f.Source == SrumAppNormalizer.SourceName && f.ParserNote.Contains(TreeSrumRecovery.RecoveredRowParserNote)) &&
                    c1.LoadWarnings.Contains(TreeSrumRecovery.RecoveryLoadNotice);
                if (!coldOk)
                    return LogFailCheck(log, "TreeSrum_CacheCold",
                        "mode=" + b1.BuildMode + ", inputs=" + string.Join(";", b1.Inputs.Select(x => x.RelativePath).ToArray()));

                // 2. Warm build unchanged -> Reused.
                c2 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b2 = FactStoreBuildCoordinator.Build(c2, true, true, cacheRoot);
                if (b2.BuildMode != "Reused" || !c2.LoadWarnings.Contains(TreeSrumRecovery.RecoveryLoadNotice))
                    return LogFailCheck(log, "TreeSrum_CacheWarm", "mode=" + b2.BuildMode);

                // 3. Modifying a sibling log invalidates cache even when derived CSV bytes stay identical.
                File.WriteAllBytes(log1Path, Encoding.ASCII.GetBytes("gen1-v2-modified"));
                c3 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b3 = FactStoreBuildCoordinator.Build(c3, true, true, cacheRoot);
                if (b3.BuildMode != "Full")
                    return LogFailCheck(log, "TreeSrum_CacheInvalidateOnLogModify", "mode=" + b3.BuildMode);

                // 4. Adding a new sibling log invalidates cache.
                File.WriteAllBytes(Path.Combine(sruDir, "SRU00002.log"), Encoding.ASCII.GetBytes("gen2"));
                c4 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b4 = FactStoreBuildCoordinator.Build(c4, true, true, cacheRoot);
                if (b4.BuildMode != "Full" ||
                    !b4.Inputs.Any(x => (x.RelativePath ?? "").EndsWith("SRU00002.log", StringComparison.OrdinalIgnoreCase)))
                    return LogFailCheck(log, "TreeSrum_CacheInvalidateOnLogAdd", "mode=" + b4.BuildMode);

                // 5. Persisted cache stamped with rev 13 is NOT reused.
                string json;
                using (var fs = new FileStream(b4.CachePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var gz = new GZipStream(fs, CompressionMode.Decompress))
                using (var sr = new StreamReader(gz, Encoding.UTF8))
                    json = sr.ReadToEnd();
                string oldFp = FactStoreBuildCoordinator.BuildConfigFingerprint(c4, 13);
                string curFp = FactStoreBuildCoordinator.BuildConfigFingerprint(c4);
                using (var fs = new FileStream(b4.CachePath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var gz = new GZipStream(fs, CompressionMode.Compress))
                using (var sw = new StreamWriter(gz, new UTF8Encoding(false)))
                    sw.Write(json.Replace(curFp, oldFp));
                c5 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b5 = FactStoreBuildCoordinator.Build(c5, true, true, cacheRoot);
                if (b5.BuildMode != "Full")
                    return LogFailCheck(log, "TreeSrum_CacheRev13Rejected", "rev 13 cache was reused");

                // 6. Oversized log file is included with size+mtime+OVERSIZED token and NEVER hashed.
                string oversizedLog = Path.Combine(sruDir, "SRU00003.log");
                File.WriteAllBytes(oversizedLog, new byte[1024]);
                var hashedFiles = new List<string>();
                TreeSrumRecovery.MaxFingerprintHashBytesForTest = 512L;
                TreeSrumRecovery.OnHashFingerprintFileForTest = delegate(string p) { hashedFiles.Add(Path.GetFileName(p)); };
                try
                {
                    var directCase = new CaseData
                    {
                        ExtractPath = treeDir,
                        EvidencePath = treeDir,
                        WindowsTree = new WindowsTree { SrumPath = dbPath }
                    };
                    List<FactStoreInputFingerprint> manifest = FactStoreBuildCoordinator.BuildInputManifest(directCase);
                    FactStoreInputFingerprint bigFp = manifest.FirstOrDefault(x =>
                        (x.RelativePath ?? "").EndsWith("SRU00003.log", StringComparison.OrdinalIgnoreCase));
                    if (bigFp == null || bigFp.Size != 1024L || string.IsNullOrEmpty(bigFp.MtimeUtc) ||
                        !(bigFp.Sha256 ?? "").StartsWith("OVERSIZED|", StringComparison.Ordinal) ||
                        hashedFiles.Contains("SRU00003.log", StringComparer.OrdinalIgnoreCase) ||
                        !hashedFiles.Contains("SRU00001.log", StringComparer.OrdinalIgnoreCase))
                        return LogFailCheck(log, "TreeSrum_OversizeNotHashed",
                            "bigFp=" + (bigFp != null ? bigFp.Sha256 : "<null>") + ", hashed=" + string.Join(",", hashedFiles.ToArray()));
                }
                finally
                {
                    TreeSrumRecovery.MaxFingerprintHashBytesForTest = null;
                    TreeSrumRecovery.OnHashFingerprintFileForTest = null;
                }

                // 7. Fingerprint list is strictly bounded even with 70 logs beside SRUDB.dat.
                string manyDir = Path.Combine(root, "many_sru");
                Directory.CreateDirectory(manyDir);
                string manyDb = Path.Combine(manyDir, "SRUDB.dat");
                File.WriteAllBytes(manyDb, new byte[16]);
                for (int i = 1; i <= 70; i++)
                    File.WriteAllBytes(Path.Combine(manyDir, "SRU" + i.ToString("X5", CultureInfo.InvariantCulture) + ".log"), new byte[8]);
                List<SrumFingerprintCandidate> bounded = TreeSrumRecovery.EnumerateCandidateInputsForFingerprint(manyDb, true).ToList();
                if (bounded.Count != 67 || !bounded[0].IsSelectionToken ||
                    bounded[0].Sha256OrToken != "rejected:log_count_limit") // 1 selection token + 1 SRUDB.dat + capped 65 (MaxLogAndJrsFiles + 1) logs
                    return LogFailCheck(log, "TreeSrum_FingerprintBounded", "count=" + bounded.Count);

                return true;
            }
            finally
            {
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TreeSrumRecovery.MaxFingerprintHashBytesForTest = null;
                TreeSrumRecovery.OnHashFingerprintFileForTest = null;
                if (c1 != null) CaseManager.RemoveCase(c1);
                if (c2 != null) CaseManager.RemoveCase(c2);
                if (c3 != null) CaseManager.RemoveCase(c3);
                if (c4 != null) CaseManager.RemoveCase(c4);
                if (c5 != null) CaseManager.RemoveCase(c5);
                TryDeleteDir(root);
            }
        }

        private static bool VerifyEvidenceFilesUnchanged(
            Dictionary<string, long> beforeSize,
            Dictionary<string, string> beforeSha,
            StringBuilder log,
            string checkName)
        {
            foreach (KeyValuePair<string, long> kv in beforeSize)
            {
                if (!File.Exists(kv.Key))
                    return LogFailCheck(log, checkName, "missing file: " + kv.Key);
                long afterSize = new FileInfo(kv.Key).Length;
                string afterSha = EvidenceManifest.ComputeSha256(kv.Key);
                if (afterSize != kv.Value || !string.Equals(afterSha, beforeSha[kv.Key], StringComparison.OrdinalIgnoreCase))
                    return LogFailCheck(log, checkName, "evidence file changed: " + Path.GetFileName(kv.Key));
            }
            return true;
        }
    }
}
#endif
