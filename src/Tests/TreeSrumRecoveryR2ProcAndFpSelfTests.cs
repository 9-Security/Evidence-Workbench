#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private sealed class SyntheticEsentutlProcess : IEsentutlProcess
        {
            private readonly string _workingDir;
            private readonly Func<string, int, int, bool> _onWait;
            private readonly bool _assignSucceeds;
            private readonly bool _stoppable;
            private int _waitCalls;
            private volatile bool _exited;
            private int _exitCode;

            internal bool JobAssigned;
            internal bool JobTerminated;
            internal bool KillCalled;
            internal bool Disposed;
            internal string StdOutText = "";
            internal string StdErrText = "";

            internal SyntheticEsentutlProcess(
                string workingDir,
                bool assignSucceeds,
                bool stoppable,
                Func<string, int, int, bool> onWait)
            {
                _workingDir = workingDir;
                _assignSucceeds = assignSucceeds;
                _stoppable = stoppable;
                _onWait = onWait;
                _exitCode = -1;
            }

            public bool HasExited { get { return _exited; } }
            public int ExitCode { get { return _exitCode; } }

            public bool AssignToJob()
            {
                JobAssigned = _assignSucceeds;
                return _assignSucceeds;
            }

            public void StartOutputReaders(int maxChars) { }

            public bool WaitForExit(int milliseconds)
            {
                if (_exited)
                    return true;
                int call = Interlocked.Increment(ref _waitCalls);
                if (_onWait != null)
                {
                    if (_onWait(_workingDir, call, milliseconds))
                    {
                        _exited = true;
                        _exitCode = 0;
                        return true;
                    }
                    return _exited;
                }
                Thread.Sleep(Math.Min(milliseconds, 15));
                return _exited;
            }

            public bool TerminateJob()
            {
                JobTerminated = true;
                if (_stoppable)
                    _exited = true;
                return _stoppable;
            }

            public void TryKillProcess()
            {
                KillCalled = true;
                if (_stoppable)
                    _exited = true;
            }

            public void WaitForOutputReaders(int milliseconds) { }
            public string ReadStdOut() { return StdOutText; }
            public string ReadStdErr() { return StdErrText; }
            public void Dispose() { Disposed = true; }
        }

        private static bool TreeSrum_R2_JobTimeoutNonStoppableGrowthCapAndFreeSpace(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumR2Proc_");
            string unstoppedPrivateDir = null;
            try
            {
                // 1. Real Win32 Job Object smoke test (validates JOBOBJECT_EXTENDED_LIMIT_INFORMATION P/Invoke layout).
                IntPtr jobHandle;
                int jobErr;
                if (!TreeSrumRecovery.TryCreateKillOnCloseJobObject(out jobHandle, out jobErr) || jobHandle == IntPtr.Zero)
                    return LogFailCheck(log, "TreeSrum_R2_RealJobObjectCreate", "win32=" + jobErr);
                if (!TreeSrumRecovery.TryTerminateAndCloseJobObject(jobHandle))
                    return LogFailCheck(log, "TreeSrum_R2_RealJobObjectTerminate", "TerminateJobObject failed");

                string evDir = Path.Combine(root, "ev");
                string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruDir);
                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                File.WriteAllBytes(dbPath, Encoding.ASCII.GetBytes("synthetic-db-bytes-123456"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.chk"), Encoding.ASCII.GetBytes("chk"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.log"), Encoding.ASCII.GetBytes("log"));
                var tree = new WindowsTree { SrumPath = dbPath };
                TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbPath);

                // 2. Timeout -> job terminated, process exit confirmed, private dir deleted.
                string outTo = Path.Combine(root, "out_to");
                Directory.CreateDirectory(outTo);
                SyntheticEsentutlProcess toProc = null;
                string toWd = null;
                TreeSrumRecovery.EsentutlTimeoutMsForTest = 60;
                TreeSrumRecovery.GrowthPollIntervalMsForTest = 15;
                TreeSrumRecovery.StopConfirmTimeoutMsForTest = 200;
                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    toWd = wd;
                    toProc = new SyntheticEsentutlProcess(wd, true, true, null);
                    toProc.StdErrText = "stuck in replay";
                    return toProc;
                };
                var wTo = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outTo, wTo, tree);
                if (toProc == null || !toProc.JobAssigned || !toProc.JobTerminated || !toProc.HasExited || !toProc.Disposed ||
                    string.IsNullOrEmpty(toWd) || Directory.Exists(toWd) ||
                    wTo.Count != 1 || wTo[0].IndexOf("esentutl timed out", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R2_TimeoutJobTerminated",
                        "proc=" + (toProc != null) + ", term=" + (toProc != null && toProc.JobTerminated) +
                        ", exited=" + (toProc != null && toProc.HasExited) + ", warn=" + string.Join(" | ", wTo.ToArray()));
                }

                // 3. Non-stoppable process (seam) -> "esentutl could not be stopped", NO deletion, warning names private folder.
                string outUnstop = Path.Combine(root, "out_unstop");
                Directory.CreateDirectory(outUnstop);
                SyntheticEsentutlProcess unstopProc = null;
                TreeSrumRecovery.EsentutlTimeoutMsForTest = 40;
                TreeSrumRecovery.GrowthPollIntervalMsForTest = 15;
                TreeSrumRecovery.StopConfirmTimeoutMsForTest = 80;
                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    unstoppedPrivateDir = wd;
                    unstopProc = new SyntheticEsentutlProcess(wd, true, false, null);
                    return unstopProc;
                };
                var wUnstop = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outUnstop, wUnstop, tree);
                bool unstopOk = unstopProc != null && unstopProc.JobTerminated && unstopProc.KillCalled && unstopProc.Disposed &&
                    !string.IsNullOrEmpty(unstoppedPrivateDir) &&
                    Directory.Exists(unstoppedPrivateDir) &&
                    File.Exists(Path.Combine(unstoppedPrivateDir, "SRUDB.dat")) &&
                    wUnstop.Count == 1 &&
                    wUnstop[0].IndexOf("esentutl could not be stopped", StringComparison.Ordinal) >= 0 &&
                    wUnstop[0].IndexOf(unstoppedPrivateDir, StringComparison.OrdinalIgnoreCase) >= 0;
                if (!unstopOk)
                {
                    return LogFailCheck(log, "TreeSrum_R2_NonStoppableNoDelete",
                        "exists=" + (!string.IsNullOrEmpty(unstoppedPrivateDir) && Directory.Exists(unstoppedPrivateDir)) +
                        ", warn=" + string.Join(" | ", wUnstop.ToArray()));
                }

                // 4. Job assignment failure -> killed and given up, private folder removed.
                string outAssign = Path.Combine(root, "out_assign");
                Directory.CreateDirectory(outAssign);
                SyntheticEsentutlProcess assignProc = null;
                TreeSrumRecovery.EsentutlTimeoutMsForTest = 5000;
                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    assignProc = new SyntheticEsentutlProcess(wd, false, true, null);
                    return assignProc;
                };
                var wAssign = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outAssign, wAssign, tree);
                if (assignProc == null || !assignProc.KillCalled || !assignProc.Disposed ||
                    Directory.GetDirectories(outAssign).Length != 0 ||
                    wAssign.Count != 1 || wAssign[0].IndexOf("job object", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R2_JobAssignFailed",
                        "killed=" + (assignProc != null && assignProc.KillCalled) + ", warn=" + string.Join(" | ", wAssign.ToArray()));
                }

                // 5. Exception during wait -> finally still terminates job and cleans up.
                string outEx = Path.Combine(root, "out_ex");
                Directory.CreateDirectory(outEx);
                SyntheticEsentutlProcess exProc = null;
                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    exProc = new SyntheticEsentutlProcess(wd, true, true, delegate(string dir, int call, int ms)
                    {
                        throw new InvalidOperationException("simulated wait fault");
                    });
                    return exProc;
                };
                var wEx = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outEx, wEx, tree);
                if (exProc == null || !exProc.JobTerminated || !exProc.Disposed ||
                    Directory.GetDirectories(outEx).Length != 0)
                {
                    return LogFailCheck(log, "TreeSrum_R2_ExceptionFinallyTerminates",
                        "term=" + (exProc != null && exProc.JobTerminated) + ", warn=" + string.Join(" | ", wEx.ToArray()));
                }

                // 6. Growth cap reached (seam writes a growing file) -> job stopped with exact message.
                string outGrow = Path.Combine(root, "out_grow");
                Directory.CreateDirectory(outGrow);
                SyntheticEsentutlProcess growProc = null;
                TreeSrumRecovery.EsentutlTimeoutMsForTest = 10000;
                TreeSrumRecovery.GrowthPollIntervalMsForTest = 15;
                TreeSrumRecovery.MaxPrivateDirGrowthCapBytesForTest = 8192L;
                TreeSrumRecovery.MaxPrivateDirGrowthOverCopyBytesForTest = 4096L;
                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    growProc = new SyntheticEsentutlProcess(wd, true, true, delegate(string dir, int call, int ms)
                    {
                        string growingFile = Path.Combine(dir, "SRU_growing.tmp");
                        File.WriteAllBytes(growingFile, new byte[6000]);
                        return false;
                    });
                    return growProc;
                };
                var wGrow = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outGrow, wGrow, tree);
                bool growOk = growProc != null && growProc.JobTerminated && growProc.HasExited && growProc.Disposed &&
                    Directory.GetDirectories(outGrow).Length == 0 &&
                    wGrow.Count == 1 &&
                    wGrow[0].IndexOf("recovery stopped: private copy grew past ", StringComparison.Ordinal) >= 0;
                if (!growOk)
                {
                    return LogFailCheck(log, "TreeSrum_R2_GrowthCapStopped",
                        "term=" + (growProc != null && growProc.JobTerminated) + ", warn=" + string.Join(" | ", wGrow.ToArray()));
                }

                // 7. Low free space (injected free-space function) -> skipped before copying.
                TreeSrumRecovery.MaxPrivateDirGrowthCapBytesForTest = null;
                TreeSrumRecovery.MaxPrivateDirGrowthOverCopyBytesForTest = null;
                string outLowSpace = Path.Combine(root, "out_low_space");
                Directory.CreateDirectory(outLowSpace);
                int startCalls = 0;
                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    startCalls++;
                    return new SyntheticEsentutlProcess(wd, true, true, delegate(string d, int c, int ms) { return true; });
                };
                long totalSourceBytes = new FileInfo(dbPath).Length +
                    new FileInfo(Path.Combine(sruDir, "SRU.chk")).Length +
                    new FileInfo(Path.Combine(sruDir, "SRU.log")).Length;
                long exactRequired = TreeSrumRecovery.ComputeRequiredFreeSpaceBytes(totalSourceBytes);
                long expectedCap = TreeSrumRecovery.ComputeEffectiveGrowthCapBytes(totalSourceBytes);
                long expectedGrowthMargin = expectedCap > totalSourceBytes ? (expectedCap - totalSourceBytes) : 0L;
                if (exactRequired != totalSourceBytes + expectedGrowthMargin + TreeSrumRecovery.MinFreeSpaceMarginBytes)
                    return LogFailCheck(log, "TreeSrum_R2_FreeSpaceFormula", "required=" + exactRequired);

                TreeSrumRecovery.GetAvailableFreeSpaceBytesForTest = delegate(string dir) { return exactRequired - 1L; };
                var wLow = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outLowSpace, wLow, tree);
                if (startCalls != 0 || Directory.GetDirectories(outLowSpace).Length != 0 ||
                    wLow.Count != 1 || wLow[0].IndexOf("insufficient free disk space", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R2_LowFreeSpaceSkipped",
                        "calls=" + startCalls + ", warn=" + string.Join(" | ", wLow.ToArray()));
                }

                // Exact required free space -> allowed to run and succeed.
                string outExactSpace = Path.Combine(root, "out_exact_space");
                Directory.CreateDirectory(outExactSpace);
                TreeSrumRecovery.GetAvailableFreeSpaceBytesForTest = delegate(string dir) { return exactRequired; };
                var wExact = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outExactSpace, wExact, tree);
                if (startCalls != 1 || wExact.Count != 1 || wExact[0] != TreeSrumRecovery.RecoveryLoadNotice)
                {
                    return LogFailCheck(log, "TreeSrum_R2_ExactFreeSpaceAllowed",
                        "calls=" + startCalls + ", warn=" + string.Join(" | ", wExact.ToArray()));
                }

                return true;
            }
            finally
            {
                TreeSrumRecovery.StartEsentutlProcessForTest = null;
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TreeSrumRecovery.GetAvailableFreeSpaceBytesForTest = null;
                TreeSrumRecovery.EsentutlTimeoutMsForTest = null;
                TreeSrumRecovery.GrowthPollIntervalMsForTest = null;
                TreeSrumRecovery.StopConfirmTimeoutMsForTest = null;
                TreeSrumRecovery.MaxPrivateDirGrowthCapBytesForTest = null;
                TreeSrumRecovery.MaxPrivateDirGrowthOverCopyBytesForTest = null;
                if (!string.IsNullOrEmpty(unstoppedPrivateDir))
                    ClearReadOnlyRecursiveForTestCleanup(unstoppedPrivateDir);
                TryDeleteDir(root);
            }
        }

        private static bool TreeSrum_R2_FingerprintUnifiedSelectionForeignChkIncompleteAndNoHash(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumR2Fp_");
            CaseData c1 = null, c2 = null, c3 = null, c4 = null, c5 = null;
            try
            {
                // 1. Foreign checkpoint added -> selection token changes and invalidates cache.
                string treeDir = Path.Combine(root, "tree_chk");
                string cacheRoot = Path.Combine(root, "cache_chk");
                string sruDir = Path.Combine(treeDir, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruDir);
                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                File.WriteAllBytes(dbPath, Encoding.ASCII.GetBytes("db-fp"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.chk"), Encoding.ASCII.GetBytes("chk-fp"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.log"), Encoding.ASCII.GetBytes("log-fp"));

                TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbPath);
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    return new EsentutlRunResult { ExitCode = 0 };
                };

                c1 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b1 = FactStoreBuildCoordinator.Build(c1, true, true, cacheRoot);
                FactStoreInputFingerprint sel1 = b1.Inputs.FirstOrDefault(x =>
                    string.Equals(x.NormalizerName, TreeSrumRecovery.SelectionNormalizerName, StringComparison.Ordinal));
                if (b1.BuildMode != "Full" || !b1.CacheWritten || sel1 == null || sel1.Sha256 != "eligible")
                    return LogFailCheck(log, "TreeSrum_R2_FpEligibleCold",
                        "mode=" + b1.BuildMode + ", token=" + (sel1 != null ? sel1.Sha256 : "<null>"));

                c2 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b2 = FactStoreBuildCoordinator.Build(c2, true, true, cacheRoot);
                if (b2.BuildMode != "Reused")
                    return LogFailCheck(log, "TreeSrum_R2_FpEligibleWarm", "mode=" + b2.BuildMode);

                // Add a foreign checkpoint EDB.chk -> token changes to rejected:foreign_checkpoint, cache invalidated, no hashing.
                File.WriteAllBytes(Path.Combine(sruDir, "EDB.chk"), Encoding.ASCII.GetBytes("foreign"));
                var hashedAfterForeignChk = new List<string>();
                TreeSrumRecovery.OnHashFingerprintFileForTest = delegate(string p) { hashedAfterForeignChk.Add(p); };
                try
                {
                    c3 = CaseManager.LoadCaseFromFolder(treeDir);
                    FactStoreBuildResult b3 = FactStoreBuildCoordinator.Build(c3, true, true, cacheRoot);
                    FactStoreInputFingerprint sel3 = b3.Inputs.FirstOrDefault(x =>
                        string.Equals(x.NormalizerName, TreeSrumRecovery.SelectionNormalizerName, StringComparison.Ordinal));
                    if (b3.BuildMode != "Full" || sel3 == null || sel3.Sha256 != "rejected:foreign_checkpoint" ||
                        hashedAfterForeignChk.Count != 0)
                    {
                        return LogFailCheck(log, "TreeSrum_R2_FpForeignCheckpoint",
                            "mode=" + b3.BuildMode + ", token=" + (sel3 != null ? sel3.Sha256 : "<null>") +
                            ", hashed=" + hashedAfterForeignChk.Count);
                    }
                }
                finally
                {
                    TreeSrumRecovery.OnHashFingerprintFileForTest = null;
                }

                // 2. > entry limit -> incomplete token, non-cacheable (not persisted and never reuses an existing cache).
                string treeLim = Path.Combine(root, "tree_lim");
                string cacheLim = Path.Combine(root, "cache_lim");
                string sruLim = Path.Combine(treeLim, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruLim);
                string dbLim = Path.Combine(sruLim, "SRUDB.dat");
                File.WriteAllBytes(dbLim, Encoding.ASCII.GetBytes("db-lim"));
                File.WriteAllBytes(Path.Combine(sruLim, "SRU.chk"), Encoding.ASCII.GetBytes("chk-lim"));
                File.WriteAllBytes(Path.Combine(sruLim, "SRU.log"), Encoding.ASCII.GetBytes("log-lim"));
                for (int i = 0; i < 8; i++)
                    File.WriteAllBytes(Path.Combine(sruLim, "extra_" + i.ToString(CultureInfo.InvariantCulture) + ".txt"), new byte[] { 1 });

                TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbLim);
                c4 = CaseManager.LoadCaseFromFolder(treeLim);
                FactStoreBuildResult bSeed = FactStoreBuildCoordinator.Build(c4, true, true, cacheLim);
                if (bSeed.BuildMode != "Full" || !bSeed.CacheWritten)
                    return LogFailCheck(log, "TreeSrum_R2_FpLimitSeed", "seed cache failed");

                var hashedWhenIncomplete = new List<string>();
                TreeSrumRecovery.MaxDirectoryEntriesScannedForTest = 6;
                TreeSrumRecovery.OnHashFingerprintFileForTest = delegate(string p) { hashedWhenIncomplete.Add(p); };
                try
                {
                    FactStoreBuildResult bLim1 = FactStoreBuildCoordinator.Build(c4, true, true, cacheLim);
                    FactStoreInputFingerprint selLim = bLim1.Inputs.FirstOrDefault(x =>
                        string.Equals(x.NormalizerName, TreeSrumRecovery.SelectionNormalizerName, StringComparison.Ordinal));
                    if (bLim1.BuildMode != "Full" || bLim1.CacheWritten ||
                        selLim == null || selLim.Sha256 != "incomplete:entry_limit" ||
                        hashedWhenIncomplete.Count != 0)
                    {
                        return LogFailCheck(log, "TreeSrum_R2_FpOverEntryLimitNonCacheable",
                            "mode=" + bLim1.BuildMode + ", written=" + bLim1.CacheWritten +
                            ", token=" + (selLim != null ? selLim.Sha256 : "<null>") + ", hashed=" + hashedWhenIncomplete.Count);
                    }

                    FactStoreBuildResult bLim2 = FactStoreBuildCoordinator.Build(c4, true, true, cacheLim);
                    if (bLim2.BuildMode != "Full" || bLim2.CacheWritten)
                        return LogFailCheck(log, "TreeSrum_R2_FpOverEntryLimitNeverReused",
                            "mode=" + bLim2.BuildMode + ", written=" + bLim2.CacheWritten);
                }
                finally
                {
                    TreeSrumRecovery.MaxDirectoryEntriesScannedForTest = null;
                    TreeSrumRecovery.OnHashFingerprintFileForTest = null;
                }

                // Enumeration error also makes the build non-cacheable.
                TreeSrumRecovery.EnumerateSruDirectoryForTest = delegate(string dir)
                {
                    throw new IOException("simulated enumeration failure");
                };
                try
                {
                    FactStoreBuildResult bEnumErr = FactStoreBuildCoordinator.Build(c4, true, true, cacheLim);
                    FactStoreInputFingerprint selErr = bEnumErr.Inputs.FirstOrDefault(x =>
                        string.Equals(x.NormalizerName, TreeSrumRecovery.SelectionNormalizerName, StringComparison.Ordinal));
                    if (bEnumErr.BuildMode != "Full" || bEnumErr.CacheWritten ||
                        selErr == null || selErr.Sha256 != "incomplete:enumeration_error")
                    {
                        return LogFailCheck(log, "TreeSrum_R2_FpEnumErrorNonCacheable",
                            "mode=" + bEnumErr.BuildMode + ", written=" + bEnumErr.CacheWritten +
                            ", token=" + (selErr != null ? selErr.Sha256 : "<null>"));
                    }
                }
                finally
                {
                    TreeSrumRecovery.EnumerateSruDirectoryForTest = null;
                }

                // 3. Rejected 65-log set -> no file hashed beyond metadata; deleting 1 log restores eligible & hashes.
                string tree65 = Path.Combine(root, "tree_65");
                string cache65 = Path.Combine(root, "cache_65");
                string sru65 = Path.Combine(tree65, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sru65);
                string db65 = Path.Combine(sru65, "SRUDB.dat");
                File.WriteAllBytes(db65, Encoding.ASCII.GetBytes("db-65"));
                File.WriteAllBytes(Path.Combine(sru65, "SRU.chk"), Encoding.ASCII.GetBytes("chk-65"));
                File.WriteAllBytes(Path.Combine(sru65, "SRU.log"), Encoding.ASCII.GetBytes("log-65"));
                string log65Path = null;
                for (int i = 1; i <= 64; i++)
                {
                    string lp = Path.Combine(sru65, "SRU" + i.ToString("X5", CultureInfo.InvariantCulture) + ".log");
                    File.WriteAllBytes(lp, Encoding.ASCII.GetBytes("g-" + i.ToString(CultureInfo.InvariantCulture)));
                    log65Path = lp;
                }

                TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(db65);
                var hashed65 = new List<string>();
                TreeSrumRecovery.OnHashFingerprintFileForTest = delegate(string p) { hashed65.Add(Path.GetFileName(p)); };
                try
                {
                    c5 = CaseManager.LoadCaseFromFolder(tree65);
                    FactStoreBuildResult b65 = FactStoreBuildCoordinator.Build(c5, true, true, cache65);
                    FactStoreInputFingerprint sel65 = b65.Inputs.FirstOrDefault(x =>
                        string.Equals(x.NormalizerName, TreeSrumRecovery.SelectionNormalizerName, StringComparison.Ordinal));
                    FactStoreInputFingerprint db65Fp = b65.Inputs.FirstOrDefault(x =>
                        (x.RelativePath ?? "").EndsWith("SRUDB.dat", StringComparison.OrdinalIgnoreCase));
                    FactStoreInputFingerprint log1Fp = b65.Inputs.FirstOrDefault(x =>
                        (x.RelativePath ?? "").EndsWith("SRU00001.log", StringComparison.OrdinalIgnoreCase));
                    bool rej65Ok = hashed65.Count == 0 &&
                        sel65 != null && sel65.Sha256 == "rejected:log_count_limit" &&
                        db65Fp != null && db65Fp.Size == 5L && !string.IsNullOrEmpty(db65Fp.MtimeUtc) &&
                        (db65Fp.Sha256 ?? "").StartsWith("rejected:log_count_limit|", StringComparison.Ordinal) &&
                        log1Fp != null && log1Fp.Size == 3L && !string.IsNullOrEmpty(log1Fp.MtimeUtc) &&
                        (log1Fp.Sha256 ?? "").StartsWith("rejected:log_count_limit|", StringComparison.Ordinal);
                    if (!rej65Ok)
                    {
                        return LogFailCheck(log, "TreeSrum_R2_FpRejected65NoHash",
                            "hashed=" + hashed65.Count + ", sel=" + (sel65 != null ? sel65.Sha256 : "<null>") +
                            ", dbSha=" + (db65Fp != null ? db65Fp.Sha256 : "<null>"));
                    }

                    File.Delete(log65Path);
                    var direct64 = new CaseData
                    {
                        ExtractPath = tree65,
                        EvidencePath = tree65,
                        WindowsTree = new WindowsTree { SrumPath = db65 }
                    };
                    List<FactStoreInputFingerprint> manifest64 = FactStoreBuildCoordinator.BuildInputManifest(direct64);
                    FactStoreInputFingerprint sel64 = manifest64.FirstOrDefault(x =>
                        string.Equals(x.NormalizerName, TreeSrumRecovery.SelectionNormalizerName, StringComparison.Ordinal));
                    if (sel64 == null || sel64.Sha256 != "eligible" || !hashed65.Contains("SRUDB.dat", StringComparer.OrdinalIgnoreCase))
                        return LogFailCheck(log, "TreeSrum_R2_Fp64LogsHashed",
                            "sel=" + (sel64 != null ? sel64.Sha256 : "<null>") + ", hashed=" + hashed65.Count);
                }
                finally
                {
                    TreeSrumRecovery.OnHashFingerprintFileForTest = null;
                }

                return true;
            }
            finally
            {
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TreeSrumRecovery.OnHashFingerprintFileForTest = null;
                TreeSrumRecovery.MaxDirectoryEntriesScannedForTest = null;
                TreeSrumRecovery.EnumerateSruDirectoryForTest = null;
                if (c1 != null) CaseManager.RemoveCase(c1);
                if (c2 != null) CaseManager.RemoveCase(c2);
                if (c3 != null) CaseManager.RemoveCase(c3);
                if (c4 != null) CaseManager.RemoveCase(c4);
                if (c5 != null) CaseManager.RemoveCase(c5);
                TryDeleteDir(root);
            }
        }
    }
}
#endif
