#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using IR_Collect.Analysis;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeSrum_R3_HeldHandleBlocksRenameAndIdentityRechecks(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumR3Hold_");
            var dirsToClean = new List<string>();
            try
            {
                string evDir = Path.Combine(root, "ev");
                string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruDir);
                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                byte[] dbBytes = Encoding.ASCII.GetBytes("synthetic-srudb-r3-payload");
                File.WriteAllBytes(dbPath, dbBytes);
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.chk"), Encoding.ASCII.GetBytes("chk-r3"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.log"), Encoding.ASCII.GetBytes("log-r3"));

                // 1. Renaming the private folder or its parent while recovery holds it fails; recovery reads the right copy and deletes via handle.
                string outParent = Path.Combine(root, "out_parent");
                string outWork = Path.Combine(outParent, "workspace");
                Directory.CreateDirectory(outWork);

                string capturedWd = null;
                bool moveFolderFailedInEsentutl = false;
                bool moveParentFailedInEsentutl = false;
                bool moveFolderFailedInExport = false;
                string exportedPath = null;
                byte[] exportedBytes = null;

                TreeSrumRecovery.ExportSrumForTest = delegate(string path)
                {
                    if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(dbPath), StringComparison.OrdinalIgnoreCase))
                        return MakeDirtyExport();

                    exportedPath = Path.GetFullPath(path);
                    exportedBytes = File.ReadAllBytes(path);
                    if (!string.IsNullOrEmpty(capturedWd))
                    {
                        try
                        {
                            Directory.Move(capturedWd, capturedWd + "_renamed_in_export");
                        }
                        catch (IOException)
                        {
                            moveFolderFailedInExport = true;
                        }
                        catch (UnauthorizedAccessException)
                        {
                            moveFolderFailedInExport = true;
                        }
                    }
                    return MakeSyntheticSrumExport();
                };

                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    capturedWd = wd;
                    return new SyntheticEsentutlProcess(wd, true, true, delegate(string dir, int call, int ms)
                    {
                        try
                        {
                            Directory.Move(dir, dir + "_renamed");
                        }
                        catch (IOException)
                        {
                            moveFolderFailedInEsentutl = true;
                        }
                        catch (UnauthorizedAccessException)
                        {
                            moveFolderFailedInEsentutl = true;
                        }
                        try
                        {
                            Directory.Move(outWork, outWork + "_renamed");
                        }
                        catch (IOException)
                        {
                            moveParentFailedInEsentutl = true;
                        }
                        catch (UnauthorizedAccessException)
                        {
                            moveParentFailedInEsentutl = true;
                        }
                        return true;
                    });
                };

                TreeSrumRecoveryResult rHold = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outWork);
                bool holdOk = rHold.Recovered &&
                    string.IsNullOrEmpty(rHold.CleanupWarning) &&
                    moveFolderFailedInEsentutl &&
                    moveParentFailedInEsentutl &&
                    moveFolderFailedInExport &&
                    !string.IsNullOrEmpty(capturedWd) &&
                    !Directory.Exists(capturedWd) &&
                    !Directory.Exists(capturedWd + "_renamed") &&
                    !Directory.Exists(capturedWd + "_renamed_in_export") &&
                    !Directory.Exists(outWork + "_renamed") &&
                    Directory.Exists(outWork) &&
                    Directory.GetDirectories(outWork).Length == 0 &&
                    string.Equals(exportedPath, Path.Combine(capturedWd, "SRUDB.dat"), StringComparison.OrdinalIgnoreCase) &&
                    exportedBytes != null && exportedBytes.SequenceEqual(dbBytes);
                if (!holdOk)
                {
                    return LogFailCheck(log, "TreeSrum_R3_HeldHandleBlocksRename",
                        "rec=" + rHold.Recovered + ", moveDir=" + moveFolderFailedInEsentutl +
                        ", moveParent=" + moveParentFailedInEsentutl + ", moveExp=" + moveFolderFailedInExport +
                        ", err=" + (rHold.FailureReason ?? "<null>") + ", cleanWarn=" + (rHold.CleanupWarning ?? "<null>"));
                }

                // 2. Identity re-verification before copy, before esentutl, and before export stops recovery.
                TreeSrumRecovery.StartEsentutlProcessForTest = null;

                // 2a. Identity mismatch right before copy -> copy and esentutl never run.
                string outBeforeCopy = Path.Combine(root, "out_before_copy");
                Directory.CreateDirectory(outBeforeCopy);
                string copyPhaseDir = null;
                int copyPhaseSeen = 0;
                int esentutlCalls = 0;
                int exportCopyCalls = 0;
                TreeSrumRecovery.ExportSrumForTest = delegate(string path)
                {
                    if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(dbPath), StringComparison.OrdinalIgnoreCase))
                        return MakeDirtyExport();
                    exportCopyCalls++;
                    return MakeSyntheticSrumExport();
                };
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    esentutlCalls++;
                    return new EsentutlRunResult { ExitCode = 0 };
                };
                TreeSrumRecovery.GetFinalPathForTest = delegate(string logicalPath, SafeFileHandle handle)
                {
                    string realFinal = TreeSrumRecovery.GetRealFinalPathByHandle(handle);
                    if (!string.IsNullOrEmpty(logicalPath) &&
                        logicalPath.IndexOf("srum_recovery_", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        copyPhaseDir = logicalPath;
                        copyPhaseSeen++;
                        if (copyPhaseSeen >= 2)
                            return @"\Device\HarddiskVolume99\swapped_before_copy";
                    }
                    return realFinal;
                };
                TreeSrumRecoveryResult rBeforeCopy = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outBeforeCopy);
                if (!string.IsNullOrEmpty(copyPhaseDir)) dirsToClean.Add(copyPhaseDir);
                if (rBeforeCopy.Recovered || esentutlCalls != 0 || exportCopyCalls != 0 ||
                    string.IsNullOrEmpty(rBeforeCopy.FailureReason) ||
                    rBeforeCopy.FailureReason.IndexOf("before copy", StringComparison.OrdinalIgnoreCase) < 0 ||
                    (!string.IsNullOrEmpty(copyPhaseDir) && File.Exists(Path.Combine(copyPhaseDir, "SRUDB.dat"))))
                {
                    return LogFailCheck(log, "TreeSrum_R3_IdentityCheckBeforeCopy",
                        "rec=" + rBeforeCopy.Recovered + ", es=" + esentutlCalls + ", exp=" + exportCopyCalls +
                        ", reason=" + (rBeforeCopy.FailureReason ?? "<null>"));
                }

                // 2b. Identity mismatch right before esentutl -> esentutl never starts.
                string outBeforeEs = Path.Combine(root, "out_before_es");
                Directory.CreateDirectory(outBeforeEs);
                string esPhaseDir = null;
                TreeSrumRecovery.GetFinalPathForTest = delegate(string logicalPath, SafeFileHandle handle)
                {
                    string realFinal = TreeSrumRecovery.GetRealFinalPathByHandle(handle);
                    if (!string.IsNullOrEmpty(logicalPath) &&
                        logicalPath.IndexOf("srum_recovery_", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        esPhaseDir = logicalPath;
                        if (File.Exists(Path.Combine(logicalPath, "SRU.log")))
                            return @"\Device\HarddiskVolume99\swapped_before_esentutl";
                    }
                    return realFinal;
                };
                TreeSrumRecoveryResult rBeforeEs = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outBeforeEs);
                if (!string.IsNullOrEmpty(esPhaseDir)) dirsToClean.Add(esPhaseDir);
                if (rBeforeEs.Recovered || esentutlCalls != 0 || exportCopyCalls != 0 ||
                    string.IsNullOrEmpty(rBeforeEs.FailureReason) ||
                    rBeforeEs.FailureReason.IndexOf("before esentutl", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R3_IdentityCheckBeforeEsentutl",
                        "rec=" + rBeforeEs.Recovered + ", es=" + esentutlCalls + ", exp=" + exportCopyCalls +
                        ", reason=" + (rBeforeEs.FailureReason ?? "<null>"));
                }

                // 2c. Identity mismatch right before export -> export never runs.
                string outBeforeExp = Path.Combine(root, "out_before_exp");
                Directory.CreateDirectory(outBeforeExp);
                string expPhaseDir = null;
                bool flipBeforeExport = false;
                TreeSrumRecovery.MeasurePrivateDirSizeForTest = delegate(string dir)
                {
                    flipBeforeExport = true;
                    return 128L;
                };
                TreeSrumRecovery.GetFinalPathForTest = delegate(string logicalPath, SafeFileHandle handle)
                {
                    string realFinal = TreeSrumRecovery.GetRealFinalPathByHandle(handle);
                    if (!string.IsNullOrEmpty(logicalPath) &&
                        logicalPath.IndexOf("srum_recovery_", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        expPhaseDir = logicalPath;
                        if (flipBeforeExport)
                            return @"\Device\HarddiskVolume99\swapped_before_export";
                    }
                    return realFinal;
                };
                TreeSrumRecoveryResult rBeforeExp = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outBeforeExp);
                if (!string.IsNullOrEmpty(expPhaseDir)) dirsToClean.Add(expPhaseDir);
                if (rBeforeExp.Recovered || esentutlCalls != 1 || exportCopyCalls != 0 ||
                    string.IsNullOrEmpty(rBeforeExp.FailureReason) ||
                    rBeforeExp.FailureReason.IndexOf("before export", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R3_IdentityCheckBeforeExport",
                        "rec=" + rBeforeExp.Recovered + ", es=" + esentutlCalls + ", exp=" + exportCopyCalls +
                        ", reason=" + (rBeforeExp.FailureReason ?? "<null>"));
                }

                return true;
            }
            finally
            {
                TreeSrumRecovery.StartEsentutlProcessForTest = null;
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TreeSrumRecovery.GetFinalPathForTest = null;
                TreeSrumRecovery.MeasurePrivateDirSizeForTest = null;
                foreach (string d in dirsToClean)
                    ClearReadOnlyRecursiveForTestCleanup(d);
                TryDeleteDir(root);
            }
        }

        private static bool TreeSrum_R3_PostExitGrowthMeasurementFailureAndFreeSpace(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumR3Disk_");
            try
            {
                string evDir = Path.Combine(root, "ev");
                string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruDir);
                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                File.WriteAllBytes(dbPath, Encoding.ASCII.GetBytes("synthetic-db-r3-disk-bytes"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.chk"), Encoding.ASCII.GetBytes("chk"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.log"), Encoding.ASCII.GetBytes("log"));
                var tree = new WindowsTree { SrumPath = dbPath };

                int exportCopyCalls = 0;
                TreeSrumRecovery.ExportSrumForTest = delegate(string path)
                {
                    if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(dbPath), StringComparison.OrdinalIgnoreCase))
                        return MakeDirtyExport();
                    exportCopyCalls++;
                    return MakeSyntheticSrumExport();
                };

                // 1. Seam grows file past cap and exits AT ONCE with exit code 0 -> stopped by post-exit measurement, no export.
                string outFastGrow = Path.Combine(root, "out_fast_grow");
                Directory.CreateDirectory(outFastGrow);
                TreeSrumRecovery.MaxPrivateDirGrowthCapBytesForTest = 8192L;
                TreeSrumRecovery.MaxPrivateDirGrowthOverCopyBytesForTest = 4096L;
                TreeSrumRecovery.GrowthPollIntervalMsForTest = 5000;
                TreeSrumRecovery.EsentutlTimeoutMsForTest = 10000;
                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    return new SyntheticEsentutlProcess(wd, true, true, delegate(string dir, int call, int ms)
                    {
                        File.WriteAllBytes(Path.Combine(dir, "fast_growth.tmp"), new byte[6000]);
                        return true; // exits immediately with code 0 before any poll measurement
                    });
                };
                var wFastGrow = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outFastGrow, wFastGrow, tree);
                if (exportCopyCalls != 0 || Directory.GetDirectories(outFastGrow).Length != 0 ||
                    File.Exists(Path.Combine(outFastGrow, ArtifactNames.SrumAppUsageCsv)) ||
                    wFastGrow.Count != 1 ||
                    wFastGrow[0].IndexOf("recovery stopped: private copy grew past ", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R3_FastGrowExit0Stopped",
                        "exp=" + exportCopyCalls + ", warn=" + string.Join(" | ", wFastGrow.ToArray()));
                }

                // 1b. Non-zero exit code after growth past cap -> still reports growth cap stop before exit code.
                string outFastGrowNz = Path.Combine(root, "out_fast_grow_nz");
                Directory.CreateDirectory(outFastGrowNz);
                TreeSrumRecovery.StartEsentutlProcessForTest = null;
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    File.WriteAllBytes(Path.Combine(wd, "fast_growth_nz.tmp"), new byte[6000]);
                    return new EsentutlRunResult { ExitCode = -515, StdOut = "Operation terminated with error -515" };
                };
                var wFastGrowNz = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outFastGrowNz, wFastGrowNz, tree);
                if (exportCopyCalls != 0 || Directory.GetDirectories(outFastGrowNz).Length != 0 ||
                    wFastGrowNz.Count != 1 ||
                    wFastGrowNz[0].IndexOf("recovery stopped: private copy grew past ", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R3_FastGrowNonZeroStopped",
                        "exp=" + exportCopyCalls + ", warn=" + string.Join(" | ", wFastGrowNz.ToArray()));
                }

                // 2. Injectable measurement failure during poll -> job terminated, reports exact message, no export.
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.MaxPrivateDirGrowthCapBytesForTest = null;
                TreeSrumRecovery.MaxPrivateDirGrowthOverCopyBytesForTest = null;
                TreeSrumRecovery.GrowthPollIntervalMsForTest = 15;
                string outMeasPoll = Path.Combine(root, "out_meas_poll");
                Directory.CreateDirectory(outMeasPoll);
                SyntheticEsentutlProcess measProc = null;
                TreeSrumRecovery.MeasurePrivateDirSizeForTest = delegate(string dir) { return null; };
                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    measProc = new SyntheticEsentutlProcess(wd, true, true, null);
                    return measProc;
                };
                var wMeasPoll = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outMeasPoll, wMeasPoll, tree);
                if (measProc == null || !measProc.JobTerminated || !measProc.HasExited || exportCopyCalls != 0 ||
                    Directory.GetDirectories(outMeasPoll).Length != 0 ||
                    wMeasPoll.Count != 1 ||
                    wMeasPoll[0].IndexOf("recovery stopped: private copy could not be measured", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R3_PollMeasurementFailure",
                        "term=" + (measProc != null && measProc.JobTerminated) + ", warn=" + string.Join(" | ", wMeasPoll.ToArray()));
                }

                // 2b. Real MeasureDirectoryRecursive fails when an entry cannot be opened (Win32=5), ignores disappeared (Win32=2).
                TreeSrumRecovery.MeasurePrivateDirSizeForTest = null;
                TreeSrumRecovery.StartEsentutlProcessForTest = null;
                string outMeasEntryErr = Path.Combine(root, "out_meas_entry_err");
                Directory.CreateDirectory(outMeasEntryErr);
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    return new EsentutlRunResult { ExitCode = 0 };
                };
                TreeSrumRecovery.FailMeasureEntryOpenWin32ErrorForTest = delegate(string entry)
                {
                    if (string.Equals(Path.GetFileName(entry), "SRU.log", StringComparison.OrdinalIgnoreCase))
                        return 5; // ERROR_ACCESS_DENIED
                    return null;
                };
                var wEntryErr = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outMeasEntryErr, wEntryErr, tree);
                if (exportCopyCalls != 0 || Directory.GetDirectories(outMeasEntryErr).Length != 0 ||
                    wEntryErr.Count != 1 ||
                    wEntryErr[0].IndexOf("recovery stopped: private copy could not be measured", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R3_EntryOpenErrorFailsMeasurement",
                        "exp=" + exportCopyCalls + ", warn=" + string.Join(" | ", wEntryErr.ToArray()));
                }

                string outMeasDisappeared = Path.Combine(root, "out_meas_disappeared");
                Directory.CreateDirectory(outMeasDisappeared);
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    File.WriteAllBytes(Path.Combine(wd, "vanished.tmp"), new byte[] { 1, 2 });
                    return new EsentutlRunResult { ExitCode = 0 };
                };
                TreeSrumRecovery.FailMeasureEntryOpenWin32ErrorForTest = delegate(string entry)
                {
                    if (string.Equals(Path.GetFileName(entry), "vanished.tmp", StringComparison.OrdinalIgnoreCase))
                        return 2; // ERROR_FILE_NOT_FOUND (disappeared)
                    return null;
                };
                var wDisappeared = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outMeasDisappeared, wDisappeared, tree);
                if (exportCopyCalls != 1 || wDisappeared.Count != 1 || wDisappeared[0] != TreeSrumRecovery.RecoveryLoadNotice)
                {
                    return LogFailCheck(log, "TreeSrum_R3_DisappearedEntryIgnored",
                        "exp=" + exportCopyCalls + ", warn=" + string.Join(" | ", wDisappeared.ToArray()));
                }
                TreeSrumRecovery.FailMeasureEntryOpenWin32ErrorForTest = null;

                // 3. New free-space preflight formula: copy size + growth margin + 1 GiB (growth margin = cap - copy size).
                const long GiB = 1024L * 1024L * 1024L;
                long reqSmall = TreeSrumRecovery.ComputeRequiredFreeSpaceBytes(100L);
                long reqMid = TreeSrumRecovery.ComputeRequiredFreeSpaceBytes(1536L * 1024L * 1024L); // 1.5 GiB
                long req2G = TreeSrumRecovery.ComputeRequiredFreeSpaceBytes(2L * GiB);
                long req25G = TreeSrumRecovery.ComputeRequiredFreeSpaceBytes(2560L * 1024L * 1024L); // 2.5 GiB
                if (reqSmall != 100L + (2L * GiB) + GiB ||
                    reqMid != (1536L * 1024L * 1024L) + (2L * GiB) + GiB ||
                    req2G != (2L * GiB) + (2L * GiB) + GiB ||
                    req25G != (2560L * 1024L * 1024L) + (1536L * 1024L * 1024L) + GiB)
                {
                    return LogFailCheck(log, "TreeSrum_R3_FreeSpaceFormulaValues",
                        "small=" + reqSmall + ", mid=" + reqMid + ", 2G=" + req2G + ", 2.5G=" + req25G);
                }

                long srcBytes = new FileInfo(dbPath).Length +
                    new FileInfo(Path.Combine(sruDir, "SRU.chk")).Length +
                    new FileInfo(Path.Combine(sruDir, "SRU.log")).Length;
                long exactReq = TreeSrumRecovery.ComputeRequiredFreeSpaceBytes(srcBytes);

                string outPreflightFail = Path.Combine(root, "out_preflight_fail");
                Directory.CreateDirectory(outPreflightFail);
                int esCalls = 0;
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    esCalls++;
                    return new EsentutlRunResult { ExitCode = 0 };
                };
                TreeSrumRecovery.GetAvailableFreeSpaceBytesForTest = delegate(string dir) { return exactReq - 1L; };
                var wPreFail = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outPreflightFail, wPreFail, tree);
                if (esCalls != 0 || Directory.GetDirectories(outPreflightFail).Length != 0 ||
                    wPreFail.Count != 1 || wPreFail[0].IndexOf("insufficient free disk space", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R3_PreflightNewFormulaReject",
                        "calls=" + esCalls + ", warn=" + string.Join(" | ", wPreFail.ToArray()));
                }

                // 3b. During poll, volume free space drops below 1 GiB -> job terminated and stopped.
                TreeSrumRecovery.RunEsentutlForTest = null;
                string outPollLowFree = Path.Combine(root, "out_poll_low_free");
                Directory.CreateDirectory(outPollLowFree);
                int freeQueryCount = 0;
                TreeSrumRecovery.GetAvailableFreeSpaceBytesForTest = delegate(string dir)
                {
                    freeQueryCount++;
                    if (freeQueryCount <= 2)
                        return exactReq; // preflight before copy + pre-esentutl check pass
                    return TreeSrumRecovery.MinFreeSpaceMarginBytes - 1L; // drops below 1 GiB during poll
                };
                SyntheticEsentutlProcess lowFreeProc = null;
                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    lowFreeProc = new SyntheticEsentutlProcess(wd, true, true, null);
                    return lowFreeProc;
                };
                exportCopyCalls = 0;
                var wPollLow = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outPollLowFree, wPollLow, tree);
                if (lowFreeProc == null || !lowFreeProc.JobTerminated || !lowFreeProc.HasExited || exportCopyCalls != 0 ||
                    Directory.GetDirectories(outPollLowFree).Length != 0 ||
                    wPollLow.Count != 1 || wPollLow[0].IndexOf("fell below 1 GiB", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R3_PollLowFreeSpaceStopped",
                        "term=" + (lowFreeProc != null && lowFreeProc.JobTerminated) + ", warn=" + string.Join(" | ", wPollLow.ToArray()));
                }

                return true;
            }
            finally
            {
                TreeSrumRecovery.StartEsentutlProcessForTest = null;
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TreeSrumRecovery.GetAvailableFreeSpaceBytesForTest = null;
                TreeSrumRecovery.MeasurePrivateDirSizeForTest = null;
                TreeSrumRecovery.FailMeasureEntryOpenWin32ErrorForTest = null;
                TreeSrumRecovery.MaxPrivateDirGrowthCapBytesForTest = null;
                TreeSrumRecovery.MaxPrivateDirGrowthOverCopyBytesForTest = null;
                TreeSrumRecovery.GrowthPollIntervalMsForTest = null;
                TreeSrumRecovery.EsentutlTimeoutMsForTest = null;
                TryDeleteDir(root);
            }
        }

        private static bool TreeSrum_R3_DaclReadbackHardLinkCleanupRetriesAndJobInherit(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumR3Low_");
            var cleanupPaths = new List<string>();
            FileStream heldLockStream = null;
            try
            {
                // 1. Job object handle is created non-inheritable.
                IntPtr jobHandle;
                int jobErr;
                if (!TreeSrumRecovery.TryCreateKillOnCloseJobObject(out jobHandle, out jobErr) || jobHandle == IntPtr.Zero)
                    return LogFailCheck(log, "TreeSrum_R3_JobCreate", "win32=" + jobErr);
                try
                {
                    uint handleFlags;
                    if (!TreeSrumRecovery.GetHandleInformation(jobHandle, out handleFlags) ||
                        (handleFlags & TreeSrumRecovery.HANDLE_FLAG_INHERIT) != 0u)
                    {
                        return LogFailCheck(log, "TreeSrum_R3_JobHandleNotInherited", "flags=0x" + handleFlags.ToString("X"));
                    }
                }
                finally
                {
                    TreeSrumRecovery.TryTerminateAndCloseJobObject(jobHandle);
                }

                string evDir = Path.Combine(root, "ev");
                string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruDir);
                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                File.WriteAllBytes(dbPath, Encoding.ASCII.GetBytes("db-r3-low"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.chk"), Encoding.ASCII.GetBytes("chk"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.log"), Encoding.ASCII.GetBytes("log"));
                var tree = new WindowsTree { SrumPath = dbPath };

                int esCalls = 0;
                TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbPath);
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    esCalls++;
                    return new EsentutlRunResult { ExitCode = 0 };
                };

                // 2a. DACL read-back rejects unexpected SID (Everyone), stops recovery, and removes private folder.
                string outDaclSid = Path.Combine(root, "out_dacl_sid");
                Directory.CreateDirectory(outDaclSid);
                TreeSrumRecovery.OnAfterCreatePrivateDirForTest = delegate(string dir)
                {
                    DirectorySecurity sec = Directory.GetAccessControl(dir);
                    sec.AddAccessRule(new FileSystemAccessRule(
                        new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                        FileSystemRights.ReadAndExecute,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AccessControlType.Allow));
                    Directory.SetAccessControl(dir, sec);
                };
                TreeSrumRecoveryResult rDaclSid = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outDaclSid);
                if (rDaclSid.Recovered || esCalls != 0 || Directory.GetDirectories(outDaclSid).Length != 0 ||
                    string.IsNullOrEmpty(rDaclSid.FailureReason) ||
                    rDaclSid.FailureReason.IndexOf("ACL verification failed", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R3_DaclUnexpectedSidRejected",
                        "rec=" + rDaclSid.Recovered + ", calls=" + esCalls +
                        ", dirs=" + Directory.GetDirectories(outDaclSid).Length +
                        ", reason=" + (rDaclSid.FailureReason ?? "<null>"));
                }

                // 2b. DACL read-back rejects unprotected DACL, stops recovery, and removes private folder.
                string outDaclUnprot = Path.Combine(root, "out_dacl_unprot");
                Directory.CreateDirectory(outDaclUnprot);
                TreeSrumRecovery.OnAfterCreatePrivateDirForTest = delegate(string dir)
                {
                    DirectorySecurity sec = Directory.GetAccessControl(dir);
                    sec.SetAccessRuleProtection(false, true);
                    Directory.SetAccessControl(dir, sec);
                };
                TreeSrumRecoveryResult rDaclUnprot = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outDaclUnprot);
                TreeSrumRecovery.OnAfterCreatePrivateDirForTest = null;
                if (rDaclUnprot.Recovered || esCalls != 0 || Directory.GetDirectories(outDaclUnprot).Length != 0 ||
                    string.IsNullOrEmpty(rDaclUnprot.FailureReason) ||
                    rDaclUnprot.FailureReason.IndexOf("ACL verification failed", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R3_DaclUnprotectedRejected",
                        "rec=" + rDaclUnprot.Recovered + ", calls=" + esCalls +
                        ", dirs=" + Directory.GetDirectories(outDaclUnprot).Length +
                        ", reason=" + (rDaclUnprot.FailureReason ?? "<null>"));
                }

                // 3. Cleanup refuses to change attributes of a hard-linked ReadOnly file and emits load warning.
                string outHl = Path.Combine(root, "out_hl_cleanup");
                Directory.CreateDirectory(outHl);
                string extTarget = Path.Combine(root, "external_ro_target.txt");
                File.WriteAllBytes(extTarget, Encoding.ASCII.GetBytes("keep-readonly"));
                File.SetAttributes(extTarget, FileAttributes.ReadOnly);
                string hlPrivateDir = null;
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    hlPrivateDir = wd;
                    string linkInside = Path.Combine(wd, "hardlinked_ro.tmp");
                    if (!CreateHardLinkW(linkInside, extTarget, IntPtr.Zero))
                        throw new InvalidOperationException("CreateHardLinkW failed");
                    return new EsentutlRunResult { ExitCode = 0 };
                };
                var wHl = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outHl, wHl, tree);
                if (!string.IsNullOrEmpty(hlPrivateDir)) cleanupPaths.Add(hlPrivateDir);
                bool extStillRo = (File.GetAttributes(extTarget) & FileAttributes.ReadOnly) != 0;
                bool hasHlWarn = wHl.Any(w =>
                    w.IndexOf("hard-linked", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    !string.IsNullOrEmpty(hlPrivateDir) &&
                    w.IndexOf(hlPrivateDir, StringComparison.OrdinalIgnoreCase) >= 0);
                if (!extStillRo || !hasHlWarn)
                {
                    return LogFailCheck(log, "TreeSrum_R3_CleanupHardLinkRefusesAttrChange",
                        "extStillRo=" + extStillRo + ", warns=" + string.Join(" | ", wHl.ToArray()));
                }

                // 4. Cleanup retries exhausted -> warning naming left-behind private copy + folder path reaches load warnings.
                string outRetries = Path.Combine(root, "out_cleanup_retries");
                Directory.CreateDirectory(outRetries);
                string retryPrivateDir = null;
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    retryPrivateDir = wd;
                    string lockedPath = Path.Combine(wd, "locked_for_retry_test.tmp");
                    heldLockStream = new FileStream(lockedPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                    return new EsentutlRunResult { ExitCode = 0 };
                };
                var wRetries = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outRetries, wRetries, tree);
                if (heldLockStream != null)
                {
                    heldLockStream.Dispose();
                    heldLockStream = null;
                }
                if (!string.IsNullOrEmpty(retryPrivateDir)) cleanupPaths.Add(retryPrivateDir);

                bool hasRetryWarn = wRetries.Any(w =>
                    w.IndexOf("left behind", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    !string.IsNullOrEmpty(retryPrivateDir) &&
                    w.IndexOf(retryPrivateDir, StringComparison.OrdinalIgnoreCase) >= 0);
                if (!hasRetryWarn)
                {
                    return LogFailCheck(log, "TreeSrum_R3_CleanupRetryExhaustedLoadWarning",
                        "warns=" + string.Join(" | ", wRetries.ToArray()));
                }

                return true;
            }
            finally
            {
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TreeSrumRecovery.OnAfterCreatePrivateDirForTest = null;
                if (heldLockStream != null)
                {
                    try { heldLockStream.Dispose(); } catch { }
                }
                string extPath = Path.Combine(root, "external_ro_target.txt");
                try { if (File.Exists(extPath)) File.SetAttributes(extPath, FileAttributes.Normal); } catch { }
                foreach (string d in cleanupPaths)
                    ClearReadOnlyRecursiveForTestCleanup(d);
                TryDeleteDir(root);
            }
        }
    }
}
#endif
