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
        private sealed class GrowDuringReadStream : Stream
        {
            private readonly Stream _inner;
            private int _extraRemaining;
            internal long TotalBytesRead;

            internal GrowDuringReadStream(Stream inner, int extraBytes)
            {
                _inner = inner;
                _extraRemaining = extraBytes;
            }

            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return false; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position
            {
                get { throw new NotSupportedException(); }
                set { throw new NotSupportedException(); }
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                if (count <= 0)
                    return 0;
                int n = _inner.Read(buffer, offset, count);
                if (n > 0)
                {
                    TotalBytesRead += n;
                    return n;
                }
                if (_extraRemaining > 0)
                {
                    int emit = count < _extraRemaining ? count : _extraRemaining;
                    for (int i = 0; i < emit; i++)
                        buffer[offset + i] = (byte)'X';
                    _extraRemaining -= emit;
                    TotalBytesRead += emit;
                    return emit;
                }
                return 0;
            }

            public override void Flush() { }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }

            protected override void Dispose(bool disposing)
            {
                if (disposing && _inner != null)
                    _inner.Dispose();
                base.Dispose(disposing);
            }
        }

        private static bool TreeSrum_R4_AtomicCreateCollisionAndUntrustedCleanup(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumR4Atom_");
            try
            {
                string evDir = Path.Combine(root, "ev");
                string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruDir);
                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                File.WriteAllBytes(dbPath, Encoding.ASCII.GetBytes("synthetic-db-r4-atomic"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.chk"), Encoding.ASCII.GetBytes("chk-r4"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.log"), Encoding.ASCII.GetBytes("log-r4"));

                int esCalls = 0;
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
                    esCalls++;
                    return new EsentutlRunResult { ExitCode = 0 };
                };

                // 1a. Existing folder with chosen name holding a sentinel file -> NtCreateFile(FILE_CREATE) fails,
                //     recovery stops, sentinel survives untouched, no cleanup warning.
                string outCollideDir = Path.Combine(root, "out_collide_dir");
                Directory.CreateDirectory(outCollideDir);
                string collidedDirPath = null;
                string collidedSentinelPath = null;
                byte[] sentinelBytes = Encoding.ASCII.GetBytes("existing-dir-sentinel-must-survive");
                TreeSrumRecovery.OnBeforeCreatePrivateDirForTest = delegate(string candidateDir)
                {
                    collidedDirPath = candidateDir;
                    Directory.CreateDirectory(candidateDir);
                    collidedSentinelPath = Path.Combine(candidateDir, "sentinel.txt");
                    File.WriteAllBytes(collidedSentinelPath, sentinelBytes);
                };
                TreeSrumRecoveryResult rCollide = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outCollideDir);
                TreeSrumRecovery.OnBeforeCreatePrivateDirForTest = null;
                bool collideOk = !rCollide.Recovered && esCalls == 0 && exportCopyCalls == 0 &&
                    string.IsNullOrEmpty(rCollide.CleanupWarning) &&
                    !string.IsNullOrEmpty(rCollide.FailureReason) &&
                    rCollide.FailureReason.IndexOf("already exists", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    !string.IsNullOrEmpty(collidedDirPath) && Directory.Exists(collidedDirPath) &&
                    !string.IsNullOrEmpty(collidedSentinelPath) && File.Exists(collidedSentinelPath) &&
                    File.ReadAllBytes(collidedSentinelPath).SequenceEqual(sentinelBytes);
                if (!collideOk)
                {
                    return LogFailCheck(log, "TreeSrum_R4_ExistingDirCollisionSentinelSurvives",
                        "rec=" + rCollide.Recovered + ", es=" + esCalls + ", reason=" + (rCollide.FailureReason ?? "<null>") +
                        ", cleanWarn=" + (rCollide.CleanupWarning ?? "<null>"));
                }

                // 1b. Existing file with chosen name -> NtCreateFile(FILE_CREATE) fails, file survives untouched.
                string outCollideFile = Path.Combine(root, "out_collide_file");
                Directory.CreateDirectory(outCollideFile);
                string collidedFilePath = null;
                byte[] fileSentinelBytes = Encoding.ASCII.GetBytes("existing-file-sentinel");
                TreeSrumRecovery.OnBeforeCreatePrivateDirForTest = delegate(string candidateDir)
                {
                    collidedFilePath = candidateDir;
                    File.WriteAllBytes(candidateDir, fileSentinelBytes);
                };
                TreeSrumRecoveryResult rCollideFile = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outCollideFile);
                TreeSrumRecovery.OnBeforeCreatePrivateDirForTest = null;
                if (rCollideFile.Recovered || esCalls != 0 || exportCopyCalls != 0 ||
                    string.IsNullOrEmpty(collidedFilePath) || !File.Exists(collidedFilePath) ||
                    !File.ReadAllBytes(collidedFilePath).SequenceEqual(fileSentinelBytes))
                {
                    return LogFailCheck(log, "TreeSrum_R4_ExistingFileCollisionSurvives",
                        "rec=" + rCollideFile.Recovered + ", reason=" + (rCollideFile.FailureReason ?? "<null>"));
                }

                // 1c. Injectable DACL check failure with sentinel placed inside -> NO recursive cleanup; sentinel survives.
                string outDaclSentinel = Path.Combine(root, "out_dacl_sentinel");
                Directory.CreateDirectory(outDaclSentinel);
                string daclDir = null;
                string daclSentinel = null;
                string daclNestedSentinel = null;
                byte[] daclBytes = Encoding.ASCII.GetBytes("dacl-fail-sentinel");
                byte[] nestedBytes = Encoding.ASCII.GetBytes("dacl-fail-nested-sentinel");
                TreeSrumRecovery.OnAfterCreatePrivateDirForTest = delegate(string dir)
                {
                    daclDir = dir;
                    daclSentinel = Path.Combine(dir, "sentinel.txt");
                    File.WriteAllBytes(daclSentinel, daclBytes);
                    string sub = Path.Combine(dir, "sub");
                    Directory.CreateDirectory(sub);
                    daclNestedSentinel = Path.Combine(sub, "nested.txt");
                    File.WriteAllBytes(daclNestedSentinel, nestedBytes);
                };
                TreeSrumRecovery.FailDaclVerificationForTest = delegate(string dir) { return "injected DACL mismatch"; };
                TreeSrumRecoveryResult rDaclSent = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outDaclSentinel);
                TreeSrumRecovery.OnAfterCreatePrivateDirForTest = null;
                TreeSrumRecovery.FailDaclVerificationForTest = null;
                bool daclSentOk = !rDaclSent.Recovered && esCalls == 0 && exportCopyCalls == 0 &&
                    !string.IsNullOrEmpty(rDaclSent.FailureReason) &&
                    rDaclSent.FailureReason.IndexOf("ACL verification failed", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    !string.IsNullOrEmpty(rDaclSent.CleanupWarning) &&
                    rDaclSent.CleanupWarning.IndexOf("not empty", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    !string.IsNullOrEmpty(daclDir) && Directory.Exists(daclDir) &&
                    !string.IsNullOrEmpty(daclSentinel) && File.Exists(daclSentinel) &&
                    File.ReadAllBytes(daclSentinel).SequenceEqual(daclBytes) &&
                    !string.IsNullOrEmpty(daclNestedSentinel) && File.Exists(daclNestedSentinel) &&
                    File.ReadAllBytes(daclNestedSentinel).SequenceEqual(nestedBytes);
                if (!daclSentOk)
                {
                    return LogFailCheck(log, "TreeSrum_R4_DaclFailNoRecursiveCleanupSentinelSurvives",
                        "rec=" + rDaclSent.Recovered + ", reason=" + (rDaclSent.FailureReason ?? "<null>") +
                        ", cleanWarn=" + (rDaclSent.CleanupWarning ?? "<null>") +
                        ", sentExists=" + (!string.IsNullOrEmpty(daclSentinel) && File.Exists(daclSentinel)));
                }

                // 1d. Isolation check failure with sentinel placed inside -> NO recursive cleanup; sentinel survives.
                string outIsoSentinel = Path.Combine(root, "out_iso_sentinel");
                Directory.CreateDirectory(outIsoSentinel);
                string isoSentinel = null;
                byte[] isoBytes = Encoding.ASCII.GetBytes("iso-fail-sentinel");
                TreeSrumRecovery.OnAfterCreatePrivateDirForTest = delegate(string dir)
                {
                    isoSentinel = Path.Combine(dir, "sentinel.txt");
                    File.WriteAllBytes(isoSentinel, isoBytes);
                };
                TreeSrumRecovery.GetFinalPathForTest = delegate(string logicalPath, SafeFileHandle handle)
                {
                    string realFinal = TreeSrumRecovery.GetRealFinalPathByHandle(handle);
                    if (!string.IsNullOrEmpty(logicalPath) &&
                        logicalPath.IndexOf("srum_recovery_", StringComparison.OrdinalIgnoreCase) >= 0)
                        return Path.Combine(@"\\?\C:\synthetic_ev_r4", "srum_recovery_inside");
                    if (!string.IsNullOrEmpty(logicalPath) &&
                        string.Equals(Path.GetFullPath(logicalPath).TrimEnd('\\'), Path.GetFullPath(evDir).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                        return @"\\?\C:\synthetic_ev_r4";
                    return realFinal;
                };
                TreeSrumRecoveryResult rIsoSent = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outIsoSentinel);
                TreeSrumRecovery.OnAfterCreatePrivateDirForTest = null;
                TreeSrumRecovery.GetFinalPathForTest = null;
                if (rIsoSent.Recovered || esCalls != 0 || exportCopyCalls != 0 ||
                    string.IsNullOrEmpty(rIsoSent.FailureReason) ||
                    rIsoSent.FailureReason.IndexOf("not isolated", StringComparison.OrdinalIgnoreCase) < 0 ||
                    string.IsNullOrEmpty(isoSentinel) || !File.Exists(isoSentinel) ||
                    !File.ReadAllBytes(isoSentinel).SequenceEqual(isoBytes))
                {
                    return LogFailCheck(log, "TreeSrum_R4_IsoFailNoRecursiveCleanupSentinelSurvives",
                        "rec=" + rIsoSent.Recovered + ", reason=" + (rIsoSent.FailureReason ?? "<null>") +
                        ", sentExists=" + (!string.IsNullOrEmpty(isoSentinel) && File.Exists(isoSentinel)));
                }

                // 1e. Injectable DACL check failure on STILL-EMPTY folder -> empty folder removed cleanly via held handle.
                string outDaclEmpty = Path.Combine(root, "out_dacl_empty");
                Directory.CreateDirectory(outDaclEmpty);
                TreeSrumRecovery.FailDaclVerificationForTest = delegate(string dir) { return "injected empty DACL fail"; };
                TreeSrumRecoveryResult rDaclEmpty = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outDaclEmpty);
                TreeSrumRecovery.FailDaclVerificationForTest = null;
                if (rDaclEmpty.Recovered || esCalls != 0 || exportCopyCalls != 0 ||
                    !string.IsNullOrEmpty(rDaclEmpty.CleanupWarning) ||
                    Directory.GetDirectories(outDaclEmpty).Length != 0)
                {
                    return LogFailCheck(log, "TreeSrum_R4_DaclFailEmptyRemovedViaHandle",
                        "dirs=" + Directory.GetDirectories(outDaclEmpty).Length +
                        ", cleanWarn=" + (rDaclEmpty.CleanupWarning ?? "<null>"));
                }

                return true;
            }
            finally
            {
                TreeSrumRecovery.OnBeforeCreatePrivateDirForTest = null;
                TreeSrumRecovery.OnAfterCreatePrivateDirForTest = null;
                TreeSrumRecovery.FailDaclVerificationForTest = null;
                TreeSrumRecovery.GetFinalPathForTest = null;
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TryDeleteDir(root);
            }
        }

        private static bool TreeSrum_R4_SourceSizeFixedAtSelectionAndPreEsentutlFreeSpace(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumR4Size_");
            try
            {
                string evDir = Path.Combine(root, "ev");
                string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruDir);
                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                string chkPath = Path.Combine(sruDir, "SRU.chk");
                string logPath = Path.Combine(sruDir, "SRU.log");
                byte[] origDb = Encoding.ASCII.GetBytes("synthetic-srudb-r4-fixed-size");
                byte[] origChk = Encoding.ASCII.GetBytes("chk-r4");
                byte[] origLog = Encoding.ASCII.GetBytes("log-r4-initial");
                File.WriteAllBytes(dbPath, origDb);
                File.WriteAllBytes(chkPath, origChk);
                File.WriteAllBytes(logPath, origLog);
                var tree = new WindowsTree { SrumPath = dbPath };

                int esCalls = 0;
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
                    esCalls++;
                    return new EsentutlRunResult { ExitCode = 0 };
                };

                // 2a. Real source file grows between selection and copy (via FileShare.ReadWrite append) -> stopped, nothing exported.
                string outGrowBeforeCopy = Path.Combine(root, "out_grow_before_copy");
                Directory.CreateDirectory(outGrowBeforeCopy);
                TreeSrumRecovery.OnBeforeCopySourceFileForTest = delegate(string srcPath)
                {
                    if (string.Equals(Path.GetFullPath(srcPath), Path.GetFullPath(logPath), StringComparison.OrdinalIgnoreCase))
                    {
                        using (var fs = new FileStream(srcPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
                        {
                            byte[] extra = new byte[] { (byte)'!' };
                            fs.Write(extra, 0, extra.Length);
                        }
                    }
                };
                var wGrowBefore = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outGrowBeforeCopy, wGrowBefore, tree);
                TreeSrumRecovery.OnBeforeCopySourceFileForTest = null;
                if (esCalls != 0 || exportCopyCalls != 0 ||
                    Directory.GetDirectories(outGrowBeforeCopy).Length != 0 ||
                    File.Exists(Path.Combine(outGrowBeforeCopy, ArtifactNames.SrumAppUsageCsv)) ||
                    wGrowBefore.Count != 1 ||
                    wGrowBefore[0].IndexOf("source changed during copy", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R4_SourceGrewBeforeCopyStopped",
                        "es=" + esCalls + ", exp=" + exportCopyCalls + ", warn=" + string.Join(" | ", wGrowBefore.ToArray()));
                }

                // Restore SRU.log to original length for subsequent checks.
                File.WriteAllBytes(logPath, origLog);

                // 2b. Non-seekable stream reports extra bytes mid-copy -> stopped, nothing exported, reads AT MOST recorded size + 1 byte.
                string outGrowStream = Path.Combine(root, "out_grow_stream");
                Directory.CreateDirectory(outGrowStream);
                GrowDuringReadStream wrappedDbStream = null;
                TreeSrumRecovery.WrapCopySourceStreamForTest = delegate(string srcPath, Stream baseStream)
                {
                    if (string.Equals(Path.GetFullPath(srcPath), Path.GetFullPath(dbPath), StringComparison.OrdinalIgnoreCase))
                    {
                        wrappedDbStream = new GrowDuringReadStream(baseStream, 65536);
                        return wrappedDbStream;
                    }
                    return null;
                };
                var wGrowStream = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outGrowStream, wGrowStream, tree);
                TreeSrumRecovery.WrapCopySourceStreamForTest = null;
                if (esCalls != 0 || exportCopyCalls != 0 ||
                    wrappedDbStream == null || wrappedDbStream.TotalBytesRead != origDb.Length + 1L ||
                    Directory.GetDirectories(outGrowStream).Length != 0 ||
                    File.Exists(Path.Combine(outGrowStream, ArtifactNames.SrumAppUsageCsv)) ||
                    wGrowStream.Count != 1 ||
                    wGrowStream[0].IndexOf("source changed during copy", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R4_SourceGrewMidStreamReadsAtMostPlusOne",
                        "es=" + esCalls + ", exp=" + exportCopyCalls +
                        ", read=" + (wrappedDbStream != null ? wrappedDbStream.TotalBytesRead.ToString() : "<null>") +
                        ", expected=" + (origDb.Length + 1L) +
                        ", warn=" + string.Join(" | ", wGrowStream.ToArray()));
                }

                // 2c. Pre-esentutl free-space check with actual copied size and remaining growth margin.
                const long GiB = 1024L * 1024L * 1024L;
                long preSmall = TreeSrumRecovery.ComputeRequiredFreeSpaceBeforeEsentutlBytes(
                    100L, TreeSrumRecovery.ComputeEffectiveGrowthCapBytes(100L));
                long pre2G = TreeSrumRecovery.ComputeRequiredFreeSpaceBeforeEsentutlBytes(
                    2L * GiB, TreeSrumRecovery.ComputeEffectiveGrowthCapBytes(2L * GiB));
                long pre25G = TreeSrumRecovery.ComputeRequiredFreeSpaceBeforeEsentutlBytes(
                    2560L * 1024L * 1024L, TreeSrumRecovery.ComputeEffectiveGrowthCapBytes(2560L * 1024L * 1024L));
                if (preSmall != (2L * GiB) + GiB ||
                    pre2G != (2L * GiB) + GiB ||
                    pre25G != (1536L * 1024L * 1024L) + GiB)
                {
                    return LogFailCheck(log, "TreeSrum_R4_PreEsentutlFreeSpaceFormula",
                        "small=" + preSmall + ", 2G=" + pre2G + ", 2.5G=" + pre25G);
                }

                long totalSrc = origDb.Length + origChk.Length + origLog.Length;
                long preflightReq = TreeSrumRecovery.ComputeRequiredFreeSpaceBytes(totalSrc);
                long growthCap = TreeSrumRecovery.ComputeEffectiveGrowthCapBytes(totalSrc);
                long preEsReq = TreeSrumRecovery.ComputeRequiredFreeSpaceBeforeEsentutlBytes(totalSrc, growthCap);

                string outPreEsFail = Path.Combine(root, "out_pre_es_fail");
                Directory.CreateDirectory(outPreEsFail);
                int queryCount = 0;
                TreeSrumRecovery.GetAvailableFreeSpaceBytesForTest = delegate(string dir)
                {
                    queryCount++;
                    return queryCount == 1 ? preflightReq : (preEsReq - 1L);
                };
                var wPreEsFail = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outPreEsFail, wPreEsFail, tree);
                if (esCalls != 0 || exportCopyCalls != 0 || queryCount != 2 ||
                    Directory.GetDirectories(outPreEsFail).Length != 0 ||
                    wPreEsFail.Count != 1 ||
                    wPreEsFail[0].IndexOf("insufficient free disk space", StringComparison.Ordinal) < 0 ||
                    wPreEsFail[0].IndexOf("before esentutl", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R4_PreEsentutlLowFreeSpaceStops",
                        "es=" + esCalls + ", queries=" + queryCount + ", warn=" + string.Join(" | ", wPreEsFail.ToArray()));
                }

                // Exact pre-esentutl free space -> allowed and succeeds.
                string outPreEsOk = Path.Combine(root, "out_pre_es_ok");
                Directory.CreateDirectory(outPreEsOk);
                queryCount = 0;
                TreeSrumRecovery.GetAvailableFreeSpaceBytesForTest = delegate(string dir)
                {
                    queryCount++;
                    return queryCount == 1 ? preflightReq : preEsReq;
                };
                var wPreEsOk = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outPreEsOk, wPreEsOk, tree);
                if (esCalls != 1 || exportCopyCalls != 1 || queryCount != 2 ||
                    wPreEsOk.Count != 1 || wPreEsOk[0] != TreeSrumRecovery.RecoveryLoadNotice)
                {
                    return LogFailCheck(log, "TreeSrum_R4_PreEsentutlExactFreeSpaceSucceeds",
                        "es=" + esCalls + ", exp=" + exportCopyCalls + ", queries=" + queryCount +
                        ", warn=" + string.Join(" | ", wPreEsOk.ToArray()));
                }

                return true;
            }
            finally
            {
                TreeSrumRecovery.OnBeforeCopySourceFileForTest = null;
                TreeSrumRecovery.WrapCopySourceStreamForTest = null;
                TreeSrumRecovery.GetAvailableFreeSpaceBytesForTest = null;
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TryDeleteDir(root);
            }
        }

        private static bool TreeSrum_R4_PollTransientRetryDaclRightsOwnerAndLowFixes(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumR4Misc_");
            var cleanupPaths = new List<string>();
            FileStream heldLockStream = null;
            try
            {
                string evDir = Path.Combine(root, "ev");
                string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruDir);
                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                File.WriteAllBytes(dbPath, Encoding.ASCII.GetBytes("synthetic-db-r4-misc"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.chk"), Encoding.ASCII.GetBytes("chk-r4"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.log"), Encoding.ASCII.GetBytes("log-r4"));
                var tree = new WindowsTree { SrumPath = dbPath };

                int exportCopyCalls = 0;
                TreeSrumRecovery.ExportSrumForTest = delegate(string path)
                {
                    if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(dbPath), StringComparison.OrdinalIgnoreCase))
                        return MakeDirtyExport();
                    exportCopyCalls++;
                    return MakeSyntheticSrumExport();
                };

                // 3a. Injected one-time ERROR_ACCESS_DENIED (5) during poll -> retried next tick -> recovery continues!
                TreeSrumRecovery.GrowthPollIntervalMsForTest = 10;
                TreeSrumRecovery.EsentutlTimeoutMsForTest = 10000;
                string outRetry5 = Path.Combine(root, "out_poll_retry_5");
                Directory.CreateDirectory(outRetry5);
                int sruLogOpens5 = 0;
                TreeSrumRecovery.FailMeasureEntryOpenWin32ErrorForTest = delegate(string entry)
                {
                    if (string.Equals(Path.GetFileName(entry), "SRU.log", StringComparison.OrdinalIgnoreCase))
                    {
                        sruLogOpens5++;
                        if (sruLogOpens5 == 1)
                            return 5; // ERROR_ACCESS_DENIED once during poll
                    }
                    return null;
                };
                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    return new SyntheticEsentutlProcess(wd, true, true, delegate(string dir, int call, int ms)
                    {
                        return call >= 3; // allow 2 poll ticks before exiting cleanly
                    });
                };
                var wRetry5 = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outRetry5, wRetry5, tree);
                if (exportCopyCalls != 1 || sruLogOpens5 < 2 ||
                    Directory.GetDirectories(outRetry5).Length != 0 ||
                    wRetry5.Count != 1 || wRetry5[0] != TreeSrumRecovery.RecoveryLoadNotice)
                {
                    return LogFailCheck(log, "TreeSrum_R4_PollOneTimeAccessDeniedContinues",
                        "exp=" + exportCopyCalls + ", opens=" + sruLogOpens5 + ", warn=" + string.Join(" | ", wRetry5.ToArray()));
                }

                // 3b. Injected one-time ERROR_DELETE_PENDING (303) during poll -> retried next tick -> recovery continues!
                string outRetry303 = Path.Combine(root, "out_poll_retry_303");
                Directory.CreateDirectory(outRetry303);
                int sruChkOpens303 = 0;
                TreeSrumRecovery.FailMeasureEntryOpenWin32ErrorForTest = delegate(string entry)
                {
                    if (string.Equals(Path.GetFileName(entry), "SRU.chk", StringComparison.OrdinalIgnoreCase))
                    {
                        sruChkOpens303++;
                        if (sruChkOpens303 == 1)
                            return 303; // ERROR_DELETE_PENDING once during poll
                    }
                    return null;
                };
                var wRetry303 = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outRetry303, wRetry303, tree);
                if (exportCopyCalls != 2 || sruChkOpens303 < 2 ||
                    Directory.GetDirectories(outRetry303).Length != 0 ||
                    wRetry303.Count != 1 || wRetry303[0] != TreeSrumRecovery.RecoveryLoadNotice)
                {
                    return LogFailCheck(log, "TreeSrum_R4_PollOneTimeDeletePendingContinues",
                        "exp=" + exportCopyCalls + ", opens=" + sruChkOpens303 + ", warn=" + string.Join(" | ", wRetry303.ToArray()));
                }

                // 3c. Second ERROR_ACCESS_DENIED for the same name during poll -> stops replay and terminates job!
                string outFailSecond = Path.Combine(root, "out_poll_second_fail");
                Directory.CreateDirectory(outFailSecond);
                SyntheticEsentutlProcess secondFailProc = null;
                TreeSrumRecovery.FailMeasureEntryOpenWin32ErrorForTest = delegate(string entry)
                {
                    if (string.Equals(Path.GetFileName(entry), "SRU.log", StringComparison.OrdinalIgnoreCase))
                        return 5; // fails every tick
                    return null;
                };
                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    secondFailProc = new SyntheticEsentutlProcess(wd, true, true, null);
                    return secondFailProc;
                };
                var wSecondFail = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outFailSecond, wSecondFail, tree);
                if (secondFailProc == null || !secondFailProc.JobTerminated || exportCopyCalls != 2 ||
                    Directory.GetDirectories(outFailSecond).Length != 0 ||
                    wSecondFail.Count != 1 ||
                    wSecondFail[0].IndexOf("recovery stopped: private copy could not be measured", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R4_PollSecondAccessDeniedStops",
                        "term=" + (secondFailProc != null && secondFailProc.JobTerminated) +
                        ", exp=" + exportCopyCalls + ", warn=" + string.Join(" | ", wSecondFail.ToArray()));
                }

                // 3d. Final post-exit measurement keeps strict rule (even first ERROR_DELETE_PENDING fails immediately).
                TreeSrumRecovery.StartEsentutlProcessForTest = null;
                string outPostStrict = Path.Combine(root, "out_post_strict");
                Directory.CreateDirectory(outPostStrict);
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    return new EsentutlRunResult { ExitCode = 0 };
                };
                TreeSrumRecovery.FailMeasureEntryOpenWin32ErrorForTest = delegate(string entry)
                {
                    if (string.Equals(Path.GetFileName(entry), "SRU.log", StringComparison.OrdinalIgnoreCase))
                        return 303; // ERROR_DELETE_PENDING on final measurement
                    return null;
                };
                var wPostStrict = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outPostStrict, wPostStrict, tree);
                TreeSrumRecovery.FailMeasureEntryOpenWin32ErrorForTest = null;
                if (exportCopyCalls != 2 || Directory.GetDirectories(outPostStrict).Length != 0 ||
                    wPostStrict.Count != 1 ||
                    wPostStrict[0].IndexOf("recovery stopped: private copy could not be measured", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R4_PostExitDeletePendingStrict",
                        "exp=" + exportCopyCalls + ", warn=" + string.Join(" | ", wPostStrict.ToArray()));
                }

                // 3e. DACL read-back checks exact rights AND owner (current user or Administrators).
                int esCalls = 0;
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    esCalls++;
                    return new EsentutlRunResult { ExitCode = 0 };
                };
                string outWrongRights = Path.Combine(root, "out_dacl_rights");
                Directory.CreateDirectory(outWrongRights);
                var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                var worldSid = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
                TreeSrumRecovery.OnAfterCreatePrivateDirForTest = delegate(string dir)
                {
                    DirectorySecurity sec = Directory.GetAccessControl(dir);
                    sec.SetAccessRule(new FileSystemAccessRule(
                        adminsSid,
                        FileSystemRights.ReadAndExecute,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None,
                        AccessControlType.Allow));
                    Directory.SetAccessControl(dir, sec);
                };
                TreeSrumRecoveryResult rWrongRights = TreeSrumRecovery.TryRecoverAndExport(dbPath, evDir, outWrongRights);
                TreeSrumRecovery.OnAfterCreatePrivateDirForTest = null;
                if (rWrongRights.Recovered || esCalls != 0 || Directory.GetDirectories(outWrongRights).Length != 0 ||
                    string.IsNullOrEmpty(rWrongRights.FailureReason) ||
                    rWrongRights.FailureReason.IndexOf("unexpected rights", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R4_DaclWrongRightsRejected",
                        "rec=" + rWrongRights.Recovered + ", dirs=" + Directory.GetDirectories(outWrongRights).Length +
                        ", reason=" + (rWrongRights.FailureReason ?? "<null>"));
                }

                // Direct security descriptor validation: owner = current user or Administrators; reject World / null / non-FullControl.
                SecurityIdentifier meSid;
                using (WindowsIdentity me = WindowsIdentity.GetCurrent())
                {
                    meSid = me != null ? me.User : null;
                }
                var expectedSids = new List<SecurityIdentifier> { meSid };
                if (!expectedSids.Contains(systemSid)) expectedSids.Add(systemSid);
                if (!expectedSids.Contains(adminsSid)) expectedSids.Add(adminsSid);

                byte[] baseSdBytes = TreeSrumRecovery.CreatePrivateDirectorySecurity().GetSecurityDescriptorBinaryForm();
                string sdReason;

                var sdMe = new RawSecurityDescriptor(baseSdBytes, 0);
                sdMe.Owner = meSid;
                if (!TreeSrumRecovery.VerifyPrivateDirectorySecurityDescriptor(sdMe, meSid, expectedSids, out sdReason))
                    return LogFailCheck(log, "TreeSrum_R4_SdOwnerCurrentUserOk", sdReason ?? "<null>");

                var sdAdmins = new RawSecurityDescriptor(baseSdBytes, 0);
                sdAdmins.Owner = adminsSid;
                if (!TreeSrumRecovery.VerifyPrivateDirectorySecurityDescriptor(sdAdmins, meSid, expectedSids, out sdReason))
                    return LogFailCheck(log, "TreeSrum_R4_SdOwnerAdminsOk", sdReason ?? "<null>");

                var sdWorld = new RawSecurityDescriptor(baseSdBytes, 0);
                sdWorld.Owner = worldSid;
                if (TreeSrumRecovery.VerifyPrivateDirectorySecurityDescriptor(sdWorld, meSid, expectedSids, out sdReason) ||
                    string.IsNullOrEmpty(sdReason) || sdReason.IndexOf("owner", StringComparison.OrdinalIgnoreCase) < 0)
                    return LogFailCheck(log, "TreeSrum_R4_SdOwnerWorldRejected", sdReason ?? "<null>");

                var sdNullOwner = new RawSecurityDescriptor(baseSdBytes, 0);
                sdNullOwner.Owner = null;
                if (TreeSrumRecovery.VerifyPrivateDirectorySecurityDescriptor(sdNullOwner, meSid, expectedSids, out sdReason) ||
                    string.IsNullOrEmpty(sdReason) || sdReason.IndexOf("owner", StringComparison.OrdinalIgnoreCase) < 0)
                    return LogFailCheck(log, "TreeSrum_R4_SdNullOwnerRejected", sdReason ?? "<null>");

                var sdExtraAce = new RawSecurityDescriptor(baseSdBytes, 0);
                sdExtraAce.Owner = meSid;
                sdExtraAce.DiscretionaryAcl.InsertAce(
                    sdExtraAce.DiscretionaryAcl.Count,
                    new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, (int)FileSystemRights.Modify, systemSid, false, null));
                if (TreeSrumRecovery.VerifyPrivateDirectorySecurityDescriptor(sdExtraAce, meSid, expectedSids, out sdReason) ||
                    string.IsNullOrEmpty(sdReason) || sdReason.IndexOf("unexpected rights", StringComparison.OrdinalIgnoreCase) < 0)
                    return LogFailCheck(log, "TreeSrum_R4_SdExtraLowerRightsAceRejected", sdReason ?? "<null>");

                // 3f. RawArtifactCsvDeriver adds CleanupWarning right after TryRecoverAndExport, BEFORE writing CSVs
                //     (so even if WriteSrumCsvs throws, CleanupWarning is still recorded in load warnings).
                string outCsvThrow = Path.Combine(root, "out_csv_throw");
                Directory.CreateDirectory(outCsvThrow);
                // Directory at srum_app_usage.csv: File.Exists returns false, then WriteSrumCsvs throws UnauthorizedAccessException.
                Directory.CreateDirectory(Path.Combine(outCsvThrow, ArtifactNames.SrumAppUsageCsv));
                string lockedPrivateDir = null;
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    lockedPrivateDir = wd;
                    string lockFile = Path.Combine(wd, "lock_for_csv_throw.tmp");
                    heldLockStream = new FileStream(lockFile, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                    return new EsentutlRunResult { ExitCode = 0 };
                };
                var wCsvThrow = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outCsvThrow, wCsvThrow, tree);
                if (heldLockStream != null)
                {
                    heldLockStream.Dispose();
                    heldLockStream = null;
                }
                if (!string.IsNullOrEmpty(lockedPrivateDir)) cleanupPaths.Add(lockedPrivateDir);

                bool hasCleanupBeforeThrow = wCsvThrow.Any(w =>
                    w.IndexOf("left behind", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    !string.IsNullOrEmpty(lockedPrivateDir) &&
                    w.IndexOf(lockedPrivateDir, StringComparison.OrdinalIgnoreCase) >= 0);
                bool hasDeriveFailed = wCsvThrow.Any(w =>
                    w.IndexOf("SRUM derive failed", StringComparison.OrdinalIgnoreCase) >= 0);
                if (!hasCleanupBeforeThrow || !hasDeriveFailed)
                {
                    return LogFailCheck(log, "TreeSrum_R4_CleanupWarningAddedBeforeCsvWrite",
                        "warns=" + string.Join(" | ", wCsvThrow.ToArray()));
                }

                // 3g. Process.cs Win32JobEsentutlProcess: captured readers, try/catch, bounded join, safe Dispose.
                string cmdExe = IR_Collect.Collector.CommandHelper.ResolveSystemTool("cmd");
                string procWorkDir = Path.Combine(root, "proc_wd");
                Directory.CreateDirectory(procWorkDir);
                using (IEsentutlProcess p1 = TreeSrumRecovery.StartRealEsentutlProcessForTest(
                    cmdExe, "/d /c \"echo r4-stdout& echo r4-stderr 1>&2\"", procWorkDir))
                {
                    p1.AssignToJob();
                    p1.StartOutputReaders(4096);
                    bool exited = p1.WaitForExit(5000);
                    p1.WaitForOutputReaders(2000);
                    string sOut = p1.ReadStdOut();
                    string sErr = p1.ReadStdErr();
                    p1.Dispose();
                    p1.Dispose(); // idempotent, never throws
                    if (!exited ||
                        sOut.IndexOf("r4-stdout", StringComparison.Ordinal) < 0 ||
                        sErr.IndexOf("r4-stderr", StringComparison.Ordinal) < 0)
                    {
                        return LogFailCheck(log, "TreeSrum_R4_ProcessReadersCaptureAndDispose",
                            "exited=" + exited + ", out=" + sOut + ", err=" + sErr);
                    }
                }

                // Direct Dispose without prior WaitForOutputReaders must perform bounded join and never throw.
                IEsentutlProcess p2 = TreeSrumRecovery.StartRealEsentutlProcessForTest(
                    cmdExe, "/d /c echo r4-direct-dispose", procWorkDir);
                try
                {
                    p2.AssignToJob();
                    p2.StartOutputReaders(4096);
                    p2.WaitForExit(5000);
                }
                finally
                {
                    p2.Dispose();
                }

                return true;
            }
            finally
            {
                TreeSrumRecovery.StartEsentutlProcessForTest = null;
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TreeSrumRecovery.FailMeasureEntryOpenWin32ErrorForTest = null;
                TreeSrumRecovery.OnAfterCreatePrivateDirForTest = null;
                TreeSrumRecovery.GrowthPollIntervalMsForTest = null;
                TreeSrumRecovery.EsentutlTimeoutMsForTest = null;
                if (heldLockStream != null)
                {
                    try { heldLockStream.Dispose(); } catch { }
                }
                foreach (string d in cleanupPaths)
                    ClearReadOnlyRecursiveForTestCleanup(d);
                TryDeleteDir(root);
            }
        }
    }
}
#endif
