#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        // Returns end-of-file after a fixed number of bytes, as a source truncated during the copy would.
        private sealed class TruncatedReadStream : Stream
        {
            private readonly Stream _inner;
            private long _remaining;

            internal TruncatedReadStream(Stream inner, long bytesBeforeEnd)
            {
                _inner = inner;
                _remaining = bytesBeforeEnd;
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
                if (_remaining <= 0L) return 0;
                int want = count < _remaining ? count : (int)_remaining;
                int got = _inner.Read(buffer, offset, want);
                if (got > 0) _remaining -= got;
                return got;
            }

            public override void Flush() { }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }

            protected override void Dispose(bool disposing)
            {
                if (disposing) _inner.Dispose();
                base.Dispose(disposing);
            }
        }

        private static bool TreeSrum_R5_TruncatedSourceAndRotatingIncompletePolls(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumR5_");
            try
            {
                string evDir = Path.Combine(root, "ev");
                string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruDir);
                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                File.WriteAllBytes(dbPath, Encoding.ASCII.GetBytes("synthetic-db-r5-truncation-check"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.chk"), Encoding.ASCII.GetBytes("chk-r5"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.log"), Encoding.ASCII.GetBytes("log-r5-content"));
                File.WriteAllBytes(Path.Combine(sruDir, "SRUtmp.log"), Encoding.ASCII.GetBytes("tmp-r5-content"));
                var tree = new WindowsTree { SrumPath = dbPath };

                int exportCopyCalls = 0;
                TreeSrumRecovery.ExportSrumForTest = delegate(string path)
                {
                    if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(dbPath), StringComparison.OrdinalIgnoreCase))
                        return MakeDirtyExport();
                    exportCopyCalls++;
                    return MakeSyntheticSrumExport();
                };
                int esCalls = 0;
                TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                {
                    esCalls++;
                    return new EsentutlRunResult { ExitCode = 0 };
                };

                // 1. A source that ends early (truncated during the copy) stops recovery before esentutl.
                string outTrunc = Path.Combine(root, "out_trunc");
                Directory.CreateDirectory(outTrunc);
                TreeSrumRecovery.WrapCopySourceStreamForTest = delegate(string srcPath, Stream baseStream)
                {
                    if (string.Equals(Path.GetFullPath(srcPath), Path.GetFullPath(dbPath), StringComparison.OrdinalIgnoreCase))
                        return new TruncatedReadStream(baseStream, 5L);
                    return null;
                };
                var wTrunc = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outTrunc, wTrunc, tree);
                TreeSrumRecovery.WrapCopySourceStreamForTest = null;
                if (esCalls != 0 || exportCopyCalls != 0 ||
                    Directory.GetDirectories(outTrunc).Length != 0 ||
                    wTrunc.Count != 1 ||
                    wTrunc[0].IndexOf("source changed during copy", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R5_TruncatedSourceStopped",
                        "es=" + esCalls + ", exp=" + exportCopyCalls + ", warn=" + string.Join(" | ", wTrunc.ToArray()));
                }

                // 2. Two incomplete poll measurements in a row, each skipping a different name, stop the replay.
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.GrowthPollIntervalMsForTest = 10;
                TreeSrumRecovery.EsentutlTimeoutMsForTest = 10000;
                string outRotate = Path.Combine(root, "out_rotate");
                Directory.CreateDirectory(outRotate);
                int logOpens = 0, tmpOpens = 0;
                TreeSrumRecovery.FailMeasureEntryOpenWin32ErrorForTest = delegate(string entry)
                {
                    string name = Path.GetFileName(entry);
                    if (string.Equals(name, "SRU.log", StringComparison.OrdinalIgnoreCase))
                        return ++logOpens == 1 ? (int?)5 : null;     // first poll: SRU.log unreadable
                    if (string.Equals(name, "SRUtmp.log", StringComparison.OrdinalIgnoreCase))
                        return ++tmpOpens == 2 ? (int?)303 : null;   // second poll: SRUtmp.log unreadable
                    return null;
                };
                SyntheticEsentutlProcess rotateProc = null;
                TreeSrumRecovery.StartEsentutlProcessForTest = delegate(string exe, string args, string wd)
                {
                    rotateProc = new SyntheticEsentutlProcess(wd, true, true, null);
                    return rotateProc;
                };
                var wRotate = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evDir, outRotate, wRotate, tree);
                if (rotateProc == null || !rotateProc.JobTerminated || exportCopyCalls != 0 ||
                    Directory.GetDirectories(outRotate).Length != 0 ||
                    wRotate.Count != 1 ||
                    wRotate[0].IndexOf("recovery stopped: private copy could not be measured", StringComparison.Ordinal) < 0)
                {
                    return LogFailCheck(log, "TreeSrum_R5_RotatingIncompletePollsStop",
                        "term=" + (rotateProc != null && rotateProc.JobTerminated) + ", exp=" + exportCopyCalls +
                        ", log=" + logOpens + ", tmp=" + tmpOpens + ", warn=" + string.Join(" | ", wRotate.ToArray()));
                }

                return true;
            }
            finally
            {
                TreeSrumRecovery.WrapCopySourceStreamForTest = null;
                TreeSrumRecovery.StartEsentutlProcessForTest = null;
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TreeSrumRecovery.FailMeasureEntryOpenWin32ErrorForTest = null;
                TreeSrumRecovery.GrowthPollIntervalMsForTest = null;
                TreeSrumRecovery.EsentutlTimeoutMsForTest = null;
                TryDeleteDir(root);
            }
        }
    }
}
#endif
