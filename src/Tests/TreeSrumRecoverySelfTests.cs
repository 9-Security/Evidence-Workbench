#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeSrum_DirtyDetectionByTypeOnly(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumType_");
            try
            {
                // 1. EseReader.Check throws typed EseException with preserved message.
                EseException dirtyEx = null;
                try { EseReader.Check(-550, "JetAttachDatabase"); }
                catch (EseException ex) { dirtyEx = ex; }
                if (dirtyEx == null || dirtyEx.ErrorCode != -550 || !dirtyEx.IsDirtyShutdown ||
                    dirtyEx.Message != "ESE JetAttachDatabase failed: JET_err -550 (database is dirty; consistent transaction-log recovery on a private copy is required; evidence was not repaired)")
                    return LogFailCheck(log, "TreeSrum_EseException550", dirtyEx != null ? dirtyEx.Message : "no exception");

                EseException otherEx = null;
                try { EseReader.Check(-1206, "JetAttachDatabase"); }
                catch (EseException ex) { otherEx = ex; }
                if (otherEx == null || otherEx.ErrorCode != -1206 || otherEx.IsDirtyShutdown ||
                    otherEx.Message != "ESE JetAttachDatabase failed: JET_err -1206")
                    return LogFailCheck(log, "TreeSrum_EseException1206", otherEx != null ? otherEx.Message : "no exception");

                // 2. SrumExporter.Export captures EseErrorCode only on EseException, never from message text.
                string dummyDb = Path.Combine(root, "SRUDB.dat");
                File.WriteAllBytes(dummyDb, new byte[] { 1, 2, 3, 4 });

                try
                {
                    SrumExporter.OnBeforeOpenEseForTest = delegate(string p) { EseReader.Check(-550, "JetAttachDatabase"); };
                    SrumExportResult r550 = SrumExporter.Export(dummyDb);
                    if (!r550.IsDirtyShutdown || r550.EseErrorCode != -550 || !r550.FallbackUsed ||
                        r550.ParserNotes.Count == 0 || !r550.ParserNotes[0].Contains("JET_err -550"))
                        return LogFailCheck(log, "TreeSrum_Export550", "dirty flag not set");

                    SrumExporter.OnBeforeOpenEseForTest = delegate(string p) { EseReader.Check(-1206, "JetAttachDatabase"); };
                    SrumExportResult r1206 = SrumExporter.Export(dummyDb);
                    if (r1206.IsDirtyShutdown || r1206.EseErrorCode != -1206)
                        return LogFailCheck(log, "TreeSrum_Export1206", "unexpected dirty flag for -1206");

                    SrumExporter.OnBeforeOpenEseForTest = delegate(string p)
                    {
                        throw new InvalidOperationException("Simulated JET_err -550 text in non-ESE exception");
                    };
                    SrumExportResult rFakeText = SrumExporter.Export(dummyDb);
                    if (rFakeText.IsDirtyShutdown || rFakeText.EseErrorCode.HasValue)
                        return LogFailCheck(log, "TreeSrum_ExportFakeText", "matched message text instead of type");
                }
                finally
                {
                    SrumExporter.OnBeforeOpenEseForTest = null;
                }

                // 3. RawArtifactCsvDeriver only runs recovery on typed -550, never on other errors or fake -550 text.
                string evDir = Path.Combine(root, "ev");
                string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
                Directory.CreateDirectory(sruDir);
                string dbPath = Path.Combine(sruDir, "SRUDB.dat");
                File.WriteAllBytes(dbPath, new byte[] { 10, 20, 30, 40 });
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.chk"), new byte[] { 1, 2 });
                File.WriteAllBytes(Path.Combine(sruDir, "SRU.log"), new byte[] { 3, 4 });
                var tree = new WindowsTree { SrumPath = dbPath };

                int esentutlCalls = 0;
                try
                {
                    TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
                    {
                        esentutlCalls++;
                        return new EsentutlRunResult { ExitCode = 0 };
                    };

                    // (a) Non-550 ESE error (-1206) -> recovery NOT started.
                    string out1 = Path.Combine(root, "out1");
                    var warn1 = new List<string>();
                    TreeSrumRecovery.ExportSrumForTest = delegate(string p)
                    {
                        var r = new SrumExportResult { FallbackUsed = true, EseErrorCode = -1206 };
                        r.ParserNotes.Add("SRUM ESE export exception: ESE JetAttachDatabase failed: JET_err -1206");
                        return r;
                    };
                    RawArtifactCsvDeriver.DeriveInto(evDir, out1, warn1, tree);
                    if (esentutlCalls != 0 || warn1.Count != 1 || !warn1[0].Contains("JET_err -1206") ||
                        File.Exists(Path.Combine(out1, ArtifactNames.SrumAppUsageCsv)))
                        return LogFailCheck(log, "TreeSrum_OtherErrorNoRecovery", "calls=" + esentutlCalls);

                    // (b) Untyped error whose note contains "JET_err -550" -> recovery NOT started.
                    string out2 = Path.Combine(root, "out2");
                    var warn2 = new List<string>();
                    TreeSrumRecovery.ExportSrumForTest = delegate(string p)
                    {
                        var r = new SrumExportResult { FallbackUsed = true, EseErrorCode = null };
                        r.ParserNotes.Add("SRUM ESE export exception: ESE JetAttachDatabase failed: JET_err -550");
                        return r;
                    };
                    RawArtifactCsvDeriver.DeriveInto(evDir, out2, warn2, tree);
                    if (esentutlCalls != 0 || warn2.Count != 1 || File.Exists(Path.Combine(out2, ArtifactNames.SrumAppUsageCsv)))
                        return LogFailCheck(log, "TreeSrum_FakeTextNoRecovery", "calls=" + esentutlCalls);

                    // (c) Clean database succeeds on first Export -> recovery NOT started, no recovery notice.
                    string out3 = Path.Combine(root, "out3");
                    var warn3 = new List<string>();
                    TreeSrumRecovery.ExportSrumForTest = delegate(string p) { return MakeSyntheticSrumExport(); };
                    RawArtifactCsvDeriver.DeriveInto(evDir, out3, warn3, tree);
                    if (esentutlCalls != 0 || warn3.Count != 0 ||
                        !File.Exists(Path.Combine(out3, ArtifactNames.SrumNetworkUsageCsv)) ||
                        !File.Exists(Path.Combine(out3, ArtifactNames.SrumAppUsageCsv)))
                        return LogFailCheck(log, "TreeSrum_CleanDbNoRecovery", "calls=" + esentutlCalls + ", warns=" + warn3.Count);
                }
                finally
                {
                    TreeSrumRecovery.RunEsentutlForTest = null;
                    TreeSrumRecovery.ExportSrumForTest = null;
                }

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeSrum_FileSelectionBoundsReparseAndBaseName(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeSrumSel_");
            try
            {
                if (TreeSrumRecovery.MaxLogAndJrsFiles != 64 ||
                    TreeSrumRecovery.MaxDatabaseBytes != 1024L * 1024L * 1024L ||
                    TreeSrumRecovery.MaxTotalCopyBytes != 2L * 1024L * 1024L * 1024L)
                    return LogFailCheck(log, "TreeSrum_DefaultBounds", "unexpected default constants");

                return VerifySrumFileSelectionAndShareWrite(root, log) &&
                    VerifySrumBounds(root, log) &&
                    VerifySrumReparseAndNonRegularRefused(root, log) &&
                    VerifySrumBaseNameChecks(root, log);
            }
            finally
            {
                TreeSrumRecovery.RunEsentutlForTest = null;
                TreeSrumRecovery.ExportSrumForTest = null;
                TreeSrumRecovery.MaxDatabaseBytesForTest = null;
                TreeSrumRecovery.MaxTotalCopyBytesForTest = null;
                TreeSrumRecovery.MaxLogAndJrsFilesForTest = null;
                TryDeleteDir(root);
            }
        }

        private static bool VerifySrumFileSelectionAndShareWrite(string root, StringBuilder log)
        {
            string evDir = Path.Combine(root, "sel_ev");
            string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
            string outDir = Path.Combine(root, "sel_out");
            Directory.CreateDirectory(sruDir);
            Directory.CreateDirectory(Path.Combine(sruDir, "subdir"));

            string[] expectedFiles =
            {
                "SRUDB.dat", "SRU.chk", "SRU.log", "SRU00001.log", "SRU0000A.log",
                "SRU00100000.log", "SRUres00001.jrs", "SRUres00002.jrs", "SRUtmp.log", "SRUDB.jfm"
            };
            foreach (string name in expectedFiles)
                File.WriteAllBytes(Path.Combine(sruDir, name), Encoding.ASCII.GetBytes("data_" + name));

            string[] decoys = { "notes.txt", "SRUDB.dat.idx", "SRUDB.log", "SRU100001.log", "other.log", "other.dat", "SRUres_evil.jrs" };
            foreach (string decoy in decoys)
                File.WriteAllBytes(Path.Combine(sruDir, decoy), Encoding.ASCII.GetBytes("decoy_" + decoy));
            File.WriteAllBytes(Path.Combine(sruDir, "subdir", "SRU00002.log"), Encoding.ASCII.GetBytes("nested"));

            string dbPath = Path.Combine(sruDir, "SRUDB.dat");
            List<string> copiedLeaves = null;
            string capturedPrivateDir = null;

            TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbPath);
            TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
            {
                capturedPrivateDir = wd;
                copiedLeaves = Directory.GetFileSystemEntries(wd)
                    .Select(Path.GetFileName)
                    .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                return new EsentutlRunResult { ExitCode = 0 };
            };

            // Hold SRU.log open for write with FileShare.Read to verify our copy opens read-only with FileShare.ReadWrite.
            var warnings = new List<string>();
            using (new FileStream(Path.Combine(sruDir, "SRU.log"), FileMode.Open, FileAccess.ReadWrite, FileShare.Read))
            {
                RawArtifactCsvDeriver.DeriveInto(evDir, outDir, warnings, new WindowsTree { SrumPath = dbPath });
            }

            List<string> expectedSorted = expectedFiles.OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
            if (copiedLeaves == null || !copiedLeaves.SequenceEqual(expectedSorted, StringComparer.OrdinalIgnoreCase))
                return LogFailCheck(log, "TreeSrum_FileSelection",
                    "copied=" + (copiedLeaves != null ? string.Join(",", copiedLeaves.ToArray()) : "<null>"));
            if (string.IsNullOrEmpty(capturedPrivateDir) || Directory.Exists(capturedPrivateDir))
                return LogFailCheck(log, "TreeSrum_FileSelectionCleanup", "private dir remained");
            return true;
        }

        private static bool VerifySrumBounds(string root, StringBuilder log)
        {
            // 1. 64 log/jrs files succeeds; 65th skips recovery with warning.
            string ev64 = Path.Combine(root, "b64_ev");
            string sru64 = Path.Combine(ev64, "C", "Windows", "System32", "sru");
            Directory.CreateDirectory(sru64);
            string db64 = Path.Combine(sru64, "SRUDB.dat");
            File.WriteAllBytes(db64, new byte[64]);
            File.WriteAllBytes(Path.Combine(sru64, "SRU.chk"), new byte[16]);
            File.WriteAllBytes(Path.Combine(sru64, "SRUDB.jfm"), new byte[16]);
            File.WriteAllBytes(Path.Combine(sru64, "SRU.log"), new byte[16]);
            for (int i = 1; i <= 63; i++)
                File.WriteAllBytes(Path.Combine(sru64, "SRU" + i.ToString("X5", CultureInfo.InvariantCulture) + ".log"), new byte[16]);

            int calls = 0;
            TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(db64);
            TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
            {
                calls++;
                return new EsentutlRunResult { ExitCode = 0 };
            };

            var w64 = new List<string>();
            RawArtifactCsvDeriver.DeriveInto(ev64, Path.Combine(root, "b64_out"), w64, new WindowsTree { SrumPath = db64 });
            if (calls != 1 || !w64.Contains(TreeSrumRecovery.RecoveryLoadNotice))
                return LogFailCheck(log, "TreeSrum_64LogsAllowed", "calls=" + calls);

            File.WriteAllBytes(Path.Combine(sru64, "SRUres00001.jrs"), new byte[16]);
            calls = 0;
            var w65 = new List<string>();
            RawArtifactCsvDeriver.DeriveInto(ev64, Path.Combine(root, "b65_out"), w65, new WindowsTree { SrumPath = db64 });
            if (calls != 0 || w65.Count != 1 || !w65[0].Contains("more than 64 SRU log/jrs files"))
                return LogFailCheck(log, "TreeSrum_65LogsSkipped", "calls=" + calls + ", warn=" + string.Join(" | ", w65.ToArray()));

            // 2. Oversize database (> MaxDatabaseBytes) skips recovery.
            string evBig = Path.Combine(root, "big_ev");
            string sruBig = Path.Combine(evBig, "C", "Windows", "System32", "sru");
            Directory.CreateDirectory(sruBig);
            string dbBig = Path.Combine(sruBig, "SRUDB.dat");
            File.WriteAllBytes(dbBig, new byte[1025]);
            File.WriteAllBytes(Path.Combine(sruBig, "SRU.log"), new byte[16]);

            calls = 0;
            TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbBig);
            TreeSrumRecovery.MaxDatabaseBytesForTest = 1024L;
            try
            {
                var wBig = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evBig, Path.Combine(root, "big_out"), wBig, new WindowsTree { SrumPath = dbBig });
                if (calls != 0 || wBig.Count != 1 || !wBig[0].Contains("exceeds 1 GiB limit"))
                    return LogFailCheck(log, "TreeSrum_OversizeDb", "calls=" + calls + ", warn=" + string.Join(" | ", wBig.ToArray()));
            }
            finally { TreeSrumRecovery.MaxDatabaseBytesForTest = null; }

            // 3. Oversize total copies (> MaxTotalCopyBytes) skips recovery and removes private dir.
            string outTot = Path.Combine(root, "tot_out");
            Directory.CreateDirectory(outTot);
            File.WriteAllBytes(dbBig, new byte[1024]);
            File.WriteAllBytes(Path.Combine(sruBig, "SRU.log"), new byte[1025]);
            calls = 0;
            TreeSrumRecovery.MaxTotalCopyBytesForTest = 2048L;
            try
            {
                var wTot = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(evBig, outTot, wTot, new WindowsTree { SrumPath = dbBig });
                if (calls != 0 || wTot.Count != 1 || !wTot[0].Contains("exceed 2 GiB total limit") ||
                    Directory.GetDirectories(outTot).Length != 0)
                    return LogFailCheck(log, "TreeSrum_OversizeTotal", "calls=" + calls + ", warn=" + string.Join(" | ", wTot.ToArray()));
            }
            finally { TreeSrumRecovery.MaxTotalCopyBytesForTest = null; }

            return true;
        }

        private static bool VerifySrumReparseAndNonRegularRefused(string root, StringBuilder log)
        {
            string evDir = Path.Combine(root, "dirlog_ev");
            string sruDir = Path.Combine(evDir, "C", "Windows", "System32", "sru");
            string outDir = Path.Combine(root, "dirlog_out");
            Directory.CreateDirectory(sruDir);
            Directory.CreateDirectory(outDir);
            string dbPath = Path.Combine(sruDir, "SRUDB.dat");
            File.WriteAllBytes(dbPath, new byte[32]);
            File.WriteAllBytes(Path.Combine(sruDir, "SRU00001.log"), new byte[32]);
            Directory.CreateDirectory(Path.Combine(sruDir, "SRU.log"));

            int calls = 0;
            TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbPath);
            TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
            {
                calls++;
                return new EsentutlRunResult { ExitCode = 0 };
            };

            var wDir = new List<string>();
            RawArtifactCsvDeriver.DeriveInto(evDir, outDir, wDir, new WindowsTree { SrumPath = dbPath });
            if (calls != 0 || wDir.Count != 1 || !wDir[0].Contains("unsafe or unreadable SRU file") ||
                Directory.GetDirectories(outDir).Length != 0)
                return LogFailCheck(log, "TreeSrum_NonRegularDirLog", "calls=" + calls + ", warn=" + string.Join(" | ", wDir.ToArray()));

            string evRep = Path.Combine(root, "rep_ev");
            string sruRep = Path.Combine(evRep, "C", "Windows", "System32", "sru");
            string outRep = Path.Combine(root, "rep_out");
            string targetDir = Path.Combine(root, "rep_target");
            Directory.CreateDirectory(sruRep);
            Directory.CreateDirectory(outRep);
            Directory.CreateDirectory(targetDir);
            string dbRep = Path.Combine(sruRep, "SRUDB.dat");
            File.WriteAllBytes(dbRep, new byte[32]);
            File.WriteAllBytes(Path.Combine(sruRep, "SRU00001.log"), new byte[32]);
            string realTarget = Path.Combine(targetDir, "REAL.log");
            File.WriteAllBytes(realTarget, new byte[32]);

            string repLink = Path.Combine(sruRep, "SRU.log");
            bool linkCreated = TryRunMklink("\"" + repLink + "\" \"" + realTarget + "\"");
            bool isJunction = false;
            if (!linkCreated)
            {
                linkCreated = TryRunMklink("/J \"" + repLink + "\" \"" + targetDir + "\"");
                isJunction = linkCreated;
            }
            try
            {
                if (linkCreated)
                {
                    calls = 0;
                    TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbRep);
                    var wRep = new List<string>();
                    RawArtifactCsvDeriver.DeriveInto(evRep, outRep, wRep, new WindowsTree { SrumPath = dbRep });
                    if (calls != 0 || wRep.Count != 1 || !wRep[0].Contains("unsafe or unreadable SRU file") ||
                        Directory.GetDirectories(outRep).Length != 0)
                        return LogFailCheck(log, "TreeSrum_ReparseLogRefused",
                            "junction=" + isJunction + ", calls=" + calls + ", warn=" + string.Join(" | ", wRep.ToArray()));
                }
            }
            finally
            {
                if (isJunction && Directory.Exists(repLink))
                {
                    try { Directory.Delete(repLink, false); } catch { }
                }
                else if (File.Exists(repLink))
                {
                    try { File.Delete(repLink); } catch { }
                }
            }

            return true;
        }

        private static bool VerifySrumBaseNameChecks(string root, StringBuilder log)
        {
            int calls = 0;
            TreeSrumRecovery.RunEsentutlForTest = delegate(string exe, string args, string wd, int timeout)
            {
                calls++;
                return new EsentutlRunResult { ExitCode = 0 };
            };

            // (a) Different 3-char base name EDB.chk + EDB.log.
            string evEdb = Path.Combine(root, "bn_edb");
            string sruEdb = Path.Combine(evEdb, "C", "Windows", "System32", "sru");
            Directory.CreateDirectory(sruEdb);
            string dbEdb = Path.Combine(sruEdb, "SRUDB.dat");
            File.WriteAllBytes(dbEdb, new byte[32]);
            File.WriteAllBytes(Path.Combine(sruEdb, "EDB.chk"), new byte[16]);
            File.WriteAllBytes(Path.Combine(sruEdb, "EDB.log"), new byte[16]);
            TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbEdb);
            var wEdb = new List<string>();
            RawArtifactCsvDeriver.DeriveInto(evEdb, Path.Combine(root, "bn_edb_out"), wEdb, new WindowsTree { SrumPath = dbEdb });
            if (calls != 0 || wEdb.Count != 1 || !wEdb[0].Contains("base name SRU"))
                return LogFailCheck(log, "TreeSrum_BaseNameEdb", "calls=" + calls + ", warn=" + string.Join(" | ", wEdb.ToArray()));

            // (b) 4-char base name SRU1.chk + SRU100001.log.
            string ev4 = Path.Combine(root, "bn_4char");
            string sru4 = Path.Combine(ev4, "C", "Windows", "System32", "sru");
            Directory.CreateDirectory(sru4);
            string db4 = Path.Combine(sru4, "SRUDB.dat");
            File.WriteAllBytes(db4, new byte[32]);
            File.WriteAllBytes(Path.Combine(sru4, "SRU1.chk"), new byte[16]);
            File.WriteAllBytes(Path.Combine(sru4, "SRU100001.log"), new byte[16]);
            TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(db4);
            var w4 = new List<string>();
            RawArtifactCsvDeriver.DeriveInto(ev4, Path.Combine(root, "bn_4char_out"), w4, new WindowsTree { SrumPath = db4 });
            if (calls != 0 || w4.Count != 1 || !w4[0].Contains("base name SRU"))
                return LogFailCheck(log, "TreeSrum_BaseName4Char", "calls=" + calls + ", warn=" + string.Join(" | ", w4.ToArray()));

            // (c) Conflicting EDB.chk beside SRU.log without SRU.chk.
            string evMix = Path.Combine(root, "bn_mix");
            string sruMix = Path.Combine(evMix, "C", "Windows", "System32", "sru");
            Directory.CreateDirectory(sruMix);
            string dbMix = Path.Combine(sruMix, "SRUDB.dat");
            File.WriteAllBytes(dbMix, new byte[32]);
            File.WriteAllBytes(Path.Combine(sruMix, "EDB.chk"), new byte[16]);
            File.WriteAllBytes(Path.Combine(sruMix, "SRU.log"), new byte[16]);
            TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbMix);
            var wMix = new List<string>();
            RawArtifactCsvDeriver.DeriveInto(evMix, Path.Combine(root, "bn_mix_out"), wMix, new WindowsTree { SrumPath = dbMix });
            if (calls != 0 || wMix.Count != 1 || !wMix[0].Contains("base name SRU"))
                return LogFailCheck(log, "TreeSrum_BaseNameConflictChk", "calls=" + calls + ", warn=" + string.Join(" | ", wMix.ToArray()));

            // (d) SRUDB.dat alone (no logs beside it) -> keeps existing -550 warning silently.
            string evAlone = Path.Combine(root, "bn_alone");
            string sruAlone = Path.Combine(evAlone, "C", "Windows", "System32", "sru");
            Directory.CreateDirectory(sruAlone);
            string dbAlone = Path.Combine(sruAlone, "SRUDB.dat");
            File.WriteAllBytes(dbAlone, new byte[32]);
            TreeSrumRecovery.ExportSrumForTest = MakeDirtyThenRecoveredExporter(dbAlone);
            var wAlone = new List<string>();
            RawArtifactCsvDeriver.DeriveInto(evAlone, Path.Combine(root, "bn_alone_out"), wAlone, new WindowsTree { SrumPath = dbAlone });
            if (calls != 0 || wAlone.Count != 1 || !wAlone[0].Contains("JET_err -550") || wAlone[0].Contains("esentutl"))
                return LogFailCheck(log, "TreeSrum_NoLogsAlone", "calls=" + calls + ", warn=" + string.Join(" | ", wAlone.ToArray()));

            return true;
        }

        private static Func<string, SrumExportResult> MakeDirtyThenRecoveredExporter(string originalDbPath)
        {
            string fullOrig = Path.GetFullPath(originalDbPath);
            return delegate(string path)
            {
                if (string.Equals(Path.GetFullPath(path), fullOrig, StringComparison.OrdinalIgnoreCase))
                    return MakeDirtyExport();
                return MakeSyntheticSrumExport();
            };
        }

        private static SrumExportResult MakeDirtyExport()
        {
            var r = new SrumExportResult
            {
                FallbackUsed = true,
                EseErrorCode = EseException.JET_errDatabaseDirtyShutdown
            };
            r.ParserNotes.Add("SRUM ESE export exception: ESE JetAttachDatabase failed: JET_err -550 (database is dirty; consistent transaction-log recovery on a private copy is required; evidence was not repaired)");
            return r;
        }

        private static SrumExportResult MakeSyntheticSrumExport()
        {
            var r = new SrumExportResult();
            r.NetworkRows.Add(new SrumNetworkRecord
            {
                Timestamp = "2026-12-20T01:02:03.0000000Z",
                AppId = @"C:\Tools\app.exe",
                Path = @"C:\Tools\app.exe",
                User = "S-1-5-21-1000",
                RemoteIP = "",
                InterfaceName = "1",
                BytesSent = "100",
                BytesReceived = "200",
                ParserNote = "SRUM network row parsed from ESE; column set varies by Windows build."
            });
            r.AppRows.Add(new SrumAppRecord
            {
                Timestamp = "2026-12-20T01:02:03.0000000Z",
                AppId = @"C:\Tools\app.exe",
                Path = @"C:\Tools\app.exe",
                User = "S-1-5-21-1000",
                ForegroundCycleTime = "10",
                BackgroundCycleTime = "20",
                ParserNote = "SRUM app row parsed from ESE; column set and counters vary across versions."
            });
            return r;
        }
    }
}
#endif
