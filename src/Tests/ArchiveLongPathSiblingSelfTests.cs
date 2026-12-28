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
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static ArchiveExtractionResult ExtractForLongPathTest(string archive, string destination)
        {
            var result = ArchiveIntake.ExtractSafely(archive, destination);
            // Keep archive assertions independent of the host's TEMP ACL. Remove only one exact match.
            System.Security.Principal.SecurityIdentifier user;
            var allowed = TreeSrumRecovery.GetExpectedPrivateDirectorySids(out user);
            string warning = PrivateDirectory.ParentWarning(Path.GetDirectoryName(Path.GetFullPath(destination)), allowed);
            if (warning.Length != 0) result.Warnings.Remove(warning);
            return result;
        }

        private static string CreateShortLongPathTempDir()
        {
            string dir = Path.Combine(Path.GetTempPath(), "lp" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(dir);
            return dir;
        }

        private static string BuildPaddedDestination(string root, string namePrefix, int targetLength)
        {
            string dest = Path.Combine(root, namePrefix);
            if (dest.Length < targetLength)
                dest += new string('d', targetLength - dest.Length);
            return dest;
        }

        // CompanionBase matches Windows registry hive/log groups and SRUM sets with case-insensitive
        // folder/canonical keys. When UsrClass.dat + .LOG1 + .LOG2 are all too long, they share one
        // companion folder while another hive and a non-companion file in the same folder keep separate keys.
        private static bool ArchiveLongPath_CompanionGroupAllRelocatedShareOneFolder(StringBuilder log)
        {
            const string cfg = "C/Windows/System32/config";
            const string cfgUp = "C/WINDOWS/SYSTEM32/CONFIG";
            const string sru = "C/Windows/System32/sru";
            const string sruUp = "C/WINDOWS/SYSTEM32/SRU";
            string[][] expectedBases =
            {
                new[] { cfg + "/SYSTEM", cfgUp + "/SYSTEM" },
                new[] { cfg + "/system.log1", cfgUp + "/SYSTEM" },
                new[] { cfg + "/SOFTWARE.LOG2", cfgUp + "/SOFTWARE" },
                new[] { cfg + "/SAM.log", cfgUp + "/SAM" },
                new[] { cfg + "/SECURITY.LOG1", cfgUp + "/SECURITY" },
                new[] { cfg + "/DEFAULT.LOG2", cfgUp + "/DEFAULT" },
                new[] { cfg + "/RegBack/SYSTEM.LOG1", cfgUp + "/REGBACK/SYSTEM" },
                new[] { "C/Users/alice/NTUSER.DAT.LOG1", "C/USERS/ALICE/NTUSER.DAT" },
                new[] { "C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat.LOG2", "C/USERS/ALICE/APPDATA/LOCAL/MICROSOFT/WINDOWS/UsrClass.dat" },
                new[] { "C/Windows/AppCompat/Programs/Amcache.hve.LOG1", "C/WINDOWS/APPCOMPAT/PROGRAMS/Amcache.hve" },
                new[] { "NTUSER.DAT.LOG1", "NTUSER.DAT" },
                new[] { "./" + cfg + "/SYSTEM.LOG1", cfgUp + "/SYSTEM" },
                new[] { sru + "/SRUDB.dat", sruUp + "/SRUDB.dat" },
                new[] { sru + "/srudb.dat", sruUp + "/SRUDB.dat" },
                new[] { sru + "/SRU.chk", sruUp + "/SRUDB.dat" },
                new[] { sru + "/SRU.log", sruUp + "/SRUDB.dat" },
                new[] { sru + "/SRU00001.log", sruUp + "/SRUDB.dat" },
                new[] { sru + "/SRU0000A1B2.log", sruUp + "/SRUDB.dat" },
                new[] { sru + "/SRUtmp.log", sruUp + "/SRUDB.dat" },
                new[] { sru + "/SRUres.jrs", sruUp + "/SRUDB.dat" },
                new[] { sru + "/SRUres1.jrs", sruUp + "/SRUDB.dat" },
                new[] { sru + "/SRUres00001.jrs", sruUp + "/SRUDB.dat" },
                new[] { sru + "/SRUres00000001.jrs", sruUp + "/SRUDB.dat" },
                new[] { sru + "/SRUDB.jfm", sruUp + "/SRUDB.dat" }
            };
            foreach (string[] pair in expectedBases)
            {
                string actual = ArchiveIntake.CompanionBase(pair[0]);
                if (!string.Equals(actual, pair[1], StringComparison.Ordinal))
                    return LogFailCheck(log, "CompanionBase_Positive", pair[0] + " -> " + (actual ?? "<null>") + " (expected " + pair[1] + ")");
            }

            string[] nonCompanions =
            {
                "", cfg + "/notes.txt", cfg + "/SYSTEM.LOG3", cfg + "/SYSTEM.LOG.LOG1", cfg + "/SYSTEM/",
                "SYSTEM.LOG1", "backup/DEFAULT.LOG1", "backup/SRUDB.dat",
                sru + "/SRU1234.log", sru + "/SRUres12.jrs", sru + "/SRU00001.jrs",
                "[root]/etc/passwd", "[root]/opt/x/default", "uac/[root]/var/log/journal/aaaa/system.journal", "../SYSTEM"
            };
            foreach (string path in nonCompanions)
            {
                string actual = ArchiveIntake.CompanionBase(path);
                if (actual != null)
                    return LogFailCheck(log, "CompanionBase_Negative", path + " -> " + actual);
            }

            string root = CreateShortLongPathTempDir();
            try
            {
                string dest = BuildPaddedDestination(root, "out", 100);
                string folder = "case/" + new string('a', 35) + "/" + new string('b', 35) + "/C/Users/alice/AppData/Local/Microsoft/Windows";
                string zip = Path.Combine(root, "all_long.zip");
                using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, folder + "/UsrClass.dat", Encoding.UTF8.GetBytes("hive-bytes"));
                    WriteTaskZipEntry(archive, folder + "/UsrClass.dat.LOG1", Encoding.UTF8.GetBytes("log1-bytes"));
                    WriteTaskZipEntry(archive, folder + "/UsrClass.dat.LOG2", Encoding.UTF8.GetBytes("log2-bytes"));
                    WriteTaskZipEntry(archive, folder + "/NTUSER.DAT", Encoding.UTF8.GetBytes("ntuser-bytes"));
                    WriteTaskZipEntry(archive, folder + "/notes.txt", Encoding.UTF8.GetBytes("notes-bytes"));
                }

                ArchiveExtractionResult result = ExtractForLongPathTest(zip, dest);
                if (result.Warnings.Count != 0 || result.ExtractedFiles != 5)
                    return LogFailCheck(log, "AllCompanions_Result", "files=" + result.ExtractedFiles + ", warnings=" + result.Warnings.Count);

                string usrKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(folder + "/UsrClass.dat"));
                string ntuserKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(folder + "/NTUSER.DAT"));
                string notesKey = ArchiveIntake.RelocationKey(folder + "/notes.txt");
                if (usrKey == ntuserKey || usrKey == notesKey || ntuserKey == notesKey)
                    return LogFailCheck(log, "AllCompanions_DistinctKeys", "unexpected key collision");

                string usrDir = Path.Combine(dest, ArchiveIntake.LongPathFolder, usrKey);
                string hiveDisk = Path.Combine(usrDir, "UsrClass.dat");
                string log1Disk = Path.Combine(usrDir, "UsrClass.dat.LOG1");
                string log2Disk = Path.Combine(usrDir, "UsrClass.dat.LOG2");
                string ntuserDisk = Path.Combine(dest, ArchiveIntake.LongPathFolder, ntuserKey, "NTUSER.DAT");
                string notesDisk = Path.Combine(dest, ArchiveIntake.LongPathFolder, notesKey, "notes.txt");

                if (!File.Exists(hiveDisk) || !File.Exists(log1Disk) || !File.Exists(log2Disk) ||
                    !File.Exists(ntuserDisk) || !File.Exists(notesDisk))
                    return LogFailCheck(log, "AllCompanions_DiskLayout", "one or more relocated files missing from expected folder");
                if (File.ReadAllText(hiveDisk) != "hive-bytes" || File.ReadAllText(log1Disk) != "log1-bytes" ||
                    File.ReadAllText(log2Disk) != "log2-bytes" || File.ReadAllText(ntuserDisk) != "ntuser-bytes" ||
                    File.ReadAllText(notesDisk) != "notes-bytes")
                    return LogFailCheck(log, "AllCompanions_Content", "extracted file contents mismatch");

                Dictionary<string, string> mapped = ArchiveIntake.ReadRelocatedPaths(dest);
                string vHive, vLog1, vLog2, vNtuser, vNotes;
                bool mapOk = mapped.Count == 5 &&
                    mapped.TryGetValue(ArchiveIntake.LongPathFolder + "/" + usrKey + "/UsrClass.dat", out vHive) && vHive == folder + "/UsrClass.dat" &&
                    mapped.TryGetValue(ArchiveIntake.LongPathFolder + "/" + usrKey + "/UsrClass.dat.LOG1", out vLog1) && vLog1 == folder + "/UsrClass.dat.LOG1" &&
                    mapped.TryGetValue(ArchiveIntake.LongPathFolder + "/" + usrKey + "/UsrClass.dat.LOG2", out vLog2) && vLog2 == folder + "/UsrClass.dat.LOG2" &&
                    mapped.TryGetValue(ArchiveIntake.LongPathFolder + "/" + ntuserKey + "/NTUSER.DAT", out vNtuser) && vNtuser == folder + "/NTUSER.DAT" &&
                    mapped.TryGetValue(ArchiveIntake.LongPathFolder + "/" + notesKey + "/notes.txt", out vNotes) && vNotes == folder + "/notes.txt";
                if (!mapOk)
                    return LogFailCheck(log, "AllCompanions_IndexMap", "count=" + mapped.Count);

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        // Regroup moves only companion members (hives + logs, SRUM sets): non-companion siblings (notes.txt,
        // UAC [root]/etc/passwd and group), other hives in the same folder, subfolders, and links stay in place.
        private static bool ArchiveLongPath_MixedFitAndTooLongRegroupsCompanionsAndKeepsOthers(StringBuilder log)
        {
            string root = CreateShortLongPathTempDir();
            try
            {
                // 1. Hive fits (257 <= 259), LOG1 too long (262 > 259); notes.txt, SOFTWARE, and s/a stay put.
                string dest = Path.Combine(root, "hive");
                int stagingLen = dest.Length + ArchiveIntake.StagingSuffixLength;
                const string tail = "C/Users/alice/AppData/Local/Microsoft/Windows";
                int padNeeded = 244 - stagingLen - 1 - 1 - tail.Length;
                if (padNeeded < 1)
                    return LogFailCheck(log, "MixedHive_TempTooLong", "stagingLen=" + stagingLen.ToString(CultureInfo.InvariantCulture));
                string folder = PathOfLength(padNeeded) + "/" + tail;

                string zip = Path.Combine(root, "mixed_hive.zip");
                using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, folder + "/UsrClass.dat", Encoding.UTF8.GetBytes("fit-hive"));
                    WriteTaskZipEntry(archive, folder + "/UsrClass.dat.LOG1", Encoding.UTF8.GetBytes("long-log1"));
                    WriteTaskZipEntry(archive, folder + "/notes.txt", Encoding.UTF8.GetBytes("normal-notes"));
                    WriteTaskZipEntry(archive, folder + "/SOFTWARE", Encoding.UTF8.GetBytes("other-hive"));
                    WriteTaskZipEntry(archive, folder + "/s/a", Encoding.UTF8.GetBytes("sub-file"));
                }

                ArchiveExtractionResult result = ExtractForLongPathTest(zip, dest);
                if (result.Warnings.Count != 0 || result.RegroupFailedMoves != 0)
                    return LogFailCheck(log, "MixedHive_Warnings", "warnings=" + string.Join(" | ", result.Warnings.ToArray()));

                string expectedKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(folder + "/UsrClass.dat"));
                string relocatedDir = Path.Combine(dest, ArchiveIntake.LongPathFolder, expectedKey);
                string normalDir = Path.Combine(dest, folder.Replace('/', Path.DirectorySeparatorChar));
                string movedHive = Path.Combine(relocatedDir, "UsrClass.dat");
                string movedLog1 = Path.Combine(relocatedDir, "UsrClass.dat.LOG1");

                if (File.Exists(Path.Combine(normalDir, "UsrClass.dat")))
                    return LogFailCheck(log, "MixedHive_NormalLeftBehind", "UsrClass.dat remained at normal path");
                if (!File.Exists(movedHive) || !File.Exists(movedLog1))
                    return LogFailCheck(log, "MixedHive_NotRegrouped", "both companion files not in " + relocatedDir);
                if (!File.Exists(Path.Combine(normalDir, "notes.txt")) || File.ReadAllText(Path.Combine(normalDir, "notes.txt")) != "normal-notes" ||
                    !File.Exists(Path.Combine(normalDir, "SOFTWARE")) || File.ReadAllText(Path.Combine(normalDir, "SOFTWARE")) != "other-hive" ||
                    !File.Exists(Path.Combine(normalDir, "s", "a")) || File.ReadAllText(Path.Combine(normalDir, "s", "a")) != "sub-file")
                    return LogFailCheck(log, "MixedHive_NonCompanionsMoved", "notes.txt, SOFTWARE, or s/a did not stay at normal path");
                if (File.ReadAllText(movedHive) != "fit-hive" || File.ReadAllText(movedLog1) != "long-log1")
                    return LogFailCheck(log, "MixedHive_Content", "regrouped contents mismatch");

                Dictionary<string, string> mapped = ArchiveIntake.ReadRelocatedPaths(dest);
                string vHive, vLog1;
                if (mapped.Count != 2 ||
                    !mapped.TryGetValue(ArchiveIntake.LongPathFolder + "/" + expectedKey + "/UsrClass.dat", out vHive) || vHive != folder + "/UsrClass.dat" ||
                    !mapped.TryGetValue(ArchiveIntake.LongPathFolder + "/" + expectedKey + "/UsrClass.dat.LOG1", out vLog1) || vLog1 != folder + "/UsrClass.dat.LOG1")
                    return LogFailCheck(log, "MixedHive_Index", "mapped count=" + mapped.Count);

                // 2. SRUM set at staging folder len 247: SRUDB.dat (257) and SRU.chk (255) fit, SRU00001.log (260)
                //    and SRUres00001.jrs (263) relocate -> regrouped; readme.txt (258) stays in place.
                string sruDest = Path.Combine(root, "sru");
                int sruStagingLen = sruDest.Length + ArchiveIntake.StagingSuffixLength;
                const string sruTail = "C/Windows/System32/sru";
                int sruPad = 247 - sruStagingLen - 1 - 1 - sruTail.Length;
                if (sruPad < 1)
                    return LogFailCheck(log, "MixedSrum_TempTooLong", "sruStagingLen=" + sruStagingLen.ToString(CultureInfo.InvariantCulture));
                string sruFolder = PathOfLength(sruPad) + "/" + sruTail;

                string sruZip = Path.Combine(root, "mixed_srum.zip");
                using (var archive = ZipFile.Open(sruZip, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, sruFolder + "/SRUDB.dat", Encoding.UTF8.GetBytes("sru-db"));
                    WriteTaskZipEntry(archive, sruFolder + "/SRU.chk", Encoding.UTF8.GetBytes("sru-chk"));
                    WriteTaskZipEntry(archive, sruFolder + "/SRU00001.log", Encoding.UTF8.GetBytes("sru-log1"));
                    WriteTaskZipEntry(archive, sruFolder + "/SRUres00001.jrs", Encoding.UTF8.GetBytes("sru-res1"));
                    WriteTaskZipEntry(archive, sruFolder + "/readme.txt", Encoding.UTF8.GetBytes("sru-readme"));
                }

                ArchiveExtractionResult sruRes = ExtractForLongPathTest(sruZip, sruDest);
                if (sruRes.Warnings.Count != 0 || sruRes.RegroupFailedMoves != 0)
                    return LogFailCheck(log, "MixedSrum_Warnings", "warnings=" + string.Join(" | ", sruRes.Warnings.ToArray()));

                string sruKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(sruFolder + "/SRUDB.dat"));
                string sruRelocDir = Path.Combine(sruDest, ArchiveIntake.LongPathFolder, sruKey);
                string sruNormalDir = Path.Combine(sruDest, sruFolder.Replace('/', Path.DirectorySeparatorChar));
                if (File.Exists(Path.Combine(sruNormalDir, "SRUDB.dat")) || File.Exists(Path.Combine(sruNormalDir, "SRU.chk")))
                    return LogFailCheck(log, "MixedSrum_NormalLeftBehind", "SRUDB.dat or SRU.chk remained at normal path");
                if (!File.Exists(Path.Combine(sruRelocDir, "SRUDB.dat")) || !File.Exists(Path.Combine(sruRelocDir, "SRU.chk")) ||
                    !File.Exists(Path.Combine(sruRelocDir, "SRU00001.log")) || !File.Exists(Path.Combine(sruRelocDir, "SRUres00001.jrs")))
                    return LogFailCheck(log, "MixedSrum_NotRegrouped", "SRUM set not all in " + sruRelocDir);
                if (!File.Exists(Path.Combine(sruNormalDir, "readme.txt")) ||
                    File.ReadAllText(Path.Combine(sruNormalDir, "readme.txt")) != "sru-readme")
                    return LogFailCheck(log, "MixedSrum_ReadmeMoved", "non-companion readme.txt moved");

                Dictionary<string, string> sruMap = ArchiveIntake.ReadRelocatedPaths(sruDest);
                string vSruDb, vSruChk, vSruLog, vSruJrs;
                bool sruMapOk = sruMap.Count == 4 &&
                    sruMap.TryGetValue(ArchiveIntake.LongPathFolder + "/" + sruKey + "/SRUDB.dat", out vSruDb) && vSruDb == sruFolder + "/SRUDB.dat" &&
                    sruMap.TryGetValue(ArchiveIntake.LongPathFolder + "/" + sruKey + "/SRU.chk", out vSruChk) && vSruChk == sruFolder + "/SRU.chk" &&
                    sruMap.TryGetValue(ArchiveIntake.LongPathFolder + "/" + sruKey + "/SRU00001.log", out vSruLog) && vSruLog == sruFolder + "/SRU00001.log" &&
                    sruMap.TryGetValue(ArchiveIntake.LongPathFolder + "/" + sruKey + "/SRUres00001.jrs", out vSruJrs) && vSruJrs == sruFolder + "/SRUres00001.jrs";
                if (!sruMapOk)
                    return LogFailCheck(log, "MixedSrum_Index", "count=" + sruMap.Count);

                // 3. UAC-style folder ([root]/etc with passwd, group, and one long name): passwd and group stay in place.
                string uacDest = Path.Combine(root, "uac");
                int uacStagingLen = uacDest.Length + ArchiveIntake.StagingSuffixLength;
                const string etcTail = "[root]/etc";
                int uacPad = 244 - uacStagingLen - 1 - 1 - etcTail.Length;
                if (uacPad < 1)
                    return LogFailCheck(log, "UacEtc_TempTooLong", "uacStagingLen=" + uacStagingLen.ToString(CultureInfo.InvariantCulture));
                string etcFolder = PathOfLength(uacPad) + "/" + etcTail;
                const string longEtcName = "very_long_config_file_name.conf";

                string uacZip = Path.Combine(root, "uac_etc.zip");
                using (var archive = ZipFile.Open(uacZip, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, etcFolder + "/passwd", Encoding.UTF8.GetBytes("root:x:0:0:root:/root:/bin/bash\n"));
                    WriteTaskZipEntry(archive, etcFolder + "/group", Encoding.UTF8.GetBytes("root:x:0:\n"));
                    WriteTaskZipEntry(archive, etcFolder + "/" + longEtcName, Encoding.UTF8.GetBytes("long-conf"));
                }

                ArchiveExtractionResult uacRes = ExtractForLongPathTest(uacZip, uacDest);
                string etcNormalDir = Path.Combine(uacDest, etcFolder.Replace('/', Path.DirectorySeparatorChar));
                string longConfKey = ArchiveIntake.RelocationKey(etcFolder + "/" + longEtcName);
                string longConfDisk = Path.Combine(uacDest, ArchiveIntake.LongPathFolder, longConfKey, longEtcName);
                Dictionary<string, string> uacMap = ArchiveIntake.ReadRelocatedPaths(uacDest);
                if (uacRes.Warnings.Count != 0 || !File.Exists(Path.Combine(etcNormalDir, "passwd")) ||
                    !File.Exists(Path.Combine(etcNormalDir, "group")) || !File.Exists(longConfDisk) || uacMap.Count != 1)
                    return LogFailCheck(log, "UacEtc_KeptInPlace", "passwd/group moved or long file not isolated");

                // 4. TAR check: companion-named symlinks are never moved, and link-only __longpath__ entries do not regroup.
                string tarDest = Path.Combine(root, "tar");
                int tarStagingLen = tarDest.Length + ArchiveIntake.StagingSuffixLength;
                int tarPad = 242 - tarStagingLen - 1 - 1 - tail.Length;
                if (tarPad < 1)
                    return LogFailCheck(log, "MixedTar_TempTooLong", "tarStagingLen=" + tarStagingLen.ToString(CultureInfo.InvariantCulture));
                string tarFolder1 = PathOfLength(tarPad) + "/" + tail;
                string tarFolder2 = PathOfLength(tarPad) + "/D/Users/bob01/AppData/Local/Microsoft/Windows";
                string tar = Path.Combine(root, "links.tar.gz");
                using (var stream = File.Create(tar))
                using (var gzip = new GZipStream(stream, CompressionMode.Compress))
                {
                    WriteTarFile(gzip, tarFolder1 + "/UsrClass.dat", Encoding.UTF8.GetBytes("tar-hive"));
                    WriteTarFile(gzip, tarFolder1 + "/UsrClass.dat.LOG1", Encoding.UTF8.GetBytes("tar-log1"));
                    WriteTarEntry(gzip, "PaxHeader", BuildPaxRecord("path", tarFolder1 + "/UsrClass.dat.LOG"), 'x');
                    WriteTarEntry(gzip, "link", new byte[0], '2');

                    WriteTarFile(gzip, tarFolder2 + "/UsrClass.dat", Encoding.UTF8.GetBytes("stay-normal"));
                    WriteTarEntry(gzip, "PaxHeader", BuildPaxRecord("path", tarFolder2 + "/UsrClass.dat.LOG1"), 'x');
                    WriteTarEntry(gzip, "link", new byte[0], '2');
                    gzip.Write(new byte[1024], 0, 1024);
                }

                ArchiveExtractionResult tarRes = ExtractForLongPathTest(tar, tarDest);
                string f1Key = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(tarFolder1 + "/UsrClass.dat"));
                ArchiveEntryRecord logLink = tarRes.Entries.FirstOrDefault(e => e.OriginalPath == tarFolder1 + "/UsrClass.dat.LOG");
                string stayNormal = Path.Combine(tarDest, tarFolder2.Replace('/', Path.DirectorySeparatorChar), "UsrClass.dat");
                if (tarRes.Warnings.Count != 0 ||
                    !File.Exists(Path.Combine(tarDest, ArchiveIntake.LongPathFolder, f1Key, "UsrClass.dat")) ||
                    logLink == null || logLink.Status != "link-indexed" ||
                    logLink.ExtractedPath.StartsWith(ArchiveIntake.LongPathFolder + "/", StringComparison.Ordinal) ||
                    !File.Exists(stayNormal))
                    return LogFailCheck(log, "MixedTar_Links", "link skipping or link-only trigger check failed");

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        // Synthetic dirty UsrClass.dat with an HvLE transaction log loaded through a Windows tree ZIP at a
        // long destination: hive and log stay in the same __longpath__ folder and replay applies the log.
        private static bool ArchiveLongPath_DirtyUsrClassHiveInTreeZipReplaysLogs(StringBuilder log)
        {
            string root = CreateShortLongPathTempDir();
            CaseData folderCase = null;
            CaseData zipCase = null;
            try
            {
                byte[] dirtyHive = BuildUsrClassBagState(11u, 10u, @"C:\", "BaseDir", null);
                byte[] cleanAfter = BuildUsrClassBagState(11u, 11u, @"C:\", "BaseDir", "ReplayedDir");
                byte[] log1Bytes = SyntheticRegfLogBuilder.BuildNewFormatLog(
                    10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, dirtyHive, cleanAfter));

                // Sub-case A: long destination where UsrClass.dat fits (257) and UsrClass.dat.LOG1 does not (262).
                string dest = Path.Combine(root, "out");
                int stagingLen = dest.Length + ArchiveIntake.StagingSuffixLength;
                const string hiveRel = "C/Users/alice/AppData/Local/Microsoft/Windows";
                int padNeeded = 244 - stagingLen - 1 - 1 - hiveRel.Length;
                if (padNeeded < 1)
                    return LogFailCheck(log, "DirtyHiveZip_TempTooLong", "stagingLen=" + stagingLen.ToString(CultureInfo.InvariantCulture));
                string prefix = PathOfLength(padNeeded);
                string zipA = Path.Combine(root, "tree_mixed.zip");
                using (var archive = ZipFile.Open(zipA, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, prefix + "/C/Windows/Prefetch/A.EXE-1.pf", new byte[] { 1, 2, 3, 4 });
                    WriteTaskZipEntry(archive, prefix + "/" + hiveRel + "/UsrClass.dat", dirtyHive);
                    WriteTaskZipEntry(archive, prefix + "/" + hiveRel + "/UsrClass.dat.LOG1", log1Bytes);
                }

                ArchiveExtractionResult extractA = ExtractForLongPathTest(zipA, dest);
                if (extractA.Warnings.Count != 0)
                    return LogFailCheck(log, "DirtyHiveZip_ExtractA", string.Join(" | ", extractA.Warnings.ToArray()));

                folderCase = CaseManager.LoadCaseFromFolder(dest);
                if (folderCase == null || folderCase.WindowsTree == null || folderCase.WindowsTree.UserClassHives.Count != 1)
                    return LogFailCheck(log, "DirtyHiveZip_TreeA", "UserClassHives not discovered after regroup");
                if (folderCase.WindowsTree.UserClassHives[0].FilePath.IndexOf(ArchiveIntake.LongPathFolder, StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "DirtyHiveZip_RelocatedPathA", "expected relocated hive path, got " + folderCase.WindowsTree.UserClassHives[0].FilePath);

                List<Fact> bagsA = FactStore.BuildFromCase(folderCase).Facts.Where(f => f.Source == "ShellBags").ToList();
                bool okA = bagsA.Any(f => TaskEntity(f, "Path") == @"C:\BaseDir") &&
                    bagsA.Any(f => TaskEntity(f, "Path") == @"C:\ReplayedDir") &&
                    folderCase.LoadWarnings.Any(w => w.StartsWith("Transaction logs were applied in memory to 1 registry hive(s):", StringComparison.Ordinal)) &&
                    !folderCase.LoadWarnings.Any(w => w.IndexOf("no logs", StringComparison.OrdinalIgnoreCase) >= 0);
                if (!okA)
                    return LogFailCheck(log, "DirtyHiveZip_ReplayA", "bags=" + bagsA.Count + ", warnings=" + string.Join(" | ", folderCase.LoadWarnings.ToArray()));

                // Sub-case B: end-to-end CaseManager.LoadCase(zip) with wrapper folder and deep path forcing relocation.
                string deepPrefix = "kape_case1/" + PathOfLength(170);
                string zipB = Path.Combine(root, "tree_deep.zip");
                using (var archive = ZipFile.Open(zipB, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, "kape_case1/notes.txt", Encoding.UTF8.GetBytes("wrapper"));
                    WriteTaskZipEntry(archive, deepPrefix + "/C/Windows/Prefetch/A.EXE-1.pf", new byte[] { 1, 2, 3, 4 });
                    WriteTaskZipEntry(archive, deepPrefix + "/" + hiveRel + "/UsrClass.dat", dirtyHive);
                    WriteTaskZipEntry(archive, deepPrefix + "/" + hiveRel + "/UsrClass.dat.LOG1", log1Bytes);
                }

                zipCase = CaseManager.LoadCase(zipB);
                if (zipCase == null || zipCase.WindowsTree == null || zipCase.WindowsTree.UserClassHives.Count != 1)
                    return LogFailCheck(log, "DirtyHiveZip_TreeB", "UserClassHives not discovered via LoadCase");
                if (zipCase.WindowsTree.UserClassHives[0].FilePath.IndexOf(ArchiveIntake.LongPathFolder, StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "DirtyHiveZip_RelocatedPathB", "expected relocated hive path, got " + zipCase.WindowsTree.UserClassHives[0].FilePath);

                List<Fact> bagsB = FactStore.BuildFromCase(zipCase).Facts.Where(f => f.Source == "ShellBags").ToList();
                bool okB = bagsB.Any(f => TaskEntity(f, "Path") == @"C:\ReplayedDir") &&
                    zipCase.LoadWarnings.Any(w => w.StartsWith("Transaction logs were applied in memory to 1 registry hive(s):", StringComparison.Ordinal)) &&
                    !zipCase.LoadWarnings.Any(w => w.IndexOf("no logs", StringComparison.OrdinalIgnoreCase) >= 0);
                if (!okB)
                    return LogFailCheck(log, "DirtyHiveZip_ReplayB", "bags=" + bagsB.Count + ", warnings=" + string.Join(" | ", zipCase.LoadWarnings.ToArray()));

                return true;
            }
            finally
            {
                if (folderCase != null) CaseManager.RemoveCase(folderCase);
                if (zipCase != null) CaseManager.RemoveCase(zipCase);
                TryDeleteDir(root);
            }
        }

        // ReadRelocatedPaths rejects forged companion rows (name mismatch, cut/~dup-, non-companion under companion key,
        // folder-only key) while accepting exact-name companion rows and legacy per-file rows (decoded first, then raw).
        // WindowsTreeIntake no-index guesses accept per-file and companion keys; JournalFileCatalog keeps per-file only.
        private static bool ArchiveLongPath_ReadRelocatedPathsAndNoIndexGuesses(StringBuilder log)
        {
            string root = CreateShortLongPathTempDir();
            try
            {
                string idxDir = Path.Combine(root, "idx");
                Directory.CreateDirectory(idxDir);

                const string usrFolder = "C/Users/alice/AppData/Local/Microsoft/Windows";
                const string usrBase = usrFolder + "/UsrClass.dat";
                const string usrLog1 = usrFolder + "/UsrClass.dat.LOG1";
                const string sruLog = "C/Windows/System32/sru/SRU00001.log";
                const string evtxOrig = "C/Windows/System32/winevt/Logs/Security.evtx";
                const string legacySidecarOrig = "C/Windows/System32/config/SYSTEM.LOG1";

                string usrKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(usrBase));
                string sruKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase("C/Windows/System32/sru/SRUDB.dat"));

                string validBase = ArchiveIntake.LongPathFolder + "/" + usrKey + "/UsrClass.dat";
                string validLog1 = ArchiveIntake.LongPathFolder + "/" + usrKey + "/UsrClass.dat.LOG1";
                string validSruLog = ArchiveIntake.LongPathFolder + "/" + sruKey + "/SRU00001.log";
                string validLegacyEvtx = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(evtxOrig) + "/Security.evtx";
                string validLegacySidecar = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(legacySidecarOrig) + "/SYSTEM.LOG1";
                string validDecodedEsc = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase("C/enc%x/UsrClass.dat")) + "/UsrClass.dat.LOG1";
                string validRawPre028 = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase("C/raw%0025x/UsrClass.dat")) + "/UsrClass.dat.LOG1";

                string[] forgedPaths =
                {
                    ArchiveIntake.LongPathFolder + "/" + usrKey + "/UsrClass.dat.LOG2",
                    ArchiveIntake.LongPathFolder + "/" + usrKey + "/notes.txt",
                    ArchiveIntake.LongPathFolder + "/" + usrKey + "/UsrClass.dat.LOG",
                    ArchiveIntake.LongPathFolder + "/" + usrKey + "/UsrClass~dup-123456789012.dat",
                    ArchiveIntake.LongPathFolder + "/" + usrKey + "/_rClass.dat.LOG1",
                    ArchiveIntake.LongPathFolder + "/" + usrKey + "/readme.txt",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey("C/Windows/System32/winevt/Logs") + "/Application.evtx",
                    ArchiveIntake.LongPathFolder + "/" + new string('f', 24) + "/SOFTWARE"
                };
                string[] forgedOriginals =
                {
                    usrBase, usrBase, usrLog1, usrBase, usrLog1, usrFolder + "/readme.txt",
                    "C/Windows/System32/winevt/Logs/Application.evtx", "C/Windows/System32/config/SOFTWARE"
                };

                var csv = new StringBuilder();
                csv.AppendLine("OriginalPath,ExtractedPath,EntryType,LinkTarget,SizeBytes,Status");
                csv.AppendLine(usrBase + "," + validBase + ",file,,10,renamed-for-windows");
                csv.AppendLine(usrLog1 + "," + validLog1 + ",file,,10,renamed-for-windows");
                csv.AppendLine(sruLog + "," + validSruLog + ",file,,10,renamed-for-windows");
                csv.AppendLine(evtxOrig + "," + validLegacyEvtx + ",file,,10,renamed-for-windows");
                csv.AppendLine(legacySidecarOrig + "," + validLegacySidecar + ",file,,10,renamed-for-windows");
                csv.AppendLine("C/enc%0025x/UsrClass.dat.LOG1," + validDecodedEsc + ",file,,10,renamed-for-windows");
                csv.AppendLine("C/raw%0025x/UsrClass.dat.LOG1," + validRawPre028 + ",file,,10,renamed-for-windows");
                for (int i = 0; i < forgedPaths.Length; i++)
                    csv.AppendLine(forgedOriginals[i] + "," + forgedPaths[i] + ",file,,10,renamed-for-windows");
                File.WriteAllText(Path.Combine(idxDir, ArtifactNames.UacArchiveEntriesCsv), csv.ToString(), new UTF8Encoding(false));

                Dictionary<string, string> map = ArchiveIntake.ReadRelocatedPaths(idxDir);
                string v1, v2, v3, v4, v5, v6, v7;
                bool idxOk = map.Count == 7 &&
                    map.TryGetValue(validBase, out v1) && v1 == usrBase &&
                    map.TryGetValue(validLog1, out v2) && v2 == usrLog1 &&
                    map.TryGetValue(validSruLog, out v3) && v3 == sruLog &&
                    map.TryGetValue(validLegacyEvtx, out v4) && v4 == evtxOrig &&
                    map.TryGetValue(validLegacySidecar, out v5) && v5 == legacySidecarOrig &&
                    map.TryGetValue(validDecodedEsc, out v6) && v6 == "C/enc%0025x/UsrClass.dat.LOG1" &&
                    map.TryGetValue(validRawPre028, out v7) && v7 == "C/raw%00250025x/UsrClass.dat.LOG1" &&
                    forgedPaths.All(p => !map.ContainsKey(p));
                if (!idxOk)
                    return LogFailCheck(log, "ReadRelocatedPaths_ValidationAndForgery", "count=" + map.Count);

                // WindowsTreeIntake no-index guesses: per-file and companion base keys accepted; folder-only and
                // non-companion under companion key rejected.
                const string topOrig = "long-folder/uploads/auto/C%3A/";
                const string topDisk = "long-folder/uploads/auto/C%00253A/";
                const string logsRel = "Windows/System32/winevt/Logs";
                string sysKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(topOrig + "Windows/System32/config/SYSTEM"));
                string treeSruKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(topOrig + "Windows/System32/sru/SRUDB.dat"));

                var treeWarnings = new List<string>();
                WindowsTree tree = InspectTree(treeWarnings,
                    topDisk + logsRel + "/System.evtx",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(topOrig + logsRel + "/Security.evtx") + "/Security.evtx",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(topOrig + "Windows/Prefetch/CMD.EXE-1.pf") + "/CMD.EXE-1.pf",
                    ArchiveIntake.LongPathFolder + "/" + sysKey + "/SYSTEM",
                    ArchiveIntake.LongPathFolder + "/" + sysKey + "/SYSTEM.LOG1",
                    ArchiveIntake.LongPathFolder + "/" + treeSruKey + "/srudb.dat",
                    ArchiveIntake.LongPathFolder + "/" + treeSruKey + "/SRU00001.log",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(topOrig + logsRel) + "/Application.evtx",
                    ArchiveIntake.LongPathFolder + "/" + sysKey + "/PowerShell.evtx");
                if (tree == null || TreeLabels(tree) != "Security|System" || tree.PrefetchFiles.Count != 1 ||
                    tree.SystemHivePath == null || tree.SrumPath == null || treeWarnings.Count != 1 ||
                    !treeWarnings[0].StartsWith("2 event log or Prefetch file(s)", StringComparison.Ordinal))
                    return LogFailCheck(log, "NoIndex_WindowsTree",
                        "labels=" + (tree != null ? TreeLabels(tree) : "<null>") +
                        ", warnings=" + string.Join(" | ", treeWarnings.ToArray()));

                // JournalFileCatalog no-index guesses accept per-file keys only (folder-only keys rejected).
                string jRoot = Path.Combine(root, "jnoindex");
                string jdRel = "uac/[root]/var/log/journal/" + new string('a', 32);
                string activePath = Path.Combine(jRoot, jdRel.Replace('/', Path.DirectorySeparatorChar), "system.journal");
                string perFileName = "system@bbbb-0000000000000001-0000000000000001.journal";
                string perFileArchive = Path.Combine(jRoot, ArchiveIntake.LongPathFolder, ArchiveIntake.RelocationKey(jdRel + "/" + perFileName), perFileName);
                string folderKeyArchive = Path.Combine(jRoot, ArchiveIntake.LongPathFolder, ArchiveIntake.RelocationKey(jdRel), "system@bbbb-0000000000000002-0000000000000002.journal");
                foreach (string p in new[] { activePath, perFileArchive, folderKeyArchive })
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(p));
                    File.WriteAllBytes(p, new byte[0]);
                }

                var jWarnings = new List<string>();
                List<JournalFileCatalog.JournalFileInfo> selected = JournalFileCatalog.ListSelected(jRoot, jWarnings, true);
                bool jOk = selected.Count == 3 &&
                    selected[0].OriginalPath == jdRel + "/system.journal" &&
                    selected[1].OriginalPath == jdRel + "/" + perFileName &&
                    selected[2].OriginalPath.StartsWith(ArchiveIntake.LongPathFolder + "/", StringComparison.Ordinal) &&
                    jWarnings.Count == 1 && jWarnings[0].IndexOf("original path unknown for 1 ", StringComparison.Ordinal) >= 0;
                if (!jOk)
                    return LogFailCheck(log, "NoIndex_JournalCatalog",
                        "paths=" + string.Join(" | ", selected.Select(s => s.OriginalPath).ToArray()) +
                        ", warnings=" + string.Join(" | ", jWarnings.ToArray()));

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        // Archive entries under __longpath__ (at the root or directly below a lone wrapper folder, any case)
        // are stored under the %005F-prefixed reserved name and can never supply a hive's transaction log.
        private static bool ArchiveLongPath_ReservedLongPathNamespaceBlocked(StringBuilder log)
        {
            string root = CreateShortLongPathTempDir();
            CaseData folderCase = null;
            CaseData zipCase = null;
            try
            {
                byte[] dirtyHive = BuildUsrClassBagState(11u, 10u, @"C:\", "BaseDir", null);
                byte[] cleanAfter = BuildUsrClassBagState(11u, 11u, @"C:\", "BaseDir", "InjectedDir");
                byte[] log1Bytes = SyntheticRegfLogBuilder.BuildNewFormatLog(
                    10u, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, dirtyHive, cleanAfter));

                // Sub-case A: root-level __longpath__/<key>/UsrClass.dat.LOG1 in archive.
                string destA = BuildPaddedDestination(root, "resA", 100);
                string prefixA = PathOfLength(100);
                string hiveOrigA = prefixA + "/C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat";
                string keyA = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(hiveOrigA));
                string zipA = Path.Combine(root, "reserved_root.zip");
                using (var archive = ZipFile.Open(zipA, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, prefixA + "/C/Windows/Prefetch/A.EXE-1.pf", new byte[] { 1, 2, 3, 4 });
                    WriteTaskZipEntry(archive, hiveOrigA, dirtyHive);
                    WriteTaskZipEntry(archive, ArchiveIntake.LongPathFolder + "/" + keyA + "/UsrClass.dat.LOG1", log1Bytes);
                }

                ArchiveExtractionResult resA = ExtractForLongPathTest(zipA, destA);
                if (resA.Warnings.Count != 0 || resA.NameConflicts != 0 ||
                    File.Exists(Path.Combine(destA, ArchiveIntake.LongPathFolder, keyA, "UsrClass.dat.LOG1")) ||
                    !File.Exists(Path.Combine(destA, "%005F" + ArchiveIntake.LongPathFolder, keyA, "UsrClass.dat.LOG1")))
                    return LogFailCheck(log, "ReservedRoot_DiskLayout", "archive __longpath__ entry was not isolated under %005F prefix");

                folderCase = CaseManager.LoadCaseFromFolder(destA);
                if (folderCase == null || folderCase.WindowsTree == null || folderCase.WindowsTree.UserClassHives.Count != 1)
                    return LogFailCheck(log, "ReservedRoot_Tree", "UserClass hive not discovered");
                List<Fact> bagsA = FactStore.BuildFromCase(folderCase).Facts.Where(f => f.Source == "ShellBags").ToList();
                bool okA = bagsA.Any(f => TaskEntity(f, "Path") == @"C:\BaseDir") &&
                    !bagsA.Any(f => TaskEntity(f, "Path") == @"C:\InjectedDir") &&
                    folderCase.LoadWarnings.Any(w => w.IndexOf("no logs", StringComparison.OrdinalIgnoreCase) >= 0) &&
                    !folderCase.LoadWarnings.Any(w => w.StartsWith("Transaction logs were applied", StringComparison.Ordinal));
                if (!okA)
                    return LogFailCheck(log, "ReservedRoot_NoReplay", "bags=" + bagsA.Count + ", warnings=" + string.Join(" | ", folderCase.LoadWarnings.ToArray()));

                // Sub-case B: lone wrapper folder containing kape_wrap/__longpath__/<key>/UsrClass.dat.LOG1.
                string deepPrefixB = "kape_wrap/" + PathOfLength(170);
                string hiveOrigB = deepPrefixB + "/C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat";
                string keyB = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(hiveOrigB));
                string zipB = Path.Combine(root, "reserved_wrap.zip");
                using (var archive = ZipFile.Open(zipB, ZipArchiveMode.Create))
                {
                    // Prefetch beside the hive, so both are on the one installation volume of the tree.
                    WriteTaskZipEntry(archive, deepPrefixB + "/C/Windows/Prefetch/A.EXE-1.pf", new byte[] { 1, 2, 3, 4 });
                    WriteTaskZipEntry(archive, hiveOrigB, dirtyHive);
                    WriteTaskZipEntry(archive, "kape_wrap/" + ArchiveIntake.LongPathFolder + "/" + keyB + "/UsrClass.dat.LOG1", log1Bytes);
                }

                zipCase = CaseManager.LoadCase(zipB);
                if (zipCase == null || !string.Equals(Path.GetFileName(zipCase.EvidencePath), "kape_wrap", StringComparison.OrdinalIgnoreCase))
                    return LogFailCheck(log, "ReservedWrap_Unwrap", "expected unwrapped kape_wrap, got " + (zipCase != null ? zipCase.EvidencePath : "<null>"));
                if (File.Exists(Path.Combine(zipCase.EvidencePath, ArchiveIntake.LongPathFolder, keyB, "UsrClass.dat.LOG1")) ||
                    !File.Exists(Path.Combine(zipCase.EvidencePath, "%005F" + ArchiveIntake.LongPathFolder, keyB, "UsrClass.dat.LOG1")))
                    return LogFailCheck(log, "ReservedWrap_DiskLayout", "wrapper __longpath__ entry was not isolated under %005F prefix");

                List<Fact> bagsB = FactStore.BuildFromCase(zipCase).Facts.Where(f => f.Source == "ShellBags").ToList();
                bool okB = bagsB.Any(f => TaskEntity(f, "Path") == @"C:\BaseDir") &&
                    !bagsB.Any(f => TaskEntity(f, "Path") == @"C:\InjectedDir") &&
                    zipCase.LoadWarnings.Any(w => w.IndexOf("no logs", StringComparison.OrdinalIgnoreCase) >= 0) &&
                    !zipCase.LoadWarnings.Any(w => w.StartsWith("Transaction logs were applied", StringComparison.Ordinal));
                if (!okB)
                    return LogFailCheck(log, "ReservedWrap_NoReplay", "bags=" + bagsB.Count + ", warnings=" + string.Join(" | ", zipCase.LoadWarnings.ToArray()));

                // Sub-case C: case-insensitive __LONGPATH__ at root is always prefixed, while below a
                // second top folder (two top folders -> not unwrapped) it keeps its name.
                string destC = Path.Combine(root, "resC");
                string zipC = Path.Combine(root, "reserved_case.zip");
                using (var archive = ZipFile.Open(zipC, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, "__LONGPATH__/a.txt", Encoding.UTF8.GetBytes("root-upper"));
                    WriteTaskZipEntry(archive, "wrap/__LongPath__/b.txt", Encoding.UTF8.GetBytes("wrap-mixed"));
                }
                ArchiveExtractionResult resC = ExtractForLongPathTest(zipC, destC);
                if (resC.Warnings.Count != 0 || resC.NameConflicts != 0 ||
                    !File.Exists(Path.Combine(destC, "%005F__LONGPATH__", "a.txt")) ||
                    !File.Exists(Path.Combine(destC, "wrap", "__LongPath__", "b.txt")))
                    return LogFailCheck(log, "ReservedCase_DiskLayout", "root/two-top-folder __longpath__ layout mismatch");

                return true;
            }
            finally
            {
                if (folderCase != null) CaseManager.RemoveCase(folderCase);
                if (zipCase != null) CaseManager.RemoveCase(zipCase);
                TryDeleteDir(root);
            }
        }

        private static bool VerifyRelocatedCollisionGroup(
            StringBuilder log,
            string label,
            string dest,
            string expectedKey,
            ArchiveExtractionResult res,
            int expectedConflicts,
            int expectedRestored,
            Dictionary<string, string> expectedContents)
        {
            if (res.ExtractedFiles != expectedContents.Count || res.NameConflicts != expectedConflicts || res.Warnings.Count != 0)
                return LogFailCheck(log, label + "_Counts", "files=" + res.ExtractedFiles + ", conflicts=" + res.NameConflicts + ", warnings=" + res.Warnings.Count);

            string expectedPrefix = ArchiveIntake.LongPathFolder + "/" + expectedKey + "/";
            var distinctPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var actualContents = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (ArchiveEntryRecord entry in res.Entries)
            {
                if (!entry.ExtractedPath.StartsWith(expectedPrefix, StringComparison.Ordinal))
                    return LogFailCheck(log, label + "_Key", "unexpected path " + entry.ExtractedPath);
                if (!distinctPaths.Add(entry.ExtractedPath))
                    return LogFailCheck(log, label + "_Overwrite", "duplicate extracted path " + entry.ExtractedPath);
                actualContents[entry.OriginalPath] = File.ReadAllText(Path.Combine(dest, entry.ExtractedPath.Replace('/', Path.DirectorySeparatorChar)));
            }
            foreach (KeyValuePair<string, string> kv in expectedContents)
            {
                string got;
                if (!actualContents.TryGetValue(kv.Key, out got) || got != kv.Value)
                    return LogFailCheck(log, label + "_Content", "content mismatch for " + kv.Key);
            }
            Dictionary<string, string> mapped = ArchiveIntake.ReadRelocatedPaths(dest);
            if (mapped.Count != expectedRestored)
                return LogFailCheck(log, label + "_IndexMap", "expected " + expectedRestored + " exact-name mappings, got " + mapped.Count);
            return true;
        }

        // Case-colliding files in a companion group are never overwritten (both during extraction and during
        // regroup), duplicate ~dup- companion rows are not restored by ReadRelocatedPaths, and a failed
        // companion regroup move emits one bounded count-only warning without evidence text.
        private static bool ArchiveLongPath_CaseCollisionAndFailedRegroupNoOverwrite(StringBuilder log)
        {
            string root = CreateShortLongPathTempDir();
            try
            {
                // 1. SRUM companion group case collision (all relocated under SRUDB.dat's companion key).
                string dest1 = BuildPaddedDestination(root, "c1", 100);
                string sruFolder = "case/" + new string('a', 40) + "/" + new string('b', 40) + "/C/Windows/System32/sru";
                var sruExpected = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    { sruFolder + "/SRUDB.dat", "upper-db" },
                    { sruFolder + "/srudb.dat", "lower-db" },
                    { sruFolder + "/SRU00001.log", "upper-log" },
                    { sruFolder + "/sru00001.log", "lower-log" }
                };
                string zip1 = Path.Combine(root, "sru_case_collision.zip");
                using (var archive = ZipFile.Open(zip1, ZipArchiveMode.Create))
                    foreach (KeyValuePair<string, string> kv in sruExpected)
                        WriteTaskZipEntry(archive, kv.Key, Encoding.UTF8.GetBytes(kv.Value));
                ArchiveExtractionResult res1 = ExtractForLongPathTest(zip1, dest1);
                if (!VerifyRelocatedCollisionGroup(log, "SrumCaseCollision", dest1, ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(sruFolder + "/SRUDB.dat")), res1, 2, 2, sruExpected))
                    return false;

                // 2. Hive companion group case collision (.LOG1 vs .log1).
                string dest2 = BuildPaddedDestination(root, "c2", 100);
                string hiveFolder = "case/" + new string('a', 40) + "/" + new string('b', 40) + "/C/Users/alice/AppData/Local/Microsoft/Windows";
                var hiveExpected = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    { hiveFolder + "/UsrClass.dat", "hive-data" },
                    { hiveFolder + "/UsrClass.dat.LOG1", "log1-upper" },
                    { hiveFolder + "/UsrClass.dat.log1", "log1-lower" }
                };
                string zip2 = Path.Combine(root, "hive_case_collision.zip");
                using (var archive = ZipFile.Open(zip2, ZipArchiveMode.Create))
                    foreach (KeyValuePair<string, string> kv in hiveExpected)
                        WriteTaskZipEntry(archive, kv.Key, Encoding.UTF8.GetBytes(kv.Value));
                ArchiveExtractionResult res2 = ExtractForLongPathTest(zip2, dest2);
                if (!VerifyRelocatedCollisionGroup(log, "HiveCaseCollision", dest2, ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(hiveFolder + "/UsrClass.dat")), res2, 1, 2, hiveExpected))
                    return false;

                // 3. Failed regroup move when destination name is already taken in __longpath__/<key>/:
                //    SRUDB.dat fits at staging folder len 247 (257 <= 259); srudb.dat collides and overflows ~dup-,
                //    relocating to __longpath__/<sruKey>/srudb.dat. Regroup refuses to overwrite and warns by count only.
                string dest3 = Path.Combine(root, "c3");
                int stagingLen3 = dest3.Length + ArchiveIntake.StagingSuffixLength;
                const string markerPrefix = "secret_marker_case/";
                const string sruLeaf = "/sru";
                int pad3 = 247 - stagingLen3 - 1 - markerPrefix.Length - sruLeaf.Length;
                if (pad3 < 1)
                    return LogFailCheck(log, "FailedRegroup_TempTooLong", "stagingLen3=" + stagingLen3.ToString(CultureInfo.InvariantCulture));
                string markerFolder = markerPrefix + PathOfLength(pad3) + sruLeaf;
                string zip3 = Path.Combine(root, "regroup_fail_collision.zip");
                using (var archive = ZipFile.Open(zip3, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, markerFolder + "/SRUDB.dat", Encoding.UTF8.GetBytes("first-db"));
                    WriteTaskZipEntry(archive, markerFolder + "/srudb.dat", Encoding.UTF8.GetBytes("second-db"));
                }

                ArchiveExtractionResult res3 = ExtractForLongPathTest(zip3, dest3);
                string normalDbDisk = Path.Combine(dest3, markerFolder.Replace('/', Path.DirectorySeparatorChar), "SRUDB.dat");
                string markerKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(markerFolder + "/SRUDB.dat"));
                string relocDbDisk = Path.Combine(dest3, ArchiveIntake.LongPathFolder, markerKey, "srudb.dat");
                ArchiveEntryRecord firstEntry = res3.Entries.FirstOrDefault(e => e.OriginalPath == markerFolder + "/SRUDB.dat");
                ArchiveEntryRecord secondEntry = res3.Entries.FirstOrDefault(e => e.OriginalPath == markerFolder + "/srudb.dat");

                bool failOk = res3.ExtractedFiles == 2 &&
                    res3.RegroupFailedMoves == 1 &&
                    res3.Warnings.Count == 1 &&
                    res3.Warnings[0].IndexOf("1", StringComparison.Ordinal) >= 0 &&
                    res3.Warnings[0].IndexOf("secret_marker_case", StringComparison.OrdinalIgnoreCase) < 0 &&
                    res3.Warnings[0].IndexOf("SRUDB", StringComparison.OrdinalIgnoreCase) < 0 &&
                    res3.Warnings[0].Length < 256 &&
                    File.Exists(normalDbDisk) && File.ReadAllText(normalDbDisk) == "first-db" &&
                    File.Exists(relocDbDisk) && File.ReadAllText(relocDbDisk) == "second-db" &&
                    firstEntry != null && firstEntry.ExtractedPath == markerFolder + "/SRUDB.dat" &&
                    secondEntry != null && secondEntry.ExtractedPath == ArchiveIntake.LongPathFolder + "/" + markerKey + "/srudb.dat";
                if (!failOk)
                    return LogFailCheck(log, "FailedRegroup_BoundedWarning",
                        "failed=" + res3.RegroupFailedMoves + ", warnings=" + string.Join(" | ", res3.Warnings.ToArray()));

                return true;
            }
            finally { TryDeleteDir(root); }
        }
    }
}
#endif
