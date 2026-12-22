#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        // Every accepted companion index row (whether matching companion key or legacy per-file key,
        // including ./, //, trailing /., and ;in-wrapper) must bind the disk file name to
        // SanitizeWindowsComponent(last component of DiskPath(original)).
        private static bool ArchiveLongPath_R3_FileNameBindingLegacyAndDotSlash(StringBuilder log)
        {
            string root = CreateShortLongPathTempDir();
            try
            {
                string idxDir = Path.Combine(root, "idx");
                Directory.CreateDirectory(idxDir);

                const string dotSlashSys = "C/Windows/System32/config/./SYSTEM";
                const string doubleSlashSys = "C/Windows/System32/config//SYSTEM";
                const string trailingDotSys = "C/Windows/System32/config/SYSTEM/.";
                const string trailingSlashSys = "C/Windows/System32/config/SYSTEM/";
                const string plainSys = "C/Windows/System32/config/SYSTEM";
                const string legacyLog1 = "C/Windows/System32/config/SYSTEM.LOG1";
                const string legacySruLog = "C/Windows/System32/sru/SRU00001.log";
                const string dotSlashLog = "C/Windows/System32/config/./System.LOG1";
                const string doubleSlashLog = "C/Windows/System32/config//System.LOG1";
                const string rootWrappedSys = "[root]/Windows/System32/config/SYSTEM";
                const string nonCompCut = "C/Windows/System32/winevt/Logs/very_long_event_log_name.evtx";

                string compSysKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(plainSys));

                // Accepted rows (legacy per-file keys and companion keys with exact disk names, plus non-companion cut name).
                string okDotSlashLegacy = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(dotSlashSys) + "/SYSTEM";
                string okDoubleSlashLegacy = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(doubleSlashSys) + "/SYSTEM";
                string okPlainLegacy = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(plainSys) + "/SYSTEM";
                string okLog1Legacy = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(legacyLog1) + "/SYSTEM.LOG1";
                string okSruLegacy = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(legacySruLog) + "/SRU00001.log";
                string okDotSlashComp = ArchiveIntake.LongPathFolder + "/" + compSysKey + "/System.LOG1";
                string okNonCompCut = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(nonCompCut) + "/_g_event_log_name.evtx";

                // Forged rows: valid legacy per-file or companion keys, but wrong disk file name.
                string[] forgedExtracted =
                {
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(dotSlashSys) + "/notes.txt",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(doubleSlashSys) + "/notes.txt",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(trailingDotSys) + "/notes.txt",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(trailingSlashSys) + "/notes.txt",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(plainSys) + "/notes.txt",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(legacyLog1) + "/notes.txt",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(legacyLog1) + "/SYSTEM",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(legacyLog1) + "/SYSTEM.LOG2",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(legacySruLog) + "/SRUDB.dat",
                    ArchiveIntake.LongPathFolder + "/" + compSysKey + "/notes.txt",
                    ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(rootWrappedSys) + "/notes.txt"
                };
                string[] forgedOriginals =
                {
                    dotSlashSys,
                    doubleSlashSys,
                    trailingDotSys,
                    trailingSlashSys,
                    plainSys,
                    legacyLog1,
                    legacyLog1,
                    legacyLog1,
                    legacySruLog,
                    doubleSlashLog,
                    rootWrappedSys
                };
                string[] forgedStatuses =
                {
                    "renamed-for-windows",
                    "renamed-for-windows",
                    "renamed-for-windows",
                    "renamed-for-windows",
                    "renamed-for-windows",
                    "renamed-for-windows",
                    "renamed-for-windows",
                    "renamed-for-windows",
                    "renamed-for-windows",
                    "renamed-for-windows",
                    "renamed-for-windows;in-wrapper"
                };

                // Direct MatchesRelocationIndexRow checks for both ./ and // companion key and legacy per-file key.
                if (ArchiveIntake.MatchesRelocationIndexRow(ArchiveIntake.RelocationKey(dotSlashSys), "notes.txt", dotSlashSys) ||
                    ArchiveIntake.MatchesRelocationIndexRow(ArchiveIntake.RelocationKey(doubleSlashSys), "notes.txt", doubleSlashSys) ||
                    ArchiveIntake.MatchesRelocationIndexRow(ArchiveIntake.RelocationKey(legacyLog1), "notes.txt", legacyLog1) ||
                    ArchiveIntake.MatchesRelocationIndexRow(compSysKey, "notes.txt", dotSlashLog) ||
                    ArchiveIntake.MatchesRelocationIndexRow(compSysKey, "notes.txt", doubleSlashLog) ||
                    !ArchiveIntake.MatchesRelocationIndexRow(ArchiveIntake.RelocationKey(dotSlashSys), "SYSTEM", dotSlashSys) ||
                    !ArchiveIntake.MatchesRelocationIndexRow(ArchiveIntake.RelocationKey(doubleSlashSys), "SYSTEM", doubleSlashSys) ||
                    !ArchiveIntake.MatchesRelocationIndexRow(ArchiveIntake.RelocationKey(legacyLog1), "SYSTEM.LOG1", legacyLog1) ||
                    !ArchiveIntake.MatchesRelocationIndexRow(compSysKey, "System.LOG1", dotSlashLog) ||
                    !ArchiveIntake.MatchesRelocationIndexRow(compSysKey, "System.LOG1", doubleSlashLog))
                    return LogFailCheck(log, "R3_MatchesRelocationIndexRow_Direct", "direct index-row filename binding check failed");

                var csv = new StringBuilder();
                csv.AppendLine("OriginalPath,ExtractedPath,EntryType,LinkTarget,SizeBytes,Status");
                csv.AppendLine(dotSlashSys + "," + okDotSlashLegacy + ",file,,10,renamed-for-windows");
                csv.AppendLine(doubleSlashSys + "," + okDoubleSlashLegacy + ",file,,10,renamed-for-windows");
                csv.AppendLine(plainSys + "," + okPlainLegacy + ",file,,10,renamed-for-windows");
                csv.AppendLine(legacyLog1 + "," + okLog1Legacy + ",file,,10,renamed-for-windows");
                csv.AppendLine(legacySruLog + "," + okSruLegacy + ",file,,10,renamed-for-windows");
                csv.AppendLine(dotSlashLog + "," + okDotSlashComp + ",file,,10,renamed-for-windows");
                csv.AppendLine(nonCompCut + "," + okNonCompCut + ",file,,10,renamed-for-windows");
                for (int i = 0; i < forgedExtracted.Length; i++)
                    csv.AppendLine(forgedOriginals[i] + "," + forgedExtracted[i] + ",file,,10," + forgedStatuses[i]);
                File.WriteAllText(Path.Combine(idxDir, ArtifactNames.UacArchiveEntriesCsv), csv.ToString(), new UTF8Encoding(false));

                Dictionary<string, string> map = ArchiveIntake.ReadRelocatedPaths(idxDir);
                string v1, v2, v3, v4, v5, v6, v7;
                bool ok = map.Count == 7 &&
                    map.TryGetValue(okDotSlashLegacy, out v1) && v1 == plainSys &&
                    map.TryGetValue(okDoubleSlashLegacy, out v2) && v2 == plainSys &&
                    map.TryGetValue(okPlainLegacy, out v3) && v3 == plainSys &&
                    map.TryGetValue(okLog1Legacy, out v4) && v4 == legacyLog1 &&
                    map.TryGetValue(okSruLegacy, out v5) && v5 == legacySruLog &&
                    map.TryGetValue(okDotSlashComp, out v6) && v6 == "C/Windows/System32/config/System.LOG1" &&
                    map.TryGetValue(okNonCompCut, out v7) && v7 == nonCompCut &&
                    forgedExtracted.All(p => !map.ContainsKey(p));
                if (!ok)
                    return LogFailCheck(log, "R3_ReadRelocatedPaths_DotSlashAndLegacy", "count=" + map.Count + " map=" +
                        string.Join(" | ", map.Select(kv => kv.Key + " -> " + kv.Value).ToArray()));

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        // Case-insensitive group keys (<UPPER_FOLDER>/<canonical name>) group SYSTEM + System.LOG1 and
        // Amcache.hve + AMCACHE.HVE.LOG1 across relocation, regrouping, index validation, and no-index guesses.
        private static bool ArchiveLongPath_R3_CaseInsensitiveCompanionGroups(StringBuilder log)
        {
            string[][] canonicalChecks =
            {
                new[] { "C/Windows/System32/config/SYSTEM", "C/WINDOWS/SYSTEM32/CONFIG/SYSTEM" },
                new[] { "c/windows/system32/Config/System.LOG1", "C/WINDOWS/SYSTEM32/CONFIG/SYSTEM" },
                new[] { "./C/Windows//System32/config/./system.log2", "C/WINDOWS/SYSTEM32/CONFIG/SYSTEM" },
                new[] { "C/Windows/AppCompat/Programs/Amcache.hve", "C/WINDOWS/APPCOMPAT/PROGRAMS/Amcache.hve" },
                new[] { "c/windows/appcompat/programs/AMCACHE.HVE.LOG1", "C/WINDOWS/APPCOMPAT/PROGRAMS/Amcache.hve" },
                new[] { "C/Users/Alice/AppData/Local/Microsoft/Windows/UsrClass.dat", "C/USERS/ALICE/APPDATA/LOCAL/MICROSOFT/WINDOWS/UsrClass.dat" },
                new[] { "c/users/alice/appdata/local/microsoft/windows/USRCLASS.DAT.log1", "C/USERS/ALICE/APPDATA/LOCAL/MICROSOFT/WINDOWS/UsrClass.dat" },
                new[] { "C/Windows/System32/sru/SRUDB.dat", "C/WINDOWS/SYSTEM32/SRU/SRUDB.dat" },
                new[] { "c/windows/system32/SRU/sru00001.log", "C/WINDOWS/SYSTEM32/SRU/SRUDB.dat" }
            };
            foreach (string[] pair in canonicalChecks)
            {
                string actual = ArchiveIntake.CompanionBase(pair[0]);
                if (!string.Equals(actual, pair[1], StringComparison.Ordinal))
                    return LogFailCheck(log, "R3_CaseInsensitive_CompanionBase", pair[0] + " -> " + (actual ?? "<null>"));
            }

            string root = CreateShortLongPathTempDir();
            try
            {
                // Sub-case A: SYSTEM + System.LOG1 (and mixed folder casing) all relocated -> one folder + index restores both.
                string destA = BuildPaddedDestination(root, "sys", 100);
                string sysFolderA = PathOfLength(110) + "/C/Windows/System32/config";
                string sysFolderAltCase = sysFolderA.Substring(0, sysFolderA.Length - "C/Windows/System32/config".Length) +
                    "c/windows/system32/Config";
                string zipA = Path.Combine(root, "sys_case.zip");
                using (var archive = ZipFile.Open(zipA, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, sysFolderA + "/SYSTEM", Encoding.UTF8.GetBytes("sys-hive"));
                    WriteTaskZipEntry(archive, sysFolderAltCase + "/System.LOG1", Encoding.UTF8.GetBytes("sys-log1"));
                }

                ArchiveExtractionResult resA = ArchiveIntake.ExtractSafely(zipA, destA);
                string sysKeyA = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(sysFolderA + "/SYSTEM"));
                string sysDirA = Path.Combine(destA, ArchiveIntake.LongPathFolder, sysKeyA);
                Dictionary<string, string> mapA = ArchiveIntake.ReadRelocatedPaths(destA);
                string mSys, mSysLog;
                if (resA.Warnings.Count != 0 ||
                    !File.Exists(Path.Combine(sysDirA, "SYSTEM")) ||
                    !File.Exists(Path.Combine(sysDirA, "System.LOG1")) ||
                    File.ReadAllText(Path.Combine(sysDirA, "SYSTEM")) != "sys-hive" ||
                    File.ReadAllText(Path.Combine(sysDirA, "System.LOG1")) != "sys-log1" ||
                    mapA.Count != 2 ||
                    !mapA.TryGetValue(ArchiveIntake.LongPathFolder + "/" + sysKeyA + "/SYSTEM", out mSys) || mSys != sysFolderA + "/SYSTEM" ||
                    !mapA.TryGetValue(ArchiveIntake.LongPathFolder + "/" + sysKeyA + "/System.LOG1", out mSysLog) || mSysLog != sysFolderAltCase + "/System.LOG1")
                    return LogFailCheck(log, "R3_CaseInsensitive_SystemPair", "SYSTEM and System.LOG1 were not grouped or restored");

                // Sub-case B: Amcache.hve fits (259 <= 259 at staging folder len 247) and AMCACHE.HVE.LOG1
                // relocates (264 > 259) -> regrouped into one folder + index restores both.
                // Also SOFTWARE (256) fits and Software.LOG1 (261) relocates in config/ -> regrouped.
                string destB = Path.Combine(root, "amc");
                int stagingLenB = destB.Length + ArchiveIntake.StagingSuffixLength;
                const string amcTail = "C/Windows/AppCompat/Programs";
                int amcPad = 247 - stagingLenB - 2 - amcTail.Length;
                const string cfgTail = "C/Windows/System32/config";
                int cfgPad = 247 - stagingLenB - 2 - cfgTail.Length;
                if (amcPad < 1 || cfgPad < 1)
                    return LogFailCheck(log, "R3_CaseInsensitive_TempTooLong", "stagingLenB=" + stagingLenB.ToString(CultureInfo.InvariantCulture));
                string amcFolder = PathOfLength(amcPad) + "/" + amcTail;
                string cfgFolder = PathOfLength(cfgPad) + "/" + cfgTail;

                string zipB = Path.Combine(root, "amc_regroup.zip");
                using (var archive = ZipFile.Open(zipB, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, amcFolder + "/Amcache.hve", Encoding.UTF8.GetBytes("amcache-hive"));
                    WriteTaskZipEntry(archive, amcFolder + "/AMCACHE.HVE.LOG1", Encoding.UTF8.GetBytes("amcache-log1"));
                    WriteTaskZipEntry(archive, cfgFolder + "/SOFTWARE", Encoding.UTF8.GetBytes("soft-hive"));
                    WriteTaskZipEntry(archive, cfgFolder + "/Software.LOG1", Encoding.UTF8.GetBytes("soft-log1"));
                }

                ArchiveExtractionResult resB = ArchiveIntake.ExtractSafely(zipB, destB);
                string amcKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(amcFolder + "/Amcache.hve"));
                string softKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(cfgFolder + "/SOFTWARE"));
                string amcDir = Path.Combine(destB, ArchiveIntake.LongPathFolder, amcKey);
                string softDir = Path.Combine(destB, ArchiveIntake.LongPathFolder, softKey);
                string amcNormal = Path.Combine(destB, amcFolder.Replace('/', Path.DirectorySeparatorChar), "Amcache.hve");
                string softNormal = Path.Combine(destB, cfgFolder.Replace('/', Path.DirectorySeparatorChar), "SOFTWARE");
                Dictionary<string, string> mapB = ArchiveIntake.ReadRelocatedPaths(destB);
                string mAmc, mAmcLog, mSoft, mSoftLog;
                if (resB.Warnings.Count != 0 || resB.RegroupFailedMoves != 0 ||
                    File.Exists(amcNormal) || File.Exists(softNormal) ||
                    !File.Exists(Path.Combine(amcDir, "Amcache.hve")) ||
                    !File.Exists(Path.Combine(amcDir, "AMCACHE.HVE.LOG1")) ||
                    !File.Exists(Path.Combine(softDir, "SOFTWARE")) ||
                    !File.Exists(Path.Combine(softDir, "Software.LOG1")) ||
                    mapB.Count != 4 ||
                    !mapB.TryGetValue(ArchiveIntake.LongPathFolder + "/" + amcKey + "/Amcache.hve", out mAmc) || mAmc != amcFolder + "/Amcache.hve" ||
                    !mapB.TryGetValue(ArchiveIntake.LongPathFolder + "/" + amcKey + "/AMCACHE.HVE.LOG1", out mAmcLog) || mAmcLog != amcFolder + "/AMCACHE.HVE.LOG1" ||
                    !mapB.TryGetValue(ArchiveIntake.LongPathFolder + "/" + softKey + "/SOFTWARE", out mSoft) || mSoft != cfgFolder + "/SOFTWARE" ||
                    !mapB.TryGetValue(ArchiveIntake.LongPathFolder + "/" + softKey + "/Software.LOG1", out mSoftLog) || mSoftLog != cfgFolder + "/Software.LOG1")
                    return LogFailCheck(log, "R3_CaseInsensitive_AmcacheAndSoftwareRegroup", "regroup or index map failed");

                // Sub-case C: no-index WindowsTreeIntake guess restores mixed-case SYSTEM + System.LOG1
                // and Amcache.hve + AMCACHE.HVE.LOG1 under case-insensitive companion keys.
                const string topOrig = "case-top/uploads/auto/C%3A/";
                const string topDisk = "case-top/uploads/auto/C%00253A/";
                string treeSysKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(topOrig + "windows/system32/Config/System.LOG1"));
                string treeAmcKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(topOrig + "windows/appcompat/programs/AMCACHE.HVE.LOG1"));
                var warnings = new List<string>();
                WindowsTree tree = InspectTree(warnings,
                    topDisk + "Windows/System32/winevt/Logs/System.evtx",
                    ArchiveIntake.LongPathFolder + "/" + treeSysKey + "/SYSTEM",
                    ArchiveIntake.LongPathFolder + "/" + treeSysKey + "/System.LOG1",
                    ArchiveIntake.LongPathFolder + "/" + treeAmcKey + "/Amcache.hve",
                    ArchiveIntake.LongPathFolder + "/" + treeAmcKey + "/AMCACHE.HVE.LOG1");
                if (tree == null || tree.SystemHivePath == null || tree.AmcachePath == null || warnings.Count != 0)
                    return LogFailCheck(log, "R3_CaseInsensitive_NoIndexTree",
                        "sys=" + (tree != null ? tree.SystemHivePath ?? "<null>" : "<null>") +
                        ", amc=" + (tree != null ? tree.AmcachePath ?? "<null>" : "<null>") +
                        ", warnings=" + string.Join(" | ", warnings.ToArray()));

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        // CompanionBase requires Windows context: returns null under [root], requires config/RegBack for
        // SYSTEM/SOFTWARE/SAM/SECURITY/DEFAULT, requires sru for SRUM, and allows any non-[root] folder
        // for NTUSER.DAT/UsrClass.dat/Amcache.hve. Linux [root]/opt/x/default + default.log and non-UAC
        // backup/default + default.LOG1 must not be grouped.
        private static bool ArchiveLongPath_R3_WindowsContextForCompanions(StringBuilder log)
        {
            string[] mustBeNull =
            {
                "[root]/opt/x/default",
                "[root]/opt/x/default.log",
                "uac/[root]/Windows/System32/config/SYSTEM",
                "uac/[root]/Windows/System32/config/SYSTEM.LOG1",
                "uac/[root]/Users/alice/NTUSER.DAT",
                "uac/[root]/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat.LOG1",
                "uac/[root]/Windows/AppCompat/Programs/Amcache.hve",
                "uac/[root]/Windows/System32/sru/SRUDB.dat",
                "[ROOT]/Amcache.hve",
                "backup/default",
                "backup/default.LOG1",
                "backup/SYSTEM",
                "backup/SOFTWARE.LOG1",
                "SYSTEM",
                "SYSTEM.LOG1",
                "backup/SRUDB.dat",
                "backup/SRU00001.log",
                "SRUDB.dat"
            };
            foreach (string path in mustBeNull)
            {
                string actual = ArchiveIntake.CompanionBase(path);
                if (actual != null)
                    return LogFailCheck(log, "R3_Context_NullExpected", path + " -> " + actual);
            }

            string[][] mustMatch =
            {
                new[] { "C/Windows/System32/config/RegBack/DEFAULT", "C/WINDOWS/SYSTEM32/CONFIG/REGBACK/DEFAULT" },
                new[] { "C/Windows/System32/config/regback/default.LOG1", "C/WINDOWS/SYSTEM32/CONFIG/REGBACK/DEFAULT" },
                new[] { "backup/NTUSER.DAT", "BACKUP/NTUSER.DAT" },
                new[] { "backup/UsrClass.dat.LOG1", "BACKUP/UsrClass.dat" },
                new[] { "backup/Amcache.hve.LOG2", "BACKUP/Amcache.hve" }
            };
            foreach (string[] pair in mustMatch)
            {
                string actual = ArchiveIntake.CompanionBase(pair[0]);
                if (!string.Equals(actual, pair[1], StringComparison.Ordinal))
                    return LogFailCheck(log, "R3_Context_MatchExpected", pair[0] + " -> " + (actual ?? "<null>"));
            }

            string root = CreateShortLongPathTempDir();
            try
            {
                // Sub-case A: All-relocated [root]/opt/x/default + default.log and backup/default + default.LOG1
                // receive distinct per-file keys (no grouping).
                string destAll = BuildPaddedDestination(root, "ctxA", 100);
                string uacOpt = PathOfLength(110) + "/[root]/opt/x";
                string backupDir = PathOfLength(110) + "/backup";
                string zipAll = Path.Combine(root, "ctx_all.zip");
                using (var archive = ZipFile.Open(zipAll, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, uacOpt + "/default", Encoding.UTF8.GetBytes("uac-default"));
                    WriteTaskZipEntry(archive, uacOpt + "/default.log", Encoding.UTF8.GetBytes("uac-default-log"));
                    WriteTaskZipEntry(archive, backupDir + "/default", Encoding.UTF8.GetBytes("bak-default"));
                    WriteTaskZipEntry(archive, backupDir + "/default.LOG1", Encoding.UTF8.GetBytes("bak-default-log1"));
                }

                ArchiveExtractionResult resAll = ArchiveIntake.ExtractSafely(zipAll, destAll);
                string kUac1 = ArchiveIntake.RelocationKey(uacOpt + "/default");
                string kUac2 = ArchiveIntake.RelocationKey(uacOpt + "/default.log");
                string kBak1 = ArchiveIntake.RelocationKey(backupDir + "/default");
                string kBak2 = ArchiveIntake.RelocationKey(backupDir + "/default.LOG1");
                if (resAll.Warnings.Count != 0 || kUac1 == kUac2 || kBak1 == kBak2 ||
                    !File.Exists(Path.Combine(destAll, ArchiveIntake.LongPathFolder, kUac1, "default")) ||
                    !File.Exists(Path.Combine(destAll, ArchiveIntake.LongPathFolder, kUac2, "default.log")) ||
                    !File.Exists(Path.Combine(destAll, ArchiveIntake.LongPathFolder, kBak1, "default")) ||
                    !File.Exists(Path.Combine(destAll, ArchiveIntake.LongPathFolder, kBak2, "default.LOG1")))
                    return LogFailCheck(log, "R3_Context_AllRelocatedNotGrouped", "non-Windows/UAC files were unexpectedly grouped");

                // Sub-case B: Mixed fit/too-long (staging folder len 247):
                // - [root]/opt/x/default (255) fits, default.log1 (260) relocates -> no regroup.
                // - backup/default (255) fits, backup/default.LOG1 (260) relocates -> no regroup.
                // - backup/SRUDB.dat (257) fits, backup/SRU00001.log (260) relocates -> no regroup.
                // - config/RegBack/DEFAULT (255) fits, config/RegBack/default.LOG1 (260) relocates -> REGROUPED!
                string destMix = Path.Combine(root, "ctxM");
                int stagingLenM = destMix.Length + ArchiveIntake.StagingSuffixLength;
                const string uacTail = "[root]/opt/x";
                const string bakTail = "backup";
                const string regBackTail = "C/Windows/System32/config/RegBack";
                int uacPad = 247 - stagingLenM - 2 - uacTail.Length;
                int bakPad = 247 - stagingLenM - 2 - bakTail.Length;
                int rbPad = 247 - stagingLenM - 2 - regBackTail.Length;
                if (uacPad < 1 || bakPad < 1 || rbPad < 1)
                    return LogFailCheck(log, "R3_Context_TempTooLong", "stagingLenM=" + stagingLenM.ToString(CultureInfo.InvariantCulture));
                string uacMixFolder = PathOfLength(uacPad) + "/" + uacTail;
                string bakMixFolder = PathOfLength(bakPad) + "/" + bakTail;
                string rbMixFolder = PathOfLength(rbPad) + "/" + regBackTail;

                string zipMix = Path.Combine(root, "ctx_mix.zip");
                using (var archive = ZipFile.Open(zipMix, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, uacMixFolder + "/default", Encoding.UTF8.GetBytes("uac-fit"));
                    WriteTaskZipEntry(archive, uacMixFolder + "/default.log1", Encoding.UTF8.GetBytes("uac-long"));
                    WriteTaskZipEntry(archive, bakMixFolder + "/default", Encoding.UTF8.GetBytes("bak-fit"));
                    WriteTaskZipEntry(archive, bakMixFolder + "/default.LOG1", Encoding.UTF8.GetBytes("bak-long"));
                    WriteTaskZipEntry(archive, bakMixFolder + "/SRUDB.dat", Encoding.UTF8.GetBytes("bak-sru-fit"));
                    WriteTaskZipEntry(archive, bakMixFolder + "/SRU00001.log", Encoding.UTF8.GetBytes("bak-sru-long"));
                    WriteTaskZipEntry(archive, rbMixFolder + "/DEFAULT", Encoding.UTF8.GetBytes("rb-fit"));
                    WriteTaskZipEntry(archive, rbMixFolder + "/default.LOG1", Encoding.UTF8.GetBytes("rb-long"));
                }

                ArchiveExtractionResult resMix = ArchiveIntake.ExtractSafely(zipMix, destMix);
                string rbKey = ArchiveIntake.RelocationKey(ArchiveIntake.CompanionBase(rbMixFolder + "/DEFAULT"));
                string rbDir = Path.Combine(destMix, ArchiveIntake.LongPathFolder, rbKey);
                if (resMix.Warnings.Count != 0 || resMix.RegroupFailedMoves != 0 ||
                    !File.Exists(Path.Combine(destMix, uacMixFolder.Replace('/', Path.DirectorySeparatorChar), "default")) ||
                    !File.Exists(Path.Combine(destMix, bakMixFolder.Replace('/', Path.DirectorySeparatorChar), "default")) ||
                    !File.Exists(Path.Combine(destMix, bakMixFolder.Replace('/', Path.DirectorySeparatorChar), "SRUDB.dat")) ||
                    File.Exists(Path.Combine(destMix, rbMixFolder.Replace('/', Path.DirectorySeparatorChar), "DEFAULT")) ||
                    !File.Exists(Path.Combine(rbDir, "DEFAULT")) ||
                    !File.Exists(Path.Combine(rbDir, "default.LOG1")))
                    return LogFailCheck(log, "R3_Context_MixedRegroup", "context filtering during regroup failed");

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        // __longpath__ directly below a top folder is reserved ONLY when FindEvidenceRoot will unwrap
        // that lone top folder: [root]/__longpath__/evidence.txt, two-top-folder archives, and archives
        // with a top-level sibling file keep their names; lone wrappers rename W/__longpath__ to
        // W/%005F__longpath__ and rewrite index entries.
        private static bool ArchiveLongPath_R3_WrapperOnlyLongPathReservation(StringBuilder log)
        {
            string root = CreateShortLongPathTempDir();
            CaseData uacCase = null;
            CaseData wrapCase = null;
            CaseData fileWrapCase = null;
            try
            {
                // Sub-case A: [root]/__longpath__/evidence.txt keeps its name (not unwrapped).
                string zipA = Path.Combine(root, "uac_root_lp.zip");
                string destA = Path.Combine(root, "outA");
                using (var archive = ZipFile.Open(zipA, ZipArchiveMode.Create))
                    WriteTaskZipEntry(archive, "[root]/__longpath__/evidence.txt", Encoding.UTF8.GetBytes("uac-evidence"));

                ArchiveExtractionResult resA = ArchiveIntake.ExtractSafely(zipA, destA);
                ArchiveEntryRecord recA = resA.Entries.FirstOrDefault(e => e.OriginalPath == "[root]/__longpath__/evidence.txt");
                if (resA.Warnings.Count != 0 || recA == null ||
                    recA.ExtractedPath != "[root]/__longpath__/evidence.txt" ||
                    recA.Status != "extracted" ||
                    !File.Exists(Path.Combine(destA, "[root]", ArchiveIntake.LongPathFolder, "evidence.txt")) ||
                    Directory.Exists(Path.Combine(destA, "[root]", "%005F" + ArchiveIntake.LongPathFolder)))
                    return LogFailCheck(log, "R3_Reserve_UacRootPreserved", "[root]/__longpath__ was renamed");

                uacCase = CaseManager.LoadCase(zipA);
                if (uacCase == null ||
                    !File.Exists(Path.Combine(uacCase.EvidencePath, "[root]", ArchiveIntake.LongPathFolder, "evidence.txt")))
                    return LogFailCheck(log, "R3_Reserve_UacRootLoadCase", "LoadCase altered [root]/__longpath__");

                // Sub-case B: two-top-folder archive keeps topA/__longpath__/evidence.txt.
                string zipB = Path.Combine(root, "two_top.zip");
                string destB = Path.Combine(root, "outB");
                using (var archive = ZipFile.Open(zipB, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, "topA/__longpath__/evidence.txt", Encoding.UTF8.GetBytes("topA-evidence"));
                    WriteTaskZipEntry(archive, "topB/other.txt", Encoding.UTF8.GetBytes("topB-other"));
                }

                ArchiveExtractionResult resB = ArchiveIntake.ExtractSafely(zipB, destB);
                ArchiveEntryRecord recB = resB.Entries.FirstOrDefault(e => e.OriginalPath == "topA/__longpath__/evidence.txt");
                if (resB.Warnings.Count != 0 || recB == null ||
                    recB.ExtractedPath != "topA/__longpath__/evidence.txt" ||
                    recB.Status != "extracted" ||
                    !File.Exists(Path.Combine(destB, "topA", ArchiveIntake.LongPathFolder, "evidence.txt")) ||
                    Directory.Exists(Path.Combine(destB, "topA", "%005F" + ArchiveIntake.LongPathFolder)))
                    return LogFailCheck(log, "R3_Reserve_TwoTopFoldersPreserved", "two-top-folder __longpath__ was renamed");

                // Sub-case C: top-level sibling file prevents unwrap -> W/__longpath__/evidence.txt keeps its name.
                string zipC = Path.Combine(root, "top_file.zip");
                string destC = Path.Combine(root, "outC");
                using (var archive = ZipFile.Open(zipC, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, "W/__longpath__/evidence.txt", Encoding.UTF8.GetBytes("w-evidence"));
                    WriteTaskZipEntry(archive, "readme.txt", Encoding.UTF8.GetBytes("top-readme"));
                }

                ArchiveExtractionResult resC = ArchiveIntake.ExtractSafely(zipC, destC);
                ArchiveEntryRecord recC = resC.Entries.FirstOrDefault(e => e.OriginalPath == "W/__longpath__/evidence.txt");
                if (resC.Warnings.Count != 0 || recC == null ||
                    recC.ExtractedPath != "W/__longpath__/evidence.txt" ||
                    !File.Exists(Path.Combine(destC, "W", ArchiveIntake.LongPathFolder, "evidence.txt")))
                    return LogFailCheck(log, "R3_Reserve_TopSiblingFilePreserved", "non-unwrapped W/__longpath__ was renamed");

                // Sub-case D: lone wrapper (mixed case W/__LongPath__/evidence.txt, no relocated files) IS renamed
                // to W/%005F__longpath__/evidence.txt and index entries are rewritten.
                string zipD = Path.Combine(root, "lone_wrap.zip");
                string destD = Path.Combine(root, "outD");
                using (var archive = ZipFile.Open(zipD, ZipArchiveMode.Create))
                {
                    archive.CreateEntry("W/__LongPath__/");
                    WriteTaskZipEntry(archive, "W/__LongPath__/evidence.txt", Encoding.UTF8.GetBytes("wrapped-evidence"));
                }

                ArchiveExtractionResult resD = ArchiveIntake.ExtractSafely(zipD, destD);
                ArchiveEntryRecord recDFile = resD.Entries.FirstOrDefault(e => e.OriginalPath == "W/__LongPath__/evidence.txt");
                ArchiveEntryRecord recDDir = resD.Entries.FirstOrDefault(e => e.OriginalPath == "W/__LongPath__/");
                string csvD = File.ReadAllText(Path.Combine(destD, ArtifactNames.UacArchiveEntriesCsv), Encoding.UTF8);
                if (resD.Warnings.Count != 0 || recDFile == null || recDDir == null ||
                    recDFile.ExtractedPath != "W/%005F__longpath__/evidence.txt" ||
                    recDFile.Status != "renamed-for-windows" ||
                    recDDir.ExtractedPath != "W/%005F__longpath__" ||
                    recDDir.Status != "renamed-for-windows" ||
                    Directory.Exists(Path.Combine(destD, "W", ArchiveIntake.LongPathFolder)) ||
                    !File.Exists(Path.Combine(destD, "W", "%005F" + ArchiveIntake.LongPathFolder, "evidence.txt")) ||
                    csvD.IndexOf(",\"W/%005F__longpath__/evidence.txt\",", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "R3_Reserve_LoneWrapperRenamed", "lone wrapper W/__LongPath__ was not renamed or indexed: warnings=" + resD.Warnings.Count +
                        " entries=" + string.Join(" | ", resD.Entries.Select(e => e.OriginalPath + " -> " + e.ExtractedPath + " [" + e.Status + "]").ToArray()) +
                        " dirs=" + string.Join(",", Directory.GetDirectories(Path.Combine(destD, "W")).Select(Path.GetFileName).ToArray()));

                wrapCase = CaseManager.LoadCase(zipD);
                if (wrapCase == null ||
                    !string.Equals(Path.GetFileName(wrapCase.EvidencePath), "W", StringComparison.OrdinalIgnoreCase) ||
                    Directory.Exists(Path.Combine(wrapCase.EvidencePath, ArchiveIntake.LongPathFolder)) ||
                    !File.Exists(Path.Combine(wrapCase.EvidencePath, "%005F" + ArchiveIntake.LongPathFolder, "evidence.txt")))
                    return LogFailCheck(log, "R3_Reserve_LoneWrapperLoadCase", "unwrapped lone wrapper still had __longpath__");

                // Sub-case F: a wrapper too long for TryMoveIntoWrapper, with relocated content, is never unwrapped;
                // its __longpath__ child keeps its name and extraction succeeds.
                string longWrapper = "W" + new string('w', 45);
                string zipLongWrap = Path.Combine(root, "long_wrap.zip");
                string destLongWrap = Path.Combine(root, "outLongWrap");
                using (var archive = ZipFile.Open(zipLongWrap, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, longWrapper + "/__longpath__/evidence.txt", Encoding.UTF8.GetBytes("kept"));
                    WriteTaskZipEntry(archive, longWrapper + "/" + PathOfLength(190) + "/note.txt", Encoding.UTF8.GetBytes("deep"));
                }
                ArchiveExtractionResult resLongWrap = ArchiveIntake.ExtractSafely(zipLongWrap, destLongWrap);
                if (!Directory.Exists(Path.Combine(destLongWrap, ArchiveIntake.LongPathFolder)) ||
                    !File.Exists(Path.Combine(destLongWrap, longWrapper, ArchiveIntake.LongPathFolder, "evidence.txt")) ||
                    Directory.Exists(Path.Combine(destLongWrap, longWrapper, "%005F" + ArchiveIntake.LongPathFolder)) ||
                    resLongWrap.Entries.Any(e => e.OriginalPath == longWrapper + "/__longpath__/evidence.txt" &&
                        e.ExtractedPath != longWrapper + "/__longpath__/evidence.txt"))
                    return LogFailCheck(log, "R3_Reserve_IneligibleWrapperKept", "a wrapper that cannot be unwrapped was renamed");

                // Sub-case E: lone wrapper with a regular file named __longpath__ plus a relocated file:
                // file is renamed to %005F__longpath__ so unwrap succeeds and real __longpath__ moves in.
                string zipE = Path.Combine(root, "lone_wrap_file.zip");
                string deepPathE = "W/" + PathOfLength(190) + "/note.txt";
                using (var archive = ZipFile.Open(zipE, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, "W/__longpath__", Encoding.UTF8.GetBytes("occupier-file"));
                    WriteTaskZipEntry(archive, deepPathE, Encoding.UTF8.GetBytes("deep-note"));
                }

                fileWrapCase = CaseManager.LoadCase(zipE);
                if (fileWrapCase == null ||
                    !string.Equals(Path.GetFileName(fileWrapCase.EvidencePath), "W", StringComparison.OrdinalIgnoreCase) ||
                    !File.Exists(Path.Combine(fileWrapCase.EvidencePath, "%005F" + ArchiveIntake.LongPathFolder)) ||
                    !Directory.Exists(Path.Combine(fileWrapCase.EvidencePath, ArchiveIntake.LongPathFolder)))
                    return LogFailCheck(log, "R3_Reserve_LoneWrapperFileRenamed", "lone wrapper file __longpath__ blocked unwrap");

                // Sub-case F: short-path archive with no relocated files (fast-path skip in regroup).
                string zipF = Path.Combine(root, "short_only.zip");
                string destF = Path.Combine(root, "outF");
                using (var archive = ZipFile.Open(zipF, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, "C/Windows/System32/config/SYSTEM", Encoding.UTF8.GetBytes("s"));
                    WriteTaskZipEntry(archive, "C/Windows/System32/config/System.LOG1", Encoding.UTF8.GetBytes("l"));
                }
                ArchiveExtractionResult resF = ArchiveIntake.ExtractSafely(zipF, destF);
                if (resF.Warnings.Count != 0 || resF.ExtractedFiles != 2 ||
                    Directory.Exists(Path.Combine(destF, ArchiveIntake.LongPathFolder)) ||
                    !File.Exists(Path.Combine(destF, "C", "Windows", "System32", "config", "SYSTEM")) ||
                    !File.Exists(Path.Combine(destF, "C", "Windows", "System32", "config", "System.LOG1")))
                    return LogFailCheck(log, "R3_ShortPathsNoRelocation", "short archive unexpectedly created __longpath__");

                return true;
            }
            finally
            {
                if (uacCase != null) CaseManager.RemoveCase(uacCase);
                if (wrapCase != null) CaseManager.RemoveCase(wrapCase);
                if (fileWrapCase != null) CaseManager.RemoveCase(fileWrapCase);
                TryDeleteDir(root);
            }
        }
    }
}
#endif
