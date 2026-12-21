#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeTask_IntakeVolumeRulesAndCaps()
        {
            var warnings = new List<string>();
            var onlyTasks = new List<EvidenceFile>
            {
                new EvidenceFile { RelPath = TaskPrefix + "T1" },
                new EvidenceFile { RelPath = TaskPrefix + "Sub/T2" }
            };
            if (WindowsTreeIntake.Inspect("", onlyTasks, warnings) != null) return false;

            var volFiles = new List<EvidenceFile>
            {
                new EvidenceFile { RelPath = "VSS1/C/$MFT" },
                new EvidenceFile { RelPath = "group/Windows/System32/Tasks/T1" },
                new EvidenceFile { RelPath = "group/$MFT" }
            };
            warnings.Clear();
            WindowsTree volTree = WindowsTreeIntake.Inspect("", volFiles, warnings);
            if (volTree == null || !volTree.MftPath.Contains("VSS1") ||
                !warnings.Any(w => w.Contains("Scheduled tasks on other volumes skipped: 1")))
                return false;

            // Task folders must not consume MaxCandidateFolders (64) needed for hash-based relocation recovery.
            var candFiles = Enumerable.Range(0, 80)
                .Select(i => new EvidenceFile { RelPath = TaskPrefix + "d" + i + "/t" }).ToList();
            string logDir = "C/Windows/System32/winevt/Logs/";
            candFiles.Add(new EvidenceFile { RelPath = logDir + "System.evtx" });
            string movedLog = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(logDir + "Security.evtx") + "/Security.evtx";
            candFiles.Add(new EvidenceFile { RelPath = movedLog });
            warnings.Clear();
            WindowsTree candTree = WindowsTreeIntake.Inspect("", candFiles, warnings);
            if (candTree == null || candTree.EventLogs.Count != 2) return false;

            var capFiles = Enumerable.Range(0, 5001)
                .Select(i => new EvidenceFile { RelPath = TaskPrefix + "f" + i }).ToList();
            capFiles.Add(new EvidenceFile { RelPath = "C/Windows/Prefetch/a.pf" });
            capFiles.Add(new EvidenceFile { RelPath = "D/Windows/System32/Tasks/x" });
            capFiles.Add(new EvidenceFile { RelPath = "D/Windows/System32/Tasks/y" });
            warnings.Clear();
            WindowsTree capTree = WindowsTreeIntake.Inspect("", capFiles, warnings);
            if (capTree == null || capTree.ScheduledTaskFiles.Count != 5000 ||
                !warnings.Any(w => w.Contains("5,000") && w.Contains("skipped 1")) ||
                !warnings.Any(w => w.Contains("Scheduled tasks on other volumes skipped: 2")))
                return false;

            string staged = ArchiveIntake.LongPathFolder + "/k/MyTask";
            string restored = "uploads/auto/C%00253A/Windows/System32/Tasks/Sub/MyTask";
            warnings.Clear();
            WindowsTree stagedTree = WindowsTreeIntake.Inspect("",
                new[] { new EvidenceFile { RelPath = "uploads/auto/C%00253A/Windows/Prefetch/a.pf" }, new EvidenceFile { RelPath = staged } },
                warnings, new Dictionary<string, string> { { staged, restored } });
            if (stagedTree == null || stagedTree.ScheduledTaskFiles.Count != 1 ||
                stagedTree.ScheduledTaskFiles[0].OriginalPath != restored ||
                stagedTree.ScheduledTaskFiles[0].RelativePath != @"Windows\System32\Tasks\Sub\MyTask")
                return false;

            // Without a relocation index, dropped __longpath__ task files must be counted in the warning.
            string lostTask = ArchiveIntake.LongPathFolder + "/" + new string('a', 24) + "/DeepSubTask";
            string lostEvtx = ArchiveIntake.LongPathFolder + "/" + new string('b', 24) + "/Security.evtx";
            warnings.Clear();
            WindowsTree lostTaskOnly = WindowsTreeIntake.Inspect("",
                new[] { new EvidenceFile { RelPath = "C/Windows/Prefetch/a.pf" }, new EvidenceFile { RelPath = lostTask } },
                warnings);
            if (lostTaskOnly == null || lostTaskOnly.ScheduledTaskFiles.Count != 0 ||
                warnings.Count != 1 || !warnings[0].Contains(ArchiveIntake.LongPathFolder) || !warnings[0].StartsWith("1 ", StringComparison.Ordinal))
                return false;

            warnings.Clear();
            WindowsTree lostMixed = WindowsTreeIntake.Inspect("",
                new[] { new EvidenceFile { RelPath = "C/Windows/Prefetch/a.pf" }, new EvidenceFile { RelPath = lostTask }, new EvidenceFile { RelPath = lostEvtx } },
                warnings);
            if (lostMixed == null || warnings.Count != 1 ||
                !warnings[0].Contains(ArchiveIntake.LongPathFolder) || !warnings[0].StartsWith("2 ", StringComparison.Ordinal))
                return false;

            // Top-level Windows/System32/Tasks/ files relocated without an index can still recover via sibling folder hash.
            string topTaskOrig = "C/Windows/System32/Tasks/TopTask";
            string topTaskMoved = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(topTaskOrig) + "/TopTask";
            warnings.Clear();
            WindowsTree recoveredTask = WindowsTreeIntake.Inspect("",
                new[] { new EvidenceFile { RelPath = "C/Windows/System32/winevt/Logs/System.evtx" }, new EvidenceFile { RelPath = topTaskMoved } },
                warnings);
            return recoveredTask != null && warnings.Count == 0 &&
                recoveredTask.ScheduledTaskFiles.Count == 1 &&
                recoveredTask.ScheduledTaskFiles[0].OriginalPath == topTaskOrig;
        }

        private static bool TreeTask_IntakePrecedence()
        {
            string[] disguised =
            {
                TaskPrefix + "Vendor/Windows/Prefetch/example.pf",
                TaskPrefix + "Vendor/Windows/System32/config/SYSTEM",
                TaskPrefix + "Vendor/Windows/System32/sru/SRUDB.dat",
                TaskPrefix + "Vendor/Windows/AppCompat/Programs/Amcache.hve",
                TaskPrefix + "Vendor/Windows/System32/winevt/Logs/Security.evtx",
                TaskPrefix + "Vendor/C/$MFT",
                TaskPrefix + "Vendor/$MFT",
                TaskPrefix + "Users/alice/Desktop/shortcut.lnk",
                TaskPrefix + "Users/alice/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/1.automaticDestinations-ms"
            };

            var warnings = new List<string>();
            List<EvidenceFile> taskOnly = disguised.Select(p => new EvidenceFile { RelPath = p }).ToList();
            if (WindowsTreeIntake.Inspect("", taskOnly, warnings) != null) return false;

            var competing = disguised.Take(5).Select(p => new EvidenceFile { RelPath = p }).ToList();
            competing.Add(new EvidenceFile { RelPath = "D/Windows/System32/winevt/Logs/System.evtx" });
            warnings.Clear();
            WindowsTree compTree = WindowsTreeIntake.Inspect("", competing, warnings);
            if (compTree == null || compTree.EventLogs.Count != 1 ||
                !compTree.EventLogs[0].Value.Contains(@"D\Windows\") ||
                compTree.PrefetchFiles.Count != 0 || compTree.SystemHivePath != null ||
                compTree.SrumPath != null || compTree.AmcachePath != null ||
                compTree.ScheduledTaskFiles.Count != 0 ||
                !warnings.Any(w => w.Contains("Scheduled tasks on other volumes skipped: 5")) ||
                warnings.Any(w => w.Contains("more than one Windows installation")))
                return false;

            var sameVol = disguised.Select(p => new EvidenceFile { RelPath = p }).ToList();
            sameVol.Add(new EvidenceFile { RelPath = "C/Windows/Prefetch/real.pf" });
            warnings.Clear();
            WindowsTree sameTree = WindowsTreeIntake.Inspect("", sameVol, warnings);
            return sameTree != null && warnings.Count == 0 &&
                sameTree.PrefetchFiles.Count == 1 && sameTree.PrefetchFiles[0].EndsWith("real.pf", StringComparison.OrdinalIgnoreCase) &&
                sameTree.SystemHivePath == null && sameTree.SrumPath == null && sameTree.AmcachePath == null &&
                sameTree.EventLogs.Count == 0 && sameTree.MftPath == null &&
                sameTree.LnkFiles.Count == 0 && sameTree.JumpListFiles.Count == 0 &&
                sameTree.ScheduledTaskFiles.Count == disguised.Length;
        }

        private static bool TreeTask_ZipFolderAndGuidedHunt()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            CaseData zipCase = null;
            CaseData folderCase = null;
            try
            {
                string zip = Path.Combine(root, "t.zip");
                string pref = "uploads/auto/C%3A/Windows/Prefetch/a.pf";
                string evilEntry = "uploads/auto/C%3A/Windows/System32/Tasks/S/Evil";
                string benignEntry = "uploads/auto/C%3A/Windows/System32/Tasks/Benign";
                byte[] evilBytes = TaskBytesWithBom(Encoding.Unicode,
                    MakeSimpleTaskXml(@"\S\Evil", @"C:\Users\Public\run.exe", "-silent", "UserId", "S-1-5-18"));
                byte[] benignBytes = new UTF8Encoding(false).GetBytes(
                    MakeSimpleTaskXml(@"\Benign", @"C:\Windows\System32\defrag.exe", "-c", "UserId", "S-1-5-18",
                        null, null, null, null, null, false));
                using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, pref, new byte[] { 1 });
                    WriteTaskZipEntry(archive, evilEntry, evilBytes);
                    WriteTaskZipEntry(archive, benignEntry, benignBytes);
                }

                zipCase = CaseManager.LoadCase(zip);
                if (!VerifyTreeTaskHunt(zipCase)) return false;

                string folder = Path.Combine(root, "f");
                ZipFile.ExtractToDirectory(zip, folder);
                folderCase = CaseManager.LoadCaseFromFolder(folder);
                return VerifyTreeTaskHunt(folderCase);
            }
            finally
            {
                if (zipCase != null) CaseManager.RemoveCase(zipCase);
                if (folderCase != null) CaseManager.RemoveCase(folderCase);
                TryDeleteDir(root);
            }
        }

        private static bool VerifyTreeTaskHunt(CaseData data)
        {
            if (data == null || data.WindowsTree == null) return false;
            data.FactStore = FactStore.BuildFromCase(data);
            List<Fact> taskFacts = data.FactStore.Facts.Where(f => f.Source == "ScheduledTask").ToList();
            if (taskFacts.Count != 2) return false;
            Fact evilFact = taskFacts.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\Users\Public\run.exe");
            Fact benignFact = taskFacts.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\Windows\System32\defrag.exe");
            if (evilFact == null || benignFact == null) return false;
            if (!evilFact.Id.StartsWith("TreeTask_", StringComparison.Ordinal) ||
                TaskEntity(evilFact, "TaskName") != @"\S\Evil")
                return false;

            GuidedHuntResult hunt = GuidedHuntPack.Evaluate(data, true);
            GuidedHuntRuleMatch rule = hunt.RuleMatches.FirstOrDefault(m => m.Id == "GH-TASK-001");
            return rule != null && rule.Severity == "High" &&
                rule.FactIds.Contains(evilFact.Id) && !rule.FactIds.Contains(benignFact.Id);
        }
    }
}
#endif
