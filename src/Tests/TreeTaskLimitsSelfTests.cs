#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeTask_CaseLimits()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                return CheckTaskCaseByteLimit(root) && CheckTaskCaseFactLimit(root) && CheckTaskCaseTextBudget(root);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool CheckTaskCaseByteLimit(string root)
        {
            string baseXml = MakeSimpleTaskXml(@"\Pad", @"C:\a.exe", "", "UserId", "", null, null, null, null, null, false);
            int padLen = (1024 * 1024) - baseXml.Length;
            string exactOneMib = baseXml + new string(' ', padLen);
            string file = Path.Combine(root, "one_mib");
            File.WriteAllBytes(file, new UTF8Encoding(false).GetBytes(exactOneMib));
            var tree = new WindowsTree();
            for (int i = 0; i < 66; i++)
                tree.ScheduledTaskFiles.Add(new TreeTaskFile { FilePath = file, OriginalPath = TaskPrefix + "B" + i, RelativePath = @"Windows\System32\Tasks\B" + i });
            var data = new CaseData { ExtractPath = root, WindowsTree = tree };
            int count = FactStore.BuildFromCase(data).Facts.Count(f => f.Source == "ScheduledTask");
            return count == 64 && data.LoadWarnings.Any(w => w.Contains("case byte limit: 2"));
        }

        private static bool CheckTaskCaseFactLimit(string root)
        {
            string oneXml = MakeSimpleTaskXml(@"\O", @"C:\a.exe", "", "UserId", "", null, null, null, null, null, false);
            string oneFile = Path.Combine(root, "f1");
            File.WriteAllBytes(oneFile, new UTF8Encoding(false).GetBytes(oneXml));
            var sb = new StringBuilder("<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\M</URI></RegistrationInfo><Actions>");
            for (int i = 0; i < 32; i++) sb.Append("<Exec><Command>C:\\a.exe</Command></Exec>");
            sb.Append("</Actions></Task>");
            string batchFile = Path.Combine(root, "f32");
            File.WriteAllBytes(batchFile, new UTF8Encoding(false).GetBytes(sb.ToString()));

            var tree = new WindowsTree();
            tree.ScheduledTaskFiles.Add(new TreeTaskFile { FilePath = oneFile, OriginalPath = TaskPrefix + "O", RelativePath = @"Windows\System32\Tasks\O" });
            for (int i = 0; i < 626; i++)
                tree.ScheduledTaskFiles.Add(new TreeTaskFile { FilePath = batchFile, OriginalPath = TaskPrefix + "M" + i, RelativePath = @"Windows\System32\Tasks\M" + i });
            var data = new CaseData { ExtractPath = root, WindowsTree = tree };
            int count = FactStore.BuildFromCase(data).Facts.Count(f => f.Source == "ScheduledTask");
            string warn = data.LoadWarnings.FirstOrDefault(w => w.StartsWith("Scheduled task load", StringComparison.Ordinal)) ?? "";
            return count == 20000 && warn.Contains("fact limit: 1") && warn.Contains("files beyond fact limit: 1");
        }

        private static bool CheckTaskCaseTextBudget(string root)
        {
            string xml = MakeSimpleTaskXml(@"\BigAuth", @"C:\a.exe", "", "UserId", "", new string('A', 200000), null, null, null, null, false);
            string file = Path.Combine(root, "tb");
            File.WriteAllBytes(file, new UTF8Encoding(false).GetBytes(xml));
            var tree = new WindowsTree();
            for (int i = 0; i < 50; i++)
                tree.ScheduledTaskFiles.Add(new TreeTaskFile { FilePath = file, OriginalPath = TaskPrefix + "T" + i, RelativePath = @"Windows\System32\Tasks\T" + i });
            var data = new CaseData { ExtractPath = root, WindowsTree = tree };
            int count = FactStore.BuildFromCase(data).Facts.Count(f => f.Source == "ScheduledTask");
            if (!(count > 0 && count < 50 && data.LoadWarnings.Any(w => w.Contains("text budget:"))))
                return false;

            // RawRef and SourceFile must also be charged to the 16 MiB text budget:
            // 32 actions with a 100k-char OriginalPath cost ~6.4 MiB for TaskFile alone,
            // but ~19.2 MiB when TaskFile + SourceFile + RawRef are all counted.
            var sb = new StringBuilder("<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\LongRef</URI></RegistrationInfo><Actions>");
            for (int i = 0; i < 32; i++) sb.Append("<Exec><Command>C:\\a.exe</Command></Exec>");
            sb.Append("</Actions></Task>");
            string longRefFile = Path.Combine(root, "tb_ref");
            File.WriteAllBytes(longRefFile, new UTF8Encoding(false).GetBytes(sb.ToString()));
            var tree2 = new WindowsTree();
            tree2.ScheduledTaskFiles.Add(new TreeTaskFile
            {
                FilePath = longRefFile,
                OriginalPath = TaskPrefix + new string('P', 100000),
                RelativePath = @"Windows\System32\Tasks\LongRef"
            });
            var data2 = new CaseData { ExtractPath = root, WindowsTree = tree2 };
            int count2 = FactStore.BuildFromCase(data2).Facts.Count(f => f.Source == "ScheduledTask");
            return count2 > 0 && count2 < 32 && data2.LoadWarnings.Any(w => w.Contains("text budget:"));
        }

        private static bool TreeTask_LargeUriStringReuse()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                // Live: 1 MiB URI with 2,000 Exec actions hits the 16 MiB UTF-16 text budget after 3 facts
                // while still reusing RawRef, TaskName, and User string instances across emitted facts.
                string bigUri = "\\" + new string('U', 1024 * 1024);
                var sb = new StringBuilder(bigUri.Length + 2000 * 44 + 256);
                sb.Append("<Tasks><Task xmlns=\"").Append(TaskNs).Append("\"><RegistrationInfo><URI> ").Append(bigUri)
                    .Append(" </URI></RegistrationInfo><Principals><Principal><UserId> NT AUTHORITY\\SYSTEM </UserId></Principal></Principals><Actions>");
                for (int i = 0; i < 2000; i++) sb.Append("<Exec><Command>C:\\a.exe</Command></Exec>");
                sb.Append("</Actions></Task></Tasks>");
                string bigLivePath = Path.Combine(root, "big_live.xml");
                File.WriteAllText(bigLivePath, sb.ToString(), new UTF8Encoding(false));

                var warnings = new List<string>();
                List<Fact> liveFacts = ScheduledTaskNormalizer.ToFacts(bigLivePath, warnings);
                if (liveFacts.Count != 3 || warnings.Count != 1 ||
                    warnings[0] != ArtifactNames.ScheduledTasksXml + ": text budget reached; 1997 live task facts not created.")
                    return false;
                string expectedRawRef = ArtifactNames.ScheduledTasksXml + ":  " + bigUri + " ";
                bool liveReuseOk =
                    liveFacts[0].RawRef == expectedRawRef &&
                    TaskEntity(liveFacts[0], "TaskName") == bigUri &&
                    TaskEntity(liveFacts[0], "User") == @"NT AUTHORITY\SYSTEM" &&
                    ReferenceEquals(liveFacts[0].RawRef, liveFacts[2].RawRef) &&
                    ReferenceEquals(TaskEntity(liveFacts[0], "TaskName"), TaskEntity(liveFacts[2], "TaskName")) &&
                    ReferenceEquals(TaskEntity(liveFacts[0], "User"), TaskEntity(liveFacts[2], "User"));
                if (!liveReuseOk) return false;

                // Below-budget multi-action case verified directly against FrozenMainScheduledTaskNormalizer for identical output + reuse.
                string medUri = "\\" + new string('M', 4096);
                var medSb = new StringBuilder("<Tasks><Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI> " + medUri +
                    " </URI></RegistrationInfo><Principals><Principal><UserId> CONTOSO\\u </UserId></Principal></Principals><Actions>");
                for (int i = 0; i < 200; i++) medSb.Append("<Exec><Command>C:\\m").Append(i).Append(".exe</Command></Exec>");
                medSb.Append("</Actions></Task></Tasks>");
                string medPath = Path.Combine(root, "med_live.xml");
                File.WriteAllText(medPath, medSb.ToString(), new UTF8Encoding(false));
                List<Fact> medFacts = CompareLiveWithMain(medPath);
                if (medFacts == null || medFacts.Count != 200 ||
                    !ReferenceEquals(medFacts[0].RawRef, medFacts[199].RawRef) ||
                    !ReferenceEquals(TaskEntity(medFacts[0], "TaskName"), TaskEntity(medFacts[199], "TaskName")) ||
                    !ReferenceEquals(TaskEntity(medFacts[0], "User"), TaskEntity(medFacts[199], "User")))
                    return false;

                // Tree: shared per-task string instances AND text budget still counts what every fact holds.
                string treeUri = "\\" + new string('T', 300000);
                var treeSb = new StringBuilder("<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><Author>ADMIN</Author>" +
                    "<Date>2024-01-01T00:00:00</Date><URI>" + treeUri + "</URI></RegistrationInfo>" +
                    "<Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals><Actions>");
                for (int i = 0; i < 32; i++) treeSb.Append("<Exec><Command>C:\\t").Append(i).Append(".exe</Command></Exec>");
                treeSb.Append("</Actions></Task>");
                var tree = new WindowsTree();
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "big_tree", TaskPrefix + "BigTree",
                    new UTF8Encoding(false).GetBytes(treeSb.ToString())));
                var treeData = new CaseData { ExtractPath = root, WindowsTree = tree };
                List<Fact> treeFacts = FactStore.BuildFromCase(treeData).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                return treeFacts.Count > 1 && treeFacts.Count < 32 &&
                    treeData.LoadWarnings.Any(w => w.Contains("text budget:")) &&
                    ReferenceEquals(TaskEntity(treeFacts[0], "TaskName"), TaskEntity(treeFacts[1], "TaskName")) &&
                    ReferenceEquals(TaskEntity(treeFacts[0], "User"), TaskEntity(treeFacts[1], "User")) &&
                    ReferenceEquals(TaskEntity(treeFacts[0], "TaskAuthor"), TaskEntity(treeFacts[1], "TaskAuthor")) &&
                    ReferenceEquals(TaskEntity(treeFacts[0], "TaskRegistered"), TaskEntity(treeFacts[1], "TaskRegistered")) &&
                    ReferenceEquals(treeFacts[0].SourceFile, treeFacts[1].SourceFile) &&
                    ReferenceEquals(treeFacts[0].ParserNote, treeFacts[1].ParserNote);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeTask_LiveTextBudget()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                // 1. Nested <Task> elements around a 1 MiB URI plus a trailing small task: stops at 3 facts (18 not created).
                string nestedDir = Path.Combine(root, "nested_1m");
                Directory.CreateDirectory(nestedDir);
                string nestedUri = "\\" + new string('N', 1024 * 1024);
                var nestedSb = new StringBuilder(nestedUri.Length + 1024);
                nestedSb.Append("<Tasks>");
                for (int i = 0; i < 20; i++) nestedSb.Append("<Task xmlns=\"").Append(TaskNs).Append("\">");
                nestedSb.Append("<RegistrationInfo><URI>").Append(nestedUri).Append("</URI></RegistrationInfo>")
                    .Append("<Actions><Exec><Command>C:\\nested.exe</Command></Exec></Actions>");
                for (int i = 0; i < 20; i++) nestedSb.Append("</Task>");
                nestedSb.Append("<Task xmlns=\"").Append(TaskNs).Append("\"><RegistrationInfo><URI>\\AfterBudget</URI></RegistrationInfo>")
                    .Append("<Actions><Exec><Command>C:\\after.exe</Command></Exec></Actions></Task></Tasks>");
                File.WriteAllText(Path.Combine(nestedDir, ArtifactNames.ScheduledTasksXml), nestedSb.ToString(), new UTF8Encoding(false));
                var nestedCase = new CaseData { ExtractPath = nestedDir };
                List<Fact> nestedFacts = FactStore.BuildFromCase(nestedCase).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                if (nestedFacts.Count != 3 ||
                    nestedFacts[0].Id != "ScheduledTask_0" || nestedFacts[2].Id != "ScheduledTask_2" ||
                    nestedFacts.Any(f => TaskEntity(f, "TaskName") != nestedUri) ||
                    nestedFacts.Sum(f => ScheduledTaskXmlReader.FactTextCost(f)) > 16L * 1024 * 1024 ||
                    !nestedCase.LoadWarnings.Contains(ArtifactNames.ScheduledTasksXml + ": text budget reached; 18 live task facts not created."))
                    return false;

                // 2. Nested <Task> elements around an 8.5 MiB URI (>16 MiB per fact): 0 facts created, 20 skipped.
                string hugeNestedDir = Path.Combine(root, "nested_huge");
                Directory.CreateDirectory(hugeNestedDir);
                string hugeUri = "\\" + new string('H', 8912896);
                var hugeNestedSb = new StringBuilder(hugeUri.Length + 1024);
                hugeNestedSb.Append("<Tasks>");
                for (int i = 0; i < 20; i++) hugeNestedSb.Append("<Task xmlns=\"").Append(TaskNs).Append("\">");
                hugeNestedSb.Append("<RegistrationInfo><URI>").Append(hugeUri).Append("</URI></RegistrationInfo>")
                    .Append("<Actions><Exec><Command>C:\\h.exe</Command></Exec></Actions>");
                for (int i = 0; i < 20; i++) hugeNestedSb.Append("</Task>");
                hugeNestedSb.Append("</Tasks>");
                File.WriteAllText(Path.Combine(hugeNestedDir, ArtifactNames.ScheduledTasksXml), hugeNestedSb.ToString(), new UTF8Encoding(false));
                var hugeNestedCase = new CaseData { ExtractPath = hugeNestedDir };
                List<Fact> hugeNestedFacts = FactStore.BuildFromCase(hugeNestedCase).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                if (hugeNestedFacts.Count != 0 ||
                    !hugeNestedCase.LoadWarnings.Contains(ArtifactNames.ScheduledTasksXml + ": text budget reached; 20 live task facts not created."))
                    return false;

                // 3. Large URI (1 MiB) with 20,000 Exec actions + non-Exec/blank Exec actions that must not be counted.
                string manyDir = Path.Combine(root, "many_1m");
                Directory.CreateDirectory(manyDir);
                string manyUri = "\\" + new string('M', 1024 * 1024);
                var manySb = new StringBuilder(manyUri.Length + 20000 * 44 + 512);
                manySb.Append("<Tasks><Task xmlns=\"").Append(TaskNs).Append("\"><RegistrationInfo><URI>").Append(manyUri)
                    .Append("</URI></RegistrationInfo><Actions>");
                for (int i = 0; i < 20000; i++) manySb.Append("<Exec><Command>C:\\a.exe</Command></Exec>");
                for (int i = 0; i < 5; i++) manySb.Append("<Exec><Command>   </Command></Exec><ComHandler/>");
                manySb.Append("</Actions></Task></Tasks>");
                File.WriteAllText(Path.Combine(manyDir, ArtifactNames.ScheduledTasksXml), manySb.ToString(), new UTF8Encoding(false));
                var manyCase = new CaseData { ExtractPath = manyDir };
                List<Fact> manyFacts = FactStore.BuildFromCase(manyCase).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                if (manyFacts.Count != 3 ||
                    !ReferenceEquals(manyFacts[0].RawRef, manyFacts[2].RawRef) ||
                    !ReferenceEquals(TaskEntity(manyFacts[0], "TaskName"), TaskEntity(manyFacts[2], "TaskName")) ||
                    manyCase.LoadWarnings.Count != 1 ||
                    manyCase.LoadWarnings[0] != ArtifactNames.ScheduledTasksXml + ": text budget reached; 19997 live task facts not created.")
                    return false;

                // 4. Huge URI (8.5 MiB) with 5,000 Exec actions: 0 facts created, 5,000 skipped.
                string hugeManyDir = Path.Combine(root, "many_huge");
                Directory.CreateDirectory(hugeManyDir);
                var hugeManySb = new StringBuilder(hugeUri.Length + 5000 * 44 + 256);
                hugeManySb.Append("<Tasks><Task xmlns=\"").Append(TaskNs).Append("\"><RegistrationInfo><URI>").Append(hugeUri)
                    .Append("</URI></RegistrationInfo><Actions>");
                for (int i = 0; i < 5000; i++) hugeManySb.Append("<Exec><Command>C:\\a.exe</Command></Exec>");
                hugeManySb.Append("</Actions></Task></Tasks>");
                File.WriteAllText(Path.Combine(hugeManyDir, ArtifactNames.ScheduledTasksXml), hugeManySb.ToString(), new UTF8Encoding(false));
                var hugeManyCase = new CaseData { ExtractPath = hugeManyDir };
                List<Fact> hugeManyFacts = FactStore.BuildFromCase(hugeManyCase).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                if (hugeManyFacts.Count != 0 ||
                    hugeManyCase.LoadWarnings.Count != 1 ||
                    hugeManyCase.LoadWarnings[0] != ArtifactNames.ScheduledTasksXml + ": text budget reached; 5000 live task facts not created.")
                    return false;

                // 5. Below the budget matches main identically (and a huge-URI task with no valid Exec does not trip the budget).
                string boundaryUri = "\\" + new string('B', 400000);
                var belowSb = new StringBuilder(hugeUri.Length + boundaryUri.Length + 1024);
                belowSb.Append("<Tasks><Task xmlns=\"").Append(TaskNs).Append("\"><RegistrationInfo><URI>").Append(hugeUri)
                    .Append("</URI></RegistrationInfo><Actions><ComHandler/><Exec><Command>   </Command></Exec></Actions></Task>")
                    .Append("<Task xmlns=\"").Append(TaskNs).Append("\"><RegistrationInfo><URI>").Append(boundaryUri)
                    .Append("</URI></RegistrationInfo><Actions>");
                for (int i = 0; i < 10; i++) belowSb.Append("<Exec><Command>C:\\b.exe</Command></Exec>");
                belowSb.Append("</Actions></Task></Tasks>");
                string belowPath = Path.Combine(root, "below_budget.xml");
                File.WriteAllText(belowPath, belowSb.ToString(), new UTF8Encoding(false));
                List<Fact> belowFacts = CompareLiveWithMain(belowPath);
                if (belowFacts == null || belowFacts.Count != 10)
                    return false;

                var overSb = new StringBuilder(boundaryUri.Length + 1024);
                overSb.Append("<Tasks><Task xmlns=\"").Append(TaskNs).Append("\"><RegistrationInfo><URI>").Append(boundaryUri)
                    .Append("</URI></RegistrationInfo><Actions>");
                for (int i = 0; i < 11; i++) overSb.Append("<Exec><Command>C:\\b.exe</Command></Exec>");
                overSb.Append("</Actions></Task></Tasks>");
                string overPath = Path.Combine(root, "over_by_one.xml");
                File.WriteAllText(overPath, overSb.ToString(), new UTF8Encoding(false));
                var overWarnings = new List<string>();
                List<Fact> overFacts = ScheduledTaskNormalizer.ToFacts(overPath, overWarnings);
                List<Fact> expectedPrefix = FrozenMainScheduledTaskNormalizer.ToFacts(overPath).Take(10).ToList();
                return overFacts.Count == 10 &&
                    overWarnings.Count == 1 &&
                    overWarnings[0] == ArtifactNames.ScheduledTasksXml + ": text budget reached; 1 live task facts not created." &&
                    TaskFactsMatch(expectedPrefix, overFacts);
            }
            finally { TryDeleteDir(root); }
        }
    }
}
#endif
