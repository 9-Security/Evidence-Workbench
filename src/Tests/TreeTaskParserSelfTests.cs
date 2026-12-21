#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeTask_EncodingsAndMetadata()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var tree = new WindowsTree();
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                string defragOrig = TaskPrefix + "Microsoft/Windows/Defrag/ScheduledDefrag";
                string defragXml = MakeSimpleTaskXml(@"\Microsoft\Windows\Defrag\ScheduledDefrag",
                    @"C:\Windows\System32\defrag.exe", "-c -h", "UserId", "S-1-5-18",
                    @"CONTOSO\admin", "2021-02-03T04:05:06", false, true, @"C:\Windows\System32", true, "UTF-16");
                TreeTaskFile f1 = WriteTreeTask(root, "t1", defragOrig, TaskBytesWithBom(Encoding.Unicode, defragXml));
                tree.ScheduledTaskFiles.Add(f1);

                string sneakyOrig = TaskPrefix + "Custom/Sneaky";
                string longArgs = new string('x', 310);
                string sneakyXml = MakeSimpleTaskXml(null, @"C:\Tools\a.exe", longArgs, "GroupId", @"BUILTIN\Users",
                    null, null, true, false, null, false);
                TreeTaskFile f2 = WriteTreeTask(root, "t2", sneakyOrig, new UTF8Encoding(false).GetBytes(sneakyXml));
                tree.ScheduledTaskFiles.Add(f2);

                string copiedOrig = TaskPrefix + "CopiedTask";
                string copiedXml = MakeSimpleTaskXml(@"\Microsoft\Windows\Update\Legit", @"C:\Tools\b.exe", "", "UserId", "S-1-5-18",
                    null, null, null, null, null, true, "UTF-16");
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "t3", copiedOrig, TaskBytesWithBom(Encoding.BigEndianUnicode, copiedXml)));

                string noBomOrig = TaskPrefix + "CaseCheck/MyTask";
                string noBomXml = MakeSimpleTaskXml(@"casecheck\mytask", @"C:\Tools\c.exe", "", "UserId", "S-1-5-18",
                    null, null, null, null, null, false);
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "t4", noBomOrig, new UnicodeEncoding(false, false).GetBytes(noBomXml)));

                var mftStamp = new DateTime(2023, 6, 7, 8, 9, 10, DateTimeKind.Utc);
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\" + f1.RelativePath, StdModified = mftStamp });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\" + f2.RelativePath, StdModified = mftStamp });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\" + f2.RelativePath, StdModified = mftStamp.AddHours(1) });

                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                return facts.Count == 4 && data.LoadWarnings.Count == 0 &&
                    VerifyDefragTaskFact(facts[0], defragOrig, mftStamp) &&
                    VerifySneakyTaskFact(facts[1], sneakyOrig, File.GetLastWriteTimeUtc(f2.FilePath)) &&
                    VerifyMismatchAndNoBomFacts(facts[2], facts[3], copiedOrig);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyDefragTaskFact(Fact f, string orig, DateTime mftStamp)
        {
            return f.Id == "TreeTask_0" && f.Action == "Scheduled" && f.Time == mftStamp &&
                f.TimeKind == FactTimeMetadata.MetadataTimeKind && f.TimeConfidence == FactTimeMetadata.UnknownConfidence &&
                f.ParseLevel == FactProvenanceMetadata.StructuredXmlParseLevel &&
                f.SourceFile == orig && f.RawRef == orig + "#action=0" && f.Details == "-c -h" && !f.FallbackUsed &&
                f.ParserNote.Contains("$MFT") && f.ParserNote.Contains("modification time of the task file") &&
                f.ParserNote.Contains("does not prove that the task ran") &&
                TaskEntity(f, "Path") == @"C:\Windows\System32\defrag.exe" &&
                TaskEntity(f, "TaskName") == @"\Microsoft\Windows\Defrag\ScheduledDefrag" &&
                TaskEntity(f, "User") == "S-1-5-18" && TaskEntity(f, "TaskAuthor") == @"CONTOSO\admin" &&
                TaskEntity(f, "TaskRegistered") == "2021-02-03T04:05:06" &&
                TaskEntity(f, "WorkingDirectory") == @"C:\Windows\System32" && TaskEntity(f, "TaskFile") == orig &&
                TaskEntity(f, "TaskHidden") == null && TaskEntity(f, "TaskEnabled") == null &&
                TaskEntity(f, "TaskUriMismatch") == null;
        }

        private static bool VerifySneakyTaskFact(Fact f, string orig, DateTime fsStamp)
        {
            return f.Id == "TreeTask_1" && f.Time == fsStamp && f.FallbackUsed &&
                f.ParserNote.Contains("tree filesystem") && f.ParserNote.Contains("file path") &&
                f.Details.Length == 300 && f.Details == new string('x', 297) + "..." &&
                TaskEntity(f, "Path") == @"C:\Tools\a.exe" && TaskEntity(f, "TaskName") == @"\Custom\Sneaky" &&
                TaskEntity(f, "User") == @"BUILTIN\Users" && TaskEntity(f, "TaskHidden") == "true" &&
                TaskEntity(f, "TaskEnabled") == "false" && TaskEntity(f, "TaskFile") == orig &&
                TaskEntity(f, "TaskUriMismatch") == null && TaskEntity(f, "TaskAuthor") == null &&
                TaskEntity(f, "TaskRegistered") == null && TaskEntity(f, "WorkingDirectory") == null;
        }

        private static bool VerifyMismatchAndNoBomFacts(Fact copied, Fact noBom, string copiedOrig)
        {
            return copied.Id == "TreeTask_2" && TaskEntity(copied, "TaskName") == @"\Microsoft\Windows\Update\Legit" &&
                TaskEntity(copied, "TaskUriMismatch") == "true" && TaskEntity(copied, "TaskFile") == copiedOrig &&
                noBom.Id == "TreeTask_3" && TaskEntity(noBom, "TaskName") == @"casecheck\mytask" &&
                TaskEntity(noBom, "TaskUriMismatch") == null;
        }

        private static bool TreeTask_ActionsAndComHandler()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var tree = new WindowsTree();
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                string multiXml = "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\Multi</URI></RegistrationInfo><Actions>" +
                    "<Exec><Command>C:\\a.exe</Command></Exec>" +
                    "<ComHandler><ClassId>{00000000-0000-0000-0000-000000000001}</ClassId></ComHandler>" +
                    "<Exec><Command>C:\\b.exe</Command><Arguments>-v</Arguments></Exec>" +
                    "<ShowMessage><Title>t</Title><Body>b</Body></ShowMessage>" +
                    "</Actions></Task>";
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "m", TaskPrefix + "Multi", new UTF8Encoding(false).GetBytes(multiXml)));

                string comOnlyXml = "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\ComOnly</URI></RegistrationInfo><Actions>" +
                    "<ComHandler><ClassId>{00000000-0000-0000-0000-000000000002}</ClassId></ComHandler></Actions></Task>";
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "c", TaskPrefix + "ComOnly", new UTF8Encoding(false).GetBytes(comOnlyXml)));

                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "bare", TaskPrefix + "BareTask", new UTF8Encoding(false).GetBytes("<Task xmlns=\"" + TaskNs + "\"/>")));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "ea", TaskPrefix + "EmptyActions", new UTF8Encoding(false).GetBytes("<Task xmlns=\"" + TaskNs + "\"><Actions/></Task>")));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "be", TaskPrefix + "BlankExec", new UTF8Encoding(false).GetBytes("<Task xmlns=\"" + TaskNs + "\"><Actions><Exec><Command>   </Command></Exec></Actions></Task>")));
                string comAndBlankExecXml = "<Task xmlns=\"" + TaskNs + "\"><Actions>" +
                    "<ComHandler><ClassId>{00000000-0000-0000-0000-000000000003}</ClassId></ComHandler>" +
                    "<Exec/></Actions></Task>";
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "cbe", TaskPrefix + "ComAndBlankExec", new UTF8Encoding(false).GetBytes(comAndBlankExecXml)));
                string validAndBlankExecXml = "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\ValidAndBlank</URI></RegistrationInfo><Actions>" +
                    "<Exec><Command>C:\\ok.exe</Command></Exec><Exec><Command>  </Command></Exec></Actions></Task>";
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "vbe", TaskPrefix + "ValidAndBlank", new UTF8Encoding(false).GetBytes(validAndBlankExecXml)));

                var manySb = new StringBuilder("<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\Many</URI></RegistrationInfo><Actions>");
                for (int i = 0; i < 35; i++) manySb.Append("<Exec><Command>C:\\e").Append(i).Append(".exe</Command></Exec>");
                manySb.Append("</Actions></Task>");
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "n", TaskPrefix + "Many", new UTF8Encoding(false).GetBytes(manySb.ToString())));

                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(item => item.Source == "ScheduledTask").ToList();
                List<string> skipWarnings = data.LoadWarnings.Where(item => item.StartsWith("Scheduled task load skips and issues:", StringComparison.Ordinal)).ToList();
                List<string> nonExecWarnings = data.LoadWarnings.Where(item => item.Contains("non-Exec actions")).ToList();
                if (facts.Count != 35 || data.LoadWarnings.Count != 2 || skipWarnings.Count != 1 || nonExecWarnings.Count != 1)
                    return false;
                string skipWarn = skipWarnings[0];
                bool mixedOk = facts[0].RawRef == TaskPrefix + "Multi#action=0" && facts[1].RawRef == TaskPrefix + "Multi#action=2" &&
                    facts[2].RawRef == TaskPrefix + "ValidAndBlank#action=0" && TaskEntity(facts[2], "Path") == @"C:\ok.exe" &&
                    facts[0].ParserNote.Contains("2 non-Exec action(s)") && facts[0].ParserNote.Contains("ComHandler") &&
                    facts[1].ParserNote.Contains("2 non-Exec action(s)") && facts[1].ParserNote.Contains("ShowMessage") &&
                    facts[3].ParserNote.Contains("32-action limit") &&
                    skipWarn.Contains("tasks without actions: 2") && skipWarn.Contains("Exec actions without command: 3") &&
                    skipWarn.Contains("action limit: 3") && !skipWarn.Contains("ComOnly") &&
                    nonExecWarnings[0] == "1 scheduled task has only COM handler or other non-Exec actions and gives no fact.";
                if (!mixedOk) return false;

                var tree2 = new WindowsTree();
                var data2 = new CaseData { ExtractPath = root, WindowsTree = tree2 };
                string msgOnlyXml = "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\MsgOnly</URI></RegistrationInfo><Actions>" +
                    "<ShowMessage><Title>t</Title><Body>b</Body></ShowMessage></Actions></Task>";
                tree2.ScheduledTaskFiles.Add(WriteTreeTask(root, "m2", TaskPrefix + "Multi", new UTF8Encoding(false).GetBytes(multiXml)));
                tree2.ScheduledTaskFiles.Add(WriteTreeTask(root, "c2", TaskPrefix + "ComOnly", new UTF8Encoding(false).GetBytes(comOnlyXml)));
                tree2.ScheduledTaskFiles.Add(WriteTreeTask(root, "s2", TaskPrefix + "MsgOnly", new UTF8Encoding(false).GetBytes(msgOnlyXml)));
                List<Fact> facts2 = FactStore.BuildFromCase(data2).Facts.Where(item => item.Source == "ScheduledTask").ToList();
                return facts2.Count == 2 && data2.LoadWarnings.Count == 1 &&
                    data2.LoadWarnings[0] == "2 scheduled tasks have only COM handler or other non-Exec actions and give no fact.";
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeTask_DuplicateElements()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var tree = new WindowsTree();
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                string dupAllXml = "<Task xmlns=\"" + TaskNs + "\">" +
                    "<RegistrationInfo><URI>\\FirstReg</URI><Author>A1</Author></RegistrationInfo>" +
                    "<RegistrationInfo><URI>\\SecondReg</URI><Author>A2</Author></RegistrationInfo>" +
                    "<Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals>" +
                    "<Principals><Principal><UserId>CONTOSO\\second</UserId></Principal></Principals>" +
                    "<Settings><Hidden>true</Hidden></Settings>" +
                    "<Settings><Hidden>false</Hidden><Enabled>false</Enabled></Settings>" +
                    "<Actions><Exec><Command>C:\\first.exe</Command><Command>C:\\second.exe</Command></Exec></Actions>" +
                    "<Actions><Exec><Command>C:\\hidden_action.exe</Command></Exec></Actions></Task>";
                string dupComThenExecXml = "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\ComFirst</URI></RegistrationInfo>" +
                    "<Actions><ComHandler><ClassId>{00000000-0000-0000-0000-000000000001}</ClassId></ComHandler></Actions>" +
                    "<Actions><Exec><Command>C:\\evil.exe</Command></Exec></Actions></Task>";
                string cleanXml = MakeSimpleTaskXml(@"\Clean", @"C:\clean.exe", "", "UserId", "S-1-5-18", null, null, null, null, null, false);

                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "d1", TaskPrefix + "FirstReg", new UTF8Encoding(false).GetBytes(dupAllXml)));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "d2", TaskPrefix + "ComFirst", new UTF8Encoding(false).GetBytes(dupComThenExecXml)));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "ok", TaskPrefix + "Clean", new UTF8Encoding(false).GetBytes(cleanXml)));

                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                string warn = data.LoadWarnings.FirstOrDefault(w => w.StartsWith("Scheduled task load skips and issues:", StringComparison.Ordinal)) ?? "";
                bool treeOk = facts.Count == 2 && data.LoadWarnings.Count == 1 &&
                    warn.Contains("duplicate task elements: 2") &&
                    TaskEntity(facts[0], "Path") == @"C:\first.exe" &&
                    TaskEntity(facts[0], "TaskName") == @"\FirstReg" &&
                    TaskEntity(facts[0], "TaskAuthor") == "A1" &&
                    TaskEntity(facts[0], "User") == "S-1-5-18" &&
                    TaskEntity(facts[0], "TaskHidden") == "true" &&
                    TaskEntity(facts[0], "TaskEnabled") == null &&
                    facts[0].ParserNote.Contains("duplicate elements") &&
                    facts[0].ParserNote.Contains("RegistrationInfo") &&
                    facts[0].ParserNote.Contains("Principals") &&
                    facts[0].ParserNote.Contains("Settings") &&
                    facts[0].ParserNote.Contains("Actions") &&
                    facts[0].ParserNote.Contains("Exec/Command") &&
                    !facts[1].ParserNote.Contains("duplicate elements");
                if (!treeOk) return false;

                // Live path must stay identical to main (no duplicate note, no load warning).
                string livePath = Path.Combine(root, "live_dup.xml");
                File.WriteAllText(livePath, "<Tasks>" + dupAllXml + "</Tasks>", new UTF8Encoding(false));
                List<Fact> liveFacts = CompareLiveWithMain(livePath);
                return liveFacts != null && liveFacts.Count == 1 &&
                    TaskEntity(liveFacts[0], "Path") == @"C:\first.exe" && liveFacts[0].ParserNote == null;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeTask_VelociraptorEscapedUriMismatch()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            CaseData zipCase = null;
            CaseData folderCase = null;
            try
            {
                var tree = new WindowsTree();
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                string folderAndFileEscaped = TaskPrefix + "Microsoft/Windows/%2ENET Framework/%2ENET Framework NGEN";
                string zipStagedEscaped = TaskPrefix + "Microsoft/Windows/%00252ENET Framework/%00252ENET Framework NGEN";
                string literalStored = TaskPrefix + "Sub/%2ELiteral";
                string escapedPercent = TaskPrefix + "Sub/100%002525Done";
                string realMismatchOrig = TaskPrefix + "Microsoft/Windows/%2ENET Framework/%2ENET Framework NGEN 64";
                string backslashSpoofOrig = TaskPrefix + "Microsoft%5CWindows%5CFake";
                string badUtf8Orig = TaskPrefix + "Backup%FF";
                string badUtf8ZipOrig = TaskPrefix + "Backup%0025FF";
                string mixedBadUtf8Orig = TaskPrefix + "Sub/%2ENET/Backup%FF";
                string validUtf8Orig = TaskPrefix + "Sub/%E4%B8%AD%E6%96%87";

                byte[] ngenBytes = new UTF8Encoding(false).GetBytes(MakeSimpleTaskXml(@"\Microsoft\Windows\.NET Framework\.NET Framework NGEN", @"C:\Windows\System32\ngen.exe", "", "UserId", "S-1-5-18", null, null, null, null, null, false));
                byte[] literalBytes = new UTF8Encoding(false).GetBytes(MakeSimpleTaskXml(@"\Sub\%2ELiteral", @"C:\Tools\lit.exe", "", "UserId", "S-1-5-18", null, null, null, null, null, false));
                byte[] percentBytes = new UTF8Encoding(false).GetBytes(MakeSimpleTaskXml(@"\Sub\100%Done", @"C:\Tools\pct.exe", "", "UserId", "S-1-5-18", null, null, null, null, null, false));
                byte[] mismatchBytes = new UTF8Encoding(false).GetBytes(MakeSimpleTaskXml(@"\Microsoft\Windows\.NET Framework\Imposter", @"C:\Tools\imp.exe", "", "UserId", "S-1-5-18", null, null, null, null, null, false));
                byte[] spoofBytes = new UTF8Encoding(false).GetBytes(MakeSimpleTaskXml(@"\Microsoft\Windows\Fake", @"C:\Tools\spoof.exe", "", "UserId", "S-1-5-18", null, null, null, null, null, false));
                byte[] fffdBytes = new UTF8Encoding(false).GetBytes(MakeSimpleTaskXml("\\Backup\uFFFD", @"C:\Tools\bad.exe", "", "UserId", "S-1-5-18", null, null, null, null, null, false));
                byte[] literalBadUtf8Bytes = new UTF8Encoding(false).GetBytes(MakeSimpleTaskXml(@"\Backup%FF", @"C:\Tools\litbad.exe", "", "UserId", "S-1-5-18", null, null, null, null, null, false));
                byte[] mixedFffdBytes = new UTF8Encoding(false).GetBytes(MakeSimpleTaskXml("\\Sub\\.NET\\Backup\uFFFD", @"C:\Tools\mix.exe", "", "UserId", "S-1-5-18", null, null, null, null, null, false));
                byte[] cjkBytes = new UTF8Encoding(false).GetBytes(MakeSimpleTaskXml("\\Sub\\\u4E2D\u6587", @"C:\Tools\cjk.exe", "", "UserId", "S-1-5-18", null, null, null, null, null, false));

                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e1", folderAndFileEscaped, ngenBytes));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e2", zipStagedEscaped, ngenBytes));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e3", literalStored, literalBytes));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e4", escapedPercent, percentBytes));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e5", realMismatchOrig, mismatchBytes));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e6", backslashSpoofOrig, spoofBytes));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e7", badUtf8Orig, fffdBytes));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e8", badUtf8ZipOrig, fffdBytes));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e9", badUtf8Orig, literalBadUtf8Bytes));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e10", badUtf8ZipOrig, literalBadUtf8Bytes));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e11", mixedBadUtf8Orig, mixedFffdBytes));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e12", validUtf8Orig, cjkBytes));

                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(item => item.Source == "ScheduledTask").ToList();
                if (facts.Count != 12 || data.LoadWarnings.Count != 0) return false;
                bool directOk =
                    TaskEntity(facts[0], "TaskUriMismatch") == null && TaskEntity(facts[0], "TaskFile") == folderAndFileEscaped && facts[0].SourceFile == folderAndFileEscaped &&
                    TaskEntity(facts[1], "TaskUriMismatch") == null && TaskEntity(facts[1], "TaskFile") == zipStagedEscaped && facts[1].SourceFile == zipStagedEscaped &&
                    TaskEntity(facts[2], "TaskUriMismatch") == null && TaskEntity(facts[2], "TaskFile") == literalStored &&
                    TaskEntity(facts[3], "TaskUriMismatch") == null && TaskEntity(facts[3], "TaskFile") == escapedPercent &&
                    TaskEntity(facts[4], "TaskUriMismatch") == "true" && TaskEntity(facts[4], "TaskFile") == realMismatchOrig &&
                    TaskEntity(facts[5], "TaskUriMismatch") == "true" && TaskEntity(facts[5], "TaskFile") == backslashSpoofOrig &&
                    TaskEntity(facts[6], "TaskUriMismatch") == "true" &&
                    TaskEntity(facts[7], "TaskUriMismatch") == "true" &&
                    TaskEntity(facts[8], "TaskUriMismatch") == null &&
                    TaskEntity(facts[9], "TaskUriMismatch") == null &&
                    TaskEntity(facts[10], "TaskUriMismatch") == "true" &&
                    TaskEntity(facts[11], "TaskUriMismatch") == null;
                if (!directOk) return false;

                string zip = Path.Combine(root, "velo.zip");
                string prefEntry = "uploads/auto/C%3A/Windows/Prefetch/a.pf";
                string okEntry = "uploads/auto/C%3A/Windows/System32/Tasks/Microsoft/Windows/%2ENET Framework/%2ENET NGEN";
                string badEntry = "uploads/auto/C%3A/Windows/System32/Tasks/Microsoft/Windows/%2ENET Framework/%2ENET Bad";
                byte[] okZipBytes = TaskBytesWithBom(Encoding.Unicode, MakeSimpleTaskXml(@"\Microsoft\Windows\.NET Framework\.NET NGEN", @"C:\Windows\System32\ngen.exe", "", "UserId", "S-1-5-18"));
                byte[] badZipBytes = TaskBytesWithBom(Encoding.Unicode, MakeSimpleTaskXml(@"\Microsoft\Windows\.NET Framework\Imposter", @"C:\Windows\System32\ngen.exe", "", "UserId", "S-1-5-18"));
                using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, prefEntry, new byte[] { 1 });
                    WriteTaskZipEntry(archive, okEntry, okZipBytes);
                    WriteTaskZipEntry(archive, badEntry, badZipBytes);
                }

                zipCase = CaseManager.LoadCase(zip);
                string zipOkOrig = "auto/C%00253A/Windows/System32/Tasks/Microsoft/Windows/%00252ENET Framework/%00252ENET NGEN";
                string zipBadOrig = "auto/C%00253A/Windows/System32/Tasks/Microsoft/Windows/%00252ENET Framework/%00252ENET Bad";
                if (!VerifyEscapedUriCase(zipCase, zipOkOrig, zipBadOrig)) return false;

                string folder = Path.Combine(root, "f");
                ZipFile.ExtractToDirectory(zip, folder);
                folderCase = CaseManager.LoadCaseFromFolder(folder);
                string folderOkOrig = "auto/C%3A/Windows/System32/Tasks/Microsoft/Windows/%2ENET Framework/%2ENET NGEN";
                string folderBadOrig = "auto/C%3A/Windows/System32/Tasks/Microsoft/Windows/%2ENET Framework/%2ENET Bad";
                return VerifyEscapedUriCase(folderCase, folderOkOrig, folderBadOrig);
            }
            finally
            {
                if (zipCase != null) CaseManager.RemoveCase(zipCase);
                if (folderCase != null) CaseManager.RemoveCase(folderCase);
                TryDeleteDir(root);
            }
        }

        private static bool VerifyEscapedUriCase(CaseData data, string expectedOkOrig, string expectedBadOrig)
        {
            if (data == null || data.WindowsTree == null) return false;
            List<Fact> taskFacts = FactStore.BuildFromCase(data).Facts.Where(item => item.Source == "ScheduledTask").ToList();
            if (taskFacts.Count != 2) return false;
            Fact okFact = taskFacts.FirstOrDefault(item => TaskEntity(item, "TaskName") == @"\Microsoft\Windows\.NET Framework\.NET NGEN");
            Fact badFact = taskFacts.FirstOrDefault(item => TaskEntity(item, "TaskName") == @"\Microsoft\Windows\.NET Framework\Imposter");
            return okFact != null && badFact != null &&
                !data.LoadWarnings.Any(item => item.StartsWith("Scheduled task", StringComparison.Ordinal)) &&
                TaskEntity(okFact, "TaskUriMismatch") == null &&
                TaskEntity(okFact, "TaskFile") == expectedOkOrig && okFact.SourceFile == expectedOkOrig &&
                TaskEntity(badFact, "TaskUriMismatch") == "true" &&
                TaskEntity(badFact, "TaskFile") == expectedBadOrig && badFact.SourceFile == expectedBadOrig;
        }

        private static bool TreeTask_VelociraptorMftTime()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var tree = new WindowsTree();
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                byte[] taskBytes = new UTF8Encoding(false).GetBytes(
                    MakeSimpleTaskXml(@"\T", @"C:\a.exe", "", "UserId", "S-1-5-18", null, null, null, null, null, false));

                TreeTaskFile zipEsc = WriteTreeTask(root, "m1", TaskPrefix + "Microsoft/Windows/%00252ENET Framework/%00252ENET NGEN", taskBytes);
                TreeTaskFile folderEsc = WriteTreeTask(root, "m2", TaskPrefix + "Microsoft/Windows/%2ENET Framework/%2ENET Folder", taskBytes);
                TreeTaskFile dupDec = WriteTreeTask(root, "m3", TaskPrefix + "Microsoft/Windows/%00252ENET Framework/%00252ENET Dup", taskBytes);
                TreeTaskFile storedWins = WriteTreeTask(root, "m4", TaskPrefix + "Sub/%2ELit", taskBytes);
                TreeTaskFile storedAmbig = WriteTreeTask(root, "m5", TaskPrefix + "Sub/%2EAmbig", taskBytes);
                TreeTaskFile sepSpoof = WriteTreeTask(root, "m6", TaskPrefix + "Microsoft%5CWindows%5CSpoof", taskBytes);
                TreeTaskFile badUtf8 = WriteTreeTask(root, "m7", TaskPrefix + "Backup%FF", taskBytes);
                TreeTaskFile badUtf8Zip = WriteTreeTask(root, "m8", TaskPrefix + "BackupZip%0025FF", taskBytes);
                TreeTaskFile badUtf8Stored = WriteTreeTask(root, "m9", TaskPrefix + "StoredBad%0025FF", taskBytes);
                TreeTaskFile validUtf8 = WriteTreeTask(root, "m10", TaskPrefix + "Sub/%E4%B8%AD%E6%96%87", taskBytes);
                TreeTaskFile decodedIsFolder = WriteTreeTask(root, "m11", TaskPrefix + "Backup%20Job", taskBytes);
                TreeTaskFile storedIsFolder = WriteTreeTask(root, "m12", TaskPrefix + "Daily%20Run", taskBytes);
                foreach (TreeTaskFile tf in new[] { zipEsc, folderEsc, dupDec, storedWins, storedAmbig, sepSpoof, badUtf8, badUtf8Zip, badUtf8Stored, validUtf8, decodedIsFolder, storedIsFolder })
                    tree.ScheduledTaskFiles.Add(tf);

                var stampZip = new DateTime(2022, 1, 2, 3, 4, 5, DateTimeKind.Utc);
                var stampFolder = new DateTime(2022, 2, 3, 4, 5, 6, DateTimeKind.Utc);
                var stampStored = new DateTime(2022, 3, 4, 5, 6, 7, DateTimeKind.Utc);
                var stampOther = new DateTime(2022, 4, 5, 6, 7, 8, DateTimeKind.Utc);
                var stampCjk = new DateTime(2022, 5, 6, 7, 8, 9, DateTimeKind.Utc);

                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\Windows\System32\Tasks\Microsoft\Windows\.NET Framework\.NET NGEN", StdModified = stampZip });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\Windows\System32\Tasks\Microsoft\Windows\.NET Framework\.NET Folder", StdModified = stampFolder });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\Windows\System32\Tasks\Microsoft\Windows\.NET Framework\.NET Dup", StdModified = stampOther });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\Windows\System32\Tasks\Microsoft\Windows\.NET Framework\.NET Dup", StdModified = stampOther.AddMinutes(1) });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\Windows\System32\Tasks\Sub\%2ELit", StdModified = stampStored });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\Windows\System32\Tasks\Sub\.Lit", StdModified = stampOther });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\Windows\System32\Tasks\Sub\%2EAmbig", StdModified = stampStored });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\Windows\System32\Tasks\Sub\%2EAmbig", StdModified = stampStored.AddMinutes(1) });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\Windows\System32\Tasks\Sub\.Ambig", StdModified = stampOther });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\Windows\System32\Tasks\Microsoft\Windows\Spoof", StdModified = stampOther });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = "C:\\Windows\\System32\\Tasks\\Backup\uFFFD", StdModified = stampOther });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = "C:\\Windows\\System32\\Tasks\\BackupZip\uFFFD", StdModified = stampOther });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\Windows\System32\Tasks\StoredBad%FF", StdModified = stampStored });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = "C:\\Windows\\System32\\Tasks\\Sub\\\u4E2D\u6587", StdModified = stampCjk });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, IsDirectory = true, FullPath = @"C:\Windows\System32\Tasks\Backup Job", StdModified = stampOther });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, IsDirectory = true, FullPath = @"C:\Windows\System32\Tasks\Daily%20Run", StdModified = stampOther });
                data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = @"C:\Windows\System32\Tasks\Daily Run", StdModified = stampCjk });

                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                if (facts.Count != 12 || data.LoadWarnings.Count != 0) return false;
                return facts[0].Time == stampZip && facts[0].ParserNote.Contains("$MFT") &&
                    facts[1].Time == stampFolder && facts[1].ParserNote.Contains("$MFT") &&
                    facts[2].Time == File.GetLastWriteTimeUtc(dupDec.FilePath) && facts[2].ParserNote.Contains("tree filesystem") &&
                    facts[3].Time == stampStored && facts[3].ParserNote.Contains("$MFT") &&
                    facts[4].Time == File.GetLastWriteTimeUtc(storedAmbig.FilePath) && facts[4].ParserNote.Contains("tree filesystem") &&
                    facts[5].Time == File.GetLastWriteTimeUtc(sepSpoof.FilePath) && facts[5].ParserNote.Contains("tree filesystem") &&
                    facts[6].Time == File.GetLastWriteTimeUtc(badUtf8.FilePath) && facts[6].ParserNote.Contains("tree filesystem") &&
                    facts[7].Time == File.GetLastWriteTimeUtc(badUtf8Zip.FilePath) && facts[7].ParserNote.Contains("tree filesystem") &&
                    facts[8].Time == stampStored && facts[8].ParserNote.Contains("$MFT") &&
                    facts[9].Time == stampCjk && facts[9].ParserNote.Contains("$MFT") &&
                    facts[10].Time == File.GetLastWriteTimeUtc(decodedIsFolder.FilePath) && facts[10].ParserNote.Contains("tree filesystem") &&
                    facts[11].Time == stampCjk && facts[11].ParserNote.Contains("$MFT");
            }
            finally { TryDeleteDir(root); }
        }
    }
}
#endif
