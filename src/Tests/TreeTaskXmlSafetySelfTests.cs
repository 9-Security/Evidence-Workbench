#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeTask_UntrustedXmlAndSkips()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                string secretFile = Path.Combine(root, "s.txt");
                File.WriteAllText(secretFile, "SECRET_ENTITY_MARKER", new UTF8Encoding(false));
                string dtdXml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                    "<!DOCTYPE Task [ <!ENTITY ext SYSTEM \"" + new Uri(secretFile).AbsoluteUri + "\"> ]>" +
                    "<Task xmlns=\"" + TaskNs + "\"><Actions><Exec><Command>&ext;</Command></Exec></Actions></Task>";
                byte[] dtdBytes = new UTF8Encoding(false).GetBytes(dtdXml);
                string liveDtd = Path.Combine(root, "live_dtd.xml");
                File.WriteAllBytes(liveDtd, dtdBytes);
                if (ScheduledTaskNormalizer.ToFacts(liveDtd).Count != 0) return false;

                var tree = new WindowsTree();
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "dtd", TaskPrefix + "Dtd", dtdBytes));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "bad", TaskPrefix + "Bad", new UTF8Encoding(false).GetBytes("<Task><Actions><Exec>")));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "cmtdtd", TaskPrefix + "CommentDtd",
                    new UTF8Encoding(false).GetBytes("<!-- <!DOCTYPE Task> --><Task><Actions><Exec>")));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "other", TaskPrefix + "Other",
                    new UTF8Encoding(false).GetBytes("<Configuration><Actions><Exec><Command>C:\\a.exe</Command></Exec></Actions></Configuration>")));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e1", TaskPrefix + "Empty1", new byte[0]));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e2", TaskPrefix + "Empty2", new byte[0]));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "e3", TaskPrefix + "Empty3", new byte[0]));
                string bigPath = Path.Combine(root, "big");
                using (var fs = File.Create(bigPath)) fs.SetLength(1048577);
                tree.ScheduledTaskFiles.Add(new TreeTaskFile { FilePath = bigPath, OriginalPath = TaskPrefix + "Big", RelativePath = @"Windows\System32\Tasks\Big" });
                tree.ScheduledTaskFiles.Add(new TreeTaskFile { FilePath = Path.Combine(root, "miss"), OriginalPath = TaskPrefix + "Miss", RelativePath = @"Windows\System32\Tasks\Miss" });

                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                List<string> warnings = data.LoadWarnings.Where(item => item.StartsWith("Scheduled task load", StringComparison.Ordinal)).ToList();
                if (facts.Count != 0 || data.LoadWarnings.Count != 1 || warnings.Count != 1) return false;
                string warn = warnings[0];
                int exPos = warn.IndexOf("Examples: ", StringComparison.Ordinal);
                int exampleCount = exPos >= 0 ? warn.Substring(exPos + 10).Split(new[] { ", " }, StringSplitOptions.RemoveEmptyEntries).Length : 0;
                return !warn.Contains("SECRET_ENTITY_MARKER") && !warn.Contains("prohibited DTD") && exampleCount == 5 &&
                    warn.Contains("malformed or prohibited XML: 3") &&
                    warn.Contains("not a Task root: 1") && warn.Contains("empty: 3") &&
                    warn.Contains("oversized: 1") && warn.Contains("unreadable: 1");
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeTask_DeepNestingAndNonRecursiveText()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                // 140,000 nested elements (~980 KB < 1 MiB) would StackOverflowException in recursive XElement.Value.
                byte[] deepCmd = new UTF8Encoding(false).GetBytes(BuildDeepTaskXml("Command", 140000));
                byte[] deepUid = new UTF8Encoding(false).GetBytes(BuildDeepTaskXml("UserId", 140000));
                byte[] deepUri = new UTF8Encoding(false).GetBytes(BuildDeepTaskXml("URI", 140000));
                // 29 nested elements inside <Command> reaches element level 33 (Task=1, Actions=2, Exec=3, Command=4, a*29=33).
                byte[] boundaryDeep = new UTF8Encoding(false).GetBytes(BuildDeepTaskXml("Command", 29));
                if (deepCmd.Length >= 1024 * 1024 || deepUid.Length >= 1024 * 1024 || deepUri.Length >= 1024 * 1024)
                    return false;

                // Descendant text in document order across all parsed elements + CDATA.
                string nestedAllXml = "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo>" +
                    "<Author>CONTOSO\\<x>admin</x></Author>" +
                    "<Date>2024-<x>01</x>-02T03:04:05</Date>" +
                    "<URI>\\Nested\\<x>All</x></URI></RegistrationInfo>" +
                    "<Principals><Principal><UserId>S-1-<x>5-18</x></UserId></Principal></Principals>" +
                    "<Settings><Hidden><x>tr</x>ue</Hidden><Enabled>fa<x>lse</x></Enabled></Settings>" +
                    "<Actions>" +
                    "<Exec><Command>C:\\<x>Windows\\</x>cmd.exe</Command>" +
                    "<Arguments><![CDATA[--a ]]><b>--b</b></Arguments>" +
                    "<WorkingDirectory>C:\\<x>Work</x></WorkingDirectory></Exec>" +
                    "<Exec><Command><x>cmd.exe</x></Command></Exec></Actions></Task>";
                string nestedGroupXml = "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\Nested\\Group</URI></RegistrationInfo>" +
                    "<Principals><Principal><GroupId>BUILTIN\\<x>Users</x></GroupId></Principal></Principals>" +
                    "<Actions><Exec><Command>C:\\<x>g.exe</x></Command></Exec></Actions></Task>";

                var tree = new WindowsTree();
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "dcmd", TaskPrefix + "DeepCmd", deepCmd));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "duid", TaskPrefix + "DeepUid", deepUid));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "duri", TaskPrefix + "DeepUri", deepUri));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "d33", TaskPrefix + "Depth33", boundaryDeep));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "na", TaskPrefix + "Nested/All", new UTF8Encoding(false).GetBytes(nestedAllXml)));
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "ng", TaskPrefix + "Nested/Group", new UTF8Encoding(false).GetBytes(nestedGroupXml)));

                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                string warn = data.LoadWarnings.FirstOrDefault(w => w.StartsWith("Scheduled task load skips and issues:", StringComparison.Ordinal)) ?? "";
                bool treeOk = facts.Count == 3 &&
                    TaskEntity(facts[0], "Path") == @"C:\Windows\cmd.exe" &&
                    facts[0].Details == "--a --b" &&
                    TaskEntity(facts[0], "TaskName") == @"\Nested\All" &&
                    TaskEntity(facts[0], "User") == "S-1-5-18" &&
                    TaskEntity(facts[0], "TaskAuthor") == @"CONTOSO\admin" &&
                    TaskEntity(facts[0], "TaskRegistered") == "2024-01-02T03:04:05" &&
                    TaskEntity(facts[0], "WorkingDirectory") == @"C:\Work" &&
                    TaskEntity(facts[0], "TaskHidden") == "true" &&
                    TaskEntity(facts[0], "TaskEnabled") == "false" &&
                    TaskEntity(facts[1], "Path") == "cmd.exe" &&
                    TaskEntity(facts[2], "Path") == @"C:\g.exe" &&
                    TaskEntity(facts[2], "User") == @"BUILTIN\Users" &&
                    warn.Contains("malformed or prohibited XML: 4") && !warn.Contains("oversized");
                if (!treeOk || !VerifySafeXmlWhitespaceMatchesXDocumentParse())
                    return false;

                // Live scheduled_tasks.xml with 140,000 nested elements must not crash and must surface in case load warnings.
                string liveDir = Path.Combine(root, "live_deep");
                Directory.CreateDirectory(liveDir);
                File.WriteAllBytes(Path.Combine(liveDir, ArtifactNames.ScheduledTasksXml), deepCmd);
                var liveData = new CaseData { ExtractPath = liveDir };
                List<Fact> liveFacts = FactStore.BuildFromCase(liveData).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                return liveFacts.Count == 0 &&
                    liveData.LoadWarnings.Any(w => w.Contains(ArtifactNames.ScheduledTasksXml) && w.Contains("32-level"));
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifySafeXmlWhitespaceMatchesXDocumentParse()
        {
            string[] samples =
            {
                "<Command>C:\\Program<!-- --> <!-- -->Files\\x.exe</Command>",
                "<Command xml:space=\"preserve\">C:\\Program<!-- --> <!-- -->Files\\x.exe</Command>",
                "<Command>C:\\Program<!-- --> Files\\x.exe</Command>",
                "<Command>C:\\Program <!-- -->Files\\x.exe</Command>",
                "<Command>C:\\Program<!-- -->&#x20;<!-- -->Files\\x.exe</Command>",
                "<Command>C:\\Program<![CDATA[ ]]>Files\\x.exe</Command>",
                "<Arguments>\n  <x>--flag</x>\n</Arguments>"
            };
            foreach (string xml in samples)
            {
                string expected = XDocument.Parse(xml).Root.Value;
                string actual = ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.ParseSafeXml(xml, 1024 * 1024).Root);
                if (!string.Equals(expected, actual, StringComparison.Ordinal)) return false;
            }

            // Explicit checks on unambiguous whitespace cases and on LoadBoundedXDocument preserving Whitespace nodes.
            if (ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.ParseSafeXml(samples[1], 4096).Root) != @"C:\Program Files\x.exe" ||
                ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.ParseSafeXml(samples[2], 4096).Root) != @"C:\Program Files\x.exe" ||
                ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.ParseSafeXml(samples[3], 4096).Root) != @"C:\Program Files\x.exe" ||
                ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.ParseSafeXml(samples[5], 4096).Root) != @"C:\Program Files\x.exe" ||
                ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.ParseSafeXml(samples[6], 4096).Root) != "--flag")
                return false;

            var preserveSettings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, IgnoreWhitespace = false };
            using (var sr = new StringReader(samples[0]))
            using (XmlReader reader = XmlReader.Create(sr, preserveSettings))
            {
                XDocument doc = ScheduledTaskXmlReader.LoadBoundedXDocument(reader, ScheduledTaskXmlReader.MaxXmlDepth);
                if (ScheduledTaskXmlReader.ElementValue(doc.Root) != @"C:\Program Files\x.exe")
                    return false;
            }
            return true;
        }

        // A long inherited namespace must not be processed again for every element.
        private static bool TreeTask_LongNamespaceIsLinear()
        {
            string ns = "urn:" + new string('n', 200000);
            var sb = new StringBuilder("<Task xmlns=\"").Append(ns).Append("\"><Actions>");
            for (int i = 0; i < 100000; i++) sb.Append("<a/>");
            sb.Append("<Exec><Command>C:\\a.exe</Command></Exec></Actions></Task>");
            var watch = System.Diagnostics.Stopwatch.StartNew();
            XDocument doc = ScheduledTaskXmlReader.ParseSafeXml(sb.ToString(), 2000000);
            watch.Stop();
            XElement root = doc.Root;
            if (!(watch.Elapsed.TotalSeconds < 5 && root != null && root.Name.NamespaceName == ns &&
                root.Elements().First().Elements().Count() == 100001 &&
                root.Elements().First().Elements().Last().Name.NamespaceName == ns))
                return false;

            // Elements that switch between two namespaces must not look up the long one again each time.
            var mixed = new StringBuilder("<Task xmlns=\"").Append(ns).Append("\" xmlns:b=\"urn:b\"><Actions>");
            for (int i = 0; i < 50000; i++) mixed.Append("<a/><b:a/>");
            mixed.Append("</Actions></Task>");
            watch = System.Diagnostics.Stopwatch.StartNew();
            XDocument mixedDoc = ScheduledTaskXmlReader.ParseSafeXml(mixed.ToString(), 2000000);
            watch.Stop();
            List<XElement> children = mixedDoc.Root.Elements().First().Elements().ToList();
            return watch.Elapsed.TotalSeconds < 5 && children.Count == 100000 &&
                children[0].Name.NamespaceName == ns && children[1].Name.NamespaceName == "urn:b" &&
                children[99999].Name.NamespaceName == "urn:b";
        }

        private static bool TreeTask_StrictEncoding()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var tree = new WindowsTree();
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };

                byte[] badUtf8Prefix = Encoding.ASCII.GetBytes("<Task xmlns=\"" + TaskNs + "\"><Actions><Exec><Command>C:\\bad");
                byte[] badUtf8Suffix = Encoding.ASCII.GetBytes(".exe</Command></Exec></Actions></Task>");
                byte[] badUtf8 = badUtf8Prefix.Concat(new byte[] { 0xFF }).Concat(badUtf8Suffix).ToArray();
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "inv1", TaskPrefix + "BadUtf8", badUtf8));

                byte[] badUtf8Bom = new byte[] { 0xEF, 0xBB, 0xBF }
                    .Concat(Encoding.ASCII.GetBytes("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"))
                    .Concat(badUtf8).ToArray();
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "inv2", TaskPrefix + "BadUtf8Bom", badUtf8Bom));

                byte[] u16Prefix = TaskBytesWithBom(Encoding.Unicode, "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task xmlns=\"" + TaskNs + "\"><Actions><Exec><Command>C:\\x");
                byte[] u16Suffix = new UnicodeEncoding(false, false).GetBytes(".exe</Command></Exec></Actions></Task>");
                byte[] badU16Surrogate = u16Prefix.Concat(new byte[] { 0x00, 0xD8 }).Concat(u16Suffix).ToArray();
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "inv3", TaskPrefix + "BadU16Surr", badU16Surrogate));

                byte[] oddU16 = TaskBytesWithBom(Encoding.Unicode, "<Task/>").Concat(new byte[] { 0x20 }).ToArray();
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "inv4", TaskPrefix + "OddU16", oddU16));

                byte[] mismatchDecl = Encoding.ASCII.GetBytes("<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task><Actions><Exec><Command>C:\\m.exe</Command></Exec></Actions></Task>");
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "inv5", TaskPrefix + "MismatchDecl", mismatchDecl));

                byte[] latin1 = Encoding.ASCII.GetBytes("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><Task><Actions><Exec><Command>C:\\caf")
                    .Concat(new byte[] { 0xE9 }).Concat(Encoding.ASCII.GetBytes(".exe</Command></Exec></Actions></Task>")).ToArray();
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "uns1", TaskPrefix + "Latin1", latin1));

                string longDecl = "<?xml version=\"1.0\"" + new string(' ', 400) + "encoding=\"Windows-1252\"?>" +
                    "<Task><Actions><Exec><Command>C:\\w.exe</Command></Exec></Actions></Task>";
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "uns2", TaskPrefix + "LongDecl", Encoding.ASCII.GetBytes(longDecl)));

                byte[] u16Latin = TaskBytesWithBom(Encoding.Unicode,
                    "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><Task><Actions><Exec><Command>C:\\l.exe</Command></Exec></Actions></Task>");
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "uns3", TaskPrefix + "U16Latin", u16Latin));

                byte[] utf32 = TaskBytesWithBom(Encoding.UTF32, "<Task><Actions><Exec><Command>C:\\u32.exe</Command></Exec></Actions></Task>");
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "uns4", TaskPrefix + "Utf32", utf32));

                string treeSurrArgs = new string('x', 296) + "\uD83D\uDE00" + "tail";
                string goodUtf8Xml = MakeSimpleTaskXml(@"\GoodUtf8", "C:\\\u5DE5\u5177\\run.exe", treeSurrArgs, "UserId", "S-1-5-18",
                    null, null, null, null, null, true, "UTF-8");
                tree.ScheduledTaskFiles.Add(WriteTreeTask(root, "ok", TaskPrefix + "GoodUtf8", TaskBytesWithBom(new UTF8Encoding(true), goodUtf8Xml)));

                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                string warn = data.LoadWarnings.FirstOrDefault(w => w.StartsWith("Scheduled task load skips and issues:", StringComparison.Ordinal)) ?? "";
                return facts.Count == 1 &&
                    TaskEntity(facts[0], "Path") == "C:\\\u5DE5\u5177\\run.exe" &&
                    facts[0].Details.Length == 299 && facts[0].Details == new string('x', 296) + "..." &&
                    warn.Contains("invalid encoding: 5") &&
                    warn.Contains("unsupported encoding: 4");
            }
            finally { TryDeleteDir(root); }
        }
    }
}
#endif
