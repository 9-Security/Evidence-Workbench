#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Xml.Linq;
using IR_Collect;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    // Verbatim copy of main's ScheduledTaskNormalizer (renamed class only; test-only reference).
    internal static class FrozenMainScheduledTaskNormalizer
    {
        public const string SourceName = "ScheduledTask";

        public static List<Correlation.Fact> ToFacts(string scheduledTasksXmlPath)
        {
            var list = new List<Correlation.Fact>();
            if (string.IsNullOrEmpty(scheduledTasksXmlPath) || !File.Exists(scheduledTasksXmlPath)) return list;
            try
            {
                string content = File.ReadAllText(scheduledTasksXmlPath, System.Text.Encoding.UTF8).Trim();
                content = System.Text.RegularExpressions.Regex.Replace(content, @"<\?xml.*?\?>", "", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                if (!content.StartsWith("<Tasks>", StringComparison.OrdinalIgnoreCase))
                    content = "<Tasks>" + content + "</Tasks>";

                XDocument doc = XDocument.Parse(content);
                var tasks = doc.Descendants().Where(el => el.Name.LocalName == "Task");
                int idx = 0;
                foreach (var task in tasks)
                {
                    string uri = "";
                    var uriNode = task.Descendants().FirstOrDefault(el => el.Name.LocalName == "URI");
                    if (uriNode != null) uri = uriNode.Value;

                    string runAs = "";
                    var princ = task.Descendants().FirstOrDefault(el => el.Name.LocalName == "Principal");
                    if (princ != null)
                    {
                        var uid = princ.Elements().FirstOrDefault(el => el.Name.LocalName == "UserId");
                        var gid = princ.Elements().FirstOrDefault(el => el.Name.LocalName == "GroupId");
                        if (uid != null) runAs = uid.Value;
                        else if (gid != null) runAs = gid.Value;
                    }

                    var actions = task.Descendants().FirstOrDefault(el => el.Name.LocalName == "Actions");
                    if (actions == null) continue;
                    foreach (var act in actions.Elements())
                    {
                        if (act.Name.LocalName != "Exec") continue;
                        string cmd = "";
                        string args = "";
                        var cmdNode = act.Elements().FirstOrDefault(el => el.Name.LocalName == "Command");
                        if (cmdNode != null) cmd = cmdNode.Value;
                        var argsNode = act.Elements().FirstOrDefault(el => el.Name.LocalName == "Arguments");
                        if (argsNode != null) args = argsNode.Value;

                        if (string.IsNullOrWhiteSpace(cmd)) continue;

                        string id = "ScheduledTask_" + idx++;
                        var fact = new Fact(id, DateTime.MinValue, SourceName, "Scheduled");
                        FactTimeMetadata.Apply(fact, FactTimeMetadata.InferTimeKind(SourceName, fact.Time), FactTimeMetadata.InferTimeConfidence(SourceName, fact.Time));
                        fact.SourceFile = ArtifactNames.ScheduledTasksXml;
                        fact.RawRef = ArtifactNames.ScheduledTasksXml + ": " + uri;
                        fact.ParseLevel = FactProvenanceMetadata.StructuredXmlParseLevel;
                        fact.Details = args.Length > 300 ? args.Substring(0, 297) + "..." : args;
                        if (string.IsNullOrWhiteSpace(uri))
                        {
                            fact.ParserNote = "Scheduled task URI was unavailable; this fact is linked by command path and any available user only.";
                            fact.FallbackUsed = true;
                        }

                        fact.AddEntity("Path", cmd.Trim());
                        if (!string.IsNullOrWhiteSpace(uri))
                            fact.AddEntity("TaskName", uri.Trim());
                        if (!string.IsNullOrWhiteSpace(runAs))
                            fact.AddEntity("User", runAs.Trim());
                        list.Add(fact);
                    }
                }
            }
            catch (Exception ex) { Logger.Warning("ScheduledTaskNormalizer: " + ex.Message); }
            return list;
        }
    }
}

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {

        private static bool TreeTask_LiveOutputPinned()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                string task1 = "<Task version=\"1.2\" xmlns=\"" + TaskNs + "\">" +
                    "<RegistrationInfo><Author>ADMIN</Author><Date>2024-01-01T00:00:00</Date><URI>\\Vendor\\Update</URI></RegistrationInfo>" +
                    "<Principals><Principal><UserId>NT AUTHORITY\\SYSTEM</UserId></Principal></Principals>" +
                    "<Settings><Hidden>true</Hidden><Enabled>false</Enabled></Settings>" +
                    "<Actions><Exec><Command> C:\\Program Files\\App\\up.exe </Command><Arguments>--quiet</Arguments><WorkingDirectory>C:\\Program Files\\App</WorkingDirectory></Exec>" +
                    "<ComHandler><ClassId>{00000000-0000-0000-0000-000000000000}</ClassId></ComHandler></Actions></Task>";
                string task2 = "<Task version=\"1.2\" xmlns=\"" + TaskNs + "\">" +
                    "<Principals><Principal><GroupId>BUILTIN\\Administrators</GroupId></Principal></Principals>" +
                    "<Actions><Exec><Command>C:\\Windows\\System32\\cmd.exe</Command><Arguments>" + new string('a', 305) + "</Arguments></Exec></Actions></Task>";
                string task3 = "<Task version=\"1.2\" xmlns=\"" + TaskNs + "\">" +
                    "<RegistrationInfo><URI>\\BlankUid</URI></RegistrationInfo>" +
                    "<Principals><Principal><UserId>   </UserId><GroupId>BUILTIN\\Administrators</GroupId></Principal></Principals>" +
                    "<Actions><Exec><Command>C:\\Tools\\blankuid.exe</Command></Exec></Actions></Task>";
                string surrogateArgs = new string('z', 296) + "\uD83D\uDE00" + "tail";
                string task4 = "<Task version=\"1.2\" xmlns=\"" + TaskNs + "\">" +
                    "<Custom>" +
                    "<URI>\\Nested\\First</URI>" +
                    "<Principal><UserId>CONTOSO\\nested</UserId></Principal>" +
                    "<Actions><Exec><Command>C:\\nested.exe</Command><Arguments>" + surrogateArgs + "</Arguments></Exec></Actions>" +
                    "</Custom>" +
                    "<RegistrationInfo><URI>\\Reg\\Second</URI></RegistrationInfo>" +
                    "<Principals><Principal><UserId>CONTOSO\\direct</UserId></Principal></Principals>" +
                    "<Actions><Exec><Command>C:\\direct.exe</Command></Exec></Actions></Task>";

                string utf8Path = Path.Combine(root, "live_utf8.xml");
                File.WriteAllText(utf8Path, "<Tasks>" + task1 + task2 + task3 + task4 + "</Tasks>", new UTF8Encoding(false));
                string utf16Path = Path.Combine(root, "live_utf16.xml");
                string rawSchtasks = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>" + task1 +
                    "<?xml version=\"1.0\" encoding=\"UTF-16\"?>" + task2 +
                    "<?xml version=\"1.0\" encoding=\"UTF-16\"?>" + task3 +
                    "<?xml version=\"1.0\" encoding=\"UTF-16\"?>" + task4;
                File.WriteAllBytes(utf16Path, TaskBytesWithBom(Encoding.Unicode, rawSchtasks));

                var warnings1 = new List<string>();
                var warnings2 = new List<string>();
                List<Fact> f1 = ScheduledTaskNormalizer.ToFacts(utf8Path, warnings1);
                List<Fact> f2 = ScheduledTaskNormalizer.ToFacts(utf16Path, warnings2);
                return warnings1.Count == 0 && warnings2.Count == 0 &&
                    VerifyPinnedLiveFacts(f1) && VerifyPinnedLiveFacts(f2) &&
                    TaskFactsMatch(FrozenMainScheduledTaskNormalizer.ToFacts(utf8Path), f1) &&
                    TaskFactsMatch(FrozenMainScheduledTaskNormalizer.ToFacts(utf16Path), f2);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyPinnedLiveFacts(List<Fact> facts)
        {
            if (facts.Count != 4) return false;
            Fact f0 = facts[0], f1 = facts[1], f2 = facts[2], f3 = facts[3];
            bool ok0 = f0.Id == "ScheduledTask_0" && f0.Time == DateTime.MinValue &&
                f0.TimeKind == FactTimeMetadata.UnknownTimeKind && f0.TimeConfidence == FactTimeMetadata.LowConfidence &&
                f0.Source == "ScheduledTask" && f0.Action == "Scheduled" &&
                f0.SourceFile == ArtifactNames.ScheduledTasksXml &&
                f0.RawRef == ArtifactNames.ScheduledTasksXml + @": \Vendor\Update" &&
                f0.ParseLevel == FactProvenanceMetadata.StructuredXmlParseLevel &&
                f0.Details == "--quiet" && f0.ParserNote == null && !f0.FallbackUsed &&
                f0.EntityRefs.Count == 3 &&
                f0.EntityRefs[0].Type == "Path" && f0.EntityRefs[0].Value == @"C:\Program Files\App\up.exe" &&
                f0.EntityRefs[1].Type == "TaskName" && f0.EntityRefs[1].Value == @"\Vendor\Update" &&
                f0.EntityRefs[2].Type == "User" && f0.EntityRefs[2].Value == @"NT AUTHORITY\SYSTEM";
            bool ok1 = f1.Id == "ScheduledTask_1" && f1.Time == DateTime.MinValue &&
                f1.TimeKind == FactTimeMetadata.UnknownTimeKind && f1.TimeConfidence == FactTimeMetadata.LowConfidence &&
                f1.Source == "ScheduledTask" && f1.Action == "Scheduled" &&
                f1.SourceFile == ArtifactNames.ScheduledTasksXml &&
                f1.RawRef == ArtifactNames.ScheduledTasksXml + ": " &&
                f1.ParseLevel == FactProvenanceMetadata.StructuredXmlParseLevel &&
                f1.Details == new string('a', 297) + "..." && f1.FallbackUsed &&
                f1.ParserNote == "Scheduled task URI was unavailable; this fact is linked by command path and any available user only." &&
                f1.EntityRefs.Count == 2 &&
                f1.EntityRefs[0].Type == "Path" && f1.EntityRefs[0].Value == @"C:\Windows\System32\cmd.exe" &&
                f1.EntityRefs[1].Type == "User" && f1.EntityRefs[1].Value == @"BUILTIN\Administrators";
            bool ok2 = f2.Id == "ScheduledTask_2" && f2.Details == "" && !f2.FallbackUsed &&
                f2.RawRef == ArtifactNames.ScheduledTasksXml + @": \BlankUid" &&
                f2.EntityRefs.Count == 2 &&
                f2.EntityRefs[0].Type == "Path" && f2.EntityRefs[0].Value == @"C:\Tools\blankuid.exe" &&
                f2.EntityRefs[1].Type == "TaskName" && f2.EntityRefs[1].Value == @"\BlankUid";
            bool ok3 = f3.Id == "ScheduledTask_3" && !f3.FallbackUsed &&
                f3.RawRef == ArtifactNames.ScheduledTasksXml + @": \Nested\First" &&
                f3.Details.Length == 300 && f3.Details == new string('z', 296) + "\uD83D..." &&
                f3.EntityRefs.Count == 3 &&
                f3.EntityRefs[0].Type == "Path" && f3.EntityRefs[0].Value == @"C:\nested.exe" &&
                f3.EntityRefs[1].Type == "TaskName" && f3.EntityRefs[1].Value == @"\Nested\First" &&
                f3.EntityRefs[2].Type == "User" && f3.EntityRefs[2].Value == @"CONTOSO\nested";
            return ok0 && ok1 && ok2 && ok3;
        }

        private static bool TreeTask_LiveCompatWithMain()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                string multiTaskBody = BuildLiveCompatTasksBody();
                string wrappedPath = Path.Combine(root, "compat_utf8.xml");
                File.WriteAllText(wrappedPath, "<Tasks>" + multiTaskBody + "</Tasks>", new UTF8Encoding(false));
                List<Fact> wrapped = CompareLiveWithMain(wrappedPath);
                if (wrapped == null || wrapped.Count != 14) return false;
                bool spotChecks =
                    TaskEntity(wrapped[0], "Path") == @"C:\Windows\cmd.exe" &&
                    wrapped[0].Details == "--a --b --c" &&
                    TaskEntity(wrapped[0], "TaskName") == @"\Folder\Sub\Task" &&
                    TaskEntity(wrapped[0], "User") == @"CONTOSO\alice" &&
                    TaskEntity(wrapped[1], "Path") == "cmd.exe" &&
                    TaskEntity(wrapped[1], "User") == @"BUILTIN\Users" &&
                    TaskEntity(wrapped[2], "User") == null &&
                    wrapped[3].Details == new string('z', 296) + "\uD83D..." &&
                    wrapped[4].Details == "before <?xml\ntest?> after" &&
                    wrapped[5].Details == "before <?xml\ntest?> after" &&
                    TaskEntity(wrapped[7], "Path") == @"C:\Program Files\x.exe" &&
                    TaskEntity(wrapped[8], "Path") == @"C:\Program Files\x.exe" &&
                    TaskEntity(wrapped[9], "Path") == @"C:\Program Files\x.exe" &&
                    TaskEntity(wrapped[10], "Path") == @"C:\Program Files\x.exe" &&
                    wrapped[12].Details == "--flag" &&
                    TaskEntity(wrapped[13], "Path") == @"C:\first.exe" && wrapped[13].ParserNote == null;
                if (!spotChecks) return false;

                // UTF-8 file declaring windows-1252 and UTF-8 file declaring utf-7 must both decode as UTF-8 like main.
                string win1252Xml = "<?xml version=\"1.0\" encoding=\"windows-1252\"?>" +
                    "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\Caf\u00E9</URI></RegistrationInfo>" +
                    "<Actions><Exec><Command>C:\\caf\u00E9\\run.exe</Command><Arguments>--\u00FCber</Arguments></Exec></Actions></Task>";
                string win1252Path = Path.Combine(root, "win1252.xml");
                File.WriteAllBytes(win1252Path, new UTF8Encoding(false).GetBytes(win1252Xml));
                List<Fact> win1252Facts = CompareLiveWithMain(win1252Path);
                if (win1252Facts == null || win1252Facts.Count != 1 ||
                    TaskEntity(win1252Facts[0], "Path") != "C:\\caf\u00E9\\run.exe" ||
                    win1252Facts[0].Details != "--\u00FCber")
                    return false;

                string utf7Xml = "<?xml version=\"1.0\" encoding=\"utf-7\"?>" +
                    "<Task xmlns=\"" + TaskNs + "\"><Actions><Exec><Command>C:\\a.exe</Command><Arguments>+ADw-tag+AD4-</Arguments></Exec></Actions></Task>";
                string utf7Path = Path.Combine(root, "utf7.xml");
                File.WriteAllBytes(utf7Path, new UTF8Encoding(false).GetBytes(utf7Xml));
                List<Fact> utf7Facts = CompareLiveWithMain(utf7Path);
                if (utf7Facts == null || utf7Facts.Count != 1 || utf7Facts[0].Details != "+ADw-tag+AD4-")
                    return false;

                // BOM UTF-16 LE and BE with repeated declarations and several tasks.
                string multiDecl = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>" + multiTaskBody +
                    "<?xml version=\"1.0\" encoding=\"UTF-16\"?>" +
                    "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\Tail</URI></RegistrationInfo>" +
                    "<Actions><Exec><Command>C:\\tail.exe</Command></Exec></Actions></Task>";
                string u16LePath = Path.Combine(root, "u16le.xml");
                File.WriteAllBytes(u16LePath, TaskBytesWithBom(Encoding.Unicode, multiDecl));
                List<Fact> u16Le = CompareLiveWithMain(u16LePath);
                string u16BePath = Path.Combine(root, "u16be.xml");
                File.WriteAllBytes(u16BePath, TaskBytesWithBom(Encoding.BigEndianUnicode, multiDecl));
                List<Fact> u16Be = CompareLiveWithMain(u16BePath);
                if (u16Le == null || u16Le.Count != 15 || u16Be == null || u16Be.Count != 15)
                    return false;

                // Declaration stripping must NOT re-trim after removing <?xml...?>: leading whitespace/newline
                // left after declaration removal causes main to wrap in outer <Tasks> so trailing <Tasks/> parses.
                string singleTask = "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\DeclWrap</URI></RegistrationInfo>" +
                    "<Actions><Exec><Command>C:\\decl_wrap.exe</Command></Exec></Actions></Task>";
                string declLfPath = Path.Combine(root, "decl_lf.xml");
                File.WriteAllText(declLfPath, "<?xml version=\"1.0\"?>\n<Tasks>" + singleTask + "</Tasks><Tasks/>", new UTF8Encoding(false));
                List<Fact> declLf = CompareLiveWithMain(declLfPath);
                if (declLf == null || declLf.Count != 1 || TaskEntity(declLf[0], "TaskName") != @"\DeclWrap")
                    return false;

                string declCrlfPath = Path.Combine(root, "decl_crlf.xml");
                File.WriteAllText(declCrlfPath, "<?xml version=\"1.0\"?>\r\n<Tasks>" + singleTask + "</Tasks><Tasks/>", new UTF8Encoding(false));
                List<Fact> declCrlf = CompareLiveWithMain(declCrlfPath);
                if (declCrlf == null || declCrlf.Count != 1)
                    return false;

                string declSpacePath = Path.Combine(root, "decl_space.xml");
                File.WriteAllText(declSpacePath, "<?xml version=\"1.0\"?> <Tasks>" + singleTask + "</Tasks><Tasks/>", new UTF8Encoding(false));
                List<Fact> declSpace = CompareLiveWithMain(declSpacePath);
                if (declSpace == null || declSpace.Count != 1)
                    return false;

                // Early-return, empty, whitespace-only, BOM-only, and declaration-only inputs give 0 facts in both.
                string emptyPath = Path.Combine(root, "empty.xml");
                File.WriteAllBytes(emptyPath, new byte[0]);
                string wsPath = Path.Combine(root, "ws.xml");
                File.WriteAllText(wsPath, "   \r\n\t  ", new UTF8Encoding(false));
                string declOnlyPath = Path.Combine(root, "decl_only.xml");
                File.WriteAllText(declOnlyPath, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>", new UTF8Encoding(false));
                string bomOnlyPath = Path.Combine(root, "bom_only.xml");
                File.WriteAllBytes(bomOnlyPath, new byte[] { 0xEF, 0xBB, 0xBF });
                string[] zeroFactPaths = { null, "", Path.Combine(root, "missing.xml"), emptyPath, wsPath, declOnlyPath, bomOnlyPath };
                foreach (string zeroPath in zeroFactPaths)
                {
                    List<Fact> z = CompareLiveWithMain(zeroPath);
                    if (z == null || z.Count != 0) return false;
                }

                // Inputs that main cannot parse must give zero facts in both.
                string declNoSpacePath = Path.Combine(root, "decl_nospace.xml");
                File.WriteAllText(declNoSpacePath, "<?xml version=\"1.0\"?><Tasks>" + singleTask + "</Tasks><Tasks/>", new UTF8Encoding(false));
                string multiRootPath = Path.Combine(root, "multiroot.xml");
                File.WriteAllText(multiRootPath, "<Tasks>" + singleTask + "</Tasks><Tasks/>", new UTF8Encoding(false));
                string truncatedPath = Path.Combine(root, "truncated.xml");
                File.WriteAllText(truncatedPath, "<Tasks><Task><Actions><Exec><Command>C:\\broken.exe</Command>", new UTF8Encoding(false));
                string garbagePath = Path.Combine(root, "garbage.xml");
                File.WriteAllText(garbagePath, "not xml <<< >>>", new UTF8Encoding(false));
                string unclosedDeclPath = Path.Combine(root, "unclosed_decl.xml");
                File.WriteAllText(unclosedDeclPath, "<?xml version=\"1.0\"<Task><Actions><Exec><Command>C:\\x.exe</Command></Exec></Actions></Task>", new UTF8Encoding(false));
                return CompareLiveUnparseableWithMain(declNoSpacePath) &&
                    CompareLiveUnparseableWithMain(multiRootPath) &&
                    CompareLiveUnparseableWithMain(truncatedPath) &&
                    CompareLiveUnparseableWithMain(garbagePath) &&
                    CompareLiveUnparseableWithMain(unclosedDeclPath);
            }
            finally { TryDeleteDir(root); }
        }

        private static string BuildLiveCompatTasksBody()
        {
            string surr = new string('z', 296) + "\uD83D\uDE00" + "tail";
            return
                "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\Folder\\<x>Sub</x>\\Task</URI></RegistrationInfo>" +
                "<Principals><Principal><UserId>CONTOSO\\<x>alice</x></UserId></Principal></Principals>" +
                "<Actions><Exec><Command>C:\\<x>Windows\\</x>cmd.exe</Command><Arguments>--a <x>--b</x> --c</Arguments></Exec></Actions></Task>" +
                "<Task xmlns=\"" + TaskNs + "\"><Principals><Principal><GroupId>BUILTIN\\<x>Users</x></GroupId></Principal></Principals>" +
                "<Actions><Exec><Command><x>cmd.exe</x></Command></Exec></Actions></Task>" +
                "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\BlankUid</URI></RegistrationInfo>" +
                "<Principals><Principal><UserId>   </UserId><GroupId>BUILTIN\\Administrators</GroupId></Principal></Principals>" +
                "<Actions><Exec><Command>C:\\blank.exe</Command></Exec></Actions></Task>" +
                "<Task xmlns=\"" + TaskNs + "\"><Custom><URI>\\Nested\\First</URI><Principal><UserId>CONTOSO\\nested</UserId></Principal>" +
                "<Actions><Exec><Command>C:\\nested.exe</Command><Arguments>" + surr + "</Arguments></Exec></Actions></Custom>" +
                "<RegistrationInfo><URI>\\Direct</URI></RegistrationInfo><Principals><Principal><UserId>CONTOSO\\direct</UserId></Principal></Principals>" +
                "<Actions><Exec><Command>C:\\direct.exe</Command></Exec></Actions></Task>" +
                "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\Cdata</URI></RegistrationInfo><Actions>" +
                "<Exec><Command>C:\\cd1.exe</Command><Arguments><![CDATA[before <?xml\ntest?> after]]></Arguments></Exec>" +
                "<Exec><Command>C:\\cd2.exe</Command><Arguments><![CDATA[before <?xml\r\ntest?> after]]></Arguments></Exec></Actions></Task>" +
                "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\Spaces</URI></RegistrationInfo><Actions>" +
                "<Exec><Command>C:\\Program<!-- --> <!-- -->Files\\x.exe</Command></Exec>" +
                "<Exec><Command xml:space=\"preserve\">C:\\Program<!-- --> <!-- -->Files\\x.exe</Command></Exec>" +
                "<Exec><Command>C:\\Program<!-- --> Files\\x.exe</Command></Exec>" +
                "<Exec><Command>C:\\Program <!-- -->Files\\x.exe</Command></Exec>" +
                "<Exec><Command>C:\\Program<![CDATA[ ]]>Files\\x.exe</Command></Exec>" +
                "<Exec><Command>C:\\Program<!-- -->&#x20;<!-- -->Files\\x.exe</Command></Exec>" +
                "<Exec><Command>C:\\a.exe</Command><Arguments>\n  <x>--flag</x>\n</Arguments></Exec></Actions></Task>" +
                "<Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\DupLive</URI></RegistrationInfo>" +
                "<Actions><Exec><Command>C:\\first.exe</Command><Command>C:\\second.exe</Command></Exec><ComHandler/></Actions>" +
                "<Actions><Exec><Command>C:\\ignored.exe</Command></Exec></Actions></Task>";
        }

        private static List<Fact> CompareLiveWithMain(string path)
        {
            var warnings = new List<string>();
            List<Fact> expected = FrozenMainScheduledTaskNormalizer.ToFacts(path);
            List<Fact> actual = ScheduledTaskNormalizer.ToFacts(path, warnings);
            return warnings.Count == 0 && TaskFactsMatch(expected, actual) ? actual : null;
        }

        private static bool CompareLiveUnparseableWithMain(string path)
        {
            var warnings = new List<string>();
            List<Fact> expected = FrozenMainScheduledTaskNormalizer.ToFacts(path);
            List<Fact> actual = ScheduledTaskNormalizer.ToFacts(path, warnings);
            return expected.Count == 0 && actual.Count == 0 &&
                warnings.Any(w => w.Contains(ArtifactNames.ScheduledTasksXml) && w.Contains("malformed or prohibited XML"));
        }

        private static bool TreeTask_LiveSafetyLimitsAndWarnings()
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                string dtdDir = Path.Combine(root, "dtd");
                Directory.CreateDirectory(dtdDir);
                string secret = Path.Combine(root, "secret.txt");
                File.WriteAllText(secret, "LIVE_DTD_SECRET", new UTF8Encoding(false));
                string dtdXml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                    "<!DOCTYPE Task [ <!ENTITY ext SYSTEM \"" + new Uri(secret).AbsoluteUri + "\"> ]>" +
                    "<Task xmlns=\"" + TaskNs + "\"><Actions><Exec><Command>&ext;</Command></Exec></Actions></Task>";
                File.WriteAllBytes(Path.Combine(dtdDir, ArtifactNames.ScheduledTasksXml), new UTF8Encoding(false).GetBytes(dtdXml));
                var dtdCase = new CaseData { ExtractPath = dtdDir };
                List<Fact> dtdFacts = FactStore.BuildFromCase(dtdCase).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                if (dtdFacts.Count != 0 || dtdCase.LoadWarnings.Any(w => w.Contains("LIVE_DTD_SECRET")) ||
                    !dtdCase.LoadWarnings.Any(w => w.Contains(ArtifactNames.ScheduledTasksXml) && w.Contains("malformed or prohibited XML")))
                    return false;

                string bigDir = Path.Combine(root, "big");
                Directory.CreateDirectory(bigDir);
                using (var fs = File.Create(Path.Combine(bigDir, ArtifactNames.ScheduledTasksXml)))
                    fs.SetLength(64L * 1024 * 1024 + 1);
                var bigCase = new CaseData { ExtractPath = bigDir };
                List<Fact> bigFacts = FactStore.BuildFromCase(bigCase).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                if (bigFacts.Count != 0 ||
                    !bigCase.LoadWarnings.Any(w => w.Contains(ArtifactNames.ScheduledTasksXml) && w.Contains("64 MiB")))
                    return false;

                string lockedDir = Path.Combine(root, "locked");
                Directory.CreateDirectory(lockedDir);
                string lockedPath = Path.Combine(lockedDir, ArtifactNames.ScheduledTasksXml);
                using (var exclusive = new FileStream(lockedPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
                {
                    byte[] sample = new UTF8Encoding(false).GetBytes("<Tasks/>");
                    exclusive.Write(sample, 0, sample.Length);
                    exclusive.Flush();
                    var lockedCase = new CaseData { ExtractPath = lockedDir };
                    List<Fact> lockedFacts = FactStore.BuildFromCase(lockedCase).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                    if (lockedFacts.Count != 0 ||
                        !lockedCase.LoadWarnings.Any(w => w.Contains(ArtifactNames.ScheduledTasksXml) && w.Contains("could not be read")))
                        return false;
                }

                string capDir = Path.Combine(root, "cap");
                Directory.CreateDirectory(capDir);
                var sb = new StringBuilder("<Tasks><Task xmlns=\"" + TaskNs + "\"><RegistrationInfo><URI>\\ManyLive</URI></RegistrationInfo><Actions>");
                for (int i = 0; i < 20001; i++) sb.Append("<Exec><Command>C:\\a.exe</Command></Exec>");
                sb.Append("</Actions></Task></Tasks>");
                File.WriteAllText(Path.Combine(capDir, ArtifactNames.ScheduledTasksXml), sb.ToString(), new UTF8Encoding(false));
                var capCase = new CaseData { ExtractPath = capDir };
                List<Fact> capFacts = FactStore.BuildFromCase(capCase).Facts.Where(f => f.Source == "ScheduledTask").ToList();
                return capFacts.Count == 20000 &&
                    capFacts[0].Id == "ScheduledTask_0" && capFacts[19999].Id == "ScheduledTask_19999" &&
                    capCase.LoadWarnings.Any(w => w.Contains(ArtifactNames.ScheduledTasksXml) && w.Contains("20000") && w.Contains("1"));
            }
            finally { TryDeleteDir(root); }
        }
    }
}
#endif
