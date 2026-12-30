#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static byte[] NetItem(string location)
        {
            return IdItem(TreeUserActivityTestHelpers.BuildNetworkLocationItem(0xC3, location));
        }

        private static byte[] CDriveList(params byte[][] items)
        {
            var all = new List<byte[]>
            {
                IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListMyComputer)),
                IdItem(TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\"))
            };
            all.AddRange(items);
            return IdListOf(true, all.ToArray());
        }

        private static byte[] FileItem(string longName)
        {
            return IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "SHORT~1", longName));
        }

        // ANSI URI item whose single 'X' byte is replaced by 0xE9, which the decoder shows as '?'.
        private static byte[] LossyUriItem(string uriWithX)
        {
            byte[] item = IdItem(TreeUserActivityTestHelpers.BuildUriItem(uriWithX, false));
            int at = Array.IndexOf(item, (byte)'X', 4);
            item[at] = 0xE9;
            return item;
        }

        // Builds one custom Jump List per list and returns the JumpList facts.
        private static List<Fact> JumpFactsFor(IList<byte[]> lists)
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var tree = new WindowsTree();
                var header = new byte[12];
                header[0] = 2;
                for (int i = 0; i < lists.Count; i++)
                {
                    string file = Path.Combine(root, "j" + i);
                    File.WriteAllBytes(file, header.Concat(IdListLnk(lists[i])).Concat(BitConverter.GetBytes(0xBABFFBAB)).ToArray());
                    string original = RecentRoot + "CustomDestinations/v" + i + ".customDestinations-ms";
                    tree.JumpListFiles.Add(new TreeLnkFile { FilePath = file, OriginalPath = original, RelativePath = original.Substring(2), Profile = "p" });
                }
                return FactStore.BuildFromCase(new CaseData { ExtractPath = root, WindowsTree = tree }).Facts
                    .Where(f => f.Source == "JumpList").ToList();
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeLnkIdList_final_validator_routes(StringBuilder log)
        {
            ShellItemDecodeResult lossy = ShellItemDecoder.Decode(TreeUserActivityTestHelpers.AppendTerminator(
                LossyUriItem("http://192.0.2.10X.example.test/path")));
            if (lossy.Kind != ShellItemKind.Uri || !lossy.Lossy || lossy.Segment != "http://192.0.2.10?.example.test/path")
                return LogFailCheck(log, "IdList_lossy_flag", lossy.Kind + ":" + lossy.Segment);

            var negatives = new List<KeyValuePair<string, byte[]>>
            {
                new KeyValuePair<string, byte[]>("lossy_uri", InternetUriList(TreeUserActivityTestHelpers.AppendTerminator(
                    LossyUriItem("http://192.0.2.10X.example.test/path")))),
                new KeyValuePair<string, byte[]>("device_path", IdListOf(true, NetItem(@"\\?\C:"))),
                new KeyValuePair<string, byte[]>("server_with_port", IdListOf(true, NetItem(@"\\evil:80\public"))),
                new KeyValuePair<string, byte[]>("pipe", IdListOf(true, NetItem(@"\\.\pipe\x"))),
                new KeyValuePair<string, byte[]>("long_unc_prefix", IdListOf(true, NetItem(@"\\?\UNC\srv\s"))),
                new KeyValuePair<string, byte[]>("uri_in_zip", IdListOf(true,
                    IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListMyComputer)),
                    IdItem(TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\")),
                    IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "ARCHIVE.ZIP", "archive.zip")),
                    IdItem(TreeUserActivityTestHelpers.BuildUriItem("http://192.0.2.25/file", true)))),
                new KeyValuePair<string, byte[]>("view_colon_on_drive", CDriveList(NamedPropertyViewItem("report.txt:payload"))),
                new KeyValuePair<string, byte[]>("dotdot_file_entry", CDriveList(FileItem("a"), FileItem(".."), FileItem("b"))),
                new KeyValuePair<string, byte[]>("colon_file_entry", CDriveList(FileItem("a:b"))),
                new KeyValuePair<string, byte[]>("trailing_dot", CDriveList(FileItem("name."))),
                new KeyValuePair<string, byte[]>("trailing_space", CDriveList(FileItem("name "))),
                new KeyValuePair<string, byte[]>("reserved_char", CDriveList(FileItem("a*b"))),
                new KeyValuePair<string, byte[]>("quote_char", CDriveList(FileItem("a\"b")))
            };
            foreach (var item in negatives)
                if (!CheckRejected(log, item.Key, item.Value)) return false;

            var facts = JumpFactsFor(negatives.Select(x => x.Value).ToList());
            if (facts.Count != negatives.Count)
                return LogFailCheck(log, "IdList_validator_jump_count", facts.Count.ToString());
            foreach (var fact in facts)
                if (fact.EntityRefs.Any(e => e.Type == "Path" || e.Type == "Workstation" || e.Type == "ShareName" || e.Type == "RemoteIP"))
                    return LogFailCheck(log, "IdList_validator_jump_entities", string.Join("|", fact.EntityRefs.Select(e => e.Type + "=" + e.Value)));

            var controls = new List<KeyValuePair<string, byte[]>>
            {
                new KeyValuePair<string, byte[]>(@"C:\Users\x\a.txt", MyComputerCDriveList("Users", "x", "a.txt")),
                new KeyValuePair<string, byte[]>(@"\\filesrv01\share\x", IdListOf(true, NetItem(@"\\filesrv01\share"), FileItem("x"))),
                new KeyValuePair<string, byte[]>(@"\\fileserver", IdListOf(true, NetItem(@"\\fileserver"))),
                new KeyValuePair<string, byte[]>("https://example.test/a?b=1", InternetUriList(
                    TreeUserActivityTestHelpers.BuildUriItem("https://example.test/a?b=1", false))),
                new KeyValuePair<string, byte[]>("Microsoft.MicrosoftEdge_8wekyb3d8bbwe!MicrosoftEdge", IdListOf(true,
                    NamedPropertyViewItem("Microsoft.MicrosoftEdge_8wekyb3d8bbwe!MicrosoftEdge"))),
                new KeyValuePair<string, byte[]>("The Internet", IdListOf(true,
                    IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListInternetRoot))))
            };
            foreach (var item in controls)
            {
                var fields = TreeLnkParser.Parse(IdListLnk(item.Value)).Fields;
                if (FieldOf(fields, "Path") != item.Key)
                    return LogFailCheck(log, "IdList_validator_control", item.Key + " -> " + Dump(fields));
            }
            var controlFacts = JumpFactsFor(controls.Select(x => x.Value).ToList());
            foreach (var item in controls)
                if (!controlFacts.Any(f => f.EntityRefs.Any(e => e.Type == "Path" && e.Value == item.Key)))
                    return LogFailCheck(log, "IdList_validator_control_fact", item.Key);
            return true;
        }

        private static bool TreeLnkIdList_final_validator_strings(StringBuilder log)
        {
            var R = TreeLnkIdListValidator.Route.FileSystem;
            var bad = new List<KeyValuePair<string, TreeLnkIdListValidator.Route>>();
            foreach (string p in new[]
            {
                @"\\?\C:", @"\\?\C:\x", @"\\.\pipe\x", @"\\?\UNC\srv\s", @"\\evil:80\public", @"\\user@host\s", @"\\..\s",
                @"\\srv", @"C:\a\..\b", @"C:\a\.\b", @"C:\a:b", @"C:\a.", @"C:\a ", @"C:\a*b", @"C:\a<b", @"C:\a|b",
                @"C:\a\\b", @"C:\a/b", "C:\\a\u0001b", "C:\\a\uFFFDb", "C:\\a\u202Eb", @"C:\" + new string('n', 256), @"C:x", "C",
                @"\\a..b\public", @"\\...\public", @"\\.a\s", @"\\a.\s", @"\\2130706433\public", @"\\0x7f000001\s",
                @"\\127.1\s", @"\\010.0.0.1\s", @"\\1.2.3.256\s", @"\\" + new string('h', 64) + @"\s",
                @"C:\Users\Alice\NUL.txt", @"C:\Temp\CON", @"C:\Reports\COM1.log", @"C:\x\lpt9", @"C:\x\nul .txt", @"\\srv\aux",
                "C:\\Reports\\COM\u00B9.txt", "C:\\Temp\\LPT\u00B2", "C:\\Users\\Alice\\com\u00B3.log",
                @"C:\x\CONIN$", @"C:\x\conout$.log", @"\\srv\CONOUT$"
            }) bad.Add(new KeyValuePair<string, TreeLnkIdListValidator.Route>(p, R));
            foreach (string p in new[] { @"\\srv\share", @"\\?", @"\\a:b", @"\\" })
                bad.Add(new KeyValuePair<string, TreeLnkIdListValidator.Route>(p, TreeLnkIdListValidator.Route.ServerRoot));
            foreach (string p in new[]
            {
                "http://a b", @"http://a\b", "http://a\u0001", "http://a\uFFFD", "C:x", "1http://a", "ht_tp://a", "http//a", ""
            }) bad.Add(new KeyValuePair<string, TreeLnkIdListValidator.Route>(p, TreeLnkIdListValidator.Route.Uri));
            foreach (string p in new[] { @"\\srv", @"a\..\b", @"a\.", "a:b", @"C:\a.", "a/b", "a\u0001", @"a\\b", "" })
                bad.Add(new KeyValuePair<string, TreeLnkIdListValidator.Route>(p, TreeLnkIdListValidator.Route.Display));
            foreach (var item in bad)
                if (TreeLnkIdListValidator.IsValid(item.Key, item.Value))
                    return LogFailCheck(log, "IdList_validator_rejects", item.Value + " " + item.Key);

            var good = new List<KeyValuePair<string, TreeLnkIdListValidator.Route>>
            {
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"C:\", R),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"C:\Users\x\a.txt", R),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"\\filesrv01\share\x", R),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"\\192.0.2.7\c$", R),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"\\srv01.corp.example.com\share", R),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"\\10.0.0.1\s", R),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"C:\" + new string('n', 255), R),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>("C:\\Users\\x\\Mi carpeta\\r\u00E9sum\u00E9 \u6587\u4EF6.docx", R),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"C:\x\CONFIG.SYS", R),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"C:\x\COM10.txt", R),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"C:\x\nullable.txt", R),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"C:\x\CONIN$x.txt", R),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"\\file_srv-01.corp.example", TreeLnkIdListValidator.Route.ServerRoot),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>("https://example.test/a?b=1#c", TreeLnkIdListValidator.Route.Uri),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>("ms-settings:network", TreeLnkIdListValidator.Route.Uri),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"Control Panel\Windows Update", TreeLnkIdListValidator.Route.Display),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>(@"My Computer\D:\archive.zip\inner\doc.txt", TreeLnkIdListValidator.Route.Display),
                new KeyValuePair<string, TreeLnkIdListValidator.Route>("Microsoft.Windows.SecHealthUI_cw5n1h2txyewy!SecHealthUI", TreeLnkIdListValidator.Route.Display)
            };
            foreach (var item in good)
                if (!TreeLnkIdListValidator.IsValid(item.Key, item.Value))
                    return LogFailCheck(log, "IdList_validator_accepts", item.Value + " " + item.Key);
            return true;
        }
    }
}
#endif
