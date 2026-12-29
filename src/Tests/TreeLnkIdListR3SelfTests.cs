#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils.Regf;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static readonly Guid IdListNetworkRoot = new Guid("F02C1A0D-BE21-4350-88B0-7367FC96EF3C");

        private static byte[] NamedPropertyViewItem(string name)
        {
            return IdItem(TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(
                TreeUserActivityR2TestHelpers.Build1SpsBlock(TreeUserActivityR2TestHelpers.StorageFmtid, true,
                    TreeUserActivityR2TestHelpers.BuildLpwstrPropRecord(10u, name))));
        }

        private static byte[] InternetUriList(byte[] uriItem, params byte[][] before)
        {
            var items = new List<byte[]>(before);
            items.Add(IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListInternetRoot)));
            items.Add(IdItem(uriItem));
            return IdListOf(true, items.ToArray());
        }

        // The list is decoded into IdListPath but gives no Path, and the parser says why.
        private static bool CheckRejected(StringBuilder log, string name, byte[] list)
        {
            var info = TreeLnkParser.Parse(IdListLnk(list));
            if (info.Fields.ContainsKey("Path") || info.PathFromIdList || FieldOf(info.Fields, "IdListPath") == null ||
                !(FieldOf(info.Fields, "ParserNote") ?? "").Contains(TreeLnkIdList.NotUsedAsPathNote))
                return LogFailCheck(log, "IdList_rejected_" + name, Dump(info.Fields));
            return true;
        }

        private static bool TreeLnkIdList_uri_must_be_clean(StringBuilder log)
        {
            var clean = TreeLnkParser.Parse(IdListLnk(InternetUriList(TreeUserActivityTestHelpers.BuildUriItem("https://example.test/x", true)))).Fields;
            if (FieldOf(clean, "Path") != "https://example.test/x")
                return LogFailCheck(log, "IdList_uri_clean", Dump(clean));

            string longUri = "http://example.test/" + new string('a', 1100);
            byte[] spoofNet = IdItem(TreeUserActivityTestHelpers.BuildNetworkLocationItem(0xC3, @"\\evil.example\c$\x\y"));
            var cases = new List<KeyValuePair<string, byte[]>>
            {
                new KeyValuePair<string, byte[]>("uri_truncated", InternetUriList(TreeUserActivityTestHelpers.BuildUriItem(longUri, false))),
                new KeyValuePair<string, byte[]>("uri_control_char", InternetUriList(TreeUserActivityTestHelpers.BuildUriItem("http://example.test/a\u0001b", true))),
                new KeyValuePair<string, byte[]>("uri_unterminated", InternetUriList(BuildUnterminatedUriItem("http://example.test/cut"))),
                new KeyValuePair<string, byte[]>("uri_after_tainted", InternetUriList(TreeUserActivityTestHelpers.BuildUriItem("http://example.test/t", true), spoofNet)),
                new KeyValuePair<string, byte[]>("uri_after_dotdot", InternetUriList(TreeUserActivityTestHelpers.BuildUriItem("http://example.test/d", true), NamedPropertyViewItem("..")))
            };
            ShellItemDecodeResult unterminated = ShellItemDecoder.Decode(BuildUnterminatedUriItem("http://example.test/cut"));
            if (unterminated.Kind != ShellItemKind.Uri || !unterminated.Unterminated || unterminated.Segment != "http://example.test/cut")
                return LogFailCheck(log, "IdList_uri_unterminated_flag", unterminated.Kind + ":" + unterminated.Segment);
            foreach (var item in cases)
                if (!CheckRejected(log, item.Key, item.Value)) return false;
            return true;
        }

        private static bool TreeLnkIdList_zip_and_view_names(StringBuilder log)
        {
            Func<string[], byte[]> zipList = names =>
            {
                var items = new List<byte[]>
                {
                    IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListMyComputer)),
                    IdItem(TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"D:\")),
                    IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "ARCHIVE.ZIP", "archive.zip"))
                };
                foreach (string name in names) items.Add(IdItem(TreeUserActivityR2TestHelpers.BuildZipContentsItem(0x34, name)));
                return IdListOf(true, items.ToArray());
            };
            var zipCases = new Dictionary<string, string[]>
            {
                { "zip_dotdot", new[] { "..", "payload.exe" } },
                { "zip_dot", new[] { ".", "payload.exe" } },
                { "zip_backslash", new[] { @"a\b", "payload.exe" } },
                { "zip_slash", new[] { "a/b" } },
                { "zip_colon", new[] { "c:x" } },
                { "zip_control_char", new[] { "bad\u0007name" } },
                { "zip_replacement_char", new[] { "bad\uFFFDname" } }
            };
            foreach (var item in zipCases)
                if (!CheckRejected(log, item.Key, zipList(item.Value))) return false;
            var cleanZip = TreeLnkParser.Parse(IdListLnk(zipList(new[] { "inner", "doc.txt" }))).Fields;
            if (FieldOf(cleanZip, "Path") != @"My Computer\D:\archive.zip\inner\doc.txt")
                return LogFailCheck(log, "IdList_zip_clean", Dump(cleanZip));

            // Allowlisted kinds (root folder, property view) never make a rejected name acceptable.
            var viewCases = new Dictionary<string, byte[]>
            {
                { "view_dotdot", IdListOf(true, NamedPropertyViewItem("..")) },
                { "view_dot", IdListOf(true, NamedPropertyViewItem(".")) },
                { "view_control_char", IdListOf(true, NamedPropertyViewItem("app\u0001name")) },
                { "view_replacement_char", IdListOf(true, NamedPropertyViewItem("app\uFFFDname")) },
                { "view_colon", IdListOf(true, NamedPropertyViewItem("c:evil")) },
                { "view_after_root_dotdot", IdListOf(true,
                    IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListMyComputer)), NamedPropertyViewItem("..")) }
            };
            foreach (var item in viewCases)
                if (!CheckRejected(log, item.Key, item.Value)) return false;
            var cleanView = TreeLnkParser.Parse(IdListLnk(IdListOf(true, NamedPropertyViewItem("Contoso.App")))).Fields;
            if (FieldOf(cleanView, "Path") != "Contoso.App")
                return LogFailCheck(log, "IdList_view_clean", Dump(cleanView));
            return true;
        }

        private static bool TreeLnkIdList_server_root(StringBuilder log)
        {
            byte[] server = IdItem(TreeUserActivityTestHelpers.BuildNetworkLocationItem(0xC3, @"\\fileserver"));
            byte[] withRoot = IdListOf(true, IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListNetworkRoot)), server);
            foreach (var list in new[] { withRoot, IdListOf(true, server) })
            {
                var fields = TreeLnkParser.Parse(IdListLnk(list)).Fields;
                if (FieldOf(fields, "Path") != @"\\fileserver" || !(FieldOf(fields, "ParserNote") ?? "").Contains(TreeLnkParser.IdListPathNote))
                    return LogFailCheck(log, "IdList_server_root", Dump(fields));
            }
            // A share under the server is a UNC root, as in ShellBags.
            var share = TreeLnkParser.Parse(IdListLnk(IdListOf(true, server,
                IdItem(TreeUserActivityTestHelpers.BuildNetworkLocationItem(0xC3, @"\\fileserver\pub"))))).Fields;
            if (FieldOf(share, "Path") != @"\\fileserver\pub")
                return LogFailCheck(log, "IdList_server_share", Dump(share));
            if (!CheckRejected(log, "server_dotdot", IdListOf(true, IdItem(TreeUserActivityTestHelpers.BuildNetworkLocationItem(0xC3, @"\\..")))) ||
                !CheckRejected(log, "server_colon", IdListOf(true, IdItem(TreeUserActivityTestHelpers.BuildNetworkLocationItem(0xC3, @"\\evil:80")))) ||
                !CheckRejected(log, "server_after_dotdot_view", IdListOf(true, NamedPropertyViewItem(".."), server)))
                return false;

            // Custom Jump List entry: readable target, Path and Workstation entities.
            var header = new byte[12];
            header[0] = 2;
            byte[] link = IdListLnk(withRoot);
            var custom = TreeJumpListParser.Parse(header.Concat(link).Concat(BitConverter.GetBytes(0xBABFFBAB)).ToArray(), false);
            if (custom.Fallback || custom.Entries.Count != 1 || FieldOf(custom.Entries[0].Fields, "Path") != @"\\fileserver" ||
                (custom.Entries[0].Note ?? "").Contains("target not readable"))
                return LogFailCheck(log, "IdList_server_custom_jump", custom.Note + " / " +
                    (custom.Entries.Count > 0 ? Dump(custom.Entries[0].Fields) + " " + custom.Entries[0].Note : ""));
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var tree = new WindowsTree();
                string file = Path.Combine(root, "j");
                File.WriteAllBytes(file, header.Concat(link).Concat(BitConverter.GetBytes(0xBABFFBAB)).ToArray());
                string original = RecentRoot + "CustomDestinations/srv.customDestinations-ms";
                tree.JumpListFiles.Add(new TreeLnkFile { FilePath = file, OriginalPath = original, RelativePath = original.Substring(2), Profile = "p" });
                var fact = FactStore.BuildFromCase(new CaseData { ExtractPath = root, WindowsTree = tree }).Facts.Single(f => f.Source == "JumpList");
                if (!fact.EntityRefs.Any(e => e.Type == "Path" && e.Value == @"\\fileserver") ||
                    !fact.EntityRefs.Any(e => e.Type == "Workstation" && e.Value == "fileserver"))
                    return LogFailCheck(log, "IdList_server_jump_fact", string.Join("|", fact.EntityRefs.Select(e => e.Type + "=" + e.Value)));
            }
            finally { TryDeleteDir(root); }
            return true;
        }

        // ShellBags: ZIP descendants and server-only network containers get no Path entity (the LNK side may only add
        // the server root, which ShellBags keeps as a clean start for a later share).
        private static bool TreeLnkIdList_shellbags_zip_and_server(StringBuilder log)
        {
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var uc = new SyntheticRegfBuilder();
                SyntheticRegfKey bag = uc.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU");
                bag.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildRootFolderItem(IdListMyComputer)));
                SyntheticRegfKey kPc = bag.AddSubkey("0");
                kPc.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"D:\")));
                SyntheticRegfKey kD = kPc.AddSubkey("0");
                kD.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "ARCHIVE.ZIP", "archive.zip", 9)));
                SyntheticRegfKey kZip = kD.AddSubkey("0");
                kZip.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityR2TestHelpers.BuildZipContentsItem(0x34, "..")));
                kZip.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityR2TestHelpers.BuildZipContentsItem(0x34, "payload.exe")));
                bag.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildRootFolderItem(IdListNetworkRoot)));
                bag.AddSubkey("1").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityR2TestHelpers.Build0xC3NetworkItem(@"\\fileserver")));
                string path = uc.WriteTo(Path.Combine(root, "zip_UsrClass.dat"));
                var tree = new WindowsTree();
                tree.UserClassHives.Add(new TreeUserHive
                {
                    FilePath = path,
                    OriginalPath = "C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat",
                    ProfileName = "alice"
                });
                var bags = FactStore.BuildFromCase(new CaseData { ExtractPath = root, WindowsTree = tree }).Facts
                    .Where(f => f.Source == "ShellBags").ToList();
                if (!bags.Any(f => TaskEntity(f, "Path") == @"D:\archive.zip"))
                    return LogFailCheck(log, "ShellBags_zip_container", string.Join(" | ", bags.Select(f => f.Details)));
                foreach (string shellPath in new[]
                {
                    @"ShellPath=My Computer\D:\archive.zip\..;", @"ShellPath=My Computer\D:\archive.zip\..\payload.exe;",
                    @"ShellPath=Network\\\fileserver;"
                })
                {
                    Fact match = bags.FirstOrDefault(f => f.Details.Contains(shellPath));
                    if (match == null || TaskEntity(match, "Path") != null)
                        return LogFailCheck(log, "ShellBags_no_path", shellPath + " in " + string.Join(" | ", bags.Select(f => f.Details)));
                }
            }
            finally { TryDeleteDir(root); }
            return true;
        }
    }
}
#endif
