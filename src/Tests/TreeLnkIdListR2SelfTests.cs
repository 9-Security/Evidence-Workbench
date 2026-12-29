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
        private static readonly Guid IdListInternetRoot = new Guid("871C5380-42A0-1069-A2EA-08002B30309D");

        // 0x1F users property view: size, type, sort index, data size, signature 0x23A3DFD5 at +6, then optional 1SPS blocks.
        private static byte[] UsersPropertyViewItem(string displayName)
        {
            var bytes = new List<byte>();
            bytes.AddRange(new byte[] { 0, 0, 0x1F, 0, 0, 0 });
            bytes.AddRange(BitConverter.GetBytes(0x23A3DFD5u));
            if (displayName != null)
                bytes.AddRange(TreeUserActivityR2TestHelpers.Build1SpsBlock(TreeUserActivityR2TestHelpers.StorageFmtid, true,
                    TreeUserActivityR2TestHelpers.BuildLpwstrPropRecord(10u, displayName)));
            else
                bytes.AddRange(new byte[20]);
            byte[] item = bytes.ToArray();
            BitConverter.GetBytes((ushort)item.Length).CopyTo(item, 0);
            BitConverter.GetBytes((ushort)(item.Length - 6)).CopyTo(item, 4);
            return item;
        }

        private static string Dump(Dictionary<string, string> fields)
        {
            return string.Join("|", fields.Select(x => x.Key + "=" + x.Value));
        }

        private static bool TreeLnkIdList_spoofed_names(StringBuilder log)
        {
            byte[] spoofView = IdItem(TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(
                TreeUserActivityR2TestHelpers.Build1SpsBlock(TreeUserActivityR2TestHelpers.StorageFmtid, true,
                    TreeUserActivityR2TestHelpers.BuildLpwstrPropRecord(10u, @"\\evil.example\x"))));
            var spoofs = new List<KeyValuePair<string, byte[]>>
            {
                new KeyValuePair<string, byte[]>("file entry", IdListOf(true,
                    IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "HOSTS", @"C:\Windows\System32\drivers\etc\hosts")))),
                new KeyValuePair<string, byte[]>("volume", IdListOf(true,
                    IdItem(TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\Windows\System32\evil.exe")))),
                new KeyValuePair<string, byte[]>("network", IdListOf(true,
                    IdItem(TreeUserActivityTestHelpers.BuildNetworkLocationItem(0xC3, @"\\evil.example\c$\x\y")))),
                new KeyValuePair<string, byte[]>("uri without scheme", IdListOf(true,
                    IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListInternetRoot)),
                    IdItem(TreeUserActivityTestHelpers.BuildUriItem(@"\\evil.example\share\x", true)))),
                new KeyValuePair<string, byte[]>("property view", IdListOf(true, spoofView))
            };
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var tree = new WindowsTree();
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                var header = new byte[12];
                header[0] = 2;
                int index = 0;
                foreach (var spoof in spoofs)
                {
                    var info = TreeLnkParser.Parse(IdListLnk(spoof.Value));
                    if (info.Fields.ContainsKey("Path") || info.PathFromIdList || FieldOf(info.Fields, "IdListPath") == null ||
                        !(FieldOf(info.Fields, "ParserNote") ?? "").Contains(TreeLnkIdList.NotUsedAsPathNote))
                        return LogFailCheck(log, "IdList_spoof_" + spoof.Key, Dump(info.Fields));
                    // With a LinkInfo path the list does not add the "not used" note: nothing was rejected.
                    var withInfo = TreeLnkParser.Parse(IdListLnk(spoof.Value, @"E:\real.txt")).Fields;
                    if (FieldOf(withInfo, "Path") != @"E:\real.txt" || (FieldOf(withInfo, "ParserNote") ?? "").Contains(TreeLnkIdList.NotUsedAsPathNote))
                        return LogFailCheck(log, "IdList_spoof_linkinfo_" + spoof.Key, Dump(withInfo));
                    string file = Path.Combine(root, "j" + index);
                    File.WriteAllBytes(file, header.Concat(IdListLnk(spoof.Value)).Concat(BitConverter.GetBytes(0xBABFFBAB)).ToArray());
                    string original = RecentRoot + "CustomDestinations/s" + index + ".customDestinations-ms";
                    tree.JumpListFiles.Add(new TreeLnkFile { FilePath = file, OriginalPath = original, RelativePath = original.Substring(2), Profile = "p" });
                    index++;
                }
                // Jump List facts: no Path and no network entity taken from a spoofed name.
                var facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "JumpList").ToList();
                if (facts.Count != spoofs.Count)
                    return LogFailCheck(log, "IdList_spoof_jump_count", facts.Count.ToString());
                foreach (var fact in facts)
                {
                    if (fact.EntityRefs.Any(e => e.Type == "Path" || e.Type == "Workstation" || e.Type == "ShareName" || e.Type == "RemoteIP") ||
                        fact.EntityRefs.Any(e => e.Type != "IdListPath" && (e.Value ?? "").IndexOf("evil", StringComparison.OrdinalIgnoreCase) >= 0))
                        return LogFailCheck(log, "IdList_spoof_jump_entities", string.Join("|", fact.EntityRefs.Select(e => e.Type + "=" + e.Value)));
                }
            }
            finally { TryDeleteDir(root); }

            // Control: a clean UNC root from a network item is a file system path, as in ShellBags.
            var unc = TreeLnkParser.Parse(IdListLnk(IdListOf(true,
                IdItem(TreeUserActivityTestHelpers.BuildNetworkLocationItem(0xC3, @"\\filesrv01\share"))))).Fields;
            if (FieldOf(unc, "Path") != @"\\filesrv01\share")
                return LogFailCheck(log, "IdList_unc_root", Dump(unc));
            return true;
        }

        private static bool TreeLnkIdList_damaged_lists_leave_notes(StringBuilder log)
        {
            const string linkInfoPath = @"E:\kept.txt";
            byte[] driveItem = IdItem(TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\"));
            var cases = new List<KeyValuePair<string, byte[]>>
            {
                new KeyValuePair<string, byte[]>("an item of size 1", IdListOf(false, BitConverter.GetBytes((ushort)1), new byte[6])),
                new KeyValuePair<string, byte[]>("an item of size 2", IdListOf(false, BitConverter.GetBytes((ushort)2), new byte[6])),
                new KeyValuePair<string, byte[]>("an item past its end", IdListOf(false, BitConverter.GetBytes((ushort)0xFFFF), driveItem)),
                new KeyValuePair<string, byte[]>("no terminator", new byte[] { 9 })
            };
            foreach (var item in cases)
            {
                var withInfo = TreeLnkParser.Parse(IdListLnk(item.Value, linkInfoPath)).Fields;
                var alone = TreeLnkParser.Parse(IdListLnk(item.Value)).Fields;
                string expected = "Shell item list " + (item.Key == "no terminator" ? "has no terminator" : "has " + item.Key);
                if (FieldOf(withInfo, "Path") != linkInfoPath || withInfo.ContainsKey("IdListPath") ||
                    !(FieldOf(withInfo, "ParserNote") ?? "").Contains(expected) ||
                    alone.Count == 0 || alone.ContainsKey("Path") || !(FieldOf(alone, "ParserNote") ?? "").Contains(expected))
                    return LogFailCheck(log, "IdList_damaged_" + item.Key, Dump(withInfo) + " / " + Dump(alone));
            }

            // One item that fills the whole 64 KiB list (65,533 bytes plus the terminator).
            var big = new byte[65533];
            BitConverter.GetBytes((ushort)big.Length).CopyTo(big, 0);
            big[2] = 0x31;
            Encoding.ASCII.GetBytes("BIG").CopyTo(big, 14);
            byte[] bigList = IdListOf(true, big);
            int caughtBefore = TreeLnkIdList.CaughtExceptionsForTest;
            TreeLnkIdList.DecodeCore(bigList, 0, bigList.Length);
            var bigFields = TreeLnkParser.Parse(IdListLnk(bigList, linkInfoPath)).Fields;
            if (bigList.Length != 65535 || FieldOf(bigFields, "Path") != linkInfoPath || FieldOf(bigFields, "IdListPath") != "BIG" ||
                TreeLnkIdList.CaughtExceptionsForTest != caughtBefore)
                return LogFailCheck(log, "IdList_64k_item", Dump(bigFields));

            // A whitespace DestList name does not replace a Path taken from the item list.
            var bytes = DestinationContainer(4, 1);
            IdListDestinationLink().CopyTo(bytes, 2048);
            WriteCfbUInt16(bytes, 2560 + 32 + 130 - 2, 1);
            Encoding.Unicode.GetBytes(" ").CopyTo(bytes, 2560 + 32 + 130);
            var blankName = TreeJumpListParser.Parse(bytes, true).Entries[0];
            if (blankName.Fields["Path"] != @"C:\A.TXT")
                return LogFailCheck(log, "IdList_jump_blank_destlist", string.Join("|", blankName.Fields.Select(x => x.Key + "=" + x.Value)));
            return true;
        }

        private static bool TreeLnkIdList_shellbags_decoder_changes(StringBuilder log)
        {
            ShellItemDecodeResult named = ShellItemDecoder.Decode(TreeUserActivityTestHelpers.AppendTerminator(UsersPropertyViewItem("Search Results")));
            ShellItemDecodeResult bare = ShellItemDecoder.Decode(TreeUserActivityTestHelpers.AppendTerminator(UsersPropertyViewItem(null)));
            ShellItemDecodeResult internet = ShellItemDecoder.Decode(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListInternetRoot));
            if (named.Kind != ShellItemKind.PropertyView || named.Segment != "Search Results" ||
                bare.Kind != ShellItemKind.Unknown || bare.Segment != null || !(bare.Note ?? "").Contains("users property view") ||
                internet.Kind != ShellItemKind.RootFolder || internet.Segment != "The Internet")
                return LogFailCheck(log, "ShellItem_users_view_and_internet",
                    named.Kind + ":" + named.Segment + " / " + bare.Kind + ":" + bare.Segment + " / " + internet.Segment);

            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var uc = new SyntheticRegfBuilder();
                SyntheticRegfKey bag = uc.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU");
                bag.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.AppendTerminator(UsersPropertyViewItem("Search Results"))));
                bag.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.AppendTerminator(UsersPropertyViewItem(null))));
                bag.AddValue(SyntheticRegfValue.Binary("2", TreeUserActivityTestHelpers.BuildRootFolderItem(IdListInternetRoot)));
                string path = uc.WriteTo(Path.Combine(root, "views_UsrClass.dat"));
                var tree = new WindowsTree();
                tree.UserClassHives.Add(new TreeUserHive
                {
                    FilePath = path,
                    OriginalPath = "C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat",
                    ProfileName = "alice"
                });
                var bags = FactStore.BuildFromCase(new CaseData { ExtractPath = root, WindowsTree = tree }).Facts
                    .Where(f => f.Source == "ShellBags").ToList();
                foreach (string shellPath in new[] { "ShellPath=Search Results;", "ShellPath=<unknown>;", "ShellPath=The Internet;" })
                {
                    Fact match = bags.FirstOrDefault(f => f.Details.Contains(shellPath));
                    if (match == null || TaskEntity(match, "Path") != null)
                        return LogFailCheck(log, "ShellBags_users_view_and_internet", shellPath + " in " + string.Join(" | ", bags.Select(f => f.Details)));
                }
                if (bags.Any(f => f.Details.Contains("{DFD5") || f.Details.Contains("{871C5380")))
                    return LogFailCheck(log, "ShellBags_no_fake_guid", string.Join(" | ", bags.Select(f => f.Details)));
            }
            finally { TryDeleteDir(root); }
            return true;
        }
    }
}
#endif
