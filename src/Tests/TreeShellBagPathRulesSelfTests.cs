#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static readonly Guid SbMyComputerGuid = new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D");
        private static readonly Guid SbNetworkGuid = new Guid("F02C1A0D-BE21-4350-88B0-7367FC96EF3C");

        // File system names below a clean drive root must be valid Windows names: ':' (alternate data stream look),
        // wildcards, DOS device names and a trailing dot give no Path for the item or its children.
        private static bool TreeShellBags_strict_fs_segments(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectSbStrictFs_");
            try
            {
                var uc = new SyntheticRegfBuilder();
                SyntheticRegfKey bag = uc.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU");
                SyntheticRegfKey comp = AddSbItem(bag, "0", TreeUserActivityTestHelpers.BuildRootFolderItem(SbMyComputerGuid));
                SyntheticRegfKey drive = AddSbItem(comp, "0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\"));

                SyntheticRegfKey users = AddSbItem(drive, "0", SbFolder("USERS", "Users"));
                SyntheticRegfKey x = AddSbItem(users, "0", SbFolder("X", "x"));
                AddSbItem(x, "0", SbFolder("DOCUME~1", "Documents"));

                SyntheticRegfKey ads = AddSbItem(drive, "1", TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "REPORT~1.TXT", "report.txt:payload"));
                AddSbItem(ads, "0", SbFolder("CHILD", "child"));
                AddSbItem(drive, "2", SbFolder("NUL.TXT", "NUL.txt"));
                AddSbItem(drive, "3", SbFolder("AB~1", "a*b"));
                SyntheticRegfKey dot = AddSbItem(drive, "4", SbFolder("NAME~1", "name."));
                AddSbItem(dot, "0", SbFolder("INNER", "inner"));
                AddSbItem(drive, "5", SbFolder("CONFIG.SYS", "CONFIG.SYS"));
                AddSbItem(drive, "6", SbFolder("COM10", "COM10"));
                AddSbItem(drive, "7", SbFolder("RSUM~1", "r\u00E9sum\u00E9 \u6587\u4EF6"));
                AddSbItem(drive, "8", SbFolder("MICARP~1", "Mi carpeta"));
                AddSbItem(drive, "9", SbFolder("PIPE~1", "a|b"));
                AddSbItem(drive, "10", SbFolder("SPACE~1", "trailing "));
                byte[] pvBlock = TreeUserActivityR2TestHelpers.Build1SpsBlock(
                    TreeUserActivityR2TestHelpers.StorageFmtid, true, BuildRawLpwstrPropRecord(10u, "view.txt:payload\0"));
                AddSbItem(drive, "11", TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(pvBlock));
                AddSbItem(drive, "12", SbFolder("LPT~1", "LPT\u00B9"));
                AddSbItem(drive, "13", SbFolder("CONIN$", "conin$"));
                AddSbItem(drive, "14", SbFolder("CONOUT~1.TXT", "CONOUT$.txt"));

                FactStore store = BuildSbStore(root, uc, "strictfs_UsrClass.dat");
                List<Fact> bags = store.Facts.Where(f => f.Source == "ShellBags").ToList();

                string[][] expected =
                {
                    new[] { @"0\0", @"C:\" },
                    new[] { @"0\0\0\0\0", @"C:\Users\x\Documents" },
                    new[] { @"0\0\1", null },
                    new[] { @"0\0\1\0", null },
                    new[] { @"0\0\2", null },
                    new[] { @"0\0\3", null },
                    new[] { @"0\0\4", null },
                    new[] { @"0\0\4\0", null },
                    new[] { @"0\0\5", @"C:\CONFIG.SYS" },
                    new[] { @"0\0\6", @"C:\COM10" },
                    new[] { @"0\0\7", "C:\\r\u00E9sum\u00E9 \u6587\u4EF6" },
                    new[] { @"0\0\8", @"C:\Mi carpeta" },
                    new[] { @"0\0\9", null },
                    new[] { @"0\0\10", null },
                    new[] { @"0\0\11", null },
                    new[] { @"0\0\12", null },
                    new[] { @"0\0\13", null },
                    new[] { @"0\0\14", null }
                };
                if (!CheckSbPaths(log, "SbStrictFs", bags, expected)) return false;

                // The display text is unchanged: the rejected name still shows in ShellPath.
                Fact adsFact = FindBagFactByBagPath(bags, @"0\0\1");
                if (ExtractBagDetail(adsFact, "ShellPath") != @"My Computer\C:\report.txt:payload" ||
                    ExtractBagDetail(FindBagFactByBagPath(bags, @"0\0\1\0"), "ShellPath") != @"My Computer\C:\report.txt:payload\child")
                    return LogFailCheck(log, "SbStrictFs_shellpath", adsFact == null ? "<missing>" : adsFact.Details);

                return CheckSbNoPathEntity(log, "SbStrictFs_store", store,
                    new[] { "payload", "NUL.txt", "a*b", "name.", "a|b", "trailing", "LPT\u00B9", "conin$", "CONOUT$" });
            }
            finally { TryDeleteDir(root); }
        }

        // UNC roots and server-only containers: the server must be a host name or canonical IPv4 address.
        private static bool TreeShellBags_strict_unc_roots(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectSbStrictUnc_");
            try
            {
                var uc = new SyntheticRegfBuilder();
                SyntheticRegfKey bag = uc.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU");
                SyntheticRegfKey net = AddSbItem(bag, "0", TreeUserActivityTestHelpers.BuildRootFolderItem(SbNetworkGuid));

                AddSbItem(AddSbItem(net, "0", SbNet(@"\\?\C:")), "0", SbFolder("WINDOWS", "Windows"));
                AddSbItem(AddSbItem(net, "1", SbNet(@"\\.\pipe\x")), "0", SbFolder("Y", "y"));
                AddSbItem(AddSbItem(net, "2", SbNet(@"\\evil:80\public")), "0", SbFolder("DOCS", "docs"));
                AddSbItem(AddSbItem(net, "3", SbNet(@"\\a..b\s")), "0", SbFolder("Z", "z"));
                AddSbItem(AddSbItem(net, "4", SbNet(@"\\2130706433\s")), "0", SbFolder("Z", "z"));
                AddSbItem(AddSbItem(AddSbItem(net, "5", SbNet(@"\\?")), "0", SbNet(@"\\fileserver\pub")), "0", SbFolder("DIR", "dir"));
                AddSbItem(AddSbItem(net, "6", SbNet(@"\\evil:80")), "0", SbNet(@"\\fileserver\pub"));
                AddSbItem(AddSbItem(net, "7", SbNet(@"\\filesrv01\share")), "0", SbFolder("DIR", "dir"));
                AddSbItem(AddSbItem(net, "8", SbNet(@"\\fileserver")), "0", SbNet(@"\\fileserver\pub"));
                AddSbItem(net, "9", SbNet(@"\\192.0.2.7\c$"));
                AddSbItem(AddSbItem(net, "10", SbNet("Microsoft Windows Network")), "0", SbNet(@"\\fileserver\pub"));
                AddSbItem(AddSbItem(net, "11", SbNet(@"\\?")), "0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\"));
                AddSbItem(AddSbItem(net, "12", SbNet("evil:80")), "0", SbNet(@"\\fileserver\pub"));
                AddSbItem(net, "13", SbNet(@"\\fileserver\NUL"));
                // Inputs the old rules accepted (the '\\.\pipe' cases above were already refused before this change).
                AddSbItem(AddSbItem(net, "14", SbNet(@"\\?\UNC")), "0", SbFolder("X", "x"));
                AddSbItem(AddSbItem(net, "15", SbNet(@"\\x y\s")), "0", SbFolder("X", "x"));
                AddSbItem(AddSbItem(net, "16", SbNet(@"\\evil.\s")), "0", SbFolder("X", "x"));
                AddSbItem(AddSbItem(net, "17", SbNet(@"\\fileserver\c:")), "0", SbFolder("X", "x"));
                AddSbItem(AddSbItem(net, "18", SbNet("a|b")), "0", SbNet(@"\\fileserver\pub"));
                // Positive controls: a bare IPv4 container as in CFReDS, and a UNC root with a trailing backslash.
                AddSbItem(AddSbItem(net, "19", SbNet("10.11.11.128")), "0", SbNet(@"\\fileserver\pub"));
                AddSbItem(net, "20", SbNet(@"\\fileserver\pub\"));

                FactStore store = BuildSbStore(root, uc, "strictunc_UsrClass.dat");
                List<Fact> bags = store.Facts.Where(f => f.Source == "ShellBags").ToList();

                string[][] expected =
                {
                    new[] { @"0\0", null },
                    new[] { @"0\0\0", null },
                    new[] { @"0\1", null },
                    new[] { @"0\1\0", null },
                    new[] { @"0\2", null },
                    new[] { @"0\2\0", null },
                    new[] { @"0\3", null },
                    new[] { @"0\3\0", null },
                    new[] { @"0\4", null },
                    new[] { @"0\4\0", null },
                    new[] { @"0\5", null },
                    new[] { @"0\5\0", null },
                    new[] { @"0\5\0\0", null },
                    new[] { @"0\6", null },
                    new[] { @"0\6\0", null },
                    new[] { @"0\7", @"\\filesrv01\share" },
                    new[] { @"0\7\0", @"\\filesrv01\share\dir" },
                    new[] { @"0\8", null },
                    new[] { @"0\8\0", @"\\fileserver\pub" },
                    new[] { @"0\9", @"\\192.0.2.7\c$" },
                    new[] { @"0\10", null },
                    new[] { @"0\10\0", @"\\fileserver\pub" },
                    new[] { @"0\11", null },
                    new[] { @"0\11\0", null },
                    new[] { @"0\12", null },
                    new[] { @"0\12\0", null },
                    new[] { @"0\13", null },
                    new[] { @"0\14", null },
                    new[] { @"0\14\0", null },
                    new[] { @"0\15", null },
                    new[] { @"0\15\0", null },
                    new[] { @"0\16", null },
                    new[] { @"0\16\0", null },
                    new[] { @"0\17", null },
                    new[] { @"0\17\0", null },
                    new[] { @"0\18", null },
                    new[] { @"0\18\0", null },
                    new[] { @"0\19", null },
                    new[] { @"0\19\0", @"\\fileserver\pub" },
                    new[] { @"0\20", @"\\fileserver\pub" }
                };
                if (!CheckSbPaths(log, "SbStrictUnc", bags, expected)) return false;

                Fact devFact = FindBagFactByBagPath(bags, @"0\0\0");
                if (ExtractBagDetail(devFact, "ShellPath") != @"Network\\\?\C:\Windows")
                    return LogFailCheck(log, "SbStrictUnc_shellpath", devFact == null ? "<missing>" : devFact.Details);

                if (!CheckSbNoPathEntity(log, "SbStrictUnc_store", store,
                    new[] { @"\\?", @"\\.", "evil", "a..b", "2130706433", "pipe", @"C:\", "NUL", "UNC", "x y", @"\c:", "a|b" }))
                    return false;
                // Only the clean controls carry a Path, and the paths below rejected containers never appear.
                int fileserverPaths = store.Facts.Count(f => f.EntityRefs.Any(e => e.Type == "Path" && e.Value == @"\\fileserver\pub"));
                if (fileserverPaths != 4 || store.GetByEntity("Path", @"\\fileserver\pub").Count != 4 ||
                    store.GetByEntity("Path", @"\\filesrv01\share\dir").Count != 1 ||
                    store.GetByEntity("Path", @"\\?\C:").Count != 0 || store.GetByEntity("Path", @"\\evil:80\public").Count != 0)
                    return LogFailCheck(log, "SbStrictUnc_fileserver_count", fileserverPaths.ToString());
                return true;
            }
            finally { TryDeleteDir(root); }
        }

        // The live shellbags.csv DecodedPath is a phase-1 name scan: display text (Details and a DecodedPath entity,
        // trimmed and cut to 8,192 characters), never a Path entity, also for CSVs written by older builds.
        private static bool TreeShellBags_live_decoded_path_rules(StringBuilder log)
        {
            string long8192 = new string('a', 8192);
            string bounded8193 = ShellBagsNormalizer.BoundDecodedPath(long8192 + "b");
            if (ShellBagsNormalizer.BoundDecodedPath(long8192) != long8192 ||
                bounded8193.Length != 8192 || !bounded8193.EndsWith("...", StringComparison.Ordinal) ||
                ShellBagsNormalizer.BoundDecodedPath(@" Users\x ") != @"Users\x" ||
                ShellBagsNormalizer.BoundDecodedPath("   ") != "" || ShellBagsNormalizer.BoundDecodedPath(null) != "")
                return LogFailCheck(log, "SbLive_bound", "len8193=" + bounded8193.Length);

            // The parser leaves DecodedPath empty when an item it cannot read, a truncated item or an incomplete header
            // follows a decoded name, so it never joins names across a gap; undecoded root items before the first name
            // are fine. A single item holding '\' still gives "Windows\Tasks", which is why the value is never a Path.
            byte[] undecodedType = { 6, 0, 0x47, 0, 0, 0 };
            var gapCases = new Dictionary<string, byte[]>
            {
                { "middle", SbLiveBlob(SbLiveName("Windows"), undecodedType, SbLiveName("Tasks")) },
                { "trailing", SbLiveBlob(SbLiveName("Windows"), undecodedType) },
                { "truncated", SbLiveRaw(SbLiveName("Windows"), new byte[] { 0x20, 0x00, 0x31 }) },
                { "header2", SbLiveRaw(SbLiveName("Windows"), new byte[] { 0x05, 0x00 }) },
                { "header1", SbLiveRaw(SbLiveName("Windows"), new byte[] { 0x05 }) },
                { "size1", SbLiveBlob(SbLiveName("Windows"), new byte[] { 0x01, 0x00 }, SbLiveName("Tasks")) }
            };
            foreach (KeyValuePair<string, byte[]> item in gapCases)
            {
                ShellBagsParser.DecodeResult res = ShellBagsParser.DecodeShellItemBlob(item.Value);
                if (res.Path != null || res.ParserNote == null ||
                    res.ParserNote.IndexOf(ShellBagsParser.UndecodedItemAfterNameNote, StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "SbLive_gap_" + item.Key, "path=" + (res.Path ?? "<null>") + ", note=" + (res.ParserNote ?? "<null>"));
            }
            var okCases = new Dictionary<string, string>
            {
                { "root_first", "Test" },
                { "two_names", @"Windows\Tasks" },
                { "one_item_backslash", @"Windows\Tasks" },
                { "unterminated_end", "Windows" }
            };
            var okBlobs = new Dictionary<string, byte[]>
            {
                { "root_first", SbLiveBlob(TreeUserActivityTestHelpers.BuildRootFolderItem(SbMyComputerGuid).Take(20).ToArray(), SbLiveName("Test")) },
                { "two_names", SbLiveBlob(SbLiveName("Windows"), SbLiveName("Tasks")) },
                { "one_item_backslash", SbLiveBlob(SbLiveName(@"Windows\Tasks")) },
                { "unterminated_end", SbLiveRaw(SbLiveName("Windows")) }
            };
            foreach (KeyValuePair<string, string> item in okCases)
            {
                ShellBagsParser.DecodeResult res = ShellBagsParser.DecodeShellItemBlob(okBlobs[item.Key]);
                if (res.Path != item.Value)
                    return LogFailCheck(log, "SbLive_ok_" + item.Key, "path=" + (res.Path ?? "<null>"));
            }

            string dir = CreateTempDir("IRCollectSbLiveNorm_");
            try
            {
                string csv = Path.Combine(dir, ArtifactNames.ShellBagsCsv);
                File.WriteAllText(csv,
                    "Sid,User,BagPath,RegistryKey,ValueName,DecodedPath,MruSlot,LastWriteTime,ParserNote,SourceFile\r\n" +
                    "S-1-5-21-1,u,0,,1,report.txt:payload,1,2026-04-08T10:00:00Z,,ShellBags_x.reg\r\n" +
                    "S-1-5-21-1,u,1,,2,Users\\x\\Documents,2,2026-04-08T10:00:00Z,,ShellBags_x.reg\r\n" +
                    "S-1-5-21-1,u,2,,3, Users\\x,3,2026-04-08T10:00:00Z,,ShellBags_x.reg\r\n" +
                    "S-1-5-21-1,u,3,,4,Users\\x ,4,2026-04-08T10:00:00Z,,ShellBags_x.reg\r\n" +
                    "S-1-5-21-1,u,4,,5,C:\\Users\\x,5,2026-04-08T10:00:00Z,,ShellBags_x.reg\r\n" +
                    "S-1-5-21-1,u,5,,6,a; MruSlot=99,6,2026-04-08T10:00:00Z,,ShellBags_x.reg\r\n" +
                    "S-1-5-21-1,u,6,,7,,7,2026-04-08T10:00:00Z,,ShellBags_x.reg\r\n" +
                    // Other columns cannot add a field to Details either.
                    "S-1-5-21-1,u,7; MruSlot=99,k; MruSlot=99,8; MruSlot=99,Users\\y,8; MruSlot=99,2026-04-08T10:00:00Z,,s; MruSlot=99\r\n",
                    new UTF8Encoding(false));
                List<Fact> facts = ShellBagsNormalizer.ToFacts(csv);
                string[] expected = { "report.txt:payload", @"Users\x\Documents", @"Users\x", @"Users\x", @"C:\Users\x", "a; MruSlot=99", null, @"Users\y" };
                if (facts.Count != expected.Length) return LogFailCheck(log, "SbLive_normalizer_count", facts.Count.ToString());
                for (int i = 0; i < expected.Length; i++)
                {
                    Fact f = facts[i];
                    EntityRef decoded = f.EntityRefs.FirstOrDefault(e => e.Type == ShellBagsNormalizer.DecodedPathEntity);
                    string shown = expected[i] == null ? null : expected[i].Replace(';', ',');
                    bool detailsOk = expected[i] == null
                        ? f.Details.IndexOf("DecodedPath=", StringComparison.Ordinal) < 0
                        : f.Details.StartsWith("DecodedPath=" + shown + "; ", StringComparison.Ordinal);
                    if (f.EntityRefs.Any(e => e.Type == "Path") ||
                        (decoded == null ? null : decoded.Value) != expected[i] || !detailsOk ||
                        f.Details.IndexOf("; MruSlot=99", StringComparison.Ordinal) >= 0)
                        return LogFailCheck(log, "SbLive_normalizer_" + i, f.Details);
                }
            }
            finally { TryDeleteDir(dir); }

            if (FactStoreBuildCoordinator.WindowsRulesRevision < 25)
                return LogFailCheck(log, "SbLive_revision", FactStoreBuildCoordinator.WindowsRulesRevision.ToString());
            return true;
        }

        private static byte[] SbLiveRaw(params byte[][] items)
        {
            var all = new List<byte>();
            foreach (byte[] item in items) all.AddRange(item);
            return all.ToArray();
        }

        // One item in the live parser's layout (size, type 0x31, ASCII name at offset 3, NUL).
        private static byte[] SbLiveName(string name)
        {
            byte[] text = Encoding.ASCII.GetBytes(name);
            var item = new byte[3 + text.Length + 1];
            item[0] = (byte)item.Length;
            item[2] = 0x31;
            Buffer.BlockCopy(text, 0, item, 3, text.Length);
            return item;
        }

        private static byte[] SbLiveBlob(params byte[][] items)
        {
            var all = new List<byte>();
            foreach (byte[] item in items) all.AddRange(item);
            all.Add(0);
            all.Add(0);
            return all.ToArray();
        }

        private static SyntheticRegfKey AddSbItem(SyntheticRegfKey parent, string name, byte[] item)
        {
            parent.AddValue(SyntheticRegfValue.Binary(name, item));
            return parent.AddSubkey(name);
        }

        private static byte[] SbFolder(string shortName, string longName)
        {
            return TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, shortName, longName);
        }

        private static byte[] SbNet(string location)
        {
            return TreeUserActivityTestHelpers.BuildNetworkLocationItem(0xC3, location);
        }

        private static FactStore BuildSbStore(string root, SyntheticRegfBuilder uc, string fileName)
        {
            string path = uc.WriteTo(Path.Combine(root, fileName));
            var tree = new WindowsTree();
            tree.UserClassHives.Add(new TreeUserHive
            {
                FilePath = path,
                OriginalPath = "C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat",
                ProfileName = "alice"
            });
            return FactStore.BuildFromCase(new CaseData { ExtractPath = root, WindowsTree = tree });
        }

        private static bool CheckSbPaths(StringBuilder log, string name, List<Fact> bags, string[][] expected)
        {
            for (int i = 0; i < expected.Length; i++)
            {
                Fact fact = FindBagFactByBagPath(bags, expected[i][0]);
                if (fact == null)
                    return LogFailCheck(log, name, "missing fact " + expected[i][0] + " (facts=" + bags.Count + ")");
                string path = TaskEntity(fact, "Path");
                if (!string.Equals(path, expected[i][1], StringComparison.Ordinal))
                    return LogFailCheck(log, name, expected[i][0] + ": Path=" + (path ?? "<null>") +
                        ", expected " + (expected[i][1] ?? "<null>") + ", details=" + fact.Details);
            }
            return true;
        }

        // No fact in the store, from any source, has a Path entity holding one of the rejected names.
        private static bool CheckSbNoPathEntity(StringBuilder log, string name, FactStore store, string[] needles)
        {
            foreach (Fact fact in store.Facts)
                foreach (EntityRef entity in fact.EntityRefs)
                {
                    if (entity == null || entity.Type != "Path" || entity.Value == null) continue;
                    foreach (string needle in needles)
                        if (entity.Value.IndexOf(needle, StringComparison.Ordinal) >= 0)
                            return LogFailCheck(log, name, "Path entity " + entity.Value + " (" + fact.Source + ")");
                }
            if (store.EntityIndex == null) return LogFailCheck(log, name, "no entity index");
            foreach (string key in store.EntityIndex.Keys)
            {
                if (!key.StartsWith("Path:", StringComparison.Ordinal)) continue;
                foreach (string needle in needles)
                    if (key.IndexOf(needle.ToLowerInvariant(), StringComparison.Ordinal) >= 0)
                        return LogFailCheck(log, name, "entity index key " + key);
            }
            return true;
        }
    }
}
#endif
