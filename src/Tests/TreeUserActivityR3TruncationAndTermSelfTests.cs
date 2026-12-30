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
        private static bool TreeUserActivity_R3_TruncationAndTermination(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectBagR3TruncTerm_");
            try
            {
                return VerifyR3TruncationUnitAndBag(root, log) &&
                    VerifyR3TerminationUnitAndBag(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR3TruncationUnitAndBag(string root, StringBuilder log)
        {
            string asciiOver = new string('a', 1024) + @"\..\x";
            string utf16Over = new string('b', 1024) + @"\..\x";
            string netOver = @"\\srv\" + new string('n', 1024) + @"\..\x";
            string delOver = new string('d', 1024) + @"\..\x";
            string pvOver = new string('p', 1024) + @"\..\x";
            string volOver = new string('v', 1024) + @"\..\x";
            string uriOver = "https://example.test/" + new string('u', 1024);
            string exact1024 = new string('z', 1024);
            string exact255 = new string('w', 255);

            byte[] asciiOverItem = TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, asciiOver);
            byte[] utf16OverItem = TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "LONGB~1", utf16Over, 9);
            byte[] netOverItem = TreeUserActivityR2TestHelpers.Build0xC3NetworkItem(netOver);
            byte[] delOverItem = TreeUserActivityTestHelpers.BuildDelegateItem("LONGD~1", delOver, 9, true, true);
            byte[] pvOverBlock = TreeUserActivityR2TestHelpers.Build1SpsBlock(
                TreeUserActivityR2TestHelpers.StorageFmtid, true,
                TreeUserActivityR2TestHelpers.BuildLpwstrPropRecord(10u, pvOver));
            byte[] pvOverItem = TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(pvOverBlock);
            byte[] volOverItem = TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, volOver);
            byte[] uriOverItem = TreeUserActivityTestHelpers.BuildUriItem(uriOver, false, false, false);
            byte[] exact1024Item = TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "EXACT~1", exact1024, 9);

            // Unit checks: every truncated segment sets Truncated=true and FileSystemEligible=false while keeping 1,024-char Segment.
            ShellItemDecodeResult[] truncResults =
            {
                ShellItemDecoder.Decode(asciiOverItem),
                ShellItemDecoder.Decode(utf16OverItem),
                ShellItemDecoder.Decode(netOverItem),
                ShellItemDecoder.Decode(delOverItem),
                ShellItemDecoder.Decode(pvOverItem),
                ShellItemDecoder.Decode(volOverItem),
                ShellItemDecoder.Decode(uriOverItem)
            };
            for (int i = 0; i < truncResults.Length; i++)
            {
                ShellItemDecodeResult r = truncResults[i];
                if (r.Segment == null || r.Segment.Length != 1024 || !r.Truncated || r.FileSystemEligible)
                    return LogFailCheck(log, "R3TruncUnit_" + i,
                        "len=" + (r.Segment != null ? r.Segment.Length : -1) +
                        ", trunc=" + r.Truncated + ", elig=" + r.FileSystemEligible);
            }

            // Boundary positive control: exact 1,024 chars is NOT truncated and IS file-system eligible.
            ShellItemDecodeResult exactRes = ShellItemDecoder.Decode(exact1024Item);
            if (exactRes.Segment != exact1024 || exactRes.Truncated || !exactRes.FileSystemEligible)
                return LogFailCheck(log, "R3TruncExact1024Unit",
                    "trunc=" + exactRes.Truncated + ", elig=" + exactRes.FileSystemEligible);

            // End-to-end BagMRU walk: truncated segments and every descendant get NO Path entity, while ShellPath stays bounded.
            var uc = new SyntheticRegfBuilder();
            SyntheticRegfKey bag = uc.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU");

            // 0: My Computer -> 0: C:\ ->
            //   0: truncated ASCII short name -> 0: ChildA -> 0: GrandA
            //   1: truncated UTF-16 long name -> 0: ChildB -> 0: GrandB
            //   2: truncated delegate -> 0: ChildD
            //   3: exact 1,024-char long name (decoded whole, but over the 255-char Windows name limit) -> 0: ExactChild
            //   4: exact 255-char long name (positive control) -> 0: Exact255Child
            bag.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D"))));
            SyntheticRegfKey kComp = bag.AddSubkey("0");
            kComp.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\")));
            SyntheticRegfKey kC = kComp.AddSubkey("0");

            kC.AddValue(SyntheticRegfValue.Binary("0", asciiOverItem));
            SyntheticRegfKey kAscii = kC.AddSubkey("0");
            kAscii.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "CHILDA", "ChildA", 9)));
            kAscii.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "GRANDA", "GrandA", 9)));

            kC.AddValue(SyntheticRegfValue.Binary("1", utf16OverItem));
            SyntheticRegfKey kUtf16 = kC.AddSubkey("1");
            kUtf16.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "CHILDB", "ChildB", 9)));
            kUtf16.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "GRANDB", "GrandB", 9)));

            kC.AddValue(SyntheticRegfValue.Binary("2", delOverItem));
            kC.AddSubkey("2").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "CHILDD", "ChildD", 9)));

            kC.AddValue(SyntheticRegfValue.Binary("3", exact1024Item));
            kC.AddSubkey("3").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "EXCHILD", "ExactChild", 9)));

            kC.AddValue(SyntheticRegfValue.Binary("4", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "EXACT2~1", exact255, 9)));
            kC.AddSubkey("4").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "EX255C~1", "Exact255Child", 9)));

            // 1: Network ->
            //   0: truncated 0xC3 network location -> 0: ChildN
            //   1: truncated 1SPS property view -> 0: valid 0xC3 \\nas02\share -> 0: ChildP
            bag.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("F02C1A0D-BE21-4350-88B0-7367FC96EF3C"))));
            SyntheticRegfKey kNet = bag.AddSubkey("1");
            kNet.AddValue(SyntheticRegfValue.Binary("0", netOverItem));
            kNet.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "CHILDN", "ChildN", 9)));

            kNet.AddValue(SyntheticRegfValue.Binary("1", pvOverItem));
            SyntheticRegfKey kPv = kNet.AddSubkey("1");
            kPv.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityR2TestHelpers.Build0xC3NetworkItem(@"\\nas02\share")));
            kPv.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "CHILDP", "ChildP", 9)));

            List<Fact> bags = BuildShellBagFactsForTest(root, uc, "r3_trunc_UsrClass.dat");

            string[] noPathBags =
            {
                @"0\0\0", @"0\0\0\0", @"0\0\0\0\0",
                @"0\0\1", @"0\0\1\0", @"0\0\1\0\0",
                @"0\0\2", @"0\0\2\0",
                @"1\0", @"1\0\0",
                @"1\1", @"1\1\0", @"1\1\0\0"
            };
            for (int i = 0; i < noPathBags.Length; i++)
            {
                Fact f = FindBagFactByBagPath(bags, noPathBags[i]);
                string sp = ExtractBagDetail(f, "ShellPath");
                if (f == null || TaskEntity(f, "Path") != null || string.IsNullOrEmpty(sp) || sp.Length > 8192)
                    return LogFailCheck(log, "R3TruncNoPath_" + noPathBags[i],
                        "found=" + (f != null) + ", path=" + (f != null ? (TaskEntity(f, "Path") ?? "<null>") : "<missing>") +
                        ", spLen=" + (sp != null ? sp.Length : -1));
            }

            // Spot-check that ShellPath carries bounded segment text and descendant names.
            string spGrandA = ExtractBagDetail(FindBagFactByBagPath(bags, @"0\0\0\0\0"), "ShellPath") ?? "";
            string spGrandB = ExtractBagDetail(FindBagFactByBagPath(bags, @"0\0\1\0\0"), "ShellPath") ?? "";
            if (!spGrandA.EndsWith(@"\ChildA\GrandA", StringComparison.Ordinal) ||
                !spGrandB.EndsWith(@"\ChildB\GrandB", StringComparison.Ordinal))
                return LogFailCheck(log, "R3TruncShellPathText", "spA=" + spGrandA + ", spB=" + spGrandB);

            // An exact 1,024-char segment is decoded whole (full text in ShellPath) but is no valid Windows name (over
            // 255 characters), so it and its child get no Path; an exact 255-char segment and its child do.
            Fact exactFact = FindBagFactByBagPath(bags, @"0\0\3");
            Fact exactChild = FindBagFactByBagPath(bags, @"0\0\3\0");
            if (exactFact == null || TaskEntity(exactFact, "Path") != null ||
                ExtractBagDetail(exactFact, "ShellPath") != (@"My Computer\C:\" + exact1024) ||
                exactChild == null || TaskEntity(exactChild, "Path") != null)
                return LogFailCheck(log, "R3TruncExact1024Bag", "exact 1024-char segment got a Path entity or lost its ShellPath text");
            Fact exact255Fact = FindBagFactByBagPath(bags, @"0\0\4");
            Fact exact255Child = FindBagFactByBagPath(bags, @"0\0\4\0");
            if (exact255Fact == null || TaskEntity(exact255Fact, "Path") != (@"C:\" + exact255) ||
                exact255Child == null || TaskEntity(exact255Child, "Path") != (@"C:\" + exact255 + @"\Exact255Child"))
                return LogFailCheck(log, "R3TruncExact255Bag", "exact 255-char segment lost Path entity");

            return true;
        }

        private static bool VerifyR3TerminationUnitAndBag(string root, StringBuilder log)
        {
            byte[] untermDrive = BuildUnterminatedVolumeItem(0x2F, @"C:\");
            byte[] untermUnc = BuildUnterminatedNetworkItem(0xC3, @"\\srv01\share");
            byte[] untermShort = BuildUnterminatedFileShortItem(0x31, "UNTERMSHORT", false);
            byte[] untermShortU16 = BuildUnterminatedFileShortItem(0x35, "UNTERMU16", true);
            byte[] untermLong = BuildUnterminatedFileLongItem("UNTERM~1", "UntermLongName");
            byte[] untermUri = BuildUnterminatedUriItem("http://example.test/page");

            ShellItemDecodeResult rDrive = ShellItemDecoder.Decode(untermDrive);
            ShellItemDecodeResult rUnc = ShellItemDecoder.Decode(untermUnc);
            ShellItemDecodeResult rShort = ShellItemDecoder.Decode(untermShort);
            ShellItemDecodeResult rShortU16 = ShellItemDecoder.Decode(untermShortU16);
            ShellItemDecodeResult rLong = ShellItemDecoder.Decode(untermLong);
            ShellItemDecodeResult rUri = ShellItemDecoder.Decode(untermUri);

            if (rDrive.Segment != @"C:\" || rDrive.FileSystemEligible || string.IsNullOrEmpty(rDrive.Note) ||
                rUnc.Segment != @"\\srv01\share" || rUnc.FileSystemEligible || string.IsNullOrEmpty(rUnc.Note) ||
                rShort.Segment != "UNTERMSHORT" || rShort.FileSystemEligible || string.IsNullOrEmpty(rShort.Note) ||
                rShortU16.Segment != "UNTERMU16" || rShortU16.FileSystemEligible || string.IsNullOrEmpty(rShortU16.Note) ||
                rLong.Segment != "UNTERM~1" || rLong.FileSystemEligible || string.IsNullOrEmpty(rLong.Note) ||
                rUri.Segment != "http://example.test/page" || rUri.FileSystemEligible || string.IsNullOrEmpty(rUri.Note))
                return LogFailCheck(log, "R3UntermUnits",
                    "drive=" + rDrive.FileSystemEligible + ", unc=" + rUnc.FileSystemEligible +
                    ", short=" + rShort.FileSystemEligible + ", u16=" + rShortU16.FileSystemEligible +
                    ", long=" + rLong.FileSystemEligible + ", uri=" + rUri.FileSystemEligible);

            var uc = new SyntheticRegfBuilder();
            SyntheticRegfKey bag = uc.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU");

            // 0: My Computer ->
            //   0: unterminated 0x2F C:\ -> 0: AfterUntermDrive -> 0: GrandDrive
            //   1: valid 0x2F D:\ ->
            //     0: unterminated short name (0x31) -> 0: AfterUntermShort -> 0: GrandShort
            //     1: unterminated UTF-16 short name (0x35) -> 0: AfterUntermU16
            //     2: unterminated BEEF0004 long name (0x31) -> 0: AfterUntermLong -> 0: GrandLong
            bag.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D"))));
            SyntheticRegfKey kComp = bag.AddSubkey("0");

            kComp.AddValue(SyntheticRegfValue.Binary("0", untermDrive));
            SyntheticRegfKey kBadDrive = kComp.AddSubkey("0");
            kBadDrive.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "AFTERDRV", "AfterUntermDrive", 9)));
            kBadDrive.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "GRANDDRV", "GrandDrive", 9)));

            kComp.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"D:\")));
            SyntheticRegfKey kGoodDrive = kComp.AddSubkey("1");

            kGoodDrive.AddValue(SyntheticRegfValue.Binary("0", untermShort));
            SyntheticRegfKey kUShort = kGoodDrive.AddSubkey("0");
            kUShort.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "AFTERSH", "AfterUntermShort", 9)));
            kUShort.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "GRANDSH", "GrandShort", 9)));

            kGoodDrive.AddValue(SyntheticRegfValue.Binary("1", untermShortU16));
            kGoodDrive.AddSubkey("1").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "AFTERU16", "AfterUntermU16", 9)));

            kGoodDrive.AddValue(SyntheticRegfValue.Binary("2", untermLong));
            SyntheticRegfKey kULong = kGoodDrive.AddSubkey("2");
            kULong.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "AFTERLN", "AfterUntermLong", 9)));
            kULong.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "GRANDLN", "GrandLong", 9)));

            // 1: Network -> 0: unterminated 0xC3 \\srv01\share -> 0: AfterUntermUnc -> 0: GrandUnc
            bag.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("F02C1A0D-BE21-4350-88B0-7367FC96EF3C"))));
            SyntheticRegfKey kNet = bag.AddSubkey("1");
            kNet.AddValue(SyntheticRegfValue.Binary("0", untermUnc));
            SyntheticRegfKey kBadUnc = kNet.AddSubkey("0");
            kBadUnc.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "AFTERUNC", "AfterUntermUnc", 9)));
            kBadUnc.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "GRANDUNC", "GrandUnc", 9)));

            List<Fact> bags = BuildShellBagFactsForTest(root, uc, "r3_unterm_UsrClass.dat");

            string[,] expectedNoPath =
            {
                { @"0\0", @"My Computer\C:\" },
                { @"0\0\0", @"My Computer\C:\AfterUntermDrive" },
                { @"0\0\0\0", @"My Computer\C:\AfterUntermDrive\GrandDrive" },
                { @"0\1\0", @"My Computer\D:\UNTERMSHORT" },
                { @"0\1\0\0", @"My Computer\D:\UNTERMSHORT\AfterUntermShort" },
                { @"0\1\0\0\0", @"My Computer\D:\UNTERMSHORT\AfterUntermShort\GrandShort" },
                { @"0\1\1", @"My Computer\D:\UNTERMU16" },
                { @"0\1\1\0", @"My Computer\D:\UNTERMU16\AfterUntermU16" },
                { @"0\1\2", @"My Computer\D:\UNTERM~1" },
                { @"0\1\2\0", @"My Computer\D:\UNTERM~1\AfterUntermLong" },
                { @"0\1\2\0\0", @"My Computer\D:\UNTERM~1\AfterUntermLong\GrandLong" },
                { @"1\0", @"Network\\\srv01\share" },
                { @"1\0\0", @"Network\\\srv01\share\AfterUntermUnc" },
                { @"1\0\0\0", @"Network\\\srv01\share\AfterUntermUnc\GrandUnc" }
            };
            for (int i = 0; i < expectedNoPath.GetLength(0); i++)
            {
                string bp = expectedNoPath[i, 0];
                string expShell = expectedNoPath[i, 1];
                Fact f = FindBagFactByBagPath(bags, bp);
                string sp = ExtractBagDetail(f, "ShellPath");
                if (f == null || TaskEntity(f, "Path") != null || sp != expShell)
                    return LogFailCheck(log, "R3UntermNoPath_" + bp,
                        "path=" + (f != null ? (TaskEntity(f, "Path") ?? "<null>") : "<missing>") +
                        ", sp=" + (sp ?? "<null>") + ", exp=" + expShell);
            }

            // Valid D:\ itself still gets its Path entity.
            Fact goodDrive = FindBagFactByBagPath(bags, @"0\1");
            if (goodDrive == null || TaskEntity(goodDrive, "Path") != @"D:\")
                return LogFailCheck(log, "R3UntermValidDrive", "valid D:\\ lost Path entity");

            return true;
        }

        private static List<Fact> BuildShellBagFactsForTest(string root, SyntheticRegfBuilder uc, string fileName)
        {
            string path = uc.WriteTo(Path.Combine(root, fileName));
            var tree = new WindowsTree();
            tree.UserClassHives.Add(new TreeUserHive
            {
                FilePath = path,
                OriginalPath = "C/Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat",
                ProfileName = "alice"
            });
            var data = new CaseData { ExtractPath = root, WindowsTree = tree };
            return FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "ShellBags").ToList();
        }

        private static Fact FindBagFactByBagPath(List<Fact> bags, string bagPath)
        {
            for (int i = 0; i < bags.Count; i++)
            {
                if (string.Equals(ExtractBagDetail(bags[i], "BagPath"), bagPath, StringComparison.Ordinal))
                    return bags[i];
            }
            return null;
        }

        private static string ExtractBagDetail(Fact fact, string key)
        {
            if (fact == null || string.IsNullOrEmpty(fact.Details)) return null;
            string prefix = key + "=";
            string[] parts = fact.Details.Split(new[] { "; " }, StringSplitOptions.None);
            for (int i = 0; i < parts.Length; i++)
            {
                if (parts[i].StartsWith(prefix, StringComparison.Ordinal))
                    return parts[i].Substring(prefix.Length);
            }
            return null;
        }

        private static byte[] BuildUnterminatedVolumeItem(byte type, string asciiDrive)
        {
            byte[] text = Encoding.ASCII.GetBytes(asciiDrive ?? "");
            var item = new byte[3 + text.Length];
            SyntheticRegfBuilder.WriteUInt16LE(item, 0, (ushort)item.Length);
            item[2] = type;
            Buffer.BlockCopy(text, 0, item, 3, text.Length);
            return TreeUserActivityTestHelpers.AppendTerminator(item);
        }

        private static byte[] BuildUnterminatedNetworkItem(byte type, string location)
        {
            byte[] text = Encoding.ASCII.GetBytes(location ?? "");
            var item = new byte[5 + text.Length];
            SyntheticRegfBuilder.WriteUInt16LE(item, 0, (ushort)item.Length);
            item[2] = type;
            item[3] = 0x01;
            item[4] = 0xC5;
            Buffer.BlockCopy(text, 0, item, 5, text.Length);
            return TreeUserActivityTestHelpers.AppendTerminator(item);
        }

        private static byte[] BuildUnterminatedFileShortItem(byte type, string shortName, bool utf16)
        {
            byte[] text = utf16 ? Encoding.Unicode.GetBytes(shortName ?? "") : Encoding.ASCII.GetBytes(shortName ?? "");
            var item = new byte[14 + text.Length];
            SyntheticRegfBuilder.WriteUInt16LE(item, 0, (ushort)item.Length);
            item[2] = type;
            Buffer.BlockCopy(text, 0, item, 14, text.Length);
            return TreeUserActivityTestHelpers.AppendTerminator(item);
        }

        private static byte[] BuildUnterminatedFileLongItem(string shortName, string unterminatedLongName)
        {
            using (var ms = new MemoryStream())
            {
                var hdr = new byte[14];
                hdr[2] = 0x31;
                ms.Write(hdr, 0, hdr.Length);

                byte[] shortBytes = Encoding.ASCII.GetBytes(shortName ?? "SHORT~1");
                ms.Write(shortBytes, 0, shortBytes.Length);
                ms.WriteByte(0);
                if ((ms.Length & 1L) != 0L)
                    ms.WriteByte(0);

                byte[] utf16 = Encoding.Unicode.GetBytes(unterminatedLongName ?? "UntermLong");
                var ext = new byte[0x2E + utf16.Length];
                SyntheticRegfBuilder.WriteUInt16LE(ext, 0, (ushort)ext.Length);
                SyntheticRegfBuilder.WriteUInt16LE(ext, 2, 9);
                SyntheticRegfBuilder.WriteUInt32LE(ext, 4, 0xBEEF0004u);
                Buffer.BlockCopy(utf16, 0, ext, 0x2E, utf16.Length);
                ms.Write(ext, 0, ext.Length);

                byte[] raw = ms.ToArray();
                SyntheticRegfBuilder.WriteUInt16LE(raw, 0, (ushort)raw.Length);
                return TreeUserActivityTestHelpers.AppendTerminator(raw);
            }
        }

        private static byte[] BuildUnterminatedUriItem(string uri)
        {
            byte[] text = Encoding.ASCII.GetBytes(uri ?? "");
            var item = new byte[6 + text.Length];
            SyntheticRegfBuilder.WriteUInt16LE(item, 0, (ushort)item.Length);
            item[2] = 0x61;
            item[3] = 0x00;
            item[4] = 0x00;
            item[5] = 0x00;
            Buffer.BlockCopy(text, 0, item, 6, text.Length);
            return TreeUserActivityTestHelpers.AppendTerminator(item);
        }
    }
}
#endif
