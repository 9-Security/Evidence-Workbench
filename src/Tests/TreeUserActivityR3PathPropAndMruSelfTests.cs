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
        private static bool TreeUserActivity_R3_TotalPathLengthPropertyViewAndDuplicateMru(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectBagR3PathPropMru_");
            try
            {
                return VerifyR3TotalPathLengthLimit(root, log) &&
                    VerifyR3PropertyViewVtLpwstrStrict(root, log) &&
                    VerifyR3DuplicateMruAndPositiveControls(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR3TotalPathLengthLimit(string root, StringBuilder log)
        {
            // Build a valid nested hierarchy under My Computer -> C:\:
            //   Level 1..31: 255-char valid BEEF0004 segments (the Windows name limit) -> FsPath length = 3 + 255 + 30*256 = 7938
            //   Level 32: 253-char valid segment -> FsPath length = 7938 + 1 + 253 = 8192 (exact boundary: HAS Path!)
            //   Level 33: "OverLimit" -> FsPath would be 8202 > 8192 (first fact over limit: NO Path, bounded ShellPath)
            //   Level 34: "ChildBelowOver" -> descendant of tainted parent: NO Path, bounded ShellPath
            var uc = new SyntheticRegfBuilder();
            SyntheticRegfKey bag = uc.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU");
            bag.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D"))));
            SyntheticRegfKey kComp = bag.AddSubkey("0");
            kComp.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\")));
            SyntheticRegfKey cur = kComp.AddSubkey("0");

            var expectedPath = new StringBuilder(@"C:\");
            string bpLast255 = @"0\0";
            for (int level = 1; level <= 31; level++)
            {
                string prefix = "L" + level + "_";
                string seg = prefix + new string((char)('a' + (level - 1) % 26), 255 - prefix.Length);
                cur.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "SEG" + level + "~1", seg, 9)));
                cur = cur.AddSubkey("0");
                if (level > 1) expectedPath.Append('\\');
                expectedPath.Append(seg);
                bpLast255 += @"\0";
            }

            // Level 32: brings FsPath to exact 8,192 chars (DisplayPath with "My Computer\" is 8,204 -> cut with "...").
            string segBoundary = "L32_" + new string('i', 249);
            cur.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "SEG32~1", segBoundary, 9)));
            cur = cur.AddSubkey("0");
            expectedPath.Append('\\').Append(segBoundary);
            string bpBoundary = bpLast255 + @"\0";

            // Level 33: first fact over 8,192 chars.
            cur.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "OVERLIM", "OverLimit", 9)));
            cur = cur.AddSubkey("0");
            string bpOverLimit = bpBoundary + @"\0";

            // Level 34: child below the first over-limit fact.
            cur.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "BELOWOV", "ChildBelowOver", 9)));
            string bpBelowOver = bpOverLimit + @"\0";

            List<Fact> bags = BuildShellBagFactsForTest(root, uc, "r3_pathlen_UsrClass.dat");

            Fact fLast255 = FindBagFactByBagPath(bags, bpLast255);
            Fact fBoundary = FindBagFactByBagPath(bags, bpBoundary);
            Fact fOverLimit = FindBagFactByBagPath(bags, bpOverLimit);
            Fact fBelowOver = FindBagFactByBagPath(bags, bpBelowOver);

            string pLast255 = TaskEntity(fLast255, "Path");
            string pBoundary = TaskEntity(fBoundary, "Path");
            string pOverLimit = TaskEntity(fOverLimit, "Path");
            string pBelowOver = TaskEntity(fBelowOver, "Path");
            string spBoundary = ExtractBagDetail(fBoundary, "ShellPath");
            string spOverLimit = ExtractBagDetail(fOverLimit, "ShellPath");
            string spBelowOver = ExtractBagDetail(fBelowOver, "ShellPath");

            bool ok = expectedPath.Length == 8192 &&
                fLast255 != null && pLast255 != null && pLast255.Length == 7938 &&
                fBoundary != null && pBoundary == expectedPath.ToString() && pBoundary.Length == 8192 && !pBoundary.EndsWith("...", StringComparison.Ordinal) &&
                spBoundary != null && spBoundary.Length == 8192 && spBoundary.EndsWith("...", StringComparison.Ordinal) &&
                fOverLimit != null && pOverLimit == null &&
                spOverLimit != null && spOverLimit.Length == 8192 && spOverLimit.EndsWith("...", StringComparison.Ordinal) &&
                fBelowOver != null && pBelowOver == null &&
                spBelowOver != null && spBelowOver.Length == 8192 && spBelowOver.EndsWith("...", StringComparison.Ordinal);
            if (!ok)
                return LogFailCheck(log, "R3TotalPathLength",
                    "pLast255Len=" + (pLast255 != null ? pLast255.Length : -1) +
                    ", pBoundaryLen=" + (pBoundary != null ? pBoundary.Length : -1) +
                    ", pOverLimit=" + (pOverLimit ?? "<null>") +
                    ", pBelowOver=" + (pBelowOver ?? "<null>") +
                    ", spOverLimitLen=" + (spOverLimit != null ? spOverLimit.Length : -1));
            return true;
        }

        private static bool VerifyR3PropertyViewVtLpwstrStrict(string root, StringBuilder log)
        {
            byte[] noTermRec = BuildRawLpwstrPropRecord(10u, "NoTerm");
            byte[] earlyNulRec = BuildRawLpwstrPropRecord(10u, "ab\0cd\0");
            byte[] earlyNulNoEndRec = BuildRawLpwstrPropRecord(10u, "ab\0cd");
            byte[] zeroCountRec = BuildRawLpwstrPropRecord(10u, "", 0u);
            byte[] oneCountRec = BuildRawLpwstrPropRecord(10u, "\0", 1u);
            byte[] validRec = BuildRawLpwstrPropRecord(10u, "validhost\0");
            byte[] validBlock2Rec = BuildRawLpwstrPropRecord(10u, "secondblock\0");

            // Each malformed VT_LPWSTR alone leaves the item undecoded (Segment == null).
            byte[][] badSingleRecords = { noTermRec, earlyNulRec, earlyNulNoEndRec, zeroCountRec, oneCountRec };
            for (int i = 0; i < badSingleRecords.Length; i++)
            {
                byte[] blk = TreeUserActivityR2TestHelpers.Build1SpsBlock(
                    TreeUserActivityR2TestHelpers.StorageFmtid, true, badSingleRecords[i]);
                ShellItemDecodeResult res = ShellItemDecoder.Decode(
                    TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(blk));
                if (res.Segment != null || res.FileSystemEligible || res.Note != "shell item type 0x00 not decoded")
                    return LogFailCheck(log, "R3PropViewBad_" + i,
                        "seg=" + (res.Segment ?? "<null>") + ", note=" + (res.Note ?? ""));
            }

            // Later valid name record in the SAME 1SPS block after no-terminator, early-NUL, and count-0 records is still used.
            byte[] mixedSameBlock = TreeUserActivityR2TestHelpers.Build1SpsBlock(
                TreeUserActivityR2TestHelpers.StorageFmtid, true,
                noTermRec, earlyNulRec, zeroCountRec, validRec);
            byte[] mixedItem = TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(mixedSameBlock);
            ShellItemDecodeResult mixedRes = ShellItemDecoder.Decode(mixedItem);
            if (mixedRes.Kind != ShellItemKind.PropertyView || mixedRes.Segment != "validhost" || !mixedRes.FileSystemEligible)
                return LogFailCheck(log, "R3PropViewSameBlockFallback",
                    "kind=" + mixedRes.Kind + ", seg=" + (mixedRes.Segment ?? "<null>") + ", elig=" + mixedRes.FileSystemEligible);

            // Invalid records in first block + valid record in second 1SPS block -> second block is still used.
            byte[] badBlock1 = TreeUserActivityR2TestHelpers.Build1SpsBlock(
                TreeUserActivityR2TestHelpers.StorageFmtid, true, noTermRec, earlyNulRec, zeroCountRec);
            byte[] goodBlock2 = TreeUserActivityR2TestHelpers.Build1SpsBlock(
                TreeUserActivityR2TestHelpers.StorageFmtid, true, validBlock2Rec);
            ShellItemDecodeResult block2Res = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(badBlock1, goodBlock2));
            if (block2Res.Kind != ShellItemKind.PropertyView || block2Res.Segment != "secondblock" || !block2Res.FileSystemEligible)
                return LogFailCheck(log, "R3PropViewSecondBlockFallback",
                    "seg=" + (block2Res.Segment ?? "<null>") + ", elig=" + block2Res.FileSystemEligible);

            // BagMRU integration: invalid-only property view taints descendants; valid fallback allows UNC child Path.
            var uc = new SyntheticRegfBuilder();
            SyntheticRegfKey bag = uc.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU");
            bag.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("F02C1A0D-BE21-4350-88B0-7367FC96EF3C"))));
            SyntheticRegfKey kNet = bag.AddSubkey("0");

            kNet.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(badBlock1)));
            kNet.AddSubkey("0").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityR2TestHelpers.Build0xC3NetworkItem(@"\\badpv\share")));

            kNet.AddValue(SyntheticRegfValue.Binary("1", mixedItem));
            kNet.AddSubkey("1").AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityR2TestHelpers.Build0xC3NetworkItem(@"\\validhost\data")));

            List<Fact> bags = BuildShellBagFactsForTest(root, uc, "r3_propview_UsrClass.dat");
            Fact badPvFact = FindBagFactByBagPath(bags, @"0\0");
            Fact badPvChild = FindBagFactByBagPath(bags, @"0\0\0");
            Fact goodPvChild = FindBagFactByBagPath(bags, @"0\1\0");
            if (badPvFact == null || TaskEntity(badPvFact, "Path") != null ||
                ExtractBagDetail(badPvFact, "ShellPath") != @"Network\<unknown>" ||
                badPvChild == null || TaskEntity(badPvChild, "Path") != null ||
                ExtractBagDetail(badPvChild, "ShellPath") != @"Network\<unknown>\\\badpv\share" ||
                goodPvChild == null || TaskEntity(goodPvChild, "Path") != @"\\validhost\data")
                return LogFailCheck(log, "R3PropViewBagWalk",
                    "badChild=" + (badPvChild != null ? (TaskEntity(badPvChild, "Path") ?? "<null>") : "<missing>") +
                    ", goodChild=" + (goodPvChild != null ? (TaskEntity(goodPvChild, "Path") ?? "<null>") : "<missing>"));

            return true;
        }

        private static bool VerifyR3DuplicateMruAndPositiveControls(string root, StringBuilder log)
        {
            DateTime dupHoldTime = new DateTime(2026, 9, 10, 15, 0, 0, DateTimeKind.Utc);
            DateTime validHoldTime = new DateTime(2026, 9, 11, 16, 0, 0, DateTimeKind.Utc);

            var uc = new SyntheticRegfBuilder();
            SyntheticRegfKey bag = uc.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU", validHoldTime);

            // 0: My Computer -> 0: C:\ (key with duplicate MRUListEx [3, 3, 1, 0xFFFFFFFF] and 4 numbered values -> 5 values total so size check passes)
            bag.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D"))));
            SyntheticRegfKey kComp = bag.AddSubkey("0", false, "lh", validHoldTime);
            kComp.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\")));
            SyntheticRegfKey kDup = kComp.AddSubkey("0", false, "lh", dupHoldTime);
            kDup.AddValue(SyntheticRegfValue.Binary("MRUListEx", TreeUserActivityR2TestHelpers.BuildMruListEx(true, 3u, 3u, 1u)));
            kDup.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "ZERO", "FolderZero", 9)));
            kDup.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "ONE", "FolderOne", 9)));
            kDup.AddValue(SyntheticRegfValue.Binary("2", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "TWO", "FolderTwo", 9)));
            kDup.AddValue(SyntheticRegfValue.Binary("3", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "THREE", "FolderThree", 9)));

            // Positive nested drive + delegate under FolderThree
            SyntheticRegfKey kThree = kDup.AddSubkey("3", false, "lh", validHoldTime);
            kThree.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildDelegateItem("WORK~1", "Work", 9, true, true)));
            kThree.AddSubkey("0", false, "lh", validHoldTime)
                .AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "Q3", "Q3", 9)));

            // 1: Network -> 0: valid 0xC3 \\filesrv03\team (with valid MRUListEx [3, 1, 0xFFFFFFFF]) -> children 1, 3
            bag.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("F02C1A0D-BE21-4350-88B0-7367FC96EF3C"))));
            SyntheticRegfKey kNet = bag.AddSubkey("1", false, "lh", validHoldTime);
            kNet.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityR2TestHelpers.Build0xC3NetworkItem(@"\\filesrv03\team")));
            SyntheticRegfKey kTeam = kNet.AddSubkey("0", false, "lh", validHoldTime);
            kTeam.AddValue(SyntheticRegfValue.Binary("MRUListEx", TreeUserActivityR2TestHelpers.BuildMruListEx(true, 3u, 1u)));
            kTeam.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "DOCS", "Docs", 9)));
            kTeam.AddValue(SyntheticRegfValue.Binary("3", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "LATEST", "Latest", 9)));

            List<Fact> bags = BuildShellBagFactsForTest(root, uc, "r3_mru_pos_UsrClass.dat");

            // Duplicate MRUListEx [3, 3, 1, 0xFFFFFFFF]: NO MruPosition, generic time note, holding-key time kept, Path entities intact!
            string[] dupSlots = { @"0\0\0", @"0\0\1", @"0\0\2", @"0\0\3" };
            string[] dupPaths = { @"C:\FolderZero", @"C:\FolderOne", @"C:\FolderTwo", @"C:\FolderThree" };
            for (int i = 0; i < dupSlots.Length; i++)
            {
                Fact f = FindBagFactByBagPath(bags, dupSlots[i]);
                if (f == null || f.Time != dupHoldTime ||
                    f.Details.Contains("MruPosition=") ||
                    f.ParserNote != TreeRegistryFacts.ShellBagKeyTimeParserNote ||
                    TaskEntity(f, "Path") != dupPaths[i])
                    return LogFailCheck(log, "R3DupMru_" + dupSlots[i],
                        "time=" + (f != null ? f.Time.ToString("o") : "<null>") +
                        ", note=" + (f != null ? f.ParserNote : "<null>") +
                        ", details=" + (f != null ? f.Details : "<null>"));
            }

            // Positive controls: valid drive, delegate, nested path, UNC root, UNC children with valid MRUListEx.
            Fact driveFact = FindBagFactByBagPath(bags, @"0\0");
            Fact workFact = FindBagFactByBagPath(bags, @"0\0\3\0");
            Fact q3Fact = FindBagFactByBagPath(bags, @"0\0\3\0\0");
            Fact uncRoot = FindBagFactByBagPath(bags, @"1\0");
            Fact uncDocs = FindBagFactByBagPath(bags, @"1\0\1");
            Fact uncLatest = FindBagFactByBagPath(bags, @"1\0\3");

            bool posOk = driveFact != null && TaskEntity(driveFact, "Path") == @"C:\" &&
                workFact != null && TaskEntity(workFact, "Path") == @"C:\FolderThree\Work" &&
                q3Fact != null && TaskEntity(q3Fact, "Path") == @"C:\FolderThree\Work\Q3" &&
                uncRoot != null && TaskEntity(uncRoot, "Path") == @"\\filesrv03\team" &&
                uncDocs != null && TaskEntity(uncDocs, "Path") == @"\\filesrv03\team\Docs" &&
                uncDocs.Details.Contains("MruPosition=1") &&
                uncDocs.ParserNote == TreeRegistryFacts.ShellBagKeyTimeParserNote &&
                uncLatest != null && TaskEntity(uncLatest, "Path") == @"\\filesrv03\team\Latest" &&
                uncLatest.Details.Contains("MruPosition=0") &&
                uncLatest.ParserNote == TreeRegistryFacts.ShellBagMruZeroTimeParserNote;
            if (!posOk)
                return LogFailCheck(log, "R3PositiveControls", "positive control assertion failed");

            return true;
        }

        private static byte[] BuildRawLpwstrPropRecord(uint propId, string rawUtf16Chars, uint? overrideCharCount = null)
        {
            string s = rawUtf16Chars ?? "";
            byte[] utf16 = Encoding.Unicode.GetBytes(s);
            int pad = (4 - ((17 + utf16.Length) & 3)) & 3;
            int total = 17 + utf16.Length + pad;
            var rec = new byte[total];
            SyntheticRegfBuilder.WriteUInt32LE(rec, 0, (uint)total);
            SyntheticRegfBuilder.WriteUInt32LE(rec, 4, propId);
            rec[8] = 0;
            SyntheticRegfBuilder.WriteUInt16LE(rec, 9, 0x001F); // VT_LPWSTR
            SyntheticRegfBuilder.WriteUInt16LE(rec, 11, 0x0000);
            SyntheticRegfBuilder.WriteUInt32LE(rec, 13, overrideCharCount ?? (uint)s.Length);
            if (utf16.Length > 0)
                Buffer.BlockCopy(utf16, 0, rec, 17, utf16.Length);
            return rec;
        }
    }
}
#endif
