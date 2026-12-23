#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.MFT;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeUsn_R2_LiveMftUnchangedAndStrictFileNameValidation(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeUsnR2LiveMft_");
            try
            {
                // 1. Live MFT parse of a complete synthetic fixture (root, Win32+DOS, fixup, extension) unchanged.
                string liveMftPath = Path.Combine(root, "live_$MFT");
                var liveImage = new byte[12 * 1024];
                ulong rootFrn = TreeUsnTestHelpers.MakeFrn(5UL, 5);
                ulong dirAFrn = TreeUsnTestHelpers.MakeFrn(6UL, 1);

                TreeUsnTestHelpers.WriteMftRecord(liveImage, 0, 1024, 1, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "$MFT", 3) }, true);
                TreeUsnTestHelpers.WriteMftRecord(liveImage, 5, 1024, 5, 0x03,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, ".", 3) }, true);
                TreeUsnTestHelpers.WriteMftRecord(liveImage, 6, 1024, 1, 0x03,
                    new[]
                    {
                        TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "DIRA~1", 2),
                        TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "DirAlpha", 1)
                    }, true);
                TreeUsnTestHelpers.WriteMftRecord(liveImage, 7, 1024, 2, 0x01,
                    new[]
                    {
                        TreeUsnTestHelpers.BuildMftFileNameAttr(dirAFrn, "EXTF~1.TXT", 2),
                        TreeUsnTestHelpers.BuildMftAttributeListAttr(TreeUsnTestHelpers.MakeFrn(8UL, 4))
                    }, true);
                TreeUsnTestHelpers.WriteMftRecord(liveImage, 8, 1024, 4, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(dirAFrn, "ExtendedLive.txt", 1) },
                    true, 0x5A3C, TreeUsnTestHelpers.MakeFrn(7UL, 2));
                File.WriteAllBytes(liveMftPath, liveImage);

                MftParser.ParseResult liveParsed = MftParser.ParseWithDiagnostics(liveMftPath, 32);
                MftParser.MftEntry liveDir = liveParsed.Entries.FirstOrDefault(x => x.RecordNumber == 6);
                MftParser.MftEntry liveExtFile = liveParsed.Entries.FirstOrDefault(x => x.RecordNumber == 7);
                if (liveParsed.SkippedRecords != 0 ||
                    liveDir == null || liveDir.FileName != "DirAlpha" || liveDir.FullPath != @"\DirAlpha" ||
                    liveExtFile == null || liveExtFile.FileName != "ExtendedLive.txt" ||
                    liveExtFile.FullPath != @"\DirAlpha\ExtendedLive.txt")
                    return LogFailCheck(log, "TreeUsn_R2_LiveMftUnchanged",
                        "dir=" + (liveDir != null ? liveDir.FullPath : "<null>") +
                        ", file=" + (liveExtFile != null ? liveExtFile.FullPath : "<null>"));

                // 2. Malformed $FILE_NAME attributes handled as before in live mode (a non-resident one is ignored, as on
        // main), rejected in strict mode.
                byte[] shortValRec = BuildMalformedFileNameRecord(rootFrn, "shortval.txt", 0);
                byte[] badOffRec = BuildMalformedFileNameRecord(rootFrn, "shortoff.txt", 1);
                byte[] nonResRec = BuildMalformedFileNameRecord(rootFrn, "nonres.txt", 2);
                byte[] pastAttrRec = BuildMalformedFileNameRecord(rootFrn, "pastattr.txt", 3);

                MftParser.MftEntry live0 = MftParser.ParseRecord(shortValRec, 7);
                MftParser.MftEntry strict0 = MftParser.ParseRecord(shortValRec, 7, true);
                MftParser.MftEntry live1 = MftParser.ParseRecord(badOffRec, 7);
                MftParser.MftEntry strict1 = MftParser.ParseRecord(badOffRec, 7, true);
                MftParser.MftEntry live2 = MftParser.ParseRecord(nonResRec, 7);
                MftParser.MftEntry strict2 = MftParser.ParseRecord(nonResRec, 7, true);
                MftParser.MftEntry live3 = MftParser.ParseRecord(pastAttrRec, 7);
                MftParser.MftEntry strict3 = MftParser.ParseRecord(pastAttrRec, 7, true);

                bool modeDiffOk =
                    live0 != null && live0.FileName == "shortval.txt" && strict0 != null && strict0.FileName == "" && strict0.FileNameNamespaceRank < 0 &&
                    live1 != null && live1.FileName == "shortoff.txt" && strict1 != null && strict1.FileName == "" && strict1.FileNameNamespaceRank < 0 &&
                    live2 != null && live2.FileName == "" && strict2 != null && strict2.FileName == "" && strict2.FileNameNamespaceRank < 0 &&
                    live3 != null && live3.FileName == "pastattr.txt" && strict3 != null && strict3.FileName == "" && strict3.FileNameNamespaceRank < 0;
                if (!modeDiffOk)
                    return LogFailCheck(log, "TreeUsn_R2_LiveVsStrictFileName",
                        "live=" + (live0 != null ? live0.FileName : "") + "/" + (live1 != null ? live1.FileName : "") +
                        "/" + (live2 != null ? live2.FileName : "") + "/" + (live3 != null ? live3.FileName : ""));

                // 3. End-to-end: directory with resident valueLength shorter than name -> no Path.
                string strictMftPath = Path.Combine(root, "strict_$MFT");
                var strictImage = new byte[16 * 1024];
                TreeUsnTestHelpers.WriteMftRecord(strictImage, 0, 1024, 1, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "$MFT", 3) }, true);
                TreeUsnTestHelpers.WriteMftRecord(strictImage, 5, 1024, 5, 0x03,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, ".", 3) }, true);

                // Rec 10: resident valueLength shorter than 66 + 2 * nameLen
                byte[] shortValAttr = TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "truncdir", 1);
                TreeUsnTestHelpers.WriteU32(shortValAttr, 0x10, 66u); // omits name bytes
                TreeUsnTestHelpers.WriteMftRecord(strictImage, 10, 1024, 1, 0x03, new[] { shortValAttr }, true);

                // Rec 11: contentOffset + valueLength > attrLen
                byte[] overAttr = TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "overdir", 1);
                TreeUsnTestHelpers.WriteU32(overAttr, 0x10, (uint)(overAttr.Length - 0x18 + 8));
                TreeUsnTestHelpers.WriteMftRecord(strictImage, 11, 1024, 1, 0x03, new[] { overAttr }, true);

                // Rec 12: valid control directory
                TreeUsnTestHelpers.WriteMftRecord(strictImage, 12, 1024, 1, 0x03,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "gooddir", 1) }, true);
                File.WriteAllBytes(strictMftPath, strictImage);

                DateTime ts = new DateTime(2026, 9, 1, 10, 0, 0, DateTimeKind.Utc);
                string jPath = Path.Combine(root, "$J");
                using (var ms = new MemoryStream())
                {
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(100UL, 1), TreeUsnTestHelpers.MakeFrn(10UL, 1),
                        100L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "a.txt"));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(101UL, 1), TreeUsnTestHelpers.MakeFrn(11UL, 1),
                        200L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "b.txt"));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(102UL, 1), TreeUsnTestHelpers.MakeFrn(12UL, 1),
                        300L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "c.txt"));
                    TreeUsnTestHelpers.PadToPageBoundary(ms);
                    File.WriteAllBytes(jPath, ms.ToArray());
                }

                var data = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        MftPath = strictMftPath,
                        UsnJournalPath = jPath,
                        UsnJournalOriginalPath = "C/$Extend/$J",
                        DriveLetter = "C"
                    }
                };
                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                bool ok = facts.Count == 3 &&
                    TaskEntity(facts[0], "Path") == null && facts[0].Details.Contains("ParentPath=<unknown>") &&
                    TaskEntity(facts[1], "Path") == null && facts[1].Details.Contains("ParentPath=<unknown>") &&
                    TaskEntity(facts[2], "Path") == @"C:\gooddir\c.txt";
                if (!ok)
                    return LogFailCheck(log, "TreeUsn_R2_ShortResidentValueLength",
                        "paths=" + string.Join(",", facts.Select(f => TaskEntity(f, "Path") ?? "<null>").ToArray()));

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeUsn_R2_FixupAndRecordSizeValidation(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeUsnR2Fixup_");
            try
            {
                // 1. ApplyUsnFixupStrict leaves buffer unmodified when sector 2 trailer mismatches.
                var unitRec = new byte[1024];
                unitRec[0] = 0x46; unitRec[1] = 0x49; unitRec[2] = 0x4C; unitRec[3] = 0x45;
                TreeUsnTestHelpers.WriteU16(unitRec, 0x04, 0x30);
                TreeUsnTestHelpers.WriteU16(unitRec, 0x06, 3);
                TreeUsnTestHelpers.WriteU16(unitRec, 0x30, 0x5A3C);
                TreeUsnTestHelpers.WriteU16(unitRec, 0x32, 0x1122);
                TreeUsnTestHelpers.WriteU16(unitRec, 0x34, 0x3344);
                TreeUsnTestHelpers.WriteU16(unitRec, 510, 0x5A3C);
                TreeUsnTestHelpers.WriteU16(unitRec, 1022, 0x9999); // bad sector 2 trailer
                if (MftParser.ApplyUsnFixupStrict(unitRec, 1024) || unitRec[510] != 0x3C || unitRec[511] != 0x5A)
                    return LogFailCheck(log, "TreeUsn_R2_FixupStrictAtomic", "strict fixup accepted or mutated on bad sector 2");

                // 2. End-to-end MFT with bad fixups (wrong trailers, bad USA offset/count) vs good record.
                string mftPath = Path.Combine(root, "fixup_$MFT");
                var image = new byte[24 * 1024];
                ulong rootFrn = TreeUsnTestHelpers.MakeFrn(5UL, 5);
                TreeUsnTestHelpers.WriteMftRecord(image, 0, 1024, 1, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "$MFT", 3) }, true);
                TreeUsnTestHelpers.WriteMftRecord(image, 5, 1024, 5, 0x03,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, ".", 3) }, true);

                for (int idx = 10; idx <= 17; idx++)
                {
                    TreeUsnTestHelpers.WriteMftRecord(image, idx, 1024, 1, 0x03,
                        new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "d" + idx.ToString(CultureInfo.InvariantCulture), 1) }, true);
                }
                // Rec 10: wrong sector 1 trailer
                TreeUsnTestHelpers.WriteU16(image, 10 * 1024 + 510, 0xBEEF);
                // Rec 11: wrong sector 2 trailer
                TreeUsnTestHelpers.WriteU16(image, 11 * 1024 + 1022, 0xBEEF);
                // Rec 12: usaOffset < 0x2A
                TreeUsnTestHelpers.WriteU16(image, 12 * 1024 + 0x04, 0x20);
                // Rec 13: usaOffset overlapping sector 1 trailer (508..513)
                TreeUsnTestHelpers.WriteU16(image, 13 * 1024 + 0x04, 508);
                // Rec 14: usaOffset past record end
                TreeUsnTestHelpers.WriteU16(image, 14 * 1024 + 0x04, 1020);
                // Rec 15: usaCount = 2 (too small for 1024B)
                TreeUsnTestHelpers.WriteU16(image, 15 * 1024 + 0x06, 2);
                // Rec 16: usaCount = 4 (too large for 1024B)
                TreeUsnTestHelpers.WriteU16(image, 16 * 1024 + 0x06, 4);
                // Rec 17: untouched valid control
                File.WriteAllBytes(mftPath, image);

                DateTime ts = new DateTime(2026, 9, 2, 10, 0, 0, DateTimeKind.Utc);
                string jPath = Path.Combine(root, "$J");
                using (var ms = new MemoryStream())
                {
                    for (int idx = 10; idx <= 17; idx++)
                    {
                        TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                            TreeUsnTestHelpers.MakeFrn((ulong)(100 + idx), 1),
                            TreeUsnTestHelpers.MakeFrn((ulong)idx, 1),
                            (long)(idx * 100), ts.ToFileTimeUtc(), 0x80000100u, 0x20u,
                            "f" + idx.ToString(CultureInfo.InvariantCulture) + ".txt"));
                    }
                    TreeUsnTestHelpers.PadToPageBoundary(ms);
                    File.WriteAllBytes(jPath, ms.ToArray());
                }

                var data = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        MftPath = mftPath,
                        UsnJournalPath = jPath,
                        UsnJournalOriginalPath = "C/$Extend/$J",
                        DriveLetter = "C"
                    }
                };
                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                if (facts.Count != 8)
                    return LogFailCheck(log, "TreeUsn_R2_FixupCount", "count=" + facts.Count);
                for (int i = 0; i < 7; i++)
                {
                    if (TaskEntity(facts[i], "Path") != null || !facts[i].Details.Contains("ParentPath=<unknown>"))
                        return LogFailCheck(log, "TreeUsn_R2_BadFixup_" + i, "path=" + (TaskEntity(facts[i], "Path") ?? "<null>"));
                }
                if (TaskEntity(facts[7], "Path") != @"C:\d17\f17.txt")
                    return LogFailCheck(log, "TreeUsn_R2_GoodFixupControl", "path=" + (TaskEntity(facts[7], "Path") ?? "<null>"));

                // 3. Record size 65,536 (and 512) in record 0 -> no paths + one notice.
                foreach (uint badRecSize in new uint[] { 65536u, 512u })
                {
                    string badSizeMft = Path.Combine(root, "badsize_" + badRecSize.ToString(CultureInfo.InvariantCulture) + "_$MFT");
                    var bigImg = new byte[Math.Max(65536 * 2, 16 * 1024)];
                    bigImg[0] = 0x46; bigImg[1] = 0x49; bigImg[2] = 0x4C; bigImg[3] = 0x45;
                    TreeUsnTestHelpers.WriteU32(bigImg, 0x1C, badRecSize);
                    File.WriteAllBytes(badSizeMft, bigImg);

                    var badData = new CaseData
                    {
                        ExtractPath = root,
                        WindowsTree = new WindowsTree
                        {
                            MftPath = badSizeMft,
                            UsnJournalPath = jPath,
                            UsnJournalOriginalPath = "C/$Extend/$J",
                            DriveLetter = "C"
                        }
                    };
                    List<Fact> badFacts = FactStore.BuildFromCase(badData).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                    if (badFacts.Count != 8 ||
                        badFacts.Any(f => TaskEntity(f, "Path") != null) ||
                        !badFacts.All(f => f.Details.Contains("ParentPath=<unknown>")) ||
                        badData.LoadWarnings.Count != 1 ||
                        !badData.LoadWarnings[0].StartsWith(TreeUsnFacts.WarningPrefix, StringComparison.Ordinal) ||
                        !badData.LoadWarnings[0].Contains(badRecSize.ToString(CultureInfo.InvariantCulture)))
                        return LogFailCheck(log, "TreeUsn_R2_BadRecordSize_" + badRecSize,
                            "warnings=" + string.Join(" | ", badData.LoadWarnings.ToArray()));
                }

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeUsn_R2_DepthCacheHitAndExtensionSequence(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeUsnR2DepthExt_");
            try
            {
                ulong rootFrn = TreeUsnTestHelpers.MakeFrn(5UL, 5);
                DateTime ts = new DateTime(2026, 9, 3, 10, 0, 0, DateTimeKind.Utc);

                // 1. Depth on cache hits: root(5) -> d1(10) -> ... -> d256(265) -> d257(266).
                string depthMft = Path.Combine(root, "depth_$MFT");
                var depthImg = new byte[270 * 1024];
                TreeUsnTestHelpers.WriteMftRecord(depthImg, 0, 1024, 1, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "$MFT", 3) }, true);
                TreeUsnTestHelpers.WriteMftRecord(depthImg, 5, 1024, 5, 0x03,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, ".", 3) }, true);

                ulong prevFrn = rootFrn;
                for (int level = 1; level <= 257; level++)
                {
                    int recIdx = 9 + level; // 10..266
                    TreeUsnTestHelpers.WriteMftRecord(depthImg, recIdx, 1024, 1, 0x03,
                        new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(prevFrn, "a", 1) }, true);
                    prevFrn = TreeUsnTestHelpers.MakeFrn((ulong)recIdx, 1);
                }
                File.WriteAllBytes(depthMft, depthImg);

                ulong d256Frn = TreeUsnTestHelpers.MakeFrn(265UL, 1);
                ulong d257Frn = TreeUsnTestHelpers.MakeFrn(266UL, 1);

                // Direct resolver verification: resolving d257 after d256 hits cached d256 (only +1 read) and rejects.
                string openErr;
                using (TreeUsnMftPathResolver resolver = TreeUsnMftPathResolver.TryOpen(depthMft, "C", out openErr))
                {
                    if (resolver == null)
                        return LogFailCheck(log, "TreeUsn_R2_DepthOpen", openErr ?? "null");
                    string p256, p257;
                    if (!resolver.TryResolveDirectory(d256Frn, out p256))
                        return LogFailCheck(log, "TreeUsn_R2_Depth256Direct", "d256 failed");
                    int readsAfter256 = resolver.RecordReads;
                    if (resolver.TryResolveDirectory(d257Frn, out p257) || resolver.RecordReads != readsAfter256 + 1)
                        return LogFailCheck(log, "TreeUsn_R2_Depth257CacheHit",
                            "p257=" + (p257 ?? "<null>") + ", deltaReads=" + (resolver.RecordReads - readsAfter256));
                }

                // End-to-end: d256 resolves, then its child d257 gets no Path.
                string depthJ = Path.Combine(root, "depth_$J");
                using (var ms = new MemoryStream())
                {
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(500UL, 1), d256Frn, 100L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "at256.txt"));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(501UL, 1), d257Frn, 200L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "at257.txt"));
                    TreeUsnTestHelpers.PadToPageBoundary(ms);
                    File.WriteAllBytes(depthJ, ms.ToArray());
                }
                var depthData = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        MftPath = depthMft,
                        UsnJournalPath = depthJ,
                        UsnJournalOriginalPath = "C/$Extend/$J",
                        DriveLetter = "C"
                    }
                };
                List<Fact> depthFacts = FactStore.BuildFromCase(depthData).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                string expected256 = "C:" + string.Concat(Enumerable.Repeat("\\a", 256).ToArray()) + "\\at256.txt";
                if (depthFacts.Count != 2 ||
                    TaskEntity(depthFacts[0], "Path") != expected256 ||
                    TaskEntity(depthFacts[1], "Path") != null ||
                    TaskEntity(depthFacts[1], "FileName") != "at257.txt" ||
                    !depthFacts[1].Details.Contains("ParentPath=<unknown>"))
                    return LogFailCheck(log, "TreeUsn_R2_DepthEndToEnd",
                        "p0len=" + (TaskEntity(depthFacts[0], "Path") ?? "").Length +
                        ", p1=" + (TaskEntity(depthFacts[1], "Path") ?? "<null>"));

                // 2. Extension records: sequence 0 is no wildcard; mismatched / bad-fixup extensions ignored.
                string extMft = Path.Combine(root, "ext_$MFT");
                var extImg = new byte[32 * 1024];
                TreeUsnTestHelpers.WriteMftRecord(extImg, 0, 1024, 1, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "$MFT", 3) }, true);
                TreeUsnTestHelpers.WriteMftRecord(extImg, 5, 1024, 5, 0x03,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, ".", 3) }, true);

                // Dir A (10, seq 3): DOS base + ext ref seq 0 -> ignored, falls back to SHORTA~1.
                TreeUsnTestHelpers.WriteMftRecord(extImg, 10, 1024, 3, 0x03,
                    new[]
                    {
                        TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "SHORTA~1", 2),
                        TreeUsnTestHelpers.BuildMftAttributeListAttr(TreeUsnTestHelpers.MakeFrn(11UL, 0))
                    }, true);
                TreeUsnTestHelpers.WriteMftRecord(extImg, 11, 1024, 4, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "LongDirA", 1) },
                    true, 0x5A3C, TreeUsnTestHelpers.MakeFrn(10UL, 3));

                // Dir B (12, seq 3): NO base $FILE_NAME + ext ref seq 0 -> ignored -> no path.
                TreeUsnTestHelpers.WriteMftRecord(extImg, 12, 1024, 3, 0x03,
                    new[] { TreeUsnTestHelpers.BuildMftAttributeListAttr(TreeUsnTestHelpers.MakeFrn(13UL, 0)) }, true);
                TreeUsnTestHelpers.WriteMftRecord(extImg, 13, 1024, 4, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "LongDirB", 1) },
                    true, 0x5A3C, TreeUsnTestHelpers.MakeFrn(12UL, 3));

                // Dir C (14, seq 3): DOS base + exact ext seq 4, but ext's baseRef has seq 0 -> ignored -> SHORTC~1.
                TreeUsnTestHelpers.WriteMftRecord(extImg, 14, 1024, 3, 0x03,
                    new[]
                    {
                        TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "SHORTC~1", 2),
                        TreeUsnTestHelpers.BuildMftAttributeListAttr(TreeUsnTestHelpers.MakeFrn(15UL, 4))
                    }, true);
                TreeUsnTestHelpers.WriteMftRecord(extImg, 15, 1024, 4, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "LongDirC", 1) },
                    true, 0x5A3C, TreeUsnTestHelpers.MakeFrn(14UL, 0));

                // Dir D (16, seq 3): DOS base + mismatched ext seq 5 (ext has seq 4) -> ignored -> SHORTD~1.
                TreeUsnTestHelpers.WriteMftRecord(extImg, 16, 1024, 3, 0x03,
                    new[]
                    {
                        TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "SHORTD~1", 2),
                        TreeUsnTestHelpers.BuildMftAttributeListAttr(TreeUsnTestHelpers.MakeFrn(17UL, 5))
                    }, true);
                TreeUsnTestHelpers.WriteMftRecord(extImg, 17, 1024, 4, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "LongDirD", 1) },
                    true, 0x5A3C, TreeUsnTestHelpers.MakeFrn(16UL, 3));

                // Dir E (18, seq 3): exact ext seq 4 + exact base seq 3 + valid fixup -> uses LongDirE.
                TreeUsnTestHelpers.WriteMftRecord(extImg, 18, 1024, 3, 0x03,
                    new[]
                    {
                        TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "SHORTE~1", 2),
                        TreeUsnTestHelpers.BuildMftAttributeListAttr(TreeUsnTestHelpers.MakeFrn(19UL, 4))
                    }, true);
                TreeUsnTestHelpers.WriteMftRecord(extImg, 19, 1024, 4, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "LongDirE", 1) },
                    true, 0x5A3C, TreeUsnTestHelpers.MakeFrn(18UL, 3));

                // Dir F (20, seq 3): exact sequences, but ext has corrupt sector trailer -> ignored -> SHORTF~1.
                TreeUsnTestHelpers.WriteMftRecord(extImg, 20, 1024, 3, 0x03,
                    new[]
                    {
                        TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "SHORTF~1", 2),
                        TreeUsnTestHelpers.BuildMftAttributeListAttr(TreeUsnTestHelpers.MakeFrn(21UL, 4))
                    }, true);
                TreeUsnTestHelpers.WriteMftRecord(extImg, 21, 1024, 4, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "LongDirF", 1) },
                    true, 0x5A3C, TreeUsnTestHelpers.MakeFrn(20UL, 3));
                TreeUsnTestHelpers.WriteU16(extImg, 21 * 1024 + 510, 0xDEAD);

                File.WriteAllBytes(extMft, extImg);

                string extJ = Path.Combine(root, "ext_$J");
                using (var ms = new MemoryStream())
                {
                    ulong[] parents =
                    {
                        TreeUsnTestHelpers.MakeFrn(10UL, 3),
                        TreeUsnTestHelpers.MakeFrn(12UL, 3),
                        TreeUsnTestHelpers.MakeFrn(14UL, 3),
                        TreeUsnTestHelpers.MakeFrn(16UL, 3),
                        TreeUsnTestHelpers.MakeFrn(18UL, 3),
                        TreeUsnTestHelpers.MakeFrn(20UL, 3)
                    };
                    string[] names = { "fa.txt", "fb.txt", "fc.txt", "fd.txt", "fe.txt", "ff.txt" };
                    for (int i = 0; i < parents.Length; i++)
                    {
                        TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                            TreeUsnTestHelpers.MakeFrn((ulong)(600 + i), 1), parents[i],
                            (long)((i + 1) * 100), ts.ToFileTimeUtc(), 0x80000100u, 0x20u, names[i]));
                    }
                    TreeUsnTestHelpers.PadToPageBoundary(ms);
                    File.WriteAllBytes(extJ, ms.ToArray());
                }

                var extData = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        MftPath = extMft,
                        UsnJournalPath = extJ,
                        UsnJournalOriginalPath = "C/$Extend/$J",
                        DriveLetter = "C"
                    }
                };
                List<Fact> extFacts = FactStore.BuildFromCase(extData).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                bool extOk = extFacts.Count == 6 &&
                    TaskEntity(extFacts[0], "Path") == @"C:\SHORTA~1\fa.txt" &&
                    TaskEntity(extFacts[1], "Path") == null && extFacts[1].Details.Contains("ParentPath=<unknown>") &&
                    TaskEntity(extFacts[2], "Path") == @"C:\SHORTC~1\fc.txt" &&
                    TaskEntity(extFacts[3], "Path") == @"C:\SHORTD~1\fd.txt" &&
                    TaskEntity(extFacts[4], "Path") == @"C:\LongDirE\fe.txt" &&
                    TaskEntity(extFacts[5], "Path") == @"C:\SHORTF~1\ff.txt";
                if (!extOk)
                    return LogFailCheck(log, "TreeUsn_R2_Extensions",
                        string.Join(" | ", extFacts.Select(f => TaskEntity(f, "Path") ?? "<null>").ToArray()));

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeUsn_R2_BudgetsUnknownDriveZeroScanAndNames(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeUsnR2Misc_");
            try
            {
                string mftPath = BuildSyntheticUsnMft(Path.Combine(root, "$MFT"), 1024);
                DateTime ts = new DateTime(2026, 9, 4, 10, 0, 0, DateTimeKind.Utc);
                ulong dirBFrn = TreeUsnTestHelpers.MakeFrn(20UL, 2);
                ulong rootFrn = TreeUsnTestHelpers.MakeFrn(5UL, 5);

                // Compare each constrained mixed journal with its newest-only baseline.
                string priorityJ = Path.Combine(root, "priority_$J");
                try
                {
                    TreeUsnJournalReader.MaxKeptRecordsForTest = 2;
                    TreeUsnMftPathResolver.MaxCachedDirectoriesForTest = 2;
                    foreach (string limit in new[] { "chars", "records", "bytes" })
                    {
                        TreeUsnFacts.MaxEmittedPathCharsForTest = limit == "chars" ? 16L : 100L;
                        TreeUsnMftPathResolver.MaxMftRecordReadsForTest = limit == "records" ? 2 : 100;
                        TreeUsnMftPathResolver.MaxMftBytesReadForTest = limit == "bytes" ? 0x30L + 2 * 1024 : 100000L;
                        List<Fact> baseline = null;
                        for (int older = 0; older <= 2; older += 2)
                        {
                            using (var ms = new MemoryStream())
                            {
                                for (int k = 2 - older; k < 4; k++)
                                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                                        TreeUsnTestHelpers.MakeFrn((ulong)(100 + k), 1),
                                        k < 2 ? dirBFrn : TreeUsnTestHelpers.MakeFrn(10UL, 1),
                                        100L + k, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "f" + k));
                                TreeUsnTestHelpers.PadToPageBoundary(ms);
                                File.WriteAllBytes(priorityJ, ms.ToArray());
                            }
                            var data = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree
                                { MftPath = mftPath, UsnJournalPath = priorityJ, DriveLetter = "C" } };
                            var rows = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                            if (rows.Count != older + 2)
                                return LogFailCheck(log, "TreeUsn_PriorityCount", limit);
                            if (older == 0)
                            {
                                baseline = rows;
                                continue;
                            }
                            for (int k = 0; k < 2; k++)
                            {
                                string path = TaskEntity(baseline[k], "Path");
                                if (string.IsNullOrEmpty(path) || TaskEntity(rows[k + 2], "Path") != path ||
                                    rows[k + 2].Id != baseline[k].Id || rows[k].Id != "TreeUsnOld_" + k ||
                                    TaskEntity(rows[k], "Path") != null || TaskEntity(rows[k], "FileName") != "f" + k ||
                                    data.LoadWarnings.Count != 2 || !data.LoadWarnings.Any(w => w.StartsWith(
                                        "USN journal: 2 older create/delete/rename record(s) have FileName only")))
                                    return LogFailCheck(log, "TreeUsn_Priority", limit + " " + path + " " +
                                        string.Join(" | ", data.LoadWarnings.ToArray()));
                            }
                        }
                    }

                    TreeUsnFacts.MaxEmittedPathCharsForTest = 2;
                    var unknown = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree
                        { MftPath = mftPath, UsnJournalPath = priorityJ, DriveLetter = "" } };
                    var limited = FactStore.BuildFromCase(unknown).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                    if (limited.Count != 4 || !limited[2].Details.Contains(@"ParentPath=\a | ") ||
                        limited.Where((f, index) => index != 2).Any(f => !f.Details.Contains("ParentPath=<unknown>")) ||
                        !unknown.LoadWarnings.Any(w => w.Contains("1 newest record")) ||
                        !unknown.LoadWarnings.Any(w => w.Contains("2 older create/delete/rename")))
                        return LogFailCheck(log, "TreeUsn_RelativeBudget", string.Join(" / ", limited.Select(f => f.Details)));

                    TreeUsnFacts.MaxEmittedPathCharsForTest = 100;
                    TreeUsnMftPathResolver.MaxMftRecordReadsForTest = 0;
                    FactStore.BuildFromCase(unknown);
                    if (!unknown.LoadWarnings.Any(w => w.Contains("2 newest record(s) have FileName only")))
                        return LogFailCheck(log, "TreeUsn_NewestReadLimit", string.Join(" / ", unknown.LoadWarnings));

                    TreeUsnFacts.MaxEmittedPathCharsForTest = 0;
                    foreach (bool newest in new[] { false, true })
                    {
                        TreeUsnFacts.ThrowAtOlderIndexForTest = newest ? (int?)null : 1;
                        TreeUsnFacts.ThrowAtNewestIndexForTest = newest ? 1 : (int?)null;
                        var partial = FactStore.BuildFromCase(unknown);
                        string window = newest ? "newest" : "older";
                        if (!partial.NormalizationIncomplete ||
                            !partial.Facts.Where(f => f.Source == UsnNormalizer.SourceName).Select(f => TaskEntity(f, "FileName"))
                                .SequenceEqual(newest ? new[] { "f0", "f1", "f2" } : new[] { "f0", "f2", "f3" }) ||
                            !unknown.LoadWarnings.Any(w => w.Contains("1 " + window + " record(s) were not emitted")) ||
                            !unknown.LoadWarnings.Any(w => w.Contains(newest ? "1 newest record(s) have FileName only" :
                                "1 older create/delete/rename record(s) have FileName only")))
                            return LogFailCheck(log, "TreeUsn_Partial_" + window, string.Join(" / ", unknown.LoadWarnings));
                    }
                }
                finally
                {
                    TreeUsnFacts.ThrowAtNewestIndexForTest = null;
                    TreeUsnFacts.ThrowAtOlderIndexForTest = null;
                    TreeUsnJournalReader.MaxKeptRecordsForTest = null;
                    TreeUsnMftPathResolver.MaxCachedDirectoriesForTest = null;
                    TreeUsnFacts.MaxEmittedPathCharsForTest = null;
                    TreeUsnMftPathResolver.MaxMftRecordReadsForTest = null;
                    TreeUsnMftPathResolver.MaxMftBytesReadForTest = null;
                }

                // 1. Aggregate emitted-path budget reached -> later facts FileName only + ParentPath=<unknown> + notice.
                string budgetJ = Path.Combine(root, "budget_$J");
                using (var ms = new MemoryStream())
                {
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(100UL, 1), dirBFrn, 100L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "file1.txt"));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(101UL, 1), dirBFrn, 200L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "file2.txt"));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(102UL, 1), dirBFrn, 300L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "file3.txt"));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(103UL, 1), dirBFrn, 400L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "x"));
                    TreeUsnTestHelpers.PadToPageBoundary(ms);
                    File.WriteAllBytes(budgetJ, ms.ToArray());
                }

                // "C:\a\b\file1.txt" = 16 chars; two fit in 35 chars (32), third hits budget, fourth ("C:\a\b\x" = 8) also stays without Path.
                TreeUsnFacts.MaxEmittedPathCharsForTest = 35L;
                try
                {
                    var bData = new CaseData
                    {
                        ExtractPath = root,
                        WindowsTree = new WindowsTree
                        {
                            MftPath = mftPath,
                            UsnJournalPath = budgetJ,
                            UsnJournalOriginalPath = "C/$Extend/$J",
                            DriveLetter = "C"
                        }
                    };
                    List<Fact> bFacts = FactStore.BuildFromCase(bData).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                    bool bOk = bFacts.Count == 4 &&
                        TaskEntity(bFacts[0], "Path") == @"C:\a\b\file1.txt" &&
                        TaskEntity(bFacts[1], "Path") == @"C:\a\b\file2.txt" &&
                        TaskEntity(bFacts[2], "Path") == null && TaskEntity(bFacts[2], "FileName") == "file3.txt" &&
                        bFacts[2].Details.Contains("ParentPath=<unknown>") &&
                        TaskEntity(bFacts[3], "Path") == null && TaskEntity(bFacts[3], "FileName") == "x" &&
                        bFacts[3].Details.Contains("ParentPath=<unknown>") &&
                        bData.LoadWarnings.Count == 1 &&
                        bData.LoadWarnings[0].StartsWith(TreeUsnFacts.WarningPrefix, StringComparison.Ordinal) &&
                        bData.LoadWarnings[0].Contains("64 Mi character Path limit");
                    if (!bOk)
                        return LogFailCheck(log, "TreeUsn_R2_EmittedPathBudget",
                            "warnings=" + string.Join(" | ", bData.LoadWarnings.ToArray()));
                }
                finally { TreeUsnFacts.MaxEmittedPathCharsForTest = null; }

                // 2. Directory cache char budget + MFT byte read budget.
                TreeUsnMftPathResolver.MaxCachedDirectoryCharsForTest = 3L;
                try
                {
                    string err;
                    using (TreeUsnMftPathResolver r = TreeUsnMftPathResolver.TryOpen(mftPath, "C", out err))
                    {
                        string dirPath;
                        if (r == null || !r.TryResolveDirectory(dirBFrn, out dirPath) ||
                            dirPath != @"C:\a\b" || r.CachedDirectoryChars > 3L)
                            return LogFailCheck(log, "TreeUsn_R2_DirCacheCharBudget",
                                "chars=" + (r != null ? r.CachedDirectoryChars.ToString(CultureInfo.InvariantCulture) : "null"));
                    }
                }
                finally { TreeUsnMftPathResolver.MaxCachedDirectoryCharsForTest = null; }

                TreeUsnMftPathResolver.MaxMftBytesReadForTest = 2048L;
                try
                {
                    var byteCapData = new CaseData
                    {
                        ExtractPath = root,
                        WindowsTree = new WindowsTree
                        {
                            MftPath = mftPath,
                            UsnJournalPath = budgetJ,
                            UsnJournalOriginalPath = "C/$Extend/$J",
                            DriveLetter = "C"
                        }
                    };
                    List<Fact> byteFacts = FactStore.BuildFromCase(byteCapData).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                    if (byteFacts.Count != 4 || TaskEntity(byteFacts[0], "Path") != null ||
                        !byteCapData.LoadWarnings.Any(w => w.Contains("1 GiB MFT read limit")))
                        return LogFailCheck(log, "TreeUsn_R2_MftByteBudget",
                            "warnings=" + string.Join(" | ", byteCapData.LoadWarnings.ToArray()));
                }
                finally { TreeUsnMftPathResolver.MaxMftBytesReadForTest = null; }

                // 3. Unknown drive letter -> no Path entity, ParentPath=\a\b (and \) in Details, ParserNote says drive unknown.
                string unkJ = Path.Combine(root, "unkdrive_$J");
                using (var ms = new MemoryStream())
                {
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(200UL, 1), dirBFrn, 100L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "file.txt"));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(201UL, 1), rootFrn, 200L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "rootfile.txt"));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(202UL, 1), TreeUsnTestHelpers.MakeFrn(999UL, 1),
                        300L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "lost.txt"));
                    TreeUsnTestHelpers.PadToPageBoundary(ms);
                    File.WriteAllBytes(unkJ, ms.ToArray());
                }
                var unkData = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        MftPath = mftPath,
                        UsnJournalPath = unkJ,
                        UsnJournalOriginalPath = "$Extend/$J",
                        DriveLetter = ""
                    }
                };
                List<Fact> unkFacts = FactStore.BuildFromCase(unkData).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                bool unkOk = unkFacts.Count == 3 &&
                    unkFacts.All(f => TaskEntity(f, "Path") == null) &&
                    TaskEntity(unkFacts[0], "FileName") == "file.txt" &&
                    unkFacts[0].Details.Contains("ParentPath=\\a\\b | ") &&
                    !unkFacts[0].Details.Contains("C:") &&
                    unkFacts[0].ParserNote.IndexOf("drive", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    unkFacts[0].ParserNote.IndexOf("unknown", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    TaskEntity(unkFacts[1], "FileName") == "rootfile.txt" &&
                    unkFacts[1].Details.Contains("ParentPath=\\ | ") &&
                    unkFacts[1].ParserNote.IndexOf("unknown", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    unkFacts[2].Details.Contains("ParentPath=<unknown>");
                if (!unkOk)
                    return LogFailCheck(log, "TreeUsn_R2_UnknownDrive",
                        "f0=" + unkFacts[0].Details + "; note=" + unkFacts[0].ParserNote);

                // 4. Zero page with only the last byte non-zero: bounded linear scan + exact resync count.
                string zeroJ = Path.Combine(root, "zeroscan_$J");
                using (var ms = new MemoryStream())
                {
                    for (int p = 0; p < 7; p++)
                    {
                        var page = new byte[4096];
                        page[4095] = 0x01;
                        ms.Write(page, 0, page.Length);
                    }
                    var lastPage = new byte[4096];
                    byte[] goodRec = TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(300UL, 1), rootFrn, 900L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "after_zeros.txt");
                    Buffer.BlockCopy(goodRec, 0, lastPage, 16, goodRec.Length);
                    ms.Write(lastPage, 0, lastPage.Length);
                    File.WriteAllBytes(zeroJ, ms.ToArray());
                }
                long scannedBytes = 0L;
                TreeUsnJournalReader.OnScanBytesForTest = delegate(int n) { scannedBytes += n; };
                try
                {
                    TreeUsnReadResult zRes = TreeUsnJournalReader.ReadFile(zeroJ);
                    if (zRes.Records.Count != 1 || zRes.Records[0].FileName != "after_zeros.txt" ||
                        scannedBytes <= 0L || scannedBytes > 8L * 4096L ||
                        zRes.ResyncCount != 7L * 512L + 2L)
                        return LogFailCheck(log, "TreeUsn_R2_ZeroPageLinearScan",
                            "records=" + zRes.Records.Count + ", scanned=" + scannedBytes + ", resync=" + zRes.ResyncCount);
                }
                finally { TreeUsnJournalReader.OnScanBytesForTest = null; }

                // 5. Unclean names give no FileName entity; trimmed names match live; '|' cannot forge Reason= in Details.
                string pipeMft = Path.Combine(root, "pipe_$MFT");
                var pipeImg = new byte[12 * 1024];
                TreeUsnTestHelpers.WriteMftRecord(pipeImg, 0, 1024, 1, 0x01,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "$MFT", 3) }, true);
                TreeUsnTestHelpers.WriteMftRecord(pipeImg, 5, 1024, 5, 0x03,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, ".", 3) }, true);
                TreeUsnTestHelpers.WriteMftRecord(pipeImg, 10, 1024, 1, 0x03,
                    new[] { TreeUsnTestHelpers.BuildMftFileNameAttr(rootFrn, "dir|Reason=MFTFAKE", 1) }, true);
                File.WriteAllBytes(pipeMft, pipeImg);

                string namesJ = Path.Combine(root, "names_$J");
                using (var ms = new MemoryStream())
                {
                    ulong pipeDirFrn = TreeUsnTestHelpers.MakeFrn(10UL, 1);
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(400UL, 1), pipeDirFrn, 100L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, @"sub\evil.exe"));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(401UL, 1), pipeDirFrn, 200L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, ".."));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(402UL, 1), pipeDirFrn, 300L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "a/b.exe"));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(403UL, 1), pipeDirFrn, 400L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u, "  spaced.txt  "));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(404UL, 1), pipeDirFrn, 500L, ts.ToFileTimeUtc(), 0x80000100u, 0x20u,
                        "x | Reason=FORGED | ParentRef=0x0.txt"));
                    TreeUsnTestHelpers.PadToPageBoundary(ms);
                    File.WriteAllBytes(namesJ, ms.ToArray());
                }

                var namesData = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        MftPath = pipeMft,
                        UsnJournalPath = namesJ,
                        UsnJournalOriginalPath = "C/$Extend/$J",
                        DriveLetter = "C"
                    }
                };
                List<Fact> nFacts = FactStore.BuildFromCase(namesData).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                if (nFacts.Count != 5)
                    return LogFailCheck(log, "TreeUsn_R2_NamesCount", "count=" + nFacts.Count);

                // f0..f2: backslash, "..", slash -> no Path, no FileName, sanitized in Details + ParserNote.
                for (int i = 0; i < 3; i++)
                {
                    if (TaskEntity(nFacts[i], "Path") != null || TaskEntity(nFacts[i], "FileName") != null ||
                        string.IsNullOrEmpty(nFacts[i].ParserNote))
                        return LogFailCheck(log, "TreeUsn_R2_UncleanName_" + i,
                            "fn=" + (TaskEntity(nFacts[i], "FileName") ?? "<null>") + ", note=" + (nFacts[i].ParserNote ?? ""));
                }
                // f3: FileName trimmed as live does.
                if (TaskEntity(nFacts[3], "FileName") != "spaced.txt")
                    return LogFailCheck(log, "TreeUsn_R2_TrimParity", "fn=" + (TaskEntity(nFacts[3], "FileName") ?? "<null>"));

                // f4: '|' in directory and file names replaced with '¦' in Details so no fake Reason=/ParentRef= segment exists.
                string[] detailFields = (nFacts[4].Details ?? "").Split(new[] { " | " }, StringSplitOptions.None);
                int reasonFields = detailFields.Count(s => s.StartsWith("Reason=", StringComparison.Ordinal));
                int parentRefFields = detailFields.Count(s => s.StartsWith("ParentRef=", StringComparison.Ordinal));
                if (reasonFields != 1 || parentRefFields != 1 ||
                    !detailFields[0].StartsWith("Target=", StringComparison.Ordinal) ||
                    detailFields[0].IndexOf('|') >= 0 ||
                    detailFields[0].IndexOf('\u00A6') < 0 ||
                    nFacts[4].Details.Contains(" | Reason=FORGED"))
                    return LogFailCheck(log, "TreeUsn_R2_DetailsPipeEscape", "details=" + nFacts[4].Details);

                // Also verify unknown drive ParentPath escapes '|' in directory name.
                var pipeUnkData = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        MftPath = pipeMft,
                        UsnJournalPath = namesJ,
                        UsnJournalOriginalPath = "$Extend/$J",
                        DriveLetter = ""
                    }
                };
                Fact pipeUnkFact = FactStore.BuildFromCase(pipeUnkData).Facts
                    .Where(f => f.Source == UsnNormalizer.SourceName).ElementAt(4);
                string[] unkFields = (pipeUnkFact.Details ?? "").Split(new[] { " | " }, StringSplitOptions.None);
                if (unkFields.Count(s => s.StartsWith("Reason=", StringComparison.Ordinal)) != 1 ||
                    // A '|' is not allowed in a Windows name, so neither the file nor the folder name gives a path.
                    !pipeUnkFact.Details.Contains("ParentPath=<unknown> | "))
                    return LogFailCheck(log, "TreeUsn_R2_UnknownDrivePipeEscape", "details=" + pipeUnkFact.Details);

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        // Builds a 1024-byte MFT record carrying one intentionally malformed $FILE_NAME attribute:
        // mode 0: resident valueLength shorter than 66 + 2 * nameLen
        // mode 1: contentOffset = 22 (< 24)
        // mode 2: nonResident = 1
        // mode 3: attrLen shorter than contentOffset + 66 + 2 * nameLen (bytes still inside record buffer)
        private static byte[] BuildMalformedFileNameRecord(ulong parentFrn, string name, int mode)
        {
            var rec = new byte[1024];
            rec[0] = 0x46; rec[1] = 0x49; rec[2] = 0x4C; rec[3] = 0x45;
            TreeUsnTestHelpers.WriteU16(rec, 0x10, 1);
            TreeUsnTestHelpers.WriteU16(rec, 0x14, 0x38);
            TreeUsnTestHelpers.WriteU16(rec, 0x16, 0x01);
            TreeUsnTestHelpers.WriteU32(rec, 0x1C, 1024u);

            byte[] normalAttr = TreeUsnTestHelpers.BuildMftFileNameAttr(parentFrn, name, 1);
            int offset = 0x38;
            if (mode == 0)
            {
                TreeUsnTestHelpers.WriteU32(normalAttr, 0x10, 66u); // resident valueLength omits name
                Buffer.BlockCopy(normalAttr, 0, rec, offset, normalAttr.Length);
                TreeUsnTestHelpers.WriteU32(rec, offset + normalAttr.Length, 0xFFFFFFFFu);
            }
            else if (mode == 1)
            {
                int contentLen = 0x42 + Encoding.Unicode.GetByteCount(name);
                var attr = new byte[normalAttr.Length];
                TreeUsnTestHelpers.WriteU32(attr, 0x00, 0x30u);
                TreeUsnTestHelpers.WriteU32(attr, 0x04, (uint)attr.Length);
                attr[0x08] = 0;
                TreeUsnTestHelpers.WriteU32(attr, 0x10, (uint)contentLen);
                TreeUsnTestHelpers.WriteU16(attr, 0x14, 22); // < 24
                Buffer.BlockCopy(normalAttr, 0x18, attr, 22, contentLen);
                Buffer.BlockCopy(attr, 0, rec, offset, attr.Length);
                TreeUsnTestHelpers.WriteU32(rec, offset + attr.Length, 0xFFFFFFFFu);
            }
            else if (mode == 2)
            {
                normalAttr[0x08] = 1; // non-resident flag set
                Buffer.BlockCopy(normalAttr, 0, rec, offset, normalAttr.Length);
                TreeUsnTestHelpers.WriteU32(rec, offset + normalAttr.Length, 0xFFFFFFFFu);
            }
            else
            {
                // Shorten attrLen to 80 (< 24 + 66 + 2 * nameLen) while leaving full bytes in record buffer.
                Buffer.BlockCopy(normalAttr, 0, rec, offset, normalAttr.Length);
                TreeUsnTestHelpers.WriteU32(rec, offset + 0x04, 80u);
            }
            return rec;
        }
    }
}
#endif
