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

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeUsn_SparseV2V3V4AndPagePadding(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeUsnPages_");
            try
            {
                DateTime t1 = new DateTime(2026, 4, 10, 11, 22, 33, DateTimeKind.Utc);
                DateTime t2 = new DateTime(2026, 4, 10, 12, 0, 0, DateTimeKind.Utc);
                DateTime t3 = new DateTime(2026, 4, 10, 13, 14, 15, DateTimeKind.Utc);
                ulong parentFrn = TreeUsnTestHelpers.MakeFrn(5UL, 5);

                long off1, off2, off3, off4;
                string journalPath = Path.Combine(root, "$J");
                using (var ms = new MemoryStream())
                {
                    // 4 sparse zero pages (16 KiB) followed by V2, V4 (skipped), page-end padding, and V3 on page 5.
                    TreeUsnTestHelpers.WriteZeroPages(ms, 4);

                    byte[] v2Create = TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(101UL, 1), parentFrn, 1000L, t1.ToFileTimeUtc(),
                        0x80000100u, 0x20u, "first.txt");
                    off1 = TreeUsnTestHelpers.WritePageAligned(ms, v2Create);

                    byte[] v4Range = TreeUsnTestHelpers.BuildV4RangeRecord(
                        TreeUsnTestHelpers.MakeFrn(101UL, 1), parentFrn, 1080L, 0x00000002u, 2);
                    TreeUsnTestHelpers.WritePageAligned(ms, v4Range);

                    // Fill near the end of page 4 so the next V2 leaves < 60 bytes of page-end zero padding.
                    int inPage = (int)(ms.Position % 4096L);
                    int fillerNeeded = 4096 - inPage - 112; // leave 112 bytes for a 72-byte record + 40 zero bytes
                    if (fillerNeeded > 0)
                    {
                        byte[] filler = TreeUsnTestHelpers.BuildV4RangeRecord(0UL, 0UL, 1200L, 0u, (fillerNeeded - 64) / 16);
                        ms.Write(filler, 0, filler.Length);
                    }
                    byte[] v2Rename = TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(102UL, 2), parentFrn, 2000L, t2.ToFileTimeUtc(),
                        0x00002000u, 0x20u, "moved.bin");
                    off2 = TreeUsnTestHelpers.WritePageAligned(ms, v2Rename);
                    TreeUsnTestHelpers.PadToPageBoundary(ms);

                    // Page 5: V3 record + V2 record with control/bidi characters + V2 delete + V2 close + V2 zero reason.
                    byte[] v3Mod = TreeUsnTestHelpers.BuildV3Record(
                        TreeUsnTestHelpers.MakeFrn(103UL, 3), parentFrn, 3000L, t3.ToFileTimeUtc(),
                        0x80000002u, 0x22u, "v3_data.dat");
                    off3 = TreeUsnTestHelpers.WritePageAligned(ms, v3Mod);

                    byte[] v2Control = TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(104UL, 1), parentFrn, 3100L, t3.ToFileTimeUtc(),
                        0x80000200u, 0x20u, "bad\r\n\u202ename.exe");
                    off4 = TreeUsnTestHelpers.WritePageAligned(ms, v2Control);

                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(105UL, 1), parentFrn, 3200L, t3.ToFileTimeUtc(),
                        0x80000000u, 0x20u, "closed.log"));
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        TreeUsnTestHelpers.MakeFrn(106UL, 1), parentFrn, 3300L, t3.ToFileTimeUtc(),
                        0u, 0u, "other.tmp"));
                    TreeUsnTestHelpers.PadToPageBoundary(ms);

                    File.WriteAllBytes(journalPath, ms.ToArray());
                }

                var data = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        UsnJournalPath = journalPath,
                        UsnJournalOriginalPath = "C/$Extend/$J",
                        DriveLetter = "C"
                    }
                };
                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                if (facts.Count != 6 || data.LoadWarnings.Count != 0)
                    return LogFailCheck(log, "TreeUsn_SparseV2V3V4AndPagePadding",
                        "count=" + facts.Count + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));

                Fact f0 = facts[0];
                Fact f1 = facts[1];
                Fact f2 = facts[2];
                Fact f3 = facts[3];
                Fact f4 = facts[4];
                Fact f5 = facts[5];

                bool ok =
                    f0.Action == "Created" && f0.Time == t1 && f0.Time.Kind == DateTimeKind.Utc &&
                    f0.TimeKind == FactTimeMetadata.EventTimeKind && f0.TimeConfidence == FactTimeMetadata.HighConfidence &&
                    f0.SourceFile == "C/$Extend/$J" &&
                    f0.RawRef == "C/$Extend/$J@0x" + off1.ToString("x", CultureInfo.InvariantCulture) &&
                    TaskEntity(f0, "FileName") == "first.txt" &&
                    TaskEntity(f0, "Path") == null &&
                    TaskEntity(f0, "UsnReason") == "FILE_CREATE, CLOSE" &&
                    TaskEntity(f0, "FileReference") == "0x0001000000000065" &&
                    f0.Details.Contains("Target=first.txt") &&
                    f0.Details.Contains("Reason=FILE_CREATE, CLOSE") &&
                    f0.Details.Contains("Attributes=ARCHIVE") &&
                    f0.Details.Contains("FileRef=0x0001000000000065") &&
                    f0.Details.Contains("ParentRef=0x0005000000000005") &&
                    f1.Action == "Renamed" && f1.Time == t2 &&
                    f1.RawRef == "C/$Extend/$J@0x" + off2.ToString("x", CultureInfo.InvariantCulture) &&
                    f2.Action == "Modified" && f2.Time == t3 &&
                    f2.RawRef == "C/$Extend/$J@0x" + off3.ToString("x", CultureInfo.InvariantCulture) &&
                    TaskEntity(f2, "FileName") == "v3_data.dat" &&
                    TaskEntity(f2, "FileReference") == "0x0003000000000067" &&
                    f2.Details.Contains("Attributes=HIDDEN, ARCHIVE") &&
                    f3.Action == "Deleted" &&
                    f3.RawRef == "C/$Extend/$J@0x" + off4.ToString("x", CultureInfo.InvariantCulture) &&
                    TaskEntity(f3, "FileName") == null &&
                    TaskEntity(f3, "Path") == null &&
                    f3.Details.Contains("Target=bad\uFFFD\uFFFD\uFFFDname.exe") &&
                    !string.IsNullOrEmpty(f3.ParserNote) &&
                    f4.Action == "Closed" &&
                    f5.Action == "Changed" && TaskEntity(f5, "UsnReason") == null;
                if (!ok)
                    return LogFailCheck(log, "TreeUsn_SparseV2V3V4AndPagePadding",
                        "field mismatch: f0=" + f0.Details + ", f3name=" + (TaskEntity(f3, "FileName") ?? "<null>"));
                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeUsn_CorruptHeadersResyncAndOutOfRangeTime(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeUsnCorrupt_");
            try
            {
                DateTime minValid = new DateTime(1980, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                DateTime maxValid = new DateTime(2100, 12, 31, 23, 59, 59, DateTimeKind.Utc);
                DateTime tooEarly = new DateTime(1979, 12, 31, 23, 59, 59, DateTimeKind.Utc);
                DateTime tooLate = new DateTime(2101, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                ulong parentFrn = TreeUsnTestHelpers.MakeFrn(5UL, 5);

                string journalPath = Path.Combine(root, "$J");
                using (var ms = new MemoryStream())
                {
                    // Page 0: corrupt length 0 (with non-zero bytes later on same page) + odd length + past-page length + name out of record.
                    var page0 = new byte[4096];
                    int pos = 0;

                    // 1. Corrupt length = 0 (major=2 at +4), followed by valid record at +8.
                    TreeUsnTestHelpers.WriteU32(page0, pos, 0u);
                    TreeUsnTestHelpers.WriteU16(page0, pos + 4, 2);
                    pos += 8;

                    byte[] good1 = TreeUsnTestHelpers.BuildV2Record(1UL, parentFrn, 10L, minValid.ToFileTimeUtc(), 0x100u, 0x20u, "after_zero.txt");
                    Buffer.BlockCopy(good1, 0, page0, pos, good1.Length);
                    pos += good1.Length;

                    // 2. Odd length (65) -> resync by 8.
                    TreeUsnTestHelpers.WriteU32(page0, pos, 65u);
                    TreeUsnTestHelpers.WriteU16(page0, pos + 4, 2);
                    pos += 8;

                    // 3. Past-page length (4096 when pos > 0) -> resync by 8.
                    TreeUsnTestHelpers.WriteU32(page0, pos, 4096u);
                    TreeUsnTestHelpers.WriteU16(page0, pos + 4, 2);
                    pos += 8;

                    // 4. Full 64-byte record with name out of record (nameOffset=60, nameLength=20 > 4) -> 8 resync steps across it.
                    byte[] badName = TreeUsnTestHelpers.BuildV2Record(1UL, 5UL, 1L, 1L, 1u, 1u, "ok");
                    TreeUsnTestHelpers.WriteU16(badName, 0x38, 20);
                    Buffer.BlockCopy(badName, 0, page0, pos, badName.Length);
                    pos += badName.Length;

                    byte[] good2 = TreeUsnTestHelpers.BuildV2Record(3UL, parentFrn, 30L, maxValid.ToFileTimeUtc(), 0x100u, 0x20u, "after_bad.txt");
                    Buffer.BlockCopy(good2, 0, page0, pos, good2.Length);
                    pos += good2.Length;

                    // 5. Full 64-byte record with odd name length (3) -> 8 resync steps across it.
                    byte[] badOddName = TreeUsnTestHelpers.BuildV2Record(1UL, 5UL, 1L, 1L, 1u, 1u, "ab");
                    TreeUsnTestHelpers.WriteU16(badOddName, 0x38, 3);
                    Buffer.BlockCopy(badOddName, 0, page0, pos, badOddName.Length);
                    pos += badOddName.Length;

                    byte[] zeroTime = TreeUsnTestHelpers.BuildV2Record(5UL, parentFrn, 50L, 0L, 0x100u, 0x20u, "zero_time.txt");
                    Buffer.BlockCopy(zeroTime, 0, page0, pos, zeroTime.Length);
                    pos += zeroTime.Length;

                    byte[] earlyTime = TreeUsnTestHelpers.BuildV2Record(6UL, parentFrn, 60L, tooEarly.ToFileTimeUtc(), 0x100u, 0x20u, "early_time.txt");
                    Buffer.BlockCopy(earlyTime, 0, page0, pos, earlyTime.Length);
                    pos += earlyTime.Length;

                    byte[] lateTime = TreeUsnTestHelpers.BuildV2Record(7UL, parentFrn, 70L, tooLate.ToFileTimeUtc(), 0x100u, 0x20u, "late_time.txt");
                    Buffer.BlockCopy(lateTime, 0, page0, pos, lateTime.Length);
                    ms.Write(page0, 0, page0.Length);

                    File.WriteAllBytes(journalPath, ms.ToArray());
                }

                var data = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree { UsnJournalPath = journalPath, UsnJournalOriginalPath = "C/$Extend/$J" }
                };
                List<Fact> facts = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                if (facts.Count != 5)
                    return LogFailCheck(log, "TreeUsn_CorruptHeadersResyncAndOutOfRangeTime", "expected 5 facts, got " + facts.Count);

                bool ok =
                    TaskEntity(facts[0], "FileName") == "after_zero.txt" &&
                    facts[0].Time == minValid && facts[0].TimeConfidence == FactTimeMetadata.HighConfidence &&
                    TaskEntity(facts[1], "FileName") == "after_bad.txt" &&
                    facts[1].Time == maxValid && facts[1].TimeConfidence == FactTimeMetadata.HighConfidence &&
                    TaskEntity(facts[2], "FileName") == "zero_time.txt" &&
                    facts[2].Time == DateTime.MinValue && facts[2].TimeKind == FactTimeMetadata.UnknownTimeKind &&
                    facts[2].TimeConfidence == FactTimeMetadata.LowConfidence &&
                    TaskEntity(facts[3], "FileName") == "early_time.txt" &&
                    facts[3].Time == DateTime.MinValue && facts[3].TimeConfidence == FactTimeMetadata.LowConfidence &&
                    TaskEntity(facts[4], "FileName") == "late_time.txt" &&
                    facts[4].Time == DateTime.MinValue && facts[4].TimeConfidence == FactTimeMetadata.LowConfidence &&
                    data.LoadWarnings.Any(w => w.Contains("USN journal: resynced past 19 invalid header position(s)."));
                if (!ok)
                    return LogFailCheck(log, "TreeUsn_CorruptHeadersResyncAndOutOfRangeTime",
                        "warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeUsn_OlderKeys(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeUsnKeys_");
            try
            {
                string path = Path.Combine(root, "$J");
                uint[] reasons = { 0x80000100u, 0x80000000u, 0x100u, 0x80000201u,
                    0x80001000u, 0x80002000u, 0x80000100u, 1u };
                using (var stream = new MemoryStream())
                {
                    for (int i = 0; i < reasons.Length; i++)
                        TreeUsnTestHelpers.WritePageAligned(stream, TreeUsnTestHelpers.BuildV2Record(
                            (ulong)(100 + i), 5UL, i + 1, new DateTime(2024, 1, 1, 0, 0, i, DateTimeKind.Utc).ToFileTimeUtc(),
                            reasons[i], 0x20u, "file" + i));
                    TreeUsnTestHelpers.PadToPageBoundary(stream);
                    File.WriteAllBytes(path, stream.ToArray());
                }
                Func<CaseData> newCase = () => new CaseData { ExtractPath = root,
                    WindowsTree = new WindowsTree { UsnJournalPath = path, UsnJournalOriginalPath = "C/$Extend/$J" } };
                Func<CaseData, List<Fact>> read = data => FactStore.BuildFromCase(data).Facts
                    .Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                var full = read(newCase());
                TreeUsnJournalReader.MaxKeptRecordsForTest = 2;
                var mixed = newCase();
                var kept = read(mixed);
                const string prefix = "USN journal: 6 older record(s) beyond the newest 2; ";
                const string suffix = " older create/delete/rename record(s) were kept and 3 other older record(s) were not retained.";
                if (full.Count != 8 || kept.Count != 5 || !mixed.LoadWarnings.Contains(prefix + "3" + suffix))
                    return LogFailCheck(log, "TreeUsn_OlderKeys", string.Join(" | ", mixed.LoadWarnings.ToArray()));
                int[] indices = { 0, 3, 5, 6, 7 };
                for (int i = 0; i < indices.Length; i++)
                {
                    Fact expected = full[indices[i]];
                    Fact actual = kept[i];
                    if (expected.RawRef != actual.RawRef || expected.Action != actual.Action ||
                        expected.Details != actual.Details || TaskEntity(expected, "FileName") != TaskEntity(actual, "FileName"))
                        return LogFailCheck(log, "TreeUsn_KeyShape", actual.RawRef);
                }
                TreeUsnJournalReader.MaxOlderKeyRecordsForTest = 2;
                var overflow = newCase();
                var limited = read(overflow);
                if (!limited.Select(f => f.RawRef).SequenceEqual(kept.Skip(1).Select(f => f.RawRef)) ||
                    !overflow.LoadWarnings.Contains(prefix + "2" + suffix +
                        " 1 older create/delete/rename record(s) were dropped due to the limit."))
                    return LogFailCheck(log, "TreeUsn_KeyOverflow", string.Join(" | ", overflow.LoadWarnings.ToArray()));
                return true;
            }
            finally
            {
                TreeUsnJournalReader.MaxKeptRecordsForTest = null;
                TreeUsnJournalReader.MaxOlderKeyRecordsForTest = null;
                TryDeleteDir(root);
            }
        }

        private static bool TreeUsn_RingBufferTailWindowAndBudget(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectTreeUsnRing_");
            try
            {
                // 1. 50,005 valid records -> newest 50,000 kept in oldest-to-newest order + exact notice, outside registry 20k budget.
                const int totalRecords = 50005;
                DateTime baseTime = new DateTime(2026, 5, 1, 0, 0, 0, DateTimeKind.Utc);
                ulong parentFrn = TreeUsnTestHelpers.MakeFrn(5UL, 5);
                string bigJournal = Path.Combine(root, "big_$J");
                using (var fs = new FileStream(bigJournal, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
                {
                    var page = new byte[4096];
                    int pos = 0;
                    for (int i = 0; i < totalRecords; i++)
                    {
                        byte[] rec = TreeUsnTestHelpers.BuildV2Record(
                            TreeUsnTestHelpers.MakeFrn((ulong)(100 + i), 1),
                            parentFrn,
                            (long)(i + 1) * 80L,
                            baseTime.AddSeconds(i).ToFileTimeUtc(),
                            i < 5 ? 0x100u : 0x80000100u,
                            0x20u,
                            "f_" + i.ToString("00000", CultureInfo.InvariantCulture) + ".txt");
                        if (pos + rec.Length > 4096)
                        {
                            fs.Write(page, 0, 4096);
                            Array.Clear(page, 0, 4096);
                            pos = 0;
                        }
                        Buffer.BlockCopy(rec, 0, page, pos, rec.Length);
                        pos += rec.Length;
                    }
                    if (pos > 0)
                        fs.Write(page, 0, 4096);
                }

                var swB = new SyntheticRegfBuilder();
                swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                    .AddValue(SyntheticRegfValue.Sz("BesideUsn", @"C:\Tools\ok.exe"));
                string swPath = swB.WriteTo(Path.Combine(root, "SOFTWARE"));

                var data = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        SoftwareHivePath = swPath,
                        SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE",
                        UsnJournalPath = bigJournal,
                        UsnJournalOriginalPath = "C/$Extend/$J"
                    }
                };
                FactStore store = FactStore.BuildFromCase(data);
                List<Fact> usnFacts = store.Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                int autorunCount = store.Facts.Count(f => f.Source == AutorunNormalizer.SourceName);
                const string expectedNotice = "USN journal: 5 older record(s) beyond the newest 50,000; 0 older create/delete/rename record(s) were kept and 5 other older record(s) were not retained.";

                bool ringOk = usnFacts.Count == 50000 &&
                    autorunCount == 1 &&
                    TaskEntity(usnFacts[0], "FileName") == "f_00005.txt" &&
                    TaskEntity(usnFacts[49999], "FileName") == "f_50004.txt" &&
                    data.LoadWarnings.Contains(expectedNotice);
                if (!ringOk)
                    return LogFailCheck(log, "TreeUsn_RingBuffer",
                        "usn=" + usnFacts.Count + ", ar=" + autorunCount +
                        ", first=" + (usnFacts.Count > 0 ? TaskEntity(usnFacts[0], "FileName") : "<none>") +
                        ", last=" + (usnFacts.Count > 0 ? TaskEntity(usnFacts[usnFacts.Count - 1], "FileName") : "<none>") +
                        ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));

                // 2. Tail window cap (simulated via MaxReadBytesForTest = 8192 on a 3-page journal): skips first 4,096 bytes with notice.
                string tailJournal = Path.Combine(root, "tail_$J");
                using (var ms = new MemoryStream())
                {
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        1UL, parentFrn, 10L, baseTime.ToFileTimeUtc(), 0x100u, 0x20u, "skipped_page0.txt"));
                    TreeUsnTestHelpers.PadToPageBoundary(ms);
                    TreeUsnTestHelpers.WriteZeroPages(ms, 1);
                    TreeUsnTestHelpers.WritePageAligned(ms, TreeUsnTestHelpers.BuildV2Record(
                        2UL, parentFrn, 20L, baseTime.AddSeconds(10).ToFileTimeUtc(), 0x100u, 0x20u, "kept_page2.txt"));
                    TreeUsnTestHelpers.PadToPageBoundary(ms);
                    File.WriteAllBytes(tailJournal, ms.ToArray());
                }

                TreeUsnJournalReader.MaxReadBytesForTest = 8192L;
                try
                {
                    var tailData = new CaseData
                    {
                        ExtractPath = root,
                        WindowsTree = new WindowsTree { UsnJournalPath = tailJournal, UsnJournalOriginalPath = "C/$Extend/$J" }
                    };
                    List<Fact> tailFacts = FactStore.BuildFromCase(tailData).Facts.Where(f => f.Source == UsnNormalizer.SourceName).ToList();
                    if (tailFacts.Count != 1 || TaskEntity(tailFacts[0], "FileName") != "kept_page2.txt" ||
                        !tailData.LoadWarnings.Any(w => w.StartsWith(TreeUsnFacts.WarningPrefix, StringComparison.Ordinal) && w.Contains("4096 bytes")))
                        return LogFailCheck(log, "TreeUsn_TailWindow",
                            "count=" + tailFacts.Count + ", warnings=" + string.Join(" | ", tailData.LoadWarnings.ToArray()));
                }
                finally
                {
                    TreeUsnJournalReader.MaxReadBytesForTest = null;
                }

                return true;
            }
            finally { TryDeleteDir(root); }
        }
    }
}
#endif
