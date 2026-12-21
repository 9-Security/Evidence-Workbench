#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeRegistry_ReaderFeatures()
        {
            string root = CreateTempDir("IRCollectRegfReader_");
            try
            {
                var builder = new SyntheticRegfBuilder();
                builder.Root.SubkeyListKind = "ri";
                SyntheticRegfKey asciiKey = builder.Root.AddSubkey("AsciiBranch", false, "lf");
                SyntheticRegfKey utf16Key = builder.Root.AddSubkey("Caf\u00E9Key", true, "lh");
                SyntheticRegfKey liKey = builder.Root.AddSubkey("LiBranch", false, "li");
                liKey.AddSubkey("LeafOne");
                liKey.AddSubkey("LeafTwo");

                // Various value types, encodings, inline/resident, default, odd byte length, big data db.
                string bigText = new string('B', 16344) + new string('X', 3655); // 19,999 UTF-16 chars + NUL = 40,000 bytes (3 db segments)
                asciiKey
                    .AddValue(SyntheticRegfValue.Sz("", @"C:\Default\app.exe"))
                    .AddValue(SyntheticRegfValue.ExpandSz("ExpVal", @"%SystemRoot%\System32\cmd.exe"))
                    .AddValue(SyntheticRegfValue.MultiSz("MultiVal", "first", "second", "third"))
                    .AddValue(SyntheticRegfValue.Dword("DwordVal", 42u))
                    .AddValue(SyntheticRegfValue.DwordBE("DwordBeVal", 0x01020304u))
                    .AddValue(SyntheticRegfValue.Qword("QwordVal", 9876543210123UL))
                    .AddValue(SyntheticRegfValue.Binary("BinVal", new byte[] { 1, 2, 3, 4, 5 }))
                    .AddValue(new SyntheticRegfValue
                    {
                        Name = "OddSz",
                        Type = RegfValueType.Sz,
                        Data = new byte[] { (byte)'O', 0, (byte)'K', 0, 0xFF }
                    })
                    .AddValue(SyntheticRegfValue.Sz("BigVal", bigText))
                    .AddValue(SyntheticRegfValue.Sz("Utf16Val_\u00FC", "short", true))
                    .AddValue(new SyntheticRegfValue { Name = "ZeroVal", Type = RegfValueType.Sz, Data = new byte[0], ForceNonResident = true });

                utf16Key.AddValue(SyntheticRegfValue.Sz("TinyInline", "A")); // 4 bytes inline resident

                string path = builder.WriteTo(Path.Combine(root, "features.hiv"));
                RegfHive hive;
                string err;
                if (!RegfHive.TryOpen(path, out hive, out err) || hive == null || hive.IsDirty || hive.ChecksumMismatch)
                    return false;

                using (hive)
                {
                    RegfKey kAscii, kUtf16, kLeaf;
                    if (!hive.TryOpenKey("asciibranch", out kAscii)) return false;
                    if (!hive.TryOpenKey("caf\u00E9key", out kUtf16)) return false;
                    if (!hive.TryOpenKey(@"LiBranch\leaftwo", out kLeaf) || kLeaf.Name != "LeafTwo") return false;

                    List<string> rootSubs = hive.RootKey.GetSubkeyNames();
                    if (rootSubs.Count != 3 || !rootSubs.Contains("AsciiBranch") || !rootSubs.Contains("Caf\u00E9Key") || !rootSubs.Contains("LiBranch"))
                        return false;

                    Dictionary<string, RegfValue> vals = kAscii.GetValues().ToDictionary(v => v.Name, StringComparer.OrdinalIgnoreCase);
                    uint dw;
                    if (vals["(Default)"].ToText() != @"C:\Default\app.exe") return false;
                    if (vals["ExpVal"].ToText() != @"%SystemRoot%\System32\cmd.exe") return false;
                    if (vals["MultiVal"].ToText() != "first second third") return false;
                    if (vals["DwordVal"].ToText() != "42" || !vals["DwordVal"].TryGetDword(out dw) || dw != 42u) return false;
                    if (vals["DwordBeVal"].ToText() != "16909060" || !vals["DwordBeVal"].TryGetDword(out dw) || dw != 0x01020304u) return false;
                    if (vals["QwordVal"].ToText() != "9876543210123") return false;
                    if (vals["BinVal"].IsTextType || vals["BinVal"].ToText() != "") return false;
                    if (vals["OddSz"].ToText() != "OK") return false;
                    if (vals["BigVal"].ToText() != bigText) return false;
                    if (vals["Utf16Val_\u00FC"].ToText() != "short") return false;
                    if (vals["ZeroVal"].ToText() != "") return false;

                    List<RegfValue> u16Vals = kUtf16.GetValues();
                    if (u16Vals.Count != 1 || u16Vals[0].ToText() != "A") return false;
                }

                // Wrong base block checksum is non-fatal: opens, notes mismatch, still reads values.
                builder.CorruptChecksum = true;
                string badSumPath = builder.WriteTo(Path.Combine(root, "badsum.hiv"));
                RegfHive badSumHive;
                if (!RegfHive.TryOpen(badSumPath, out badSumHive, out err) || badSumHive == null || !badSumHive.ChecksumMismatch)
                    return false;
                using (badSumHive)
                {
                    RegfKey k;
                    if (!badSumHive.TryOpenKey("AsciiBranch", out k) || k.GetValues().Count < 5)
                        return false;
                }

                // Page overlay seam (round-2 readiness): overriding the page holding TinyInline replaces bytes read from hive bins.
                byte[] originalFile = File.ReadAllBytes(path);
                uint tinyVkOff = utf16Key.Values[0].WrittenVkOffset;
                long vkDataBinsOff = (long)tinyVkOff + 4L + 0x08L;
                long pageOff = vkDataBinsOff & ~4095L;
                int inPage = (int)(vkDataBinsOff - pageOff);
                var overlayPage = new byte[4096];
                Buffer.BlockCopy(originalFile, 4096 + (int)pageOff, overlayPage, 0, 4096);
                overlayPage[inPage] = (byte)'Z';
                var overlay = new Dictionary<long, byte[]> { { pageOff, overlayPage } };
                RegfHive overlayHive;
                RegfOpenStatus st;
                if (!RegfHive.TryOpen(path, overlay, out overlayHive, out st, out err) || overlayHive == null)
                    return false;
                using (overlayHive)
                {
                    RegfKey k;
                    if (!overlayHive.TryOpenKey("Caf\u00E9Key", out k) || k.GetValues()[0].ToText() != "Z")
                        return false;
                }

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeRegistry_MalformedHives()
        {
            string root = CreateTempDir("IRCollectRegfMalformed_");
            try
            {
                var cases = new List<KeyValuePair<string, byte[]>>();

                // 1. Bad signature
                byte[] badSig = BuildSimpleRunHiveBytes();
                badSig[0] = (byte)'X';
                cases.Add(new KeyValuePair<string, byte[]>("bad_sig", badSig));

                // 2. Wrong major version and wrong minor version
                var wrongMaj = new SyntheticRegfBuilder { MajorVersion = 2 };
                cases.Add(new KeyValuePair<string, byte[]>("wrong_major", wrongMaj.Build()));
                var wrongMinLow = new SyntheticRegfBuilder { MinorVersion = 1 };
                cases.Add(new KeyValuePair<string, byte[]>("wrong_minor_1", wrongMinLow.Build()));
                var wrongMinHigh = new SyntheticRegfBuilder { MinorVersion = 7 };
                cases.Add(new KeyValuePair<string, byte[]>("wrong_minor_7", wrongMinHigh.Build()));

                // 3. Cell size 0 on root nk
                var zeroSizeBuilder = BuildRunHiveBuilder();
                byte[] zeroSize = zeroSizeBuilder.Build();
                SyntheticRegfBuilder.WriteUInt32LE(zeroSize, 4096 + (int)zeroSizeBuilder.RootCellOffset, 0u);
                cases.Add(new KeyValuePair<string, byte[]>("cell_size_0", zeroSize));

                // 4. Cell size negative overflow (Int32.MinValue = 0x80000000)
                var negOvBuilder = BuildRunHiveBuilder();
                byte[] negOv = negOvBuilder.Build();
                SyntheticRegfBuilder.WriteUInt32LE(negOv, 4096 + (int)negOvBuilder.RootCellOffset, 0x80000000u);
                cases.Add(new KeyValuePair<string, byte[]>("cell_neg_overflow", negOv));

                // 5. Cell size past end of hive bins data
                var pastEndBuilder = BuildRunHiveBuilder();
                byte[] pastEnd = pastEndBuilder.Build();
                SyntheticRegfBuilder.WriteUInt32LE(pastEnd, 4096 + (int)pastEndBuilder.RootCellOffset, unchecked((uint)(-65536)));
                cases.Add(new KeyValuePair<string, byte[]>("cell_past_end", pastEnd));

                // 6. Offset outside data (root cell offset past bins size, and unaligned offset)
                byte[] offOutside = BuildSimpleRunHiveBytes();
                SyntheticRegfBuilder.WriteUInt32LE(offOutside, 0x24, 0x00100000u);
                cases.Add(new KeyValuePair<string, byte[]>("offset_outside", offOutside));

                byte[] offUnaligned = BuildSimpleRunHiveBytes();
                SyntheticRegfBuilder.WriteUInt32LE(offUnaligned, 0x24, 0x23u);
                cases.Add(new KeyValuePair<string, byte[]>("offset_unaligned", offUnaligned));

                // 7. Subkey list pointing to itself (ri -> ri) and nested ri -> ri2
                var riSelfBuilder = BuildRunHiveBuilder();
                riSelfBuilder.Root.SubkeyListKind = "ri";
                byte[] riSelf = riSelfBuilder.Build();
                uint riOff = riSelfBuilder.Root.WrittenSubkeyListOffset;
                SyntheticRegfBuilder.WriteUInt32LE(riSelf, 4096 + (int)riOff + 4 + 4, riOff);
                cases.Add(new KeyValuePair<string, byte[]>("ri_self_loop", riSelf));

                var riNestedBuilder = BuildRunHiveBuilder();
                riNestedBuilder.Root.SubkeyListKind = "ri";
                byte[] riNested = riNestedBuilder.Build();
                uint riNestedOff = riNestedBuilder.Root.WrittenSubkeyListOffset;
                uint leafOff = RegfBinary.ReadUInt32LE(riNested, 4096 + (int)riNestedOff + 4 + 4);
                riNested[4096 + (int)leafOff + 4] = (byte)'r';
                riNested[4096 + (int)leafOff + 5] = (byte)'i';
                cases.Add(new KeyValuePair<string, byte[]>("ri_nested_ri", riNested));

                // 8. Value count larger than the value list cell
                var badValCountBuilder = BuildRunHiveBuilder();
                SyntheticRegfKey runKey = badValCountBuilder.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run");
                byte[] badValCount = badValCountBuilder.Build();
                SyntheticRegfBuilder.WriteUInt32LE(badValCount, 4096 + (int)runKey.WrittenOffset + 4 + 0x24, 500u);
                cases.Add(new KeyValuePair<string, byte[]>("value_count_gt_cell", badValCount));

                // 9. Huge value data size (> 1 MiB)
                var hugeValBuilder = BuildRunHiveBuilder();
                SyntheticRegfKey hugeRun = hugeValBuilder.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run");
                byte[] hugeVal = hugeValBuilder.Build();
                uint vkOff = hugeRun.Values[0].WrittenVkOffset;
                SyntheticRegfBuilder.WriteUInt32LE(hugeVal, 4096 + (int)vkOff + 4 + 0x04, 2u * 1024u * 1024u);
                cases.Add(new KeyValuePair<string, byte[]>("huge_data_size", hugeVal));

                // 10. db segment count overflow
                var dbOvBuilder = new SyntheticRegfBuilder();
                SyntheticRegfKey dbRun = dbOvBuilder.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run");
                var dbVal = SyntheticRegfValue.Sz("Big", new string('A', 10000)); // 20,002 bytes -> db cell
                dbRun.AddValue(dbVal);
                byte[] dbOv = dbOvBuilder.Build();
                uint dbOff = dbVal.WrittenDataOffset;
                SyntheticRegfBuilder.WriteUInt16LE(dbOv, 4096 + (int)dbOff + 4 + 2, 65535);
                cases.Add(new KeyValuePair<string, byte[]>("db_segment_overflow", dbOv));

                // 11. Truncated files (smaller than 8192, and shorter than header's binsDataSize)
                byte[] truncSmall = new byte[4096];
                Buffer.BlockCopy(BuildSimpleRunHiveBytes(), 0, truncSmall, 0, 4096);
                cases.Add(new KeyValuePair<string, byte[]>("truncated_4k", truncSmall));

                byte[] truncBins = BuildSimpleRunHiveBytes();
                SyntheticRegfBuilder.WriteUInt32LE(truncBins, 0x28, 65536u);
                cases.Add(new KeyValuePair<string, byte[]>("truncated_bins", truncBins));

                for (int i = 0; i < cases.Count; i++)
                {
                    string name = cases[i].Key;
                    string hiveFile = Path.Combine(root, name + ".hiv");
                    File.WriteAllBytes(hiveFile, cases[i].Value);

                    var sw = Stopwatch.StartNew();
                    var tree = new WindowsTree
                    {
                        SoftwareHivePath = hiveFile,
                        SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE_" + name
                    };
                    var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                    FactStore store = FactStore.BuildFromCase(data);
                    sw.Stop();

                    if (sw.ElapsedMilliseconds >= 2000) return false;
                    if (store == null) return false;
                    bool hasSkipWarning = data.LoadWarnings.Any(w => w.StartsWith("Registry hive load skips and issues:", StringComparison.Ordinal));
                    if (!hasSkipWarning) return false;
                }

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static SyntheticRegfBuilder BuildRunHiveBuilder()
        {
            var b = new SyntheticRegfBuilder();
            b.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("TestRun", @"C:\Tools\a.exe"));
            return b;
        }

        private static byte[] BuildSimpleRunHiveBytes()
        {
            return BuildRunHiveBuilder().Build();
        }
    }
}
#endif
