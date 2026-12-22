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
        // Names shown with '?' for non-ASCII bytes, or an ASCII name in an item flagged Unicode, are not lossless
        // decodes: they keep their display text but are not file-system eligible.
        private static bool TreeUserActivity_R4_LosslessNames(StringBuilder log)
        {
            byte[] good = TreeUserActivityTestHelpers.BuildFileEntryItemRaw(0x31, "CAFE");
            byte[] lossy = TreeUserActivityTestHelpers.BuildFileEntryItemRaw(0x31, "CAFQ");
            lossy[14 + 3] = 0xE9;
            byte[] asciiInUnicode = TreeUserActivityTestHelpers.BuildFileEntryItemRaw(0x35, "ABC");
            byte[] netGood = TreeUserActivityTestHelpers.BuildNetworkLocationItem(0xC3, @"\\srv\share");
            byte[] netLossy = TreeUserActivityTestHelpers.BuildNetworkLocationItem(0xC3, @"\\srv\shaQ");
            netLossy[5 + 9] = 0xE9;

            ShellItemDecodeResult rGood = ShellItemDecoder.Decode(good);
            ShellItemDecodeResult rLossy = ShellItemDecoder.Decode(lossy);
            ShellItemDecodeResult rU = ShellItemDecoder.Decode(asciiInUnicode);
            ShellItemDecodeResult rNetGood = ShellItemDecoder.Decode(netGood);
            ShellItemDecodeResult rNetLossy = ShellItemDecoder.Decode(netLossy);

            if (!rGood.FileSystemEligible || rGood.Segment != "CAFE")
                return LogFailCheck(log, "R4LosslessControl", "seg=" + (rGood.Segment ?? "<null>") + ", elig=" + rGood.FileSystemEligible);
            if (rLossy.FileSystemEligible || rLossy.Segment != "CAF?")
                return LogFailCheck(log, "R4LossyAsciiName", "seg=" + (rLossy.Segment ?? "<null>") + ", elig=" + rLossy.FileSystemEligible);
            if (rU.FileSystemEligible)
                return LogFailCheck(log, "R4AsciiInUnicodeItem", "seg=" + (rU.Segment ?? "<null>"));
            byte[] asciiInUnicodeWithLong = TreeUserActivityTestHelpers.BuildFileEntryItemRaw(0x35, "ABC", "Documents");
            ShellItemDecodeResult rUL = ShellItemDecoder.Decode(asciiInUnicodeWithLong);
            if (rUL.FileSystemEligible)
                return LogFailCheck(log, "R4AsciiInUnicodeItemWithLongName", "seg=" + (rUL.Segment ?? "<null>"));
            byte[] utf16WithLong = TreeUserActivityTestHelpers.BuildFileEntryItemRaw(0x35, "DOCUME~1", "Documents", 9, null, null, true);
            ShellItemDecodeResult rWL = ShellItemDecoder.Decode(utf16WithLong);
            if (!rWL.FileSystemEligible || rWL.Segment != "Documents")
                return LogFailCheck(log, "R4Utf16ShortWithLongControl", "seg=" + (rWL.Segment ?? "<null>") + ", elig=" + rWL.FileSystemEligible);
            if (!rNetGood.FileSystemEligible || rNetGood.Segment != @"\\srv\share")
                return LogFailCheck(log, "R4NetworkControl", "seg=" + (rNetGood.Segment ?? "<null>"));
            if (rNetLossy.FileSystemEligible || rNetLossy.Segment != @"\\srv\sha?")
                return LogFailCheck(log, "R4LossyNetwork", "seg=" + (rNetLossy.Segment ?? "<null>") + ", elig=" + rNetLossy.FileSystemEligible);
            return true;
        }

        // Many numeric children whose names share one lf hint (same first four characters) all resolve correctly.
        private static bool TreeUserActivity_R4_SharedLfHintBucket(StringBuilder log)
        {
            string root = Path.Combine(Path.GetTempPath(), "ircollect_r4_bucket_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            try
            {
                const int count = 64;
                var w = new RawRegfWriter();
                uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                uint ls = w.AllocNk(r, "Local Settings", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                uint sw = w.AllocNk(ls, "Software", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                uint ms = w.AllocNk(sw, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                uint wi = w.AllocNk(ms, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                uint sh = w.AllocNk(wi, "Shell", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                uint bag = w.AllocNk(sh, "BagMRU", false, (uint)count, RegfBinary.NilOffset, (uint)count, RegfBinary.NilOffset);

                byte[] driveBlob = TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\");
                uint driveData = w.AllocCell(driveBlob);
                var rootValues = new uint[count];
                var children = new uint[count];
                var hints = new uint[count];
                for (int i = 0; i < count; i++)
                {
                    string name = "1234" + i.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    rootValues[i] = w.AllocVk(name, false, RegfValueType.Binary, (uint)driveBlob.Length, driveData);
                    byte[] fileBlob = TreeUserActivityTestHelpers.BuildFileEntryItemRaw(0x31, "F" + i.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    uint childValues = w.AllocValueList(new[] { w.AllocVk("0", false, RegfValueType.Binary, (uint)fileBlob.Length, w.AllocCell(fileBlob)) });
                    children[i] = w.AllocNk(bag, name, false, 0u, RegfBinary.NilOffset, 1u, childValues);
                    hints[i] = RegfBinary.ComputeLfHint(name);
                }
                // Children are listed in reverse so each lookup would scan the whole bucket without the name map.
                Array.Reverse(children);
                Array.Reverse(hints);
                w.PatchInCurrentHbin(bag, 4 + 0x28, w.AllocValueList(rootValues));
                w.PatchInCurrentHbin(bag, 4 + 0x1C, w.AllocLf(children, hints));
                w.PatchInCurrentHbin(sh, 4 + 0x1C, w.AllocLh(new[] { bag }, new[] { RegfBinary.ComputeLhHash("BagMRU") }));
                w.PatchInCurrentHbin(wi, 4 + 0x1C, w.AllocLh(new[] { sh }, new[] { RegfBinary.ComputeLhHash("Shell") }));
                w.PatchInCurrentHbin(ms, 4 + 0x1C, w.AllocLh(new[] { wi }, new[] { RegfBinary.ComputeLhHash("Windows") }));
                w.PatchInCurrentHbin(sw, 4 + 0x1C, w.AllocLh(new[] { ms }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));
                w.PatchInCurrentHbin(ls, 4 + 0x1C, w.AllocLh(new[] { sw }, new[] { RegfBinary.ComputeLhHash("Software") }));
                w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { ls }, new[] { RegfBinary.ComputeLhHash("Local Settings") }));

                string hivePath = Path.Combine(root, "r4_bucket_UsrClass.dat");
                File.WriteAllBytes(hivePath, w.Build(r));
                var tree = new WindowsTree();
                tree.UserClassHives.Add(new TreeUserHive { FilePath = hivePath, OriginalPath = "C/Users/a/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "a" });
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                List<Fact> bags = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "ShellBags").ToList();
                for (int i = 0; i < count; i++)
                {
                    string expected = @"C:\F" + i.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    if (!bags.Any(f => TaskEntity(f, "Path") == expected))
                        return LogFailCheck(log, "R4SharedHintChild", "missing " + expected + ", facts=" + bags.Count +
                            ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
                }
                if (bags.Count != count * 2 || data.LoadWarnings.Count != 0)
                    return LogFailCheck(log, "R4SharedHintCount", "facts=" + bags.Count + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
                return true;
            }
            finally
            {
                try { Directory.Delete(root, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        }
    }
}
#endif
