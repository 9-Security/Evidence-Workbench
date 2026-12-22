#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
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
        private static bool TreeUserActivity_BagMruWalkAndLimits(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectBagMru_");
            try
            {
                return VerifyBagMruPathsTimesAndSkips(root, log) &&
                    VerifyBagMruDepthAndRepeatedOffset(root, log) &&
                    VerifyBagMruValueAndFactCaps(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyBagMruPathsTimesAndSkips(string root, StringBuilder log)
        {
            DateTime rootTime = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            DateTime compTime = new DateTime(2026, 2, 2, 1, 0, 0, DateTimeKind.Utc);
            DateTime driveTime = new DateTime(2026, 3, 3, 2, 0, 0, DateTimeKind.Utc);
            DateTime usersTime = new DateTime(2026, 4, 4, 3, 0, 0, DateTimeKind.Utc);
            DateTime aliceTime = new DateTime(2026, 5, 5, 4, 0, 0, DateTimeKind.Utc);
            DateTime docsTime = new DateTime(2026, 6, 6, 5, 0, 0, DateTimeKind.Utc);
            DateTime itemCreated = new DateTime(2025, 11, 10, 8, 20, 10, DateTimeKind.Unspecified);
            DateTime itemAccessed = new DateTime(2026, 6, 1, 12, 30, 0, DateTimeKind.Unspecified);

            var uc = new SyntheticRegfBuilder();
            SyntheticRegfKey bagRoot = uc.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU", rootTime);
            bagRoot.AddValue(SyntheticRegfValue.Binary("MRUListEx", new byte[] { 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF }));
            bagRoot.AddValue(SyntheticRegfValue.Dword("NodeSlot", 1u));
            bagRoot.AddValue(SyntheticRegfValue.Binary("NodeSlots", new byte[] { 1, 2 }));
            bagRoot.AddValue(SyntheticRegfValue.Binary("NonNumeric", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "SKIP")));

            // 0: My Computer -> 0: C:\ -> 0: Users -> 0: Alice -> 0: Documents (child subkey provides time)
            bagRoot.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D"))));
            SyntheticRegfKey kComp = bagRoot.AddSubkey("0", false, "lh", compTime);
            kComp.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\")));
            SyntheticRegfKey kDrive = kComp.AddSubkey("0", false, "lh", driveTime);
            kDrive.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "USERS", "Users")));
            SyntheticRegfKey kUsers = kDrive.AddSubkey("0", false, "lh", usersTime);
            kUsers.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "ALICE", "Alice")));
            SyntheticRegfKey kAlice = kUsers.AddSubkey("0", false, "lh", aliceTime);
            kAlice.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "DOCUME~1", "Documents", 9, itemCreated, itemAccessed)));
            kAlice.AddSubkey("0", false, "lh", docsTime);

            // Undecoded middle under C:\: C:\ -> 1: <unknown> -> 0: Leaf (no child subkey -> parent time)
            kDrive.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildUnknownTypeItem(0x00)));
            SyntheticRegfKey kUnk = kDrive.AddSubkey("1", false, "lh", usersTime);
            kUnk.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "LEAF", "Leaf")));

            // Undecoded at root: 2: <unknown> -> 0: Orphan (must NOT emit Path entity)
            bagRoot.AddValue(SyntheticRegfValue.Binary("2", TreeUserActivityTestHelpers.BuildUnknownTypeItem(0x00)));
            SyntheticRegfKey kOrphan = bagRoot.AddSubkey("2", false, "lh", usersTime);
            kOrphan.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "ORPHAN")));

            // UNC path: 1: Network -> 0: \\filesrv\finance -> 0: Q4
            bagRoot.AddValue(SyntheticRegfValue.Binary("1", TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("F02C1A0D-BE21-4350-88B0-7367FC96EF3C"))));
            SyntheticRegfKey kNet = bagRoot.AddSubkey("1", false, "lh", compTime);
            kNet.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildNetworkLocationItem(0x47, @"\\filesrv\finance")));
            SyntheticRegfKey kShare = kNet.AddSubkey("0", false, "lh", driveTime);
            kShare.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "Q4")));

            // NTUSER.DAT ShellNoRoam\BagMRU too.
            var nt = new SyntheticRegfBuilder();
            SyntheticRegfKey noRoam = nt.Root.EnsurePath(@"Software\Microsoft\Windows\ShellNoRoam\BagMRU", rootTime);
            noRoam.AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"D:\")));
            noRoam.AddSubkey("0", false, "lh", driveTime)
                .AddValue(SyntheticRegfValue.Binary("0", TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "LEGACY")));

            string ucPath = uc.WriteTo(Path.Combine(root, "walk_UsrClass.dat"));
            string ntPath = nt.WriteTo(Path.Combine(root, "walk_NTUSER.DAT"));
            var tree = new WindowsTree();
            tree.UserHives.Add(new TreeUserHive { FilePath = ntPath, OriginalPath = "C/Users/Alice/NTUSER.DAT", ProfileName = "Alice" });
            tree.UserClassHives.Add(new TreeUserHive { FilePath = ucPath, OriginalPath = "C/Users/Alice/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "Alice" });
            var data = new CaseData { ExtractPath = root, WindowsTree = tree };
            List<Fact> bags = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "ShellBags").ToList();

            Fact myCompFact = bags.FirstOrDefault(f => f.Details.Contains("ShellPath=My Computer;"));
            Fact docsFact = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"C:\Users\Alice\Documents");
            Fact uncFact = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"\\filesrv\finance\Q4");
            Fact unkDriveLeaf = bags.FirstOrDefault(f => f.Details.Contains(@"ShellPath=My Computer\C:\<unknown>\Leaf;"));
            Fact orphanFact = bags.FirstOrDefault(f => f.Details.Contains(@"ShellPath=<unknown>\ORPHAN;"));
            Fact legacyFact = bags.FirstOrDefault(f => TaskEntity(f, "Path") == @"D:\LEGACY");

            bool ok = bags.Count == 14 && data.LoadWarnings.Count == 0 &&
                myCompFact != null && docsFact != null && uncFact != null && unkDriveLeaf != null && orphanFact != null && legacyFact != null &&
                myCompFact.Time == rootTime &&
                myCompFact.Details.Contains("MruPosition=0") &&
                myCompFact.Details.Contains("ChildKeyWritten=2026-02-02T01:00:00Z") &&
                myCompFact.ParserNote == TreeRegistryFacts.ShellBagMruZeroTimeParserNote &&
                docsFact.Action == "FolderBrowsed" &&
                docsFact.Time == aliceTime &&
                docsFact.TimeKind == FactTimeMetadata.ObservedTimeKind &&
                docsFact.TimeConfidence == FactTimeMetadata.LowConfidence &&
                docsFact.ParserNote == TreeRegistryFacts.ShellBagKeyTimeParserNote &&
                TaskEntity(docsFact, "User") == "Alice" &&
                docsFact.Details.Contains(@"BagPath=0\0\0\0\0;") &&
                docsFact.Details.Contains(@"ShellPath=My Computer\C:\Users\Alice\Documents;") &&
                docsFact.Details.Contains("ValueName=0; Hive=UsrClass.dat") &&
                docsFact.Details.Contains("ChildKeyWritten=2026-06-06T05:00:00Z") &&
                docsFact.Details.Contains("ItemCreated=2025-11-10T08:20:10 (local)") &&
                docsFact.Details.Contains("ItemAccessed=2026-06-01T12:30:00 (local)") &&
                uncFact.Time == driveTime &&
                TaskEntity(unkDriveLeaf, "Path") == null &&
                unkDriveLeaf.Time == usersTime &&
                unkDriveLeaf.ParserNote.Contains(TreeRegistryFacts.ShellBagUnknownAncestorParserNote) &&
                TaskEntity(orphanFact, "Path") == null &&
                orphanFact.ParserNote.Contains(TreeRegistryFacts.ShellBagUnknownAncestorParserNote) &&
                legacyFact.Details.Contains("Hive=NTUSER.DAT") &&
                !bags.Any(f => f.Details.Contains("SKIP"));
            if (!ok)
                return LogFailCheck(log, "VerifyBagMruPathsTimesAndSkips",
                    "count=" + bags.Count + ", docs=" + (docsFact != null ? docsFact.Details : "<null>") +
                    ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyBagMruDepthAndRepeatedOffset(string root, StringBuilder log)
        {
            // 1. Depth limit: 68 nested levels -> exactly 64 facts + keys-not-read warning.
            var deep = new SyntheticRegfBuilder();
            SyntheticRegfKey cur = deep.Root.EnsurePath(@"Local Settings\Software\Microsoft\Windows\Shell\BagMRU");
            for (int d = 0; d < 68; d++)
            {
                byte[] item = d == 0
                    ? TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\")
                    : TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "D" + d);
                cur.AddValue(SyntheticRegfValue.Binary("0", item));
                cur = cur.AddSubkey("0");
            }
            string deepPath = deep.WriteTo(Path.Combine(root, "deep_UsrClass.dat"));
            var deepTree = new WindowsTree();
            deepTree.UserClassHives.Add(new TreeUserHive { FilePath = deepPath, OriginalPath = "C/Users/a/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "a" });
            var deepData = new CaseData { ExtractPath = root, WindowsTree = deepTree };
            int deepCount = FactStore.BuildFromCase(deepData).Facts.Count(f => f.Source == "ShellBags");
            if (deepCount != 64 || !deepData.LoadWarnings.Any(msg => msg.Contains("keys not read 1 in 1 hive")))
                return LogFailCheck(log, "VerifyBagMruDepth", "count=" + deepCount + ", warnings=" + string.Join(" | ", deepData.LoadWarnings.ToArray()));

            // 2. Repeated key offset:
            //    (a) two lh entries pointing to one child nk cell, AND
            //    (b) two vk values both named "0" referencing the same child nk cell -> child walked ONCE.
            var w = new RawRegfWriter();
            uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint ls = w.AllocNk(r, "Local Settings", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sw = w.AllocNk(ls, "Software", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint ms = w.AllocNk(sw, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi = w.AllocNk(ms, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sh = w.AllocNk(wi, "Shell", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint bag = w.AllocNk(sh, "BagMRU", false, 2u, RegfBinary.NilOffset, 2u, RegfBinary.NilOffset);

            byte[] driveBlob = TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\");
            byte[] leafBlob = TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "ONCE");
            uint leafVk = w.AllocVk("0", false, RegfValueType.Binary, (uint)leafBlob.Length, w.AllocCell(leafBlob));
            uint childNk = w.AllocNk(bag, "0", false, 0u, RegfBinary.NilOffset, 1u, w.AllocValueList(new[] { leafVk }));

            uint driveData = w.AllocCell(driveBlob);
            uint vkA = w.AllocVk("0", false, RegfValueType.Binary, (uint)driveBlob.Length, driveData);
            uint vkB = w.AllocVk("0", false, RegfValueType.Binary, (uint)driveBlob.Length, driveData);
            w.PatchInCurrentHbin(bag, 4 + 0x28, w.AllocValueList(new[] { vkA, vkB }));
            uint h0 = RegfBinary.ComputeLhHash("0");
            w.PatchInCurrentHbin(bag, 4 + 0x1C, w.AllocLh(new[] { childNk, childNk }, new[] { h0, h0 }));
            w.PatchInCurrentHbin(sh, 4 + 0x1C, w.AllocLh(new[] { bag }, new[] { RegfBinary.ComputeLhHash("BagMRU") }));
            w.PatchInCurrentHbin(wi, 4 + 0x1C, w.AllocLh(new[] { sh }, new[] { RegfBinary.ComputeLhHash("Shell") }));
            w.PatchInCurrentHbin(ms, 4 + 0x1C, w.AllocLh(new[] { wi }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            w.PatchInCurrentHbin(sw, 4 + 0x1C, w.AllocLh(new[] { ms }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));
            w.PatchInCurrentHbin(ls, 4 + 0x1C, w.AllocLh(new[] { sw }, new[] { RegfBinary.ComputeLhHash("Software") }));
            w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { ls }, new[] { RegfBinary.ComputeLhHash("Local Settings") }));

            string dupPath = Path.Combine(root, "dup_UsrClass.dat");
            File.WriteAllBytes(dupPath, w.Build(r));
            var dupTree = new WindowsTree();
            dupTree.UserClassHives.Add(new TreeUserHive { FilePath = dupPath, OriginalPath = "C/Users/a/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "a" });
            var dupData = new CaseData { ExtractPath = root, WindowsTree = dupTree };
            List<Fact> dupBags = FactStore.BuildFromCase(dupData).Facts.Where(f => f.Source == "ShellBags").ToList();
            int onceCount = dupBags.Count(f => TaskEntity(f, "Path") == @"C:\ONCE");
            if (onceCount != 1 || !dupData.LoadWarnings.Any(x => x.Contains("corrupt entries")))
                return LogFailCheck(log, "VerifyBagMruRepeatedOffset",
                    "onceCount=" + onceCount + ", total=" + dupBags.Count + ", warnings=" + string.Join(" | ", dupData.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyBagMruValueAndFactCaps(string root, StringBuilder log)
        {
            // 1. 4,096 per-hive ShellBags fact cap (4,110 numbered values -> 4,096 facts + fact limit warning).
            byte[] folderBlob = TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "F");
            string factCapPath = WriteBagMruBulkHive(Path.Combine(root, "factcap_UsrClass.dat"), 4110, 0, folderBlob);
            var fcTree = new WindowsTree();
            fcTree.UserClassHives.Add(new TreeUserHive { FilePath = factCapPath, OriginalPath = "C/Users/a/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "a" });
            var fcData = new CaseData { ExtractPath = root, WindowsTree = fcTree };
            int fcCount = FactStore.BuildFromCase(fcData).Facts.Count(f => f.Source == "ShellBags");
            if (fcCount != 4096 || !fcData.LoadWarnings.Any(w => w.Contains("fact limit 14")))
                return LogFailCheck(log, "VerifyBagMruFactCap", "count=" + fcCount + ", warnings=" + string.Join(" | ", fcData.LoadWarnings.ToArray()));

            // 2. 16,384-value cap per hive across 2 BagMRU keys (9,000 junk + 1 numbered in root, 9,000 junk + 1 numbered in child 0).
            string valCapPath = WriteBagMruTwoKeyValueCapHive(Path.Combine(root, "valcap_UsrClass.dat"), folderBlob);
            var vcTree = new WindowsTree();
            vcTree.UserClassHives.Add(new TreeUserHive { FilePath = valCapPath, OriginalPath = "C/Users/b/AppData/Local/Microsoft/Windows/UsrClass.dat", ProfileName = "b" });
            var vcData = new CaseData { ExtractPath = root, WindowsTree = vcTree };
            int vcCount = FactStore.BuildFromCase(vcData).Facts.Count(f => f.Source == "ShellBags");
            if (vcCount != 1 || !vcData.LoadWarnings.Any(w => w.Contains("fact limit 1618")))
                return LogFailCheck(log, "VerifyBagMruValueCap", "count=" + vcCount + ", warnings=" + string.Join(" | ", vcData.LoadWarnings.ToArray()));
            return true;
        }

        private static string WriteBagMruBulkHive(string path, int numericCount, int junkCount, byte[] blob)
        {
            var w = new RawRegfWriter();
            uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint ls = w.AllocNk(r, "Local Settings", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sw = w.AllocNk(ls, "Software", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint ms = w.AllocNk(sw, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi = w.AllocNk(ms, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sh = w.AllocNk(wi, "Shell", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sharedData = w.AllocCell(blob);
            var vks = new uint[numericCount + junkCount];
            for (int i = 0; i < junkCount; i++) vks[i] = w.AllocDwordVk("J" + i, 1u);
            for (int i = 0; i < numericCount; i++)
                vks[junkCount + i] = w.AllocVk(i.ToString(), false, RegfValueType.Binary, (uint)blob.Length, sharedData);
            uint bag = w.AllocNk(sh, "BagMRU", false, 0u, RegfBinary.NilOffset, (uint)vks.Length, w.AllocValueList(vks));
            w.PatchInCurrentHbin(sh, 4 + 0x1C, w.AllocLh(new[] { bag }, new[] { RegfBinary.ComputeLhHash("BagMRU") }));
            w.PatchInCurrentHbin(wi, 4 + 0x1C, w.AllocLh(new[] { sh }, new[] { RegfBinary.ComputeLhHash("Shell") }));
            w.PatchInCurrentHbin(ms, 4 + 0x1C, w.AllocLh(new[] { wi }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            w.PatchInCurrentHbin(sw, 4 + 0x1C, w.AllocLh(new[] { ms }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));
            w.PatchInCurrentHbin(ls, 4 + 0x1C, w.AllocLh(new[] { sw }, new[] { RegfBinary.ComputeLhHash("Software") }));
            w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { ls }, new[] { RegfBinary.ComputeLhHash("Local Settings") }));
            File.WriteAllBytes(path, w.Build(r));
            return path;
        }

        private static string WriteBagMruTwoKeyValueCapHive(string path, byte[] blob)
        {
            var w = new RawRegfWriter();
            uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint ls = w.AllocNk(r, "Local Settings", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sw = w.AllocNk(ls, "Software", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint ms = w.AllocNk(sw, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi = w.AllocNk(ms, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sh = w.AllocNk(wi, "Shell", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint bag = w.AllocNk(sh, "BagMRU", false, 1u, RegfBinary.NilOffset, 9001u, RegfBinary.NilOffset);

            uint sharedData = w.AllocCell(blob);
            var childVks = new uint[9001];
            for (int i = 0; i < 9000; i++) childVks[i] = w.AllocDwordVk("C" + i, 1u);
            childVks[9000] = w.AllocVk("0", false, RegfValueType.Binary, (uint)blob.Length, sharedData);
            uint childNk = w.AllocNk(bag, "0", false, 0u, RegfBinary.NilOffset, 9001u, w.AllocValueList(childVks));

            var rootVks = new uint[9001];
            rootVks[0] = w.AllocVk("0", false, RegfValueType.Binary, (uint)blob.Length, sharedData);
            for (int i = 1; i < 9001; i++) rootVks[i] = w.AllocDwordVk("R" + i, 1u);
            w.PatchInCurrentHbin(bag, 4 + 0x28, w.AllocValueList(rootVks));
            w.PatchInCurrentHbin(bag, 4 + 0x1C, w.AllocLh(new[] { childNk }, new[] { RegfBinary.ComputeLhHash("0") }));
            w.PatchInCurrentHbin(sh, 4 + 0x1C, w.AllocLh(new[] { bag }, new[] { RegfBinary.ComputeLhHash("BagMRU") }));
            w.PatchInCurrentHbin(wi, 4 + 0x1C, w.AllocLh(new[] { sh }, new[] { RegfBinary.ComputeLhHash("Shell") }));
            w.PatchInCurrentHbin(ms, 4 + 0x1C, w.AllocLh(new[] { wi }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            w.PatchInCurrentHbin(sw, 4 + 0x1C, w.AllocLh(new[] { ms }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));
            w.PatchInCurrentHbin(ls, 4 + 0x1C, w.AllocLh(new[] { sw }, new[] { RegfBinary.ComputeLhHash("Software") }));
            w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { ls }, new[] { RegfBinary.ComputeLhHash("Local Settings") }));
            File.WriteAllBytes(path, w.Build(r));
            return path;
        }
    }
}
#endif
