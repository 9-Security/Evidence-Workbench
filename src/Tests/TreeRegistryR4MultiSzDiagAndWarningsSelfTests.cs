#if INCLUDE_TESTS
using System;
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
        private static bool TreeRegistry_R4_MultiSzPathsDiagCapAndStaleWarnings(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR4Misc_");
            try
            {
                return VerifyR4_DecodeMultiStringSinglePassAndEdgeCases(log) &&
                    VerifyR4_WarningPathFormattedOnceAndCappedAtFive(root, log) &&
                    VerifyR4_DiagnosticCapSaturatesAndMarksTruncated(root, log) &&
                    VerifyR4_RebuildClearsStaleRegistryWarningsKeepsOthers(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR4_DecodeMultiStringSinglePassAndEdgeCases(StringBuilder log)
        {
            if (RegfValue.DecodeMultiString(null) != "" ||
                RegfValue.DecodeMultiString(new byte[0]) != "" ||
                RegfValue.DecodeMultiString(new byte[] { 0x41 }) != "" ||
                RegfValue.DecodeMultiString(Encoding.Unicode.GetBytes("\0")) != "" ||
                RegfValue.DecodeMultiString(Encoding.Unicode.GetBytes("\0\0")) != "" ||
                RegfValue.DecodeMultiString(Encoding.Unicode.GetBytes("\0abc\0\0")) != "" ||
                RegfValue.DecodeMultiString(Encoding.Unicode.GetBytes("abc")) != "abc" ||
                RegfValue.DecodeMultiString(Encoding.Unicode.GetBytes("abc\0")) != "abc" ||
                RegfValue.DecodeMultiString(Encoding.Unicode.GetBytes("abc\0\0")) != "abc" ||
                RegfValue.DecodeMultiString(Encoding.Unicode.GetBytes("first\0second\0third\0\0")) != "first second third" ||
                RegfValue.DecodeMultiString(Encoding.Unicode.GetBytes("a\0b\0\0ignored\0\0")) != "a b" ||
                RegfValue.DecodeMultiString(Encoding.Unicode.GetBytes("a\0b")) != "a b" ||
                RegfValue.DecodeMultiString(Encoding.Unicode.GetBytes("a\0b\0")) != "a b" ||
                RegfValue.DecodeMultiString(Encoding.Unicode.GetBytes(" \0b\0\0")) != "  b" ||
                RegfValue.DecodeMultiString(Encoding.Unicode.GetBytes("\uD83D\uDE00\0ok\0\0")) != "\uD83D\uDE00 ok")
                return LogFailCheck(log, "VerifyR4_DecodeMultiStringSinglePassAndEdgeCases", "standard edge-case mismatch");

            byte[] oddBytes = new byte[11];
            Buffer.BlockCopy(Encoding.Unicode.GetBytes("x\0y\0\0"), 0, oddBytes, 0, 10);
            oddBytes[10] = 0xFF;
            byte[] loneHigh = new byte[] { 0x00, 0xD8, (byte)'A', 0, 0, 0, 0, 0 };
            byte[] loneLow = new byte[] { 0x00, 0xDC, 0, 0, 0, 0 };
            byte[] highBeforeNul = new byte[] { 0x00, 0xD8, 0, 0, (byte)'B', 0, 0, 0, 0, 0 };
            if (RegfValue.DecodeMultiString(oddBytes) != "x y" ||
                RegfValue.DecodeMultiString(loneHigh) != "\uFFFDA" ||
                RegfValue.DecodeMultiString(loneLow) != "\uFFFD" ||
                RegfValue.DecodeMultiString(highBeforeNul) != "\uFFFD B")
                return LogFailCheck(log, "VerifyR4_DecodeMultiStringSinglePassAndEdgeCases", "odd-byte or surrogate mismatch");

            // 1 MiB alternating single-char + NUL (262,144 components): single-pass StringBuilder, no per-component strings.
            var oneMib = new byte[1024 * 1024];
            for (int i = 0; i < oneMib.Length; i += 4)
                oneMib[i] = (byte)'a';
            var sw = Stopwatch.StartNew();
            string bigDecoded = RegfValue.DecodeMultiString(oneMib);
            sw.Stop();
            if (sw.ElapsedMilliseconds >= 2000 || bigDecoded.Length != 524287 ||
                !bigDecoded.StartsWith("a a a", StringComparison.Ordinal) ||
                !bigDecoded.EndsWith("a a a", StringComparison.Ordinal) ||
                bigDecoded.IndexOf('\0') >= 0)
                return LogFailCheck(log, "VerifyR4_DecodeMultiStringSinglePassAndEdgeCases",
                    "1 MiB multi-sz ms=" + sw.ElapsedMilliseconds + ", len=" + bigDecoded.Length);

            // Early double-NUL inside 1 MiB payload stops immediately.
            var earlyStop = new byte[1024 * 1024];
            earlyStop[0] = (byte)'x';
            for (int i = 6; i < earlyStop.Length; i += 2) earlyStop[i] = (byte)'z';
            if (RegfValue.DecodeMultiString(earlyStop) != "x")
                return LogFailCheck(log, "VerifyR4_DecodeMultiStringSinglePassAndEdgeCases", "early double-NUL did not stop");
            return true;
        }

        private static bool VerifyR4_WarningPathFormattedOnceAndCappedAtFive(string root, StringBuilder log)
        {
            string swPath = WriteBinaryBurstHive(Path.Combine(root, "burst_SOFTWARE"), @"Microsoft\Windows\CurrentVersion\Run", 2000, true);
            string userPath = WriteBinaryBurstHive(Path.Combine(root, "burst_NTUSER.DAT"), @"Software\Microsoft\Windows\CurrentVersion\Run", 500, true);

            var tree = new WindowsTree
            {
                SoftwareHivePath = swPath,
                SoftwareHiveOriginalPath = "uploads/auto/C%00253A/Windows/System32/config/SOFTWARE"
            };
            for (int u = 0; u < 7; u++)
            {
                tree.UserHives.Add(new TreeUserHive
                {
                    FilePath = userPath,
                    OriginalPath = "uploads/auto/C%00253A/Users/u" + u + "%002520name/NTUSER.DAT",
                    ProfileName = "u" + u + " name"
                });
            }

            var data = new CaseData { ExtractPath = root, WindowsTree = tree };
            TreeRegistryFacts.FormatWarningPathCallsForTest = 0;
            int calls;
            try
            {
                FactStore.BuildFromCase(data);
                calls = TreeRegistryFacts.FormatWarningPathCallsForTest;
            }
            finally
            {
                TreeRegistryFacts.FormatWarningPathCallsForTest = 0;
            }

            string skipsWarn = data.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            string dirtyWarn = data.LoadWarnings.FirstOrDefault(w => w.Contains(TreeRegistryFacts.DirtyHiveWarningMarker)) ?? "";
            bool ok = calls == 5 &&
                skipsWarn.Contains("non-text values 5500 in 8 hives") &&
                skipsWarn.Contains("uploads/auto/C:/Windows/System32/config/SOFTWARE") &&
                skipsWarn.Contains("uploads/auto/C:/Users/u3 name/NTUSER.DAT") &&
                !skipsWarn.Contains("u4") && !skipsWarn.Contains("%0025") &&
                dirtyWarn.StartsWith("8" + TreeRegistryFacts.DirtyHiveWarningMarker, StringComparison.Ordinal) &&
                dirtyWarn.Contains("uploads/auto/C:/Users/u3 name/NTUSER.DAT") &&
                !dirtyWarn.Contains("u4");
            if (!ok)
                return LogFailCheck(log, "VerifyR4_WarningPathFormattedOnceAndCappedAtFive",
                    "calls=" + calls + ", skipsWarn=" + skipsWarn + ", dirtyWarn=" + dirtyWarn);
            return true;
        }

        private static string WriteBinaryBurstHive(string path, string keyPath, int binaryCount, bool dirty)
        {
            var w = new RawRegfWriter();
            string[] segs = keyPath.Split('\\');
            var keyOffs = new uint[segs.Length + 1];
            keyOffs[0] = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            for (int i = 0; i < segs.Length; i++)
            {
                uint subCount = i + 1 < segs.Length ? 1u : 0u;
                keyOffs[i + 1] = w.AllocNk(keyOffs[i], segs[i], false, subCount, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            }
            uint binData = w.AllocCell(new byte[] { 1, 2, 3, 4 });
            var vks = new uint[binaryCount + 1];
            vks[0] = w.AllocSzVk("ValidApp", @"C:\Tools\valid.exe");
            for (int i = 0; i < binaryCount; i++)
                vks[i + 1] = w.AllocVk("B" + i, false, RegfValueType.Binary, 4u, binData);
            uint leaf = keyOffs[segs.Length];
            w.PatchInCurrentHbin(leaf, 4 + 0x24, (uint)vks.Length);
            w.PatchInCurrentHbin(leaf, 4 + 0x28, w.AllocValueList(vks));
            for (int i = segs.Length - 1; i >= 0; i--)
                w.PatchInCurrentHbin(keyOffs[i], 4 + 0x1C, w.AllocLh(new[] { keyOffs[i + 1] }, new[] { RegfBinary.ComputeLhHash(segs[i]) }));
            File.WriteAllBytes(path, w.Build(keyOffs[0], dirty ? 7u : 1u, dirty ? 6u : 1u));
            return path;
        }

        private static bool VerifyR4_DiagnosticCapSaturatesAndMarksTruncated(string root, StringBuilder log)
        {
            const int perBigSvc = 45000;
            var w = new RawRegfWriter();
            uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 2u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sel = w.AllocNk(r, "Select", false, 0u, RegfBinary.NilOffset, 1u, w.AllocValueList(new[] { w.AllocDwordVk("Current", 1u) }));
            uint cs = w.AllocNk(r, "ControlSet001", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint svcs = w.AllocNk(cs, "Services", false, 4u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);

            // Shared li cell of 45,000 invalid child offsets (3 services -> 135,000 distinct (parent,child) pairs > 131,072 cap).
            var bigLi = new byte[4 + perBigSvc * 4];
            bigLi[0] = (byte)'l'; bigLi[1] = (byte)'i';
            SyntheticRegfBuilder.WriteUInt16LE(bigLi, 2, (ushort)perBigSvc);
            for (int j = 0; j < perBigSvc; j++)
                SyntheticRegfBuilder.WriteUInt32LE(bigLi, 4 + j * 4, 0x70000008u + (uint)(j * 8));
            uint bigLiOff = w.AllocCell(bigLi);

            var smallLi = new byte[4 + 10 * 4];
            smallLi[0] = (byte)'l'; smallLi[1] = (byte)'i';
            SyntheticRegfBuilder.WriteUInt16LE(smallLi, 2, 10);
            for (int j = 0; j < 10; j++)
                SyntheticRegfBuilder.WriteUInt32LE(smallLi, 4 + j * 4, 0x71000008u + (uint)(j * 8));
            uint smallLiOff = w.AllocCell(smallLi);

            uint svcValList = w.AllocValueList(new[] { w.AllocDwordVk("Type", 0x10u), w.AllocSzVk("ImagePath", @"C:\Tools\cap.exe") });
            var svcOffs = new uint[4];
            var svcHashes = new uint[4];
            for (int i = 0; i < 4; i++)
            {
                string nm = "CapSvc" + i;
                uint subCount = i < 3 ? (uint)perBigSvc : 10u;
                uint subList = i < 3 ? bigLiOff : smallLiOff;
                svcOffs[i] = w.AllocNk(svcs, nm, false, subCount, subList, 2u, svcValList);
                svcHashes[i] = RegfBinary.ComputeLhHash(nm);
            }
            w.PatchInCurrentHbin(svcs, 4 + 0x1C, w.AllocLh(svcOffs, svcHashes));
            w.PatchInCurrentHbin(cs, 4 + 0x1C, w.AllocLh(new[] { svcs }, new[] { RegfBinary.ComputeLhHash("Services") }));
            w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { sel, cs }, new[] { RegfBinary.ComputeLhHash("Select"), RegfBinary.ComputeLhHash("ControlSet001") }));

            string sysPath = Path.Combine(root, "diag_cap_SYSTEM");
            File.WriteAllBytes(sysPath, w.Build(r));

            RegfHive hive;
            string err;
            if (!RegfHive.TryOpen(sysPath, out hive, out err) || hive == null)
                return LogFailCheck(log, "VerifyR4_DiagnosticCapSaturatesAndMarksTruncated", "open failed: " + err);
            using (hive)
            {
                RegfKey dummy;
                hive.TryOpenKey(@"ControlSet001\Services\CapSvc0\Parameters", out dummy);
                if (hive.CorruptEntriesSkipped != perBigSvc || hive.DiagnosticsTruncated)
                    return LogFailCheck(log, "VerifyR4_DiagnosticCapSaturatesAndMarksTruncated",
                        "after CapSvc0 count=" + hive.CorruptEntriesSkipped + ", trunc=" + hive.DiagnosticsTruncated);
                hive.TryOpenKey(@"ControlSet001\Services\CapSvc1\Parameters", out dummy);
                if (hive.CorruptEntriesSkipped != perBigSvc * 2 || hive.DiagnosticsTruncated)
                    return LogFailCheck(log, "VerifyR4_DiagnosticCapSaturatesAndMarksTruncated",
                        "after CapSvc1 count=" + hive.CorruptEntriesSkipped + ", trunc=" + hive.DiagnosticsTruncated);
                hive.TryOpenKey(@"ControlSet001\Services\CapSvc2\Parameters", out dummy);
                if (hive.CorruptEntriesSkipped != RegfHive.MaxTrackedDiagKeys || !hive.DiagnosticsTruncated)
                    return LogFailCheck(log, "VerifyR4_DiagnosticCapSaturatesAndMarksTruncated",
                        "after CapSvc2 count=" + hive.CorruptEntriesSkipped + ", trunc=" + hive.DiagnosticsTruncated);
                // Repeated traversals after cap must not increment the count.
                hive.TryOpenKey(@"ControlSet001\Services\CapSvc3\Parameters", out dummy);
                hive.TryOpenKey(@"ControlSet001\Services\CapSvc3\Parameters", out dummy);
                hive.TryOpenKey(@"ControlSet001\Services\CapSvc2\Parameters", out dummy);
                if (hive.CorruptEntriesSkipped != RegfHive.MaxTrackedDiagKeys)
                    return LogFailCheck(log, "VerifyR4_DiagnosticCapSaturatesAndMarksTruncated",
                        "count grew after cap: " + hive.CorruptEntriesSkipped);
            }

            var data = new CaseData
            {
                ExtractPath = root,
                WindowsTree = new WindowsTree { SystemHivePath = sysPath, SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM" }
            };
            var sw = Stopwatch.StartNew();
            FactStore store = FactStore.BuildFromCase(data);
            sw.Stop();
            string warn = data.LoadWarnings.FirstOrDefault(x => x.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            if (sw.ElapsedMilliseconds >= 5000 || store.Facts.Count(f => f.Source == "Service") != 4 ||
                !warn.Contains("corrupt entries " + RegfHive.MaxTrackedDiagKeys + " in 1 hive") ||
                !warn.Contains("(diagnostics truncated)"))
                return LogFailCheck(log, "VerifyR4_DiagnosticCapSaturatesAndMarksTruncated",
                    "ms=" + sw.ElapsedMilliseconds + ", svcs=" + store.Facts.Count(f => f.Source == "Service") + ", warn=" + warn);
            return true;
        }

        private static bool VerifyR4_RebuildClearsStaleRegistryWarningsKeepsOthers(string root, StringBuilder log)
        {
            string treeDir = Path.Combine(root, "r4_stale_tree");
            string cacheRoot = Path.Combine(root, "r4_stale_cache");
            Directory.CreateDirectory(Path.Combine(treeDir, "C", "Windows", "Prefetch"));
            File.WriteAllBytes(Path.Combine(treeDir, "C", "Windows", "Prefetch", "A.EXE-1.pf"), new byte[] { 1, 2, 3, 4 });

            var swB = new SyntheticRegfBuilder();
            SyntheticRegfKey run = swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run");
            var valA = SyntheticRegfValue.Sz("RunA", @"C:\Tools\a.exe");
            var valB = SyntheticRegfValue.Sz("RunB", @"C:\Tools\b.exe");
            run.AddValue(valA).AddValue(valB);
            string swDiskPath = swB.WriteTo(Path.Combine(treeDir, "C", "Windows", "System32", "config", "SOFTWARE"));
            string swFull = Path.GetFullPath(swDiskPath);
            long failDataFileOffset = 4096L + (long)valB.WrittenDataOffset + 4L;

            CaseData c1 = null, c2 = null;
            try
            {
                c1 = CaseManager.LoadCaseFromFolder(treeDir);
                string[] keptWarnings =
                {
                    "Registry hives on other volumes skipped: 2",
                    "User hive intake skipped 1 files (limit: 256 files).",
                    TreeScheduledTaskFacts.SkipsWarningPrefix + "corrupt 1.",
                    "Unrelated intake warning"
                };
                for (int i = 0; i < keptWarnings.Length; i++)
                    c1.LoadWarnings.Add(keptWarnings[i]);
                c1.LoadWarnings.Add("1" + TreeRegistryFacts.DirtyHiveWarningMarker + " C/Windows/System32/config/SOFTWARE.");

                // First build encounters a read error; stale dirty warning is removed while non-registry warnings stay.
                RegfStorage.OnBeforeReadRawForTest = delegate(string p, long fileOffset, int count)
                {
                    if (string.Equals(Path.GetFullPath(p), swFull, StringComparison.OrdinalIgnoreCase) &&
                        fileOffset == failDataFileOffset)
                        throw new IOException("Simulated first-build read error");
                };
                FactStoreBuildResult b1;
                try
                {
                    b1 = FactStoreBuildCoordinator.Build(c1, false, true, cacheRoot);
                }
                finally
                {
                    RegfStorage.OnBeforeReadRawForTest = null;
                }

                bool step1Ok = !b1.CacheWritten &&
                    !c1.LoadWarnings.Any(w => w.Contains(TreeRegistryFacts.DirtyHiveWarningMarker)) &&
                    c1.LoadWarnings.Any(w => w.Contains("read error 1 hive")) &&
                    keptWarnings.All(kw => c1.LoadWarnings.Contains(kw));
                if (!step1Ok)
                    return LogFailCheck(log, "VerifyR4_RebuildClearsStaleRegistryWarningsKeepsOthers",
                        "step1 warnings=" + string.Join(" | ", c1.LoadWarnings.ToArray()));

                // Second forced rebuild on the SAME CaseData succeeds cleanly: old read-error warning must be gone,
                // unrelated warnings must remain, and replacement cache must not persist stale registry warnings.
                FactStoreBuildResult b2 = FactStoreBuildCoordinator.Build(c1, false, true, cacheRoot);
                bool step2Ok = b2.CacheWritten && b2.Store.Facts.Count(f => f.Source == "Autorun") == 2 &&
                    !c1.LoadWarnings.Any(TreeRegistryFacts.IsLoaderWarning) &&
                    keptWarnings.All(kw => c1.LoadWarnings.Contains(kw));
                if (!step2Ok)
                    return LogFailCheck(log, "VerifyR4_RebuildClearsStaleRegistryWarningsKeepsOthers",
                        "step2 warnings=" + string.Join(" | ", c1.LoadWarnings.ToArray()));

                c2 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b3 = FactStoreBuildCoordinator.Build(c2, true, true, cacheRoot);
                if (b3.BuildMode != "Reused" || b3.Store.Facts.Count(f => f.Source == "Autorun") != 2 ||
                    c2.LoadWarnings.Any(TreeRegistryFacts.IsLoaderWarning))
                    return LogFailCheck(log, "VerifyR4_RebuildClearsStaleRegistryWarningsKeepsOthers",
                        "step3 mode=" + b3.BuildMode + ", warnings=" + string.Join(" | ", c2.LoadWarnings.ToArray()));
                return true;
            }
            finally
            {
                RegfStorage.OnBeforeReadRawForTest = null;
                if (c1 != null) CaseManager.RemoveCase(c1);
                if (c2 != null) CaseManager.RemoveCase(c2);
            }
        }
    }
}
#endif
