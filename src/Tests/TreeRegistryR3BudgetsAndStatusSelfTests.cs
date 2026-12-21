#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeRegistry_R3_CacheClassificationsAndBudgets(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR3Status_");
            try
            {
                return VerifyR3_CacheOldFingerprintNotReused(root, log) &&
                    VerifyR3_OpenRootWorkLimitStatus(root, log) &&
                    VerifyR3_IoExceptionReadErrorStopsHiveKeepsFacts(root, log) &&
                    VerifyR3_ExactZeroFactAndTextBudgetStopsBeforeNextRead(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR3_CacheOldFingerprintNotReused(string root, StringBuilder log)
        {
            string treeDir = Path.Combine(root, "cache_rev_tree");
            string cacheRoot = Path.Combine(root, "cache_rev_store");
            Directory.CreateDirectory(Path.Combine(treeDir, "C", "Windows", "Prefetch"));
            File.WriteAllBytes(Path.Combine(treeDir, "C", "Windows", "Prefetch", "A.EXE-1.pf"), new byte[] { 1, 2, 3, 4 });

            var swB = new SyntheticRegfBuilder();
            swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("RevRun", @"C:\Tools\rev.exe"));
            swB.WriteTo(Path.Combine(treeDir, "C", "Windows", "System32", "config", "SOFTWARE"));

            CaseData c1 = null, c2 = null, c3 = null;
            try
            {
                c1 = CaseManager.LoadCaseFromFolder(treeDir);
                string oldFp = FactStoreBuildCoordinator.BuildConfigFingerprint(c1, 8);
                string curFp = FactStoreBuildCoordinator.BuildConfigFingerprint(c1);
                if (string.Equals(oldFp, curFp, StringComparison.Ordinal))
                    return LogFailCheck(log, "VerifyR3_CacheOldFingerprintNotReused", "fingerprint was not bumped from revision 8");

                FactStoreBuildResult cold = FactStoreBuildCoordinator.Build(c1, true, true, cacheRoot);
                if (cold.BuildMode != "Full" || !cold.CacheWritten || !File.Exists(cold.CachePath))
                    return LogFailCheck(log, "VerifyR3_CacheOldFingerprintNotReused", "cold build failed: " + cold.BuildMode);

                // Rewrite the persisted gzipped JSON envelope with the old windows_rules=8 fingerprint.
                string json;
                using (var fs = new FileStream(cold.CachePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var gz = new GZipStream(fs, CompressionMode.Decompress))
                using (var sr = new StreamReader(gz, Encoding.UTF8))
                    json = sr.ReadToEnd();
                if (json.IndexOf(curFp, StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "VerifyR3_CacheOldFingerprintNotReused", "current fingerprint missing from envelope");
                string oldJson = json.Replace(curFp, oldFp);
                using (var fs = new FileStream(cold.CachePath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var gz = new GZipStream(fs, CompressionMode.Compress))
                using (var sw = new StreamWriter(gz, new UTF8Encoding(false)))
                    sw.Write(oldJson);

                c2 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult rebuilt = FactStoreBuildCoordinator.Build(c2, true, true, cacheRoot);
                if (rebuilt.BuildMode != "Full")
                    return LogFailCheck(log, "VerifyR3_CacheOldFingerprintNotReused", "old fingerprint envelope was reused: " + rebuilt.BuildMode);

                c3 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult reused = FactStoreBuildCoordinator.Build(c3, true, true, cacheRoot);
                if (reused.BuildMode != "Reused")
                    return LogFailCheck(log, "VerifyR3_CacheOldFingerprintNotReused", "new fingerprint envelope was not reused: " + reused.BuildMode);
                return true;
            }
            finally
            {
                if (c1 != null) CaseManager.RemoveCase(c1);
                if (c2 != null) CaseManager.RemoveCase(c2);
                if (c3 != null) CaseManager.RemoveCase(c3);
            }
        }

        private static bool VerifyR3_OpenRootWorkLimitStatus(string root, StringBuilder log)
        {
            // Single 16 MiB hbin containing >2,000,000 8-byte free cells so opening the root exhausts MaxCellReadsPerHive.
            const int hbinSize = 16 * 1024 * 1024;
            string hivePath = Path.Combine(root, "root_work_limit_SOFTWARE");
            using (var fs = new FileStream(hivePath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                var baseBlock = new byte[4096];
                baseBlock[0] = (byte)'r'; baseBlock[1] = (byte)'e'; baseBlock[2] = (byte)'g'; baseBlock[3] = (byte)'f';
                SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x04, 1u);
                SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x08, 1u);
                SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x14, 1u);
                SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x18, 5u);
                SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x1C, 0u);
                SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x20, 1u);
                SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x24, 32u);
                SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x28, (uint)hbinSize);
                SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x2C, 1u);
                SyntheticRegfBuilder.WriteUInt32LE(baseBlock, 0x1FC, RegfBinary.ComputeBaseBlockChecksum(baseBlock));
                fs.Write(baseBlock, 0, baseBlock.Length);

                var page = new byte[4096];
                for (int off = 0; off < page.Length; off += 8)
                    SyntheticRegfBuilder.WriteUInt32LE(page, off, 8u); // Free 8-byte cells.

                // Page 0: valid hbin header (32B), valid 96B root nk cell at offset 32, then 8-byte free cells.
                var firstPage = new byte[4096];
                Buffer.BlockCopy(page, 0, firstPage, 0, 4096);
                Array.Clear(firstPage, 0, 128);
                firstPage[0] = (byte)'h'; firstPage[1] = (byte)'b'; firstPage[2] = (byte)'i'; firstPage[3] = (byte)'n';
                SyntheticRegfBuilder.WriteUInt32LE(firstPage, 0x04, 0u);
                SyntheticRegfBuilder.WriteUInt32LE(firstPage, 0x08, (uint)hbinSize);
                SyntheticRegfBuilder.WriteUInt32LE(firstPage, 32, unchecked((uint)(-96)));
                firstPage[36] = (byte)'n'; firstPage[37] = (byte)'k';
                SyntheticRegfBuilder.WriteUInt16LE(firstPage, 36 + 0x02, 0x0024);
                SyntheticRegfBuilder.WriteUInt32LE(firstPage, 36 + 0x10, RegfBinary.NilOffset);
                SyntheticRegfBuilder.WriteUInt32LE(firstPage, 36 + 0x1C, RegfBinary.NilOffset);
                SyntheticRegfBuilder.WriteUInt32LE(firstPage, 36 + 0x28, RegfBinary.NilOffset);
                SyntheticRegfBuilder.WriteUInt16LE(firstPage, 36 + 0x48, 4);
                firstPage[36 + 0x4C] = (byte)'R'; firstPage[36 + 0x4D] = (byte)'O'; firstPage[36 + 0x4E] = (byte)'O'; firstPage[36 + 0x4F] = (byte)'T';
                fs.Write(firstPage, 0, firstPage.Length);

                int remainingPages = (hbinSize / 4096) - 1;
                for (int p = 0; p < remainingPages; p++)
                    fs.Write(page, 0, page.Length);
            }

            RegfHive opened;
            RegfOpenStatus status;
            string err;
            bool okOpen = RegfHive.TryOpen(hivePath, out opened, out status, out err);
            if (opened != null) opened.Dispose();
            if (okOpen || status != RegfOpenStatus.WorkLimit)
                return LogFailCheck(log, "VerifyR3_OpenRootWorkLimitStatus",
                    "TryOpen ok=" + okOpen + ", status=" + status + ", err=" + err);

            var sysB = new SyntheticRegfBuilder();
            sysB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            sysB.Root.EnsurePath(@"ControlSet001\Services\AfterRootLim")
                .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\ok.exe"));
            var data = new CaseData
            {
                ExtractPath = root,
                WindowsTree = new WindowsTree
                {
                    SystemHivePath = sysB.WriteTo(Path.Combine(root, "rootlim_SYSTEM")),
                    SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                    SoftwareHivePath = hivePath,
                    SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                }
            };
            FactStore store = FactStore.BuildFromCase(data);
            string warn = data.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            if (store.Facts.Count(f => f.Source == "Service") != 1 ||
                !warn.Contains("work limit 1 hive") || warn.Contains("corrupt hive"))
            {
                return LogFailCheck(log, "VerifyR3_OpenRootWorkLimitStatus", "warn=" + warn);
            }
            return true;
        }

        private static bool VerifyR3_IoExceptionReadErrorStopsHiveKeepsFacts(string root, StringBuilder log)
        {
            var swB = new SyntheticRegfBuilder();
            SyntheticRegfKey run = swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run");
            var val1 = SyntheticRegfValue.Sz("FirstOk", @"C:\Tools\first_ok.exe");
            var val2 = SyntheticRegfValue.Sz("SecondFail", @"C:\Tools\second_fail.exe");
            run.AddValue(val1).AddValue(val2);
            swB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\RunOnce")
                .AddValue(SyntheticRegfValue.Sz("ThirdSkipped", @"C:\Tools\third_skip.exe"));
            string swPath = swB.WriteTo(Path.Combine(root, "ioerr_SOFTWARE"));
            long failDataFileOffset = 4096L + (long)val2.WrittenDataOffset + 4L;

            var uB = new SyntheticRegfBuilder();
            uB.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("UserSurvives", @"C:\Tools\user_survives.exe"));
            string userPath = uB.WriteTo(Path.Combine(root, "ioerr_NTUSER.DAT"));

            var tree = new WindowsTree
            {
                SoftwareHivePath = swPath,
                SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
            };
            tree.UserHives.Add(new TreeUserHive { FilePath = userPath, OriginalPath = "C/Users/alice/NTUSER.DAT", ProfileName = "alice" });
            var data = new CaseData { ExtractPath = root, WindowsTree = tree };

            RegfStorage.OnBeforeReadRawForTest = delegate(string p, long fileOffset, int count)
            {
                if (string.Equals(p, swPath, StringComparison.OrdinalIgnoreCase) && fileOffset == failDataFileOffset)
                    throw new IOException("Simulated media read error");
            };
            try
            {
                FactStore store = FactStore.BuildFromCase(data);
                List<Fact> autoruns = store.Facts.Where(f => f.Source == "Autorun").ToList();
                string warn = data.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
                bool ok = autoruns.Count == 2 &&
                    autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\first_ok.exe") &&
                    autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\user_survives.exe") &&
                    !autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\second_fail.exe") &&
                    !autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\third_skip.exe") &&
                    warn.Contains("read error 1 hive") &&
                    !warn.Contains("corrupt entries") && !warn.Contains("corrupt hive") && !warn.Contains("unexpected error");
                if (!ok)
                    return LogFailCheck(log, "VerifyR3_IoExceptionReadErrorStopsHiveKeepsFacts",
                        "autoruns=" + autoruns.Count + ", warn=" + warn);
                return true;
            }
            finally
            {
                RegfStorage.OnBeforeReadRawForTest = null;
            }
        }

        private static bool VerifyR3_ExactZeroFactAndTextBudgetStopsBeforeNextRead(string root, StringBuilder log)
        {
            // (a) Exact 0 remaining user facts (10,000): 10,001st corrupt vk, corrupt RunOnce, and corrupt u1 must NOT be read.
            var wF = new RawRegfWriter();
            uint r = wF.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint s = wF.AllocNk(r, "Software", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint m = wF.AllocNk(s, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wi = wF.AllocNk(m, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cv = wF.AllocNk(wi, "CurrentVersion", false, 2u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            byte[] valBytes = Encoding.Unicode.GetBytes(@"C:\Tools\f.exe" + "\0");
            uint sharedData = wF.AllocCell(valBytes);
            var vks = new uint[10001];
            for (int i = 0; i < 10000; i++)
                vks[i] = wF.AllocVk("F" + i, false, RegfValueType.Sz, (uint)valBytes.Length, sharedData);
            vks[10000] = 0x7FFFF008u; // Corrupt 10,001st vk: must never be read!
            uint run = wF.AllocNk(cv, "Run", false, 0u, RegfBinary.NilOffset, 10001u, wF.AllocValueList(vks));
            uint onceBad = wF.AllocNk(cv, "RunOnce", false, 0u, RegfBinary.NilOffset, 1u, 0x7FFFF010u); // Must never be opened!
            wF.PatchInCurrentHbin(cv, 4 + 0x1C, wF.AllocLh(new[] { run, onceBad }, new[] { RegfBinary.ComputeLhHash("Run"), RegfBinary.ComputeLhHash("RunOnce") }));
            wF.PatchInCurrentHbin(wi, 4 + 0x1C, wF.AllocLh(new[] { cv }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            wF.PatchInCurrentHbin(m, 4 + 0x1C, wF.AllocLh(new[] { wi }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            wF.PatchInCurrentHbin(s, 4 + 0x1C, wF.AllocLh(new[] { m }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));
            wF.PatchInCurrentHbin(r, 4 + 0x1C, wF.AllocLh(new[] { s }, new[] { RegfBinary.ComputeLhHash("Software") }));
            string uf0 = Path.Combine(root, "exact_fact_u0.dat");
            File.WriteAllBytes(uf0, wF.Build(r));
            string uf1 = Path.Combine(root, "exact_fact_u1.dat");
            File.WriteAllBytes(uf1, new byte[] { 1, 2, 3, 4 });

            var treeF = new WindowsTree();
            treeF.UserHives.Add(new TreeUserHive { FilePath = uf0, OriginalPath = "C/Users/u0/NTUSER.DAT", ProfileName = "u0" });
            treeF.UserHives.Add(new TreeUserHive { FilePath = uf1, OriginalPath = "C/Users/u1/NTUSER.DAT", ProfileName = "u1" });
            var dataF = new CaseData { ExtractPath = root, WindowsTree = treeF };
            int countF = FactStore.BuildFromCase(dataF).Facts.Count(f => f.Source == "Autorun");
            string warnF = dataF.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            if (countF != 10000 || !warnF.Contains("fact limit") || !warnF.Contains("hives not read 1") ||
                warnF.Contains("corrupt"))
            {
                return LogFailCheck(log, "VerifyR3_ExactZeroFactAndTextBudgetStopsBeforeNextRead",
                    "exact-fact count=" + countF + ", warn=" + warnF);
            }

            // (b) Exact 0 remaining user text bytes (1024 * 8192 = 8,388,608 == MaxUserTextBytes).
            string orig0 = "C/Users/t0/NTUSER.DAT";
            string runPathStr = BuildExactCostAutorunPath(orig0, @"Software\Microsoft\Windows\CurrentVersion\Run", "V000", "t0", 8192L);
            string oncePathStr = BuildExactCostAutorunPath(orig0, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "W000", "t0", 8192L);
            if (runPathStr == null || oncePathStr == null)
                return LogFailCheck(log, "VerifyR3_ExactZeroFactAndTextBudgetStopsBeforeNextRead", "failed to calibrate exact 8192-byte path");

            var wT = new RawRegfWriter();
            uint rt = wT.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint st = wT.AllocNk(rt, "Software", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint mt = wT.AllocNk(st, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint wit = wT.AllocNk(mt, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cvt = wT.AllocNk(wit, "CurrentVersion", false, 3u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);

            byte[] runBytes = Encoding.Unicode.GetBytes(runPathStr + "\0");
            byte[] onceBytes = Encoding.Unicode.GetBytes(oncePathStr + "\0");
            uint runData = wT.AllocCell(runBytes);
            uint onceData = wT.AllocCell(onceBytes);
            var runVks = new uint[512];
            var onceVks = new uint[513];
            for (int i = 0; i < 512; i++)
            {
                runVks[i] = wT.AllocVk("V" + i.ToString("000"), false, RegfValueType.Sz, (uint)runBytes.Length, runData);
                onceVks[i] = wT.AllocVk("W" + i.ToString("000"), false, RegfValueType.Sz, (uint)onceBytes.Length, onceData);
            }
            onceVks[512] = 0x7FFFF008u; // 513th corrupt vk: must NEVER be read after exact-zero exhaustion!

            uint runNk = wT.AllocNk(cvt, "Run", false, 0u, RegfBinary.NilOffset, 512u, wT.AllocValueList(runVks));
            uint onceNk = wT.AllocNk(cvt, "RunOnce", false, 0u, RegfBinary.NilOffset, 513u, wT.AllocValueList(onceVks));
            uint polBad = wT.AllocNk(cvt, "Policies", false, 1u, 0x7FFFF010u, 0u, RegfBinary.NilOffset); // Must NEVER be opened!
            wT.PatchInCurrentHbin(cvt, 4 + 0x1C, wT.AllocLh(
                new[] { runNk, onceNk, polBad },
                new[] { RegfBinary.ComputeLhHash("Run"), RegfBinary.ComputeLhHash("RunOnce"), RegfBinary.ComputeLhHash("Policies") }));
            wT.PatchInCurrentHbin(wit, 4 + 0x1C, wT.AllocLh(new[] { cvt }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            wT.PatchInCurrentHbin(mt, 4 + 0x1C, wT.AllocLh(new[] { wit }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            wT.PatchInCurrentHbin(st, 4 + 0x1C, wT.AllocLh(new[] { mt }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));
            wT.PatchInCurrentHbin(rt, 4 + 0x1C, wT.AllocLh(new[] { st }, new[] { RegfBinary.ComputeLhHash("Software") }));

            string ut0 = Path.Combine(root, "exact_txt_u0.dat");
            File.WriteAllBytes(ut0, wT.Build(rt));
            string ut1 = Path.Combine(root, "exact_txt_u1.dat");
            File.WriteAllBytes(ut1, new byte[] { 9, 9, 9, 9 });

            var treeT = new WindowsTree();
            treeT.UserHives.Add(new TreeUserHive { FilePath = ut0, OriginalPath = orig0, ProfileName = "t0" });
            treeT.UserHives.Add(new TreeUserHive { FilePath = ut1, OriginalPath = "C/Users/t1/NTUSER.DAT", ProfileName = "t1" });
            var dataT = new CaseData { ExtractPath = root, WindowsTree = treeT };
            int countT = FactStore.BuildFromCase(dataT).Facts.Count(f => f.Source == "Autorun");
            string warnT = dataT.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            if (countT != 1024 || !warnT.Contains("text budget") || !warnT.Contains("hives not read 1") ||
                warnT.Contains("corrupt"))
            {
                return LogFailCheck(log, "VerifyR3_ExactZeroFactAndTextBudgetStopsBeforeNextRead",
                    "exact-text count=" + countT + ", warn=" + warnT);
            }
            return true;
        }

        private static string BuildExactCostAutorunPath(string origPath, string keyPath, string valName, string profile, long targetBytes)
        {
            string probePath = @"C:\T\" + new string('A', 600) + ".exe";
            Fact probe = BuildSampleUserAutorunFact(origPath, keyPath, valName, profile, probePath);
            long baseCost = ScheduledTaskXmlReader.FactTextCost(probe);
            if (baseCost > targetBytes || ((targetBytes - baseCost) & 1L) != 0L)
                return null;
            int extraChars = (int)((targetBytes - baseCost) / 2L);
            string finalPath = @"C:\T\" + new string('A', 600 + extraChars) + ".exe";
            Fact verify = BuildSampleUserAutorunFact(origPath, keyPath, valName, profile, finalPath);
            return ScheduledTaskXmlReader.FactTextCost(verify) == targetBytes ? finalPath : null;
        }

        private static Fact BuildSampleUserAutorunFact(string origPath, string keyPath, string valName, string profile, string valueText)
        {
            DateTime ts = new DateTime(2026, 6, 15, 10, 30, 0, DateTimeKind.Utc);
            Fact f = AutorunNormalizer.CreateFact(
                "TreeAutorun_0",
                ts,
                FactTimeMetadata.MetadataTimeKind,
                FactTimeMetadata.MediumConfidence,
                origPath,
                origPath + "#" + keyPath + "\\" + valName,
                "HKEY_CURRENT_USER\\" + keyPath + "\\" + valName,
                valueText);
            f.ParserNote = TreeRegistryFacts.KeyTimeParserNote;
            f.AddEntity("User", profile);
            return f;
        }
    }
}
#endif
