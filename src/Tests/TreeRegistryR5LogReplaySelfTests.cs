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
        private static bool TreeRegistry_R5_Marvin32AndReplayCore(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR5Core_");
            try
            {
                return VerifyR5_Marvin32Vectors(log) &&
                    VerifyR5_DirtySoftwareAndSystemReplayedUnchangedEvidence(root, log) &&
                    VerifyR5_CleanHiveIgnoresLogs(root, log) &&
                    VerifyR5_TwoLogsBothOrdersAndCaseInsensitive(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR5_Marvin32Vectors(StringBuilder log)
        {
            // 1. Published Microsoft SymCrypt KAT (SymCrypt lib/marvin32.c):
            //    SymCryptMarvin32DefaultSeed = { 0xcd0893b7, 0xd53cd9ce } -> 0xD53CD9CECD0893B7UL
            //    Input = "abc" (3 bytes, remainder == 3)
            //    marvin32KATAnswer[8] = { 0xbf, 0x69, 0x27, 0x49, 0x39, 0x43, 0xc7, 0x22 } -> 0x22C74339492769BFUL.
            byte[] abc = Encoding.ASCII.GetBytes("abc");
            ulong katHash = RegfMarvin32.Compute(abc, 0, abc.Length, 0xD53CD9CECD0893B7UL);
            if (katHash != 0x22C74339492769BFUL)
                return LogFailCheck(log, "VerifyR5_Marvin32Vectors",
                    "SymCrypt KAT mismatch: got 0x" + katHash.ToString("X16"));

            // 2. Published .NET / Damian Gryski reference vector:
            //    Input = "Abcdefg" as UTF-16LE (14 bytes: 3 full 4-byte blocks + remainder == 2)
            //    Seed = 0x5D70D359C498B3F8UL -> 32-bit fold (p0 ^ p1) == 0xBA627C81u, 64-bit == 0x71418D9FCB23F11EUL
            //    (64-bit value hand-computed from the Marvin32 round steps and cross-checked via p0 ^ p1 == 0xBA627C81).
            byte[] abcdefg = Encoding.Unicode.GetBytes("Abcdefg");
            ulong netHash = RegfMarvin32.Compute(abcdefg, 0, abcdefg.Length, 0x5D70D359C498B3F8UL);
            uint netFold32 = unchecked((uint)netHash ^ (uint)(netHash >> 32));
            if (netHash != 0x71418D9FCB23F11EUL || netFold32 != 0xBA627C81u)
                return LogFailCheck(log, "VerifyR5_Marvin32Vectors",
                    "Gryski/.NET vector mismatch: 64=0x" + netHash.ToString("X16") + ", 32=0x" + netFold32.ToString("X8"));

            // 3. Registry-seed (0x82EF4D887A4E55C5) vectors covering every remainder length (0, 1, 2, 3, and 4 bytes):
            //    Verified against an independent implementation that passes every real Windows HvLE log entry.
            ulong emptyRegHash = RegfMarvin32.Compute(new byte[0], 0, 0, RegfMarvin32.RegistrySeed);
            ulong aRegHash = RegfMarvin32.Compute(Encoding.ASCII.GetBytes("a"), 0, 1, RegfMarvin32.RegistrySeed);
            ulong abRegHash = RegfMarvin32.Compute(Encoding.ASCII.GetBytes("ab"), 0, 2, RegfMarvin32.RegistrySeed);
            ulong abcRegHash = RegfMarvin32.Compute(abc, 0, abc.Length, RegfMarvin32.RegistrySeed);
            byte[] abcd = Encoding.ASCII.GetBytes("abcd");
            ulong abcdRegHash = RegfMarvin32.Compute(abcd, 0, abcd.Length, RegfMarvin32.RegistrySeed);
            if (emptyRegHash != 0xB39EFCA403966E08UL ||
                aRegHash != 0x21A013C726F292F4UL ||
                abRegHash != 0x7911DA00317285F8UL ||
                abcRegHash != 0xB9CF3DFCA41914F7UL ||
                abcdRegHash != 0x20094FB11A6CD086UL)
                return LogFailCheck(log, "VerifyR5_Marvin32Vectors",
                    "RegistrySeed vectors mismatch: empty=0x" + emptyRegHash.ToString("X16") +
                    ", a=0x" + aRegHash.ToString("X16") +
                    ", ab=0x" + abRegHash.ToString("X16") +
                    ", abc=0x" + abcRegHash.ToString("X16") +
                    ", abcd=0x" + abcdRegHash.ToString("X16"));

            RegfMarvin32 abcdStream = RegfMarvin32.Create(RegfMarvin32.RegistrySeed);
            for (int i = 0; i < abcd.Length; i++)
                abcdStream.Update(abcd, i, 1);
            if (abcdStream.Finish() != 0x20094FB11A6CD086UL)
                return LogFailCheck(log, "VerifyR5_Marvin32Vectors", "RegistrySeed streamed abcd mismatch");

            // 4. Hand-computed zero-seed vectors covering remainder == 1 and full 4-byte block + remainder == 1:
            //    seed=0, {0x01} -> Block(0x8001) -> Block(0) -> p0=0xF9BFF22B, p1=0x29785F84.
            //    Because Block(0, 0, 0) keeps (0, 0) unchanged, {0,0,0,0,0x01} yields the identical hash.
            ulong rem1Hash = RegfMarvin32.Compute(new byte[] { 0x01 }, 0, 1, 0UL);
            ulong blockPlusRem1Hash = RegfMarvin32.Compute(new byte[] { 0x00, 0x00, 0x00, 0x00, 0x01 }, 0, 5, 0UL);
            if (rem1Hash != 0x29785F84F9BFF22BUL || blockPlusRem1Hash != 0x29785F84F9BFF22BUL)
                return LogFailCheck(log, "VerifyR5_Marvin32Vectors",
                    "rem1 mismatch: got 0x" + rem1Hash.ToString("X16") + " / 0x" + blockPlusRem1Hash.ToString("X16"));

            // 5. Streaming updates across arbitrary chunk boundaries (1, 2, 3, 5, 7 bytes) must match one-shot Compute.
            int[] chunkSizes = { 1, 2, 3, 5, 7 };
            for (int c = 0; c < chunkSizes.Length; c++)
            {
                RegfMarvin32 st = RegfMarvin32.Create(0x5D70D359C498B3F8UL);
                for (int off = 0; off < abcdefg.Length; off += chunkSizes[c])
                {
                    int len = Math.Min(chunkSizes[c], abcdefg.Length - off);
                    st.Update(abcdefg, off, len);
                }
                ulong streamed = st.Finish();
                if (streamed != netHash)
                    return LogFailCheck(log, "VerifyR5_Marvin32Vectors",
                        "stream chunk=" + chunkSizes[c] + " mismatch: 0x" + streamed.ToString("X16"));
            }
            return true;
        }

        private static bool VerifyR5_DirtySoftwareAndSystemReplayedUnchangedEvidence(string root, StringBuilder log)
        {
            string dir = Path.Combine(root, "replay_basic");
            Directory.CreateDirectory(dir);

            var swBaseB = new SyntheticRegfBuilder { PrimarySequence = 11u, SecondarySequence = 10u };
            swBaseB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("OrigRun", @"C:\Tools\orig.exe"));
            byte[] swBase = swBaseB.Build();

            var swAfterB = new SyntheticRegfBuilder { PrimarySequence = 11u, SecondarySequence = 11u };
            swAfterB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("OrigRun", @"C:\Tools\orig.exe"))
                .AddValue(SyntheticRegfValue.Sz("AddedRun", @"C:\Users\x\AppData\Roaming\replayed.exe"));
            byte[] swAfter = swAfterB.Build();

            var sysBaseB = new SyntheticRegfBuilder { PrimarySequence = 21u, SecondarySequence = 20u };
            sysBaseB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            sysBaseB.Root.EnsurePath(@"ControlSet001\Services\TargetSvc")
                .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                .AddValue(SyntheticRegfValue.Dword("Start", 2u))
                .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Program Files\Legit\svc.exe"));
            byte[] sysBase = sysBaseB.Build();

            var sysAfterB = new SyntheticRegfBuilder { PrimarySequence = 21u, SecondarySequence = 21u };
            sysAfterB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            sysAfterB.Root.EnsurePath(@"ControlSet001\Services\TargetSvc")
                .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                .AddValue(SyntheticRegfValue.Dword("Start", 2u))
                .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Users\Public\replayed_svc.exe"));
            byte[] sysAfter = sysAfterB.Build();

            string swPath = Path.Combine(dir, "SOFTWARE");
            string swLog1Path = Path.Combine(dir, "SOFTWARE.LOG1");
            string swLog2Path = Path.Combine(dir, "SOFTWARE.LOG2");
            string sysPath = Path.Combine(dir, "SYSTEM");
            string sysLog1Path = Path.Combine(dir, "SYSTEM.LOG1");

            File.WriteAllBytes(swPath, swBase);
            File.WriteAllBytes(swLog1Path, SyntheticRegfLogBuilder.BuildNewFormatLog(
                10u, 10u, 4096, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, swBase, swAfter)));
            // Pre-allocated zeroed LOG2 beside valid LOG1 (common on real Windows hives) must be skipped cleanly.
            File.WriteAllBytes(swLog2Path, new byte[4096]);
            File.WriteAllBytes(sysPath, sysBase);
            File.WriteAllBytes(sysLog1Path, SyntheticRegfLogBuilder.BuildNewFormatLog(
                20u, SyntheticRegfLogBuilder.DiffHivesToEntry(20u, sysBase, sysAfter)));

            string swHashBefore = SyntheticRegfLogBuilder.ComputeFileSha256Hex(swPath);
            string swLog1HashBefore = SyntheticRegfLogBuilder.ComputeFileSha256Hex(swLog1Path);
            string sysHashBefore = SyntheticRegfLogBuilder.ComputeFileSha256Hex(sysPath);
            string sysLog1HashBefore = SyntheticRegfLogBuilder.ComputeFileSha256Hex(sysLog1Path);

            var data = new CaseData
            {
                ExtractPath = dir,
                WindowsTree = new WindowsTree
                {
                    SystemHivePath = sysPath,
                    SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                    SoftwareHivePath = swPath,
                    SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE",
                    DriveLetter = "C"
                }
            };
            data.FactStore = FactStore.BuildFromCase(data);

            List<Fact> autoruns = data.FactStore.Facts.Where(f => f.Source == "Autorun").ToList();
            List<Fact> services = data.FactStore.Facts.Where(f => f.Source == "Service").ToList();
            bool factsOk = autoruns.Count == 2 &&
                autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\orig.exe") &&
                autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Users\x\AppData\Roaming\replayed.exe") &&
                services.Count == 1 &&
                TaskEntity(services[0], "Path") == @"C:\Users\Public\replayed_svc.exe";
            bool warningsOk = data.LoadWarnings.Count == 1 &&
                data.LoadWarnings[0] == "Transaction logs were applied in memory to 2 registry hive(s): C/Windows/System32/config/SYSTEM, C/Windows/System32/config/SOFTWARE.";
            bool unchangedOk =
                swHashBefore == SyntheticRegfLogBuilder.ComputeFileSha256Hex(swPath) &&
                swLog1HashBefore == SyntheticRegfLogBuilder.ComputeFileSha256Hex(swLog1Path) &&
                sysHashBefore == SyntheticRegfLogBuilder.ComputeFileSha256Hex(sysPath) &&
                sysLog1HashBefore == SyntheticRegfLogBuilder.ComputeFileSha256Hex(sysLog1Path);
            GuidedHuntResult hunt = GuidedHuntPack.Evaluate(data, true);
            bool huntOk = hunt.RuleMatches.Any(m => m.Id == "GH-AUTORUN-001") &&
                hunt.RuleMatches.Any(m => m.Id == "GH-SVC-001" && m.Severity == "High");

            if (!factsOk || !warningsOk || !unchangedOk || !huntOk)
                return LogFailCheck(log, "VerifyR5_DirtySoftwareAndSystemReplayedUnchangedEvidence",
                    "factsOk=" + factsOk + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()) +
                    ", unchanged=" + unchangedOk + ", huntOk=" + huntOk);
            return true;
        }

        private static bool VerifyR5_CleanHiveIgnoresLogs(string root, StringBuilder log)
        {
            string dir = Path.Combine(root, "clean_ignores_logs");
            Directory.CreateDirectory(dir);

            var cleanB = new SyntheticRegfBuilder { PrimarySequence = 5u, SecondarySequence = 5u };
            cleanB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("CleanOnly", @"C:\Tools\clean.exe"));
            byte[] cleanBytes = cleanB.Build();

            var modifiedB = new SyntheticRegfBuilder { PrimarySequence = 6u, SecondarySequence = 6u };
            modifiedB.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("CleanOnly", @"C:\Tools\clean.exe"))
                .AddValue(SyntheticRegfValue.Sz("MustIgnore", @"C:\Evil\ignored.exe"));
            byte[] modifiedBytes = modifiedB.Build();

            string swPath = Path.Combine(dir, "SOFTWARE");
            File.WriteAllBytes(swPath, cleanBytes);
            File.WriteAllBytes(swPath + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                5u, SyntheticRegfLogBuilder.DiffHivesToEntry(5u, cleanBytes, modifiedBytes)));
            File.WriteAllBytes(swPath + ".LOG2", SyntheticRegfLogBuilder.BuildNewFormatLog(
                6u, SyntheticRegfLogBuilder.DiffHivesToEntry(6u, cleanBytes, modifiedBytes)));

            var data = BuildSingleSoftwareCase(dir, swPath);
            List<Fact> autoruns = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "Autorun").ToList();
            if (autoruns.Count != 1 || TaskEntity(autoruns[0], "Path") != @"C:\Tools\clean.exe" ||
                data.LoadWarnings.Count != 0)
                return LogFailCheck(log, "VerifyR5_CleanHiveIgnoresLogs",
                    "autoruns=" + autoruns.Count + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyR5_TwoLogsBothOrdersAndCaseInsensitive(string root, StringBuilder log)
        {
            byte[] s0 = BuildRunStateHive(105u, 100u, new[] { new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe") });
            byte[] s1 = BuildRunStateHive(105u, 101u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1_old.exe")
            });
            byte[] s2 = BuildRunStateHive(105u, 102u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1_old.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe")
            });
            byte[] s3 = BuildRunStateHive(105u, 103u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1_old.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe"),
                new KeyValuePair<string, string>("V3", @"C:\Tools\v3.exe")
            });
            byte[] s4 = BuildRunStateHive(105u, 104u, new[]
            {
                new KeyValuePair<string, string>("V0", @"C:\Tools\v0.exe"),
                new KeyValuePair<string, string>("V1", @"C:\Tools\v1_new.exe"),
                new KeyValuePair<string, string>("V2", @"C:\Tools\v2.exe"),
                new KeyValuePair<string, string>("V3", @"C:\Tools\v3.exe")
            });

            var staleSpec = SyntheticRegfLogBuilder.DiffHivesToEntry(50u, s4, s0);
            byte[] firstBatchLog = SyntheticRegfLogBuilder.BuildNewFormatLog(
                100u,
                SyntheticRegfLogBuilder.DiffHivesToEntry(100u, s0, s1),
                SyntheticRegfLogBuilder.DiffHivesToEntry(101u, s1, s2),
                staleSpec);
            byte[] secondBatchLog = SyntheticRegfLogBuilder.BuildNewFormatLog(
                102u,
                SyntheticRegfLogBuilder.DiffHivesToEntry(102u, s2, s3),
                SyntheticRegfLogBuilder.DiffHivesToEntry(103u, s3, s4),
                staleSpec);

            foreach (bool log2First in new[] { false, true })
            {
                string sub = Path.Combine(root, log2First ? "order_log2_then_log1" : "order_log1_then_log2");
                Directory.CreateDirectory(sub);
                string swPath = Path.Combine(sub, "SOFTWARE");
                File.WriteAllBytes(swPath, s0);
                File.WriteAllBytes(swPath + ".LOG1", log2First ? secondBatchLog : firstBatchLog);
                File.WriteAllBytes(swPath + ".LOG2", log2First ? firstBatchLog : secondBatchLog);

                var data = BuildSingleSoftwareCase(sub, swPath);
                List<Fact> autoruns = FactStore.BuildFromCase(data).Facts.Where(f => f.Source == "Autorun").ToList();
                bool ok = autoruns.Count == 4 &&
                    autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v0.exe") &&
                    autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v1_new.exe") &&
                    autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v2.exe") &&
                    autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v3.exe") &&
                    !autoruns.Any(f => TaskEntity(f, "Path") == @"C:\Tools\v1_old.exe") &&
                    data.LoadWarnings.Count == 1 &&
                    data.LoadWarnings[0] == "Transaction logs were applied in memory to 1 registry hive(s): C/Windows/System32/config/SOFTWARE.";
                if (!ok)
                    return LogFailCheck(log, "VerifyR5_TwoLogsBothOrdersAndCaseInsensitive",
                        "log2First=" + log2First + ", autoruns=" + autoruns.Count +
                        ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            }

            // Case-insensitive ntuser.dat.log1 beside NTUSER.DAT, and ignored sidecars (.LOG, .regtrans-ms, .blf).
            string ciDir = Path.Combine(root, "case_insensitive_and_ignored");
            Directory.CreateDirectory(ciDir);
            var uBaseB = new SyntheticRegfBuilder { PrimarySequence = 4u, SecondarySequence = 3u };
            uBaseB.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("UOrig", @"C:\Tools\uorig.exe"));
            byte[] uBase = uBaseB.Build();
            var uAfterB = new SyntheticRegfBuilder { PrimarySequence = 4u, SecondarySequence = 4u };
            uAfterB.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("UOrig", @"C:\Tools\uorig.exe"))
                .AddValue(SyntheticRegfValue.Sz("UReplayed", @"C:\Tools\ureplayed.exe"));
            byte[] uAfter = uAfterB.Build();

            string ntuserPath = Path.Combine(ciDir, "NTUSER.DAT");
            File.WriteAllBytes(ntuserPath, uBase);
            byte[] validLogBytes = SyntheticRegfLogBuilder.BuildNewFormatLog(
                3u, SyntheticRegfLogBuilder.DiffHivesToEntry(3u, uBase, uAfter));
            File.WriteAllBytes(Path.Combine(ciDir, "ntuser.dat.log1"), validLogBytes);

            string ignDir = Path.Combine(root, "ignored_sidecars_only");
            Directory.CreateDirectory(ignDir);
            string ignPath = Path.Combine(ignDir, "NTUSER.DAT");
            File.WriteAllBytes(ignPath, uBase);
            File.WriteAllBytes(ignPath + ".LOG", validLogBytes);
            File.WriteAllBytes(ignPath + ".regtrans-ms", validLogBytes);
            File.WriteAllBytes(ignPath + ".blf", validLogBytes);

            var ciTree = new WindowsTree();
            ciTree.UserHives.Add(new TreeUserHive { FilePath = ntuserPath, OriginalPath = "C/Users/alice/NTUSER.DAT", ProfileName = "alice" });
            ciTree.UserHives.Add(new TreeUserHive { FilePath = ignPath, OriginalPath = "C/Users/bob/NTUSER.DAT", ProfileName = "bob" });
            var ciData = new CaseData { ExtractPath = root, WindowsTree = ciTree };
            List<Fact> ciAutoruns = FactStore.BuildFromCase(ciData).Facts.Where(f => f.Source == "Autorun").ToList();
            bool ciOk = ciAutoruns.Count == 3 &&
                ciAutoruns.Any(f => TaskEntity(f, "User") == "alice" && TaskEntity(f, "Path") == @"C:\Tools\ureplayed.exe") &&
                !ciAutoruns.Any(f => TaskEntity(f, "User") == "bob" && TaskEntity(f, "Path") == @"C:\Tools\ureplayed.exe") &&
                ciData.LoadWarnings.Contains("Transaction logs were applied in memory to 1 registry hive(s): C/Users/alice/NTUSER.DAT.") &&
                ciData.LoadWarnings.Any(w => w.Contains("(no logs for C/Users/bob/NTUSER.DAT)"));
            if (!ciOk)
                return LogFailCheck(log, "VerifyR5_TwoLogsBothOrdersAndCaseInsensitive",
                    "case-insensitive/ignored check failed: autoruns=" + ciAutoruns.Count +
                    ", warnings=" + string.Join(" | ", ciData.LoadWarnings.ToArray()));
            return true;
        }

        private static byte[] BuildRunStateHive(uint primarySeq, uint secondarySeq, KeyValuePair<string, string>[] values)
        {
            var b = new SyntheticRegfBuilder { PrimarySequence = primarySeq, SecondarySequence = secondarySeq };
            SyntheticRegfKey run = b.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run");
            for (int i = 0; i < values.Length; i++)
                run.AddValue(SyntheticRegfValue.Sz(values[i].Key, values[i].Value));
            return b.Build();
        }
    }
}
#endif
