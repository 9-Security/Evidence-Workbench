#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeRegistry_R3_StreamingHintsDedupAndPaths(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR3Misc_");
            try
            {
                return VerifyR3_StreamingValuesAndTryFindValue(root, log) &&
                    VerifyR3_AsciiLiteralHashesAndNonAsciiBypass(root, log) &&
                    VerifyR3_PerKeyOffsetDiagnosticDedup(root, log) &&
                    VerifyR3_ZeroSubkeyCountIgnoresListOffset(root, log) &&
                    VerifyR3_VelociraptorWarningPathsReadableFactsUnchanged(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyR3_StreamingValuesAndTryFindValue(string root, StringBuilder log)
        {
            // 400 values with 16,383-char ASCII names (~6.5 MiB if all read) plus default value and TargetVal at the end.
            var w = new RawRegfWriter();
            uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 0u, RegfBinary.NilOffset, 402u, RegfBinary.NilOffset);
            var vks = new uint[402];
            var longName = new byte[16383];
            for (int i = 0; i < longName.Length; i++) longName[i] = (byte)'V';
            uint tinyData = w.AllocCell(Encoding.Unicode.GetBytes("x\0"));
            vks[0] = w.AllocSzVk("", "default_ok");
            for (int i = 1; i <= 400; i++)
            {
                longName[0] = (byte)('A' + (i % 26));
                vks[i] = w.AllocVkRawName(longName, true, RegfValueType.Sz, 4u, tinyData);
            }
            vks[401] = w.AllocSzVk("TargetVal", "found_ok");
            w.PatchInCurrentHbin(r, 4 + 0x28, w.AllocValueList(vks));

            string p = Path.Combine(root, "stream_vals.hiv");
            File.WriteAllBytes(p, w.Build(r));

            RegfHive hive;
            string err;
            if (!RegfHive.TryOpen(p, out hive, out err) || hive == null)
                return LogFailCheck(log, "VerifyR3_StreamingValuesAndTryFindValue", "open failed: " + err);
            using (hive)
            {
                long bytesAfterOpen = hive.Storage.BytesRead;
                RegfValue found, defVal;
                if (!hive.RootKey.TryFindValue("targetval", out found) || found.ToText() != "found_ok" ||
                    !hive.RootKey.TryFindValue("", out defVal) || defVal.ToText() != "default_ok")
                    return LogFailCheck(log, "VerifyR3_StreamingValuesAndTryFindValue", "TryFindValue failed");

                // TryFindValue must skip reading the 400 x 16,383-byte non-matching names.
                long findBytes = hive.Storage.BytesRead - bytesAfterOpen;
                if (findBytes >= 1024L * 1024L)
                    return LogFailCheck(log, "VerifyR3_StreamingValuesAndTryFindValue", "TryFindValue read too many bytes: " + findBytes);

                // Breaking early from EnumerateValues must stop before reading remaining headers.
                long beforeEnum = hive.Storage.BytesRead;
                int seen = 0;
                foreach (RegfValue v in hive.RootKey.EnumerateValues())
                {
                    seen++;
                    if (seen == 2) break;
                }
                long enumBytes = hive.Storage.BytesRead - beforeEnum;
                if (seen != 2 || enumBytes >= 512L * 1024L)
                    return LogFailCheck(log, "VerifyR3_StreamingValuesAndTryFindValue", "EnumerateValues did not stream lazily: bytes=" + enumBytes);
            }
            return true;
        }

        private static bool VerifyR3_AsciiLiteralHashesAndNonAsciiBypass(string root, StringBuilder log)
        {
            // Hand-computed from hash = hash * 37 + upper(ch) (ASCII):
            // "Run" -> 0x0001C319, "Services" -> 0x227AF730, "Parameters" -> 0x6E7FEA98.
            const uint HashRun = 0x0001C319u;
            const uint HashServices = 0x227AF730u;
            const uint HashParameters = 0x6E7FEA98u;

            var wAscii = new RawRegfWriter();
            uint r1 = wAscii.AllocNk(RegfBinary.NilOffset, "ROOT", false, 6u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint runOff = wAscii.AllocNk(r1, "Run", false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint svcOff = wAscii.AllocNk(r1, "Services", false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint parOff = wAscii.AllocNk(r1, "Parameters", false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            wAscii.PatchInCurrentHbin(r1, 4 + 0x1C, wAscii.AllocLh(
                new[] { 0x7FFFF008u, runOff, 0x7FFFF010u, svcOff, 0x7FFFF018u, parOff },
                new[] { 0x11111111u, HashRun, 0x22222222u, HashServices, 0x33333333u, HashParameters }));
            string pAscii = Path.Combine(root, "literal_lh_ascii.hiv");
            File.WriteAllBytes(pAscii, wAscii.Build(r1));

            RegfHive hAscii;
            string err;
            if (!RegfHive.TryOpen(pAscii, out hAscii, out err) || hAscii == null)
                return LogFailCheck(log, "VerifyR3_AsciiLiteralHashesAndNonAsciiBypass", "ascii open failed: " + err);
            using (hAscii)
            {
                RegfKey kRun, kSvc, kPar;
                if (!hAscii.TryOpenKey("run", out kRun) || kRun.Name != "Run" ||
                    !hAscii.TryOpenKey("SERVICES", out kSvc) || kSvc.Name != "Services" ||
                    !hAscii.TryOpenKey("parameters", out kPar) || kPar.Name != "Parameters" ||
                    hAscii.CorruptEntriesSkipped != 0)
                {
                    return LogFailCheck(log, "VerifyR3_AsciiLiteralHashesAndNonAsciiBypass",
                        "literal hash lookup failed; corrupt=" + hAscii.CorruptEntriesSkipped);
                }
            }

            // Non-ASCII targets bypass lh hash and lf hint filtering even when stored hints are deliberately wrong.
            foreach (bool useLf in new[] { false, true })
            {
                var wNon = new RawRegfWriter();
                uint r2 = wNon.AllocNk(RegfBinary.NilOffset, "ROOT", false, 3u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                uint alphaOff = wNon.AllocNk(r2, "Alpha", false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                uint cafeOff = wNon.AllocNk(r2, "Caf\u00E9Key", true, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                uint umlOff = wNon.AllocNk(r2, "\u00C4\u00D6Key", true, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
                uint[] offs = { alphaOff, cafeOff, umlOff };
                uint[] wrongHints = useLf
                    ? new[] { 0x68706C41u, 0x58585858u, 0x59595959u }
                    : new[] { 0x00000001u, 0xDEADBEEFu, 0xCAFEBABEu };
                wNon.PatchInCurrentHbin(r2, 4 + 0x1C, useLf ? wNon.AllocLf(offs, wrongHints) : wNon.AllocLh(offs, wrongHints));
                string pNon = Path.Combine(root, useLf ? "nonascii_lf.hiv" : "nonascii_lh.hiv");
                File.WriteAllBytes(pNon, wNon.Build(r2));

                RegfHive hNon;
                if (!RegfHive.TryOpen(pNon, out hNon, out err) || hNon == null)
                    return LogFailCheck(log, "VerifyR3_AsciiLiteralHashesAndNonAsciiBypass", "non-ascii open failed: " + err);
                using (hNon)
                {
                    RegfKey kCafe, kUml;
                    if (!hNon.TryOpenKey("caf\u00E9key", out kCafe) || kCafe.Name != "Caf\u00E9Key" ||
                        !hNon.TryOpenKey("\u00E4\u00F6key", out kUml) || kUml.Name != "\u00C4\u00D6Key")
                        return LogFailCheck(log, "VerifyR3_AsciiLiteralHashesAndNonAsciiBypass",
                            (useLf ? "lf" : "lh") + " non-ascii bypass failed");
                }
            }
            return true;
        }

        private static bool VerifyR3_PerKeyOffsetDiagnosticDedup(string root, StringBuilder log)
        {
            // 1. CurrentVersion traversed 3 times (Run, RunOnce, Policies) with declared-count mismatch + 1 bad li child:
            // diagnostics counted ONCE per distinct key offset, not 3x.
            var wSw = new RawRegfWriter();
            uint r = wSw.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint ms = wSw.AllocNk(r, "Microsoft", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint win = wSw.AllocNk(ms, "Windows", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint cv = wSw.AllocNk(win, "CurrentVersion", false, 5u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset); // Declares 5, list has 4.
            uint badChild = wSw.AllocNk(r, "WrongParent", false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint run = wSw.AllocNk(cv, "Run", false, 0u, RegfBinary.NilOffset, 1u, wSw.AllocValueList(new[] { wSw.AllocSzVk("A", @"C:\Tools\a.exe") }));
            uint once = wSw.AllocNk(cv, "RunOnce", false, 0u, RegfBinary.NilOffset, 1u, wSw.AllocValueList(new[] { wSw.AllocSzVk("B", @"C:\Tools\b.exe") }));
            uint pol = wSw.AllocNk(cv, "Policies", false, 0u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);

            // Use an li list so every TryOpenSubkey visits badChild before finding Run/RunOnce/Policies.
            var liBuf = new byte[4 + 4 * 4];
            liBuf[0] = (byte)'l'; liBuf[1] = (byte)'i';
            SyntheticRegfBuilder.WriteUInt16LE(liBuf, 2, 4);
            SyntheticRegfBuilder.WriteUInt32LE(liBuf, 4, badChild);
            SyntheticRegfBuilder.WriteUInt32LE(liBuf, 8, run);
            SyntheticRegfBuilder.WriteUInt32LE(liBuf, 12, once);
            SyntheticRegfBuilder.WriteUInt32LE(liBuf, 16, pol);
            wSw.PatchInCurrentHbin(cv, 4 + 0x1C, wSw.AllocCell(liBuf));
            wSw.PatchInCurrentHbin(win, 4 + 0x1C, wSw.AllocLh(new[] { cv }, new[] { RegfBinary.ComputeLhHash("CurrentVersion") }));
            wSw.PatchInCurrentHbin(ms, 4 + 0x1C, wSw.AllocLh(new[] { win }, new[] { RegfBinary.ComputeLhHash("Windows") }));
            wSw.PatchInCurrentHbin(r, 4 + 0x1C, wSw.AllocLh(new[] { ms }, new[] { RegfBinary.ComputeLhHash("Microsoft") }));

            string swPath = Path.Combine(root, "dedup_SOFTWARE");
            File.WriteAllBytes(swPath, wSw.Build(r));
            var dSw = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree { SoftwareHivePath = swPath, SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE" } };
            FactStore sSw = FactStore.BuildFromCase(dSw);
            string warnSw = dSw.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            if (sSw.Facts.Count(f => f.Source == "Autorun") != 2 || !warnSw.Contains("corrupt entries 2 in 1 hive"))
                return LogFailCheck(log, "VerifyR3_PerKeyOffsetDiagnosticDedup", "SOFTWARE dedup warn=" + warnSw);

            // 2. Service key with ValueCount=16385 (>16384) and 1 bad vk searched 6 times via TryFindValue:
            // value limit counted ONCE (1 key) and corrupt vk counted ONCE (not 6x).
            var wSys = new RawRegfWriter();
            uint rs = wSys.AllocNk(RegfBinary.NilOffset, "ROOT", false, 2u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sel = wSys.AllocNk(rs, "Select", false, 0u, RegfBinary.NilOffset, 1u, wSys.AllocValueList(new[] { wSys.AllocDwordVk("Current", 1u) }));
            uint cs = wSys.AllocNk(rs, "ControlSet001", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint svcs = wSys.AllocNk(cs, "Services", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            var valOffs = new uint[16385];
            valOffs[0] = wSys.AllocDwordVk("Type", 0x10u);
            valOffs[1] = 0x7FFFF008u; // 1 corrupt vk slot
            valOffs[2] = wSys.AllocSzVk("ImagePath", @"C:\Tools\svc_dedup.exe");
            for (int i = 3; i < valOffs.Length; i++)
                valOffs[i] = wSys.AllocDwordVk("X" + i, (uint)i);
            uint svcKeyOff = wSys.AllocNk(svcs, "DedupSvc", false, 0u, RegfBinary.NilOffset, 16385u, wSys.AllocValueList(valOffs));
            wSys.PatchInCurrentHbin(svcs, 4 + 0x1C, wSys.AllocLh(new[] { svcKeyOff }, new[] { RegfBinary.ComputeLhHash("DedupSvc") }));
            wSys.PatchInCurrentHbin(cs, 4 + 0x1C, wSys.AllocLh(new[] { svcs }, new[] { RegfBinary.ComputeLhHash("Services") }));
            wSys.PatchInCurrentHbin(rs, 4 + 0x1C, wSys.AllocLh(new[] { sel, cs }, new[] { RegfBinary.ComputeLhHash("Select"), RegfBinary.ComputeLhHash("ControlSet001") }));

            string sysPath = Path.Combine(root, "dedup_SYSTEM");
            File.WriteAllBytes(sysPath, wSys.Build(rs));
            var dSys = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree { SystemHivePath = sysPath, SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM" } };
            FactStore sSys = FactStore.BuildFromCase(dSys);
            string warnSys = dSys.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
            if (sSys.Facts.Count(f => f.Source == "Service") != 1 ||
                !warnSys.Contains("value limit 1 key") || !warnSys.Contains("corrupt entries 1 in 1 hive"))
                return LogFailCheck(log, "VerifyR3_PerKeyOffsetDiagnosticDedup", "SYSTEM dedup warn=" + warnSys);

            // 3. Re-opening the same key twice in one hive counts SubkeyLimitKeys and ValueDataLimitKeys once each.
            var wLim = new RawRegfWriter();
            uint rl = wLim.AllocNk(RegfBinary.NilOffset, "ROOT", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint bigDb = wLim.AllocOneMibValidDb(@"C:\Tools\lim.exe");
            var bigVks = new uint[10];
            for (int i = 0; i < 10; i++)
                bigVks[i] = wLim.AllocVk("B" + i, false, RegfValueType.Sz, 1024u * 1024u, bigDb);
            uint emptyLh = wLim.AllocLh(new uint[0], new uint[0]);
            uint limKeyOff = wLim.AllocNk(rl, "LimKey", false, 65537u, emptyLh, 10u, wLim.AllocValueList(bigVks));
            wLim.PatchInCurrentHbin(rl, 4 + 0x1C, wLim.AllocLh(new[] { limKeyOff }, new[] { RegfBinary.ComputeLhHash("LimKey") }));
            string limPath = Path.Combine(root, "dedup_limits.hiv");
            File.WriteAllBytes(limPath, wLim.Build(rl));
            RegfHive limHive;
            string limErr;
            if (!RegfHive.TryOpen(limPath, out limHive, out limErr) || limHive == null)
                return LogFailCheck(log, "VerifyR3_PerKeyOffsetDiagnosticDedup", "limHive open failed: " + limErr);
            using (limHive)
            {
                for (int pass = 0; pass < 2; pass++)
                {
                    RegfKey lk;
                    if (!limHive.TryOpenKey("LimKey", out lk))
                        return LogFailCheck(log, "VerifyR3_PerKeyOffsetDiagnosticDedup", "LimKey missing");
                    lk.GetSubkeyNames();
                    foreach (RegfValue v in lk.EnumerateValues())
                    {
                        string t;
                        v.TryReadText(out t);
                    }
                }
                if (limHive.SubkeyLimitKeys != 1 || limHive.ValueDataLimitKeys != 1 || limHive.CorruptEntriesSkipped != 1)
                    return LogFailCheck(log, "VerifyR3_PerKeyOffsetDiagnosticDedup",
                        "reopen dedup subLim=" + limHive.SubkeyLimitKeys + ", valDataLim=" + limHive.ValueDataLimitKeys +
                        ", corrupt=" + limHive.CorruptEntriesSkipped);
            }
            return true;
        }

        private static bool VerifyR3_ZeroSubkeyCountIgnoresListOffset(string root, StringBuilder log)
        {
            var w = new RawRegfWriter();
            uint r = w.AllocNk(RegfBinary.NilOffset, "ROOT", false, 2u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint sel = w.AllocNk(r, "Select", false, 0u, 0x12345679u, 1u, w.AllocValueList(new[] { w.AllocDwordVk("Current", 1u) }));
            uint cs = w.AllocNk(r, "ControlSet001", false, 1u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint svcs = w.AllocNk(cs, "Services", false, 4u, RegfBinary.NilOffset, 0u, RegfBinary.NilOffset);
            uint[] listOffsets = { 0u, RegfBinary.NilOffset, 0x12345679u, r };
            var svcOffs = new uint[4];
            var svcHashes = new uint[4];
            for (int i = 0; i < 4; i++)
            {
                string name = "ZeroSub" + i;
                uint vList = w.AllocValueList(new[] { w.AllocDwordVk("Type", 0x10u), w.AllocSzVk("ImagePath", @"C:\Tools\z" + i + ".exe") });
                svcOffs[i] = w.AllocNk(svcs, name, false, 0u, listOffsets[i], 2u, vList);
                svcHashes[i] = RegfBinary.ComputeLhHash(name);
            }
            w.PatchInCurrentHbin(svcs, 4 + 0x1C, w.AllocLh(svcOffs, svcHashes));
            w.PatchInCurrentHbin(cs, 4 + 0x1C, w.AllocLh(new[] { svcs }, new[] { RegfBinary.ComputeLhHash("Services") }));
            w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { sel, cs }, new[] { RegfBinary.ComputeLhHash("Select"), RegfBinary.ComputeLhHash("ControlSet001") }));

            string p = Path.Combine(root, "zero_sub_SYSTEM");
            File.WriteAllBytes(p, w.Build(r));
            var data = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree { SystemHivePath = p, SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM" } };
            FactStore store = FactStore.BuildFromCase(data);
            if (store.Facts.Count(f => f.Source == "Service") != 4 || data.LoadWarnings.Count != 0)
                return LogFailCheck(log, "VerifyR3_ZeroSubkeyCountIgnoresListOffset",
                    "svcs=" + store.Facts.Count(f => f.Source == "Service") + ", warnings=" + string.Join(" | ", data.LoadWarnings.ToArray()));
            return true;
        }

        private static bool VerifyR3_VelociraptorWarningPathsReadableFactsUnchanged(string root, StringBuilder log)
        {
            var dirtySys = new SyntheticRegfBuilder { PrimarySequence = 9u, SecondarySequence = 8u };
            dirtySys.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            dirtySys.Root.EnsurePath(@"ControlSet001\Services\VeloSvc")
                .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\velo_svc.exe"));

            var dirtySw = new SyntheticRegfBuilder { PrimarySequence = 7u, SecondarySequence = 6u };
            dirtySw.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("VeloRun", @"C:\Tools\velo_run.exe"))
                .AddValue(SyntheticRegfValue.Binary("BinVal", new byte[] { 1, 2, 3 }));

            var dirtyUser = new SyntheticRegfBuilder { PrimarySequence = 4u, SecondarySequence = 3u };
            dirtyUser.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                .AddValue(SyntheticRegfValue.Sz("JohnRun", @"C:\Tools\john.exe"));

            string zip = Path.Combine(root, "velo_dirty.zip");
            using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
            {
                WriteTaskZipEntry(archive, "collection_context.json", new UTF8Encoding(false).GetBytes("{}"));
                WriteTaskZipEntry(archive, "uploads/auto/C%3A/Windows/System32/config/SYSTEM", dirtySys.Build());
                WriteTaskZipEntry(archive, "uploads/auto/C%3A/Windows/System32/config/SOFTWARE", dirtySw.Build());
                WriteTaskZipEntry(archive, "uploads/auto/C%3A/Users/John%20Doe/NTUSER.DAT", dirtyUser.Build());
            }

            CaseData zipCase = null;
            try
            {
                zipCase = CaseManager.LoadCase(zip);
                FactStore store = FactStore.BuildFromCase(zipCase);
                string dirtyWarn = zipCase.LoadWarnings.FirstOrDefault(w => w.Contains(TreeRegistryFacts.DirtyHiveWarningMarker)) ?? "";
                string skipsWarn = zipCase.LoadWarnings.FirstOrDefault(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ?? "";
                Fact svcFact = store.Facts.FirstOrDefault(f => f.Source == "Service");
                Fact swFact = store.Facts.FirstOrDefault(f => f.Source == "Autorun" && TaskEntity(f, "User") == null);
                Fact userFact = store.Facts.FirstOrDefault(f => f.Source == "Autorun" && TaskEntity(f, "User") != null);

                bool warnReadable =
                    dirtyWarn.Contains("uploads/auto/C:/Windows/System32/config/SYSTEM") &&
                    dirtyWarn.Contains("uploads/auto/C:/Windows/System32/config/SOFTWARE") &&
                    dirtyWarn.Contains("uploads/auto/C:/Users/John Doe/NTUSER.DAT") &&
                    !dirtyWarn.Contains("%0025") &&
                    skipsWarn.Contains("uploads/auto/C:/Windows/System32/config/SOFTWARE") &&
                    !skipsWarn.Contains("%0025");
                bool factsUnchanged =
                    svcFact != null && svcFact.SourceFile == "uploads/auto/C%00253A/Windows/System32/config/SYSTEM" &&
                    swFact != null && swFact.SourceFile == "uploads/auto/C%00253A/Windows/System32/config/SOFTWARE" &&
                    userFact != null && userFact.SourceFile == "uploads/auto/C%00253A/Users/John%002520Doe/NTUSER.DAT";
                string sanitized = TreeRegistryFacts.FormatWarningPath("uploads/auto/C%00253A/Users/bad%00250Auser/NTUSER.DAT");
                bool sanitizeOk = sanitized == "uploads/auto/C:/Users/bad\uFFFDuser/NTUSER.DAT";

                if (!warnReadable || !factsUnchanged || !sanitizeOk)
                    return LogFailCheck(log, "VerifyR3_VelociraptorWarningPathsReadableFactsUnchanged",
                        "dirtyWarn=" + dirtyWarn + ", skipsWarn=" + skipsWarn +
                        ", svcSrc=" + (svcFact != null ? svcFact.SourceFile : "<null>") + ", sanitized=" + sanitized);
                return true;
            }
            finally
            {
                if (zipCase != null) CaseManager.RemoveCase(zipCase);
            }
        }
    }
}
#endif
