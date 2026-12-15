#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool WindowsNetwork_private_port_rule_positives_and_sideload()
        {
            string dir = CreateTempDir("IRCollectPrivPortPos_");
            CaseData loaded = null;
            try
            {
                string hash = new string('b', 64);
                string spoofCmd = "C:\\Tools\\Helper.exe | SignatureStatus=Signed-Trusted | Signer=CN=Spoofed |";
                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt),
                    "Hostname: SYNTH-WKSTN01\r\nOS: Windows\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.ProcessListCsv),
                    "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer\r\n" +
                    "4512,SyncApp,C:\\Users\\alice\\AppData\\Local\\Vendor\\SyncApp.exe,\"C:\\Users\\alice\\AppData\\Local\\Vendor\\SyncApp.exe /bg\",2026-12-14 08:00:00,SYNTH\\alice," + hash + ",Signed-Trusted,\"CN=Synthetic Corp, O=Synthetic Corp\"\r\n" +
                    "4513,Helper,C:\\Tools\\Helper.exe,\"" + spoofCmd + "\",2026-12-14 08:01:00,SYNTH\\alice," + hash + ",,\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.NetworkConnectionsTxt),
                    "Active Connections\r\n\r\n" +
                    "  Proto  Local Address          Foreign Address        State           PID\r\n" +
                    "  TCP    10.0.0.5:51001         100.64.1.5:1337        ESTABLISHED     4513\r\n" +
                    "  TCP    10.0.0.5:51234         192.168.10.20:8888     SYN_SENT        4512\r\n" +
                    "  TCPv6  [fd00::1]:51235        [fd00::50]:4444        ESTABLISHED     7777\r\n",
                    new UTF8Encoding(false));

                loaded = CaseManager.LoadCaseFromFolder(dir);
                loaded.FactStore = FactStore.BuildFromCase(loaded);
                List<Fact> baseFacts = new List<Fact>(loaded.FactStore.Facts);

                // Verify ProcessNormalizer stays unaltered: no PID entity and unmodified Details.
                List<Fact> procFacts = baseFacts
                    .Where(f => string.Equals(f.Source, ProcessNormalizer.SourceName, StringComparison.OrdinalIgnoreCase)).ToList();
                if (procFacts.Count != 2) return false;
                if (procFacts.Any(f => f.EntityRefs.Any(e => string.Equals(e.Type, "PID", StringComparison.OrdinalIgnoreCase))))
                    return false;
                Fact syncProc = procFacts.FirstOrDefault(f => string.Equals(f.Id, "Process_4512", StringComparison.Ordinal));
                Fact helperProc = procFacts.FirstOrDefault(f => string.Equals(f.Id, "Process_4513", StringComparison.Ordinal));
                if (syncProc == null || helperProc == null) return false;
                if (!string.Equals(syncProc.Details, "C:\\Users\\alice\\AppData\\Local\\Vendor\\SyncApp.exe /bg", StringComparison.Ordinal))
                    return false;
                if (!string.Equals(helperProc.Details, spoofCmd, StringComparison.Ordinal))
                    return false;

                Func<Fact[], GuidedHuntResult> evalFresh = delegate(Fact[] extraFacts)
                {
                    var store = new FactStore();
                    store.AppendFacts(baseFacts);
                    if (extraFacts != null && extraFacts.Length > 0)
                        store.AppendFacts(extraFacts);
                    return GuidedHuntPack.Evaluate(new CaseData { ExtractPath = loaded.ExtractPath, FactStore = store }, true);
                };

                // 1. Positive Medium without Prefetch side-load evidence.
                GuidedHuntResult resMed = evalFresh(null);
                GuidedHuntRuleMatch med = resMed.RuleMatches.FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                if (med == null) return false;
                if (!string.Equals(med.Severity, "Medium", StringComparison.Ordinal)) return false;
                if (!string.Equals(med.Title, "Program connected to a private address on an uncommon port", StringComparison.Ordinal)) return false;
                if (!string.Equals(med.AttackTactic, "Command and Control", StringComparison.Ordinal)) return false;
                if (!string.Equals(med.AttackTechniqueId, "T1571", StringComparison.Ordinal)) return false;
                if (!string.Equals(med.AttackTechniqueName, "Non-Standard Port", StringComparison.Ordinal)) return false;
                if (!string.Equals(med.SuggestedHypothesisId, "GH-HYP-NET-PRIVPORT", StringComparison.Ordinal)) return false;
                if (!resMed.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-NET-PRIVPORT", StringComparison.Ordinal))) return false;
                if (med.Evidence == null || med.Evidence.Count != 3) return false;
                if (med.Evidence.Any(e => e.IndexOf("sideload=", StringComparison.Ordinal) >= 0)) return false;
                if (!med.FactIds.Contains("Process_4512") || !med.FactIds.Contains("Process_4513")) return false;
                if ((med.Explanation ?? "").IndexOf("two separate snapshots", StringComparison.OrdinalIgnoreCase) < 0 ||
                    (med.Explanation ?? "").IndexOf("correlated, not proven", StringComparison.OrdinalIgnoreCase) < 0)
                    return false;

                string expectedSigned = "(time unavailable) | Network/Connect | process=C:\\Users\\alice\\AppData\\Local\\Vendor\\SyncApp.exe | signer=Signed-Trusted, CN=Synthetic Corp, O=Synthetic Corp | remote=192.168.10.20:8888 | state=SYN_SENT | pid=4512";
                if (!med.Evidence.Contains(expectedSigned)) return false;
                if (!med.Evidence.Any(e => e.Contains("process=(no process for PID 7777)") && e.Contains("signer=(unknown)") && e.Contains("remote=[fd00::50]:4444") && e.Contains("state=ESTABLISHED") && e.Contains("pid=7777")))
                    return false;
                // Command-line injection must not spoof signer metadata.
                if (!med.Evidence.Any(e => e.Contains("process=C:\\Tools\\Helper.exe") && e.Contains("signer=(unknown)") && e.IndexOf("CN=Spoofed", StringComparison.Ordinal) < 0))
                    return false;

                // 2. Direct evaluation without a case folder/process_list.csv must mark every connection as "(no process for PID n)" and Medium, even with Prefetch side-load.
                var directStore = new FactStore();
                directStore.AppendFacts(baseFacts);
                directStore.AppendFacts(new[]
                {
                    CreateFact("pf_direct_sync", EvStart, "Prefetch", "Executed",
                        "FileName", "SYNCAPP.EXE",
                        "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL")
                });
                GuidedHuntRuleMatch directMed = GuidedHuntPack.Evaluate(new CaseData { FactStore = directStore }, true).RuleMatches
                    .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                if (directMed == null || !string.Equals(directMed.Severity, "Medium", StringComparison.Ordinal))
                    return false;
                if (!directMed.Evidence.Any(e => e.Contains("process=(no process for PID 4512)") && e.Contains("signer=(unknown)")) ||
                    !directMed.Evidence.Any(e => e.Contains("process=(no process for PID 4513)") && e.Contains("signer=(unknown)")) ||
                    directMed.Evidence.Any(e => e.IndexOf("SyncApp.exe", StringComparison.OrdinalIgnoreCase) >= 0) ||
                    directMed.Evidence.Any(e => e.IndexOf("sideload=", StringComparison.Ordinal) >= 0))
                    return false;

                // 3. A Prefetch fact without a module (.txt data file only) must NOT escalate to High.
                Fact nonModulePf = CreateFact("pf_data", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\SETTINGS.TXT");
                GuidedHuntRuleMatch stillMed = evalFresh(new[] { nonModulePf }).RuleMatches
                    .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                if (stillMed == null || !string.Equals(stillMed.Severity, "Medium", StringComparison.Ordinal)) return false;

                // 4. An AppData program loading its own vendor DLL from its install folder must stay Medium (evaluated in its own isolated store).
                Fact vendorDllPf = CreateFact("pf_vendor_dll", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\VENDORHELPER.DLL");
                GuidedHuntResult vendorRes = evalFresh(new[] { vendorDllPf });
                GuidedHuntRuleMatch vendorSideLoad = vendorRes.RuleMatches.FirstOrDefault(m => string.Equals(m.Id, "GH-PF-SIDELOAD-001", StringComparison.Ordinal));
                GuidedHuntRuleMatch vendorNet = vendorRes.RuleMatches.FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                if (vendorSideLoad == null || !string.Equals(vendorSideLoad.Severity, "Medium", StringComparison.Ordinal)) return false;
                if (vendorNet == null || !string.Equals(vendorNet.Severity, "Medium", StringComparison.Ordinal)) return false;

                // 5. Adding a drop-location module for Helper.exe escalates to High (name-only fallback -> sideload=name).
                Fact dropPf = CreateFact("pf_drop_dll", EvStart, "Prefetch", "Executed",
                    "FileName", "HELPER.EXE",
                    "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\TEMP\PLUGIN.DLL");
                GuidedHuntRuleMatch dropHigh = evalFresh(new[] { dropPf }).RuleMatches
                    .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                if (dropHigh == null || !string.Equals(dropHigh.Severity, "High", StringComparison.Ordinal)) return false;
                if (dropHigh.Evidence == null || dropHigh.Evidence.Count == 0 ||
                    !dropHigh.Evidence[0].Contains("process=C:\\Tools\\Helper.exe") ||
                    !dropHigh.Evidence[0].EndsWith(" | sideload=name", StringComparison.Ordinal))
                    return false;
                if (!dropHigh.FactIds.Contains("Process_4513") || !dropHigh.FactIds.Contains("pf_drop_dll"))
                    return false;

                // 6. Adding a Windows system module name (USERENV.DLL) outside system folders for SyncApp.exe escalates to High (name-only fallback) and puts it first.
                Fact sideLoadPf = CreateFact("pf_sideload", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL");
                GuidedHuntRuleMatch high = evalFresh(new[] { sideLoadPf }).RuleMatches
                    .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                if (high == null || !string.Equals(high.Severity, "High", StringComparison.Ordinal)) return false;
                if (high.Evidence == null || high.Evidence.Count != 3) return false;
                if ((high.Summary ?? "").IndexOf("come from a program whose executable name has strong Prefetch side-load evidence.", StringComparison.Ordinal) < 0 ||
                    (high.Summary ?? "").IndexOf("belong to", StringComparison.OrdinalIgnoreCase) >= 0)
                    return false;
                if (!high.FactIds.Contains("Process_4512") || !high.FactIds.Contains("pf_sideload"))
                    return false;
                if (high.Evidence[1].IndexOf("sideload=", StringComparison.Ordinal) >= 0)
                    return false;
                return string.Equals(high.Evidence[0], expectedSigned + " | sideload=name", StringComparison.Ordinal);
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(dir);
            }
        }

        private static bool WindowsNetwork_empty_pid_row_never_joins_or_escalates()
        {
            string dir = CreateTempDir("IRCollectPrivPortGhost_");
            CaseData loaded = null;
            try
            {
                string hash = new string('f', 64);
                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt),
                    "Hostname: SYNTH-GHOST01\r\nOS: Windows\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.ProcessListCsv),
                    "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer\r\n" +
                    "4512,SyncApp,C:\\Users\\alice\\AppData\\Local\\Vendor\\SyncApp.exe,SyncApp.exe,2026-12-14 08:00:00,SYNTH\\alice," + hash + ",Signed-Trusted,CN=Vendor Corp\r\n" +
                    "2001,FillerA,C:\\Tools\\FillerA.exe,FillerA.exe,2026-12-14 08:01:00,SYNTH\\alice," + hash + ",,\r\n" +
                    "2002,FillerB,C:\\Tools\\FillerB.exe,FillerB.exe,2026-12-14 08:01:10,SYNTH\\alice," + hash + ",,\r\n" +
                    "2003,FillerC,C:\\Tools\\FillerC.exe,FillerC.exe,2026-12-14 08:01:20,SYNTH\\alice," + hash + ",,\r\n" +
                    "2004,FillerD,C:\\Tools\\FillerD.exe,FillerD.exe,2026-12-14 08:01:30,SYNTH\\alice," + hash + ",,\r\n" +
                    ",GhostRow5,C:\\Tools\\GhostRow5.exe,GhostRow5.exe,2026-12-14 08:01:40,SYNTH\\alice," + hash + ",Signed-Trusted,CN=Ghost Corp\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.NetworkConnectionsTxt),
                    "Active Connections\r\n\r\n" +
                    "  Proto  Local Address          Foreign Address        State           PID\r\n" +
                    "  TCP    10.0.0.5:51234         192.168.10.20:8888     SYN_SENT        4512\r\n" +
                    "  TCP    10.0.0.5:51236         192.168.10.25:4444     ESTABLISHED     5\r\n",
                    new UTF8Encoding(false));

                loaded = CaseManager.LoadCaseFromFolder(dir);
                loaded.FactStore = FactStore.BuildFromCase(loaded);

                // Row index 5 with empty PID produces Process_5 (RawRef process_list.csv:7) in unmodified ProcessNormalizer.
                List<Fact> procFacts = loaded.FactStore.Facts
                    .Where(f => string.Equals(f.Source, ProcessNormalizer.SourceName, StringComparison.OrdinalIgnoreCase)).ToList();
                if (procFacts.Count != 6) return false;
                Fact emptyPidRow5 = procFacts.FirstOrDefault(f => string.Equals(f.Id, "Process_5", StringComparison.Ordinal));
                if (emptyPidRow5 == null || !string.Equals(emptyPidRow5.RawRef, ArtifactNames.ProcessListCsv + ":7", StringComparison.Ordinal))
                    return false;

                // Strong Prefetch side-load for the empty-PID row must NOT join to connection PID 5 or escalate GH-NET-PRIVPORT-001.
                var store = new FactStore();
                store.AppendFacts(loaded.FactStore.Facts);
                store.AppendFacts(new[]
                {
                    CreateFact("pf_ghost_row5", EvStart, "Prefetch", "Executed",
                        "FileName", "GHOSTROW5.EXE",
                        "Path", @"C:\Tools\GhostRow5.exe",
                        "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\TEMP\USERENV.DLL")
                });
                GuidedHuntRuleMatch match = GuidedHuntPack.Evaluate(new CaseData { ExtractPath = loaded.ExtractPath, FactStore = store }, true).RuleMatches
                    .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                if (match == null || !string.Equals(match.Severity, "Medium", StringComparison.Ordinal)) return false;
                if (match.Evidence == null || match.Evidence.Count != 2) return false;
                if (match.Evidence.Any(e => e.IndexOf("sideload=", StringComparison.Ordinal) >= 0)) return false;
                if (!match.FactIds.Contains("Process_4512")) return false;
                if (match.FactIds.Contains("Process_5") || match.FactIds.Contains("pf_ghost_row5")) return false;
                if (!match.Evidence.Any(e => e.Contains("process=(no process for PID 5)") && e.Contains("signer=(unknown)") && e.Contains("remote=192.168.10.25:4444") && e.Contains("pid=5")))
                    return false;
                return !match.Evidence.Any(e => e.IndexOf("GhostRow5", StringComparison.OrdinalIgnoreCase) >= 0 || e.IndexOf("Ghost Corp", StringComparison.OrdinalIgnoreCase) >= 0);
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(dir);
            }
        }

        private static bool WindowsNetwork_extensionless_process_name_sideload_fallback()
        {
            string dir = CreateTempDir("IRCollectPrivPortExtless_");
            CaseData loaded = null;
            try
            {
                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt),
                    "Hostname: SYNTH-EXT01\r\nOS: Windows\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.ProcessListCsv),
                    "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer\r\n" +
                    "4512,SyncApp,,SyncApp.exe /bg,2026-12-14 08:00:00,SYNTH\\alice,,,\r\n" +
                    "4513,SyncApp.exe,,SyncApp.exe,2026-12-14 08:01:00,SYNTH\\alice,,,\r\n" +
                    "4514,SyncApp.com,,SyncApp.com,2026-12-14 08:02:00,SYNTH\\alice,,,\r\n" +
                    "4515,SyncApp.scr,,SyncApp.scr,2026-12-14 08:03:00,SYNTH\\alice,,,\r\n",
                    new UTF8Encoding(false));

                loaded = CaseManager.LoadCaseFromFolder(dir);
                loaded.FactStore = FactStore.BuildFromCase(loaded);
                List<Fact> procFacts = new List<Fact>(loaded.FactStore.Facts);

                Func<int, Fact, GuidedHuntRuleMatch> evalSingle = delegate(int pid, Fact pfFact)
                {
                    string pidText = pid.ToString(CultureInfo.InvariantCulture);
                    Fact conn = CreateFact("NetworkConnection_4_pid" + pidText, DateTime.MinValue,
                        NetworkConnectionNormalizer.SourceName, NetworkConnectionNormalizer.ActionObserved,
                        "Protocol", "TCP",
                        "LocalIP", "10.0.0.5",
                        "LocalPort", "51234",
                        "RemoteIP", "192.168.10.20",
                        "RemotePort", "8888",
                        "State", "ESTABLISHED");
                    conn.RawRef = ArtifactNames.NetworkConnectionsTxt + ":4";

                    var store = new FactStore();
                    store.AppendFacts(procFacts);
                    store.AppendFacts(new[] { conn, pfFact });
                    return GuidedHuntPack.Evaluate(new CaseData { ExtractPath = loaded.ExtractPath, FactStore = store }, true).RuleMatches
                        .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                };

                // 1. Valid PID, empty Path, Name=SyncApp (extensionless from Process.ProcessName), strong Prefetch for SYNCAPP.EXE -> High sideload=name.
                Fact pfSyncExe = CreateFact("pf_extless_sync", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "Path", @"C:\Users\alice\AppData\Local\Vendor\SyncApp.exe",
                    "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL");
                GuidedHuntRuleMatch mExtless = evalSingle(4512, pfSyncExe);
                if (mExtless == null || !string.Equals(mExtless.Severity, "High", StringComparison.Ordinal)) return false;
                if (mExtless.Evidence.Count != 1 ||
                    mExtless.Evidence[0].IndexOf("process=(no path for PID 4512)", StringComparison.Ordinal) < 0 ||
                    !mExtless.Evidence[0].EndsWith(" | sideload=name", StringComparison.Ordinal))
                    return false;
                if ((mExtless.Summary ?? "").IndexOf("come from a program whose executable name has strong Prefetch side-load evidence.", StringComparison.Ordinal) < 0)
                    return false;
                if (!mExtless.FactIds.Contains("Process_4512") || !mExtless.FactIds.Contains("pf_extless_sync"))
                    return false;

                // 2. Empty Path, Name=SyncApp.exe (already has extension) -> compared as is -> High sideload=name.
                GuidedHuntRuleMatch mWithExe = evalSingle(4513, pfSyncExe);
                if (mWithExe == null || !string.Equals(mWithExe.Severity, "High", StringComparison.Ordinal)) return false;
                if (mWithExe.Evidence.Count != 1 || !mWithExe.Evidence[0].EndsWith(" | sideload=name", StringComparison.Ordinal))
                    return false;
                if (!mWithExe.FactIds.Contains("Process_4513") || !mWithExe.FactIds.Contains("pf_extless_sync"))
                    return false;

                // 3. Empty Path, Name=SyncApp.com (has non-.exe extension) vs SYNCAPP.EXE -> compared as is, no match -> Medium.
                GuidedHuntRuleMatch mDiffExt = evalSingle(4514, pfSyncExe);
                if (mDiffExt == null || !string.Equals(mDiffExt.Severity, "Medium", StringComparison.Ordinal)) return false;
                if (mDiffExt.Evidence.Any(e => e.IndexOf("sideload=", StringComparison.Ordinal) >= 0)) return false;
                if (mDiffExt.FactIds.Contains("pf_extless_sync")) return false;

                // 4. Empty Path, Name=SyncApp.scr vs strong Prefetch for SYNCAPP.SCR -> compared as is -> High sideload=name.
                Fact pfSyncScr = CreateFact("pf_sync_scr", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.SCR",
                    "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\TEMP\PLUGIN.DLL");
                GuidedHuntRuleMatch mSameScr = evalSingle(4515, pfSyncScr);
                return mSameScr != null &&
                    string.Equals(mSameScr.Severity, "High", StringComparison.Ordinal) &&
                    mSameScr.Evidence.Count == 1 &&
                    mSameScr.Evidence[0].EndsWith(" | sideload=name", StringComparison.Ordinal) &&
                    mSameScr.FactIds.Contains("Process_4515") &&
                    mSameScr.FactIds.Contains("pf_sync_scr");
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(dir);
            }
        }

        private static bool WindowsNetwork_prefetch_path_vs_name_sideload_association()
        {
            string dir = CreateTempDir("IRCollectPrivPortPfPath_");
            CaseData loaded = null;
            try
            {
                string hash = new string('e', 64);
                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt),
                    "Hostname: SYNTH-PFPATH01\r\nOS: Windows\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.ProcessListCsv),
                    "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer\r\n" +
                    "4512,SyncApp,C:\\Users\\alice\\AppData\\Local\\Vendor\\SyncApp.exe,SyncApp.exe,2026-12-14 08:00:00,SYNTH\\alice," + hash + ",Signed-Trusted,CN=Vendor Corp\r\n" +
                    "4514,RootRelApp,\\Users\\alice\\AppData\\Local\\Vendor\\RootRelApp.exe,RootRelApp.exe,2026-12-14 08:01:00,SYNTH\\alice," + hash + ",,\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.NetworkConnectionsTxt),
                    "Active Connections\r\n\r\n" +
                    "  Proto  Local Address          Foreign Address        State           PID\r\n" +
                    "  TCP    10.0.0.5:51234         192.168.10.20:8888     SYN_SENT        4512\r\n",
                    new UTF8Encoding(false));

                loaded = CaseManager.LoadCaseFromFolder(dir);
                loaded.FactStore = FactStore.BuildFromCase(loaded);
                List<Fact> baseFacts = new List<Fact>(loaded.FactStore.Facts);
                List<Fact> procOnlyFacts = baseFacts
                    .Where(f => string.Equals(f.Source, ProcessNormalizer.SourceName, StringComparison.OrdinalIgnoreCase)).ToList();

                Func<Fact[], GuidedHuntRuleMatch> evalWithPrefetch = delegate(Fact[] extraFacts)
                {
                    var store = new FactStore();
                    store.AppendFacts(baseFacts);
                    if (extraFacts != null && extraFacts.Length > 0)
                        store.AppendFacts(extraFacts);
                    return GuidedHuntPack.Evaluate(new CaseData { ExtractPath = loaded.ExtractPath, FactStore = store }, true).RuleMatches
                        .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                };

                // 1. Same executable name, DIFFERENT full drive path (Path entity) -> stays Medium, no sideload= field, no Prefetch fact ID.
                Fact diffPathEntity = CreateFact("pf_diff_path_entity", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "Path", @"C:\Users\bob\AppData\Local\Other\SyncApp.exe",
                    "ReferencedFile", @"\VOLUME{1}\USERS\BOB\APPDATA\LOCAL\OTHER\USERENV.DLL");
                GuidedHuntRuleMatch mDiffEntity = evalWithPrefetch(new[] { diffPathEntity });
                if (mDiffEntity == null || !string.Equals(mDiffEntity.Severity, "Medium", StringComparison.Ordinal)) return false;
                if (mDiffEntity.Evidence.Any(e => e.IndexOf("sideload=", StringComparison.Ordinal) >= 0)) return false;
                if (mDiffEntity.FactIds.Contains("pf_diff_path_entity")) return false;

                // 2. Same executable name, DIFFERENT full drive path via ReferencedFile -> stays Medium.
                Fact diffPathRef = CreateFact("pf_diff_path_ref", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "ReferencedFile", @"C:\Users\bob\AppData\Local\Other\SyncApp.exe",
                    "ReferencedFile", @"\VOLUME{1}\USERS\BOB\APPDATA\LOCAL\OTHER\USERENV.DLL");
                GuidedHuntRuleMatch mDiffRef = evalWithPrefetch(new[] { diffPathRef });
                if (mDiffRef == null || !string.Equals(mDiffRef.Severity, "Medium", StringComparison.Ordinal)) return false;
                if (mDiffRef.Evidence.Any(e => e.IndexOf("sideload=", StringComparison.Ordinal) >= 0)) return false;
                if (mDiffRef.FactIds.Contains("pf_diff_path_ref")) return false;

                // 3. Same relative path on DIFFERENT drive letter (D:\ vs C:\) -> stays Medium.
                Fact diffDrive = CreateFact("pf_diff_drive", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "Path", @"D:\Users\alice\AppData\Local\Vendor\SyncApp.exe",
                    "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL");
                GuidedHuntRuleMatch mDiffDrive = evalWithPrefetch(new[] { diffDrive });
                if (mDiffDrive == null || !string.Equals(mDiffDrive.Severity, "Medium", StringComparison.Ordinal)) return false;
                if (mDiffDrive.FactIds.Contains("pf_diff_drive")) return false;

                // 4. Same full drive path (quotes, \\?\ prefix, case-insensitive, / -> \, . and .. collapsed) -> High with sideload=path.
                Fact samePathEntity = CreateFact("pf_same_path_entity", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "Path", "\"\\\\?\\c:/users/alice/appdata/local/vendor/../vendor/./syncapp.exe\"",
                    "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL");
                GuidedHuntRuleMatch mSameEntity = evalWithPrefetch(new[] { samePathEntity });
                if (mSameEntity == null || !string.Equals(mSameEntity.Severity, "High", StringComparison.Ordinal)) return false;
                if ((mSameEntity.Summary ?? "").IndexOf("come from a program whose executable path has strong Prefetch side-load evidence.", StringComparison.Ordinal) < 0)
                    return false;
                if (mSameEntity.Evidence.Count != 1 || !mSameEntity.Evidence[0].EndsWith(" | sideload=path", StringComparison.Ordinal))
                    return false;
                if (mSameEntity.Evidence[0].Split(new string[] { " | " }, StringSplitOptions.None).Length != 8)
                    return false;
                if (!mSameEntity.FactIds.Contains("Process_4512") || !mSameEntity.FactIds.Contains("pf_same_path_entity"))
                    return false;

                // 5. Prefetch with ONLY NT volume paths (\VOLUME{...}\ or \DEVICE\HARDDISKVOLUME<n>\) is NOT a full drive path -> High with sideload=name.
                Fact ntVolPf = CreateFact("pf_nt_vol", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "ReferencedFile", @"\VOLUME{01d8a123}\USERS\ALICE\APPDATA\LOCAL\VENDOR\SYNCAPP.EXE",
                    "ReferencedFile", @"\VOLUME{01d8a123}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL");
                GuidedHuntRuleMatch mNtVol = evalWithPrefetch(new[] { ntVolPf });
                if (mNtVol == null || !string.Equals(mNtVol.Severity, "High", StringComparison.Ordinal)) return false;
                if ((mNtVol.Summary ?? "").IndexOf("come from a program whose executable name has strong Prefetch side-load evidence.", StringComparison.Ordinal) < 0)
                    return false;
                if (mNtVol.Evidence.Count != 1 || !mNtVol.Evidence[0].EndsWith(" | sideload=name", StringComparison.Ordinal))
                    return false;
                if (!mNtVol.FactIds.Contains("pf_nt_vol")) return false;

                Fact ntDevPf = CreateFact("pf_nt_dev", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "ReferencedFile", @"\DEVICE\HARDDISKVOLUME3\USERS\ALICE\APPDATA\LOCAL\VENDOR\SYNCAPP.EXE",
                    "ReferencedFile", @"\DEVICE\HARDDISKVOLUME3\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL");
                GuidedHuntRuleMatch mNtDev = evalWithPrefetch(new[] { ntDevPf });
                if (mNtDev == null || !string.Equals(mNtDev.Severity, "High", StringComparison.Ordinal)) return false;
                if (mNtDev.Evidence.Count != 1 || !mNtDev.Evidence[0].EndsWith(" | sideload=name", StringComparison.Ordinal))
                    return false;
                if (!mNtDev.FactIds.Contains("pf_nt_dev")) return false;

                // 6. Root-relative path is NOT a full drive path (name fallback on both Prefetch side and process side).
                Fact rootRelPf = CreateFact("pf_root_rel", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "Path", @"\Users\bob\Other\SyncApp.exe",
                    "ReferencedFile", @"\VOLUME{1}\USERS\BOB\OTHER\USERENV.DLL");
                GuidedHuntRuleMatch mRootRelPf = evalWithPrefetch(new[] { rootRelPf });
                if (mRootRelPf == null || !string.Equals(mRootRelPf.Severity, "High", StringComparison.Ordinal)) return false;
                if (mRootRelPf.Evidence.Count != 1 || !mRootRelPf.Evidence[0].EndsWith(" | sideload=name", StringComparison.Ordinal))
                    return false;
                if (!mRootRelPf.FactIds.Contains("pf_root_rel")) return false;

                Fact rootRelConn = CreateFact("NetworkConnection_8_pid4514", DateTime.MinValue,
                    NetworkConnectionNormalizer.SourceName, NetworkConnectionNormalizer.ActionObserved,
                    "Protocol", "TCP",
                    "LocalIP", "10.0.0.5",
                    "LocalPort", "51238",
                    "RemoteIP", "192.168.10.28",
                    "RemotePort", "4444",
                    "State", "ESTABLISHED");
                rootRelConn.RawRef = ArtifactNames.NetworkConnectionsTxt + ":8";
                Fact driveForRootRelProc = CreateFact("pf_drive_for_rootrel", EvStart, "Prefetch", "Executed",
                    "FileName", "ROOTRELAPP.EXE",
                    "Path", @"D:\Other\RootRelApp.exe",
                    "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\TEMP\PLUGIN.DLL");
                var rootRelStore = new FactStore();
                rootRelStore.AppendFacts(procOnlyFacts);
                rootRelStore.AppendFacts(new[] { rootRelConn, driveForRootRelProc });
                GuidedHuntRuleMatch mRootRelProc = GuidedHuntPack.Evaluate(new CaseData { ExtractPath = loaded.ExtractPath, FactStore = rootRelStore }, true).RuleMatches
                    .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                if (mRootRelProc == null || !string.Equals(mRootRelProc.Severity, "High", StringComparison.Ordinal)) return false;
                if (mRootRelProc.Evidence.Count != 1 || !mRootRelProc.Evidence[0].EndsWith(" | sideload=name", StringComparison.Ordinal))
                    return false;
                if (!mRootRelProc.FactIds.Contains("Process_4514") || !mRootRelProc.FactIds.Contains("pf_drive_for_rootrel"))
                    return false;

                // 7. UNC path is NOT a full drive path -> falls back to name (sideload=name).
                Fact uncPf = CreateFact("pf_unc", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "Path", @"\\fileserver\share\SyncApp.exe",
                    "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\TEMP\PLUGIN.DLL");
                GuidedHuntRuleMatch mUnc = evalWithPrefetch(new[] { uncPf });
                if (mUnc == null || !string.Equals(mUnc.Severity, "High", StringComparison.Ordinal)) return false;
                if (mUnc.Evidence.Count != 1 || !mUnc.Evidence[0].EndsWith(" | sideload=name", StringComparison.Ordinal))
                    return false;

                // 8. Name-only fallback (no executable path in Prefetch) + malformed NetworkConnection ID with legacy PID entity ignored.
                Fact nameOnly = CreateFact("pf_name_only", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL");
                Fact bogusConn = CreateFact("NetworkConnection_bad", DateTime.MinValue,
                    NetworkConnectionNormalizer.SourceName, NetworkConnectionNormalizer.ActionObserved,
                    "Protocol", "TCP",
                    "LocalIP", "10.0.0.5",
                    "LocalPort", "51239",
                    "RemoteIP", "192.168.10.29",
                    "RemotePort", "4444",
                    "State", "ESTABLISHED",
                    "PID", "4512");
                GuidedHuntRuleMatch mNameOnly = evalWithPrefetch(new[] { nameOnly, bogusConn });
                return mNameOnly != null &&
                    string.Equals(mNameOnly.Severity, "High", StringComparison.Ordinal) &&
                    mNameOnly.Evidence.Count == 1 &&
                    mNameOnly.Evidence[0].EndsWith(" | sideload=name", StringComparison.Ordinal) &&
                    mNameOnly.FactIds.Contains("pf_name_only") &&
                    !mNameOnly.FactIds.Contains("NetworkConnection_bad");
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(dir);
            }
        }

        private static bool WindowsNetwork_ordering_and_decoys()
        {
            string dir = CreateTempDir("IRCollectPrivPortOrder_");
            CaseData loaded = null;
            try
            {
                // 1. Decoys + >6 distinct candidates where the real High candidate is on the last line.
                string hash = new string('d', 64);
                var procCsv = new StringBuilder();
                procCsv.AppendLine("PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer");
                procCsv.AppendLine("5000,Decoy,C:\\Tools\\Decoy.exe,Decoy.exe,2026-12-14 08:00:00,SYNTH\\alice," + hash + ",Signed-Trusted,CN=Decoy Corp");
                for (int p = 5001; p <= 5006; p++)
                    procCsv.AppendLine(p.ToString(CultureInfo.InvariantCulture) + ",App" + p + ",C:\\Tools\\App" + p + ".exe,App" + p + ".exe,2026-12-14 08:00:00,SYNTH\\alice," + hash + ",,");
                procCsv.AppendLine("9999,SyncApp,C:\\Users\\alice\\AppData\\Local\\Vendor\\SyncApp.exe,SyncApp.exe,2026-12-14 08:00:00,SYNTH\\alice," + hash + ",Signed-Trusted,CN=Vendor Corp");

                var netTxt = new StringBuilder();
                netTxt.AppendLine("Active Connections");
                netTxt.AppendLine("");
                netTxt.AppendLine("  Proto  Local Address          Foreign Address        State           PID");
                // 10 duplicate connections from Decoy.exe to the same remote endpoint (lines 4..13).
                for (int i = 0; i < 10; i++)
                    netTxt.AppendLine("  TCP    10.0.0.5:" + (52000 + i).ToString(CultureInfo.InvariantCulture) + "         192.168.10.10:8888     ESTABLISHED     5000");
                // 6 distinct Medium apps (lines 14..19).
                for (int i = 0; i < 6; i++)
                    netTxt.AppendLine("  TCP    10.0.0.5:" + (53000 + i).ToString(CultureInfo.InvariantCulture) + "         192.168.10." + (11 + i).ToString(CultureInfo.InvariantCulture) + ":8888     ESTABLISHED     " + (5001 + i).ToString(CultureInfo.InvariantCulture));
                // Real High candidate placed LAST (line 20).
                netTxt.AppendLine("  TCP    10.0.0.5:54000         192.168.10.99:8888     SYN_SENT        9999");

                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt), "Hostname: SYNTH-ORD01\r\nOS: Windows\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.ProcessListCsv), procCsv.ToString(), new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.NetworkConnectionsTxt), netTxt.ToString(), new UTF8Encoding(false));

                loaded = CaseManager.LoadCaseFromFolder(dir);
                loaded.FactStore = FactStore.BuildFromCase(loaded);
                var highStore = new FactStore();
                highStore.AppendFacts(loaded.FactStore.Facts);
                highStore.AppendFacts(new[]
                {
                    CreateFact("pf_real_last", EvStart, "Prefetch", "Executed",
                        "FileName", "SYNCAPP.EXE",
                        "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL")
                });

                GuidedHuntRuleMatch high = GuidedHuntPack.Evaluate(new CaseData { ExtractPath = loaded.ExtractPath, FactStore = highStore }, true).RuleMatches
                    .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                if (high == null || !string.Equals(high.Severity, "High", StringComparison.Ordinal)) return false;
                if (high.Evidence == null || high.Evidence.Count != 6) return false;
                // Summary must preserve total connection count (17) plus distinct programs (8) and endpoints (8).
                if ((high.Summary ?? "").IndexOf("17 TCP connection(s)", StringComparison.Ordinal) < 0 ||
                    (high.Summary ?? "").IndexOf("8 program(s)", StringComparison.Ordinal) < 0 ||
                    (high.Summary ?? "").IndexOf("8 private remote endpoint(s)", StringComparison.Ordinal) < 0)
                    return false;
                // High candidate from last line must sort first and carry sideload=name + supporting Process/Prefetch fact IDs.
                if (high.Evidence[0].IndexOf("process=C:\\Users\\alice\\AppData\\Local\\Vendor\\SyncApp.exe", StringComparison.Ordinal) < 0 ||
                    high.Evidence[0].IndexOf("remote=192.168.10.99:8888", StringComparison.Ordinal) < 0 ||
                    !high.Evidence[0].EndsWith(" | sideload=name", StringComparison.Ordinal))
                    return false;
                if (!high.FactIds.Contains("Process_9999") || !high.FactIds.Contains("pf_real_last"))
                    return false;
                // Decoy.exe's 10 duplicate connections must collapse to a single evidence line without sideload=.
                if (high.Evidence.Count(e => e.IndexOf("process=C:\\Tools\\Decoy.exe", StringComparison.Ordinal) >= 0) != 1)
                    return false;
                if (high.Evidence[1].IndexOf("process=C:\\Tools\\Decoy.exe", StringComparison.Ordinal) < 0 ||
                    high.Evidence[1].IndexOf("sideload=", StringComparison.Ordinal) >= 0)
                    return false;
                // Remaining slots follow numeric line order (App5001..App5004).
                for (int i = 0; i < 4; i++)
                {
                    string expectedApp = "process=C:\\Tools\\App" + (5001 + i).ToString(CultureInfo.InvariantCulture) + ".exe";
                    if (high.Evidence[2 + i].IndexOf(expectedApp, StringComparison.Ordinal) < 0)
                        return false;
                }

                // 2. Pure numeric RawRef line ordering: lines 1..6 must precede line 11 (unlike lexical Fact.Id "NetworkConnection_10" < "NetworkConnection_2").
                string numPath = Path.Combine(dir, "numeric_order.txt");
                var numTxt = new StringBuilder();
                for (int i = 1; i <= 12; i++)
                    numTxt.AppendLine("  TCP    10.0.0.5:" + (55000 + i).ToString(CultureInfo.InvariantCulture) + "         192.168.20." + i.ToString(CultureInfo.InvariantCulture) + ":8888     ESTABLISHED     " + (6000 + i).ToString(CultureInfo.InvariantCulture));
                File.WriteAllText(numPath, numTxt.ToString(), new UTF8Encoding(false));

                var numStore = new FactStore();
                numStore.AppendFacts(NetworkConnectionNormalizer.ToFacts(numPath));
                GuidedHuntRuleMatch numMatch = GuidedHuntPack.Evaluate(new CaseData { FactStore = numStore }, true).RuleMatches
                    .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                if (numMatch == null || numMatch.Evidence == null || numMatch.Evidence.Count != 6) return false;
                for (int i = 0; i < 6; i++)
                {
                    string expectedRemote = "remote=192.168.20." + (i + 1).ToString(CultureInfo.InvariantCulture) + ":8888";
                    if (numMatch.Evidence[i].IndexOf(expectedRemote, StringComparison.Ordinal) < 0)
                        return false;
                }

                return true;
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(dir);
            }
        }

        private static bool WindowsNetwork_high_tier_uses_line_order_for_path_and_name()
        {
            string dir = CreateTempDir("IRCollectPrivPortTier_");
            CaseData loaded = null;
            try
            {
                string hash = new string('a', 64);
                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt),
                    "Hostname: SYNTH-TIER01\r\nOS: Windows\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.ProcessListCsv),
                    "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer\r\n" +
                    "4510,EarlyMed,C:\\Tools\\EarlyMed.exe,EarlyMed.exe,2026-12-14 08:00:00,SYNTH\\alice," + hash + ",,\r\n" +
                    "4511,NameHigh,C:\\Tools\\NameHigh.exe,NameHigh.exe,2026-12-14 08:01:00,SYNTH\\alice," + hash + ",,\r\n" +
                    "4512,PathHighA,C:\\Users\\alice\\AppData\\Local\\Vendor\\PathHighA.exe,PathHighA.exe,2026-12-14 08:02:00,SYNTH\\alice," + hash + ",Signed-Trusted,CN=Vendor Corp\r\n" +
                    "4513,PathHighB,C:\\Users\\alice\\AppData\\Local\\Vendor\\PathHighB.exe,PathHighB.exe,2026-12-14 08:03:00,SYNTH\\alice," + hash + ",Signed-Trusted,CN=Vendor Corp\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.NetworkConnectionsTxt),
                    "Active Connections\r\n" +
                    "\r\n" +
                    "  Proto  Local Address          Foreign Address        State           PID\r\n" +
                    "  TCP    10.0.0.5:51001         192.168.10.10:8888     ESTABLISHED     4510\r\n" +
                    "  TCP    10.0.0.5:51002         192.168.10.11:8888     ESTABLISHED     4511\r\n" +
                    "\r\n\r\n\r\n\r\n" +
                    "  TCP    10.0.0.5:51003         192.168.10.12:8888     SYN_SENT        4512\r\n" +
                    "\r\n" +
                    "  TCP    10.0.0.5:51004         192.168.10.13:8888     SYN_SENT        4513\r\n",
                    new UTF8Encoding(false));

                loaded = CaseManager.LoadCaseFromFolder(dir);
                loaded.FactStore = FactStore.BuildFromCase(loaded);

                var extras = new List<Fact>
                {
                    CreateFact("pf_name_high", EvStart, "Prefetch", "Executed",
                        "FileName", "NAMEHIGH.EXE",
                        "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\TEMP\PLUGIN.DLL")
                };
                for (int i = 0; i < 3; i++)
                {
                    extras.Add(CreateFact("pf_path_a_" + i.ToString(CultureInfo.InvariantCulture),
                        EvStart.AddMinutes(i), "Prefetch", "Executed",
                        "FileName", "PATHHIGHA.EXE",
                        "Path", @"C:\Users\alice\AppData\Local\Vendor\PathHighA.exe",
                        "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL"));
                    extras.Add(CreateFact("pf_path_b_" + i.ToString(CultureInfo.InvariantCulture),
                        EvStart.AddMinutes(i), "Prefetch", "Executed",
                        "FileName", "PATHHIGHB.EXE",
                        "Path", @"C:\Users\alice\AppData\Local\Vendor\PathHighB.exe",
                        "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL"));
                }

                var store = new FactStore();
                store.AppendFacts(loaded.FactStore.Facts);
                store.AppendFacts(extras);

                GuidedHuntRuleMatch mMixed = GuidedHuntPack.Evaluate(new CaseData { ExtractPath = loaded.ExtractPath, FactStore = store }, true).RuleMatches
                    .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                if (mMixed == null || !string.Equals(mMixed.Severity, "High", StringComparison.Ordinal)) return false;
                if (mMixed.Evidence == null || mMixed.Evidence.Count != 4) return false;
                if ((mMixed.Summary ?? "").IndexOf("3 connection(s) come from a program whose executable path or name has strong Prefetch side-load evidence.", StringComparison.Ordinal) < 0)
                    return false;

                // One High tier ordered by numeric RawRef line: NameHigh (line 5, sideload=name) BEFORE PathHighA (line 10, sideload=path) and PathHighB (line 12, sideload=path), then EarlyMed (line 4, Medium).
                if (mMixed.Evidence[0].IndexOf("process=C:\\Tools\\NameHigh.exe", StringComparison.Ordinal) < 0 ||
                    !mMixed.Evidence[0].EndsWith(" | sideload=name", StringComparison.Ordinal))
                    return false;
                if (mMixed.Evidence[1].IndexOf("process=C:\\Users\\alice\\AppData\\Local\\Vendor\\PathHighA.exe", StringComparison.Ordinal) < 0 ||
                    !mMixed.Evidence[1].EndsWith(" | sideload=path", StringComparison.Ordinal))
                    return false;
                if (mMixed.Evidence[2].IndexOf("process=C:\\Users\\alice\\AppData\\Local\\Vendor\\PathHighB.exe", StringComparison.Ordinal) < 0 ||
                    !mMixed.Evidence[2].EndsWith(" | sideload=path", StringComparison.Ordinal))
                    return false;
                if (mMixed.Evidence[3].IndexOf("process=C:\\Tools\\EarlyMed.exe", StringComparison.Ordinal) < 0 ||
                    mMixed.Evidence[3].IndexOf("sideload=", StringComparison.Ordinal) >= 0)
                    return false;

                int pfFactIdCount = mMixed.FactIds.Count(id => id != null && id.StartsWith("pf_", StringComparison.Ordinal));
                if (pfFactIdCount != 4) return false;
                if (!mMixed.FactIds.Contains("pf_name_high") ||
                    !mMixed.FactIds.Contains("pf_path_a_2") ||
                    !mMixed.FactIds.Contains("pf_path_a_1") ||
                    !mMixed.FactIds.Contains("pf_path_b_2"))
                    return false;
                return mMixed.FactIds.Contains("Process_4510") &&
                    mMixed.FactIds.Contains("Process_4511") &&
                    mMixed.FactIds.Contains("Process_4512") &&
                    mMixed.FactIds.Contains("Process_4513");
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(dir);
            }
        }

        private static bool WindowsNetwork_extended_prefix_separators()
        {
            string dir = CreateTempDir("IRCollectPrivPortExtPfx_");
            CaseData loaded = null;
            try
            {
                string hash = new string('b', 64);
                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt),
                    "Hostname: SYNTH-EXTPFX01\r\nOS: Windows\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.ProcessListCsv),
                    "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer\r\n" +
                    "4512,SyncApp,C:\\Users\\alice\\AppData\\Local\\Vendor\\SyncApp.exe,SyncApp.exe,2026-12-14 08:00:00,SYNTH\\alice," + hash + ",Signed-Trusted,CN=Vendor Corp\r\n" +
                    "4513,SyncApp,//?/D:/Other/SyncApp.exe,SyncApp.exe,2026-12-14 08:01:00,SYNTH\\alice," + hash + ",,\r\n" +
                    "4514,SyncApp,\\\\?/D:\\Other\\SyncApp.exe,SyncApp.exe,2026-12-14 08:02:00,SYNTH\\alice," + hash + ",,\r\n",
                    new UTF8Encoding(false));

                loaded = CaseManager.LoadCaseFromFolder(dir);
                loaded.FactStore = FactStore.BuildFromCase(loaded);
                List<Fact> procFacts = new List<Fact>(loaded.FactStore.Facts);

                Func<int, string, string, GuidedHuntRuleMatch> evalCase = delegate(int pid, string pfId, string pfPath)
                {
                    Fact conn = CreateFact("NetworkConnection_4_pid" + pid.ToString(CultureInfo.InvariantCulture), DateTime.MinValue,
                        NetworkConnectionNormalizer.SourceName, NetworkConnectionNormalizer.ActionObserved,
                        "Protocol", "TCP", "LocalIP", "10.0.0.5", "LocalPort", "51234",
                        "RemoteIP", "192.168.10.20", "RemotePort", "8888", "State", "ESTABLISHED");
                    conn.RawRef = ArtifactNames.NetworkConnectionsTxt + ":4";
                    Fact pf = CreateFact(pfId, EvStart, "Prefetch", "Executed",
                        "FileName", "SYNCAPP.EXE", "Path", pfPath,
                        "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL");
                    var store = new FactStore();
                    store.AppendFacts(procFacts);
                    store.AppendFacts(new[] { conn, pf });
                    return GuidedHuntPack.Evaluate(new CaseData { ExtractPath = loaded.ExtractPath, FactStore = store }, true).RuleMatches
                        .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                };

                Func<GuidedHuntRuleMatch, int, string, bool> isHighPath = delegate(GuidedHuntRuleMatch m, int pid, string pfId)
                {
                    return m != null && string.Equals(m.Severity, "High", StringComparison.Ordinal) &&
                        m.Evidence != null && m.Evidence.Count == 1 &&
                        m.Evidence[0].EndsWith(" | sideload=path", StringComparison.Ordinal) &&
                        m.FactIds.Contains("Process_" + pid.ToString(CultureInfo.InvariantCulture)) &&
                        m.FactIds.Contains(pfId);
                };

                Func<GuidedHuntRuleMatch, int, string, bool> isMedium = delegate(GuidedHuntRuleMatch m, int pid, string pfId)
                {
                    return m != null && string.Equals(m.Severity, "Medium", StringComparison.Ordinal) &&
                        m.Evidence != null && m.Evidence.Count == 1 &&
                        m.Evidence[0].IndexOf("sideload=", StringComparison.Ordinal) < 0 &&
                        m.FactIds.Contains("Process_" + pid.ToString(CultureInfo.InvariantCulture)) &&
                        !m.FactIds.Contains(pfId);
                };

                // 1. Prefetch side: slash-form and mixed-separator \\?\ prefixes matching C: process -> High (sideload=path).
                string[] samePathExtended = new string[]
                {
                    "//?/c:/users/alice/appdata/local/vendor/SyncApp.exe",
                    "\"//?/c:/users/alice/appdata/local/vendor/../vendor/./SyncApp.exe\"",
                    @"\\?/C:\Users\alice\AppData\Local\Vendor\SyncApp.exe",
                    @"/\?\c:/Users/alice\AppData/Local\Vendor/SyncApp.exe"
                };
                for (int i = 0; i < samePathExtended.Length; i++)
                {
                    string sameId = "pf_ext_same_" + i.ToString(CultureInfo.InvariantCulture);
                    if (!isHighPath(evalCase(4512, sameId, samePathExtended[i]), 4512, sameId))
                        return false;
                }

                // 2. Prefetch side: slash-form and mixed-separator \\?\ prefixes on D: vs C: process -> Medium.
                string[] diffDriveExtended = new string[]
                {
                    "//?/D:/Other/SyncApp.exe",
                    @"\\?/D:\Other\SyncApp.exe"
                };
                for (int i = 0; i < diffDriveExtended.Length; i++)
                {
                    string diffId = "pf_ext_diff_" + i.ToString(CultureInfo.InvariantCulture);
                    if (!isMedium(evalCase(4512, diffId, diffDriveExtended[i]), 4512, diffId))
                        return false;
                }

                // 3. Process side on D: with slash-form (4513) and mixed-separator (4514) prefixes:
                //    C: Prefetch stays Medium (never sideload=name); D: Prefetch escalates as High (sideload=path).
                const string cVendorPath = @"C:\Users\alice\AppData\Local\Vendor\SyncApp.exe";
                const string dOtherPath = @"D:\Other\SyncApp.exe";
                if (!isMedium(evalCase(4513, "pf_proc_slash_c", cVendorPath), 4513, "pf_proc_slash_c")) return false;
                if (!isMedium(evalCase(4514, "pf_proc_mixed_c", cVendorPath), 4514, "pf_proc_mixed_c")) return false;
                if (!isHighPath(evalCase(4513, "pf_proc_slash_d", dOtherPath), 4513, "pf_proc_slash_d")) return false;
                return isHighPath(evalCase(4514, "pf_proc_mixed_d", dOtherPath), 4514, "pf_proc_mixed_d");
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(dir);
            }
        }
    }
}
#endif
