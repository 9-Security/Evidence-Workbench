#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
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
        private static bool TreeRegistry_R2_UnquotedServiceAndSecProduct()
        {
            string root = CreateTempDir("IRCollectRegfR2Hunt_");
            try
            {
                // 1. Item 5: unquoted ImagePath with quoted ServiceDll fires GH-SVC-001; quoted ImagePath does not unless ServiceDll is suspicious.
                var sysB = new SyntheticRegfBuilder();
                sysB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
                SyntheticRegfKey svcs = sysB.Root.EnsurePath(@"ControlSet001\Services");

                SyntheticRegfKey unqSvc = svcs.AddSubkey("UnquotedAgent")
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Program Files\Vendor Service\agent.exe"));
                unqSvc.AddSubkey("Parameters")
                    .AddValue(SyntheticRegfValue.Sz("ServiceDll", "\"C:\\Program Files\\Vendor Service\\svc.dll\""));

                SyntheticRegfKey quotedSafe = svcs.AddSubkey("QuotedSafe")
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", "\"C:\\Program Files\\Vendor Service\\safe.exe\""));
                quotedSafe.AddSubkey("Parameters")
                    .AddValue(SyntheticRegfValue.Sz("ServiceDll", @"C:\Program Files\Vendor Service\safe.dll"));

                string sysPath = sysB.WriteTo(Path.Combine(root, "unq_SYSTEM"));
                var treeData = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree { SystemHivePath = sysPath, SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM" }
                };
                treeData.FactStore = FactStore.BuildFromCase(treeData);
                Fact unqFact = treeData.FactStore.Facts.Single(f => TaskEntity(f, "ServiceName") == "UnquotedAgent");
                Fact safeFact = treeData.FactStore.Facts.Single(f => TaskEntity(f, "ServiceName") == "QuotedSafe");
                GuidedHuntRuleMatch treeSvcMatch = GuidedHuntPack.Evaluate(treeData, true).RuleMatches.FirstOrDefault(m => m.Id == "GH-SVC-001");
                if (treeSvcMatch == null || treeSvcMatch.Severity != "Low" ||
                    !treeSvcMatch.FactIds.Contains(unqFact.Id) || treeSvcMatch.FactIds.Contains(safeFact.Id))
                    return false;

                // Quoted ImagePath with suspicious ServiceDll still fires High via IsSuspiciousServicePath checking all Path entities.
                SyntheticRegfKey quotedSusDll = svcs.AddSubkey("QuotedSusDll")
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", "\"C:\\Program Files\\Vendor Service\\host.exe\""));
                quotedSusDll.AddSubkey("Parameters")
                    .AddValue(SyntheticRegfValue.Sz("ServiceDll", @"C:\Users\Public\evil.dll"));
                string sysPath2 = sysB.WriteTo(Path.Combine(root, "unq2_SYSTEM"));
                var treeData2 = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree { SystemHivePath = sysPath2, SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM" }
                };
                treeData2.FactStore = FactStore.BuildFromCase(treeData2);
                Fact susDllFact = treeData2.FactStore.Facts.Single(f => TaskEntity(f, "ServiceName") == "QuotedSusDll");
                GuidedHuntRuleMatch treeSvcMatch2 = GuidedHuntPack.Evaluate(treeData2, true).RuleMatches.FirstOrDefault(m => m.Id == "GH-SVC-001");
                if (treeSvcMatch2 == null || treeSvcMatch2.Severity != "High" || !treeSvcMatch2.FactIds.Contains(susDllFact.Id))
                    return false;

                // Live CSV row gives the same result as before.
                string svcCsv = Path.Combine(root, ArtifactNames.ServicesCsv);
                File.WriteAllText(svcCsv,
                    "Node,DisplayName,Name,PathName,StartMode,State\r\n" +
                    "H1,Vendor Agent,UnquotedAgent,C:\\Program Files\\Vendor Service\\agent.exe,Auto,Running\r\n" +
                    "H1,Safe Agent,QuotedSafe,\"\"\"C:\\Program Files\\Vendor Service\\safe.exe\"\"\",Auto,Running\r\n",
                    new UTF8Encoding(false));
                var liveStore = new FactStore();
                liveStore.AppendFacts(ServiceNormalizer.ToFacts(svcCsv));
                GuidedHuntRuleMatch liveSvcMatch = GuidedHuntPack.Evaluate(new CaseData { FactStore = liveStore }, true).RuleMatches.FirstOrDefault(m => m.Id == "GH-SVC-001");
                if (liveSvcMatch == null || liveSvcMatch.Severity != "Low" || liveSvcMatch.FactIds.Count != 1 || liveSvcMatch.FactIds[0] != "Service_0")
                    return false;

                // 2. Item 10: GH-SECPRODUCT-001 with matching Process fact plus tree Autorun fact.
                string hash = new string('a', 64);
                string procCsv = Path.Combine(root, ArtifactNames.ProcessListCsv);
                File.WriteAllText(procCsv,
                    "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer\r\n" +
                    "42,SophosEndpoint,C:\\S\\SophosEndpoint.exe,C:\\S\\SophosEndpoint.exe,2026-12-14 05:52:10,," + hash + ",Unsigned,\r\n",
                    new UTF8Encoding(false));
                List<Fact> procFacts = ProcessNormalizer.ToFacts(procCsv);

                var swSec = new SyntheticRegfBuilder();
                swSec.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                    .AddValue(SyntheticRegfValue.Sz("SophosAgent", "\"C:\\S\\SophosEndpoint.exe\" /background"));
                var secCase = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        SoftwareHivePath = swSec.WriteTo(Path.Combine(root, "sec_SOFTWARE")),
                        SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                    }
                };
                FactStore secStore = FactStore.BuildFromCase(secCase);
                Fact treeAr = secStore.Facts.Single(f => f.Source == "Autorun");
                secStore.AppendFacts(procFacts);
                secCase.FactStore = secStore;

                GuidedHuntRuleMatch secMatch = GuidedHuntPack.Evaluate(secCase, true).RuleMatches.FirstOrDefault(m => m.Id == "GH-SECPRODUCT-001");
                return secMatch != null && secMatch.Severity == "High" &&
                    secMatch.FactIds.Contains(procFacts[0].Id) &&
                    secMatch.FactIds.Contains(treeAr.Id) &&
                    secMatch.Summary.Contains("1 autorun fact(s) start such a program.") &&
                    secMatch.Evidence.Any(e => e.Contains("Autorun/Persist") && e.Contains("SophosAgent"));
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeRegistry_R2_CacheWarningsDecodeAndArtifacts(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectRegfR2Int_");
            CaseData cBase = null, c1 = null, c2 = null, c3 = null, liveBase = null, liveExtra = null;
            try
            {
                // 1. Item 8: Profile name decoding decodes once only (x%002541dmin must NOT become xAdmin).
                var decWarnings = new List<string>();
                var decFiles = new List<EvidenceFile>
                {
                    new EvidenceFile { RelPath = "C/Windows/Prefetch/A.EXE-1.pf", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "C/Users/x%002541dmin/NTUSER.DAT", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "C/Users/x%2541dmin/NTUSER.DAT", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "C/Users/John%20Doe/NTUSER.DAT", SizeBytes = 10 }
                };
                WindowsTree decTree = WindowsTreeIntake.Inspect(@"C:\ev", decFiles, decWarnings);
                if (decTree == null || decTree.UserHives.Count != 3 ||
                    decTree.UserHives.Any(u => u.ProfileName == "xAdmin") ||
                    !decTree.UserHives.Any(u => u.ProfileName == "x%002541dmin") ||
                    !decTree.UserHives.Any(u => u.ProfileName == "x%41dmin") ||
                    !decTree.UserHives.Any(u => u.ProfileName == "John Doe"))
                    return LogFailCheck(log, "TreeRegistry_R2_CacheWarningsDecodeAndArtifacts", "profile decode check failed");

                // 2. Item 6 & Item 9(b): Baseline tree without SYSTEM/SOFTWARE vs same tree WITH SYSTEM+SOFTWARE (+2 exact).
                string treeDir = Path.Combine(root, "tree");
                string cacheRoot = Path.Combine(root, "cache");
                Directory.CreateDirectory(Path.Combine(treeDir, "C", "Windows", "Prefetch"));
                File.WriteAllBytes(Path.Combine(treeDir, "C", "Windows", "Prefetch", "A.EXE-1.pf"), new byte[] { 1, 2, 3, 4 });

                var sysB = new SyntheticRegfBuilder();
                sysB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
                sysB.Root.EnsurePath(@"ControlSet001\Services\CacheSvc")
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\svc.exe"));

                // Unchosen volume hive (must NOT be added to CaseData.Artifacts).
                sysB.WriteTo(Path.Combine(treeDir, "D", "Windows", "System32", "config", "SOFTWARE"));

                string tasksDir = Path.Combine(treeDir, "C", "Windows", "System32", "Tasks");
                Directory.CreateDirectory(tasksDir);
                File.WriteAllText(Path.Combine(tasksDir, "BadTask"), "<broken xml", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(tasksDir, "ComOnly"),
                    "<Task xmlns=\"" + TaskNs + "\"><Actions><ComHandler><ClassId>{00000000-0000-0000-0000-000000000001}</ClassId></ComHandler></Actions></Task>",
                    new UTF8Encoding(false));

                string desktopDir = Path.Combine(treeDir, "C", "Users", "alice", "Desktop");
                Directory.CreateDirectory(desktopDir);
                File.WriteAllBytes(Path.Combine(desktopDir, "bad.lnk"), new byte[] { 0x4C, 0, 0, 0, 1, 2 });
                string jlDir = Path.Combine(treeDir, "C", "Users", "alice", "AppData", "Roaming", "Microsoft", "Windows", "Recent", "AutomaticDestinations");
                Directory.CreateDirectory(jlDir);
                File.WriteAllBytes(Path.Combine(jlDir, "1b4dd67f29cb1962.automaticDestinations-ms"), new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });

                cBase = CaseManager.LoadCaseFromFolder(treeDir);
                var baseKeys = new HashSet<string>(cBase.Artifacts.Keys, StringComparer.OrdinalIgnoreCase);

                // Now add chosen-volume SYSTEM and SOFTWARE hives to the same tree and assert exact +2 artifacts.
                sysB.WriteTo(Path.Combine(treeDir, "C", "Windows", "System32", "config", "SYSTEM"));
                var dirtySw = new SyntheticRegfBuilder { PrimarySequence = 5u, SecondarySequence = 4u };
                dirtySw.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                    .AddValue(SyntheticRegfValue.Sz("Run1", @"C:\Tools\run1.exe"))
                    .AddValue(SyntheticRegfValue.Binary("Bin1", new byte[] { 1, 2, 3 }));
                string swDiskPath = dirtySw.WriteTo(Path.Combine(treeDir, "C", "Windows", "System32", "config", "SOFTWARE"));

                c1 = CaseManager.LoadCaseFromFolder(treeDir);
                List<string> addedKeys = c1.Artifacts.Keys.Where(k => !baseKeys.Contains(k)).ToList();
                List<string> removedKeys = baseKeys.Where(k => !c1.Artifacts.ContainsKey(k)).ToList();
                bool treeArtifactsOk = c1.WindowsTree != null &&
                    c1.Artifacts.Count == baseKeys.Count + 2 &&
                    addedKeys.Count == 2 && removedKeys.Count == 0 &&
                    addedKeys.Contains(@"C\Windows\System32\config\SYSTEM", StringComparer.OrdinalIgnoreCase) &&
                    addedKeys.Contains(@"C\Windows\System32\config\SOFTWARE", StringComparer.OrdinalIgnoreCase) &&
                    !c1.Artifacts.Keys.Any(k => k.StartsWith("D\\", StringComparison.OrdinalIgnoreCase));
                if (!treeArtifactsOk)
                    return LogFailCheck(log, "TreeRegistry_R2_CacheWarningsDecodeAndArtifacts",
                        "tree artifact delta base=" + baseKeys.Count + ", withHives=" + c1.Artifacts.Count +
                        ", added=" + string.Join(",", addedKeys.ToArray()));

                FactStoreBuildResult cold = FactStoreBuildCoordinator.Build(c1, true, true, cacheRoot);
                if (cold.BuildMode != "Full" || !cold.CacheWritten)
                    return LogFailCheck(log, "TreeRegistry_R2_CacheWarningsDecodeAndArtifacts", "cold build mode=" + cold.BuildMode);
                bool hasAllColdWarnings =
                    c1.LoadWarnings.Any(w => w.Contains(TreeRegistryFacts.DirtyHiveWarningMarker)) &&
                    c1.LoadWarnings.Any(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) &&
                    c1.LoadWarnings.Any(w => w.StartsWith(TreeScheduledTaskFacts.SkipsWarningPrefix, StringComparison.Ordinal)) &&
                    c1.LoadWarnings.Any(w => w.Contains(TreeScheduledTaskFacts.NonExecSingleSuffix)) &&
                    c1.LoadWarnings.Any(w => w.StartsWith(FactStore.TreeLnkWarningPrefix, StringComparison.Ordinal)) &&
                    c1.LoadWarnings.Any(w => w.StartsWith(TreeJumpListFacts.SkipsWarningPrefix, StringComparison.Ordinal));
                if (!hasAllColdWarnings)
                    return LogFailCheck(log, "TreeRegistry_R2_CacheWarningsDecodeAndArtifacts",
                        "missing cold warning: " + string.Join(" | ", c1.LoadWarnings.ToArray()));

                // Cache hit must restore the exact same warnings (excluding any elevation-dependent ShimCache derive note).
                c2 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult hit = FactStoreBuildCoordinator.Build(c2, true, true, cacheRoot);
                if (hit.BuildMode != "Reused")
                    return LogFailCheck(log, "TreeRegistry_R2_CacheWarningsDecodeAndArtifacts", "hit mode=" + hit.BuildMode);
                var coldSorted = c1.LoadWarnings.Where(w => !w.StartsWith("Raw-artifact derive:", StringComparison.Ordinal))
                    .OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
                var hitSorted = c2.LoadWarnings.Where(w => !w.StartsWith("Raw-artifact derive:", StringComparison.Ordinal))
                    .OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
                if (!coldSorted.SequenceEqual(hitSorted, StringComparer.OrdinalIgnoreCase))
                    return LogFailCheck(log, "TreeRegistry_R2_CacheWarningsDecodeAndArtifacts", "cache hit warnings differ");

                // Direct ApplyNormalizationWarnings check: a changed SOFTWARE hive drops registry warnings but keeps task warning.
                var syntheticCase = new CaseData();
                FactStoreBuildCoordinator.ApplyNormalizationWarnings(
                    syntheticCase,
                    c1.LoadWarnings,
                    new[] { new FactStoreInputFingerprint { RelativePath = "evidence/C/Windows/System32/config/SOFTWARE", NormalizerName = "SOFTWARE" } });
                if (syntheticCase.LoadWarnings.Any(w => w.Contains(TreeRegistryFacts.DirtyHiveWarningMarker) ||
                    w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ||
                    !syntheticCase.LoadWarnings.Any(w => w.StartsWith(TreeScheduledTaskFacts.SkipsWarningPrefix, StringComparison.Ordinal)))
                    return LogFailCheck(log, "TreeRegistry_R2_CacheWarningsDecodeAndArtifacts", "ApplyNormalizationWarnings stale drop failed");

                // Rewriting SOFTWARE as clean invalidates cache and drops stale dirty/registry warnings.
                var cleanSw = new SyntheticRegfBuilder();
                cleanSw.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                    .AddValue(SyntheticRegfValue.Sz("Run1", @"C:\Tools\run1.exe"));
                cleanSw.WriteTo(swDiskPath);
                c3 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult rebuilt = FactStoreBuildCoordinator.Build(c3, true, true, cacheRoot);
                if (rebuilt.BuildMode != "Full" ||
                    c3.LoadWarnings.Any(w => w.Contains(TreeRegistryFacts.DirtyHiveWarningMarker)) ||
                    c3.LoadWarnings.Any(w => w.StartsWith(TreeRegistryFacts.SkipsWarningPrefix, StringComparison.Ordinal)) ||
                    !c3.LoadWarnings.Any(w => w.StartsWith(TreeScheduledTaskFacts.SkipsWarningPrefix, StringComparison.Ordinal)))
                    return LogFailCheck(log, "TreeRegistry_R2_CacheWarningsDecodeAndArtifacts", "rebuild warnings mismatch");

                // Item 9(b): Non-tree live collection folder has an unchanged artifact inventory with or without extensionless hives.
                string liveDir = Path.Combine(root, "live");
                Directory.CreateDirectory(Path.Combine(liveDir, "Registry"));
                File.WriteAllText(Path.Combine(liveDir, ArtifactNames.SystemInfoTxt), "Hostname: LIVEHOST\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(liveDir, ArtifactNames.AutorunsRegistryCsv), "Hive,Path,Name,Value\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(liveDir, ArtifactNames.ServicesCsv), "Node,DisplayName,Name,PathName,StartMode,State\r\n", new UTF8Encoding(false));
                File.WriteAllBytes(Path.Combine(liveDir, "Registry", "SYSTEM.hiv"), new byte[] { 1, 2, 3 });
                File.WriteAllBytes(Path.Combine(liveDir, "Registry", "SOFTWARE.hiv"), new byte[] { 1, 2, 3 });
                liveBase = CaseManager.LoadCaseFromFolder(liveDir);
                List<string> liveBaseKeys = liveBase.Artifacts.Keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToList();

                Directory.CreateDirectory(Path.Combine(liveDir, "Extra"));
                File.WriteAllBytes(Path.Combine(liveDir, "Extra", "SYSTEM"), new byte[] { 1, 2, 3 });
                File.WriteAllBytes(Path.Combine(liveDir, "Extra", "SOFTWARE"), new byte[] { 1, 2, 3 });
                liveExtra = CaseManager.LoadCaseFromFolder(liveDir);
                List<string> liveExtraKeys = liveExtra.Artifacts.Keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToList();
                bool liveOk = liveBase.WindowsTree == null && liveExtra.WindowsTree == null &&
                    liveExtraKeys.Count == liveBaseKeys.Count &&
                    liveExtraKeys.SequenceEqual(liveBaseKeys, StringComparer.OrdinalIgnoreCase) &&
                    liveExtra.Artifacts.ContainsKey(ArtifactNames.AutorunsRegistryCsv) &&
                    liveExtra.Artifacts.ContainsKey(ArtifactNames.ServicesCsv) &&
                    liveExtra.Artifacts.ContainsKey(@"Registry\SYSTEM.hiv") &&
                    liveExtra.Artifacts.ContainsKey(@"Registry\SOFTWARE.hiv");
                if (!liveOk)
                    return LogFailCheck(log, "TreeRegistry_R2_CacheWarningsDecodeAndArtifacts",
                        "live inventory changed: base=" + liveBaseKeys.Count + ", extra=" + liveExtraKeys.Count);
                return true;
            }
            finally
            {
                if (cBase != null) CaseManager.RemoveCase(cBase);
                if (c1 != null) CaseManager.RemoveCase(c1);
                if (c2 != null) CaseManager.RemoveCase(c2);
                if (c3 != null) CaseManager.RemoveCase(c3);
                if (liveBase != null) CaseManager.RemoveCase(liveBase);
                if (liveExtra != null) CaseManager.RemoveCase(liveExtra);
                TryDeleteDir(root);
            }
        }
    }
}
#endif
