#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeRegistry_AutorunsAndGuidedHunt()
        {
            string root = CreateTempDir("IRCollectRegfAutorun_");
            try
            {
                DateTime keyTime = new DateTime(2026, 5, 20, 14, 15, 0, DateTimeKind.Utc);
                var swBuilder = new SyntheticRegfBuilder();
                swBuilder.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run", keyTime)
                    .AddValue(SyntheticRegfValue.Sz("AppDataRunner", @"C:\Users\x\AppData\Roaming\a.exe"))
                    .AddValue(SyntheticRegfValue.Sz("", @"C:\Tools\default.exe"))
                    .AddValue(SyntheticRegfValue.ExpandSz("ExpTool", @"%SystemRoot%\System32\unexpanded.exe"))
                    .AddValue(SyntheticRegfValue.Binary("BinSkip", new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }))
                    .AddValue(SyntheticRegfValue.Sz("BlankSkip", "   "))
                    .AddValue(SyntheticRegfValue.Sz("NoPathVal", "just_a_token"));
                swBuilder.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\RunOnce", keyTime)
                    .AddValue(SyntheticRegfValue.MultiSz("MultiRunOnce", @"C:\Tools\once.exe", "/quiet"));
                swBuilder.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", keyTime)
                    .AddValue(SyntheticRegfValue.Dword("PolicyNum", 777u));
                swBuilder.Root.EnsurePath(@"Wow6432Node\Microsoft\Windows\CurrentVersion\Run", keyTime)
                    .AddValue(SyntheticRegfValue.Sz("svchost", @"C:\Temp\spoof.exe"));
                swBuilder.Root.EnsurePath(@"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce", keyTime)
                    .AddValue(SyntheticRegfValue.Sz("WowOnce", @"C:\Tools\wowonce.exe"));
                swBuilder.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion\Winlogon", keyTime)
                    .AddValue(SyntheticRegfValue.Sz("Userinit", @"C:\Windows\system32\userinit.exe,"))
                    .AddValue(SyntheticRegfValue.Sz("Shell", "explorer.exe"));

                var aliceBuilder = new SyntheticRegfBuilder();
                aliceBuilder.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run", keyTime)
                    .AddValue(SyntheticRegfValue.Sz("AliceRun", @"C:\Users\alice\AppData\Local\run.exe"));
                aliceBuilder.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\RunOnce", keyTime)
                    .AddValue(SyntheticRegfValue.Sz("AliceOnce", @"C:\Tools\aliceonce.exe"));
                aliceBuilder.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", keyTime)
                    .AddValue(SyntheticRegfValue.Sz("AlicePol", @"C:\Tools\alicepol.exe"));

                var bobBuilder = new SyntheticRegfBuilder();
                bobBuilder.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run", DateTime.MinValue)
                    .AddValue(SyntheticRegfValue.Sz("BobRun", @"C:\Tools\bob.exe"));

                string swPath = swBuilder.WriteTo(Path.Combine(root, "SOFTWARE"));
                string alicePath = aliceBuilder.WriteTo(Path.Combine(root, "alice_NTUSER.DAT"));
                string bobPath = bobBuilder.WriteTo(Path.Combine(root, "bob_NTUSER.DAT"));

                var tree = new WindowsTree
                {
                    SoftwareHivePath = swPath,
                    SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE",
                    DriveLetter = "C"
                };
                tree.UserHives.Add(new TreeUserHive { FilePath = alicePath, OriginalPath = "C/Users/alice/NTUSER.DAT", ProfileName = "alice" });
                tree.UserHives.Add(new TreeUserHive { FilePath = bobPath, OriginalPath = "C/Users/bob/NTUSER.DAT", ProfileName = "bob" });

                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                data.FactStore = FactStore.BuildFromCase(data);
                List<Fact> autoruns = data.FactStore.Facts.Where(f => f.Source == "Autorun").ToList();

                // 10 from SOFTWARE (4 Run + 1 RunOnce + 1 Policies + 1 WowRun + 1 WowRunOnce + 2 Winlogon) + 3 alice + 1 bob = 14.
                if (autoruns.Count != 14) return false;
                if (!autoruns.All(f => f.Id.StartsWith("TreeAutorun_", StringComparison.Ordinal) &&
                    f.Action == "Persist" && f.ParseLevel == FactProvenanceMetadata.RegistryValueParseLevel))
                    return false;

                Fact appDataFact = autoruns.FirstOrDefault(f => TaskEntity(f, "RegistryKey") == @"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run\AppDataRunner");
                Fact defaultFact = autoruns.FirstOrDefault(f => TaskEntity(f, "RegistryKey") == @"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run\(Default)");
                Fact expFact = autoruns.FirstOrDefault(f => TaskEntity(f, "RegistryKey") == @"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run\ExpTool");
                Fact noPathFact = autoruns.FirstOrDefault(f => TaskEntity(f, "RegistryKey") == @"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run\NoPathVal");
                Fact multiFact = autoruns.FirstOrDefault(f => TaskEntity(f, "RegistryKey") == @"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce\MultiRunOnce");
                Fact polFact = autoruns.FirstOrDefault(f => TaskEntity(f, "RegistryKey") == @"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\PolicyNum");
                Fact wowFact = autoruns.FirstOrDefault(f => TaskEntity(f, "RegistryKey") == @"HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run\svchost");
                Fact aliceFact = autoruns.FirstOrDefault(f => TaskEntity(f, "RegistryKey") == @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run\AliceRun");
                Fact bobFact = autoruns.FirstOrDefault(f => TaskEntity(f, "RegistryKey") == @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run\BobRun");

                if (appDataFact == null || defaultFact == null || expFact == null || noPathFact == null ||
                    multiFact == null || polFact == null || wowFact == null || aliceFact == null || bobFact == null)
                    return false;

                bool checks =
                    appDataFact.Time == keyTime && appDataFact.TimeKind == FactTimeMetadata.MetadataTimeKind &&
                    appDataFact.TimeConfidence == FactTimeMetadata.MediumConfidence &&
                    appDataFact.ParserNote == TreeRegistryFacts.KeyTimeParserNote &&
                    appDataFact.SourceFile == "C/Windows/System32/config/SOFTWARE" &&
                    appDataFact.RawRef == @"C/Windows/System32/config/SOFTWARE#Microsoft\Windows\CurrentVersion\Run\AppDataRunner" &&
                    TaskEntity(defaultFact, "Path") == @"C:\Tools\default.exe" &&
                    TaskEntity(expFact, "Path") == @"%SystemRoot%\System32\unexpanded.exe" &&
                    expFact.Details == @"%SystemRoot%\System32\unexpanded.exe" &&
                    noPathFact.FallbackUsed &&
                    noPathFact.ParserNote == "Autorun value did not expose a normalizable executable path; raw registry data is preserved in Details. " + TreeRegistryFacts.KeyTimeParserNote &&
                    multiFact.Details == @"C:\Tools\once.exe /quiet" &&
                    polFact.Details == "777" && polFact.FallbackUsed &&
                    TaskEntity(aliceFact, "User") == "alice" &&
                    TaskEntity(bobFact, "User") == "bob" &&
                    bobFact.Time == DateTime.MinValue &&
                    bobFact.TimeKind == FactTimeMetadata.UnknownTimeKind &&
                    bobFact.TimeConfidence == FactTimeMetadata.UnknownConfidence &&
                    bobFact.ParserNote == null &&
                    data.LoadWarnings.Any(w => w.Contains("non-text values 1 in 1 hive"));
                if (!checks) return false;

                GuidedHuntResult hunt = GuidedHuntPack.Evaluate(data, true);
                GuidedHuntRuleMatch runRule = hunt.RuleMatches.FirstOrDefault(m => m.Id == "GH-AUTORUN-001");
                GuidedHuntRuleMatch hiddenRule = hunt.RuleMatches.FirstOrDefault(m => m.Id == "GH-AUTORUN-002");
                return runRule != null && runRule.FactIds.Contains(appDataFact.Id) &&
                    hiddenRule != null && hiddenRule.FactIds.Contains(wowFact.Id);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeRegistry_ServicesAndGuidedHunt()
        {
            string root = CreateTempDir("IRCollectRegfService_");
            try
            {
                DateTime svcTime = new DateTime(2026, 6, 1, 8, 0, 0, DateTimeKind.Utc);
                var sysBuilder = new SyntheticRegfBuilder();
                sysBuilder.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 2u));

                // ControlSet001 must NOT be selected when Select\Current == 2.
                sysBuilder.Root.EnsurePath(@"ControlSet001\Services\WrongControlSetSvc", svcTime)
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\wrong.exe"));

                SyntheticRegfKey cs2Services = sysBuilder.Root.EnsurePath(@"ControlSet002\Services");
                cs2Services.AddSubkey("EvilPublicSvc", false, "lh", svcTime)
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Dword("Start", 2u))
                    .AddValue(SyntheticRegfValue.Sz("DisplayName", "Evil Public Service"))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Users\Public\svc.exe"))
                    .AddValue(SyntheticRegfValue.Sz("ObjectName", "LocalSystem"));

                SyntheticRegfKey svchostSvc = cs2Services.AddSubkey("HostSvc", false, "lh", svcTime)
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x20u))
                    .AddValue(SyntheticRegfValue.Dword("Start", 3u))
                    .AddValue(SyntheticRegfValue.Sz("DisplayName", "Host Service"))
                    .AddValue(SyntheticRegfValue.ExpandSz("ImagePath", @"%SystemRoot%\System32\svchost.exe -k netsvcs"))
                    .AddValue(SyntheticRegfValue.Sz("ServiceDll", @"C:\ShouldNotUseDirect.dll"))
                    .AddValue(SyntheticRegfValue.Sz("ObjectName", @"NT AUTHORITY\LocalService"));
                svchostSvc.AddSubkey("Parameters")
                    .AddValue(SyntheticRegfValue.ExpandSz("ServiceDll", @"%windir%\System32\hostsvc.dll"));

                cs2Services.AddSubkey("DirectDllSvc", false, "lh", svcTime)
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x110u))
                    .AddValue(SyntheticRegfValue.Dword("Start", 0u))
                    .AddValue(SyntheticRegfValue.ExpandSz("ImagePath", @"\SystemRoot\System32\direct.exe"))
                    .AddValue(SyntheticRegfValue.Sz("ServiceDll", @"system32\direct.dll"));

                cs2Services.AddSubkey("SysStartSvc", false, "lh", svcTime)
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Dword("Start", 1u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Program Files\App\sys.exe"));

                cs2Services.AddSubkey("DisabledSvc", false, "lh", svcTime)
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Dword("Start", 4u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Program Files\App\dis.exe"));

                cs2Services.AddSubkey("CustomStartSvc", false, "lh", svcTime)
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Dword("Start", 9u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Program Files\App\custom.exe"));

                // Kernel and FS drivers must be excluded silently.
                cs2Services.AddSubkey("KernelDrv", false, "lh", svcTime)
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x01u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"system32\drivers\k.sys"));
                cs2Services.AddSubkey("FsDrv", false, "lh", svcTime)
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x02u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"system32\drivers\fs.sys"));

                string sysPath = sysBuilder.WriteTo(Path.Combine(root, "SYSTEM"));
                var tree = new WindowsTree
                {
                    SystemHivePath = sysPath,
                    SystemHiveOriginalPath = "D/Windows/System32/config/SYSTEM",
                    DriveLetter = "D"
                };
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                data.FactStore = FactStore.BuildFromCase(data);
                List<Fact> services = data.FactStore.Facts.Where(f => f.Source == "Service").ToList();

                if (services.Count != 6 || data.LoadWarnings.Count != 0) return false;
                if (services.Any(f => TaskEntity(f, "ServiceName") == "WrongControlSetSvc" ||
                    TaskEntity(f, "ServiceName") == "KernelDrv" || TaskEntity(f, "ServiceName") == "FsDrv"))
                    return false;

                Fact evil = services.FirstOrDefault(f => TaskEntity(f, "ServiceName") == "EvilPublicSvc");
                Fact host = services.FirstOrDefault(f => TaskEntity(f, "ServiceName") == "HostSvc");
                Fact direct = services.FirstOrDefault(f => TaskEntity(f, "ServiceName") == "DirectDllSvc");
                Fact sysStart = services.FirstOrDefault(f => TaskEntity(f, "ServiceName") == "SysStartSvc");
                Fact disabled = services.FirstOrDefault(f => TaskEntity(f, "ServiceName") == "DisabledSvc");
                Fact custom = services.FirstOrDefault(f => TaskEntity(f, "ServiceName") == "CustomStartSvc");
                if (evil == null || host == null || direct == null || sysStart == null || disabled == null || custom == null)
                    return false;

                List<string> hostPaths = host.EntityRefs.Where(e => e.Type == "Path").Select(e => e.Value).ToList();
                List<string> directPaths = direct.EntityRefs.Where(e => e.Type == "Path").Select(e => e.Value).ToList();
                bool fieldsOk =
                    evil.Id.StartsWith("TreeService_", StringComparison.Ordinal) &&
                    evil.SourceFile == "D/Windows/System32/config/SYSTEM" &&
                    evil.RawRef == @"D/Windows/System32/config/SYSTEM#ControlSet002\Services\EvilPublicSvc" &&
                    evil.Time == svcTime && evil.TimeKind == FactTimeMetadata.MetadataTimeKind &&
                    evil.TimeConfidence == FactTimeMetadata.MediumConfidence &&
                    evil.ParserNote == TreeRegistryFacts.KeyTimeParserNote &&
                    evil.Details.Contains("StartMode=Auto") && evil.Details.Contains("ObjectName=LocalSystem") &&
                    !evil.Details.Contains("State=") &&
                    host.Details.Contains("StartMode=Manual") &&
                    host.Details.Contains(@"PathName=%SystemRoot%\System32\svchost.exe -k netsvcs") &&
                    host.Details.Contains(@"ServiceDll=%windir%\System32\hostsvc.dll") &&
                    hostPaths.Contains(@"%SystemRoot%\System32\svchost.exe -k netsvcs") &&
                    hostPaths.Contains(@"D:\Windows\System32\svchost.exe -k netsvcs") &&
                    hostPaths.Contains(@"D:\Windows\System32\svchost.exe") &&
                    hostPaths.Contains(@"%windir%\System32\hostsvc.dll") &&
                    hostPaths.Contains(@"D:\Windows\System32\hostsvc.dll") &&
                    direct.Details.Contains("StartMode=Boot") &&
                    directPaths.Contains(@"D:\Windows\System32\direct.exe") &&
                    directPaths.Contains(@"D:\Windows\system32\direct.dll") &&
                    sysStart.Details.Contains("StartMode=System") &&
                    disabled.Details.Contains("StartMode=Disabled") &&
                    custom.Details.Contains("StartMode=9");
                if (!fieldsOk) return false;

                GuidedHuntResult hunt = GuidedHuntPack.Evaluate(data, true);
                GuidedHuntRuleMatch svcRule = hunt.RuleMatches.FirstOrDefault(m => m.Id == "GH-SVC-001");
                if (svcRule == null || svcRule.Severity != "High" ||
                    !svcRule.FactIds.Contains(evil.Id) || svcRule.FactIds.Contains(host.Id))
                    return false;

                // Fallback to ControlSet001 with summary note when Select\Current is missing, and default drive C.
                var fallbackBuilder = new SyntheticRegfBuilder();
                fallbackBuilder.Root.EnsurePath(@"ControlSet001\Services\FallbackSvc", svcTime)
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.ExpandSz("ImagePath", @"%SystemRoot%\System32\fb.exe"));
                string fbPath = fallbackBuilder.WriteTo(Path.Combine(root, "SYSTEM_fb"));
                var fbData = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree { SystemHivePath = fbPath, SystemHiveOriginalPath = "Windows/System32/config/SYSTEM" }
                };
                FactStore fbStore = FactStore.BuildFromCase(fbData);
                Fact fbFact = fbStore.Facts.FirstOrDefault(f => f.Source == "Service");
                return fbFact != null &&
                    fbFact.EntityRefs.Any(e => e.Type == "Path" && e.Value == @"C:\Windows\System32\fb.exe") &&
                    fbData.LoadWarnings.Any(w => w.Contains("missing control set 1 hive"));
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeRegistry_DirtyHiveAndMissingKeys()
        {
            string root = CreateTempDir("IRCollectRegfDirty_");
            try
            {
                var dirtySw = new SyntheticRegfBuilder { PrimarySequence = 7u, SecondarySequence = 6u };
                dirtySw.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                    .AddValue(SyntheticRegfValue.Sz("DirtyApp", @"C:\Tools\dirty.exe"));

                var dirtySys = new SyntheticRegfBuilder { PrimarySequence = 12u, SecondarySequence = 10u };
                dirtySys.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
                dirtySys.Root.EnsurePath(@"ControlSet001\Services\DirtySvc")
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Tools\dirtysvc.exe"));

                string dirtySwPath = dirtySw.WriteTo(Path.Combine(root, "SOFTWARE_dirty"));
                string dirtySysPath = dirtySys.WriteTo(Path.Combine(root, "SYSTEM_dirty"));

                var dirtyData = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        SoftwareHivePath = dirtySwPath,
                        SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE",
                        SystemHivePath = dirtySysPath,
                        SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM"
                    }
                };
                FactStore dirtyStore = FactStore.BuildFromCase(dirtyData);
                bool dirtyFactsOk =
                    dirtyStore.Facts.Count(f => f.Source == "Autorun") == 1 &&
                    dirtyStore.Facts.Count(f => f.Source == "Service") == 1;
                string dirtyWarn = dirtyData.LoadWarnings.FirstOrDefault(w =>
                    w.StartsWith("2" + TreeRegistryFacts.DirtyHiveWarningMarker, StringComparison.Ordinal));
                if (!dirtyFactsOk || dirtyWarn == null ||
                    !dirtyWarn.Contains("(no logs for ") ||
                    !dirtyWarn.Contains("C/Windows/System32/config/SOFTWARE") ||
                    !dirtyWarn.Contains("C/Windows/System32/config/SYSTEM") ||
                    !dirtyWarn.EndsWith("); changes still in the logs are not read.", StringComparison.Ordinal))
                    return false;

                // Clean hives without Run or Services keys: 0 facts, 0 warnings.
                var emptySw = new SyntheticRegfBuilder();
                var emptySys = new SyntheticRegfBuilder();
                emptySys.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
                var emptyData = new CaseData
                {
                    ExtractPath = root,
                    WindowsTree = new WindowsTree
                    {
                        SoftwareHivePath = emptySw.WriteTo(Path.Combine(root, "SOFTWARE_empty")),
                        SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE",
                        SystemHivePath = emptySys.WriteTo(Path.Combine(root, "SYSTEM_empty")),
                        SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM"
                    }
                };
                FactStore emptyStore = FactStore.BuildFromCase(emptyData);
                return emptyStore.Facts.Count == 0 && emptyData.LoadWarnings.Count == 0;
            }
            finally { TryDeleteDir(root); }
        }
    }
}
#endif
