#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool WindowsHost_TreeFullFallbacksAndHostileValues(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectWinHostTree_");
            try
            {
                return VerifyWindowsHostTreeFull(root, log) &&
                    VerifyWindowsHostTreeFallbacks(root, log) &&
                    VerifyWindowsHostTreeHostileAndDirtyLog(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool VerifyWindowsHostTreeFull(string root, StringBuilder log)
        {
            string treeDir = Path.Combine(root, "tree_full");
            string cfgDir = Path.Combine(treeDir, "C", "Windows", "System32", "config");
            Directory.CreateDirectory(cfgDir);

            DateTime installDt = new DateTime(2024, 3, 15, 12, 34, 56, DateTimeKind.Utc);
            DateTime shutdownDt = new DateTime(2026, 6, 10, 8, 9, 10, DateTimeKind.Utc);
            DateTime decoyShutdownDt = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);

            var sw = new SyntheticRegfBuilder();
            sw.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                .AddValue(SyntheticRegfValue.Sz("ProductName", "Windows 10 Pro"))
                .AddValue(SyntheticRegfValue.Sz("DisplayVersion", "23H2"))
                .AddValue(SyntheticRegfValue.Sz("ReleaseId", "2009"))
                .AddValue(SyntheticRegfValue.Sz("CSDVersion", "Service Pack 1"))
                .AddValue(SyntheticRegfValue.Sz("EditionID", "Professional"))
                .AddValue(SyntheticRegfValue.Sz("InstallationType", "Client"))
                .AddValue(SyntheticRegfValue.Sz("CurrentBuildNumber", "22631"))
                .AddValue(SyntheticRegfValue.Sz("CurrentBuild", "19045"))
                .AddValue(SyntheticRegfValue.Dword("UBR", 4169u))
                .AddValue(SyntheticRegfValue.Qword("InstallTime", unchecked((ulong)installDt.ToFileTimeUtc())))
                .AddValue(SyntheticRegfValue.Dword("InstallDate", 1600000000u))
                .AddValue(SyntheticRegfValue.Sz("RegisteredOwner", "SensitiveOwner"))
                .AddValue(SyntheticRegfValue.Sz("RegisteredOrganization", "SensitiveOrg"));
            sw.WriteTo(Path.Combine(cfgDir, "SOFTWARE"));

            var sys = new SyntheticRegfBuilder();
            sys.Root.EnsurePath("Select")
                .AddValue(SyntheticRegfValue.Dword("Current", 2u));
            sys.Root.EnsurePath(@"ControlSet001\Control\ComputerName\ComputerName")
                .AddValue(SyntheticRegfValue.Sz("ComputerName", "DECOY-CS1"));
            sys.Root.EnsurePath(@"ControlSet001\Control\Session Manager\Environment")
                .AddValue(SyntheticRegfValue.Sz("PROCESSOR_ARCHITECTURE", "x86"));
            sys.Root.EnsurePath(@"ControlSet001\Control\TimeZoneInformation")
                .AddValue(SyntheticRegfValue.Sz("TimeZoneKeyName", "UTC"))
                .AddValue(SyntheticRegfValue.Dword("ActiveTimeBias", 0u));
            sys.Root.EnsurePath(@"ControlSet001\Control\Windows")
                .AddValue(SyntheticRegfValue.Binary("ShutdownTime", FileTimeToBytesLE(decoyShutdownDt)));

            sys.Root.EnsurePath(@"ControlSet002\Control\ComputerName\ComputerName")
                .AddValue(SyntheticRegfValue.Sz("ComputerName", "WORKSTATION-22"));
            sys.Root.EnsurePath(@"ControlSet002\Control\Session Manager\Environment")
                .AddValue(SyntheticRegfValue.Sz("PROCESSOR_ARCHITECTURE", "AMD64"));
            sys.Root.EnsurePath(@"ControlSet002\Control\TimeZoneInformation")
                .AddValue(SyntheticRegfValue.Sz("TimeZoneKeyName", "Taipei Standard Time"))
                .AddValue(SyntheticRegfValue.Sz("StandardName", "Fallback TZ"))
                .AddValue(SyntheticRegfValue.Dword("ActiveTimeBias", unchecked((uint)-480)));
            sys.Root.EnsurePath(@"ControlSet002\Control\Windows")
                .AddValue(SyntheticRegfValue.Binary("ShutdownTime", FileTimeToBytesLE(shutdownDt)));
            sys.WriteTo(Path.Combine(cfgDir, "SYSTEM"));

            string zipPath = Path.Combine(root, "tree_full.zip");
            ZipFile.CreateFromDirectory(treeDir, zipPath);

            CaseData cFolder = null;
            CaseData cZip = null;
            try
            {
                cFolder = CaseManager.LoadCaseFromFolder(treeDir);
                cZip = CaseManager.LoadCase(zipPath);

                CaseData[] cases = { cFolder, cZip };
                for (int i = 0; i < cases.Length; i++)
                {
                    CaseData c = cases[i];
                    string label = i == 0 ? "folder" : "zip";
                    WindowsHostInfo h = c.WindowsHost;
                    if (h == null)
                        return LogFailCheck(log, "VerifyWindowsHostTreeFull", label + ": WindowsHost was null");
                    bool ok =
                        h.Source == WindowsHostInfo.SourceTreeRegistry &&
                        h.ComputerName == "WORKSTATION-22" &&
                        h.ProductName == "Windows 10 Pro" &&
                        h.DisplayVersion == "23H2" &&
                        h.EditionId == "Professional" &&
                        h.InstallationType == "Client" &&
                        h.CurrentBuild == "22631" &&
                        h.Ubr.HasValue && h.Ubr.Value == 4169 &&
                        h.InstallTimeUtc == "2024-03-15T12:34:56Z" &&
                        h.Architecture == "AMD64" &&
                        h.TimeZone == "Taipei Standard Time" &&
                        h.ActiveTimeBiasMinutes.HasValue && h.ActiveTimeBiasMinutes.Value == -480 &&
                        h.LastShutdownUtc == "2026-06-10T08:09:10Z" &&
                        h.Notes != null && h.Notes.Count == 1 &&
                        h.Notes[0] == WindowsHostInfo.Windows11ProductNameNote &&
                        c.Hostname == "WORKSTATION-22";
                    if (!ok)
                        return LogFailCheck(log, "VerifyWindowsHostTreeFull", label + ": field mismatch (host=" + c.Hostname + ", src=" + h.Source + ")");

                    string json = SummaryExport.Serialize(AnalysisCli.BuildHeadlessSummary(c));
                    if (json.IndexOf("SensitiveOwner", StringComparison.Ordinal) >= 0 ||
                        json.IndexOf("SensitiveOrg", StringComparison.Ordinal) >= 0)
                        return LogFailCheck(log, "VerifyWindowsHostTreeFull", label + ": owner/org leaked into summary JSON");
                }
                return true;
            }
            finally
            {
                if (cFolder != null) CaseManager.RemoveCase(cFolder);
                if (cZip != null) CaseManager.RemoveCase(cZip);
            }
        }

        private static bool VerifyWindowsHostTreeFallbacks(string root, StringBuilder log)
        {
            // Fallback 1: CSDVersion, CurrentBuild, InstallDate (Unix seconds), StandardName, missing Select -> ControlSet001, zero UBR/bias.
            string dir1 = Path.Combine(root, "tree_fb1");
            string cfg1 = Path.Combine(dir1, "C", "Windows", "System32", "config");
            Directory.CreateDirectory(cfg1);

            DateTime unixDt = new DateTime(2023, 11, 14, 22, 13, 20, DateTimeKind.Utc);
            uint unixSecs = (uint)(unixDt - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;

            var sw1 = new SyntheticRegfBuilder();
            sw1.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                .AddValue(SyntheticRegfValue.Sz("ProductName", "Windows 7 Enterprise"))
                .AddValue(SyntheticRegfValue.Sz("CSDVersion", "Service Pack 1"))
                .AddValue(SyntheticRegfValue.Sz("CurrentBuild", "7601"))
                .AddValue(SyntheticRegfValue.Dword("UBR", 0u))
                .AddValue(SyntheticRegfValue.Dword("InstallDate", unixSecs));
            sw1.WriteTo(Path.Combine(cfg1, "SOFTWARE"));

            var sys1 = new SyntheticRegfBuilder();
            sys1.Root.EnsurePath(@"ControlSet001\Control\ComputerName\ComputerName")
                .AddValue(SyntheticRegfValue.Sz("ComputerName", "WIN7-FB"));
            sys1.Root.EnsurePath(@"ControlSet001\Control\TimeZoneInformation")
                .AddValue(SyntheticRegfValue.Sz("StandardName", "GMT Standard Time"))
                .AddValue(SyntheticRegfValue.Dword("ActiveTimeBias", 0u));
            sys1.WriteTo(Path.Combine(cfg1, "SYSTEM"));

            // Fallback 2: ReleaseId when DisplayVersion is absent.
            string dir2 = Path.Combine(root, "tree_fb2");
            string cfg2 = Path.Combine(dir2, "C", "Windows", "System32", "config");
            Directory.CreateDirectory(cfg2);
            var sw2 = new SyntheticRegfBuilder();
            sw2.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                .AddValue(SyntheticRegfValue.Sz("ProductName", "Windows 10 Enterprise"))
                .AddValue(SyntheticRegfValue.Sz("ReleaseId", "1909"))
                .AddValue(SyntheticRegfValue.Sz("CSDVersion", "Ignored SP"))
                .AddValue(SyntheticRegfValue.Sz("CurrentBuildNumber", "18363"));
            sw2.WriteTo(Path.Combine(cfg2, "SOFTWARE"));
            var sys2 = new SyntheticRegfBuilder();
            sys2.Root.EnsurePath(@"ControlSet001\Control\ComputerName\ComputerName")
                .AddValue(SyntheticRegfValue.Sz("ComputerName", "WIN10-REL"));
            sys2.WriteTo(Path.Combine(cfg2, "SYSTEM"));

            CaseData c1 = null;
            CaseData c2 = null;
            try
            {
                c1 = CaseManager.LoadCaseFromFolder(dir1);
                WindowsHostInfo h1 = c1.WindowsHost;
                if (h1 == null ||
                    h1.DisplayVersion != "Service Pack 1" ||
                    h1.CurrentBuild != "7601" ||
                    !h1.Ubr.HasValue || h1.Ubr.Value != 0 ||
                    h1.InstallTimeUtc != "2023-11-14T22:13:20Z" ||
                    h1.ComputerName != "WIN7-FB" ||
                    h1.TimeZone != "GMT Standard Time" ||
                    !h1.ActiveTimeBiasMinutes.HasValue || h1.ActiveTimeBiasMinutes.Value != 0 ||
                    // The synthetic SYSTEM hive has no Select key, so the only note is the control-set fallback.
                    !OnlyControlSetFallbackNote(h1.Notes))
                    return LogFailCheck(log, "VerifyWindowsHostTreeFallbacks", "fallback 1 mismatch");

                c2 = CaseManager.LoadCaseFromFolder(dir2);
                WindowsHostInfo h2 = c2.WindowsHost;
                if (h2 == null || h2.DisplayVersion != "1909" || !OnlyControlSetFallbackNote(h2.Notes))
                    return LogFailCheck(log, "VerifyWindowsHostTreeFallbacks", "fallback 2 ReleaseId mismatch");

                return true;
            }
            finally
            {
                if (c1 != null) CaseManager.RemoveCase(c1);
                if (c2 != null) CaseManager.RemoveCase(c2);
            }
        }

        private static bool VerifyWindowsHostTreeHostileAndDirtyLog(string root, StringBuilder log)
        {
            string hostileDir = Path.Combine(root, "tree_hostile");
            string cfgDir = Path.Combine(hostileDir, "C", "Windows", "System32", "config");
            Directory.CreateDirectory(cfgDir);

            DateTime tooEarly = new DateTime(1975, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            var sw = new SyntheticRegfBuilder();
            sw.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                .AddValue(SyntheticRegfValue.Dword("ProductName", 12345u))
                .AddValue(SyntheticRegfValue.Sz("DisplayVersion", new string('V', 300)))
                .AddValue(SyntheticRegfValue.Sz("EditionID", "  Ed\u0001\t\r\n\u202EPro  "))
                .AddValue(SyntheticRegfValue.Sz("InstallationType", new string('A', 300)))
                .AddValue(SyntheticRegfValue.Sz("UBR", "42"))
                .AddValue(SyntheticRegfValue.Qword("InstallTime", unchecked((ulong)tooEarly.ToFileTimeUtc())))
                .AddValue(SyntheticRegfValue.Dword("InstallDate", 100u));
            sw.WriteTo(Path.Combine(cfgDir, "SOFTWARE"));

            var sys = new SyntheticRegfBuilder();
            sys.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            sys.Root.EnsurePath(@"ControlSet001\Control\ComputerName\ComputerName")
                .AddValue(SyntheticRegfValue.Binary("ComputerName", new byte[] { 1, 2, 3, 4 }));
            sys.Root.EnsurePath(@"ControlSet001\Control\Session Manager\Environment")
                .AddValue(SyntheticRegfValue.Sz("PROCESSOR_ARCHITECTURE", "AMD\r\n\u000764"));
            sys.Root.EnsurePath(@"ControlSet001\Control\TimeZoneInformation")
                .AddValue(SyntheticRegfValue.Sz("ActiveTimeBias", "-480"));
            sys.Root.EnsurePath(@"ControlSet001\Control\Windows")
                .AddValue(SyntheticRegfValue.Binary("ShutdownTime", new byte[] { 1, 2, 3, 4 }));
            sys.WriteTo(Path.Combine(cfgDir, "SYSTEM"));

            // Dirty SOFTWARE hive with new-format LOG1 adding DisplayVersion and updating CurrentBuildNumber.
            string dirtyDir = Path.Combine(root, "tree_dirty");
            string dirtyCfg = Path.Combine(dirtyDir, "C", "Windows", "System32", "config");
            Directory.CreateDirectory(dirtyCfg);
            Directory.CreateDirectory(Path.Combine(dirtyDir, "C", "Windows", "Prefetch"));
            File.WriteAllBytes(Path.Combine(dirtyDir, "C", "Windows", "Prefetch", "A.EXE-1.pf"), new byte[] { 1, 2, 3, 4 });

            var dirtyBefore = new SyntheticRegfBuilder { PrimarySequence = 10u, SecondarySequence = 9u };
            dirtyBefore.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                .AddValue(SyntheticRegfValue.Sz("ProductName", "Windows 10 Pro"))
                .AddValue(SyntheticRegfValue.Sz("CurrentBuildNumber", "19044"));
            byte[] sw0 = dirtyBefore.Build();

            var dirtyAfter = new SyntheticRegfBuilder { PrimarySequence = 10u, SecondarySequence = 10u };
            dirtyAfter.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                .AddValue(SyntheticRegfValue.Sz("ProductName", "Windows 10 Pro"))
                .AddValue(SyntheticRegfValue.Sz("DisplayVersion", "22H2"))
                .AddValue(SyntheticRegfValue.Sz("CurrentBuildNumber", "19045"));
            byte[] sw1 = dirtyAfter.Build();

            string dirtySwPath = Path.Combine(dirtyCfg, "SOFTWARE");
            File.WriteAllBytes(dirtySwPath, sw0);
            File.WriteAllBytes(dirtySwPath + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                9u, SyntheticRegfLogBuilder.DiffHivesToEntry(9u, sw0, sw1)));
            string shaBefore = SyntheticRegfLogBuilder.ComputeFileSha256Hex(dirtySwPath);

            CaseData cHostile = null;
            CaseData cDirty = null;
            try
            {
                cHostile = CaseManager.LoadCaseFromFolder(hostileDir);
                WindowsHostInfo h = cHostile.WindowsHost;
                if (h == null ||
                    h.ProductName != null ||
                    h.DisplayVersion == null || h.DisplayVersion.Length != 256 || !h.DisplayVersion.EndsWith("...", StringComparison.Ordinal) ||
                    h.Ubr.HasValue ||
                    h.InstallTimeUtc != null ||
                    h.ComputerName != null ||
                    h.ActiveTimeBiasMinutes.HasValue ||
                    h.LastShutdownUtc != null ||
                    h.EditionId != "EdPro" ||
                    h.InstallationType != null ||
                    h.Architecture != "AMD64" ||
                    h.Notes == null)
                    return LogFailCheck(log, "VerifyWindowsHostTreeHostileAndDirtyLog", "hostile value filtering mismatch");

                string[] expectedNoteKeys = { "ProductName", "InstallationType", "UBR", "InstallTime", "InstallDate", "ComputerName", "ActiveTimeBias", "ShutdownTime" };
                for (int i = 0; i < expectedNoteKeys.Length; i++)
                {
                    string key = expectedNoteKeys[i];
                    if (!h.Notes.Any(n => n.StartsWith(key + ":", StringComparison.Ordinal)))
                        return LogFailCheck(log, "VerifyWindowsHostTreeHostileAndDirtyLog", "missing note for " + key);
                }

                cDirty = CaseManager.LoadCaseFromFolder(dirtyDir);
                string shaAfter = SyntheticRegfLogBuilder.ComputeFileSha256Hex(dirtySwPath);
                if (cDirty.WindowsHost == null ||
                    cDirty.WindowsHost.CurrentBuild != "19045" ||
                    cDirty.WindowsHost.DisplayVersion != "22H2" ||
                    shaBefore != shaAfter)
                    return LogFailCheck(log, "VerifyWindowsHostTreeHostileAndDirtyLog", "dirty hive log replay failed or modified hive");

                return true;
            }
            finally
            {
                if (cHostile != null) CaseManager.RemoveCase(cHostile);
                if (cDirty != null) CaseManager.RemoveCase(cDirty);
            }
        }

        private static bool WindowsHost_MissingHivesAndCacheHit(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectWinHostMissCache_");
            CaseData cSysOnly = null, cSwOnly = null, cNeither = null, cCache1 = null, cCache2 = null;
            try
            {
                // 1. Missing SOFTWARE (SYSTEM only).
                string sysOnlyDir = Path.Combine(root, "sys_only");
                string sysOnlyCfg = Path.Combine(sysOnlyDir, "C", "Windows", "System32", "config");
                Directory.CreateDirectory(sysOnlyCfg);
                var sysOnly = new SyntheticRegfBuilder();
                sysOnly.Root.EnsurePath(@"ControlSet001\Control\ComputerName\ComputerName")
                    .AddValue(SyntheticRegfValue.Sz("ComputerName", "SYS-ONLY"));
                sysOnly.WriteTo(Path.Combine(sysOnlyCfg, "SYSTEM"));

                cSysOnly = CaseManager.LoadCaseFromFolder(sysOnlyDir);
                if (cSysOnly.WindowsHost == null ||
                    cSysOnly.WindowsHost.Source != WindowsHostInfo.SourceTreeRegistry ||
                    cSysOnly.WindowsHost.ComputerName != "SYS-ONLY" ||
                    cSysOnly.WindowsHost.ProductName != null)
                    return LogFailCheck(log, "WindowsHost_MissingHivesAndCacheHit", "SYSTEM-only partial info failed");

                // 2. Missing SYSTEM (SOFTWARE + primary Prefetch artifact so WindowsTree is detected).
                string swOnlyDir = Path.Combine(root, "sw_only");
                string swOnlyCfg = Path.Combine(swOnlyDir, "C", "Windows", "System32", "config");
                Directory.CreateDirectory(swOnlyCfg);
                Directory.CreateDirectory(Path.Combine(swOnlyDir, "C", "Windows", "Prefetch"));
                File.WriteAllBytes(Path.Combine(swOnlyDir, "C", "Windows", "Prefetch", "A.EXE-1.pf"), new byte[] { 1, 2, 3, 4 });
                var swOnly = new SyntheticRegfBuilder();
                swOnly.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                    .AddValue(SyntheticRegfValue.Sz("ProductName", "Windows Server 2022 Standard"));
                swOnly.WriteTo(Path.Combine(swOnlyCfg, "SOFTWARE"));

                cSwOnly = CaseManager.LoadCaseFromFolder(swOnlyDir);
                if (cSwOnly.WindowsHost == null ||
                    cSwOnly.WindowsHost.Source != WindowsHostInfo.SourceTreeRegistry ||
                    cSwOnly.WindowsHost.ProductName != "Windows Server 2022 Standard" ||
                    cSwOnly.WindowsHost.ComputerName != null)
                    return LogFailCheck(log, "WindowsHost_MissingHivesAndCacheHit", "SOFTWARE-only partial info failed");

                // 3. Neither hive -> WindowsHost must be null.
                string neitherDir = Path.Combine(root, "neither");
                Directory.CreateDirectory(Path.Combine(neitherDir, "C", "Windows", "Prefetch"));
                File.WriteAllBytes(Path.Combine(neitherDir, "C", "Windows", "Prefetch", "A.EXE-1.pf"), new byte[] { 1, 2, 3, 4 });

                cNeither = CaseManager.LoadCaseFromFolder(neitherDir);
                if (cNeither.WindowsHost != null)
                    return LogFailCheck(log, "WindowsHost_MissingHivesAndCacheHit", "expected null WindowsHost when neither hive exists");

                // 4. Fact Store cache hit still yields WindowsHost (load the same tree twice).
                string cacheTreeDir = Path.Combine(root, "cache_tree");
                string cacheStoreDir = Path.Combine(root, "cache_store");
                string cacheCfg = Path.Combine(cacheTreeDir, "C", "Windows", "System32", "config");
                Directory.CreateDirectory(cacheCfg);
                var swCache = new SyntheticRegfBuilder();
                swCache.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                    .AddValue(SyntheticRegfValue.Sz("ProductName", "Windows 10 Enterprise"))
                    .AddValue(SyntheticRegfValue.Sz("DisplayVersion", "22H2"))
                    .AddValue(SyntheticRegfValue.Sz("CurrentBuildNumber", "19045"));
                swCache.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                    .AddValue(SyntheticRegfValue.Sz("TestTool", @"C:\Tools\test.exe"));
                swCache.WriteTo(Path.Combine(cacheCfg, "SOFTWARE"));

                var sysCache = new SyntheticRegfBuilder();
                sysCache.Root.EnsurePath(@"ControlSet001\Control\ComputerName\ComputerName")
                    .AddValue(SyntheticRegfValue.Sz("ComputerName", "CACHE-HOST"));
                sysCache.WriteTo(Path.Combine(cacheCfg, "SYSTEM"));

                cCache1 = CaseManager.LoadCaseFromFolder(cacheTreeDir);
                FactStoreBuildResult b1 = FactStoreBuildCoordinator.Build(cCache1, true, true, cacheStoreDir);
                cCache1.FactStore = b1.Store;
                if (b1.BuildMode != "Full" || !b1.CacheWritten ||
                    cCache1.WindowsHost == null ||
                    cCache1.WindowsHost.ComputerName != "CACHE-HOST" ||
                    b1.Store.Facts.Any(f => (f.Source ?? "").IndexOf("host", StringComparison.OrdinalIgnoreCase) >= 0))
                    return LogFailCheck(log, "WindowsHost_MissingHivesAndCacheHit", "cold cache build check failed (mode=" + b1.BuildMode + ")");

                cCache2 = CaseManager.LoadCaseFromFolder(cacheTreeDir);
                FactStoreBuildResult b2 = FactStoreBuildCoordinator.Build(cCache2, true, true, cacheStoreDir);
                cCache2.FactStore = b2.Store;
                if (b2.BuildMode != "Reused" ||
                    cCache2.WindowsHost == null ||
                    cCache2.WindowsHost.Source != WindowsHostInfo.SourceTreeRegistry ||
                    cCache2.WindowsHost.ComputerName != "CACHE-HOST" ||
                    cCache2.WindowsHost.ProductName != "Windows 10 Enterprise")
                    return LogFailCheck(log, "WindowsHost_MissingHivesAndCacheHit", "cache hit missing WindowsHost (mode=" + b2.BuildMode + ")");

                string hitJson = SummaryExport.Serialize(AnalysisCli.BuildHeadlessSummary(cCache2));
                if (hitJson.IndexOf("\"windows_host\":", StringComparison.Ordinal) < 0 ||
                    hitJson.IndexOf("\"CACHE-HOST\"", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "WindowsHost_MissingHivesAndCacheHit", "cache hit summary JSON missing windows_host");

                return true;
            }
            finally
            {
                if (cSysOnly != null) CaseManager.RemoveCase(cSysOnly);
                if (cSwOnly != null) CaseManager.RemoveCase(cSwOnly);
                if (cNeither != null) CaseManager.RemoveCase(cNeither);
                if (cCache1 != null) CaseManager.RemoveCase(cCache1);
                if (cCache2 != null) CaseManager.RemoveCase(cCache2);
                TryDeleteDir(root);
            }
        }

        private static bool WindowsHost_LiveParsingAndPrecedence(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectWinHostLive_");
            CaseData cLiveFolder = null, cLiveZip = null, cOld = null, cDup = null, cBoth = null, cUac = null;
            try
            {
                // 1. Live system_info.txt with all keys (folder + ZIP).
                string liveDir = Path.Combine(root, "live_case");
                Directory.CreateDirectory(liveDir);
                string liveText = string.Join("\r\n", new[]
                {
                    "Hostname: LIVE-HOST",
                    "OS: Windows 10 Enterprise 23H2 (build 22621.3880)",
                    "computer_name: LIVE-HOST",
                    "product_name: Windows 10 Enterprise",
                    "display_version: 23H2",
                    "edition_id: Enterprise",
                    "installation_type: Client",
                    "current_build: 22621",
                    "ubr: 3880",
                    "install_time_utc: 2024-05-01T00:00:00Z",
                    "architecture: AMD64",
                    "time_zone: Pacific Standard Time",
                    "active_time_bias_minutes: 420",
                    "last_shutdown_utc: 2026-01-01T00:00:00Z",
                    "RegisteredOwner: IgnoredUser",
                    "unknown_extra_key: ignore_me"
                });
                File.WriteAllText(Path.Combine(liveDir, ArtifactNames.SystemInfoTxt), liveText, new UTF8Encoding(false));

                string liveZipPath = Path.Combine(root, "live_case.zip");
                ZipFile.CreateFromDirectory(liveDir, liveZipPath);

                cLiveFolder = CaseManager.LoadCaseFromFolder(liveDir);
                cLiveZip = CaseManager.LoadCase(liveZipPath);
                CaseData[] liveCases = { cLiveFolder, cLiveZip };
                for (int i = 0; i < liveCases.Length; i++)
                {
                    WindowsHostInfo h = liveCases[i].WindowsHost;
                    if (h == null ||
                        h.Source != WindowsHostInfo.SourceLiveRegistry ||
                        h.ComputerName != "LIVE-HOST" ||
                        h.ProductName != "Windows 10 Enterprise" ||
                        h.DisplayVersion != "23H2" ||
                        h.EditionId != "Enterprise" ||
                        h.InstallationType != "Client" ||
                        h.CurrentBuild != "22621" ||
                        !h.Ubr.HasValue || h.Ubr.Value != 3880 ||
                        h.InstallTimeUtc != "2024-05-01T00:00:00Z" ||
                        h.Architecture != "AMD64" ||
                        h.TimeZone != "Pacific Standard Time" ||
                        !h.ActiveTimeBiasMinutes.HasValue || h.ActiveTimeBiasMinutes.Value != 420 ||
                        h.LastShutdownUtc != null ||
                        h.Notes == null || h.Notes.Count != 1 || h.Notes[0] != WindowsHostInfo.Windows11ProductNameNote ||
                        liveCases[i].Hostname != "LIVE-HOST")
                        return LogFailCheck(log, "WindowsHost_LiveParsingAndPrecedence", "live parse mismatch idx=" + i);
                }

                // 2. Old two-line system_info.txt -> WindowsHost stays null.
                string oldDir = Path.Combine(root, "old_case");
                Directory.CreateDirectory(oldDir);
                File.WriteAllText(
                    Path.Combine(oldDir, ArtifactNames.SystemInfoTxt),
                    "Hostname: LEGACY-PC\r\nOS: Microsoft Windows NT 6.2.9200.0\r\n",
                    new UTF8Encoding(false));
                cOld = CaseManager.LoadCaseFromFolder(oldDir);
                if (cOld.WindowsHost != null || cOld.Hostname != "LEGACY-PC")
                    return LogFailCheck(log, "WindowsHost_LiveParsingAndPrecedence", "legacy two-line system_info should leave WindowsHost null");

                // 3. Duplicate key -> first wins.
                string dupDir = Path.Combine(root, "dup_case");
                Directory.CreateDirectory(dupDir);
                File.WriteAllText(
                    Path.Combine(dupDir, ArtifactNames.SystemInfoTxt),
                    string.Join("\r\n", new[]
                    {
                        "Hostname: DUP-PC",
                        "OS: Test",
                        "product_name: First Product",
                        "product_name: Second Product",
                        "ubr: 100",
                        "ubr: 200",
                        "active_time_bias_minutes: -60",
                        "active_time_bias_minutes: 300"
                    }),
                    new UTF8Encoding(false));
                cDup = CaseManager.LoadCaseFromFolder(dupDir);
                if (cDup.WindowsHost == null ||
                    cDup.WindowsHost.ProductName != "First Product" ||
                    !cDup.WindowsHost.Ubr.HasValue || cDup.WindowsHost.Ubr.Value != 100 ||
                    !cDup.WindowsHost.ActiveTimeBiasMinutes.HasValue || cDup.WindowsHost.ActiveTimeBiasMinutes.Value != -60)
                    return LogFailCheck(log, "WindowsHost_LiveParsingAndPrecedence", "duplicate key first-wins failed");

                // 4. Tree with valid hives and a planted root system_info.txt -> tree hives win; forged root file ignored.
                string bothDir = Path.Combine(root, "tree_with_forged_root_sysinfo");
                string bothCfg = Path.Combine(bothDir, "C", "Windows", "System32", "config");
                Directory.CreateDirectory(bothCfg);
                var swTree = new SyntheticRegfBuilder();
                swTree.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                    .AddValue(SyntheticRegfValue.Sz("ProductName", "Windows Server 2019 Datacenter"));
                swTree.WriteTo(Path.Combine(bothCfg, "SOFTWARE"));
                var sysTree = new SyntheticRegfBuilder();
                sysTree.Root.EnsurePath(@"ControlSet001\Control\ComputerName\ComputerName")
                    .AddValue(SyntheticRegfValue.Sz("ComputerName", "TREE-HOST"));
                sysTree.WriteTo(Path.Combine(bothCfg, "SYSTEM"));

                File.WriteAllText(
                    Path.Combine(bothDir, ArtifactNames.SystemInfoTxt),
                    "Hostname: FORGED\r\nOS: X\r\ncomputer_name: FORGED\r\nproduct_name: X\r\n",
                    new UTF8Encoding(false));
                cBoth = CaseManager.LoadCaseFromFolder(bothDir);
                if (cBoth.WindowsTree == null ||
                    cBoth.WindowsHost == null ||
                    cBoth.WindowsHost.Source != WindowsHostInfo.SourceTreeRegistry ||
                    cBoth.WindowsHost.ComputerName != "TREE-HOST" ||
                    cBoth.WindowsHost.ProductName != "Windows Server 2019 Datacenter" ||
                    cBoth.Hostname != "TREE-HOST")
                    return LogFailCheck(log, "WindowsHost_LiveParsingAndPrecedence", "tree must ignore planted root system_info.txt");

                // 5. UAC case with derived system_info.txt ("Architecture: x86_64") -> WindowsHost stays null.
                string uacDir = Path.Combine(root, "uac_case");
                Directory.CreateDirectory(uacDir);
                File.WriteAllText(
                    Path.Combine(uacDir, "uac.log"),
                    string.Join("\n", new[]
                    {
                        "2026-06-01 00:00:00 UTC INF Unix-like Artifacts Collector (UAC)",
                        "2026-06-01 00:00:00 UTC INF UAC version: 2.9.0",
                        "2026-06-01 00:00:00 UTC INF Operating system: linux",
                        "2026-06-01 00:00:00 UTC INF System architecture: x86_64",
                        "2026-06-01 00:00:00 UTC INF Hostname: linux-box"
                    }) + "\n",
                    new UTF8Encoding(false));
                cUac = CaseManager.LoadCaseFromFolder(uacDir);
                if (cUac.UacEvidence == null || !cUac.UacEvidence.IsUac || cUac.WindowsHost != null)
                    return LogFailCheck(log, "WindowsHost_LiveParsingAndPrecedence", "UAC case must not populate WindowsHost");

                return true;
            }
            finally
            {
                if (cLiveFolder != null) CaseManager.RemoveCase(cLiveFolder);
                if (cLiveZip != null) CaseManager.RemoveCase(cLiveZip);
                if (cOld != null) CaseManager.RemoveCase(cOld);
                if (cDup != null) CaseManager.RemoveCase(cDup);
                if (cBoth != null) CaseManager.RemoveCase(cBoth);
                if (cUac != null) CaseManager.RemoveCase(cUac);
                TryDeleteDir(root);
            }
        }

        // The windows_host object of a summary JSON (it has no nested objects), or null when absent.
        // Synthetic SYSTEM hives without a Select key get exactly one note: the control-set fallback.
        private static bool OnlyControlSetFallbackNote(List<string> notes)
        {
            return notes != null && notes.Count == 1 &&
                notes[0].StartsWith(@"Select\Current missing or out of range", StringComparison.Ordinal);
        }

        private static string WindowsHostJsonObject(string json)
        {
            if (json == null) return null;
            int start = json.IndexOf("\"windows_host\":{", StringComparison.Ordinal);
            if (start < 0) return null;
            int end = json.IndexOf('}', start);
            return end < 0 ? json.Substring(start) : json.Substring(start, end - start + 1);
        }

        private static bool WindowsHost_CollectorFormattingAndSummaryJson(StringBuilder log)
        {
            // 1. Collector dictionary formatting (no real registry needed).
            var fields = new Dictionary<string, string>(StringComparer.Ordinal);
            fields["computer_name"] = "LIVE\r\nHOST\t01";
            fields["product_name"] = "Windows 10\nPro\u0007";
            fields["display_version"] = "22H2";
            fields["edition_id"] = "Professional";
            fields["installation_type"] = "Client";
            fields["current_build"] = "19045";
            fields["ubr"] = "0";
            fields["install_time_utc"] = "2024-01-02T03:04:05Z";
            fields["architecture"] = "AMD64";
            fields["time_zone"] = new string('T', 300);
            fields["active_time_bias_minutes"] = "0";
            fields["last_shutdown_utc"] = "2026-01-01T00:00:00Z";
            fields["RegisteredOwner"] = "DoNotEmit";
            fields["unknown_field"] = "DoNotEmit";

            List<string> lines = WindowsHostInfo.FormatFieldLines(fields);
            if (lines.Count != 11)
                return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "expected 11 formatted field lines, got " + lines.Count);
            for (int i = 0; i < lines.Count; i++)
            {
                if (lines[i].IndexOf('\r') >= 0 || lines[i].IndexOf('\n') >= 0)
                    return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "newline survived sanitization in line " + i);
                if (lines[i].StartsWith("RegisteredOwner", StringComparison.OrdinalIgnoreCase) ||
                    lines[i].StartsWith("last_shutdown_utc", StringComparison.OrdinalIgnoreCase) ||
                    lines[i].StartsWith("unknown_field", StringComparison.OrdinalIgnoreCase))
                    return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "disallowed key emitted: " + lines[i]);
            }
            if (!lines.Contains("computer_name: LIVEHOST01") ||
                !lines.Contains("product_name: Windows 10Pro") ||
                !lines.Contains("edition_id: Professional") ||
                !lines.Any(l => l.StartsWith("time_zone: ", StringComparison.Ordinal) && l.Length == "time_zone: ".Length + 256 && l.EndsWith("...", StringComparison.Ordinal)))
                return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "sanitized/cut formatted lines mismatch");

            string osLine = WindowsHostInfo.FormatOsSummaryLine(fields, "Microsoft Windows NT 6.2.9200.0");
            if (osLine != "Windows 10Pro 22H2 (build 19045.0)")
                return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "unexpected OS line: " + osLine);

            var win11Fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                { "product_name", "Windows 10 Pro" }, { "display_version", "23H2" },
                { "current_build", "22631" }, { "ubr", "6199" }
            };
            string win11Line = WindowsHostInfo.FormatOsSummaryLine(win11Fields, "");
            if (win11Line != "Windows 10 Pro 23H2 (build 22631.6199, Windows 11)")
                return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "unexpected Windows 11 OS line: " + win11Line);

            string fallbackOs = WindowsHostInfo.FormatOsSummaryLine(
                new Dictionary<string, string>(StringComparer.Ordinal),
                "Microsoft Windows NT 6.2.9200.0");
            if (fallbackOs != "Microsoft Windows NT 6.2.9200.0")
                return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "fallback OS line failed: " + fallbackOs);

            string content = WindowsHostInfo.FormatSystemInfoContent("LIVE\nHOST", "Fallback", fields);
            string[] splitLines = content.Split(new[] { "\r\n" }, StringSplitOptions.None);
            if (splitLines.Length != 13 ||
                splitLines[0] != "Hostname: LIVEHOST" ||
                splitLines[1] != "OS: Windows 10Pro 22H2 (build 19045.0)")
                return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "FormatSystemInfoContent layout mismatch");

            WindowsHostInfo roundTrip = WindowsHostInfo.TryParseSystemInfoLines(splitLines);
            if (roundTrip == null ||
                roundTrip.Source != WindowsHostInfo.SourceLiveRegistry ||
                roundTrip.ComputerName != "LIVEHOST01" ||
                roundTrip.ProductName != "Windows 10Pro" ||
                !roundTrip.Ubr.HasValue || roundTrip.Ubr.Value != 0 ||
                !roundTrip.ActiveTimeBiasMinutes.HasValue || roundTrip.ActiveTimeBiasMinutes.Value != 0 ||
                roundTrip.LastShutdownUtc != null ||
                roundTrip.Notes != null)
                return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "round-trip parse mismatch");

            // 2. Summary JSON contains windows_host only when set (both AnalysisCli and MainForm paths).
            var withHost = new CaseData { Hostname = "LIVEHOST01", CaseID = "CaseWithHost", WindowsHost = roundTrip };
            var withoutHost = new CaseData { Hostname = "NOHOST", CaseID = "CaseWithoutHost", WindowsHost = null };

            string cliWithJson = SummaryExport.Serialize(AnalysisCli.BuildHeadlessSummary(withHost));
            string cliWithoutJson = SummaryExport.Serialize(AnalysisCli.BuildHeadlessSummary(withoutHost));
            string cliHostObject = WindowsHostJsonObject(cliWithJson);
            if (cliHostObject == null ||
                cliHostObject.IndexOf("\"source\":\"live_registry\"", StringComparison.Ordinal) < 0 ||
                cliHostObject.IndexOf("\"ubr\":0", StringComparison.Ordinal) < 0 ||
                cliHostObject.IndexOf("\"active_time_bias_minutes\":0", StringComparison.Ordinal) < 0 ||
                cliHostObject.IndexOf("\"last_shutdown_utc\"", StringComparison.Ordinal) >= 0 ||
                cliHostObject.IndexOf("\"notes\"", StringComparison.Ordinal) >= 0)
                return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "CLI summary JSON with WindowsHost mismatch: " + (cliHostObject ?? "<no windows_host>"));

            if (cliWithoutJson.IndexOf("\"windows_host\"", StringComparison.Ordinal) >= 0)
                return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "CLI summary JSON emitted windows_host when null");

            MethodInfo buildSummaryMethod = typeof(MainForm).GetMethod(
                "BuildSummaryPayload", BindingFlags.Instance | BindingFlags.NonPublic);
            if (buildSummaryMethod == null)
                return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "MainForm.BuildSummaryPayload not found");

            using (var form = new MainForm())
            {
                var guiWithPayload = (SummaryPayload)buildSummaryMethod.Invoke(form, new object[] { withHost });
                var guiWithoutPayload = (SummaryPayload)buildSummaryMethod.Invoke(form, new object[] { withoutHost });
                string guiWithJson = SummaryExport.Serialize(guiWithPayload);
                string guiWithoutJson = SummaryExport.Serialize(guiWithoutPayload);

                if (guiWithJson.IndexOf("\"windows_host\":{", StringComparison.Ordinal) < 0 ||
                    guiWithJson.IndexOf("\"ubr\":0", StringComparison.Ordinal) < 0 ||
                    guiWithJson.IndexOf("\"active_time_bias_minutes\":0", StringComparison.Ordinal) < 0)
                    return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "GUI summary JSON with WindowsHost mismatch");

                if (guiWithoutJson.IndexOf("\"windows_host\"", StringComparison.Ordinal) >= 0)
                    return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "GUI summary JSON emitted windows_host when null");
            }

            // 3. AI redaction (Basic masks ComputerName without mutating live CaseData; Strict removes windows_host).
            SummaryPayload basicCopy = SummaryExport.CloneForSerialization(AnalysisCli.BuildHeadlessSummary(withHost));
            SummaryPayloadAiRedactor.Apply(basicCopy, "Basic");
            if (basicCopy.WindowsHost == null ||
                basicCopy.WindowsHost.ComputerName != "[redacted]" ||
                withHost.WindowsHost.ComputerName != "LIVEHOST01")
                return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "AI Basic redaction failed or mutated CaseData");

            SummaryPayload strictCopy = SummaryExport.CloneForSerialization(AnalysisCli.BuildHeadlessSummary(withHost));
            SummaryPayloadAiRedactor.Apply(strictCopy, "Strict");
            string strictJson = SummaryExport.Serialize(strictCopy);
            if (strictCopy.WindowsHost != null ||
                strictJson.IndexOf("\"windows_host\"", StringComparison.Ordinal) >= 0)
                return LogFailCheck(log, "WindowsHost_CollectorFormattingAndSummaryJson", "AI Strict redaction did not remove windows_host");

            return true;
        }

        private static byte[] FileTimeToBytesLE(DateTime utc)
        {
            long ft = utc.ToFileTimeUtc();
            var buf = new byte[8];
            SyntheticRegfBuilder.WriteInt64LE(buf, 0, ft);
            return buf;
        }
    }
}
#endif
