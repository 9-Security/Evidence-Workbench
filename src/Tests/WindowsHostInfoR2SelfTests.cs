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
        private static bool WindowsHost_R2_TreeRootIgnoredAndHostnameParsing(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectWinHostR2_1_");
            CaseData cTreeFolder = null, cTreeZip = null, cCollector = null;
            CaseData cDupFolder = null, cDupZip = null, cCtrl = null, cEmpty = null, cMalformed = null;
            try
            {
                // 1. Tree with valid hives and a root system_info.txt containing Hostname: FORGED and product_name: X
                //    -> windows_host.source == "tree_registry", values from hives, hostname not FORGED (folder & ZIP).
                string treeDir = Path.Combine(root, "tree_forged");
                string cfgDir = Path.Combine(treeDir, "C", "Windows", "System32", "config");
                Directory.CreateDirectory(cfgDir);

                var sw = new SyntheticRegfBuilder();
                sw.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                    .AddValue(SyntheticRegfValue.Sz("ProductName", "Windows 10 Enterprise"))
                    .AddValue(SyntheticRegfValue.Sz("CurrentBuildNumber", "19045"));
                sw.WriteTo(Path.Combine(cfgDir, "SOFTWARE"));

                var sys = new SyntheticRegfBuilder();
                sys.Root.EnsurePath(@"ControlSet001\Control\ComputerName\ComputerName")
                    .AddValue(SyntheticRegfValue.Sz("ComputerName", "REAL-TREE-HOST"));
                sys.WriteTo(Path.Combine(cfgDir, "SYSTEM"));

                File.WriteAllText(
                    Path.Combine(treeDir, ArtifactNames.SystemInfoTxt),
                    "Hostname: FORGED\r\nOS: Fake OS\r\nproduct_name: X\r\ncomputer_name: FORGED\r\n",
                    new UTF8Encoding(false));

                string treeZipPath = Path.Combine(root, "tree_forged.zip");
                ZipFile.CreateFromDirectory(treeDir, treeZipPath);

                cTreeFolder = CaseManager.LoadCaseFromFolder(treeDir);
                cTreeZip = CaseManager.LoadCase(treeZipPath);
                CaseData[] treeCases = { cTreeFolder, cTreeZip };
                for (int i = 0; i < treeCases.Length; i++)
                {
                    CaseData c = treeCases[i];
                    if (c.WindowsTree == null ||
                        c.WindowsHost == null ||
                        c.WindowsHost.Source != WindowsHostInfo.SourceTreeRegistry ||
                        c.WindowsHost.ProductName != "Windows 10 Enterprise" ||
                        c.WindowsHost.CurrentBuild != "19045" ||
                        c.WindowsHost.ComputerName != "REAL-TREE-HOST" ||
                        c.Hostname == "FORGED" ||
                        c.Hostname != "REAL-TREE-HOST")
                        return LogFailCheck(log, "WindowsHost_R2_TreeRootIgnoredAndHostnameParsing",
                            "forged root system_info.txt influenced tree case idx=" + i);
                }

                // Non-tree collector output (has collection_coverage.json next to a tree folder -> WindowsTree is null)
                // still reads the collector's own system_info.txt.
                string collectorDir = Path.Combine(root, "collector_with_tree");
                string collectorCfg = Path.Combine(collectorDir, "C", "Windows", "System32", "config");
                Directory.CreateDirectory(collectorCfg);
                sw.WriteTo(Path.Combine(collectorCfg, "SOFTWARE"));
                sys.WriteTo(Path.Combine(collectorCfg, "SYSTEM"));
                File.WriteAllText(Path.Combine(collectorDir, ArtifactNames.CollectionCoverageJson), "{}", new UTF8Encoding(false));
                File.WriteAllText(
                    Path.Combine(collectorDir, ArtifactNames.SystemInfoTxt),
                    "Hostname: COLLECTOR-HOST\r\nOS: Windows 11 Pro\r\nproduct_name: Windows 11 Pro\r\n",
                    new UTF8Encoding(false));
                cCollector = CaseManager.LoadCaseFromFolder(collectorDir);
                if (cCollector.WindowsTree != null ||
                    cCollector.WindowsHost == null ||
                    cCollector.WindowsHost.Source != WindowsHostInfo.SourceLiveRegistry ||
                    cCollector.WindowsHost.ProductName != "Windows 11 Pro" ||
                    cCollector.Hostname != "COLLECTOR-HOST")
                    return LogFailCheck(log, "WindowsHost_R2_TreeRootIgnoredAndHostnameParsing",
                        "collector case did not read its own system_info.txt");

                // 2. Live metadata requires at least one real parsed field (ubr: invalid only -> null).
                if (WindowsHostInfo.TryParseSystemInfoLines(new[] { "ubr: invalid" }) != null)
                    return LogFailCheck(log, "WindowsHost_R2_TreeRootIgnoredAndHostnameParsing",
                        "ubr: invalid alone must return null");
                if (WindowsHostInfo.TryParseSystemInfoLines(new[] { "Hostname: H1", "OS: Win", "ubr: invalid" }) != null)
                    return LogFailCheck(log, "WindowsHost_R2_TreeRootIgnoredAndHostnameParsing",
                        "ubr: invalid with Hostname/OS must return null");
                if (WindowsHostInfo.TryParseSystemInfoLines(new[] { "current_build: bad", "edition_id: bad\\val", "active_time_bias_minutes: 9999" }) != null)
                    return LogFailCheck(log, "WindowsHost_R2_TreeRootIgnoredAndHostnameParsing",
                        "only rejected shape/range fields must return null");

                WindowsHostInfo partialOk = WindowsHostInfo.TryParseSystemInfoLines(new[] { "product_name: Windows 10 Pro", "ubr: invalid" });
                if (partialOk == null || partialOk.ProductName != "Windows 10 Pro" || partialOk.Ubr.HasValue ||
                    partialOk.Notes == null || !partialOk.Notes.Any(n => n.StartsWith("ubr:", StringComparison.Ordinal)))
                    return LogFailCheck(log, "WindowsHost_R2_TreeRootIgnoredAndHostnameParsing",
                        "valid field + invalid ubr should still return object with note");

                string malformedDir = Path.Combine(root, "malformed_live");
                Directory.CreateDirectory(malformedDir);
                File.WriteAllText(
                    Path.Combine(malformedDir, ArtifactNames.SystemInfoTxt),
                    "Hostname: ONLY-BAD-UBR\r\nOS: Test\r\nubr: invalid\r\n",
                    new UTF8Encoding(false));
                cMalformed = CaseManager.LoadCaseFromFolder(malformedDir);
                if (cMalformed.WindowsHost != null || cMalformed.Hostname != "ONLY-BAD-UBR")
                    return LogFailCheck(log, "WindowsHost_R2_TreeRootIgnoredAndHostnameParsing",
                        "malformed system_info.txt should leave WindowsHost null");

                // 3. Hostname line parsing: first occurrence wins, control chars stripped, 63-char cap, empty falls through.
                string dupDir = Path.Combine(root, "dup_hostname");
                Directory.CreateDirectory(dupDir);
                File.WriteAllText(
                    Path.Combine(dupDir, ArtifactNames.SystemInfoTxt),
                    "Hostname: FIRST-HOST\r\nHostname: SECOND-HOST\r\nOS: Test\r\n",
                    new UTF8Encoding(false));
                string dupZip = Path.Combine(root, "dup_hostname.zip");
                ZipFile.CreateFromDirectory(dupDir, dupZip);

                cDupFolder = CaseManager.LoadCaseFromFolder(dupDir);
                cDupZip = CaseManager.LoadCase(dupZip);
                if (cDupFolder.Hostname != "FIRST-HOST" || cDupZip.Hostname != "FIRST-HOST")
                    return LogFailCheck(log, "WindowsHost_R2_TreeRootIgnoredAndHostnameParsing",
                        "duplicate Hostname: did not keep first occurrence in both load paths");

                string ctrlDir = Path.Combine(root, "ctrl_hostname");
                Directory.CreateDirectory(ctrlDir);
                File.WriteAllText(
                    Path.Combine(ctrlDir, ArtifactNames.SystemInfoTxt),
                    "Hostname:  CTRL\u0007\t\u001F\u202EHOST  \r\nHostname: IGNORED\r\n",
                    new UTF8Encoding(false));
                cCtrl = CaseManager.LoadCaseFromFolder(ctrlDir);
                if (cCtrl.Hostname != "CTRLHOST")
                    return LogFailCheck(log, "WindowsHost_R2_TreeRootIgnoredAndHostnameParsing",
                        "Hostname control-char sanitization failed: " + (cCtrl.Hostname ?? "<null>"));

                string long80 = new string('H', 80);
                string capped = CaseManager.ParseHostnameFromSystemInfoLines(new[] { "Hostname: " + long80 });
                if (capped == null || capped.Length != 63 || !capped.EndsWith("...", StringComparison.Ordinal))
                    return LogFailCheck(log, "WindowsHost_R2_TreeRootIgnoredAndHostnameParsing",
                        "Hostname 63-char cap failed (len=" + (capped == null ? -1 : capped.Length) + ")");

                string exact63 = new string('K', 63);
                if (CaseManager.ParseHostnameFromSystemInfoLines(new[] { "\uFEFFHostname: " + exact63 }) != exact63)
                    return LogFailCheck(log, "WindowsHost_R2_TreeRootIgnoredAndHostnameParsing",
                        "exact 63-char BOM Hostname failed");

                string emptyDir = Path.Combine(root, "empty_hostname_fallback");
                Directory.CreateDirectory(emptyDir);
                File.WriteAllText(
                    Path.Combine(emptyDir, ArtifactNames.SystemInfoTxt),
                    "Hostname:   \u0007 \r\nHostname: SHOULD-NOT-WIN\r\ncomputer_name: COMP-FALLBACK\r\n",
                    new UTF8Encoding(false));
                cEmpty = CaseManager.LoadCaseFromFolder(emptyDir);
                if (cEmpty.Hostname != "COMP-FALLBACK")
                    return LogFailCheck(log, "WindowsHost_R2_TreeRootIgnoredAndHostnameParsing",
                        "empty first Hostname: did not fall through to next source: " + (cEmpty.Hostname ?? "<null>"));

                return true;
            }
            finally
            {
                if (cTreeFolder != null) CaseManager.RemoveCase(cTreeFolder);
                if (cTreeZip != null) CaseManager.RemoveCase(cTreeZip);
                if (cCollector != null) CaseManager.RemoveCase(cCollector);
                if (cDupFolder != null) CaseManager.RemoveCase(cDupFolder);
                if (cDupZip != null) CaseManager.RemoveCase(cDupZip);
                if (cCtrl != null) CaseManager.RemoveCase(cCtrl);
                if (cEmpty != null) CaseManager.RemoveCase(cEmpty);
                if (cMalformed != null) CaseManager.RemoveCase(cMalformed);
                TryDeleteDir(root);
            }
        }

        private static bool WindowsHost_R2_BasicAiRedactionAllTextFields(StringBuilder log)
        {
            var hostInfo = new WindowsHostInfo
            {
                Source = WindowsHostInfo.SourceLiveRegistry,
                ComputerName = "FINANCE-WS01",
                ProductName = @"C:\Users\Alice\Confidential",
                DisplayVersion = @"10.20.30.40 D:\Projects\Alpha",
                EditionId = @"\\internal-server\finance",
                InstallationType = "Client admin@corp.example",
                CurrentBuild = "192.168.1.50",
                Ubr = 123,
                InstallTimeUtc = "2024-03-15T12:34:56Z",
                Architecture = "/home/alice/bin",
                TimeZone = "%USERPROFILE% UTC",
                ActiveTimeBiasMinutes = -480,
                LastShutdownUtc = null,
                Notes = new List<string> { @"Note 10.0.0.1 C:\Users\Bob\secret" }
            };
            var c = new CaseData { Hostname = "FINANCE-WS01", CaseID = "CaseRedactionR2", WindowsHost = hostInfo };

            SummaryPayload copy = SummaryExport.CloneForSerialization(AnalysisCli.BuildHeadlessSummary(c));
            SummaryPayloadAiRedactor.Apply(copy, "Basic");

            WindowsHostInfo r = copy.WindowsHost;
            if (r == null ||
                r.ComputerName != "[redacted]" ||
                r.ProductName != "[path_redacted]" ||
                r.EditionId != "[path_redacted]" ||
                r.DisplayVersion != "[path_redacted]" ||
                r.InstallationType != "Client [email]" ||
                r.CurrentBuild != "[ipv4]" ||
                r.Architecture != "[path_redacted]" ||
                r.TimeZone != "[env_redacted] UTC" ||
                r.Notes == null || r.Notes.Count != 1 ||
                r.Notes[0] != "Note [ipv4] [path_redacted]" ||
                r.LastShutdownUtc != null)
                return LogFailCheck(log, "WindowsHost_R2_BasicAiRedactionAllTextFields",
                    "Basic AI redaction did not mask all textual windows_host fields");

            string json = SummaryExport.Serialize(copy);
            if (json.IndexOf("Alice", StringComparison.OrdinalIgnoreCase) >= 0 ||
                json.IndexOf("Confidential", StringComparison.OrdinalIgnoreCase) >= 0 ||
                json.IndexOf("internal-server", StringComparison.OrdinalIgnoreCase) >= 0 ||
                json.IndexOf("finance", StringComparison.OrdinalIgnoreCase) >= 0 ||
                json.IndexOf("10.20.30.40", StringComparison.Ordinal) >= 0 ||
                json.IndexOf("admin@corp.example", StringComparison.OrdinalIgnoreCase) >= 0 ||
                json.IndexOf("192.168.1.50", StringComparison.Ordinal) >= 0 ||
                json.IndexOf("Bob", StringComparison.OrdinalIgnoreCase) >= 0)
                return LogFailCheck(log, "WindowsHost_R2_BasicAiRedactionAllTextFields",
                    "sensitive value leaked in Basic AI-redacted JSON");

            // Unset fields must remain null (omitted by EmitDefaultValue = false) and live CaseData must stay unmutated.
            var sparseCase = new CaseData
            {
                Hostname = "SPARSE-HOST",
                CaseID = "CaseSparseR2",
                WindowsHost = new WindowsHostInfo
                {
                    Source = WindowsHostInfo.SourceTreeRegistry,
                    ProductName = @"C:\Users\Alice\Confidential"
                }
            };
            SummaryPayload sparseCopy = SummaryExport.CloneForSerialization(AnalysisCli.BuildHeadlessSummary(sparseCase));
            SummaryPayloadAiRedactor.Apply(sparseCopy, "Basic");
            string sparseJson = WindowsHostJsonObject(SummaryExport.Serialize(sparseCopy));
            if (sparseCopy.WindowsHost == null ||
                sparseCopy.WindowsHost.ProductName != "[path_redacted]" ||
                sparseCopy.WindowsHost.EditionId != null ||
                sparseCopy.WindowsHost.TimeZone != null ||
                sparseJson == null ||
                sparseJson.IndexOf("\"edition_id\"", StringComparison.Ordinal) >= 0 ||
                sparseJson.IndexOf("\"time_zone\"", StringComparison.Ordinal) >= 0)
                return LogFailCheck(log, "WindowsHost_R2_BasicAiRedactionAllTextFields",
                    "null optional windows_host fields were turned into empty strings during Basic redaction");

            if (hostInfo.ProductName != @"C:\Users\Alice\Confidential" ||
                hostInfo.EditionId != @"\\internal-server\finance" ||
                hostInfo.ComputerName != "FINANCE-WS01")
                return LogFailCheck(log, "WindowsHost_R2_BasicAiRedactionAllTextFields",
                    "Basic AI redaction mutated live CaseData.WindowsHost");

            return true;
        }

        private static bool WindowsHost_R3_UncSpacesSelectCurrentUacHostname(StringBuilder log)
        {
            const string name = "WindowsHost_R3_UncSpacesSelectCurrentUacHostname";

            // UNC path whose share and folder names contain spaces is masked as a whole.
            var copy = SummaryExport.CloneForSerialization(AnalysisCli.BuildHeadlessSummary(new CaseData
            {
                Hostname = "H1", CaseID = "CaseUncSpaces",
                WindowsHost = new WindowsHostInfo
                {
                    Source = WindowsHostInfo.SourceTreeRegistry,
                    ProductName = @"\\files01\Finance Department\Q4 Plans\Confidential Budget",
                    TimeZone = @"Zone C:\Users\Alice Smith\x",
                    Notes = new List<string> { @"copied \\srv\share\a.txt to C:\x", @"\\srv\share\a.txt. Access denied." }
                }
            }));
            SummaryPayloadAiRedactor.Apply(copy, "Basic");
            string json = SummaryExport.Serialize(copy);
            if (copy.WindowsHost == null || copy.WindowsHost.ProductName != "[path_redacted]" ||
                json.IndexOf("Department", StringComparison.Ordinal) >= 0 ||
                json.IndexOf("Confidential", StringComparison.Ordinal) >= 0)
                return LogFailCheck(log, name, "UNC path with spaces not fully masked: " +
                    (copy.WindowsHost != null ? copy.WindowsHost.ProductName : "null"));
            if (copy.WindowsHost.TimeZone != "[path_redacted]" || json.IndexOf("Smith", StringComparison.Ordinal) >= 0)
                return LogFailCheck(log, name, "drive path with spaces in a host claim not masked: " + copy.WindowsHost.TimeZone);
            // Notes use the shared pattern: each path is masked and the text around it is kept.
            if (copy.WindowsHost.Notes == null || copy.WindowsHost.Notes.Count != 2 ||
                copy.WindowsHost.Notes[0] != "copied [path_redacted] to [path_redacted]" ||
                copy.WindowsHost.Notes[1] != "[path_redacted] Access denied.")
                return LogFailCheck(log, name, "shared path masking changed: " +
                    (copy.WindowsHost.Notes == null ? "null" : string.Join(" | ", copy.WindowsHost.Notes.ToArray())));

            // UAC hostnames keep the DNS limit; Windows names keep the 63-character cap.
            string fqdn = new string('a', 60) + "." + new string('b', 60) + ".example.internal";
            if (CaseManager.ParseHostnameFromSystemInfoLines(new[] { "Hostname: " + fqdn }, CaseManager.MaxUacHostnameChars) != fqdn)
                return LogFailCheck(log, name, "UAC FQDN was cut");
            if (CaseManager.ParseHostnameFromSystemInfoLines(new[] { "Hostname: " + fqdn }).Length != WindowsHostInfo.MaxComputerNameChars)
                return LogFailCheck(log, name, "Windows hostname cap changed");

            // A Select\Current that is not a 4-byte REG_DWORD gets a note; the control set stays the shared choice.
            string root = CreateTempDir("IRCollectWinHostR3_");
            CaseData c = null;
            try
            {
                string dir = Path.Combine(root, "tree_select");
                string cfg = Path.Combine(dir, "C", "Windows", "System32", "config");
                Directory.CreateDirectory(cfg);
                var sw = new SyntheticRegfBuilder();
                sw.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                    .AddValue(SyntheticRegfValue.Sz("ProductName", "Windows 10 Pro"));
                sw.WriteTo(Path.Combine(cfg, "SOFTWARE"));
                var sys = new SyntheticRegfBuilder();
                sys.Root.EnsurePath("Select")
                    .AddValue(new SyntheticRegfValue { Name = "Current", Type = RegfValueType.Dword, Data = new byte[] { 2, 0, 0, 0, 0, 0, 0, 0 } });
                sys.Root.EnsurePath(@"ControlSet001\Control\ComputerName\ComputerName")
                    .AddValue(SyntheticRegfValue.Sz("ComputerName", "SET-ONE"));
                sys.Root.EnsurePath(@"ControlSet002\Control\ComputerName\ComputerName")
                    .AddValue(SyntheticRegfValue.Sz("ComputerName", "SET-TWO"));
                sys.WriteTo(Path.Combine(cfg, "SYSTEM"));

                c = CaseManager.LoadCaseFromFolder(dir);
                WindowsHostInfo h = c.WindowsHost;
                if (h == null || h.Notes == null ||
                    !h.Notes.Any(n => n.StartsWith(@"Select\Current:", StringComparison.Ordinal)))
                    return LogFailCheck(log, name, "malformed Select\\Current has no note");
                // The control set is the shared resolver's choice (it reads the first 4 bytes: 2), as the facts use.
                bool usedFallback;
                string expectedSet;
                RegfHive sysHive; RegfOpenStatus st; string err;
                if (!TreeRegistryFacts.TryOpenHive(Path.Combine(cfg, "SYSTEM"), out sysHive, out st, out err))
                    return LogFailCheck(log, name, "test SYSTEM hive did not open");
                using (sysHive) expectedSet = TreeRegistryFacts.ResolveCurrentControlSet(sysHive, out usedFallback);
                string expectedName = expectedSet == "ControlSet002" ? "SET-TWO" : "SET-ONE";
                if (h.ComputerName != expectedName)
                    return LogFailCheck(log, name, "host info used another control set than the facts: " + h.ComputerName + " vs " + expectedSet);
            }
            finally
            {
                if (c != null) CaseManager.RemoveCase(c);
                TryDeleteDir(root);
            }
            return true;
        }

        private static bool WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut(StringBuilder log)
        {
            // 1. Live REG_SZ NUL-cut helper (embedded, trailing, leading NUL).
            if (WindowsHostInfo.SanitizeRegistryString("Windows 10 Pro\0HIDDEN") != "Windows 10 Pro" ||
                WindowsHostInfo.SanitizeRegistryString("Windows 10 Pro\0") != "Windows 10 Pro" ||
                WindowsHostInfo.SanitizeRegistryString("\0HIDDEN") != null ||
                WindowsHostInfo.SanitizeRegistryString("  AMD\u000764 \0EVIL!@#") != "AMD64")
                return LogFailCheck(log, "WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut",
                    "SanitizeRegistryString NUL cutting failed");

            string nulCapped = WindowsHostInfo.SanitizeRegistryString(new string('C', 80) + "\0IGNORED", WindowsHostInfo.MaxComputerNameChars);
            if (nulCapped == null || nulCapped.Length != 63 || !nulCapped.EndsWith("...", StringComparison.Ordinal))
                return LogFailCheck(log, "WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut",
                    "SanitizeRegistryString 63-char cap failed");

            // 2. Text parser shape/range boundaries (valid and invalid).
            string token64 = new string('A', 64);
            string token65 = new string('A', 65);
            string comp80 = new string('N', 80);

            WindowsHostInfo validBounds = WindowsHostInfo.TryParseSystemInfoLines(new[]
            {
                "computer_name: " + comp80,
                "current_build: 123456",
                "architecture: x86_64",
                "edition_id: " + token64,
                "installation_type: Server Core",
                "ubr: 1000000",
                "active_time_bias_minutes: -1440"
            });
            if (validBounds == null ||
                validBounds.ComputerName == null || validBounds.ComputerName.Length != 63 || !validBounds.ComputerName.EndsWith("...", StringComparison.Ordinal) ||
                validBounds.CurrentBuild != "123456" ||
                validBounds.Architecture != "x86_64" ||
                validBounds.EditionId != token64 ||
                validBounds.InstallationType != "Server Core" ||
                !validBounds.Ubr.HasValue || validBounds.Ubr.Value != 1000000 ||
                !validBounds.ActiveTimeBiasMinutes.HasValue || validBounds.ActiveTimeBiasMinutes.Value != -1440 ||
                validBounds.Notes != null)
                return LogFailCheck(log, "WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut",
                    "valid shape/range boundary text parse failed");

            WindowsHostInfo validPosBias = WindowsHostInfo.TryParseSystemInfoLines(new[]
            {
                "current_build: 0",
                "active_time_bias_minutes: 1440"
            });
            if (validPosBias == null || validPosBias.CurrentBuild != "0" ||
                !validPosBias.ActiveTimeBiasMinutes.HasValue || validPosBias.ActiveTimeBiasMinutes.Value != 1440 ||
                validPosBias.Notes != null)
                return LogFailCheck(log, "WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut",
                    "valid +1440 bias / 1-digit build failed");

            WindowsHostInfo badShapes = WindowsHostInfo.TryParseSystemInfoLines(new[]
            {
                "product_name: Windows 10 Pro",
                "current_build: 1234567",
                "architecture: AMD64/bad",
                "edition_id: " + token65,
                "installation_type: Client;drop",
                "ubr: 1000001",
                "active_time_bias_minutes: 1441"
            });
            if (badShapes == null ||
                badShapes.ProductName != "Windows 10 Pro" ||
                badShapes.CurrentBuild != null ||
                badShapes.Architecture != null ||
                badShapes.EditionId != null ||
                badShapes.InstallationType != null ||
                badShapes.Ubr.HasValue ||
                badShapes.ActiveTimeBiasMinutes.HasValue ||
                badShapes.Notes == null)
                return LogFailCheck(log, "WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut",
                    "invalid text shape/range values were not skipped");

            string[] badTextKeys = { "current_build", "architecture", "edition_id", "installation_type", "ubr", "active_time_bias_minutes" };
            for (int i = 0; i < badTextKeys.Length; i++)
            {
                string key = badTextKeys[i];
                if (!badShapes.Notes.Any(n => n.StartsWith(key + ":", StringComparison.Ordinal)))
                    return LogFailCheck(log, "WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut",
                        "missing text shape/range note for " + key);
            }

            WindowsHostInfo badNeg = WindowsHostInfo.TryParseSystemInfoLines(new[]
            {
                "product_name: Windows 10 Pro",
                "current_build: 22631a",
                "ubr: -1",
                "active_time_bias_minutes: -1441"
            });
            if (badNeg == null || badNeg.CurrentBuild != null || badNeg.Ubr.HasValue || badNeg.ActiveTimeBiasMinutes.HasValue ||
                badNeg.Notes == null || badNeg.Notes.Count != 3)
                return LogFailCheck(log, "WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut",
                    "non-digit build / negative UBR / -1441 bias not skipped with notes");

            // 3. Tree hive reader: value shapes, ranges, 63-char computer_name, CurrentBuild fallback,
            //    and strict 4-byte REG_DWORD (rejecting REG_DWORD_BIG_ENDIAN and non-4-byte REG_DWORD).
            string root = CreateTempDir("IRCollectWinHostR2_5_");
            CaseData cTreeBad = null, cTreeDword = null;
            try
            {
                string badDir = Path.Combine(root, "tree_shapes");
                string badCfg = Path.Combine(badDir, "C", "Windows", "System32", "config");
                Directory.CreateDirectory(badCfg);

                var swBad = new SyntheticRegfBuilder();
                swBad.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                    .AddValue(SyntheticRegfValue.Sz("ProductName", "Windows 10 Pro"))
                    .AddValue(SyntheticRegfValue.Sz("CurrentBuildNumber", "22631-bad"))
                    .AddValue(SyntheticRegfValue.Sz("CurrentBuild", "19045"))
                    .AddValue(SyntheticRegfValue.Sz("EditionID", @"\\internal-server\finance"))
                    .AddValue(SyntheticRegfValue.Sz("InstallationType", token65))
                    .AddValue(SyntheticRegfValue.Dword("UBR", 1000001u));
                swBad.WriteTo(Path.Combine(badCfg, "SOFTWARE"));

                var sysBad = new SyntheticRegfBuilder();
                sysBad.Root.EnsurePath(@"ControlSet001\Control\ComputerName\ComputerName")
                    .AddValue(SyntheticRegfValue.Sz("ComputerName", comp80));
                sysBad.Root.EnsurePath(@"ControlSet001\Control\Session Manager\Environment")
                    .AddValue(SyntheticRegfValue.Sz("PROCESSOR_ARCHITECTURE", "AMD64!"));
                sysBad.Root.EnsurePath(@"ControlSet001\Control\TimeZoneInformation")
                    .AddValue(SyntheticRegfValue.Dword("ActiveTimeBias", unchecked((uint)-1441)));
                sysBad.WriteTo(Path.Combine(badCfg, "SYSTEM"));

                cTreeBad = CaseManager.LoadCaseFromFolder(badDir);
                WindowsHostInfo hBad = cTreeBad.WindowsHost;
                if (hBad == null ||
                    hBad.CurrentBuild != "19045" ||
                    hBad.EditionId != null ||
                    hBad.InstallationType != null ||
                    hBad.Ubr.HasValue ||
                    hBad.Architecture != null ||
                    hBad.ActiveTimeBiasMinutes.HasValue ||
                    hBad.ComputerName == null || hBad.ComputerName.Length != 63 || !hBad.ComputerName.EndsWith("...", StringComparison.Ordinal) ||
                    hBad.Notes == null)
                    return LogFailCheck(log, "WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut",
                        "tree shape/range/cap checks mismatch");

                string[] expectedBadTreeKeys = { "CurrentBuildNumber", "EditionID", "InstallationType", "UBR", "PROCESSOR_ARCHITECTURE", "ActiveTimeBias" };
                for (int i = 0; i < expectedBadTreeKeys.Length; i++)
                {
                    string key = expectedBadTreeKeys[i];
                    if (!hBad.Notes.Any(n => n.StartsWith(key + ":", StringComparison.Ordinal)))
                        return LogFailCheck(log, "WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut",
                            "missing tree shape/range note for " + key);
                }

                // Strict REG_DWORD: DwordBigEndian and 8-byte / 2-byte REG_DWORD rejected by host reader only.
                string dwDir = Path.Combine(root, "tree_strict_dword");
                string dwCfg = Path.Combine(dwDir, "C", "Windows", "System32", "config");
                Directory.CreateDirectory(dwCfg);

                var swDw = new SyntheticRegfBuilder();
                swDw.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion")
                    .AddValue(SyntheticRegfValue.Sz("ProductName", "Windows 10 Pro"))
                    .AddValue(SyntheticRegfValue.DwordBE("UBR", 42u))
                    .AddValue(new SyntheticRegfValue { Name = "InstallDate", Type = RegfValueType.Dword, Data = new byte[] { 1, 2 } });
                string swDwPath = Path.Combine(dwCfg, "SOFTWARE");
                swDw.WriteTo(swDwPath);

                var sysDw = new SyntheticRegfBuilder();
                sysDw.Root.EnsurePath(@"ControlSet001\Control\ComputerName\ComputerName")
                    .AddValue(SyntheticRegfValue.Sz("ComputerName", "STRICT-DW"));
                sysDw.Root.EnsurePath(@"ControlSet001\Control\TimeZoneInformation")
                    .AddValue(new SyntheticRegfValue { Name = "ActiveTimeBias", Type = RegfValueType.Dword, Data = new byte[] { 60, 0, 0, 0, 0, 0, 0, 0 } });
                sysDw.WriteTo(Path.Combine(dwCfg, "SYSTEM"));

                cTreeDword = CaseManager.LoadCaseFromFolder(dwDir);
                WindowsHostInfo hDw = cTreeDword.WindowsHost;
                if (hDw == null ||
                    hDw.Ubr.HasValue ||
                    hDw.InstallTimeUtc != null ||
                    hDw.ActiveTimeBiasMinutes.HasValue ||
                    hDw.Notes == null ||
                    !hDw.Notes.Any(n => n.StartsWith("UBR:", StringComparison.Ordinal)) ||
                    !hDw.Notes.Any(n => n.StartsWith("InstallDate:", StringComparison.Ordinal)) ||
                    !hDw.Notes.Any(n => n.StartsWith("ActiveTimeBias:", StringComparison.Ordinal)))
                    return LogFailCheck(log, "WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut",
                        "tree strict REG_DWORD check failed to reject DwordBE or non-4-byte DWORD");

                // Confirm shared RegfValue.TryGetDword still decodes DwordBigEndian unchanged.
                RegfHive rawHive;
                RegfOpenStatus openStatus;
                string openErr;
                if (!TreeRegistryFacts.TryOpenHive(swDwPath, out rawHive, out openStatus, out openErr))
                    return LogFailCheck(log, "WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut", "could not reopen SOFTWARE hive");
                using (rawHive)
                {
                    RegfKey cvKey;
                    RegfValue ubrVal;
                    uint decoded;
                    if (!rawHive.TryOpenKey(@"Microsoft\Windows NT\CurrentVersion", out cvKey) || cvKey == null ||
                        !cvKey.TryFindValue("UBR", out ubrVal) || !ubrVal.TryGetDword(out decoded) || decoded != 42u)
                        return LogFailCheck(log, "WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut",
                            "shared RegfValue.TryGetDword should remain unchanged for DwordBigEndian");
                }

                return true;
            }
            finally
            {
                if (cTreeBad != null) CaseManager.RemoveCase(cTreeBad);
                if (cTreeDword != null) CaseManager.RemoveCase(cTreeDword);
                TryDeleteDir(root);
            }
        }
    }
}
#endif
