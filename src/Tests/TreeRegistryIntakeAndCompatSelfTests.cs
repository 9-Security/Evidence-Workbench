#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using IR_Collect;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    // Verbatim copy of pre-refactor AutorunNormalizer.ToFacts (test-only compatibility reference).
    internal static class FrozenMainAutorunNormalizer
    {
        public const string SourceName = "Autorun";

        public static List<Fact> ToFacts(string autorunsCsvPath)
        {
            var list = new List<Fact>();
            var rows = CorrelationCsvHelper.ReadCsv(autorunsCsvPath);
            for (int i = 0; i < rows.Count; i++)
            {
                var row = rows[i];
                string hive = CorrelationCsvHelper.Get(row, "Hive");
                string keyPath = CorrelationCsvHelper.Get(row, "Path");
                string name = CorrelationCsvHelper.Get(row, "Name");
                string value = CorrelationCsvHelper.Get(row, "Value");

                if (string.IsNullOrWhiteSpace(value)) continue;

                string id = "Autorun_" + i;
                var fact = new Fact(id, DateTime.MinValue, SourceName, "Persist");
                FactTimeMetadata.Apply(fact, FactTimeMetadata.InferTimeKind(SourceName, fact.Time), FactTimeMetadata.InferTimeConfidence(SourceName, fact.Time));
                fact.SourceFile = ArtifactNames.AutorunsRegistryCsv;
                fact.RawRef = ArtifactNames.AutorunsRegistryCsv + ":" + (i + 2);
                fact.ParseLevel = FactProvenanceMetadata.RegistryValueParseLevel;
                fact.Details = value.Length > 500 ? value.Substring(0, 497) + "..." : value;

                fact.AddEntity("RegistryKey", (hive + "\\" + keyPath + "\\" + name).Trim('\\'));
                bool hasPath = value.IndexOf('\\') >= 0 || value.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
                if (hasPath)
                    fact.AddEntity("Path", value.Trim());
                else
                {
                    fact.ParserNote = "Autorun value did not expose a normalizable executable path; raw registry data is preserved in Details.";
                    fact.FallbackUsed = true;
                }

                list.Add(fact);
            }
            return list;
        }
    }

    // Verbatim copy of pre-refactor ServiceNormalizer.ToFacts (test-only compatibility reference).
    internal static class FrozenMainServiceNormalizer
    {
        public const string SourceName = "Service";
        public const string ActionServiceConfigurationObserved = "ServiceConfigurationObserved";

        public static List<Fact> ToFacts(string servicesCsvPath)
        {
            var list = new List<Fact>();
            var rows = CorrelationCsvHelper.ReadCsv(servicesCsvPath);
            for (int i = 0; i < rows.Count; i++)
            {
                var row = rows[i];
                string serviceName = CorrelationCsvHelper.Get(row, "Name");
                string displayName = CorrelationCsvHelper.Get(row, "DisplayName");
                string pathName = CorrelationCsvHelper.Get(row, "PathName");
                string startMode = CorrelationCsvHelper.Get(row, "StartMode");
                string state = CorrelationCsvHelper.Get(row, "State");

                if (string.IsNullOrWhiteSpace(serviceName) && string.IsNullOrWhiteSpace(pathName))
                    continue;

                var fact = new Fact(SourceName + "_" + i.ToString(), DateTime.MinValue, SourceName, ActionServiceConfigurationObserved);
                FactTimeMetadata.Apply(fact, FactTimeMetadata.InferTimeKind(SourceName, fact.Time), FactTimeMetadata.InferTimeConfidence(SourceName, fact.Time));
                fact.SourceFile = ArtifactNames.ServicesCsv;
                fact.RawRef = ArtifactNames.ServicesCsv + ":" + (i + 2);
                fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
                fact.Details = BuildDetails(displayName, startMode, state, pathName);

                AddEntity(fact, "ServiceName", serviceName);
                AddPathEntities(fact, pathName);
                list.Add(fact);
            }
            return list;
        }

        private static string BuildDetails(string displayName, string startMode, string state, string pathName)
        {
            var parts = new List<string>();
            if (!string.IsNullOrWhiteSpace(displayName))
                parts.Add("DisplayName=" + displayName.Trim());
            if (!string.IsNullOrWhiteSpace(startMode))
                parts.Add("StartMode=" + startMode.Trim());
            if (!string.IsNullOrWhiteSpace(state))
                parts.Add("State=" + state.Trim());
            if (!string.IsNullOrWhiteSpace(pathName))
                parts.Add("PathName=" + TrimForDetails(pathName.Trim(), 320));
            return string.Join("; ", parts.ToArray());
        }

        private static string TrimForDetails(string value, int maxLength)
        {
            if (string.IsNullOrWhiteSpace(value) || value.Length <= maxLength)
                return value ?? "";
            return value.Substring(0, maxLength - 3) + "...";
        }

        private static void AddEntity(Fact fact, string type, string value)
        {
            if (fact == null || string.IsNullOrWhiteSpace(value))
                return;
            fact.AddEntity(type, value.Trim());
        }

        private static void AddPathEntities(Fact fact, string pathName)
        {
            if (fact == null || string.IsNullOrWhiteSpace(pathName))
                return;

            string raw = pathName.Trim();
            fact.AddEntity("Path", raw);

            string binaryPath = TryExtractBinaryPath(raw);
            if (!string.IsNullOrWhiteSpace(binaryPath) &&
                !string.Equals(binaryPath, raw, StringComparison.OrdinalIgnoreCase))
                fact.AddEntity("Path", binaryPath);
        }

        private static string TryExtractBinaryPath(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return "";

            string trimmed = value.Trim();
            if (trimmed.StartsWith("\"", StringComparison.Ordinal))
            {
                int endQuote = trimmed.IndexOf('"', 1);
                if (endQuote > 1)
                    return trimmed.Substring(1, endQuote - 1).Trim();
            }

            Match m = Regex.Match(trimmed, @"(?i)^[A-Z]:\\.*?\.(exe|com|cmd|bat|ps1|vbs|js)\b");
            if (m.Success)
                return m.Value.Trim();

            m = Regex.Match(trimmed, @"(?i)^\\\\[^\\]+\\[^\\]+\\.*?\.(exe|com|cmd|bat|ps1|vbs|js)\b");
            if (m.Success)
                return m.Value.Trim();

            return "";
        }
    }
}

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeRegistry_IntakeRulesAndCaps()
        {
            var warnings = new List<string>();

            // Secondary only: SOFTWARE + NTUSER.DAT alone do NOT make a Windows tree.
            var secondaryOnly = new List<EvidenceFile>
            {
                new EvidenceFile { RelPath = "C/Windows/System32/config/SOFTWARE" },
                new EvidenceFile { RelPath = "C/Users/alice/NTUSER.DAT" },
                new EvidenceFile { RelPath = "C/Windows/ServiceProfiles/LocalService/NTUSER.DAT" }
            };
            if (WindowsTreeIntake.Inspect("", secondaryOnly, warnings) != null) return false;

            // Volume choice unaffected: secondary hives + loose $MFT do NOT beat VSS1/C/$MFT.
            warnings.Clear();
            var volFiles = new List<EvidenceFile>
            {
                new EvidenceFile { RelPath = "VSS1/C/$MFT" },
                new EvidenceFile { RelPath = "group/Windows/System32/config/SOFTWARE" },
                new EvidenceFile { RelPath = "group/Users/alice/NTUSER.DAT" },
                new EvidenceFile { RelPath = "group/$MFT" }
            };
            WindowsTree volTree = WindowsTreeIntake.Inspect("", volFiles, warnings);
            if (volTree == null || !volTree.MftPath.Contains("VSS1") || volTree.SoftwareHivePath != null ||
                volTree.UserHives.Count != 0 || !warnings.Any(w => w.Contains("Registry hives on other volumes skipped: 2")))
                return false;

            // Secondary hives must not consume MaxCandidateFolders (64).
            warnings.Clear();
            var candFiles = Enumerable.Range(0, 80)
                .Select(i => new EvidenceFile { RelPath = "C/Users/u" + i + "/NTUSER.DAT" }).ToList();
            string logDir = "C/Windows/System32/winevt/Logs/";
            candFiles.Add(new EvidenceFile { RelPath = logDir + "System.evtx" });
            string movedLog = ArchiveIntake.LongPathFolder + "/" + ArchiveIntake.RelocationKey(logDir + "Security.evtx") + "/Security.evtx";
            candFiles.Add(new EvidenceFile { RelPath = movedLog });
            WindowsTree candTree = WindowsTreeIntake.Inspect("", candFiles, warnings);
            if (candTree == null || candTree.EventLogs.Count != 2) return false;

            // 256 user hive limit + ServiceProfiles + nested NTUSER.DAT ignored + hive logs ignored.
            warnings.Clear();
            var capFiles = Enumerable.Range(0, 260)
                .Select(i => new EvidenceFile { RelPath = "C/Users/user" + i.ToString("000") + "/NTUSER.DAT" }).ToList();
            capFiles.Add(new EvidenceFile { RelPath = "C/Windows/Prefetch/A.EXE-1.pf" });
            capFiles.Add(new EvidenceFile { RelPath = "C/Windows/System32/config/SOFTWARE" });
            capFiles.Add(new EvidenceFile { RelPath = "C/Windows/System32/config/SOFTWARE.LOG1" });
            capFiles.Add(new EvidenceFile { RelPath = "C/Users/user000/NTUSER.DAT.LOG1" });
            capFiles.Add(new EvidenceFile { RelPath = "C/Users/user000/Sub/NTUSER.DAT" });
            WindowsTree capTree = WindowsTreeIntake.Inspect("", capFiles, warnings);
            if (capTree == null || capTree.UserHives.Count != 256 || capTree.SoftwareHivePath == null ||
                !warnings.Any(w => w.Contains("256") && w.Contains("skipped 4")))
                return false;

            // ServiceProfiles and Velociraptor %3A / escaped profile names (decoded once only).
            warnings.Clear();
            var veloFiles = new List<EvidenceFile>
            {
                new EvidenceFile { RelPath = "uploads/auto/D%3A/Windows/System32/config/SYSTEM", SizeBytes = 100 },
                new EvidenceFile { RelPath = "uploads/auto/D%3A/Windows/System32/config/SOFTWARE", SizeBytes = 200 },
                new EvidenceFile { RelPath = "uploads/auto/D%3A/Users/John%20Doe/NTUSER.DAT", SizeBytes = 50 },
                new EvidenceFile { RelPath = "uploads/auto/D%3A/Users/Caf%C3%A9/NTUSER.DAT", SizeBytes = 50 },
                new EvidenceFile { RelPath = "uploads/ntfs/%5C%5C.%5CD%3A/Windows/ServiceProfiles/LocalService/NTUSER.DAT", SizeBytes = 50 }
            };
            WindowsTree veloTree = WindowsTreeIntake.Inspect(@"C:\ev", veloFiles, warnings);
            if (veloTree == null || veloTree.DriveLetter != "D" || veloTree.SoftwareHivePath == null ||
                veloTree.UserHives.Count != 3 ||
                !veloTree.UserHives.Any(u => u.ProfileName == "John Doe") ||
                !veloTree.UserHives.Any(u => u.ProfileName == "Caf\u00E9") ||
                !veloTree.UserHives.Any(u => u.ProfileName == "LocalService"))
                return false;

            // End-to-end ZIP and Folder intake with GuidedHunt firing GH-AUTORUN-001 and GH-SVC-001.
            return VerifyTreeRegistryZipAndFolderEndToEnd();
        }

        private static bool VerifyTreeRegistryZipAndFolderEndToEnd()
        {
            string root = CreateTempDir("IRCollectRegfZip_");
            CaseData zipCase = null;
            CaseData folderCase = null;
            try
            {
                var sw = new SyntheticRegfBuilder();
                sw.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run")
                    .AddValue(SyntheticRegfValue.Sz("EvilRun", @"C:\Users\x\AppData\Roaming\a.exe"));

                var sys = new SyntheticRegfBuilder();
                sys.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
                sys.Root.EnsurePath(@"ControlSet001\Services\EvilSvc")
                    .AddValue(SyntheticRegfValue.Dword("Type", 0x10u))
                    .AddValue(SyntheticRegfValue.Dword("Start", 2u))
                    .AddValue(SyntheticRegfValue.Sz("ImagePath", @"C:\Users\Public\evil.exe"));

                var ntuser = new SyntheticRegfBuilder();
                ntuser.Root.EnsurePath(@"Software\Microsoft\Windows\CurrentVersion\Run")
                    .AddValue(SyntheticRegfValue.Sz("UserRun", @"C:\Tools\ok.exe"));

                string zip = Path.Combine(root, "tree.zip");
                using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
                {
                    WriteTaskZipEntry(archive, "uploads/auto/C%3A/Windows/System32/config/SYSTEM", sys.Build());
                    WriteTaskZipEntry(archive, "uploads/auto/C%3A/Windows/System32/config/SOFTWARE", sw.Build());
                    WriteTaskZipEntry(archive, "uploads/auto/C%3A/Users/John%20Doe/NTUSER.DAT", ntuser.Build());
                }

                zipCase = CaseManager.LoadCase(zip);
                if (!VerifyTreeRegistryCase(zipCase, "John%002520Doe")) return false;

                string folder = Path.Combine(root, "extracted");
                ZipFile.ExtractToDirectory(zip, folder);
                folderCase = CaseManager.LoadCaseFromFolder(folder);
                return VerifyTreeRegistryCase(folderCase, "John Doe");
            }
            finally
            {
                if (zipCase != null) CaseManager.RemoveCase(zipCase);
                if (folderCase != null) CaseManager.RemoveCase(folderCase);
                TryDeleteDir(root);
            }
        }

        private static bool VerifyTreeRegistryCase(CaseData c, string expectedUser)
        {
            if (c == null || c.WindowsTree == null) return false;
            c.FactStore = FactStore.BuildFromCase(c);
            List<Fact> autoruns = c.FactStore.Facts.Where(f => f.Source == "Autorun").ToList();
            List<Fact> services = c.FactStore.Facts.Where(f => f.Source == "Service").ToList();
            if (autoruns.Count != 2 || services.Count != 1) return false;
            if (!autoruns.Any(f => TaskEntity(f, "User") == expectedUser)) return false;

            GuidedHuntResult hunt = GuidedHuntPack.Evaluate(c, true);
            return hunt.RuleMatches.Any(m => m.Id == "GH-AUTORUN-001") &&
                hunt.RuleMatches.Any(m => m.Id == "GH-SVC-001" && m.Severity == "High");
        }

        private static bool TreeRegistry_LiveCompat()
        {
            string root = CreateTempDir("IRCollectRegfLiveCompat_");
            try
            {
                string longAutorunVal = @"C:\Tools\" + new string('a', 510) + ".exe";
                string autorunCsv = Path.Combine(root, ArtifactNames.AutorunsRegistryCsv);
                var arSb = new StringBuilder();
                arSb.AppendLine("Hive,Path,Name,Value");
                arSb.AppendLine(string.Join(",", new[] { "HKEY_LOCAL_MACHINE", @"Software\Microsoft\Windows\CurrentVersion\Run", "Normal", CsvUtils.EscapeField("\"C:\\Program Files\\App, Inc\\app.exe\" --arg \"hello, world\"") }));
                arSb.AppendLine(string.Join(",", new[] { "HKEY_CURRENT_USER", @"Software\Microsoft\Windows\CurrentVersion\Run", "BareExe", CsvUtils.EscapeField("updater.exe") }));
                arSb.AppendLine(@"HKEY_LOCAL_MACHINE,Software\Microsoft\Windows\CurrentVersion\Run,EmptyVal,");
                arSb.AppendLine(string.Join(",", new[] { "HKEY_LOCAL_MACHINE", @"Software\Microsoft\Windows\CurrentVersion\Run", "SpaceVal", CsvUtils.EscapeField("   ") }));
                arSb.AppendLine(string.Join(",", new[] { "HKEY_LOCAL_MACHINE", @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "NonPath", CsvUtils.EscapeField("plain, \"quoted\" value") }));
                arSb.AppendLine(string.Join(",", new[] { "HKEY_LOCAL_MACHINE", @"Software\Microsoft\Windows\CurrentVersion\Run", "LongVal", CsvUtils.EscapeField(longAutorunVal) }));
                File.WriteAllText(autorunCsv, arSb.ToString(), new UTF8Encoding(false));

                List<Fact> expectedAr = FrozenMainAutorunNormalizer.ToFacts(autorunCsv);
                List<Fact> actualAr = AutorunNormalizer.ToFacts(autorunCsv);
                if (expectedAr.Count != 4 || !TaskFactsMatch(expectedAr, actualAr))
                    return false;

                string longSvcPath = @"C:\Program Files\" + new string('s', 340) + @"\svc.exe -run";
                string svcCsv = Path.Combine(root, ArtifactNames.ServicesCsv);
                var svcSb = new StringBuilder();
                svcSb.AppendLine("Node,DisplayName,Name,PathName,StartMode,State");
                svcSb.AppendLine(string.Join(",", new[] { "HOST1", CsvUtils.EscapeField("App, \"Core\" Service"), "AppSvc", CsvUtils.EscapeField("\"C:\\Program Files\\App, Inc\\svc.exe\" -k netsvcs"), "Auto", "Running" }));
                svcSb.AppendLine(string.Join(",", new[] { "HOST1", "Unc Service", "UncSvc", CsvUtils.EscapeField(@"\\srv\share\tool.bat /q"), "Manual", "Stopped" }));
                svcSb.AppendLine("HOST1,NoPathSvc,OnlyName,,Disabled,Stopped");
                svcSb.AppendLine(@"HOST1,NoNameSvc,,C:\Tools\noname.exe,Auto,Running");
                svcSb.AppendLine("HOST1,SkipBoth,,,,Stopped");
                svcSb.AppendLine(string.Join(",", new[] { "HOST1", "LongPathSvc", "LongSvc", CsvUtils.EscapeField(longSvcPath), "Auto", "Running" }));
                File.WriteAllText(svcCsv, svcSb.ToString(), new UTF8Encoding(false));

                List<Fact> expectedSvc = FrozenMainServiceNormalizer.ToFacts(svcCsv);
                List<Fact> actualSvc = ServiceNormalizer.ToFacts(svcCsv);
                return expectedSvc.Count == 5 && TaskFactsMatch(expectedSvc, actualSvc);
            }
            finally { TryDeleteDir(root); }
        }
    }
}
#endif
