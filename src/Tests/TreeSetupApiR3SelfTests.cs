#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        /// <summary>Round 3: earliest section by UTC, marker token boundaries, rotation stamps.</summary>
        private static bool TreeSetupApi_ConvertibleFirstAndTokens(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectSetupApiR3_");
            try
            {
                // Fixed-date rules that cover only 2024: a 2022 section cannot be converted.
                string fixedHive = SetupApiSystemHive(root, 480, -60, SetupApiTimeFields(2024, 11, 0, 3, 2), SetupApiTimeFields(2024, 3, 0, 10, 2), null);
                const string cls = "Disk&Ven_V&Prod_P";
                string text = SetupApiSection(@"USBSTOR\" + cls + @"\SA&0", "2022/07/01 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SB&0", "2024/07/02 10:00:00", "SUCCESS") +
                    SetupApiSection(@"USBSTOR\" + cls + @"\SA&0", "2024/07/01 10:00:00", "SUCCESS");
                List<Fact> facts;
                List<Fact> fallback;
                try
                {
                    TreeSetupApiFacts.MaxFactsForTest = 2;
                    facts = SetupApiFacts(SetupApiCase(fixedHive, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), Encoding.ASCII.GetBytes(text))));
                    // A device whose sections all fail to convert keeps its earliest local section as a fallback.
                    TreeSetupApiFacts.MaxFactsForTest = 1;
                    string old = SetupApiSection(@"USBSTOR\" + cls + @"\SC&0", "2023/07/01 10:00:00", "SUCCESS") +
                        SetupApiSection(@"USBSTOR\" + cls + @"\SC&0", "2022/07/01 10:00:00", "SUCCESS");
                    fallback = SetupApiFacts(SetupApiCase(fixedHive, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), Encoding.ASCII.GetBytes(old))));
                }
                finally { TreeSetupApiFacts.MaxFactsForTest = null; }
                if (facts.Count != 2 ||
                    !facts.Any(f => TaskEntity(f, "DeviceSerial") == "SA" && f.Time == new DateTime(2024, 7, 1, 17, 0, 0, DateTimeKind.Utc)) ||
                    !facts.Any(f => TaskEntity(f, "DeviceSerial") == "SB" && f.Time == new DateTime(2024, 7, 2, 17, 0, 0, DateTimeKind.Utc)) ||
                    facts.Any(f => (SetupApiDetail(f, "LocalTime") ?? "").StartsWith("2022", StringComparison.Ordinal)))
                    return LogFailCheck(log, "SetupApi_Convertible", string.Join(" | ", facts.Select(f => f.Details).ToArray()));
                if (fallback.Count != 1 || SetupApiDetail(fallback[0], "LocalTime") != "2022-07-01T10:00:00.000" || !fallback[0].FallbackUsed)
                    return LogFailCheck(log, "SetupApi_Convertible", "fallback: " + string.Join(" | ", fallback.Select(f => f.Details).ToArray()));

                // Token boundaries: "Device InstallationFake" is no header and "Section starter" no start line;
                // a real "Section start " line with a bad timestamp still gives an untimed section.
                string plain = Path.Combine(root, "p");
                Directory.CreateDirectory(plain);
                string system = SetupApiSystemHive(plain, 480, -60, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), null);
                string tokens = ">>>  [Device InstallationFake - USBSTOR\\" + cls + "\\FAKE1&0]\r\n>>>  Section start 2015/07/01 10:00:00\r\n" +
                    ">>>  [Device Install (Hardware initiated) - USBSTOR\\" + cls + "\\STARTER&0]\r\n>>>  Section starter 2015/07/01 10:00:00\r\n" +
                    ">>>  [Device Install (Hardware initiated) - USBSTOR\\" + cls + "\\NOSPACE&0]\r\n>>>  Section start\r\n" +
                    ">>>  [Device Install - USBSTOR\\" + cls + "\\BADDATE&0]\r\n>>>  Section start garbage\r\n" +
                    ">>>  [device install (hardware initiated) - USBSTOR\\" + cls + "\\GOOD&0]\r\n>>>  Section start 2015/07/01 10:00:00\r\n";
                CaseData tokenCase = SetupApiCase(system, new KeyValuePair<string, byte[]>(Path.Combine(root, "setupapi.dev.log"), Encoding.ASCII.GetBytes(tokens)));
                facts = SetupApiFacts(tokenCase);
                Fact bad = facts.FirstOrDefault(f => TaskEntity(f, "DeviceSerial") == "BADDATE");
                Fact good = facts.FirstOrDefault(f => TaskEntity(f, "DeviceSerial") == "GOOD");
                if (facts.Count != 2 || bad == null || good == null || !bad.FallbackUsed || !bad.ParserNote.Contains(TreeSetupApiFacts.NoStartNote) ||
                    good.Time != new DateTime(2015, 7, 1, 17, 0, 0, DateTimeKind.Utc) || tokenCase.LoadWarnings.Count != 1 ||
                    !tokenCase.LoadWarnings[0].Contains("install headers not followed by a Section start line 2"))
                    return LogFailCheck(log, "SetupApi_Tokens", string.Join(" | ", facts.Select(f => f.Details).ToArray()) + " || " + string.Join(" | ", tokenCase.LoadWarnings.ToArray()));

                // Rotation stamps must be real dates; other names sort after the stamped ones.
                if (WindowsTreeIntake.SetupApiRotationStamp("setupapi.dev.00000000_000001.log") != null ||
                    WindowsTreeIntake.SetupApiRotationStamp("setupapi.dev.20240230_000000.log") != null ||
                    WindowsTreeIntake.SetupApiRotationStamp("setupapi.dev.20241301_000000.log") != null ||
                    WindowsTreeIntake.SetupApiRotationStamp("setupapi.dev.20240101_240000.log") != null ||
                    WindowsTreeIntake.SetupApiRotationStamp("setupapi.dev.20240229_235959.log") != "20240229235959")
                    return LogFailCheck(log, "SetupApi_Stamp", "date validation");
                var files = new List<EvidenceFile>
                {
                    new EvidenceFile { RelPath = "C/Windows/System32/config/SYSTEM", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "C/Windows/INF/setupapi.dev.log", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "C/Windows/INF/setupapi.dev.00000000_000001.log", SizeBytes = 10 },
                    new EvidenceFile { RelPath = "C/Windows/INF/setupapi.dev.20150110_000000.log", SizeBytes = 10 }
                };
                WindowsTree tree = WindowsTreeIntake.Inspect(@"C:\ev", files, new List<string>());
                if (tree == null || tree.SetupApiLogFiles.Count != 3 ||
                    !tree.SetupApiLogFiles[0].OriginalPath.EndsWith("20150110_000000.log", StringComparison.Ordinal) ||
                    !tree.SetupApiLogFiles[1].OriginalPath.EndsWith("00000000_000001.log", StringComparison.Ordinal) ||
                    tree.SetupApiLogFiles[2].OriginalPath != "C/Windows/INF/setupapi.dev.log" || tree.SetupApiLogsIncomplete)
                    return LogFailCheck(log, "SetupApi_Stamp", "intake order");
                return true;
            }
            finally { TryDeleteDir(root); }
        }

        /// <summary>Round 3: logs that intake leaves out are part of the fact store cache identity.</summary>
        private static bool TreeSetupApi_SkippedLogsInCacheIdentity(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectSetupApiR3c_");
            try
            {
                string treeDir = Path.Combine(root, "tree");
                string inf = Path.Combine(treeDir, @"C\Windows\INF");
                string config = Path.Combine(treeDir, @"C\Windows\System32\config");
                Directory.CreateDirectory(inf);
                Directory.CreateDirectory(config);
                SetupApiSystemHive(config, 480, -60, SetupApiTimeFields(0, 11, 0, 1, 2), SetupApiTimeFields(0, 3, 0, 2, 2), null);
                File.WriteAllText(Path.Combine(inf, "setupapi.dev.log"),
                    SetupApiSection(@"USBSTOR\" + SetupApiClass + @"\" + SetupApiInstance, "2015/07/01 10:00:00", "SUCCESS"), Encoding.ASCII);
                for (int i = 0; i < WindowsTreeIntake.MaxSetupApiLogs - 1; i++)
                    File.WriteAllText(Path.Combine(inf, "setupapi.dev.201501" + (10 + i) + "_000000.log"), "[Device Install Log]\r\n", Encoding.ASCII);
                string cacheRoot = Path.Combine(root, "cache");

                CaseData c1 = CaseManager.LoadCaseFromFolder(treeDir);
                if (c1.WindowsTree == null || c1.WindowsTree.SetupApiLogFiles.Count != WindowsTreeIntake.MaxSetupApiLogs || c1.WindowsTree.SetupApiLogsIncomplete)
                    return LogFailCheck(log, "SetupApi_CacheSkip", "cold intake");
                FactStoreBuildResult b1 = FactStoreBuildCoordinator.Build(c1, true, true, cacheRoot);
                Fact f1 = b1.Store.Facts.FirstOrDefault(f => f.Source == TreeSetupApiFacts.SourceName);
                if (b1.BuildMode != "Full" || !b1.CacheWritten || f1 == null || f1.ParserNote.Contains(TreeSetupApiFacts.IncompleteNote))
                    return LogFailCheck(log, "SetupApi_CacheSkip", "cold build " + b1.BuildMode);
                CaseData c2 = CaseManager.LoadCaseFromFolder(treeDir);
                FactStoreBuildResult b2 = FactStoreBuildCoordinator.Build(c2, true, true, cacheRoot);
                if (b2.BuildMode != "Reused")
                    return LogFailCheck(log, "SetupApi_CacheSkip", "warm build " + b2.BuildMode);

                // A newer rotation pushes one log past the 16-file cap: the selected inputs stay the same, the identity does not.
                File.WriteAllText(Path.Combine(inf, "setupapi.dev.20991231_000000.log"), "[Device Install Log]\r\n", Encoding.ASCII);
                CaseData c3 = CaseManager.LoadCaseFromFolder(treeDir);
                if (!c3.WindowsTree.SetupApiLogsIncomplete || c3.WindowsTree.SetupApiSkippedLogs.Count != 1 ||
                    FactStoreBuildCoordinator.BuildConfigFingerprint(c3) == FactStoreBuildCoordinator.BuildConfigFingerprint(c2))
                    return LogFailCheck(log, "SetupApi_CacheSkip", "skipped log not in the identity");
                FactStoreBuildResult b3 = FactStoreBuildCoordinator.Build(c3, true, true, cacheRoot);
                Fact f3 = b3.Store.Facts.FirstOrDefault(f => f.Source == TreeSetupApiFacts.SourceName);
                if (b3.BuildMode != "Full" || f3 == null || !f3.ParserNote.Contains(TreeSetupApiFacts.IncompleteNote))
                    return LogFailCheck(log, "SetupApi_CacheSkip", "build after skip " + b3.BuildMode + " " + (f3 == null ? "no fact" : f3.ParserNote));
                return true;
            }
            finally { TryDeleteDir(root); }
        }
    }
}
#endif
