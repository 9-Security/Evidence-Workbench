using System;
using IR_Collect.Utils;
#if INCLUDE_TESTS
using IR_Collect.Tests;
#endif

namespace IR_Collect
{
    static class Program
    {
        internal static int GetCollectionExitCode(Collector.CollectionResult result)
        {
            if (result == null) return 1;
            if (result.HasErrors) return 2;
            if (result.HasCoverageGaps) return 4;
            return 0;
        }

#if ANALYSIS_ONLY
        // Exit code of the analysis-only build (build/net10) when asked for live collection or the GUI.
        // 64 is EX_USAGE (sysexits.h); it is distinct from 0/1/2 and from the collection codes 2/3/4.
        internal const int AnalysisOnlyUnavailableExitCode = 64;

        private static void ExitAnalysisOnlyUnavailable()
        {
            Console.WriteLine("\n[!] Live collection and the GUI are only in the Windows build.");
            Console.WriteLine("Use -h or --help for usage.");
            Environment.Exit(AnalysisOnlyUnavailableExitCode);
        }
#endif

        [STAThread]
        static void Main(string[] args)
        {
            IR_Collect.Utils.NativeDllSearchPolicy.TryApplyAtStartup();
            // Hybrid Mode Logic
            if (args.Length > 0)
            {
                // CLI Mode
                ConsoleHost.AttachParent();

                string mode = args[0].ToLower();
                if (mode == "-version" || mode == "--version")
                {
                    // Court-admissibility / reproducibility: report tool identity headlessly. The same
                    // tool_name/tool_version is stamped into every analysis JSON output.
                    Console.WriteLine(BuildInfo.ToolIdentity);
                    Console.WriteLine("output_schemas: summary_v3, correlation_v1, graph_v1, diff_v1, full_log_v3");
                    ConsoleHost.Detach();
                    Environment.Exit(0);
                }
                else if (mode == "-h" || mode == "--help")
                {
                    Console.WriteLine("\n" + BuildInfo.ToolName + " - Windows DFIR Artifact Collector & Analyzer");
                    Console.WriteLine("");
                    Console.WriteLine("Usage:");
#if !ANALYSIS_ONLY
                    Console.WriteLine("  " + BuildInfo.ExecutableName + "                 Launch GUI");
                    Console.WriteLine("  " + BuildInfo.ExecutableName + " -c [EvidenceID]  Run collection (CLI). Output: <EvidenceID>.zip in current directory.");
#endif
                    Console.WriteLine("  " + BuildInfo.ExecutableName + " -analyze <evidence-path|-> [out.json]  Analyze a folder or ZIP/TAR/TAR.GZ/TGZ archive -> summary JSON.");
                    Console.WriteLine("  " + BuildInfo.ExecutableName + " -correlate <out.json> <pathA> <pathB> [...]  Cross-host correlation over >=2 folders/archives -> correlation JSON.");
                    Console.WriteLine("  " + BuildInfo.ExecutableName + " -graph <seedType> <seedValue> <maxDepth> <out.json> <pathA> [...]  Multi-hop investigation graph -> graph JSON.");
                    Console.WriteLine("  " + BuildInfo.ExecutableName + " -diff <baseline> <target> [out.json]  Compare two folders/archives -> facts-only diff JSON.");
                    Console.WriteLine("  " + BuildInfo.ExecutableName + " -version         Print tool name + version + output schema versions");
                    Console.WriteLine("  " + BuildInfo.ExecutableName + " -h, --help       Show this help");
#if INCLUDE_TESTS
                    Console.WriteLine("  " + BuildInfo.ExecutableName + " -test            Run built-in self-tests (writes %TEMP%\\" + BuildInfo.SelfTestResultFileName + ")");
#endif
#if INCLUDE_TESTS && !ANALYSIS_ONLY
                    Console.WriteLine("  " + BuildInfo.ExecutableName + " -make-fixtures [dir]  Regenerate the parser fixture corpus (default: tests\\fixtures)");
                    Console.WriteLine("  " + BuildInfo.ExecutableName + " -parse <kind> <file> [out]  Parse one artifact (lnk|jumplist); emit JSON (diff-validation harness)");
#endif
                    Console.WriteLine("");
#if !ANALYSIS_ONLY
                    Console.WriteLine("Examples:");
                    Console.WriteLine("  " + BuildInfo.ExecutableName + " -c              Collect with auto-generated ID");
                    Console.WriteLine("  " + BuildInfo.ExecutableName + " -c MyCase-001   Collect with ID MyCase-001");
                    Console.WriteLine("");
#endif
                }
#if ANALYSIS_ONLY
                else if (mode == "-c" || mode == "--collect")
                {
                    ExitAnalysisOnlyUnavailable();
                }
#else
                else if (mode == "-c" || mode == "--collect")
                {
                    Console.WriteLine("\n[+] Starting IR Collection in CLI Mode...");
                    string evidenceId = args.Length > 1 ? args[1] : null;
                    try
                    {
                        var cfgCli = new ConfigManager();
                        string cliProfile = CollectionModeProfileHelper.GetActive(cfgCli);
                        string outputDirectory = Collector.GetCollectionOutputDirectoryName(evidenceId);
                        CollectionRunContext runContext = CollectionImpactPolicy.Create(cfgCli, outputDirectory, false);
                        Console.WriteLine("[i] Collection mode profile: " + cliProfile);
                        Console.WriteLine("[i] Output target class: " + runContext.OutputTargetClass);
                        if (CollectionModeProfileHelper.IsTriageFast(cliProfile))
                        {
                            Console.WriteLine("[i] TriageFast: live response still changes the host; outputs are labeled for faster triage workflows (not a footprint guarantee).");
                        }
                        if (CollectionModeProfileHelper.IsForensicStrict(cliProfile))
                        {
                            string outName = Collector.GetCollectionOutputDirectoryName(evidenceId);
                            string outFull;
                            try { outFull = System.IO.Path.GetFullPath(outName); }
                            catch { outFull = outName; }
                            Console.WriteLine("[!] ForensicStrict: live-response collection can perturb the system; this is not zero-footprint or a full low-impact forensic suite.");
                            Console.WriteLine("[!] Output workspace directory (before ZIP): " + outFull);
                            if (CollectionImpactPolicy.ShouldWarnOnSystemDisk(cfgCli, runContext))
                                Console.WriteLine("[!] HIGH IMPACT WARNING: output is on the Windows system disk.");
                            if (CollectionImpactPolicy.RequiresNonRemovableAcknowledgment(cfgCli, runContext))
                                Console.WriteLine("[!] Output is not confirmed as removable media; prefer an isolated evidence volume.");
                            if (runContext.RestrictedSteps.Count > 0)
                                Console.WriteLine("[i] Restricted by profile: " + string.Join(", ", runContext.RestrictedSteps.ToArray()));
                            Console.WriteLine("[!] Outbound ZIP upload and in-app AI Analyze are blocked while ForensicStrict is selected in Settings.");
                            Console.Write("[?] Continue ForensicStrict live collection? Type YES: ");
                            string firstAnswer = Console.ReadLine();
                            if (!string.Equals((firstAnswer ?? "").Trim(), "YES", StringComparison.OrdinalIgnoreCase))
                            {
                                Console.WriteLine("[!] Collection cancelled: operator risk acknowledgment was not provided.");
                                ConsoleHost.Detach();
                                Environment.Exit(3);
                            }
                            if (CollectionImpactPolicy.RequiresSecondConfirmation(cfgCli, runContext))
                            {
                                Console.Write("[?] Second confirmation - type FORENSIC-STRICT: ");
                                string secondAnswer = Console.ReadLine();
                                if (!string.Equals((secondAnswer ?? "").Trim(), "FORENSIC-STRICT", StringComparison.Ordinal))
                                {
                                    Console.WriteLine("[!] Collection cancelled: second ForensicStrict confirmation did not match.");
                                    ConsoleHost.Detach();
                                    Environment.Exit(3);
                                }
                            }
                            runContext.OperatorAcknowledgedRisks = true;
                        }

                        var result = Collector.RunCollectionDetailed(evidenceId, null, runContext);
                        if (result == null)
                            throw new InvalidOperationException("Collection returned no result.");
                        string zipPath = result != null ? result.ZipPath : null;
                        if (!string.IsNullOrEmpty(result.PackagingWarning)) Console.WriteLine("[!] Packaging: " + result.PackagingWarning);
                        if (result != null && result.HasErrors)
                        {
                            Console.WriteLine("[!] Collection completed with errors.");
                            Console.WriteLine("[!] Failed steps: " + result.BuildFailureSummary());
                            if (!string.IsNullOrEmpty(zipPath)) Console.WriteLine("[+] Output: " + zipPath);
                            ConsoleHost.Detach();
                            Environment.Exit(GetCollectionExitCode(result));
                        }
                        if (result != null && result.HasCoverageGaps)
                        {
                            Console.WriteLine("[!] Collection completed with coverage gaps.");
                            if (result.CoverageReport != null)
                            {
                                Console.WriteLine(string.Format(
                                    "[!] Coverage: {0} (complete {1}, partial {2}, failed {3}, skipped {4}, missing {5})",
                                    string.IsNullOrWhiteSpace(result.CoverageReport.OverallStatus) ? "unknown" : result.CoverageReport.OverallStatus,
                                    result.CoverageReport.CompletedSteps,
                                    result.CoverageReport.PartialSteps,
                                    result.CoverageReport.FailedSteps,
                                    result.CoverageReport.SkippedSteps,
                                    result.CoverageReport.MissingSteps));
                                if (result.CoverageReport.SkippedByProfile != null &&
                                    result.CoverageReport.SkippedByProfile.Count > 0)
                                    Console.WriteLine("[!] Skipped by profile: " + string.Join(", ", result.CoverageReport.SkippedByProfile.ToArray()));
                            }
                            if (!string.IsNullOrEmpty(zipPath)) Console.WriteLine("[+] Output: " + zipPath);
                            ConsoleHost.Detach();
                            Environment.Exit(GetCollectionExitCode(result));
                        }
                        Console.WriteLine(string.IsNullOrEmpty(result.PackagingWarning)
                            ? "[+] Collection Complete." : "[!] Collection completed with packaging warnings.");
                        if (!string.IsNullOrEmpty(zipPath)) Console.WriteLine("[+] Output: " + zipPath);
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine("[!] Collection failed: " + ex.Message);
                        if (ex.InnerException != null) Console.WriteLine("[!] Inner: " + ex.InnerException.Message);
                        ConsoleHost.Detach();
                        Environment.Exit(1);
                    }
                }
#endif
                else if (mode == "-analyze")
                {
                    // -analyze <folder|-> [out.json]. Analysis-layer front door (Phase 3.1): ingest a folder
                    // of already-collected artifacts and emit a summary_v3 JSON. '-' reads the folder path
                    // from stdin. No live host is touched.
                    string folder = args.Length > 1 ? args[1] : null;
                    string outFile = args.Length > 2 ? args[2] : null;
                    int rc;
                    if (string.IsNullOrEmpty(folder))
                    {
                        Console.WriteLine("\n[!] Usage: " + BuildInfo.ExecutableName + " -analyze <evidence-path|-> [out.json]");
                        rc = 2;
                    }
                    else
                    {
                        rc = IR_Collect.Analysis.AnalysisCli.Run(folder, outFile, Console.Out);
                    }
                    ConsoleHost.Detach();
                    Environment.Exit(rc);
                }
                else if (mode == "-correlate")
                {
                    // -correlate <out.json> <folderA> <folderB> [...]. Phase 3.2: cross-host correlation
                    // over two or more already-collected folders. No live host is touched.
                    int rc;
                    if (args.Length < 4)
                    {
                        Console.WriteLine("\n[!] Usage: " + BuildInfo.ExecutableName + " -correlate <out.json> <pathA> <pathB> [...]");
                        rc = 2;
                    }
                    else
                    {
                        string outFile = args[1];
                        var folders = new System.Collections.Generic.List<string>();
                        for (int i = 2; i < args.Length; i++) folders.Add(args[i]);
                        rc = IR_Collect.Analysis.CorrelationCli.Run(folders, outFile, null, Console.Out);
                    }
                    ConsoleHost.Detach();
                    Environment.Exit(rc);
                }
                else if (mode == "-graph")
                {
                    // -graph <seedType> <seedValue> <maxDepth> <out.json> <folderA> [...]. Phase 3.2b:
                    // multi-hop investigation graph expanded from a seed entity across >=1 folder(s).
                    int rc;
                    int maxDepth;
                    if (args.Length < 6)
                    {
                        Console.WriteLine("\n[!] Usage: " + BuildInfo.ExecutableName + " -graph <seedType> <seedValue> <maxDepth> <out.json> <pathA> [...]");
                        rc = 2;
                    }
                    else if (!IR_Collect.Analysis.GraphCli.TryParseMaxDepth(args[3], out maxDepth))
                    {
                        Console.WriteLine("\n[!] -graph <maxDepth> must be a positive integer (got: " + args[3] + ").");
                        Console.WriteLine("[!] Usage: " + BuildInfo.ExecutableName + " -graph <seedType> <seedValue> <maxDepth> <out.json> <pathA> [...]");
                        rc = 2;
                    }
                    else
                    {
                        string seedType = args[1];
                        string seedValue = args[2];
                        string outFile = args[4];
                        var folders = new System.Collections.Generic.List<string>();
                        for (int i = 5; i < args.Length; i++) folders.Add(args[i]);
                        rc = IR_Collect.Analysis.GraphCli.Run(seedType, seedValue, maxDepth, outFile, folders, Console.Out);
                    }
                    ConsoleHost.Detach();
                    Environment.Exit(rc);
                }
                else if (mode == "-diff")
                {
                    int rc;
                    if (args.Length < 3 || args.Length > 4)
                    {
                        Console.WriteLine("\n[!] Usage: " + BuildInfo.ExecutableName + " -diff <baseline> <target> [out.json]");
                        rc = 2;
                    }
                    else
                    {
                        rc = IR_Collect.Analysis.DiffCli.Run(
                            args[1],
                            args[2],
                            args.Length > 3 ? args[3] : null,
                            Console.Out);
                    }
                    ConsoleHost.Detach();
                    Environment.Exit(rc);
                }
#if INCLUDE_TESTS && ANALYSIS_ONLY
                else if (mode == "-test" || mode == "--test")
                {
                    // build/net10/EvidW.Analysis.Tests.csproj: platform-layer self-tests only (same result file format).
                    int testExit = PlatformSelfTests.RunAndWriteResultFile();
                    ConsoleHost.Detach();
                    Environment.Exit(testExit);
                }
#endif
#if INCLUDE_TESTS && !ANALYSIS_ONLY
                else if (mode == "-test" || mode == "--test")
                {
                    int testExit = IRCollectSelfTests.RunAndWriteResultFile();
                    ConsoleHost.Detach();
                    Environment.Exit(testExit);
                }
                else if (mode == "-parse")
                {
                    // -parse <kind> <file> [outFile]. This is a winexe (GUI subsystem), so stdout is not
                    // reliably captured when piped; the optional outFile gives the harness a deterministic
                    // result sink (mirrors how -test also writes a result file).
                    string kind = args.Length > 1 ? args[1] : null;
                    string file = args.Length > 2 ? args[2] : null;
                    string outFile = args.Length > 3 ? args[3] : null;
                    int rc;
                    if (!string.IsNullOrEmpty(outFile))
                    {
                        using (var sw = new System.IO.StreamWriter(outFile, false, new System.Text.UTF8Encoding(false)))
                            rc = IR_Collect.Tests.ParserCli.Run(kind, file, sw);
                    }
                    else
                    {
                        rc = IR_Collect.Tests.ParserCli.Run(kind, file, Console.Out);
                    }
                    ConsoleHost.Detach();
                    Environment.Exit(rc);
                }
                else if (mode == "-dump-mft")
                {
                    // -dump-mft <driveLetter> <outDir>. Raw-extract $MFT (needs admin). Used by the
                    // local-sample extractor so MFTECmd and our MftParser can diff the same $MFT file.
                    string drive = args.Length > 1 ? args[1] : "C";
                    string outDir = args.Length > 2 ? args[2] : ".";
                    try
                    {
                        System.IO.Directory.CreateDirectory(outDir);
                        string path = IR_Collect.MFT.MftDumper.DumpMft(drive, outDir);
                        Console.WriteLine("[+] $MFT dumped to: " + path);
                        ConsoleHost.Detach();
                        Environment.Exit(0);
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine("[!] $MFT dump failed (run elevated?): " + ex.Message);
                        ConsoleHost.Detach();
                        Environment.Exit(1);
                    }
                }
                else if (mode == "-make-fixtures")
                {
                    string outDir = args.Length > 1 ? args[1] : System.IO.Path.Combine("tests", "fixtures");
                    try
                    {
                        int n = IR_Collect.Tests.FixtureCorpus.WriteCorpus(outDir);
                        Console.WriteLine("[+] Wrote " + n + " fixture(s) + manifest.json + README.md to " + outDir);
                        ConsoleHost.Detach();
                        Environment.Exit(0);
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine("[!] Fixture generation failed: " + ex.Message);
                        ConsoleHost.Detach();
                        Environment.Exit(1);
                    }
                }
#endif
                else
                {
                    Console.WriteLine("\n[!] Unknown argument: " + args[0]);
                    Console.WriteLine("Use -h or --help for usage.");
                    ConsoleHost.Detach();
                    Environment.Exit(1);
                }

                // Detach console before exiting so the command prompt returns
                ConsoleHost.Detach();
            }
            else
            {
#if ANALYSIS_ONLY
                ExitAnalysisOnlyUnavailable();
#else
                // GUI Mode
                ProgramGui.Run();
#endif
            }
        }
    }
}
