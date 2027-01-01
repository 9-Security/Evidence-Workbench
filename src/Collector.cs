using System;
using System.IO;
using System.IO.Compression;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Linq;
using System.Runtime.InteropServices;
using IR_Collect.Collectors;
using IR_Collect.Utils;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect
{
    public static class Collector
    {
        public sealed class CollectionResult
        {
            public string ZipPath { get; set; }
            public System.Collections.Generic.List<string> FailedSteps { get; set; }
            public CollectionCoverageReport CoverageReport { get; set; }
            /// <summary>SHA-256 of the ZIP, computed from the staged file before it was published; empty when hashing failed.</summary>
            public string Sha256 { get; set; }
            /// <summary>Set when the .sha256 sidecar could not be written (the ZIP and Sha256 are still valid).</summary>
            public string HashFileWarning { get; set; }
            /// <summary>Set when the elevated working copies next to the output could not be removed (fixed text; the folder is logged).</summary>
            public string WorkingCopyWarning { get; set; }
            /// <summary>Set when items of the output folder were not packed (see collection_packaging_skipped.txt in the ZIP); the folder is kept.</summary>
            public string PackagingWarning { get; set; }

            public bool HasErrors
            {
                get { return GetFailedStepNames().Count > 0; }
            }

            public bool HasCoverageGaps
            {
                get
                {
                    return CoverageReport != null &&
                        ((CoverageReport.PartialSteps > 0) ||
                         (CoverageReport.MissingSteps > 0) ||
                         (CoverageReport.SkippedByProfile != null && CoverageReport.SkippedByProfile.Count > 0));
                }
            }

            public string BuildFailureSummary()
            {
                var failed = GetFailedStepNames();
                if (failed.Count == 0) return "";
                return string.Join(", ", failed.ToArray());
            }

            private System.Collections.Generic.List<string> GetFailedStepNames()
            {
                var failed = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (FailedSteps != null)
                {
                    foreach (string step in FailedSteps.Where(s => !string.IsNullOrWhiteSpace(s)))
                        failed.Add(step);
                }

                if (CoverageReport != null && CoverageReport.Steps != null)
                {
                    foreach (CollectionCoverageStep step in CoverageReport.Steps)
                    {
                        if (step == null || string.IsNullOrWhiteSpace(step.Step))
                            continue;
                        if (string.Equals(step.Status, "failed", StringComparison.OrdinalIgnoreCase))
                            failed.Add(step.Step);
                    }
                }

                return failed.ToList();
            }
        }

        public static string RunCollection()
        {
            return RunCollectionDetailed(null, null).ZipPath;
        }

        public static string RunCollection(string evidenceId)
        {
            return RunCollectionDetailed(evidenceId, null).ZipPath;
        }

        /// <param name="reportProgress">Optional; called with current step name (e.g. for GUI status).</param>
        public static string RunCollection(string evidenceId, Action<string> reportProgress)
        {
            return RunCollectionDetailed(evidenceId, reportProgress).ZipPath;
        }

        public static CollectionResult RunCollectionDetailed(string evidenceId, Action<string> reportProgress)
        {
            return RunCollectionDetailed(evidenceId, reportProgress, null);
        }

        public static CollectionResult RunCollectionDetailed(
            string evidenceId,
            Action<string> reportProgress,
            CollectionRunContext requestedContext)
        {
            Action<string> report = reportProgress ?? (s => { });
            var failedSteps = new System.Collections.Generic.List<string>();
            var cfgProfile = new ConfigManager();
            string finalEvidenceId = NormalizeEvidenceId(evidenceId);
            // ZipPath is returned as before (relative to the working folder); the collection itself uses absolute
            // paths, so a later change of the process working folder cannot redirect it.
            string zipPath = finalEvidenceId + ".zip";
            // Path.GetFullPath drops a trailing dot or space from a folder name, so the working folder is checked as is.
            PrivateDirectory.RefuseRewrittenNames(Directory.GetCurrentDirectory());
            string outputDir = Path.GetFullPath("IR_Output_" + finalEvidenceId);
            string zipFull = Path.GetFullPath(zipPath);
            string shaPath = zipFull + ".sha256";
            bool acknowledged = requestedContext != null && requestedContext.OperatorAcknowledgedRisks;
            CollectionRunContext runContext = CollectionImpactPolicy.Create(cfgProfile, outputDir, acknowledged);
            ValidateCollectionRunContext(runContext);
            ValidateCollectionOutputTargets(outputDir, zipFull, shaPath);

            string collectionModeProfile = runContext.CollectionModeProfile;
            Console.WriteLine("Collection mode profile: " + collectionModeProfile);
            Console.WriteLine("Output target class: " + runContext.OutputTargetClass);
            Console.WriteLine("Collecting System Info...");
            report("Collecting System Info...");
            
            // A local output path that passes through a link, junction, mount point or subst drive is refused here,
            // before any collector runs, so every later write by path reaches the folder the handle holds.
            PrivateDirectory.Outcome outputProtection = CreateCollectionOutputDirectory(outputDir);
            // The verified handle stays open until the output tree is packaged and removed: while it is open nobody
            // can rename the folder away and put a junction in its place. The finally block is entered right away.
            try
            {
                runContext.OutputAccessProtection = outputProtection.Status;
                runContext.OutputAccessWarning = outputProtection.Warning ?? "";
                if (!string.IsNullOrEmpty(runContext.OutputAccessWarning))
                {
                    Console.WriteLine("[!] ==================== OUTPUT PERMISSIONS WARNING ====================");
                    Console.WriteLine("[!] " + runContext.OutputAccessWarning);
                    Console.WriteLine("[!] ====================================================================");
                }

                // Elevated Amcache/SRUM working copies go to a held private folder outside the output tree (never into the ZIP).
                PrivateDirectory.BeginLiveWork(outputDir);
                File.WriteAllText(
                    Path.Combine(outputDir, ArtifactNames.SystemInfoTxt),
                    IR_Collect.Collectors.LiveWindowsHostReader.BuildSystemInfoText(),
                    new System.Text.UTF8Encoding(false));

                lock (_stepTimings) { _stepTimings.Clear(); }

                report("Collecting System Info...");
                RunCollectorStep("System Info", delegate { IR_Collect.Collectors.SystemCollector.Collect(outputDir); }, failedSteps);
            
                report("Collecting Persistence...");
                RunCollectorStep("Persistence", delegate { IR_Collect.Collectors.PersistenceCollector.Collect(outputDir); }, failedSteps);

                report("Collecting Execution Artifacts...");
                RunCollectorStep("Execution Artifacts", delegate { IR_Collect.Collectors.ExecutionArtifactCollector.Collect(outputDir); }, failedSteps);

                report("Collecting Event Logs...");
                RunCollectorStep("Event Logs", delegate { IR_Collect.Collectors.LogCollector.Collect(outputDir); }, failedSteps);

                report("Collecting USN Journal...");
                string sysDrive = Path.GetPathRoot(Environment.SystemDirectory).Substring(0, 1);
                RunCollectorStep("USN Journal", delegate { IR_Collect.Collectors.UsnCollector.Collect(outputDir, sysDrive); }, failedSteps);

                report("Collecting MFT...");
                try 
                {
                    Console.WriteLine("Starting MFT Dump...");
                    string mftFile = IR_Collect.MFT.MftDumper.DumpMft(sysDrive, outputDir);
                    Console.WriteLine("MFT Dumped to: " + mftFile);
                
                    // Quick Parse Demo
                    var parseResult = IR_Collect.MFT.MftParser.ParseWithDiagnostics(mftFile, 5000); // Parse first 5000 entries for preview
                    var entries = parseResult.Entries;
                    if (parseResult.SkippedRecords > 0)
                    {
                        Console.WriteLine("MFT parse warning: skipped " + parseResult.SkippedRecords + " malformed records.");
                        failedSteps.Add("MFT");
                    }
                
                    using (StreamWriter sw = new StreamWriter(Path.Combine(outputDir, ArtifactNames.MftPreviewCsv), false, new System.Text.UTF8Encoding(false)))
                    {
                        sw.WriteLine("Record,InUse,IsDir,FileName,FullPath,Size,StdCreated,StdModified,StdMftModified,StdAccessed,FnCreated,FnModified,FnMftModified,FnAccessed");
                        foreach (var e in entries)
                        {
                            sw.WriteLine(string.Format("{0},{1},{2},{3},{4},{5},{6},{7},{8},{9},{10},{11},{12},{13}",
                                e.RecordNumber,
                                e.InUse,
                                e.IsDirectory,
                                IR_Collect.Utils.CsvUtils.EscapeField(e.FileName),
                                IR_Collect.Utils.CsvUtils.EscapeField(e.FullPath),
                                e.Size,
                                FormatMftTime(e.StdCreated),
                                FormatMftTime(e.StdModified),
                                FormatMftTime(e.StdMftModified),
                                FormatMftTime(e.StdAccessed),
                                FormatMftTime(e.FnCreated),
                                FormatMftTime(e.FnModified),
                                FormatMftTime(e.FnMftModified),
                                FormatMftTime(e.FnAccessed)
                            ));
                        }
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine("MFT Collection Error: " + ex.Message);
                    Logger.Error("MFT Collection", ex);
                    failedSteps.Add("MFT");
                }
            


                report("Collecting Recent Files...");
                RunCollectorStep("Recent Files", delegate { UserActivityCollector.CollectRecentFiles(outputDir); }, failedSteps);
                report("Collecting Recent Modifications (7d)...");
                RunCollectorStep("Recent Modifications", delegate { UserActivityCollector.CollectRecentModifications(outputDir); }, failedSteps);
                report("Collecting Browser History...");
                RunCollectorStep("Browser History", delegate { BrowserCollector.CollectBrowserHistory(outputDir); }, failedSteps);
                report("Collecting Registry Hives...");
                RunCollectorStep("Registry Hives", delegate { RegistryCollector.CollectRegistryHives(outputDir); }, failedSteps);
                report("Collecting Registry Activity...");
                RunCollectorStep("Registry Activity", delegate { RegistryActivityCollector.Collect(outputDir); }, failedSteps);
                report("Collecting Jump Lists...");
                RunCollectorStep("Jump Lists", delegate { JumpListsCollector.Collect(outputDir); }, failedSteps);
                report("Collecting Installed Software...");
                RunCollectorStep("Installed Software", delegate { SoftwareCollector.Collect(outputDir); }, failedSteps);
                report("Collecting Prefetch...");
                RunCollectorStep("Prefetch", delegate { PrefetchCollector.Collect(outputDir); }, failedSteps);
                report("Collecting File Integrity...");
                RunCollectorStep("Integrity", delegate { IntegrityCollector.Collect(outputDir); }, failedSteps);

                report("Building Activity Timeline...");
                try
                {
                    ActivityTimelineBuilder.Build(outputDir);
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Activity Timeline Build Error: " + ex.Message);
                    Logger.Error("Activity Timeline Build", ex);
                    failedSteps.Add("Activity Timeline");
                }

                report("Memory acquisition...");
                try
                {
                    MemoryAcquisitionCollector.Collect(
                        outputDir,
                        runContext.SkippedByProfile.Contains(CollectionImpactPolicy.MemoryAcquisitionStep));
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Memory acquisition error: " + ex.Message);
                    Logger.Error("Memory acquisition", ex);
                    failedSteps.Add("Memory acquisition");
                }

                report("Memory analysis handoff...");
                try
                {
                    MemoryAnalysisCollector.Collect(
                        outputDir,
                        runContext.SkippedByProfile.Contains(CollectionImpactPolicy.MemoryAnalysisStep));
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Memory analysis handoff error: " + ex.Message);
                    Logger.Error("Memory analysis handoff", ex);
                    failedSteps.Add("Memory analysis handoff");
                }

                CollectionCoverageReport coverageReport = null;
                try
                {
                    coverageReport = BuildCollectionCoverageReportForPolicy(outputDir, finalEvidenceId, failedSteps, runContext);
                    CollectionCoverageSerializer.SaveToFile(coverageReport, Path.Combine(outputDir, ArtifactNames.CollectionCoverageJson));
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Collection coverage report error: " + ex.Message);
                    Logger.Warning("CollectionCoverageReport: " + ex.Message);
                    failedSteps.Add("Collection Coverage");
                }

                report("Packaging...");
                GC.Collect();
                GC.WaitForPendingFinalizers();

                var cfg = new ConfigManager();

                int delaySec = 3;
                try
                {
                    int n;
                    if (int.TryParse(cfg.Get("PostCollectDelaySeconds"), out n) && n >= 0)
                        delaySec = Math.Min(n, 30);
                }
                catch (Exception ex) { Logger.Warning("PostCollectDelaySeconds read: " + ex.Message); }

                if (delaySec > 0)
                {
                    Console.WriteLine("Waiting for file locks to release (" + delaySec + "s)...");
                    System.Threading.Thread.Sleep(delaySec * 1000);
                }

                // Write the per-step timing breakdown into the output so it is captured in the ZIP.
                try { WriteCollectionTiming(outputDir); } catch (Exception ex) { Logger.Warning("WriteCollectionTiming: " + (ex.Message ?? "")); }

                // A working folder that cannot be removed is reported; packaging continues.
                string workingCopyWarning = PrivateDirectory.EndLiveWork();
                // Package Output
                Console.WriteLine("Packaging data to: " + zipPath);
                PackResult pack = PackDir(outputDir, zipFull);
                string sha256 = pack.Sha256;
                string hashFileWarning = pack.HashFileWarning;
                if (string.IsNullOrEmpty(pack.ZipPath) || !File.Exists(pack.ZipPath))
                    throw new IOException("Packaging failed: zip file was not created: " + zipPath);
                // The relative name is kept when the ZIP landed where it was requested; otherwise the actual path.
                if (!string.Equals(pack.ZipPath, Path.GetFullPath(zipPath), StringComparison.OrdinalIgnoreCase))
                    zipPath = pack.ZipPath;

                if (!string.IsNullOrEmpty(sha256))
                {
                    Console.WriteLine("SHA256: " + sha256);
                    Logger.Info("SHA256 of " + zipPath + ": " + sha256);
                    if (hashFileWarning.Length != 0) Console.WriteLine("[!] " + hashFileWarning);
                }
                else
                {
                    Console.WriteLine("SHA256 failed for: " + zipPath);
                    failedSteps.Add("SHA256");
                }

                string packagingWarning = BuildPackagingWarning(pack.Skipped.Count);
                Console.WriteLine(CompletionLine(failedSteps.Count > 0 || CoverageReportHasFailedSteps(coverageReport),
                    CoverageReportHasGaps(coverageReport), packagingWarning.Length != 0) + " Output: " + zipPath);

                bool deleteOutputDir = packagingWarning.Length == 0;
                if (!deleteOutputDir)
                    Console.WriteLine("[!] " + packagingWarning + " Output folder: " + outputDir);
                try
                {
                    string v = cfg.Get("DeleteOutputDirAfterZip");
                    if (v == "0" || string.Equals(v, "false", StringComparison.OrdinalIgnoreCase))
                        deleteOutputDir = false;
                }
                catch (Exception ex) { Logger.Warning("DeleteOutputDirAfterZip config read failed: " + ex.Message); }
                if (deleteOutputDir && !string.IsNullOrEmpty(outputDir) && Directory.Exists(outputDir))
                {
                    try
                    {
                        // The held handle does not share delete access: it is closed right before the tree is opened
                        // by name, and the opened folder must be the one created for this collection.
                        HandleTreeDelete.DeleteTree(outputDir, outputProtection.Dispose, outputProtection.Volume, outputProtection.FileId, true);
                        Console.WriteLine("Temporary directory removed: " + outputDir);
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine("Could not remove temporary directory (files may be in use): " + HandleTreeDelete.SafeMessage(ex));
                        var unsafeEntry = ex as UnsafeTreeEntryException;
                        if (unsafeEntry == null || !unsafeEntry.Logged)
                            Logger.Warning("DeleteOutputDir: " + HandleTreeDelete.SafeMessage(ex));
                    }
                }
                return new CollectionResult
                {
                    ZipPath = zipPath,
                    FailedSteps = failedSteps.Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                    CoverageReport = coverageReport,
                    Sha256 = sha256 ?? "",
                    HashFileWarning = hashFileWarning,
                    WorkingCopyWarning = workingCopyWarning,
                    PackagingWarning = packagingWarning
                };
            }
            finally
            {
                PrivateDirectory.EndLiveWork();
                outputProtection.Dispose();
            }
        }

        /// <summary>The final console status; packaging warnings are reported only when nothing worse applies.</summary>
        internal static string CompletionLine(bool errors, bool coverageGaps, bool packagingWarnings)
        {
            if (errors) return "Collection completed with errors.";
            if (coverageGaps) return "Collection completed with coverage gaps.";
            return packagingWarnings ? "Collection completed with packaging warnings." : "Collection Complete.";
        }

        /// <summary>Empty when every item was packed; otherwise the warning (fixed text, no paths).</summary>
        internal static string BuildPackagingWarning(int skippedCount)
        {
            if (skippedCount <= 0) return "";
            return skippedCount + " item(s) of the output folder were not packed (links, junctions, unreadable placeholders " +
                "or names Windows rewrites); see " + CollectionZipWriter.SkippedListName + " in the ZIP. The output folder was kept.";
        }

        /// <summary>
        /// The parent-folder warning for a planned output folder name (empty when only trusted accounts can replace the
        /// folders above it). The GUI asks before collecting; the console run prints the same text from the collection.
        /// </summary>
        public static string CheckCollectionOutputLocation(string outputDirectoryName)
        {
            return PrivateDirectory.CheckCollectionOutputParents(Path.GetFullPath(outputDirectoryName));
        }

        /// <summary>Output directory name (under current working directory unless otherwise rooted) used before ZIP packaging.</summary>
        public static string GetCollectionOutputDirectoryName(string evidenceId)
        {
            return "IR_Output_" + NormalizeEvidenceId(evidenceId);
        }

        internal static void ValidateCollectionRunContext(CollectionRunContext runContext)
        {
            if (CollectionImpactPolicy.RequiresOperatorAcknowledgment(runContext) &&
                !runContext.OperatorAcknowledgedRisks)
                throw new InvalidOperationException(
                    "ForensicStrict collection requires explicit operator risk acknowledgment before Collector starts.");
        }

        private static CollectionCoverageReport BuildCollectionCoverageReport(string outputDir, string evidenceId, System.Collections.Generic.List<string> failedSteps, string collectionModeProfile)
        {
            var legacyContext = new CollectionRunContext();
            legacyContext.CollectionModeProfile = CollectionModeProfileHelper.Normalize(collectionModeProfile);
            legacyContext.OutputTargetPath = outputDir ?? "";
            legacyContext.OutputTargetClass = CollectionImpactPolicy.ClassifyOutputTarget(outputDir);
            return BuildCollectionCoverageReportForPolicy(outputDir, evidenceId, failedSteps, legacyContext);
        }

        internal static CollectionCoverageReport BuildCollectionCoverageReportForPolicy(
            string outputDir,
            string evidenceId,
            System.Collections.Generic.List<string> failedSteps,
            CollectionRunContext runContext)
        {
            var report = new CollectionCoverageReport();
            report.GeneratedAt = DateTime.UtcNow.ToString("o");
            report.TimeZoneId = TimeZoneInfo.Local.Id;
            report.Host = Environment.MachineName;
            report.EvidenceId = evidenceId ?? "";
            report.CollectionModeProfile = runContext != null
                ? CollectionModeProfileHelper.Normalize(runContext.CollectionModeProfile)
                : CollectionModeProfileHelper.Standard;
            report.OperatorAcknowledgedRisks = runContext != null && runContext.OperatorAcknowledgedRisks;
            report.OutputTargetClass = runContext != null
                ? (runContext.OutputTargetClass ?? CollectionImpactPolicy.OutputUnknown)
                : CollectionImpactPolicy.OutputUnknown;
            report.OutputAccessProtection = runContext != null && !string.IsNullOrEmpty(runContext.OutputAccessProtection)
                ? runContext.OutputAccessProtection
                : CollectionImpactPolicy.OutputUnknown;
            report.OutputAccessWarning = runContext != null ? (runContext.OutputAccessWarning ?? "") : "";
            report.RestrictedSteps = runContext != null && runContext.RestrictedSteps != null
                ? new System.Collections.Generic.List<string>(runContext.RestrictedSteps)
                : new System.Collections.Generic.List<string>();
            report.SkippedByProfile = runContext != null && runContext.SkippedByProfile != null
                ? new System.Collections.Generic.List<string>(runContext.SkippedByProfile)
                : new System.Collections.Generic.List<string>();
            report.Steps = new System.Collections.Generic.List<CollectionCoverageStep>();
            PopulateCollectionRuntimeContext(report);

            report.Steps.Add(BuildSystemCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildPersistenceCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildExecutionArtifactsCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildEventLogCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildUsnCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildMftCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildRecentFilesCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildRecentModificationCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildBrowserCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildRegistryCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildJumpListCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildInstalledSoftwareCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildPrefetchCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildIntegrityCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildTimelineCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildMemoryAcquisitionCoverageStep(outputDir, failedSteps));
            report.Steps.Add(BuildMemoryAnalysisCoverageStep(outputDir, failedSteps));

            foreach (CollectionCoverageStep step in report.Steps)
            {
                string status = step != null ? (step.Status ?? "") : "";
                if (string.Equals(status, "complete", StringComparison.OrdinalIgnoreCase))
                    report.CompletedSteps++;
                else if (string.Equals(status, "partial", StringComparison.OrdinalIgnoreCase))
                    report.PartialSteps++;
                else if (string.Equals(status, "skipped", StringComparison.OrdinalIgnoreCase))
                    report.SkippedSteps++;
                else if (string.Equals(status, "missing", StringComparison.OrdinalIgnoreCase))
                    report.MissingSteps++;
                else
                    report.FailedSteps++;
            }

            if (report.FailedSteps > 0)
                report.OverallStatus = "failed";
            else if (report.PartialSteps > 0 ||
                     report.MissingSteps > 0 ||
                     report.SkippedByProfile.Count > 0)
                report.OverallStatus = "partial";
            else
                report.OverallStatus = "complete";

            return report;
        }

        private static CollectionCoverageStep BuildSystemCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "System Info");

            AddFileCoverage(outputDir, ArtifactNames.SystemInfoTxt, "system_info.txt", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.SystemInfoFullTxt, "system_info_full.txt", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.LoadedModulesCsv, "loaded_modules.csv", present, missing);
            if (IR_Collect.Collectors.SystemCollector.ModuleCoverageGap) missing.Add(IR_Collect.Collectors.SystemCollector.ModuleCoverageNote);
            AddFileCoverage(outputDir, ArtifactNames.ProcessListCsv, "process_list.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.LogonSessionsCsv, "logon_sessions.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.NetworkResourcesCsv, "network_resources.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.ServerConnectionsCsv, "server_connections.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.StoredCredentialsTxt, "stored_credentials.txt", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.KerberosTicketsTxt, "kerberos_tickets.txt", present, missing);

            int networkCount = CountFiles(outputDir, new string[] { ArtifactNames.NetworkConnectionsTxt, "arp_table.txt", "dns_cache.txt", "network_config.txt" });
            if (networkCount > 0) present.Add("network artifacts (" + networkCount + "/4)");
            else missing.Add("network artifacts");

            string detail = "system info, process inventory, live logon/network identity artifacts, credential artifacts, and network artifacts";
            return CreateCoverageStep("System Info", failed, present, missing, detail + (string.IsNullOrEmpty(IR_Collect.Collectors.SystemCollector.ModuleCoverageNote) ? "" : "; " + IR_Collect.Collectors.SystemCollector.ModuleCoverageNote));
        }

        private static CollectionCoverageStep BuildPersistenceCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "Persistence");

            AddFileCoverage(outputDir, ArtifactNames.AutorunsRegistryCsv, "autoruns_registry.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.ServicesCsv, "services.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.ScheduledTasksXml, "scheduled_tasks.xml", present, missing);

            return CreateCoverageStep("Persistence", failed, present, missing, "autoruns, services, and scheduled task definitions");
        }

        private static CollectionCoverageStep BuildExecutionArtifactsCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "Execution Artifacts");

            AddFileCoverage(outputDir, ArtifactNames.BamDamCsv, "bam_dam.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.BitsJobsCsv, "bits_jobs.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.WmiPersistenceCsv, "wmi_persistence.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.ShimCacheCsv, "shimcache.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.ShimCacheEntriesCsv, "shimcache_entries.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.AmcacheProgramsCsv, "amcache_programs.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.AmcacheFilesCsv, "amcache_files.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.SrumNetworkUsageCsv, "srum_network_usage.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.SrumAppUsageCsv, "srum_app_usage.csv", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.AmcacheHive, "ExecutionArtifacts\\Amcache.hve", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.SrumDb, "ExecutionArtifacts\\SRUDB.dat", present, missing);

            return CreateCoverageStep("Execution Artifacts", failed, present, missing, "BAM/DAM, BITS, WMI persistence, structured Amcache/ShimCache/SRUM CSV, and raw Amcache/SRUM artifacts");
        }

        private static CollectionCoverageStep BuildEventLogCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "Event Logs");

            string logsDir = Path.Combine(outputDir, "EventLogs");
            var evtxFiles = GetPatternFiles(logsDir, "*.evtx");
            var filteredFiles = GetPatternFiles(logsDir, ArtifactNames.EventLogFilteredGlob);
            int evtxCount = evtxFiles.Count;
            int filteredCount = filteredFiles.Count;

            if (evtxCount > 0) present.Add("EventLogs/*.evtx (" + evtxCount + ")");
            else missing.Add("EventLogs/*.evtx");

            if (filteredCount > 0) present.Add("EventLogs/*" + ArtifactNames.EventLogFilteredSuffix + " (" + filteredCount + ")");
            else missing.Add("EventLogs/*" + ArtifactNames.EventLogFilteredSuffix);

            var evtxLabels = evtxFiles
                .Select(path => Path.GetFileNameWithoutExtension(path) ?? "")
                .Where(label => !string.IsNullOrWhiteSpace(label))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(label => label, StringComparer.OrdinalIgnoreCase)
                .ToList();
            var filteredLabels = filteredFiles
                .Select(path => ArtifactNames.GetEventLogLabelFromFileName(Path.GetFileName(path) ?? ""))
                .Where(label => !string.IsNullOrWhiteSpace(label))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(label => label, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var missingFilteredLabels = evtxLabels
                .Except(filteredLabels, StringComparer.OrdinalIgnoreCase)
                .OrderBy(label => label, StringComparer.OrdinalIgnoreCase)
                .ToList();
            var missingRawLabels = filteredLabels
                .Except(evtxLabels, StringComparer.OrdinalIgnoreCase)
                .OrderBy(label => label, StringComparer.OrdinalIgnoreCase)
                .ToList();

            foreach (string label in missingFilteredLabels)
                missing.Add(Path.Combine("EventLogs", label + ArtifactNames.EventLogFilteredSuffix));
            foreach (string label in missingRawLabels)
                missing.Add(Path.Combine("EventLogs", label + ".evtx"));

            string detail = "raw EVTX plus filtered CSV views; " + EventLogLimitNote.NewestPolicy;
            if (missingFilteredLabels.Count > 0)
                detail += "; missing filtered CSV for: " + string.Join(", ", missingFilteredLabels.ToArray());
            if (missingRawLabels.Count > 0)
                detail += "; missing raw EVTX for: " + string.Join(", ", missingRawLabels.ToArray());
            string limitNote = IR_Collect.Collectors.LogCollector.GetLimitNote(logsDir);
            if (limitNote.Length > 0)
                detail += "; " + limitNote;

            return CreateCoverageStep("Event Logs", failed, present, missing.Distinct(StringComparer.OrdinalIgnoreCase).ToList(), detail);
        }

        private static CollectionCoverageStep BuildUsnCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "USN Journal");
            AddFileCoverage(outputDir, ArtifactNames.UsnJournalCsv, "usn_journal.csv", present, missing);
            return CreateCoverageStep("USN Journal", failed, present, missing, "USN journal CSV export");
        }

        private static CollectionCoverageStep BuildMftCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "MFT");
            AddFileCoverage(outputDir, ArtifactNames.MftDumpBin, "MFT_Dump.bin", present, missing);
            AddFileCoverage(outputDir, ArtifactNames.MftPreviewCsv, "mft_preview.csv", present, missing);
            return CreateCoverageStep("MFT", failed, present, missing, "raw MFT dump plus preview CSV");
        }

        private static CollectionCoverageStep BuildRecentFilesCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "Recent Files");
            AddFileCoverage(outputDir, ArtifactNames.RecentFilesCsv, "recent_files.csv", present, missing);
            // Optional: older collectors did not write the shortcut manifest, so its absence is not a gap.
            if (File.Exists(Path.Combine(outputDir, ArtifactNames.LnkFilesCsv))) present.Add(ArtifactNames.LnkFilesCsv);
            // Shortcuts the step could not copy (oversize, links, failures, cap) make the step partial.
            System.Collections.Generic.List<string> gaps;
            string detail;
            IR_Collect.Collectors.UserActivityCollector.ConsumeRecentFilesCoverage(out gaps, out detail);
            missing.AddRange(gaps);
            return CreateCoverageStep("Recent Files", failed, present, missing,
                string.IsNullOrEmpty(detail) ? "recent files CSV plus shortcut manifest" : detail);
        }

        private static CollectionCoverageStep BuildRecentModificationCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "Recent Modifications");
            AddFileCoverage(outputDir, ArtifactNames.Filesystem7DaysCsv, "filesystem_7days.csv", present, missing);
            return CreateCoverageStep("Recent Modifications", failed, present, missing, "recently modified filesystem CSV");
        }

        private static CollectionCoverageStep BuildBrowserCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "Browser History");

            int browserCount = CountPattern(Path.Combine(outputDir, "Browsers"), "*");
            if (browserCount > 0) present.Add("Browsers/* (" + browserCount + ")");
            else missing.Add("Browsers/*");

            return CreateCoverageStep("Browser History", failed, present, missing, "copied browser databases and sidecars");
        }

        private static CollectionCoverageStep BuildRegistryCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool registryFailed = ContainsFailedStep(failedSteps, "Registry Hives");
            bool activityFailed = ContainsFailedStep(failedSteps, "Registry Activity");
            bool failed = registryFailed || activityFailed;

            int hiveCount = CountPattern(Path.Combine(outputDir, "Registry"), "*");
            if (hiveCount > 0) present.Add("Registry/* (" + hiveCount + ")");
            else missing.Add("Registry/*");

            AddFileCoverage(outputDir, ArtifactNames.ActivityTimelineCsv, "activity_timeline.csv", present, missing);
            return CreateCoverageStep("Registry", failed, present, missing, "registry hives plus registry/activity timeline CSV");
        }

        private static CollectionCoverageStep BuildJumpListCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "Jump Lists");

            AddFileCoverage(outputDir, ArtifactNames.JumpListsCsv, "jump_lists.csv", present, missing);
            // Optional: older collectors did not write the Jump List copy manifest, so its absence is not a gap.
            if (File.Exists(Path.Combine(outputDir, ArtifactNames.JumpListFilesCsv))) present.Add(ArtifactNames.JumpListFilesCsv);
            int jumpListCount = CountPattern(Path.Combine(outputDir, ArtifactNames.JumpListsFolder), "*");
            if (jumpListCount > 0) present.Add("JumpLists/* (" + jumpListCount + ")");
            else missing.Add("JumpLists/*");
            // Files over the copy cap and a refused JumpLists folder make the step partial.
            missing.AddRange(IR_Collect.Collectors.JumpListsCollector.ConsumeCoverageGaps());

            return CreateCoverageStep("Jump Lists", failed, present, missing, "jump list CSV plus copied destination files");
        }

        private static CollectionCoverageStep BuildInstalledSoftwareCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "Installed Software");
            AddFileCoverage(outputDir, ArtifactNames.InstalledSoftwareCsv, "installed_software.csv", present, missing);
            return CreateCoverageStep("Installed Software", failed, present, missing, "installed software inventory CSV");
        }

        private static CollectionCoverageStep BuildPrefetchCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "Prefetch");

            int prefetchCount = CountPattern(Path.Combine(outputDir, "Prefetch"), "*.pf");
            if (prefetchCount > 0) present.Add("Prefetch/*.pf (" + prefetchCount + ")");
            else missing.Add("Prefetch/*.pf");

            return CreateCoverageStep("Prefetch", failed, present, missing, "copied prefetch files");
        }

        private static CollectionCoverageStep BuildIntegrityCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "Integrity");
            AddFileCoverage(outputDir, ArtifactNames.FileIntegrityCsv, "file_integrity.csv", present, missing);
            if (IR_Collect.Collectors.IntegrityCollector.IntegrityCoverageGap) missing.Add("Integrity hashes incomplete: missing, unreadable, remote, redirected or oversized files.");
            return CreateCoverageStep("Integrity", failed, present, missing, "integrity baseline CSV");
        }

        private static CollectionCoverageStep BuildTimelineCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            bool failed = ContainsFailedStep(failedSteps, "Activity Timeline");
            AddFileCoverage(outputDir, ArtifactNames.ActivityTimelineCsv, "activity_timeline.csv", present, missing);
            return CreateCoverageStep("Unified Timeline", failed, present, missing, "activity timeline synthesized from collected artifacts");
        }

        private static CollectionCoverageStep BuildMemoryAcquisitionCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            string jsonPath = Path.Combine(outputDir, ArtifactNames.MemoryAcquisitionJson);
            MemoryAcquisitionRecord rec = MemoryAcquisitionRecord.TryLoad(jsonPath);
            if (rec == null)
            {
                bool failed = ContainsFailedStep(failedSteps, "Memory acquisition");
                var step = new CollectionCoverageStep();
                step.Step = "Memory acquisition";
                if (File.Exists(jsonPath))
                {
                    step.Status = "failed";
                    step.Detail = "memory_acquisition.json is present but could not be parsed.";
                }
                else
                {
                    step.Status = failed ? "failed" : "missing";
                    step.Detail = failed
                        ? "memory_acquisition.json was not written (collection step may have aborted before sidecar)."
                        : "memory_acquisition.json not found after collection.";
                }
                step.ArtifactsPresent = present;
                step.ArtifactsMissing = missing;
                step.ArtifactCount = 0;
                return step;
            }

            if (File.Exists(jsonPath))
                present.Add(ArtifactNames.MemoryAcquisitionJson);

            string relOut = rec.OutputRelativePath ?? "";
            string combinedFull = null;
            if (!string.IsNullOrEmpty(relOut))
            {
                try
                {
                    combinedFull = Path.GetFullPath(Path.Combine(outputDir, relOut));
                }
                catch { }
            }

            bool dumpPresent = !string.IsNullOrEmpty(combinedFull) && File.Exists(combinedFull);
            if (!string.IsNullOrEmpty(relOut))
            {
                if (dumpPresent)
                    present.Add(relOut);
                else
                    missing.Add(relOut);
            }

            var s = new CollectionCoverageStep();
            s.Step = "Memory acquisition";
            string st = (rec.Status ?? "").Trim().ToLowerInvariant();
            if (st != "complete" && st != "partial" && st != "failed" && st != "skipped" && st != "missing")
                st = "failed";

            string detail = string.IsNullOrEmpty(rec.Detail)
                ? "See memory_acquisition.json for tool path, timing, and hashes."
                : rec.Detail;
            if (!string.IsNullOrEmpty(relOut) && !dumpPresent)
            {
                if (string.Equals(st, "complete", StringComparison.OrdinalIgnoreCase))
                {
                    st = "failed";
                    detail = detail + " [Coverage] Sidecar reported complete but expected dump is absent: " + relOut + ".";
                }
                else if (string.Equals(st, "partial", StringComparison.OrdinalIgnoreCase))
                {
                    detail = detail + " [Coverage] Expected dump absent on disk: " + relOut + ".";
                }
            }

            s.Status = st;
            s.Detail = detail;
            s.ArtifactsPresent = present;
            s.ArtifactsMissing = missing;
            s.ArtifactCount = present.Count;
            return s;
        }

        private static CollectionCoverageStep BuildMemoryAnalysisCoverageStep(string outputDir, System.Collections.Generic.List<string> failedSteps)
        {
            var present = new System.Collections.Generic.List<string>();
            var missing = new System.Collections.Generic.List<string>();
            string jsonPath = Path.Combine(outputDir, ArtifactNames.MemoryAnalysisJson);
            MemoryAnalysisRecord rec = MemoryAnalysisRecord.TryLoad(jsonPath);
            if (rec == null)
            {
                bool failed = ContainsFailedStep(failedSteps, "Memory analysis handoff");
                var step = new CollectionCoverageStep();
                step.Step = "Memory analysis handoff";
                if (File.Exists(jsonPath))
                {
                    step.Status = "failed";
                    step.Detail = "memory_analysis.json is present but could not be parsed.";
                }
                else
                {
                    step.Status = failed ? "failed" : "missing";
                    step.Detail = failed
                        ? "memory_analysis.json was not written (analysis handoff may have aborted before sidecar)."
                        : "memory_analysis.json not found after collection.";
                }
                step.ArtifactsPresent = present;
                step.ArtifactsMissing = missing;
                step.ArtifactCount = 0;
                return step;
            }

            if (File.Exists(jsonPath))
                present.Add(ArtifactNames.MemoryAnalysisJson);

            string outputDirRel = rec.OutputDirectoryRelativePath ?? "";
            string outputDirFull = null;
            if (!string.IsNullOrEmpty(outputDirRel))
            {
                try { outputDirFull = Path.GetFullPath(Path.Combine(outputDir, outputDirRel)); }
                catch { }
            }

            if (!string.IsNullOrEmpty(outputDirRel))
            {
                if (!string.IsNullOrEmpty(outputDirFull) && Directory.Exists(outputDirFull))
                    present.Add(outputDirRel + "\\");
                else
                    missing.Add(outputDirRel + "\\");
            }

            if (rec.OutputFiles != null)
            {
                foreach (string rel in rec.OutputFiles.Where(v => !string.IsNullOrWhiteSpace(v)).Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    try
                    {
                        string full = Path.GetFullPath(Path.Combine(outputDir, rel));
                        if (File.Exists(full))
                            present.Add(rel);
                        else
                            missing.Add(rel);
                    }
                    catch
                    {
                        missing.Add(rel);
                    }
                }
            }

            var s = new CollectionCoverageStep();
            s.Step = "Memory analysis handoff";
            string st = (rec.Status ?? "").Trim().ToLowerInvariant();
            if (st != "complete" && st != "partial" && st != "failed" && st != "skipped" && st != "missing")
                st = "failed";

            string detail = string.IsNullOrEmpty(rec.Detail)
                ? "See memory_analysis.json for external tool command, timing, and generated output files."
                : rec.Detail;

            int outputFileCount = rec.OutputFiles != null
                ? rec.OutputFiles.Count(v => !string.IsNullOrWhiteSpace(v))
                : 0;
            bool outputDirectoryExists = !string.IsNullOrEmpty(outputDirFull) && Directory.Exists(outputDirFull);
            if ((string.Equals(st, "complete", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(st, "partial", StringComparison.OrdinalIgnoreCase)) &&
                (!outputDirectoryExists || outputFileCount <= 0))
            {
                if (string.Equals(st, "complete", StringComparison.OrdinalIgnoreCase))
                {
                    st = "failed";
                    detail = detail + " [Coverage] Sidecar reported complete but analysis outputs are absent.";
                }
                else
                {
                    detail = detail + " [Coverage] Analysis outputs are absent on disk.";
                }
            }

            s.Status = st;
            s.Detail = detail;
            s.ArtifactsPresent = present.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            s.ArtifactsMissing = missing.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            s.ArtifactCount = s.ArtifactsPresent.Count;
            return s;
        }

        private static string FormatMftTime(DateTime time)
        {
            return time.Year <= 1601 ? "" : time.ToString("o", System.Globalization.CultureInfo.InvariantCulture);
        }

        private static CollectionCoverageStep CreateCoverageStep(string stepName, bool failed, System.Collections.Generic.List<string> present, System.Collections.Generic.List<string> missing, string detail)
        {
            int rejected;
            if (FolderGaps.TryGetValue(stepName, out rejected) && rejected > 0)
                missing.Add("Folders skipped as unsafe, redirected or unreadable: " + rejected + ".");
            string copyGap;
            if (CopyGaps.TryGetValue(stepName, out copyGap) && !string.IsNullOrEmpty(copyGap))
            {
                missing.Add(copyGap);
                detail = string.IsNullOrEmpty(detail) ? copyGap : detail + "; " + copyGap;
            }
            // Acquired with caveats (shared-write opens, hard links): detail only, not a gap.
            string copyInfo;
            if (CopyInfo.TryGetValue(stepName, out copyInfo) && !string.IsNullOrEmpty(copyInfo))
                detail = string.IsNullOrEmpty(detail) ? copyInfo : detail + "; " + copyInfo;
            var step = new CollectionCoverageStep();
            step.Step = stepName;
            step.Detail = detail ?? "";
            step.ArtifactsPresent = present ?? new System.Collections.Generic.List<string>();
            step.ArtifactsMissing = missing ?? new System.Collections.Generic.List<string>();
            step.ArtifactCount = step.ArtifactsPresent.Count;
            step.Status = DetermineCoverageStatus(failed, step.ArtifactsPresent.Count, step.ArtifactsMissing.Count);
            return step;
        }

#if INCLUDE_TESTS
        /// <summary>
        /// Self-tests build coverage reports without enabling SeBackupPrivilege: once enabled it stays on for the
        /// process, and later tests that expect a deny ACE to apply would then pass or fail depending on test order.
        /// </summary>
        internal static bool SkipBackupPrivilegeForTest;
#endif

        private static void PopulateCollectionRuntimeContext(CollectionCoverageReport report)
        {
            if (report == null)
                return;

            try
            {
                report.CollectorUser = WindowsIdentity.GetCurrent() != null ? (WindowsIdentity.GetCurrent().Name ?? "") : "";
            }
            catch (Exception ex)
            {
                Logger.Warning("PopulateCollectionRuntimeContext user: " + ex.Message);
                report.CollectorUser = "";
            }

            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    report.IsAdministrator = id != null && new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("PopulateCollectionRuntimeContext admin: " + ex.Message);
                report.IsAdministrator = false;
            }

            bool requestPrivilege = true;
#if INCLUDE_TESTS
            if (SkipBackupPrivilegeForTest)
            {
                requestPrivilege = false;
                report.BackupPrivilegeStatus = "not requested (self-test)";
            }
#endif
            if (requestPrivilege)
            try
            {
                string status;
                report.BackupPrivilegeEnabled = IR_Collect.MFT.NativeMethods.EnableBackupPrivilege(out status);
                report.BackupPrivilegeStatus = status ?? "";
            }
            catch (Exception ex)
            {
                Logger.Warning("PopulateCollectionRuntimeContext backup privilege: " + ex.Message);
                report.BackupPrivilegeEnabled = false;
                report.BackupPrivilegeStatus = ex.Message ?? "unknown error";
            }

            if (report.IsAdministrator)
                report.CollectorPrivilegeState = report.BackupPrivilegeEnabled ? "Administrator+SeBackupPrivilege" : "Administrator";
            else
                report.CollectorPrivilegeState = "StandardUser";
        }

        private static string DetermineCoverageStatus(bool failed, int presentCount, int missingCount)
        {
            if (failed)
                return "failed";
            if (presentCount <= 0)
                return missingCount > 0 ? "missing" : "failed";
            return missingCount > 0 ? "partial" : "complete";
        }

        private static bool ContainsFailedStep(System.Collections.Generic.List<string> failedSteps, string stepName)
        {
            return failedSteps != null && failedSteps.Any(s => string.Equals(s, stepName, StringComparison.OrdinalIgnoreCase));
        }

        private static void AddFileCoverage(string outputDir, string relativePath, string label, System.Collections.Generic.List<string> present, System.Collections.Generic.List<string> missing)
        {
            string fullPath = Path.Combine(outputDir, relativePath);
            if (File.Exists(fullPath)) present.Add(label);
            else missing.Add(label);
        }

        private static int CountFiles(string outputDir, string[] relativePaths)
        {
            if (relativePaths == null) return 0;
            int count = 0;
            foreach (string relativePath in relativePaths)
            {
                try
                {
                    if (File.Exists(Path.Combine(outputDir, relativePath))) count++;
                }
                catch { }
            }
            return count;
        }

        private static int CountPattern(string directory, string pattern)
        {
            try
            {
                if (string.IsNullOrEmpty(directory) || !Directory.Exists(directory)) return 0;
                return Directory.GetFiles(directory, pattern ?? "*", SearchOption.TopDirectoryOnly).Length;
            }
            catch
            {
                return 0;
            }
        }

        private static System.Collections.Generic.List<string> GetPatternFiles(string directory, string pattern)
        {
            try
            {
                if (string.IsNullOrEmpty(directory) || !Directory.Exists(directory))
                    return new System.Collections.Generic.List<string>();
                return Directory.GetFiles(directory, pattern ?? "*", SearchOption.TopDirectoryOnly).ToList();
            }
            catch
            {
                return new System.Collections.Generic.List<string>();
            }
        }

        private static bool CoverageReportHasFailedSteps(CollectionCoverageReport report)
        {
            return report != null && report.Steps != null &&
                report.Steps.Any(step => step != null && string.Equals(step.Status, "failed", StringComparison.OrdinalIgnoreCase));
        }

        private static bool CoverageReportHasGaps(CollectionCoverageReport report)
        {
            return report != null && (report.PartialSteps > 0 || report.MissingSteps > 0);
        }

        /// <summary>Result of <see cref="PackDir"/>: where the ZIP was published, its hash, and a sidecar warning.</summary>
        internal sealed class PackResult
        {
            /// <summary>Absolute path of the published ZIP (a numeric suffix when the name was taken).</summary>
            internal string ZipPath;
            /// <summary>SHA-256 computed from the staged ZIP before it was published; empty when hashing failed.</summary>
            internal string Sha256 = "";
            /// <summary>Set when the .sha256 sidecar could not be published (the ZIP and Sha256 are still valid).</summary>
            internal string HashFileWarning = "";
            /// <summary>Items of the collection folder that were not read (see <see cref="CollectionZipWriter"/>); they are
            /// listed in the ZIP as <see cref="CollectionZipWriter.SkippedListName"/>.</summary>
            internal System.Collections.Generic.List<CollectionZipSkip> Skipped = new System.Collections.Generic.List<CollectionZipSkip>();
        }

        private const int MaxZipNameAttempts = 1000;

        /// <summary>
        /// Packs <paramref name="sourceDir"/> into a new ZIP (entry names use '/'; see <see cref="CollectionZipWriter"/>).
        /// The archive is written by path, so it is built in a new
        /// private staging folder next to the target (held open), given the private DACL there, hashed from a handle that
        /// shares read only, and published by renaming that same handle without replacing anything: when the name is
        /// taken, the next free <c>name_N.zip</c> is used. The <c>.sha256</c> sidecar is written in the staging folder
        /// through a handle and published the same way next to the actual ZIP. Each published file is checked to be the
        /// staged one (volume serial and file ID). When the ZIP cannot be published, the staged copy is kept and reported.
        /// </summary>
        internal static PackResult PackDir(string sourceDir, string zipFile)
        {
            string stagingDir = null;
            string stagedZip = null;
            bool keepStaged = false;
            PrivateDirectory.Outcome staging = null;
            SafeFileHandle zipHandle = null;
            try
            {
                string target = Path.GetFullPath(zipFile);
                // The staging folder gets the same link refusal as the output folder.
                stagingDir = Path.Combine(Path.GetDirectoryName(target),
                    "." + Path.GetFileName(target) + ".staging-" + Guid.NewGuid().ToString("N"));
                staging = PrivateDirectory.CreateCollectionOutput(stagingDir, false, true);
                stagedZip = Path.Combine(stagingDir, Path.GetFileName(target));
                CompressionLevel level = GetConfiguredCompressionLevel();
                var sw = Stopwatch.StartNew();
                Console.WriteLine("[i] Packaging (compression: " + level + "; choose Optimal in Advanced -> Settings for smallest output)...");
                var result = new PackResult();
                result.Skipped = CollectionZipWriter.Write(sourceDir, stagedZip, level);
                ProtectStagedZip(staging, stagingDir, stagedZip, ref keepStaged);
                try { zipHandle = PrivateOutputFile.OpenForPublish(stagedZip); }
                catch (Exception) { keepStaged = true; throw; }
                result.Sha256 = HashHandle(zipHandle);
                SafeFileHandle shaHandle = string.IsNullOrEmpty(result.Sha256) ? null :
                    StageHashFile(Path.Combine(stagingDir, Path.GetFileName(target) + ".sha256"), result.Sha256, result);
                bool shaPublished = false;
                try
                {
                    try { result.ZipPath = PublishUnique(zipHandle, target); }
                    catch (PublishedUnverifiedException) { stagedZip = null; throw; }
                    catch (Exception) { keepStaged = true; throw; }
                    stagedZip = null;
                    if (shaHandle != null)
                        shaPublished = PublishHashFile(shaHandle, result.ZipPath + ".sha256", result);
                }
                finally
                {
                    if (shaHandle != null)
                    {
                        if (!shaPublished) PrivateOutputFile.TryDeleteByHandle(shaHandle, "staged hash file");
                        shaHandle.Dispose();
                    }
                }
                sw.Stop();
                Console.WriteLine(string.Format("    [t] Packaging done in {0:N1}s", sw.Elapsed.TotalSeconds));
                return result;
            }
            catch (Exception ex)
            {
                string message = keepStaged && stagedZip != null
                    ? ex.Message + "; the packaged ZIP is kept in " + stagedZip : ex.Message;
                Console.WriteLine("Packaging failed: " + message);
                Logger.Error("PackDir", ex);
                throw new IOException("Packaging failed: " + message, ex);
            }
            finally
            {
                CleanUpStaging(staging, zipHandle, stagedZip, keepStaged);
            }
        }

        // Local NTFS must give the ZIP its private DACL (keep the staged copy otherwise); a share may refuse explicit
        // ACLs, and the ZIP then keeps the staging folder's permissions.
        private static void ProtectStagedZip(PrivateDirectory.Outcome staging, string stagingDir, string stagedZip, ref bool keepStaged)
        {
            try { PrivateOutputFile.Protect(stagedZip); }
            catch (Exception protectError)
            {
                if (staging.Status == PrivateDirectory.Protected && !PrivateDirectory.IsRemote(stagingDir))
                {
                    keepStaged = true;
                    throw new IOException("Could not set private permissions on the ZIP (" + protectError.Message + ")", protectError);
                }
                Console.WriteLine("[!] Could not set private permissions on the ZIP: " + protectError.Message);
                Logger.Warning("PackDir: could not set private ZIP permissions: " + protectError.Message);
            }
        }

        // Renames the hashed handle to the target, or to name_1.zip, name_2.zip ... when a name (or its .sha256) is taken.
        private static string PublishUnique(SafeFileHandle zipHandle, string target)
        {
            string folder = Path.GetDirectoryName(target);
            string stem = Path.GetFileNameWithoutExtension(target);
            string extension = Path.GetExtension(target);
            for (int i = 0; i < MaxZipNameAttempts; i++)
            {
                string candidate = i == 0 ? target : Path.Combine(folder, stem + "_" + i + extension);
                // A folder with either name counts as taken too.
                if (File.Exists(candidate) || Directory.Exists(candidate) ||
                    File.Exists(candidate + ".sha256") || Directory.Exists(candidate + ".sha256")) continue;
                try { PrivateOutputFile.RenameNoReplace(zipHandle, candidate); }
                catch (IOException ex)
                {
                    int error = PrivateOutputFile.Win32Error(ex);
                    if (error == PrivateOutputFile.FileExistsError || error == PrivateOutputFile.AlreadyExistsError) continue;
                    throw;
                }
                if (!PrivateOutputFile.IsSameFile(zipHandle, candidate))
                    throw new PublishedUnverifiedException(candidate);
                if (i != 0) Console.WriteLine("[!] " + Path.GetFileName(target) + " already exists; the ZIP is published as " + Path.GetFileName(candidate));
                return candidate;
            }
            throw new IOException("No free ZIP name next to " + target);
        }

        /// <summary>The rename succeeded but the file at the published name could not be confirmed as the packaged one.</summary>
        internal sealed class PublishedUnverifiedException : IOException
        {
            internal PublishedUnverifiedException(string published)
                : base("The ZIP was published as " + published + " but could not be verified as the packaged file") { }
        }

        // The sidecar is written in the private staging folder through a handle; a failure is a warning only.
        private static SafeFileHandle StageHashFile(string path, string sha256, PackResult result)
        {
            SafeFileHandle handle = null;
            try
            {
                handle = PrivateOutputFile.CreateNewForPublish(path);
                PrivateOutputFile.WriteAll(handle, new System.Text.UTF8Encoding(false).GetBytes(sha256));
                return handle;
            }
            catch (Exception ex)
            {
                if (handle != null)
                {
                    PrivateOutputFile.TryDeleteByHandle(handle, "staged hash file");
                    handle.Dispose();
                }
                result.HashFileWarning = HashFileWarning(Path.GetFileName(path), ex.Message, sha256);
                return null;
            }
        }

        private static bool PublishHashFile(SafeFileHandle handle, string target, PackResult result)
        {
            try
            {
                PrivateOutputFile.RenameNoReplace(handle, target);
                if (!PrivateOutputFile.IsSameFile(handle, target))
                    throw new IOException("the published file is not the staged one");
                return true;
            }
            catch (Exception ex)
            {
                // A name taken after the check: the ZIP and its printed hash stand; the staged sidecar is removed.
                result.HashFileWarning = HashFileWarning(Path.GetFileName(target), ex.Message, result.Sha256);
                return false;
            }
        }

        internal static string HashFileWarning(string name, string reason, string sha256)
        {
            string warning = "Could not write " + name + " (" + reason + "); the SHA-256 is " + sha256 + ".";
            Logger.Warning("SHA256 sidecar: " + warning);
            return warning;
        }

        // Staged files are removed through their handles while the staging folder is still held, never by name after;
        // the empty staging folder is removed through its own handle. A kept staged ZIP stays with its folder.
        private static void CleanUpStaging(PrivateDirectory.Outcome staging, SafeFileHandle zipHandle, string stagedZip, bool keepStaged)
        {
            if (zipHandle != null)
            {
                if (stagedZip != null && !keepStaged) PrivateOutputFile.TryDeleteByHandle(zipHandle, "staged ZIP");
                zipHandle.Dispose();
            }
            else if (stagedZip != null && !keepStaged && staging != null && staging.Handle != null)
            {
                // The ZIP writer failed before a handle existed: the partial file is in the held private folder.
                AtomicFile.TryDelete(stagedZip);
            }
            if (staging == null) return;
            if (!keepStaged) PrivateOutputFile.TryDeleteByHandle(staging.Handle, "packaging staging folder");
            staging.Dispose();
        }

        // Reads through a non-owning wrapper so the publish handle stays open for the rename.
        private static string HashHandle(SafeFileHandle handle)
        {
            try
            {
                using (var stream = new FileStream(new SafeFileHandle(handle.DangerousGetHandle(), false), FileAccess.Read, 65536))
                using (var sha = SHA256.Create())
                    return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
            }
            catch (Exception ex)
            {
                Console.WriteLine("SHA256 failed: " + ex.Message);
                Logger.Warning("PackDir SHA256: " + ex.Message);
                return "";
            }
        }

        private static void TryDeleteEmptyDirectory(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                if (Directory.Exists(path)) Directory.Delete(path, false);
            }
            catch (Exception ex)
            {
                Logger.Warning("Packaging staging folder cleanup: " + (ex.Message ?? ""));
            }
        }

        internal static void ValidateCollectionOutputTargets(string outputDir, string zipPath, string shaPath)
        {
            var collisions = new System.Collections.Generic.List<string>();
            if (!string.IsNullOrEmpty(outputDir) && Directory.Exists(outputDir)) collisions.Add(outputDir);
            if (!string.IsNullOrEmpty(zipPath) && File.Exists(zipPath)) collisions.Add(zipPath);
            if (!string.IsNullOrEmpty(shaPath) && File.Exists(shaPath)) collisions.Add(shaPath);
            if (collisions.Count > 0)
                throw new IOException(
                    "Collection output already exists. Use a unique Evidence ID; existing evidence was not modified: " +
                    string.Join(", ", collisions.ToArray()));
        }

        /// <summary>
        /// Claims a new output folder (never an existing one) with a protected DACL (SYSTEM and Administrators when
        /// elevated, plus the current user when not). Folders and files the collectors create inside inherit it.
        /// The returned outcome holds the verified folder handle; the caller must dispose it.
        /// </summary>
        internal static PrivateDirectory.Outcome CreateCollectionOutputDirectory(string outputDir)
        {
            if (string.IsNullOrWhiteSpace(outputDir))
                throw new ArgumentException("Collection output directory is null or empty.", "outputDir");
            // Checked before Path.GetFullPath, which would drop a trailing dot or space from a folder name.
            PrivateDirectory.RefuseRewrittenNames(outputDir);
            return PrivateDirectory.CreateCollectionOutput(Path.GetFullPath(outputDir), true, true);
        }

        internal static void WriteNewTextAtomic(string destination, string content)
        {
            string temp = AtomicFile.CreateTempPath(destination);
            try
            {
                using (var stream = PrivateOutputFile.CreateNew(temp))
                using (var writer = new StreamWriter(stream, new System.Text.UTF8Encoding(false)))
                    writer.Write(content ?? "");
                File.Move(temp, Path.GetFullPath(destination));
                temp = null;
            }
            finally
            {
                AtomicFile.TryDelete(temp);
            }
        }

        // Live-response packaging favors speed: the ZIP is a transient transport artifact and the large
        // MFT/raw files compress slowly. Configurable in Advanced -> Settings (CollectionZipCompression:
        // Fastest | Optimal | NoCompression); default Fastest (packs notably faster, somewhat larger).
        private static CompressionLevel GetConfiguredCompressionLevel()
        {
            try
            {
                string v = ConfigManager.NormalizeZipCompression(new ConfigManager().Get("CollectionZipCompression"));
                if (v == ConfigManager.ZipCompressionOptimal) return CompressionLevel.Optimal;
                if (v == ConfigManager.ZipCompressionNone) return CompressionLevel.NoCompression;
            }
            catch (Exception ex) { Logger.Warning("GetConfiguredCompressionLevel: " + (ex.Message ?? "")); }
            return CompressionLevel.Fastest;
        }

        private const int MaxEvidenceIdLength = 64;

        private static string NormalizeEvidenceId(string evidenceId)
        {
            string id = evidenceId;
            if (string.IsNullOrWhiteSpace(id))
            {
                id = GenerateEvidenceId();
            }
            id = SanitizeFileName(id.Trim());
            if (id.Length > MaxEvidenceIdLength) id = id.Substring(0, MaxEvidenceIdLength);
            var allowed = new System.Text.StringBuilder(id.Length);
            foreach (char ch in id)
            {
                if (char.IsLetterOrDigit(ch) || ch == '-' || ch == '_') allowed.Append(ch);
                else allowed.Append('_');
            }
            return allowed.ToString();
        }

        private static string GenerateEvidenceId()
        {
            string letters = RandomLetters(2);
            string ts = DateTime.Now.ToString("yyyyMMddHHmm");
            return letters + "-" + ts;
        }

        private static string RandomLetters(int count)
        {
            const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
            var rnd = new Random(Guid.NewGuid().GetHashCode());
            char[] chars = new char[count];
            for (int i = 0; i < count; i++)
            {
                chars[i] = alphabet[rnd.Next(0, alphabet.Length)];
            }
            return new string(chars);
        }

        private static string SanitizeFileName(string name)
        {
            foreach (char c in Path.GetInvalidFileNameChars())
            {
                name = name.Replace(c.ToString(), "_");
            }
            return name;
        }

        internal static string ComputeSha256(string path)
        {
            try
            {
                if (!File.Exists(path)) return "";
                using (var sha = SHA256.Create())
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    byte[] hash = sha.ComputeHash(fs);
                    return BitConverter.ToString(hash).Replace("-", "");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("SHA256 failed: " + ex.Message);
                return "";
            }
        }

        // Per-collection step timings, written to collection_timing.txt before packaging so the slowest
        // collectors are visible even in GUI mode (where Console output is not displayed).
        private static readonly System.Collections.Generic.List<System.Collections.Generic.KeyValuePair<string, double>> _stepTimings =
            new System.Collections.Generic.List<System.Collections.Generic.KeyValuePair<string, double>>();

        private static readonly System.Collections.Generic.Dictionary<string, int> FolderGaps = new System.Collections.Generic.Dictionary<string, int>();
        private static readonly System.Collections.Generic.Dictionary<string, string> CopyGaps = new System.Collections.Generic.Dictionary<string, string>();
        private static readonly System.Collections.Generic.Dictionary<string, string> CopyInfo = new System.Collections.Generic.Dictionary<string, string>();

        internal static void RunCollectorStep(string stepName, Action action, System.Collections.Generic.List<string> failedSteps)
        {
            IR_Collect.Collectors.SystemCollector.FolderRejections = 0;
            FolderGaps[stepName] = 0;
            NoFollowSourceCopy.ResetStepCounters();
            CopyGaps[stepName] = "";
            CopyInfo[stepName] = "";
            var sw = Stopwatch.StartNew();
            try
            {
                if (action != null) action();
            }
            catch (Exception ex)
            {
                Console.WriteLine(stepName + " Error: " + ex.Message);
                Logger.Error(stepName, ex);
                if (failedSteps != null) failedSteps.Add(stepName);
            }
            finally
            {
                FolderGaps[stepName] = IR_Collect.Collectors.SystemCollector.FolderRejections;
                string copyGap = NoFollowSourceCopy.StepGapNote();
                CopyGaps[stepName] = copyGap;
                if (copyGap.Length != 0) Console.WriteLine("    [!] " + stepName + ": " + copyGap);
                string copyInfo = NoFollowSourceCopy.StepInfoNote();
                CopyInfo[stepName] = copyInfo;
                if (copyInfo.Length != 0) Console.WriteLine("    [i] " + stepName + ": " + copyInfo);
                sw.Stop();
                double sec = sw.Elapsed.TotalSeconds;
                // Per-step timing: shown on the console (CLI) and persisted to collection_timing.txt.
                lock (_stepTimings) { _stepTimings.Add(new System.Collections.Generic.KeyValuePair<string, double>(stepName, sec)); }
                Console.WriteLine(string.Format("    [t] {0} done in {1:N1}s", stepName, sec));
            }
        }

        // Write a sorted (slowest-first) per-step timing file into the collection output, so the timing
        // breakdown is available from the ZIP regardless of GUI/CLI console capture.
        private static void WriteCollectionTiming(string outputDir)
        {
            System.Collections.Generic.List<System.Collections.Generic.KeyValuePair<string, double>> snapshot;
            lock (_stepTimings) { snapshot = new System.Collections.Generic.List<System.Collections.Generic.KeyValuePair<string, double>>(_stepTimings); }
            if (snapshot.Count == 0) return;
            double total = 0; foreach (var t in snapshot) total += t.Value;
            var sb = new System.Text.StringBuilder();
            sb.AppendLine("Step\tSeconds");
            foreach (var t in snapshot.OrderByDescending(x => x.Value))
                sb.AppendLine(t.Key + "\t" + t.Value.ToString("F1"));
            sb.AppendLine("TOTAL_collectors\t" + total.ToString("F1"));
            File.WriteAllText(Path.Combine(outputDir, "collection_timing.txt"), sb.ToString(), new System.Text.UTF8Encoding(false));
        }


        /// <summary>Run allow-listed System32 tools, via cmd.exe or directly (RunProcessDirect). Callers pass fixed
        /// literal arguments or values validated upstream (drive letter A-Z, SID format); EscapeArgForCmd is not
        /// applied on these paths.</summary>
        public static class CommandHelper
        {
            private sealed class CommandResult
            {
                public string Output;
                public string Error;
                public int ExitCode;
            }

            /// <summary>Maps an allow-listed tool name to an absolute path under %SystemRoot%\System32 (cmd.exe builtins excepted).</summary>
            public static string ResolveSystemTool(string name)
            {
                if (string.IsNullOrWhiteSpace(name))
                    throw new ArgumentException("Tool name is required.", "name");
                string key = name.Trim();
                if (key.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    key = key.Substring(0, key.Length - 4);
                if (key.EndsWith(".com", StringComparison.OrdinalIgnoreCase))
                    key = key.Substring(0, key.Length - 4);

                if (string.Equals(key, "echo", StringComparison.OrdinalIgnoreCase))
                    return "echo";

                string relative = MapAllowListedToolRelative(key);
                if (relative == null)
                    throw new ArgumentException("Tool is not allow-listed for external execution: " + name, "name");

                string sysDir = Environment.SystemDirectory ?? "";
                if (string.IsNullOrEmpty(sysDir))
                    throw new InvalidOperationException("System directory is unknown.");
                string full = Path.Combine(sysDir, relative);
                if (!File.Exists(full) && string.Equals(key, "wmic", StringComparison.OrdinalIgnoreCase))
                {
                    string alt = Path.Combine(sysDir, Path.Combine("wbem", "wmic.exe"));
                    if (File.Exists(alt)) return alt;
                }
                if (!File.Exists(full))
                    throw new FileNotFoundException("System tool not found: " + full, full);
                return full;
            }

            private static string MapAllowListedToolRelative(string key)
            {
                if (string.Equals(key, "wmic", StringComparison.OrdinalIgnoreCase))
                    return Path.Combine("wbem", "WMIC.exe");
                if (string.Equals(key, "powershell", StringComparison.OrdinalIgnoreCase))
                    return Path.Combine("WindowsPowerShell", "v1.0", "powershell.exe");
                if (string.Equals(key, "chcp", StringComparison.OrdinalIgnoreCase))
                    return "chcp.com";

                string[] plain = new string[]
                {
                    "cmd", "schtasks", "systeminfo", "cmdkey", "klist", "fsutil", "reg", "netstat",
                    "wevtutil", "esentutl", "arp", "ipconfig"
                };
                foreach (string p in plain)
                {
                    if (string.Equals(key, p, StringComparison.OrdinalIgnoreCase))
                        return p + ".exe";
                }
                return null;
            }

            private static string TokenForCmdLine(string executablePath)
            {
                if (string.IsNullOrEmpty(executablePath)) return "\"\"";
                if (executablePath.IndexOf(' ') >= 0)
                    return "\"" + executablePath + "\"";
                return executablePath;
            }

            /// <summary>Builds cmd.exe Arguments for /d /v:off /s /c wrapped UTF-8 chcp + tool invocation.</summary>
            internal static string BuildCmdExeWrappedCommandArguments(string chcpExecutable, string toolExecutable, string toolArgs)
            {
                string chcp = TokenForCmdLine(chcpExecutable ?? "");
                string tool = TokenForCmdLine(toolExecutable ?? "");
                string argsPart = toolArgs ?? "";
                if (argsPart.Length > 0)
                    argsPart = " " + argsPart;
                string inner = chcp + " 65001 > nul && " + tool + argsPart;
                return "/d /v:off /s /c \"" + inner + "\"";
            }

            internal static void ApplyNoDefaultCurrentDirectoryInExePath(ProcessStartInfo psi)
            {
                try
                {
                    if (psi.EnvironmentVariables != null)
                        psi.EnvironmentVariables["NoDefaultCurrentDirectoryInExePath"] = "1";
                }
                catch { /* best-effort */ }
            }

            /// <summary>Quote one argument for a direct CreateProcess command line (no cmd.exe), following
            /// the CommandLineToArgvW / MSVC CRT rules: backslashes are literal unless they precede a
            /// double quote, so a run of N backslashes before an embedded quote becomes 2N+1, and a
            /// trailing run before the closing quote becomes 2N (e.g. a path ending in '\').</summary>
            public static string QuoteProcessArgument(string arg)
            {
                if (arg == null || arg.Length == 0) return "\"\"";
                if (arg.IndexOfAny(new char[] { ' ', '\t', '\n', '\v', '"' }) < 0)
                    return arg;
                var sb = new System.Text.StringBuilder(arg.Length + 2);
                sb.Append('"');
                int backslashes = 0;
                foreach (char ch in arg)
                {
                    if (ch == '\\')
                    {
                        backslashes++;
                        continue;
                    }
                    if (ch == '"')
                    {
                        sb.Append('\\', backslashes * 2 + 1);
                        sb.Append('"');
                    }
                    else
                    {
                        sb.Append('\\', backslashes);
                        sb.Append(ch);
                    }
                    backslashes = 0;
                }
                sb.Append('\\', backslashes * 2);
                sb.Append('"');
                return sb.ToString();
            }

            /// <summary>Run an allow-listed tool without cmd.exe (e.g. reg save / reg export).</summary>
            public static void RunProcessDirect(string toolName, string arguments)
            {
                CommandResult result = RunProcessDirectCore(toolName, arguments);
                if (result.ExitCode != 0)
                {
                    string detail = !string.IsNullOrWhiteSpace(result.Error) ? result.Error : result.Output;
                    string message = string.Format("{0} exited with code {1}", toolName, result.ExitCode);
                    if (!string.IsNullOrWhiteSpace(detail))
                    {
                        detail = detail.Replace("\r", " ").Replace("\n", " ").Trim();
                        if (detail.Length > 240) detail = detail.Substring(0, 237) + "...";
                        message += ": " + detail;
                    }
                    Logger.Warning("CommandHelper.RunProcessDirect " + toolName + ": " + message);
                    throw new InvalidOperationException(message);
                }
            }

            private static CommandResult RunProcessDirectCore(string toolName, string arguments)
            {
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = ResolveSystemTool(toolName);
                    psi.Arguments = arguments ?? "";
                    psi.RedirectStandardOutput = true;
                    psi.RedirectStandardError = true;
                    psi.UseShellExecute = false;
                    psi.CreateNoWindow = true;
                    psi.StandardOutputEncoding = System.Text.Encoding.UTF8;
                    psi.StandardErrorEncoding = System.Text.Encoding.UTF8;
                    ApplyNoDefaultCurrentDirectoryInExePath(psi);
                    using (Process p = Process.Start(psi))
                    {
                        var errSb = new System.Text.StringBuilder();
                        var errThread = new System.Threading.Thread(delegate()
                        {
                            try { errSb.Append(p.StandardError.ReadToEnd()); }
                            catch { }
                        });
                        errThread.IsBackground = true;
                        errThread.Start();
                        string output;
                        try { output = p.StandardOutput.ReadToEnd(); }
                        catch { output = ""; }
                        if (!p.WaitForExit(CommandTimeoutMs))
                        {
                            try { p.Kill(); } catch { }
                            errThread.Join(2000);
                            throw new TimeoutException(string.Format("{0} timed out after {1} ms", toolName, CommandTimeoutMs));
                        }
                        p.WaitForExit();
                        errThread.Join(2000);
                        return new CommandResult
                        {
                            Output = output,
                            Error = errSb.ToString(),
                            ExitCode = p.ExitCode
                        };
                    }
                }
                catch (Exception ex)
                {
                    Logger.Warning("CommandHelper.RunProcessDirectCore " + toolName + ": " + ex.Message);
                    throw;
                }
            }

            /// <summary>Escape one argument for cmd.exe so that space, ", and &amp; do not break parsing. Call when building args that contain paths.</summary>
            public static string EscapeArgForCmd(string arg)
            {
                if (arg == null) return "\"\"";
                if (arg.IndexOf('%') >= 0)
                    throw new ArgumentException("Argument must not contain '%' (cmd expands variables even inside quotes).", "arg");
                // Windows path/identifier arguments cannot legally contain a double-quote.
                // Strip any stray '"' defensively: cmd.exe treats '"' as a quote toggle, so an
                // embedded quote could break out of the wrapping below and expose the tail to the
                // shell. Removing it cannot corrupt a real path (the char is illegal in paths).
                string sanitized = arg.IndexOf('"') >= 0 ? arg.Replace("\"", "") : arg;
                // Quote when the value contains a space or any cmd metacharacter (% rejected above).
                if (sanitized.IndexOfAny(new char[] { ' ', '&', '^', '|', '<', '>', '(', ')', '!', '"' }) < 0)
                    return sanitized;
                // Inside double quotes cmd.exe does not process & | < > ^ ( ), so the value is passed
                // through verbatim. It DOES still expand %VAR% inside quotes, which is why '%' is
                // rejected above rather than quoted.
                return "\"" + sanitized + "\"";
            }

            public static string Run(string fileName, string args)
            {
                CommandResult result = RunCore(fileName, args);
                if (result.ExitCode != 0)
                {
                    string detail = !string.IsNullOrWhiteSpace(result.Error) ? result.Error : result.Output;
                    string message = string.Format("{0} exited with code {1}", fileName, result.ExitCode);
                    if (!string.IsNullOrWhiteSpace(detail))
                    {
                        detail = detail.Replace("\r", " ").Replace("\n", " ").Trim();
                        if (detail.Length > 240) detail = detail.Substring(0, 237) + "...";
                        message += ": " + detail;
                    }
                    Logger.Warning("CommandHelper.Run " + fileName + ": " + message);
                    throw new InvalidOperationException(message);
                }
                return result.Output ?? "";
            }

            /// <summary>Upper bound for any single external command. Prevents a hung child
            /// (e.g. wmic blocked on a slow domain, fsutil on a giant journal) from stalling
            /// the whole collection indefinitely.</summary>
            private const int CommandTimeoutMs = 300000; // 5 minutes

            private static CommandResult RunCore(string fileName, string args)
            {
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = ResolveSystemTool("cmd");
                    psi.Arguments = BuildCmdExeWrappedCommandArguments(
                        ResolveSystemTool("chcp"), ResolveSystemTool(fileName), args);
                    psi.RedirectStandardOutput = true;
                    psi.RedirectStandardError = true;
                    psi.UseShellExecute = false;
                    psi.CreateNoWindow = true;
                    ApplyNoDefaultCurrentDirectoryInExePath(psi);
                    // Important: Set encoding to UTF8 to read the 65001 output correctly
                    psi.StandardOutputEncoding = System.Text.Encoding.UTF8;
                    psi.StandardErrorEncoding = System.Text.Encoding.UTF8;

                    using (Process p = Process.Start(psi))
                    {
                        // Drain stderr on a background thread while reading stdout on this thread.
                        // Reading one stream fully before the other can deadlock if the child fills
                        // the second pipe's buffer (~4 KB) while we are still blocked on the first.
                        var errSb = new System.Text.StringBuilder();
                        var errThread = new System.Threading.Thread(delegate()
                        {
                            try { errSb.Append(p.StandardError.ReadToEnd()); }
                            catch { /* pipe closed / process gone */ }
                        });
                        errThread.IsBackground = true;
                        errThread.Start();

                        string output;
                        try { output = p.StandardOutput.ReadToEnd(); }
                        catch { output = ""; }

                        if (!p.WaitForExit(CommandTimeoutMs))
                        {
                            try { p.Kill(); } catch { /* may already be exiting */ }
                            errThread.Join(2000);
                            string msg = string.Format("{0} timed out after {1} ms", fileName, CommandTimeoutMs);
                            Logger.Warning("CommandHelper.Run " + fileName + ": " + msg);
                            throw new TimeoutException(msg);
                        }
                        // Ensure the process is fully reaped and the stderr drain has finished.
                        p.WaitForExit();
                        errThread.Join(2000);

                        return new CommandResult
                        {
                            Output = output,
                            Error = errSb.ToString(),
                            ExitCode = p.ExitCode
                        };
                    }
                }
                catch (Exception ex)
                {
                    Logger.Warning("CommandHelper.Run " + fileName + ": " + ex.Message);
                    throw;
                }
            }

            public static void RunToFile(string fileName, string args, string outputFile)
            {
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = ResolveSystemTool("cmd");
                    psi.Arguments = BuildCmdExeWrappedCommandArguments(
                        ResolveSystemTool("chcp"), ResolveSystemTool(fileName), args);
                    psi.RedirectStandardOutput = true;
                    psi.RedirectStandardError = true;
                    psi.UseShellExecute = false;
                    psi.CreateNoWindow = true;
                    ApplyNoDefaultCurrentDirectoryInExePath(psi);
                    psi.StandardOutputEncoding = System.Text.Encoding.UTF8;
                    psi.StandardErrorEncoding = System.Text.Encoding.UTF8;

                    using (Process p = Process.Start(psi))
                    {
                        var errSb = new System.Text.StringBuilder();
                        var errThread = new System.Threading.Thread(delegate()
                        {
                            try { errSb.Append(p.StandardError.ReadToEnd()); } catch { }
                        });
                        errThread.IsBackground = true;
                        errThread.Start();

                        // Stream stdout straight to the file in chunks so a huge result (e.g. a busy
                        // volume's USN journal CSV — potentially GB) is never buffered whole in memory.
                        using (var writer = new StreamWriter(outputFile, false, new System.Text.UTF8Encoding(false)))
                        {
                            char[] buffer = new char[65536];
                            int read;
                            while ((read = p.StandardOutput.Read(buffer, 0, buffer.Length)) > 0)
                                writer.Write(buffer, 0, read);
                        }

                        if (!p.WaitForExit(CommandTimeoutMs))
                        {
                            try { p.Kill(); } catch { }
                            errThread.Join(2000);
                            throw new TimeoutException(string.Format("{0} timed out after {1} ms", fileName, CommandTimeoutMs));
                        }
                        p.WaitForExit();
                        errThread.Join(2000);

                        if (p.ExitCode != 0)
                        {
                            string detail = errSb.ToString();
                            string message = string.Format("{0} exited with code {1}", fileName, p.ExitCode);
                            if (!string.IsNullOrWhiteSpace(detail))
                            {
                                detail = detail.Replace("\r", " ").Replace("\n", " ").Trim();
                                if (detail.Length > 240) detail = detail.Substring(0, 237) + "...";
                                message += ": " + detail;
                            }
                            throw new InvalidOperationException(message);
                        }
                    }
                }
                catch (Exception ex)
                {
                    // All-or-nothing (matches the prior Run()+WriteAllText behavior): never leave a
                    // partial output file behind on timeout / non-zero exit / any error.
                    TryDeleteFile(outputFile);
                    Logger.Warning("CommandHelper.RunToFile " + fileName + ": " + ex.Message);
                    throw;
                }
            }

            private static void TryDeleteFile(string path)
            {
                try { if (!string.IsNullOrEmpty(path) && File.Exists(path)) File.Delete(path); } catch { }
            }
            
            public static void RunCommand(string fileName, string args)
            {
                Run(fileName, args);
            }
        }
    }
}
