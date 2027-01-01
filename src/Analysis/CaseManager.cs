using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using IR_Collect.Utils;
using IR_Collect.Analysis.Correlation;
using IR_Collect;

namespace IR_Collect.Analysis
{
    public class CaseData
    {
        public string Hostname { get; set; }
        public string CaseID { get; set; }
        public string SourceZip { get; set; }
        public string SourceFormat { get; set; }
        public string SourceEvidenceSha256 { get; set; }
        /// <summary>Immutable evidence root. Analysis must not write below this path.</summary>
        public string EvidencePath { get; set; }
        /// <summary>Name of the lone top folder the loader opened as the evidence root, or null when it did not.</summary>
        internal string UnwrappedFolderName { get; set; }
        /// <summary>Writable workspace for canonical derivatives, caches, workflow, and analysis output.</summary>
        public string AnalysisPath { get; set; }
        public string ExtractPath { get; set; }
        public string CachePath { get; set; }
        public Dictionary<string, string> Artifacts { get; set; }
        public List<IR_Collect.MFT.MftParser.MftEntry> MftEntries { get; set; }
        public IR_Collect.Analysis.Correlation.FactStore FactStore { get; set; }
        /// <summary>True 表示該案卷的 Fact Store 正在背景建置中，UI 應略過或顯示「建置中」。</summary>
        public bool FactStoreBuilding { get; set; }
        public List<string> LoadWarnings { get; set; }
        public List<string> RebuiltEventLogLabels { get; set; }
        /// <summary>Logs for which an export of this session skipped events older than the window.</summary>
        internal HashSet<string> EventLogsOutsideWindow = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public CollectionCoverageReport CollectionCoverage { get; set; }
        public string FactStoreFreshnessStatus { get; set; }
        public string FactStoreFreshnessDetail { get; set; }
        public string FactStoreBuildMode { get; set; }
        public string FactStoreBuildGeneratedAt { get; set; }
        public string FactStoreBuildDetail { get; set; }
        public List<IR_Collect.Analysis.Correlation.FactStoreInputFingerprint> FactStoreBuildInputs { get; set; }
        public AnalystWorkflowState AnalystWorkflow { get; set; }
        public string AnalystWorkflowPath { get; set; }
        /// <summary>External memory acquisition sidecar (collection-only; no dump parsing).</summary>
        public MemoryAcquisitionRecord MemoryAcquisitionMeta { get; set; }
        /// <summary>External memory analysis handoff sidecar (output orchestration only; no in-app memory verdicts).</summary>
        public MemoryAnalysisRecord MemoryAnalysisMeta { get; set; }
        /// <summary>Phase 5.2: SHA-256 manifest of the input files as received (folder intake only).</summary>
        public List<EvidenceFile> EvidenceFiles { get; set; }
        /// <summary>Phase 5.2: rollup digest over the evidence manifest (one hash for the whole input set).</summary>
        public string EvidenceDigest { get; set; }
        public UacEvidenceMetadata UacEvidence { get; set; }
        /// <summary>Windows artifacts under their original paths, copied by another collector; null otherwise.</summary>
        public WindowsTree WindowsTree { get; set; }
        /// <summary>Windows host OS metadata read from tree hives or live collector registry; null when unavailable.</summary>
        public WindowsHostInfo WindowsHost { get; set; }

        public CaseData()
        {
            MftEntries = new List<IR_Collect.MFT.MftParser.MftEntry>();
            Artifacts = new Dictionary<string, string>();
            LoadWarnings = new List<string>();
            RebuiltEventLogLabels = new List<string>();
            FactStoreFreshnessStatus = "not_present";
            FactStoreFreshnessDetail = "fact_store.db is not present in this case.";
            FactStoreBuildMode = "NotBuilt";
            FactStoreBuildGeneratedAt = "";
            FactStoreBuildDetail = "";
            FactStoreBuildInputs = new List<IR_Collect.Analysis.Correlation.FactStoreInputFingerprint>();
            AnalystWorkflow = new AnalystWorkflowState();
        }
    }

     public static class CaseManager
     {
        private const int MaxWindowsTreeFormatSeconds = 45;
        private const string NotAtTopWarningPrefix = "The collection is not at the top of the evidence";
        private const string MissingFilteredEventLogWarning = "EVTX event logs are present without filtered CSV. Raw evidence is preserved, but event-derived facts/timeline/export will be limited.";
        private const string MissingOriginalEventLogWarning = "Filtered event CSV is present without original EVTX. Event-derived analysis is available, but raw event record preservation is incomplete.";
        private const string OfflineEventLogRebuildWarningPrefix = "Offline Event Log filtered CSV reconstruction was incomplete:";
         private sealed class ZipExtractionResult
         {
            public int ExtractedFiles;
            public int FailedEntries;
            public int RejectedEntries;
        }

        public sealed class EventLogRebuildResult
        {
            public int TotalLogs { get; set; }
            public int RebuiltLogs { get; set; }
            public int FailedLogs { get; set; }
            public int SkippedLogs { get; set; }
            public int EffectiveDaysBack { get; set; }
            public int MaxEventsPerLog { get; set; }
            public List<string> RebuiltLabels { get; set; }
            public List<string> FailedLabels { get; set; }
            public string Detail { get; set; }

            public EventLogRebuildResult()
            {
                RebuiltLabels = new List<string>();
                FailedLabels = new List<string>();
                Detail = "";
            }
        }

        private static readonly object _lock = new object();
        private static readonly List<CaseData> _cases = new List<CaseData>();

        /// <summary>True if <paramref name="itemFullPath"/> is under <paramref name="rootDirectory"/> (prefix-safe; avoids C:\foo matching C:\foobar).</summary>
        internal static bool IsPathUnderRoot(string itemFullPath, string rootDirectory)
        {
            if (string.IsNullOrEmpty(itemFullPath) || string.IsNullOrEmpty(rootDirectory)) return false;
            try
            {
                string root = Path.GetFullPath(rootDirectory);
                string full = Path.GetFullPath(itemFullPath);
                if (!root.EndsWith(Path.DirectorySeparatorChar.ToString()))
                    root += Path.DirectorySeparatorChar;
                return full.StartsWith(root, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>已載入的案件清單（執行緒安全快照）。</summary>
        public static List<CaseData> LoadedCases
        {
            get { lock (_lock) { return new List<CaseData>(_cases); } }
        }

        /// <summary>從 config.ini 讀取 MftMaxEntries，預設 100000，上限 500000（記憶體優化）。</summary>
        private static int GetMftMaxEntries()
        {
            try
            {
                var cfg = new ConfigManager();
                int n;
                if (int.TryParse(cfg.Get("MftMaxEntries"), out n) && n > 0)
                    return Math.Min(Math.Max(n, 1000), 500000);
            }
            catch (Exception ex)
            {
                Logger.Warning("GetMftMaxEntries: " + ex.Message);
            }
            return 100000;
        }

        // Enters a single wrapper folder such as folder\IR_Output_X, because persistence and process links are
        // read only from a collection at the top. Relocated files next to it belong to the same collection.
        private static string UnwrappedName(string root, string evidenceRoot)
        {
            if (string.IsNullOrEmpty(evidenceRoot) || string.Equals(root, evidenceRoot, StringComparison.OrdinalIgnoreCase)) return null;
            return Path.GetFileName(evidenceRoot.TrimEnd('\\', '/'));
        }

        private static string FindEvidenceRoot(string root, bool ownCopy, List<string> warnings)
        {
            bool hasRelocated = Directory.Exists(Path.Combine(root, ArchiveIntake.LongPathFolder));
            string wrapperDir;
            string[] folders;
            bool isWrapped = ArchiveIntake.TryGetUnwrappableWrapperFolder(root, ownCopy, out wrapperDir, out folders);
            if (isWrapped && (!hasRelocated || (ownCopy && ArchiveIntake.TryMoveIntoWrapper(root, wrapperDir)))) return wrapperDir;

            if (!Directory.Exists(Path.Combine(root, "[root]")))
            {
                string[] collections = folders.Where(d => isWrapped || Directory.Exists(Path.Combine(d, "[root]"))).Select(Path.GetFileName).Take(5).ToArray();
                if (collections.Length > 0)
                    warnings.Add(NotAtTopWarningPrefix + ", so sources that are read only from there are missing, " +
                        "such as persistence, process links and Prefetch. Unpack it if needed and open this folder instead: " +
                        string.Join(", ", collections) + ".");
            }
            return root;
        }

        public static CaseData LoadCaseFromPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                throw new ArgumentException("Evidence path is null or empty.", "path");
            if (Directory.Exists(path))
                return LoadCaseFromFolder(path);
            if (File.Exists(path))
                return LoadCase(path);
            throw new FileNotFoundException("Evidence path was not found.", path);
        }

        public static CaseData LoadCase(string zipPath)
        {
             if (string.IsNullOrWhiteSpace(zipPath))
                 throw new ArgumentException("archive path is null or empty.", "zipPath");
             if (!File.Exists(zipPath))
                 throw new FileNotFoundException("Evidence archive not found.", zipPath);
             try { zipPath = Path.GetFullPath(zipPath); } catch (Exception ex) { Logger.Warning("LoadCase GetFullPath: " + ex.Message); }
             if (!ArchiveIntake.IsSupportedArchive(zipPath))
                 throw new InvalidDataException("Unsupported evidence archive. Supported formats: ZIP, TAR, TAR.GZ, TGZ.");
             string sourceFormat = ArchiveIntake.DetectFormat(zipPath);
             string sourceArchiveSha256 = "";
             try { sourceArchiveSha256 = EvidenceManifest.ComputeSha256(zipPath); }
             catch (Exception ex) { Logger.Warning("LoadCase source archive hash: " + (ex.Message ?? "")); }

             // 1. Unpack
             string caseId = "Case_" + Path.GetFileNameWithoutExtension(zipPath) + "_" + DateTime.Now.Ticks;
             // The archive name is unbounded; a short folder name leaves room for the paths inside it.
             string cacheDir = Path.Combine(Path.GetTempPath(), "Case_" + Guid.NewGuid().ToString("N"));
             
#if INCLUDE_TESTS
             cacheDir = CacheDirectoryForTest ?? cacheDir;
#endif

             ArchiveExtractionResult extraction;
             try
             {
                 extraction = ArchiveIntake.ExtractSafely(zipPath, cacheDir, new ArchiveIntakeOptions(), true);
             }
             catch (Exception ex)
             {
                 Logger.Error("LoadCase extract " + zipPath, ex);
                 throw;
             }

             // 2. Parse Info
             CaseData newCase = new CaseData();
            try
            {
             newCase.CaseID = caseId;
             newCase.SourceZip = zipPath;
             newCase.SourceFormat = sourceFormat;
             newCase.SourceEvidenceSha256 = sourceArchiveSha256;
             newCase.CachePath = cacheDir;
             if (extraction.NameConflicts > 0)
                 newCase.LoadWarnings.Add("Archive: " + extraction.NameConflicts + " name conflict(s): names that differ only by case, or repeated names. " +
                     "Files were stored under another path, or folders were merged, so analysis that depends on the path may miss them. " +
                     ArtifactNames.UacArchiveEntriesCsv + " maps every path. First original paths: " + string.Join(", ", extraction.NameConflictSamples) + ".");
             if (extraction.Warnings != null)
                 foreach (string warning in extraction.Warnings)
                     AddLoadWarning(newCase, warning);
             
             newCase.ExtractPath = FindEvidenceRoot(cacheDir, true, newCase.LoadWarnings);
             newCase.UnwrappedFolderName = UnwrappedName(cacheDir, newCase.ExtractPath);
             newCase.EvidencePath = newCase.ExtractPath;

             // Hash the extracted evidence before analysis-layer derivation. The source archive hash
             // above remains the authoritative digest of the original container.
             try
             {
                 CaptureEvidenceManifest(newCase, newCase.ExtractPath);
             }
             catch
             {
                 TryDeleteDirectory(cacheDir);
                 throw;
             }

             newCase.AnalysisPath = CreateAnalysisWorkspace(newCase);
             newCase.UacEvidence = UacEvidenceIntake.Inspect(newCase.EvidencePath, sourceFormat, newCase.EvidenceFiles);
             WarnForUntrustedUacCanonicalSources(newCase);
             InspectWindowsTree(newCase);
             try { RawArtifactCsvDeriver.DeriveInto(newCase.EvidencePath, newCase.AnalysisPath, newCase.LoadWarnings, newCase.WindowsTree); }
             catch (Exception ex) { Logger.Warning("LoadCase derive: " + (ex.Message ?? "")); }
             // A Windows folder tree has no Unix artifacts of its own; a bodyfile next to it is from another host.
            try { if (newCase.WindowsTree == null) UacArtifactCsvDeriver.DeriveInto(newCase.EvidencePath, newCase.AnalysisPath, newCase.LoadWarnings); }
             catch (Exception ex) { Logger.Warning("LoadCase UAC derive: " + (ex.Message ?? "")); }
             UacEvidenceIntake.WriteEvidenceIndex(newCase.EvidencePath, newCase.AnalysisPath,
                 newCase.UacEvidence, newCase.EvidenceFiles, newCase.LoadWarnings);

             PopulateHostInfoAndHostname(newCase, Path.GetFileNameWithoutExtension(zipPath));

                          // 3. Scan extracted files once for MFT/artifacts (reduces repeated full-tree walks)
             int mftMax = GetMftMaxEntries();
              string mftBinPath = newCase.WindowsTree != null ? newCase.WindowsTree.MftPath : null;
              string mftPreviewPath = null;
              string factStoreDbPath = null;
              foreach (string f in Directory.EnumerateFiles(cacheDir, "*", SearchOption.AllDirectories))
              {
                 string fullPath = Path.GetFullPath(f);
                 if (!IsPathUnderRoot(fullPath, cacheDir)) continue;

                 string name = Path.GetFileName(f);
                 if (factStoreDbPath == null && string.Equals(name, ArtifactNames.FactStoreDb, StringComparison.OrdinalIgnoreCase))
                     factStoreDbPath = fullPath;
                 if (IsUntrustedUacCanonicalSource(newCase, name) || IsUntrustedTreeSource(newCase, name))
                     continue;
                 if (mftBinPath == null && string.Equals(name, ArtifactNames.MftDumpBin, StringComparison.OrdinalIgnoreCase))
                 {
                     mftBinPath = fullPath;
                     continue;
                 }
                  if (mftPreviewPath == null && string.Equals(name, ArtifactNames.MftPreviewCsv, StringComparison.OrdinalIgnoreCase))
                  {
                      mftPreviewPath = fullPath;
                      continue;
                  }
                   if (string.Equals(name, ArtifactNames.SystemInfoTxt, StringComparison.OrdinalIgnoreCase)) continue;

                  string ext = Path.GetExtension(f).ToLowerInvariant();
                  bool isUacEvidence = newCase.UacEvidence != null && newCase.UacEvidence.IsUac;
                  if (string.Equals(name, "Amcache.hve.LOG1", StringComparison.OrdinalIgnoreCase) || string.Equals(name, "Amcache.hve.LOG2", StringComparison.OrdinalIgnoreCase) || isUacEvidence || ext == ".csv" || ext == ".txt" || ext == ".evtx" || ext == ".xml" || ext == ".sqlite" || ext == ".hve" || ext == ".log" || ext == ".jrs" || name.Contains("History") ||
                      ext == ".automaticdestinations-ms" || ext == ".customdestinations-ms" ||
                       ext == ".hiv" || ext == ".dat" || ext == ".reg" || name.StartsWith("NTUSER") || name.StartsWith("UsrClass") ||
                       ext == ".raw" || ext == ".dmp" ||
                       string.Equals(name, ArtifactNames.FactStoreDb, StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(name, ArtifactNames.CollectionCoverageJson, StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(name, ArtifactNames.MemoryAcquisitionJson, StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(name, ArtifactNames.MemoryAnalysisJson, StringComparison.OrdinalIgnoreCase))
                   {
                       string rel = GetRelativePath(cacheDir, fullPath);
                       if (rel != null && rel.IndexOf("..", StringComparison.Ordinal) < 0)
                           newCase.Artifacts[rel] = fullPath;
                   }
                  else
                  {
                      string rel = GetRelativePath(cacheDir, fullPath);
                      if (!string.IsNullOrEmpty(rel) &&
                          rel.StartsWith(ArtifactNames.MemoryAnalysisFolder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) &&
                          rel.IndexOf("..", StringComparison.Ordinal) < 0)
                      {
                          newCase.Artifacts[rel] = fullPath;
                      }
                  }
              }

              if (newCase.WindowsTree != null)
              {
                  if (!string.IsNullOrEmpty(newCase.WindowsTree.SystemHivePath))
                      RegisterArtifact(newCase, newCase.WindowsTree.SystemHivePath);
                  if (!string.IsNullOrEmpty(newCase.WindowsTree.SoftwareHivePath))
                      RegisterArtifact(newCase, newCase.WindowsTree.SoftwareHivePath);
                  if (!string.IsNullOrEmpty(newCase.WindowsTree.SamHivePath))
                      RegisterArtifact(newCase, newCase.WindowsTree.SamHivePath);
                  if (!string.IsNullOrEmpty(newCase.WindowsTree.UsnJournalPath))
                      RegisterArtifact(newCase, newCase.WindowsTree.UsnJournalPath);
              }
              RegisterAnalysisWorkspaceArtifacts(newCase);

              string coverageReportPath = ResolveArtifactPath(newCase, ArtifactNames.CollectionCoverageJson);
              if (!string.IsNullOrEmpty(coverageReportPath) && File.Exists(coverageReportPath))
              {
                  try
                  {
                      newCase.CollectionCoverage = CollectionCoverageSerializer.LoadFromFile(coverageReportPath);
                  }
                  catch (Exception ex)
                  {
                      Logger.Warning("LoadCase collection_coverage.json: " + (ex.Message ?? ""));
                      AddLoadWarning(newCase, "collection_coverage.json could not be loaded: " + (ex.Message ?? ""));
                  }
              }

              string memoryAcqPath = ResolveArtifactPath(newCase, ArtifactNames.MemoryAcquisitionJson);
              if (!string.IsNullOrEmpty(memoryAcqPath) && File.Exists(memoryAcqPath))
              {
                  try
                  {
                      newCase.MemoryAcquisitionMeta = MemoryAcquisitionRecord.TryLoad(memoryAcqPath);
                      if (newCase.MemoryAcquisitionMeta == null)
                          AddLoadWarning(newCase, "memory_acquisition.json could not be parsed.");
                  }
                  catch (Exception ex)
                  {
                      Logger.Warning("LoadCase memory_acquisition.json: " + (ex.Message ?? ""));
                      AddLoadWarning(newCase, "memory_acquisition.json could not be loaded: " + (ex.Message ?? ""));
                  }
              }

              string memoryAnalysisPath = ResolveArtifactPath(newCase, ArtifactNames.MemoryAnalysisJson);
              if (!string.IsNullOrEmpty(memoryAnalysisPath) && File.Exists(memoryAnalysisPath))
              {
                  try
                  {
                      newCase.MemoryAnalysisMeta = MemoryAnalysisRecord.TryLoad(memoryAnalysisPath);
                      if (newCase.MemoryAnalysisMeta == null)
                          AddLoadWarning(newCase, "memory_analysis.json could not be parsed.");
                  }
                  catch (Exception ex)
                  {
                      Logger.Warning("LoadCase memory_analysis.json: " + (ex.Message ?? ""));
                      AddLoadWarning(newCase, "memory_analysis.json could not be loaded: " + (ex.Message ?? ""));
                  }
              }

              try
              {
                  string legacyWorkflowPath = AnalystWorkflowStore.ResolvePath(newCase.SourceZip, newCase.EvidencePath);
                  newCase.AnalystWorkflowPath = AnalystWorkflowStore.ResolveReadOnlyCasePath(
                      newCase.SourceEvidenceSha256, newCase.EvidenceDigest, newCase.CaseID);
                  string workflowReadPath = File.Exists(newCase.AnalystWorkflowPath)
                      ? newCase.AnalystWorkflowPath
                      : legacyWorkflowPath;
                  newCase.AnalystWorkflow = AnalystWorkflowStore.LoadFromFile(workflowReadPath);
              }
              catch (Exception ex)
              {
                  Logger.Warning("LoadCase analyst workflow: " + (ex.Message ?? ""));
                  AddLoadWarning(newCase, "analyst workflow sidecar could not be loaded: " + (ex.Message ?? ""));
                  newCase.AnalystWorkflow = new AnalystWorkflowState();
              }

              TryRebuildFilteredEventLogsFromEvtx(newCase);

              try
              {
                  string shellMsg = "";
                  if (newCase.WindowsTree == null) ShellBagsParser.TryEnsureShellBagsCsv(newCase.EvidencePath, newCase.AnalysisPath, false, out shellMsg);
                  string shellCsv = Path.Combine(newCase.AnalysisPath, "Registry", ArtifactNames.ShellBagsCsv);
                  if (File.Exists(shellCsv))
                      RegisterArtifact(newCase, Path.GetFullPath(shellCsv));
              }
              catch (Exception ex)
              {
                  Logger.Warning("LoadCase shellbags.csv: " + (ex.Message ?? ""));
              }

              bool hasBrowserSqliteArtifacts = newCase.Artifacts.Keys.Any(k => ArtifactNames.IsBrowserHistoryMainArtifact(Path.GetFileName(k)));
              bool hasFilteredEventLogs = newCase.Artifacts.Keys.Any(k => k.EndsWith(ArtifactNames.EventLogFilteredSuffix, StringComparison.OrdinalIgnoreCase));
              bool hasEvtxEventLogs = newCase.Artifacts.Keys.Any(k => k.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase));
              if (!FactStorePersistence.HasSqliteSupport() && hasBrowserSqliteArtifacts)
                  newCase.LoadWarnings.Add("Browser history SQLite artifacts were collected, but System.Data.SQLite.dll is unavailable; in-app browser parsing is limited.");
              if (hasEvtxEventLogs && !hasFilteredEventLogs)
                  AddLoadWarning(newCase, MissingFilteredEventLogWarning);
              else if (!hasEvtxEventLogs && hasFilteredEventLogs)
                  AddLoadWarning(newCase, MissingOriginalEventLogWarning);
              // 4. Load MFT Data (with configurable limit for memory safety)
              if (!string.IsNullOrEmpty(mftBinPath))
              {
                  var parseResult = IR_Collect.MFT.MftParser.ParseWithDiagnostics(mftBinPath, mftMax);
                  newCase.MftEntries = parseResult.Entries;
                  if (parseResult.SkippedRecords > 0)
                      newCase.LoadWarnings.Add("MFT parse skipped " + parseResult.SkippedRecords + " malformed record(s).");
                  WarnForMftLimit(newCase, mftMax);
              }
              else if (!string.IsNullOrEmpty(mftPreviewPath))
              {
                  LoadMftFromPreviewCsv(newCase, mftPreviewPath, mftMax);
              }

               if (!string.IsNullOrEmpty(factStoreDbPath) && File.Exists(factStoreDbPath))
               {
                   AddLoadWarning(newCase,
                       "Pre-existing fact_store.db was retained as raw evidence but was not trusted because it is not cryptographically bound to this evidence manifest. Rebuild Fact Store from source artifacts.");
                   newCase.FactStoreFreshnessStatus = "untrusted_source";
                   newCase.FactStoreFreshnessDetail = "Pre-existing fact_store.db was not loaded; source artifacts must be normalized by this tool version.";
               }
               else
              {
                  newCase.FactStoreFreshnessStatus = "not_present";
                  newCase.FactStoreFreshnessDetail = "fact_store.db is not present in this case.";
              }

              RefreshAnalysisWorkspaceManifest(newCase);

              lock (_lock) { _cases.Add(newCase); }
              return newCase;
            }
            catch { RemoveCase(newCase); throw; }
         }

        // Parse mft_preview.csv (the bounded CSV written during collection) into MftEntries. Shared by
        // LoadCase (ZIP intake) and LoadCaseFromFolder (folder intake).
        private static void LoadMftFromPreviewCsv(CaseData newCase, string mftPreviewPath, int mftMax)
        {
            using (StreamReader sr = new StreamReader(mftPreviewPath, System.Text.Encoding.UTF8))
            {
                string line;
                bool header = true;
                int csvCount = 0;
                while ((line = sr.ReadLine()) != null && csvCount < mftMax)
                {
                    if (header) { header = false; continue; }
                    try
                    {
                        var parts = CorrelationCsvHelper.SplitCsvLine(line);
                        if (parts.Length >= 14)
                        {
                            var entry = new IR_Collect.MFT.MftParser.MftEntry();
                            entry.FileName = parts[3];
                            entry.FullPath = parts[4];
                            long size;
                            if (long.TryParse(parts[5], out size)) entry.Size = size;
                            DateTime dt;
                            if (TryParseMftTime(parts[6], out dt)) entry.StdCreated = dt;
                            if (TryParseMftTime(parts[7], out dt)) entry.StdModified = dt;
                            if (TryParseMftTime(parts[8], out dt)) entry.StdMftModified = dt;
                            if (TryParseMftTime(parts[9], out dt)) entry.StdAccessed = dt;
                            if (TryParseMftTime(parts[10], out dt)) entry.FnCreated = dt;
                            if (TryParseMftTime(parts[11], out dt)) entry.FnModified = dt;
                            if (TryParseMftTime(parts[12], out dt)) entry.FnMftModified = dt;
                            if (TryParseMftTime(parts[13], out dt)) entry.FnAccessed = dt;
                            entry.Created = entry.StdCreated.Year > 1980 ? entry.StdCreated : entry.FnCreated;
                            entry.Modified = entry.StdModified.Year > 1980 ? entry.StdModified : entry.FnModified;
                            newCase.MftEntries.Add(entry);
                            csvCount++;
                        }
                        else if (parts.Length >= 5)
                        {
                            var entry = new IR_Collect.MFT.MftParser.MftEntry();
                            entry.FileName = parts[3];
                            DateTime dt;
                            if (TryParseMftTime(parts[4], out dt)) entry.Created = dt;
                            newCase.MftEntries.Add(entry);
                            csvCount++;
                        }
                    }
                    catch (Exception ex)
                    {
                        Logger.Warning("MFT preview CSV parse: " + (ex.Message ?? ""));
                    }
                }
                if (csvCount >= mftMax)
                {
                    newCase.LoadWarnings.Add("MFT preview load was capped at " + mftMax + " entries. Increase config.ini MftMaxEntries to load more.");
                    Logger.Info("MFT CSV loaded (capped at " + mftMax + "). Set config.ini MftMaxEntries to load more.");
                }
            }
        }

        // $MFT times are UTC; older collectors wrote them without a zone.
        private static bool TryParseMftTime(string text, out DateTime time)
        {
            time = CorrelationCsvHelper.ParseUtcDateTime(text, DateTime.MinValue);
            return time != DateTime.MinValue;
        }

        /// <summary>
        /// Phase 3.1 (analysis layer): build a CaseData from an arbitrary folder of already-collected
        /// artifacts - another tool's triage output, or an unzipped Workbench case - WITHOUT extracting a
        /// ZIP and WITHOUT touching the live host. The selected folder is an immutable evidence root;
        /// canonical CSVs, filtered EVTX, ShellBags, workflow, caches, and reports use separate locations.
        /// </summary>
        public static CaseData LoadCaseFromFolder(string folder)
        {
            if (string.IsNullOrWhiteSpace(folder))
                throw new ArgumentException("folder is null or empty.", "folder");
            if (!Directory.Exists(folder))
                throw new DirectoryNotFoundException("Artifact folder not found: " + folder);
            string root;
            try { root = Path.GetFullPath(folder); } catch { root = folder; }

            string leaf = new DirectoryInfo(root).Name;
            CaseData newCase = new CaseData();
            try
            {
            newCase.CaseID = "Folder_" + leaf + "_" + DateTime.Now.Ticks;
            newCase.SourceZip = null;
            newCase.SourceFormat = "folder";

            newCase.ExtractPath = FindEvidenceRoot(root, false, newCase.LoadWarnings);
            newCase.UnwrappedFolderName = UnwrappedName(root, newCase.ExtractPath);
            newCase.EvidencePath = newCase.ExtractPath;

            // Phase 5.2: hash the input files AS RECEIVED (before we derive any CSVs) so an analysis
            // report can be cryptographically tied to exactly the evidence it consumed.
            CaptureEvidenceManifest(newCase, newCase.ExtractPath);

            newCase.AnalysisPath = CreateAnalysisWorkspace(newCase);
            newCase.CachePath = newCase.AnalysisPath;
            newCase.UacEvidence = UacEvidenceIntake.Inspect(newCase.EvidencePath, "folder", newCase.EvidenceFiles);
            WarnForUntrustedUacCanonicalSources(newCase);
             InspectWindowsTree(newCase);

            // Derivatives are written only to the analysis workspace. The selected evidence folder
            // remains byte-for-byte unchanged and pre-existing canonical names are not trusted.
            try { RawArtifactCsvDeriver.DeriveInto(newCase.EvidencePath, newCase.AnalysisPath, newCase.LoadWarnings, newCase.WindowsTree); }
            catch (Exception ex) { Logger.Warning("LoadCaseFromFolder derive: " + (ex.Message ?? "")); }
            // A Windows folder tree has no Unix artifacts of its own; a bodyfile next to it is from another host.
            try { if (newCase.WindowsTree == null) UacArtifactCsvDeriver.DeriveInto(newCase.EvidencePath, newCase.AnalysisPath, newCase.LoadWarnings); }
            catch (Exception ex) { Logger.Warning("LoadCaseFromFolder UAC derive: " + (ex.Message ?? "")); }
            UacEvidenceIntake.WriteEvidenceIndex(newCase.EvidencePath, newCase.AnalysisPath,
                newCase.UacEvidence, newCase.EvidenceFiles, newCase.LoadWarnings);

            PopulateHostInfoAndHostname(newCase, leaf);

            int mftMax = GetMftMaxEntries();
            string mftBinPath = newCase.WindowsTree != null ? newCase.WindowsTree.MftPath : null;
            string mftPreviewPath = null, factStoreDbPath = null;
            foreach (string f in Directory.EnumerateFiles(newCase.EvidencePath, "*", SearchOption.AllDirectories))
            {
                string fullPath;
                try { fullPath = Path.GetFullPath(f); } catch { continue; }
                if (!IsPathUnderRoot(fullPath, newCase.EvidencePath)) continue;
                string name = Path.GetFileName(f);
                if (factStoreDbPath == null && string.Equals(name, ArtifactNames.FactStoreDb, StringComparison.OrdinalIgnoreCase))
                    factStoreDbPath = fullPath;
                if (IsUntrustedUacCanonicalSource(newCase, name) || IsUntrustedTreeSource(newCase, name))
                    continue;
                if (mftBinPath == null && string.Equals(name, ArtifactNames.MftDumpBin, StringComparison.OrdinalIgnoreCase)) { mftBinPath = fullPath; continue; }
                if (mftPreviewPath == null && string.Equals(name, ArtifactNames.MftPreviewCsv, StringComparison.OrdinalIgnoreCase)) { mftPreviewPath = fullPath; continue; }
                if (string.Equals(name, ArtifactNames.SystemInfoTxt, StringComparison.OrdinalIgnoreCase)) continue;

                string ext = Path.GetExtension(f).ToLowerInvariant();
                bool isUacEvidence = newCase.UacEvidence != null && newCase.UacEvidence.IsUac;
                if (string.Equals(name, "Amcache.hve.LOG1", StringComparison.OrdinalIgnoreCase) || string.Equals(name, "Amcache.hve.LOG2", StringComparison.OrdinalIgnoreCase) || isUacEvidence || ext == ".csv" || ext == ".txt" || ext == ".evtx" || ext == ".xml" || ext == ".sqlite" || ext == ".hve" || ext == ".log" || ext == ".jrs" || name.Contains("History") ||
                    ext == ".automaticdestinations-ms" || ext == ".customdestinations-ms" ||
                    ext == ".hiv" || ext == ".dat" || ext == ".reg" || name.StartsWith("NTUSER") || name.StartsWith("UsrClass") ||
                    ext == ".raw" || ext == ".dmp" ||
                    string.Equals(name, ArtifactNames.FactStoreDb, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(name, ArtifactNames.CollectionCoverageJson, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(name, ArtifactNames.MemoryAcquisitionJson, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(name, ArtifactNames.MemoryAnalysisJson, StringComparison.OrdinalIgnoreCase))
                {
                    string rel = GetRelativePath(newCase.EvidencePath, fullPath);
                    if (rel != null && rel.IndexOf("..", StringComparison.Ordinal) < 0)
                        newCase.Artifacts[rel] = fullPath;
                }
            }
            if (newCase.WindowsTree != null)
            {
                if (!string.IsNullOrEmpty(newCase.WindowsTree.SystemHivePath))
                    RegisterArtifact(newCase, newCase.WindowsTree.SystemHivePath);
                if (!string.IsNullOrEmpty(newCase.WindowsTree.SoftwareHivePath))
                    RegisterArtifact(newCase, newCase.WindowsTree.SoftwareHivePath);
                if (!string.IsNullOrEmpty(newCase.WindowsTree.SamHivePath))
                    RegisterArtifact(newCase, newCase.WindowsTree.SamHivePath);
                if (!string.IsNullOrEmpty(newCase.WindowsTree.UsnJournalPath))
                    RegisterArtifact(newCase, newCase.WindowsTree.UsnJournalPath);
            }
            RegisterAnalysisWorkspaceArtifacts(newCase);

            // Optional sidecars (best-effort, same as LoadCase).
            string coveragePath = ResolveArtifactPath(newCase, ArtifactNames.CollectionCoverageJson);
            if (!string.IsNullOrEmpty(coveragePath) && File.Exists(coveragePath))
            {
                try { newCase.CollectionCoverage = CollectionCoverageSerializer.LoadFromFile(coveragePath); }
                catch (Exception ex) { AddLoadWarning(newCase, "collection_coverage.json could not be loaded: " + (ex.Message ?? "")); }
            }
            string memAcq = ResolveArtifactPath(newCase, ArtifactNames.MemoryAcquisitionJson);
            if (!string.IsNullOrEmpty(memAcq) && File.Exists(memAcq))
            {
                try { newCase.MemoryAcquisitionMeta = MemoryAcquisitionRecord.TryLoad(memAcq); } catch { }
            }
            string memAna = ResolveArtifactPath(newCase, ArtifactNames.MemoryAnalysisJson);
            if (!string.IsNullOrEmpty(memAna) && File.Exists(memAna))
            {
                try { newCase.MemoryAnalysisMeta = MemoryAnalysisRecord.TryLoad(memAna); } catch { }
            }

            try
            {
                string legacyWorkflowPath = AnalystWorkflowStore.ResolvePath(newCase.SourceZip, newCase.EvidencePath);
                newCase.AnalystWorkflowPath = AnalystWorkflowStore.ResolveReadOnlyCasePath(
                    newCase.SourceEvidenceSha256, newCase.EvidenceDigest, newCase.CaseID);
                string workflowReadPath = File.Exists(newCase.AnalystWorkflowPath)
                    ? newCase.AnalystWorkflowPath
                    : legacyWorkflowPath;
                newCase.AnalystWorkflow = AnalystWorkflowStore.LoadFromFile(workflowReadPath);
            }
            catch (Exception ex)
            {
                Logger.Warning("LoadCaseFromFolder analyst workflow: " + (ex.Message ?? ""));
                newCase.AnalystWorkflow = new AnalystWorkflowState();
            }

            TryRebuildFilteredEventLogsFromEvtx(newCase);

            try
            {
                string shellMsg = "";
                if (newCase.WindowsTree == null) ShellBagsParser.TryEnsureShellBagsCsv(newCase.EvidencePath, newCase.AnalysisPath, false, out shellMsg);
                string shellCsv = Path.Combine(newCase.AnalysisPath, "Registry", ArtifactNames.ShellBagsCsv);
                if (File.Exists(shellCsv)) RegisterArtifact(newCase, Path.GetFullPath(shellCsv));
            }
            catch (Exception ex) { Logger.Warning("LoadCaseFromFolder shellbags.csv: " + (ex.Message ?? "")); }

            if (!string.IsNullOrEmpty(mftBinPath))
            {
                var pr = IR_Collect.MFT.MftParser.ParseWithDiagnostics(mftBinPath, mftMax);
                newCase.MftEntries = pr.Entries;
                if (pr.SkippedRecords > 0) newCase.LoadWarnings.Add("MFT parse skipped " + pr.SkippedRecords + " malformed record(s).");
                WarnForMftLimit(newCase, mftMax);
            }
            else if (!string.IsNullOrEmpty(mftPreviewPath))
            {
                LoadMftFromPreviewCsv(newCase, mftPreviewPath, mftMax);
            }

            if (!string.IsNullOrEmpty(factStoreDbPath) && File.Exists(factStoreDbPath))
            {
                AddLoadWarning(newCase,
                    "Pre-existing fact_store.db was retained as raw evidence but was not trusted because it is not cryptographically bound to this evidence manifest. Rebuild Fact Store from source artifacts.");
                newCase.FactStoreFreshnessStatus = "untrusted_source";
                newCase.FactStoreFreshnessDetail = "Pre-existing fact_store.db was not loaded; source artifacts must be normalized by this tool version.";
            }

            RefreshAnalysisWorkspaceManifest(newCase);
            lock (_lock) { _cases.Add(newCase); }
            return newCase;
            }
            catch { RemoveCase(newCase); throw; }
        }

        // Collectors before v0.29.0 kept the oldest events of a log that was over the limit, so the newest are
        // missing. The EVTX file is exported before the CSV, so a complete CSV contains its last events. A CSV
        // with a few rows can belong to a quiet log whose last events are older than the collected window.
        private static bool MayMissNewestEvents(CaseData c, string csvPath, string evtxPath)
        {
            const int minimumRows = 50;
            CollectionCoverageStep step = FindEventLogCoverageStep(c);
            if (step != null && (step.Detail ?? "").IndexOf(EventLogLimitNote.NewestPolicy, StringComparison.Ordinal) >= 0)
                return false;
            if (IsPathUnderRoot(csvPath, c.AnalysisPath))
                return false;
            try
            {
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(csvPath);
                return rows.Count >= minimumRows && EventLogFilteredCsvExporter.AreLastEventsMissing(evtxPath, rows);
            }
            catch (Exception ex)
            {
                Logger.Warning("MayMissNewestEvents: " + ex.Message);
                return false;
            }
        }

        private static CollectionCoverageStep FindEventLogCoverageStep(CaseData c)
        {
            if (c == null || c.CollectionCoverage == null || c.CollectionCoverage.Steps == null) return null;
            return c.CollectionCoverage.Steps.FirstOrDefault(s => s != null && string.Equals(s.Step, "Event Logs", StringComparison.Ordinal));
        }

        // The collector records what its event limit left out; repeat it where the analyst looks.
        private static void WarnForCollectedEventLogLimit(CaseData c)
        {
            CollectionCoverageStep step = FindEventLogCoverageStep(c);
            string detail = step != null ? step.Detail ?? "" : "";
            int start = detail.IndexOf(EventLogLimitNote.Prefix, StringComparison.Ordinal);
            if (start < 0) return;
            string note = EventLogDataHelper.SanitizeSingleLine(detail.Substring(start, Math.Min(detail.Length - start, 1200)));
            AddLoadWarning(c, note);
        }

        private static void TryRebuildFilteredEventLogsFromEvtx(CaseData c)
        {
            if (c == null || c.Artifacts == null || string.IsNullOrEmpty(c.ExtractPath) || !Directory.Exists(c.ExtractPath))
                return;

            WarnForCollectedEventLogLimit(c);
            RebuildFilteredEventLogs(c, false);
        }

        public static EventLogRebuildResult RebuildFilteredEventLogs(CaseData c, bool overwriteExisting)
        {
            var result = new EventLogRebuildResult();
            if (c == null || c.Artifacts == null || string.IsNullOrEmpty(c.ExtractPath) || !Directory.Exists(c.ExtractPath))
            {
                result.Detail = "Case data is unavailable.";
                return result;
            }

            var evtxFiles = ResolveEvtxEventLogArtifacts(c);
            result.TotalLogs = evtxFiles.Count;
            result.EffectiveDaysBack = EventLogFilteredCsvExporter.NormalizeConfiguredDaysBack(EventLogFilteredCsvExporter.GetConfiguredDaysBack());
            result.MaxEventsPerLog = EventLogFilteredCsvExporter.GetConfiguredMaxEvents();

            if (evtxFiles.Count == 0)
            {
                result.Detail = "No EVTX artifacts are available for this host.";
                return result;
            }

            var exportStats = new List<EventLogExportStats>();
            var readAgainLabels = new List<string>();
            // A folder of another collector can have dozens of logs: one formatting budget for all of them.
            int formatSeconds = EventLogFilteredCsvExporter.GetConfiguredFormatBudgetSeconds();
            DateTime? formatDeadlineUtc = c.WindowsTree != null && formatSeconds > 0
                ? DateTime.UtcNow.AddSeconds(Math.Min(formatSeconds, MaxWindowsTreeFormatSeconds)) : (DateTime?)null;
            foreach (var kvp in evtxFiles)
            {
                string logLabel = kvp.Key;
                string evtxPath = kvp.Value;
                string targetFile = logLabel + ArtifactNames.EventLogFilteredSuffix;
                string existingCsvPath = ResolveRebuiltEventLogCsvPath(c, logLabel) ?? ResolveArtifactPath(c, targetFile);
                bool readAgain = false;

                if (!overwriteExisting && !string.IsNullOrEmpty(existingCsvPath) &&
                    File.Exists(existingCsvPath) && new FileInfo(existingCsvPath).Length > 0 &&
                    !(readAgain = MayMissNewestEvents(c, existingCsvPath, evtxPath)))
                {
                    RegisterArtifact(c, existingCsvPath);
                    result.SkippedLogs++;
                    continue;
                }

                string csvPath = GetAnalysisOutputPath(c, Path.Combine("EventLogs", targetFile));
                if (string.IsNullOrEmpty(csvPath))
                {
                    result.FailedLogs++;
                    result.FailedLabels.Add(logLabel);
                    continue;
                }

                int count;
                string windowDescription;
                string error;
                EventLogExportStats stats;
                if (EventLogFilteredCsvExporter.TryExportFromEvtxFile(evtxPath, csvPath, result.EffectiveDaysBack, result.MaxEventsPerLog, out count, out windowDescription, out error, out stats, formatDeadlineUtc))
                {
                    exportStats.Add(stats);
                    if (stats != null && stats.EventsOutsideWindow > 0) c.EventLogsOutsideWindow.Add(logLabel);
                    else c.EventLogsOutsideWindow.Remove(logLabel);
                    if (readAgain) readAgainLabels.Add(logLabel);
                    RegisterArtifact(c, csvPath);
                    if (!c.RebuiltEventLogLabels.Any(x => string.Equals(x, logLabel, StringComparison.OrdinalIgnoreCase)))
                        c.RebuiltEventLogLabels.Add(logLabel);
                    result.RebuiltLogs++;
                    result.RebuiltLabels.Add(logLabel);
                    Logger.Info("EventLog filtered CSV rebuild " + logLabel + ": " + count + " events (" + (windowDescription ?? "") + ").");
                }
                else
                {
                    result.FailedLogs++;
                    result.FailedLabels.Add(logLabel);
                    Logger.Warning("EventLog filtered CSV rebuild " + logLabel + " failed: " + (error ?? "unknown error"));
                }
            }

            var keyChecks = new List<OlderKeyEvents.Check>();
            foreach (var log in evtxFiles)
            {
                OlderKeyEvents.Check check;
                try
                {
                    if (string.IsNullOrEmpty(c.AnalysisPath)) throw new IOException("Analysis workspace is unavailable");
                    string csv = ResolveRebuiltEventLogCsvPath(c, log.Key) ?? ResolveArtifactPath(c, log.Key + ArtifactNames.EventLogFilteredSuffix);
                    string destination = GetAnalysisOutputPath(c, Path.Combine("EventLogs", log.Key + ArtifactNames.EventLogFilteredSuffix));
                    check = OlderKeyEvents.Run(log.Key, log.Value, csv, destination, result.EffectiveDaysBack);
                }
                catch (Exception ex)
                {
                    check = new OlderKeyEvents.Check { Label = log.Key, Error = ex.Message };
                    Logger.Warning(OlderKeyEvents.Prefix + " " + log.Key + ": " + ex.Message);
                }
                // The export finds the newest event by time, also after the clock was set back.
                if (c.EventLogsOutsideWindow.Contains(log.Key)) check.Older = true;
                keyChecks.Add(check);
                if (check.Output != null)
                {
                    RegisterArtifact(c, check.Output);
                    if (!c.RebuiltEventLogLabels.Contains(log.Key)) c.RebuiltEventLogLabels.Add(log.Key);
                }
            }
            int olderLogs = keyChecks.Count(k => k.Older);
            RemoveLoadWarningsWithPrefix(c, OlderKeyEvents.Prefix);
            string keyWarning = OlderKeyEvents.Warning(keyChecks, result.EffectiveDaysBack);
            if (keyWarning.Length > 0) AddLoadWarning(c, keyWarning);

            if (result.RebuiltLogs > 0)
                RemoveLoadWarning(c, MissingFilteredEventLogWarning);

            RemoveLoadWarningsWithPrefix(c, OfflineEventLogRebuildWarningPrefix);
            if (result.FailedLogs > 0)
                AddLoadWarning(c, OfflineEventLogWarning(result.RebuiltLogs, evtxFiles.Count));

            string limitNote = OlderKeyEvents.WithoutWindowClause(EventLogLimitNote.Build(exportStats), olderLogs);
            for (int i = c.LoadWarnings.Count - 1; i >= 0; i--)
            {
                c.LoadWarnings[i] = OlderKeyEvents.WithoutWindowClause(c.LoadWarnings[i], olderLogs);
                if (string.IsNullOrEmpty(c.LoadWarnings[i])) c.LoadWarnings.RemoveAt(i);
            }
            if (result.RebuiltLogs > 0 && result.SkippedLogs == 0 && result.FailedLogs == 0)
                RemoveLoadWarningsWithPrefix(c, EventLogLimitNote.Prefix);
            if (limitNote.Length > 0)
                AddLoadWarning(c, limitNote);
            if (readAgainLabels.Count > 0)
                AddLoadWarning(c, "An older collector left out the newest events of " + readAgainLabels.Count +
                    " event log(s), so they were read again from EVTX: " + EventLogDataHelper.SanitizeSingleLine(string.Join(", ", readAgainLabels.Take(5).ToArray())) +
                    ". The collected CSV files stay unchanged in the evidence.");

            result.Detail = overwriteExisting
                ? "Filtered CSVs were rebuilt using the current EventLogDays/EventLogMaxEvents settings."
                : "Missing filtered CSVs were rebuilt when possible.";
            if (result.RebuiltLogs > 0 || keyChecks.Any(k => k.Added > 0))
                RefreshAnalysisWorkspaceManifest(c);
            return result;
        }

        public static void RefreshFactStoreFreshness(CaseData c)
        {
            if (c == null)
                return;

            string factStoreDbPath = !string.IsNullOrEmpty(c.AnalysisPath)
                ? Path.Combine(c.AnalysisPath, ArtifactNames.FactStoreDb)
                : null;
            string mftBinPath = GetMftPath(c);
            string mftPreviewPath = ResolveArtifactPath(c, ArtifactNames.MftPreviewCsv);
            EvaluateFactStoreFreshness(c, factStoreDbPath, mftBinPath, mftPreviewPath);
        }

        private static string GetMftPath(CaseData c)
        {
            return c != null && c.WindowsTree != null ? c.WindowsTree.MftPath : ResolveArtifactPath(c, ArtifactNames.MftDumpBin);
        }

        private static void WarnForMftLimit(CaseData c, int mftMax)
        {
            if (c.MftEntries.Count < mftMax) return;
            c.LoadWarnings.Add("MFT load was capped at " + mftMax + " entries. Increase config.ini MftMaxEntries to load more.");
            Logger.Info("MFT loaded (capped at " + mftMax + "). Set config.ini MftMaxEntries to load more.");
        }

        private static void PopulateHostInfoAndHostname(CaseData newCase, string fallbackHostname)
        {
            if (newCase == null)
                return;

            bool isUac = newCase.UacEvidence != null && newCase.UacEvidence.IsUac;
            string sysInfoPath = ResolveAnalysisOrEvidencePath(newCase, ArtifactNames.SystemInfoTxt);
            string[] sysInfoLines = ReadSmallUtf8Lines(sysInfoPath);
            if (sysInfoLines != null)
            {
                // Windows computer names are at most 63 characters; a Linux/macOS FQDN can be up to 253.
                newCase.Hostname = ParseHostnameFromSystemInfoLines(sysInfoLines,
                    isUac ? MaxUacHostnameChars : WindowsHostInfo.MaxComputerNameChars);
                if (!isUac)
                    newCase.WindowsHost = WindowsHostInfo.TryParseSystemInfoLines(sysInfoLines);
            }

            if (newCase.WindowsHost == null && !isUac && newCase.WindowsTree != null)
                newCase.WindowsHost = TreeWindowsHostInfo.Read(newCase.WindowsTree);

            if (string.IsNullOrEmpty(newCase.Hostname) && newCase.UacEvidence != null)
                newCase.Hostname = newCase.UacEvidence.Hostname;
            if (string.IsNullOrEmpty(newCase.Hostname))
                newCase.Hostname = WindowsTreeIntake.ReadHostname(newCase.WindowsTree);
            if (string.IsNullOrEmpty(newCase.Hostname) && newCase.WindowsHost != null &&
                !string.IsNullOrEmpty(newCase.WindowsHost.ComputerName))
                newCase.Hostname = newCase.WindowsHost.ComputerName;
            if (string.IsNullOrEmpty(newCase.Hostname))
                newCase.Hostname = fallbackHostname;
        }

        internal const int MaxUacHostnameChars = 253;

        internal static string ParseHostnameFromSystemInfoLines(IEnumerable<string> lines)
        {
            return ParseHostnameFromSystemInfoLines(lines, WindowsHostInfo.MaxComputerNameChars);
        }

        internal static string ParseHostnameFromSystemInfoLines(IEnumerable<string> lines, int maxChars)
        {
            if (lines == null)
                return null;
            foreach (string rawLine in lines)
            {
                if (string.IsNullOrEmpty(rawLine))
                    continue;
                string line = rawLine[0] == '\uFEFF' ? rawLine.Substring(1) : rawLine;
                if (line.StartsWith("Hostname:", StringComparison.Ordinal))
                    return WindowsHostInfo.SanitizeText(line.Substring(9), maxChars);
            }
            return null;
        }

        private static string[] ReadSmallUtf8Lines(string path)
        {
            if (string.IsNullOrEmpty(path))
                return null;
            try
            {
                if (!File.Exists(path) || new FileInfo(path).Length > 5L * 1024 * 1024)
                    return null;
                return File.ReadAllLines(path, System.Text.Encoding.UTF8);
            }
            catch (Exception ex)
            {
                Logger.Warning("ReadSmallUtf8Lines: " + (ex.Message ?? ""));
                return null;
            }
        }

        private static void InspectWindowsTree(CaseData c)
        {
            if (c.UacEvidence != null && c.UacEvidence.IsUac) return;
            Dictionary<string, string> relocated = null;
            try { relocated = ArchiveIntake.ReadRelocatedPaths(c.EvidencePath); }
            catch (Exception ex) { AddLoadWarning(c, "The archive entry index was not read: " + ex.Message); }
            c.WindowsTree = WindowsTreeIntake.Inspect(c.EvidencePath, c.EvidenceFiles, c.LoadWarnings, relocated, c.UnwrappedFolderName);
            // This intake reads an installation at any depth.
            if (c.WindowsTree != null) RemoveLoadWarningsWithPrefix(c, NotAtTopWarningPrefix);
        }

        // Next to a Windows folder tree, a file with a name that this tool writes can come from any host.
        private static bool IsUntrustedTreeSource(CaseData c, string fileName)
        {
            if (c.WindowsTree == null) return false;
            string extension = Path.GetExtension(fileName).ToLowerInvariant();
            return extension == ".csv" || extension == ".txt" || extension == ".xml" || extension == ".json" ||
                string.Equals(fileName, ArtifactNames.MftDumpBin, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>The folder with files this tool collected; empty when the evidence comes from another collector.</summary>
        internal static string GetCollectedRoot(CaseData c)
        {
            return c == null || c.WindowsTree != null ? "" : c.ExtractPath ?? "";
        }

        private static List<KeyValuePair<string, string>> ResolveEvtxEventLogArtifacts(CaseData c)
        {
            if (c != null && c.WindowsTree != null)
                return c.WindowsTree.EventLogs;
            return FindCollectedEventLogs(c).ToList();
        }

        private static Dictionary<string, string> FindCollectedEventLogs(CaseData c)
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (c == null || c.Artifacts == null)
                return result;

            foreach (var kvp in c.Artifacts)
            {
                if (string.IsNullOrEmpty(kvp.Key) || string.IsNullOrEmpty(kvp.Value))
                    continue;
                if (!kvp.Key.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase) || !File.Exists(kvp.Value))
                    continue;
                if (kvp.Key.IndexOf("EventLogs", StringComparison.OrdinalIgnoreCase) < 0)
                    continue;

                string logLabel = Path.GetFileNameWithoutExtension(kvp.Value);
                if (string.IsNullOrEmpty(logLabel))
                    continue;

                result[logLabel] = kvp.Value;
            }

            return result;
        }

        private static void RegisterArtifact(CaseData c, string fullPath)
        {
            if (c == null || c.Artifacts == null || string.IsNullOrEmpty(fullPath) || !File.Exists(fullPath))
                return;

            string relativeRoot = IsPathUnderRoot(fullPath, c.AnalysisPath)
                ? c.AnalysisPath
                : (!string.IsNullOrEmpty(c.EvidencePath) ? c.EvidencePath : c.ExtractPath);
            string rel = GetRelativePath(relativeRoot, fullPath);
            if (string.IsNullOrEmpty(rel) || rel.IndexOf("..", StringComparison.Ordinal) >= 0)
                return;

            c.Artifacts[rel] = fullPath;
        }

        private static void RegisterAnalysisWorkspaceArtifacts(CaseData c)
        {
            if (c == null || string.IsNullOrEmpty(c.AnalysisPath) || !Directory.Exists(c.AnalysisPath))
                return;

            foreach (string file in Directory.EnumerateFiles(c.AnalysisPath, "*", SearchOption.AllDirectories))
                RegisterArtifact(c, file);
        }

        private static bool IsUntrustedUacCanonicalSource(CaseData c, string fileName)
        {
            if (c == null || c.UacEvidence == null || !c.UacEvidence.IsUac || string.IsNullOrEmpty(fileName))
                return false;

            string[] reserved =
            {
                ArtifactNames.SystemInfoTxt,
                ArtifactNames.ProcessListCsv,
                ArtifactNames.LoadedModulesCsv,
                ArtifactNames.NetworkConnectionsTxt,
                ArtifactNames.ActivityTimelineCsv,
                ArtifactNames.UacAuthEventsCsv,
                ArtifactNames.UacNetworkConnectionsCsv,
                ArtifactNames.UacEvidenceIndexCsv,
                ArtifactNames.UacAccountsCsv,
                ArtifactNames.UacShellHistoryCsv,
                ArtifactNames.UacPersistenceCsv,
                ArtifactNames.UacJournalFilesCsv,
                ArtifactNames.UacJournalEventsCsv,
                ArtifactNames.UacBootSessionsCsv,
                ArtifactNames.UacLoginEventsCsv,
                ArtifactNames.UacAuditEventsCsv,
                ArtifactNames.UacSystemLogEventsCsv,
                ArtifactNames.UacPackagesCsv,
                ArtifactNames.UacWebServerEventsCsv,
                ArtifactNames.UacFileHashesCsv,
                ArtifactNames.UacProcessLinksCsv,
                ArtifactNames.UacHiddenProcessesCsv,
                ArtifactNames.FactStoreDb,
                ArtifactNames.AnalysisWorkspaceManifestJson
            };
            for (int i = 0; i < reserved.Length; i++)
                if (string.Equals(fileName, reserved[i], StringComparison.OrdinalIgnoreCase))
                    return true;
            return false;
        }

        private static void WarnForUntrustedUacCanonicalSources(CaseData c)
        {
            if (c == null || c.EvidenceFiles == null || c.UacEvidence == null || !c.UacEvidence.IsUac)
                return;
            int count = 0;
            foreach (EvidenceFile evidence in c.EvidenceFiles)
            {
                if (evidence == null || string.IsNullOrEmpty(evidence.RelPath))
                    continue;
                if (IsUntrustedUacCanonicalSource(c, Path.GetFileName(evidence.RelPath)))
                    count++;
            }
            if (count > 0)
                AddLoadWarning(c, count.ToString() +
                    " pre-existing analysis artifact(s) in the UAC source were retained as raw evidence but not trusted; canonical outputs were regenerated in the analysis workspace.");
        }

#if INCLUDE_TESTS
        internal static string CacheDirectoryForTest;
#endif
        internal static string CreateAnalysisWorkspace(CaseData data = null)
        {
            // Evidence names are unbounded; derivative names still need room for log labels.
            string path = Path.Combine(Path.GetTempPath(), "Analysis_" + Guid.NewGuid().ToString("N"));
            string warning = PrivateDirectory.Create(path);
            if (data != null && warning.Length != 0) AddLoadWarning(data, warning);
            return path;
        }

        private static void CaptureEvidenceManifest(CaseData c, string evidenceRoot)
        {
            EvidenceManifestResult manifest;
            try
            {
                manifest = EvidenceManifest.HashFolder(evidenceRoot);
            }
            catch (Exception ex)
            {
                throw new InvalidDataException("Evidence manifest could not be created: " + (ex.Message ?? "unknown error"), ex);
            }

            if (manifest == null || !manifest.IsComplete)
            {
                string detail = manifest != null && manifest.Warnings != null && manifest.Warnings.Count > 0
                    ? string.Join("; ", manifest.Warnings.Take(4).ToArray())
                    : "one or more evidence files could not be enumerated or hashed";
                throw new InvalidDataException("Evidence manifest is incomplete; analysis was not started. " + detail);
            }

            c.EvidenceFiles = manifest.Files;
            c.EvidenceDigest = manifest.Digest;
        }

        internal static void ValidateEvidenceUnchanged(CaseData c)
        {
            if (c == null)
                return;
            if (string.IsNullOrEmpty(c.EvidenceDigest))
                return;
            if (string.IsNullOrEmpty(c.EvidencePath) || !Directory.Exists(c.EvidencePath))
                throw new InvalidDataException(
                    "Evidence source is no longer available. Reload the case before building facts so provenance remains valid.");

            EvidenceManifestResult current = EvidenceManifest.HashFolder(c.EvidencePath);
            if (current == null || !current.IsComplete)
            {
                string detail = current != null && current.Warnings != null && current.Warnings.Count > 0
                    ? string.Join("; ", current.Warnings.Take(4).ToArray())
                    : "one or more evidence files could not be enumerated or hashed";
                throw new InvalidDataException("Evidence source could not be revalidated. Reload the case. " + detail);
            }
            if (!string.Equals(current.Digest, c.EvidenceDigest, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException(
                    "Evidence source changed after the case was loaded. Reload the case before building facts so provenance remains valid.");
        }

        private static string ResolveAnalysisOrEvidencePath(CaseData c, string fileName)
        {
            if (c == null || string.IsNullOrWhiteSpace(fileName))
                return null;
            if (!string.IsNullOrEmpty(c.AnalysisPath))
            {
                string generated = Path.Combine(c.AnalysisPath, fileName);
                if (File.Exists(generated))
                    return generated;
            }
            if (c.WindowsTree != null)
                return null;
            string root = !string.IsNullOrEmpty(c.EvidencePath) ? c.EvidencePath : c.ExtractPath;
            if (string.IsNullOrEmpty(root))
                return null;
            string evidence = Path.Combine(root, fileName);
            return File.Exists(evidence) ? evidence : null;
        }

        public static string GetAnalysisOutputPath(CaseData c, string relativePath)
        {
            if (c == null || string.IsNullOrWhiteSpace(relativePath))
                return null;
            string root = !string.IsNullOrEmpty(c.AnalysisPath) ? c.AnalysisPath : c.ExtractPath;
            if (string.IsNullOrEmpty(root))
                return null;

            string rootFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, '/', '\\') +
                Path.DirectorySeparatorChar;
            string full = Path.GetFullPath(Path.Combine(root, relativePath));
            if (!full.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase))
                return null;
            string dir = Path.GetDirectoryName(full);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);
            return full;
        }

        public static void RefreshAnalysisWorkspaceManifest(CaseData c)
        {
            try
            {
                string path = AnalysisWorkspaceManifest.Write(c);
                if (!string.IsNullOrEmpty(path))
                    RegisterArtifact(c, path);
            }
            catch (Exception ex)
            {
                Logger.Warning("Analysis workspace manifest: " + (ex.Message ?? ""));
                AddLoadWarning(c, "analysis workspace manifest could not be written: " + (ex.Message ?? ""));
            }
        }

        private static void AddLoadWarning(CaseData c, string message)
        {
            if (c == null || string.IsNullOrWhiteSpace(message))
                return;

            if (!c.LoadWarnings.Any(x => string.Equals(x, message, StringComparison.OrdinalIgnoreCase)))
                c.LoadWarnings.Add(message);
        }

        private static void RemoveLoadWarning(CaseData c, string message)
        {
            if (c == null || c.LoadWarnings == null || string.IsNullOrWhiteSpace(message))
                return;

            c.LoadWarnings.RemoveAll(x => string.Equals(x, message, StringComparison.OrdinalIgnoreCase));
        }

        private static void RemoveLoadWarningsWithPrefix(CaseData c, string prefix)
        {
            if (c == null || c.LoadWarnings == null || string.IsNullOrWhiteSpace(prefix))
                return;

            c.LoadWarnings.RemoveAll(x => !string.IsNullOrEmpty(x) && x.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
        }

        private static void EvaluateFactStoreFreshness(CaseData c, string factStoreDbPath, string mftBinPath, string mftPreviewPath)
        {
            if (c == null)
                return;
            if (string.IsNullOrEmpty(factStoreDbPath) || !File.Exists(factStoreDbPath))
            {
                c.FactStoreFreshnessStatus = "not_present";
                c.FactStoreFreshnessDetail = "fact_store.db is not present in this case.";
                return;
            }

            DateTime dbWriteUtc;
            try
            {
                dbWriteUtc = File.GetLastWriteTimeUtc(factStoreDbPath);
            }
            catch (Exception ex)
            {
                Logger.Warning("EvaluateFactStoreFreshness GetLastWriteTimeUtc: " + ex.Message);
                c.FactStoreFreshnessStatus = "unknown";
                c.FactStoreFreshnessDetail = "fact_store.db freshness could not be determined.";
                return;
            }

            var newerArtifacts = new List<string>();
            foreach (string sourcePath in EnumerateFactStoreSourcePaths(c, mftBinPath, mftPreviewPath))
            {
                if (string.IsNullOrEmpty(sourcePath) || !File.Exists(sourcePath)) continue;
                try
                {
                    if (File.GetLastWriteTimeUtc(sourcePath) > dbWriteUtc.AddSeconds(1))
                        newerArtifacts.Add(GetRelativePath(c.EvidencePath ?? c.ExtractPath ?? "", sourcePath));
                }
                catch (Exception ex)
                {
                    Logger.Warning("EvaluateFactStoreFreshness source " + sourcePath + ": " + ex.Message);
                }
            }

            if (newerArtifacts.Count == 0)
            {
                c.FactStoreFreshnessStatus = "current";
                c.FactStoreFreshnessDetail = "fact_store.db is not older than the currently loaded source artifacts.";
                return;
            }

            c.FactStoreFreshnessStatus = "stale";
            string sample = string.Join(", ", newerArtifacts.Take(4).ToArray());
            if (newerArtifacts.Count > 4)
                sample += " +" + (newerArtifacts.Count - 4).ToString() + " more";
            c.FactStoreFreshnessDetail = "fact_store.db is older than newer source artifacts: " + sample + ".";

            string warning = "fact_store.db appears stale relative to newer source artifacts. Rebuild Fact Store to refresh cached facts.";
            if (c.RebuiltEventLogLabels != null && c.RebuiltEventLogLabels.Count > 0)
                warning += " Rebuilt EventLog CSVs were applied in memory, but the on-disk SQLite cache is still older.";
            AddLoadWarning(c, warning);
        }

        private static string OfflineEventLogWarning(int rebuilt, int total)
        {
            return OfflineEventLogRebuildWarningPrefix + " " + rebuilt + "/" + total + " logs rebuilt from EVTX. Event-derived analysis remains limited for the remaining logs.";
        }

        internal static IEnumerable<string> EnumerateFactStoreSourcePaths(CaseData c, string mftBinPath, string mftPreviewPath)
        {
            return EnumerateFactStoreSourcePaths(c, mftBinPath, mftPreviewPath, true);
        }

        internal static IEnumerable<string> EnumerateFactStoreSourcePaths(
            CaseData c, string mftBinPath, string mftPreviewPath, bool includeTreeRegistryLogs)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string path in new string[]
            {
                ResolveArtifactPath(c, ArtifactNames.ProcessListCsv),
                ResolveArtifactPath(c, ArtifactNames.LoadedModulesCsv),
                ResolveArtifactPath(c, ArtifactNames.UacAuthEventsCsv),
                ResolveArtifactPath(c, ArtifactNames.UacNetworkConnectionsCsv),
                ResolveArtifactPath(c, ArtifactNames.UacEvidenceIndexCsv),
                ResolveArtifactPath(c, ArtifactNames.UacAccountsCsv),
                ResolveArtifactPath(c, ArtifactNames.UacShellHistoryCsv),
                ResolveArtifactPath(c, ArtifactNames.UacPersistenceCsv),
                ResolveArtifactPath(c, ArtifactNames.UacJournalFilesCsv),
                ResolveArtifactPath(c, ArtifactNames.UacJournalEventsCsv),
                ResolveArtifactPath(c, ArtifactNames.UacBootSessionsCsv),
                ResolveArtifactPath(c, ArtifactNames.UacLoginEventsCsv),
                ResolveArtifactPath(c, ArtifactNames.UacAuditEventsCsv),
                ResolveArtifactPath(c, ArtifactNames.UacSystemLogEventsCsv),
                ResolveArtifactPath(c, ArtifactNames.UacPackagesCsv),
                ResolveArtifactPath(c, ArtifactNames.UacWebServerEventsCsv),
                ResolveArtifactPath(c, ArtifactNames.UacFileHashesCsv),
                ResolveArtifactPath(c, ArtifactNames.UacProcessLinksCsv),
                ResolveArtifactPath(c, ArtifactNames.UacHiddenProcessesCsv),
                ResolveArtifactPath(c, ArtifactNames.LogonSessionsCsv),
                ResolveArtifactPath(c, ArtifactNames.NetworkResourcesCsv),
                ResolveArtifactPath(c, ArtifactNames.ServerConnectionsCsv),
                (c == null || c.UacEvidence == null || !c.UacEvidence.IsUac) ? ResolveArtifactPath(c, ArtifactNames.NetworkConnectionsTxt) : null,
                ResolveArtifactPath(c, ArtifactNames.StoredCredentialsTxt),
                ResolveArtifactPath(c, ArtifactNames.KerberosTicketsTxt),
                ResolveArtifactPath(c, ArtifactNames.MemoryAcquisitionJson),
                ResolveArtifactPath(c, ArtifactNames.MemoryAnalysisJson),
                ResolveArtifactPath(c, ArtifactNames.AutorunsRegistryCsv),
                ResolveArtifactPath(c, ArtifactNames.ServicesCsv),
                ResolveArtifactPath(c, ArtifactNames.ActivityTimelineCsv),
                ResolveArtifactPath(c, ArtifactNames.BamDamCsv),
                ResolveArtifactPath(c, ArtifactNames.BitsJobsCsv),
                ResolveArtifactPath(c, ArtifactNames.JumpListsCsv),
                ResolveArtifactPath(c, ArtifactNames.WmiPersistenceCsv),
                ResolveArtifactPath(c, ArtifactNames.AmcacheProgramsCsv),
                ResolveArtifactPath(c, ArtifactNames.AmcacheFilesCsv),
                ResolveArtifactPath(c, ArtifactNames.ShimCacheEntriesCsv),
                ResolveArtifactPath(c, ArtifactNames.SrumNetworkUsageCsv),
                ResolveArtifactPath(c, ArtifactNames.SrumAppUsageCsv),
                ResolveArtifactPath(c, ArtifactNames.ScheduledTasksXml),
                ResolveArtifactPath(c, ArtifactNames.UsnJournalCsv),
                ResolveArtifactPath(c, ArtifactNames.ShellBagsCsv),
                !string.IsNullOrEmpty(mftBinPath) ? mftBinPath : GetMftPath(c),
                !string.IsNullOrEmpty(mftPreviewPath) ? mftPreviewPath : ResolveArtifactPath(c, ArtifactNames.MftPreviewCsv)
            })
            {
                if (string.IsNullOrEmpty(path) || !seen.Add(path)) continue;
                yield return path;
            }

            if (c != null && c.Artifacts != null)
            {
                foreach (var kvp in c.Artifacts)
                {
                    if (!ArtifactNames.IsEventLogFilteredCsv(kvp.Key)) continue;
                    if (string.IsNullOrEmpty(kvp.Value) || !seen.Add(kvp.Value)) continue;
                    yield return kvp.Value;
                }
            }

            if (c != null && !string.IsNullOrEmpty(c.ExtractPath))
            {
                string prefetchDir = Path.Combine(c.ExtractPath, "Prefetch");
                IEnumerable<string> prefetchFiles = c.WindowsTree != null ? c.WindowsTree.PrefetchFiles
                    : Directory.Exists(prefetchDir) ? Directory.EnumerateFiles(prefetchDir, "*.pf", SearchOption.TopDirectoryOnly)
                    : Enumerable.Empty<string>();
                foreach (string prefetch in prefetchFiles)
                {
                    if (seen.Add(prefetch))
                        yield return prefetch;
                }
            }

            if (c != null && c.WindowsTree != null)
            {
                if (!string.IsNullOrEmpty(c.WindowsTree.UsnJournalPath) && seen.Add(c.WindowsTree.UsnJournalPath))
                    yield return c.WindowsTree.UsnJournalPath;
                if (includeTreeRegistryLogs && !string.IsNullOrEmpty(c.WindowsTree.SrumPath))
                {
                    if (seen.Add(c.WindowsTree.SrumPath))
                        yield return c.WindowsTree.SrumPath;
                    foreach (string srumLog in TreeSrumRecovery.EnumerateCandidateLogPathsForFingerprint(c.WindowsTree.SrumPath))
                    {
                        if (seen.Add(srumLog))
                            yield return srumLog;
                    }
                }
                foreach (string hiveOrLog in EnumerateTreeHiveAndLogs(c.WindowsTree.SystemHivePath, includeTreeRegistryLogs))
                {
                    if (seen.Add(hiveOrLog))
                        yield return hiveOrLog;
                }
                foreach (string hiveOrLog in EnumerateTreeHiveAndLogs(c.WindowsTree.SoftwareHivePath, includeTreeRegistryLogs))
                {
                    if (seen.Add(hiveOrLog))
                        yield return hiveOrLog;
                }
                foreach (string hiveOrLog in EnumerateTreeHiveAndLogs(c.WindowsTree.SamHivePath, includeTreeRegistryLogs, true))
                {
                    if (seen.Add(hiveOrLog))
                        yield return hiveOrLog;
                }
                if (c.WindowsTree.UserHives != null)
                {
                    foreach (TreeUserHive userHive in c.WindowsTree.UserHives)
                    {
                        if (userHive == null) continue;
                        foreach (string hiveOrLog in EnumerateTreeHiveAndLogs(userHive.FilePath, includeTreeRegistryLogs))
                        {
                            if (seen.Add(hiveOrLog))
                                yield return hiveOrLog;
                        }
                    }
                }
                if (c.WindowsTree.UserClassHives != null)
                {
                    foreach (TreeUserHive userClassHive in c.WindowsTree.UserClassHives)
                    {
                        if (userClassHive == null) continue;
                        foreach (string hiveOrLog in EnumerateTreeHiveAndLogs(userClassHive.FilePath, includeTreeRegistryLogs))
                        {
                            if (seen.Add(hiveOrLog))
                                yield return hiveOrLog;
                        }
                    }
                }
                if (c.WindowsTree.ScheduledTaskFiles != null)
                {
                    foreach (TreeTaskFile taskFile in c.WindowsTree.ScheduledTaskFiles)
                    {
                        if (taskFile != null && !string.IsNullOrEmpty(taskFile.FilePath) && seen.Add(taskFile.FilePath))
                            yield return taskFile.FilePath;
                    }
                }
                if (c.WindowsTree.JumpListFiles != null)
                {
                    foreach (TreeLnkFile jumpFile in c.WindowsTree.JumpListFiles)
                    {
                        if (jumpFile != null && !string.IsNullOrEmpty(jumpFile.FilePath) && seen.Add(jumpFile.FilePath))
                            yield return jumpFile.FilePath;
                    }
                }
                if (c.WindowsTree.LnkFiles != null)
                {
                    foreach (TreeLnkFile lnkFile in c.WindowsTree.LnkFiles)
                    {
                        if (lnkFile != null && !string.IsNullOrEmpty(lnkFile.FilePath) && seen.Add(lnkFile.FilePath))
                            yield return lnkFile.FilePath;
                    }
                }
                if (c.WindowsTree.SetupApiLogFiles != null)
                {
                    foreach (TreeTaskFile setupApiLog in c.WindowsTree.SetupApiLogFiles)
                    {
                        if (setupApiLog != null && !string.IsNullOrEmpty(setupApiLog.FilePath) && seen.Add(setupApiLog.FilePath))
                            yield return setupApiLog.FilePath;
                    }
                }
            }
        }

        private static IEnumerable<string> EnumerateTreeHiveAndLogs(string hivePath, bool includeLogs, bool includeLegacy = false)
        {
            if (string.IsNullOrEmpty(hivePath))
                yield break;
            yield return hivePath;
            if (!includeLogs)
                yield break;
            foreach (string logPath in IR_Collect.Utils.Regf.RegfLogReplay.EnumerateCandidateLogPathsForFingerprint(hivePath, includeLegacy))
                yield return logPath;
        }

        private static void AugmentFactStoreWithRebuiltEventLogs(CaseData c)
        {
            if (c == null || c.FactStore == null || c.RebuiltEventLogLabels == null || c.RebuiltEventLogLabels.Count == 0)
                return;

            var existingSources = new HashSet<string>(
                c.FactStore.Facts.Where(f => !string.IsNullOrEmpty(f.Source)).Select(f => f.Source),
                StringComparer.OrdinalIgnoreCase);

            var augmentedFacts = new List<IR_Collect.Analysis.Correlation.Fact>();
            bool addedAny = false;
            foreach (string logLabel in c.RebuiltEventLogLabels.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                string sourceName = IR_Collect.Analysis.Correlation.Normalizers.EventLogNormalizer.SourcePrefix + ":" + logLabel;
                if (existingSources.Contains(sourceName))
                    continue;

                string csvPath = ResolveRebuiltEventLogCsvPath(c, logLabel);
                if (string.IsNullOrEmpty(csvPath) || !File.Exists(csvPath))
                    continue;

                var facts = IR_Collect.Analysis.Correlation.Normalizers.EventLogNormalizer.ToFacts(csvPath, logLabel);
                if (facts.Count <= 0)
                    continue;

                augmentedFacts.AddRange(facts);
                existingSources.Add(sourceName);
                addedAny = true;
            }

            if (addedAny)
            {
                HostTimeZone.Apply(c, augmentedFacts);
                // Thread-safe append: builds new Facts/EntityIndex and swaps them atomically, so a
                // concurrent UI/correlation reader never sees a half-mutated store.
                c.FactStore.AppendFacts(augmentedFacts);
                Logger.Info("LoadCase augmented fact_store.db with rebuilt EventLog facts for " + c.RebuiltEventLogLabels.Count + " log(s).");
            }
        }

        private static string ResolveRebuiltEventLogCsvPath(CaseData c, string logLabel)
        {
            if (c == null || string.IsNullOrWhiteSpace(logLabel))
                return null;

            string targetFile = logLabel + ArtifactNames.EventLogFilteredSuffix;
            if (!string.IsNullOrEmpty(c.AnalysisPath))
            {
                string derivative = Path.Combine(c.AnalysisPath, "EventLogs", targetFile);
                if (IsPathUnderRoot(derivative, c.AnalysisPath) && File.Exists(derivative)) return derivative;
            }
            if (c.Artifacts != null)
            {
                foreach (var kvp in c.Artifacts)
                {
                    if (string.IsNullOrEmpty(kvp.Key) || string.IsNullOrEmpty(kvp.Value))
                        continue;
                    if (!string.Equals(Path.GetFileName(kvp.Value), targetFile, StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (File.Exists(kvp.Value))
                        return kvp.Value;
                }
            }

            if (c.WindowsTree != null)
                return null;
            string eventLogsDir = Path.Combine(c.ExtractPath ?? "", "EventLogs");
            string candidate = Path.Combine(eventLogsDir, targetFile);
            return File.Exists(candidate) ? candidate : null;
        }

        public static Dictionary<string, List<string>> FindCommonFiles()
        {
            // Find files that exist on > 1 host
            // Returns FileName -> List of Hostnames
            
            Dictionary<string, List<string>> fileMap = new Dictionary<string, List<string>>();
            List<CaseData> snapshot;
            lock (_lock) { snapshot = new List<CaseData>(_cases); }
            
            foreach(var c in snapshot)
            {
                if (c.MftEntries == null) continue;
                // Distinct filenames per host to avoid duplicates
                var uniqueFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach(var e in c.MftEntries)
                {
                    if (!string.IsNullOrEmpty(e.FileName)) uniqueFiles.Add(e.FileName);
                }

                string hostName = c.Hostname ?? "host";
                foreach(var f in uniqueFiles)
                {
                    if (!fileMap.ContainsKey(f)) fileMap[f] = new List<string>();
                    fileMap[f].Add(hostName);
                }
            }

            // Filter only files appearing in > 1 case
            var result = new Dictionary<string, List<string>>();
            foreach(var kvp in fileMap)
            {
                if (kvp.Value.Count > 1)
                {
                    result[kvp.Key] = kvp.Value;
                }
            }
            return result;
        }

        /// <summary>移除單一案件並刪除其 Temp 解壓目錄（若在 %TEMP% 下）。</summary>
        public static bool RemoveCase(CaseData c)
        {
            if (c == null) return true;
            try
            {
                DeleteTempCaseDirectory(c);
                lock (_lock) { _cases.Remove(c); }
                return true;
            }
            catch (Exception ex)
            {
                Logger.Warning("RemoveCase cleanup failed: " + CleanupMessage(ex));
                return false;
            }
        }

        public static int CleanupAll()
        {
            List<CaseData> snapshot;
            lock (_lock) { snapshot = new List<CaseData>(_cases); }
            int failedDeletes = 0;

            foreach(var c in snapshot)
            {
                try 
                {
                    DeleteTempCaseDirectory(c);
                }
                catch (Exception ex)
                {
                    failedDeletes++;
                    Logger.Warning("Cleanup extract path: " + HandleTreeDelete.SafeText(c.ExtractPath) + " - " + CleanupMessage(ex));
                }
            }
            lock (_lock) { _cases.Clear(); }
            return failedDeletes;
        }

        /// <summary>Extract zip without path traversal (Zip Slip). Validates each entry stays under destDir.</summary>
        internal static void ExtractZipSafely(string zipPath, string destDir)
        {
            string destFull = Path.GetFullPath(destDir);
            if (!destFull.EndsWith(Path.DirectorySeparatorChar.ToString())) destFull += Path.DirectorySeparatorChar;
            var result = new ZipExtractionResult();
            using (var archive = ZipFile.OpenRead(zipPath))
            {
                foreach (var entry in archive.Entries)
                {
                    if (string.IsNullOrEmpty(entry.FullName)) continue;
                    // Collection ZIPs separate folders with '/' (new collections) or '\' (older ones); both are folders here.
                    string normalizedEntry = entry.FullName.Replace('\\', '/').Replace('/', Path.DirectorySeparatorChar);
                    if (Path.IsPathRooted(normalizedEntry))
                    {
                        result.RejectedEntries++;
                        Logger.Warning("LoadCase: skipping zip entry (rooted path): " + entry.FullName);
                        continue;
                    }
                    string[] entryParts = normalizedEntry.Split(new char[] { Path.DirectorySeparatorChar, '/', '\\' }, StringSplitOptions.RemoveEmptyEntries);
                    bool hasTraversal = false;
                    foreach (string part in entryParts)
                    {
                        if (part == "..")
                        {
                            hasTraversal = true;
                            break;
                        }
                    }
                    if (hasTraversal)
                    {
                        result.RejectedEntries++;
                        Logger.Warning("LoadCase: skipping zip entry (path traversal segment): " + entry.FullName);
                        continue;
                    }
                    string destPath = Path.Combine(destDir, normalizedEntry);
                    string destPathFull = Path.GetFullPath(destPath);
                    if (!destPathFull.StartsWith(destFull, StringComparison.OrdinalIgnoreCase))
                    {
                        result.RejectedEntries++;
                        Logger.Warning("LoadCase: skipping zip entry (path traversal): " + entry.FullName);
                        continue;
                    }
                    if (entry.FullName.EndsWith("/") || entry.FullName.EndsWith("\\"))
                    {
                        if (!Directory.Exists(destPathFull)) Directory.CreateDirectory(destPathFull);
                        continue;
                    }
                    string dir = Path.GetDirectoryName(destPathFull);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                    try
                    {
                        entry.ExtractToFile(destPathFull, true);
                        result.ExtractedFiles++;
                    }
                    catch (Exception ex)
                    {
                        result.FailedEntries++;
                        Logger.Warning("Extract " + entry.FullName + ": " + ex.Message);
                    }
                }
            }
            if (result.ExtractedFiles <= 0)
            {
                throw new InvalidDataException("Case zip extraction failed: archive did not contain any file entries.");
            }
            if (result.RejectedEntries > 0 || result.FailedEntries > 0)
            {
                throw new InvalidDataException(string.Format("Case zip extraction incomplete. Extracted {0} file(s), rejected {1} entr{2}, failed {3} entr{4}.",
                    result.ExtractedFiles,
                    result.RejectedEntries,
                    result.RejectedEntries == 1 ? "y" : "ies",
                    result.FailedEntries,
                    result.FailedEntries == 1 ? "y" : "ies"));
            }
        }

        private static string GetRelativePath(string root, string path)
        {
            if (string.IsNullOrEmpty(path))
                return path;

            string pathNorm = Path.GetFullPath(path);
            if (string.IsNullOrEmpty(root))
                return Path.GetFileName(pathNorm);

            string rootNorm = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, '/', '\\') + Path.DirectorySeparatorChar;
            if (pathNorm.StartsWith(rootNorm, StringComparison.OrdinalIgnoreCase))
                return pathNorm.Substring(rootNorm.Length).TrimStart(Path.DirectorySeparatorChar, '/', '\\');
            return Path.GetFileName(pathNorm);
        }

        public static string ResolveArtifactPath(CaseData c, string fileName)
        {
            if (c == null || string.IsNullOrEmpty(fileName)) return null;

            try
            {
                if (c.Artifacts != null)
                {
                    string exact;
                    if (c.Artifacts.TryGetValue(fileName, out exact) && !string.IsNullOrEmpty(exact) && File.Exists(exact))
                        return exact;
                }

                if (!string.IsNullOrEmpty(c.AnalysisPath))
                {
                    string generated = Path.Combine(c.AnalysisPath, fileName);
                    string generatedFull = Path.GetFullPath(generated);
                    string analysisFull = Path.GetFullPath(c.AnalysisPath).TrimEnd(Path.DirectorySeparatorChar, '/', '\\') +
                        Path.DirectorySeparatorChar;
                    if (generatedFull.StartsWith(analysisFull, StringComparison.OrdinalIgnoreCase) && File.Exists(generatedFull))
                        return generatedFull;
                }

                if (!string.IsNullOrEmpty(GetCollectedRoot(c)))
                {
                    string candidate = Path.Combine(c.ExtractPath, fileName);
                    string full = Path.GetFullPath(candidate);
                    string baseFull = Path.GetFullPath(c.ExtractPath).TrimEnd(Path.DirectorySeparatorChar, '/', '\\') + Path.DirectorySeparatorChar;
                    if (full.StartsWith(baseFull, StringComparison.OrdinalIgnoreCase) && File.Exists(full))
                        return full;
                }

                if (c.Artifacts != null)
                {
                    foreach (var kvp in c.Artifacts)
                    {
                        string keyName = Path.GetFileName(kvp.Key ?? "");
                        string valueName = Path.GetFileName(kvp.Value ?? "");
                        if (string.Equals(keyName, fileName, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(valueName, fileName, StringComparison.OrdinalIgnoreCase))
                        {
                            if (!string.IsNullOrEmpty(kvp.Value) && File.Exists(kvp.Value))
                                return kvp.Value;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("ResolveArtifactPath: " + ex.Message);
            }

            return null;
        }

        private static string CleanupMessage(Exception ex)
        {
            // .NET Framework omits the individual failures from AggregateException.Message.
            var aggregate = ex as AggregateException;
            if (aggregate == null) return HandleTreeDelete.SafeMessage(ex);
            return string.Join("; ", aggregate.InnerExceptions.Select(HandleTreeDelete.SafeMessage));
        }

        private static void DeleteTempCaseDirectory(CaseData c)
        {
            if (c == null) return;
            var failures = new List<Exception>();
            try { DeleteOwnedTempDirectory(c.AnalysisPath); }
            catch (Exception ex) { failures.Add(ex); }
            if (!string.Equals(c.CachePath, c.AnalysisPath, StringComparison.OrdinalIgnoreCase))
            {
                try { DeleteOwnedTempDirectory(c.CachePath); }
                catch (Exception ex) { failures.Add(ex); }
            }
            if (failures.Count > 0) throw new AggregateException("Temporary case cleanup failed", failures);
        }

        internal static void DeleteOwnedTempDirectory(string candidate)
        {
            if (string.IsNullOrEmpty(candidate)) return;
            string tempRoot = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar, '/', '\\') + Path.DirectorySeparatorChar;
            string fullCandidate = Path.GetFullPath(candidate);
            if (!fullCandidate.StartsWith(tempRoot, StringComparison.OrdinalIgnoreCase)) return;
            if (fullCandidate.Length <= tempRoot.Length + 5) return;
            string name = Path.GetFileName(fullCandidate);
            if (!string.Equals(Path.GetDirectoryName(fullCandidate) + Path.DirectorySeparatorChar,
                tempRoot, StringComparison.OrdinalIgnoreCase)) return;
            if (!name.StartsWith("Case_", StringComparison.Ordinal) &&
                !name.StartsWith("Analysis_", StringComparison.Ordinal)) return;
            HandleTreeDelete.DeleteTree(fullCandidate);
        }

        internal static CaseData LoadHeadless(string path, List<CaseData> loaded)
        {
            CaseData c = LoadCaseFromPath(path);
            loaded.Add(c);
            return c;
        }

        internal static void CleanupHeadless(CaseData c, bool keepReport, TextWriter console)
        {
            if (keepReport || Environment.GetEnvironmentVariable("EVIDW_KEEP_WORKSPACE") == "1")
            {
                try { console.WriteLine("[+] Workspace kept: " + c.AnalysisPath + "; extraction: " + c.CachePath); }
                catch { }
                return;
            }
            if (!RemoveCase(c))
            {
                string warning = "[!] Cleanup failed: " + HandleTreeDelete.SafeText(c.AnalysisPath) + "; " + HandleTreeDelete.SafeText(c.CachePath);
                Logger.Warning(warning);
                try { console.WriteLine(warning); } catch { }
            }
        }

        private static void TryDeleteDirectory(string path)
        {
            try
            {
                if (!string.IsNullOrEmpty(path))
                    HandleTreeDelete.DeleteTree(path);
            }
            catch (Exception ex)
            {
                Logger.Warning("TryDeleteDirectory " + HandleTreeDelete.SafeText(path) + ": " + HandleTreeDelete.SafeMessage(ex));
            }
        }
    }
}
