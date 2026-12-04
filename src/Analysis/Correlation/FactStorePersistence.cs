using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Utils;
using IR_Collect;

namespace IR_Collect.Analysis.Correlation
{
    [DataContract]
    public sealed class FullLogHostSummary
    {
        [DataMember(Name = "host")]
        public string Host { get; set; }
        [DataMember(Name = "case_id")]
        public string CaseId { get; set; }
        [DataMember(Name = "source_format")]
        public string SourceFormat { get; set; }
        [DataMember(Name = "source_evidence_sha256")]
        public string SourceEvidenceSha256 { get; set; }
        [DataMember(Name = "evidence_digest")]
        public string EvidenceDigest { get; set; }
        [DataMember(Name = "uac")]
        public UacEvidenceMetadata Uac { get; set; }
        [DataMember(Name = "collection_mode_profile")]
        public string CollectionModeProfile { get; set; }
        [DataMember(Name = "fact_count")]
        public int FactCount { get; set; }
        [DataMember(Name = "fact_source_counts")]
        public Dictionary<string, int> FactSourceCounts { get; set; }
        [DataMember(Name = "load_warnings")]
        public List<string> LoadWarnings { get; set; }
        [DataMember(Name = "collection_coverage_status")]
        public string CollectionCoverageStatus { get; set; }
        [DataMember(Name = "operator_acknowledged_risks")]
        public bool OperatorAcknowledgedRisks { get; set; }
        [DataMember(Name = "restricted_steps")]
        public List<string> RestrictedSteps { get; set; }
        [DataMember(Name = "skipped_by_profile")]
        public List<string> SkippedByProfile { get; set; }
        [DataMember(Name = "output_target_class")]
        public string OutputTargetClass { get; set; }
        [DataMember(Name = "fact_store_freshness_status")]
        public string FactStoreFreshnessStatus { get; set; }
        [DataMember(Name = "fact_store_freshness_detail")]
        public string FactStoreFreshnessDetail { get; set; }
        [DataMember(Name = "fact_store_build_mode")]
        public string FactStoreBuildMode { get; set; }
        [DataMember(Name = "fact_store_build_generated_at")]
        public string FactStoreBuildGeneratedAt { get; set; }
        [DataMember(Name = "fact_store_build_detail")]
        public string FactStoreBuildDetail { get; set; }
        [DataMember(Name = "fact_store_build_inputs")]
        public List<FactStoreInputFingerprint> FactStoreBuildInputs { get; set; }
        [DataMember(Name = "analyst_workflow")]
        public AnalystWorkflowState AnalystWorkflow { get; set; }
        [DataMember(Name = "guided_hunt")]
        public GuidedHuntResult GuidedHunt { get; set; }
        [DataMember(Name = "memory_acquisition")]
        public MemoryAcquisitionRecord MemoryAcquisition { get; set; }
        [DataMember(Name = "memory_analysis")]
        public MemoryAnalysisRecord MemoryAnalysis { get; set; }
    }

    [DataContract]
    public sealed class FullLogExportPayload
    {
        [DataMember(Name = "generated_at")]
        public string GeneratedAt { get; set; }
        [DataMember(Name = "export_schema")]
        public string ExportSchema { get; set; }
        [DataMember(Name = "tool_name")]
        public string ToolName { get; set; }
        [DataMember(Name = "tool_version")]
        public string ToolVersion { get; set; }
        [DataMember(Name = "analysis_mode")]
        public string AnalysisMode { get; set; }
        [DataMember(Name = "host_count")]
        public int HostCount { get; set; }
        [DataMember(Name = "fact_count")]
        public int FactCount { get; set; }
        [DataMember(Name = "fact_source_counts")]
        public Dictionary<string, int> FactSourceCounts { get; set; }
        [DataMember(Name = "entity_type_counts")]
        public Dictionary<string, int> EntityTypeCounts { get; set; }
        [DataMember(Name = "load_warnings")]
        public List<string> LoadWarnings { get; set; }
        [DataMember(Name = "parser_notes")]
        public List<string> ParserNotes { get; set; }
        [DataMember(Name = "hosts")]
        public List<FullLogHostSummary> Hosts { get; set; }
        [DataMember(Name = "facts")]
        public List<Fact> Facts { get; set; }
    }

    /// <summary>
    /// Phase B3: Fact Store 持久化 — SQLite（拆欄 Id/Time/Source/EntityKey + JSON Details）與完整 LOG JSON 匯出。
    /// SQLite 以執行期載入 System.Data.SQLite.dll，無編譯期依賴；未提供 DLL 時僅略過寫入/讀取。
    /// </summary>
    public static class FactStorePersistence
    {
        public const int SchemaVersion = 3;
        private const string TableName = "Facts";

        public static bool HasSqliteSupport()
        {
            return GetSqliteAssembly() != null && _connType != null;
        }

        /// <summary>將 FactStore 寫入 SQLite。若無 System.Data.SQLite.dll 則傳回 false。</summary>
        public static bool SaveToSqlite(FactStore store, string dbPath)
        {
            if (store == null || store.Facts == null || string.IsNullOrEmpty(dbPath)) return false;
            string temp = null;
            try
            {
                string dir = Path.GetDirectoryName(dbPath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                temp = AtomicFile.CreateTempPath(dbPath);
                object conn = CreateSqliteConnection(temp);
                if (conn == null) return false;
                try
                {
                    CreateTable(conn, temp);
                    object trans = BeginTransaction(conn, temp);
                    if (trans == null) return false;
                    try
                    {
                        ExecuteNonQuery(conn, "DELETE FROM " + TableName);
                        var serializer = new DataContractJsonSerializer(typeof(Fact));
                        foreach (Fact f in store.Facts)
                        {
                            string entityKey = GetPrimaryEntityKey(f);
                            string timeStr = f.Time.ToString("o");
                            string json = SerializeFactToJson(f, serializer);
                            InsertRow(conn, temp, f.Id ?? "", timeStr, f.Source ?? "", entityKey ?? "", json);
                        }
                        CommitTransaction(trans, temp);
                    }
                    finally { var tr = trans as IDisposable; if (tr != null) tr.Dispose(); }
                }
                finally
                {
                    CloseConnection(conn, temp);
                }
                AtomicFile.Commit(temp, dbPath);
                temp = null;
                return true;
            }
            catch (Exception ex)
            {
                Logger.Warning("FactStorePersistence.SaveToSqlite: " + ex.Message);
                return false;
            }
            finally
            {
                AtomicFile.TryDelete(temp);
                AtomicFile.TryDelete(string.IsNullOrEmpty(temp) ? null : temp + "-journal");
                AtomicFile.TryDelete(string.IsNullOrEmpty(temp) ? null : temp + "-wal");
                AtomicFile.TryDelete(string.IsNullOrEmpty(temp) ? null : temp + "-shm");
            }
        }

        /// <summary>自 SQLite 讀出 FactStore。若檔案不存在或無 DLL 則傳回 null。</summary>
        public static FactStore LoadFromSqlite(string dbPath, string caseId = "", string hostname = "")
        {
            int skippedRows;
            return LoadFromSqlite(dbPath, caseId, hostname, out skippedRows);
        }

        /// <summary>
        /// 自 SQLite 讀出 FactStore，並回報略過的不可讀 fact 列數。
        /// Fail-soft: 單一損毀的 fact 列（或缺少/無法解析 SchemaVersion 的列）會被略過並計數，
        /// 不會丟棄整個案卷。僅在「整個 DB 的 schema 版本不支援」或「有資料但無任何列可讀」時才硬性失敗，
        /// 提示分析師重建 Fact Store，與 MFT/CSV 解析的 log-and-continue 行為一致。
        /// </summary>
        public static FactStore LoadFromSqlite(string dbPath, string caseId, string hostname, out int skippedRows)
        {
            skippedRows = 0;
            if (string.IsNullOrEmpty(dbPath) || !File.Exists(dbPath)) return null;
            try
            {
                object conn = CreateSqliteConnection(dbPath);
                if (conn == null) return null;
                try
                {
                    var rows = ExecuteQuery(conn, dbPath, "SELECT Id, Time, Source, EntityKey, DetailsJson, SchemaVersion FROM " + TableName);
                    return BuildStoreFromRows(rows, caseId, hostname, dbPath, out skippedRows);
                }
                finally
                {
                    CloseConnection(conn, dbPath);
                }
            }
            catch (InvalidDataException)
            {
                // Hard-fail signals (unsupported schema / total corruption) propagate unchanged.
                throw;
            }
            catch (Exception ex)
            {
                Logger.Warning("FactStorePersistence.LoadFromSqlite: " + ex.Message);
                throw new InvalidDataException("Unable to load fact_store.db: " + ex.Message, ex);
            }
        }

        /// <summary>將多個 FactStore 的 Facts 匯出為單一 JSON 檔（完整 LOG 規格）。</summary>
        public static void ExportFullLogJson(IEnumerable<FactStore> stores, string filePath)
        {
            if (stores == null || string.IsNullOrEmpty(filePath)) return;
            var storeList = stores.Where(s => s != null).ToList();
            var facts = EnumerateFacts(storeList).ToList();
            var payload = BuildFullLogPayload(
                facts,
                BuildHostSummariesFromStores(storeList),
                new List<string>());
            WriteJsonPayload(payload, typeof(FullLogExportPayload), filePath);
        }

        /// <summary>將多個 Case 的 Facts 匯出為單一 JSON 檔（完整 LOG 規格，含 host 摘要與 load warnings）。</summary>
        public static void ExportFullLogJson(IEnumerable<CaseData> cases, string filePath)
        {
            if (cases == null || string.IsNullOrEmpty(filePath)) return;

            var caseList = cases.Where(c => c != null).ToList();
            var facts = new List<Fact>();
            foreach (CaseData c in caseList)
            {
                if (c.FactStore == null || c.FactStore.Facts == null) continue;
                facts.AddRange(c.FactStore.Facts);
            }

            var payload = BuildFullLogPayload(
                facts,
                BuildHostSummariesFromCases(caseList),
                BuildAggregatedLoadWarnings(caseList));
            WriteJsonPayload(payload, typeof(FullLogExportPayload), filePath);
        }

        /// <summary>將 Fact 清單匯出為單一 JSON 檔。會正規化無法序列化的 DateTime（如 MinValue）以避免 DataContractJsonSerializer 拋錯。</summary>
        public static void ExportFullLogJson(List<Fact> facts, string filePath)
        {
            if (facts == null || string.IsNullOrEmpty(filePath)) return;
            var payload = BuildFullLogPayload(
                facts,
                new List<FullLogHostSummary>(),
                new List<string>());
            WriteJsonPayload(payload, typeof(FullLogExportPayload), filePath);
        }

        /// <summary>複製 Fact 並將 Time 正規化為可序列化範圍（1970–2099 UTC），避免 JSON 轉 UTC 時超出範圍拋錯。</summary>
        private static Fact CopyFactWithSafeTime(Fact f, DateTime safeEpoch)
        {
            if (f == null) return null;
            FactTimeMetadata.ApplyDefaultsIfMissing(f);
            DateTime t = NormalizeFactTimeForJson(f.Time, safeEpoch);
            var copy = new Fact(f.Id, t, f.Source, f.Action);
            copy.TimeKind = f.TimeKind;
            copy.TimeConfidence = f.TimeConfidence;
            copy.SourceFile = f.SourceFile;
            copy.CollectionStep = f.CollectionStep;
            copy.CollectionStatus = f.CollectionStatus;
            copy.CollectionPrivilege = f.CollectionPrivilege;
            copy.ParseLevel = f.ParseLevel;
            copy.FallbackUsed = f.FallbackUsed;
            copy.ParserNote = f.ParserNote;
            copy.Details = f.Details;
            copy.RawRef = f.RawRef;
            if (f.EntityRefs != null)
            {
                copy.EntityRefs = new List<EntityRef>();
                foreach (var er in f.EntityRefs)
                    copy.EntityRefs.Add(new EntityRef(er.Type, er.Value));
            }
            return copy;
        }

        internal static DateTime NormalizeFactTimeForJson(DateTime t, DateTime safeEpoch)
        {
            if (t == DateTime.MinValue || t == DateTime.MaxValue || t.Year < 1970 || t.Year > 2099)
                return safeEpoch;
            try
            {
                if (t.Kind == DateTimeKind.Unspecified)
                    return DateTime.SpecifyKind(t, DateTimeKind.Local).ToUniversalTime();
                if (t.Kind == DateTimeKind.Local)
                    return t.ToUniversalTime();
                return t;
            }
            catch
            {
                return safeEpoch;
            }
        }

        private static string GetPrimaryEntityKey(Fact f)
        {
            if (f == null || f.EntityRefs == null || f.EntityRefs.Count == 0) return "";
            return f.EntityRefs[0].ToEntityKey() ?? "";
        }

        private static bool IsSupportedSchemaVersion(int rowSchemaVersion)
        {
            return rowSchemaVersion >= 1 && rowSchemaVersion <= SchemaVersion;
        }

        private static IEnumerable<Fact> EnumerateFacts(IEnumerable<FactStore> stores)
        {
            foreach (FactStore store in stores)
            {
                if (store == null || store.Facts == null) continue;
                foreach (Fact fact in store.Facts)
                    yield return fact;
            }
        }

        private static FullLogExportPayload BuildFullLogPayload(IEnumerable<Fact> facts, List<FullLogHostSummary> hosts, List<string> loadWarnings)
        {
            var safeEpoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            var copiedFacts = new List<Fact>();

            if (facts != null)
            {
                foreach (Fact fact in facts)
                {
                    Fact copy = CopyFactWithSafeTime(fact, safeEpoch);
                    if (copy == null) continue;
                    copiedFacts.Add(copy);
                }
            }

            var payload = new FullLogExportPayload();
            payload.GeneratedAt = DateTime.UtcNow.ToString("o");
            payload.ExportSchema = "full_log_v3";
            payload.ToolName = IR_Collect.BuildInfo.ToolName;
            payload.ToolVersion = IR_Collect.BuildInfo.Version;
            payload.AnalysisMode = "facts_only";
            payload.Hosts = hosts ?? new List<FullLogHostSummary>();
            payload.HostCount = payload.Hosts.Count;
            payload.Facts = copiedFacts;
            payload.FactCount = copiedFacts.Count;
            payload.FactSourceCounts = BuildFactSourceCounts(copiedFacts);
            payload.EntityTypeCounts = BuildEntityTypeCounts(copiedFacts);
            payload.LoadWarnings = loadWarnings ?? new List<string>();
            payload.ParserNotes = BuildExportParserNotes(copiedFacts, payload.LoadWarnings, payload.Hosts);
            return payload;
        }

        private static void WriteJsonPayload(object payload, Type payloadType, string filePath)
        {
            if (payload == null || payloadType == null || string.IsNullOrEmpty(filePath)) return;

            string dir = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);

            var serializer = new DataContractJsonSerializer(
                payloadType,
                new DataContractJsonSerializerSettings { UseSimpleDictionaryFormat = true });

            using (var fs = File.Create(filePath))
            {
                serializer.WriteObject(fs, payload);
            }
        }

        private static Dictionary<string, int> BuildFactSourceCounts(IEnumerable<Fact> facts)
        {
            var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            if (facts == null) return counts;

            foreach (Fact fact in facts)
            {
                string key = fact != null ? (fact.Source ?? "") : "";
                if (string.IsNullOrWhiteSpace(key)) key = "Unknown";
                int count;
                counts[key] = counts.TryGetValue(key, out count) ? (count + 1) : 1;
            }

            return counts;
        }

        private static Dictionary<string, int> BuildEntityTypeCounts(IEnumerable<Fact> facts)
        {
            var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            if (facts == null) return counts;

            foreach (Fact fact in facts)
            {
                if (fact == null || fact.EntityRefs == null) continue;
                foreach (EntityRef entity in fact.EntityRefs)
                {
                    string key = entity != null ? (entity.Type ?? "") : "";
                    if (string.IsNullOrWhiteSpace(key)) key = "Unknown";
                    int count;
                    counts[key] = counts.TryGetValue(key, out count) ? (count + 1) : 1;
                }
            }

            return counts;
        }

        private static List<FullLogHostSummary> BuildHostSummariesFromStores(IEnumerable<FactStore> stores)
        {
            var hosts = new List<FullLogHostSummary>();
            if (stores == null) return hosts;

            foreach (FactStore store in stores)
            {
                if (store == null) continue;
                hosts.Add(new FullLogHostSummary
                {
                    Host = store.Hostname ?? "",
                    CaseId = store.CaseId ?? "",
                    SourceFormat = "",
                    SourceEvidenceSha256 = "",
                    EvidenceDigest = "",
                    Uac = null,
                    CollectionModeProfile = "",
                    FactCount = store.Facts != null ? store.Facts.Count : 0,
                    FactSourceCounts = BuildFactSourceCounts(store.Facts),
                    LoadWarnings = new List<string>(),
                    CollectionCoverageStatus = "",
                    OperatorAcknowledgedRisks = false,
                    RestrictedSteps = new List<string>(),
                    SkippedByProfile = new List<string>(),
                    OutputTargetClass = "",
                    FactStoreFreshnessStatus = "",
                    FactStoreFreshnessDetail = "",
                    FactStoreBuildMode = "",
                    FactStoreBuildGeneratedAt = "",
                    FactStoreBuildDetail = "",
                    FactStoreBuildInputs = new List<FactStoreInputFingerprint>(),
                    AnalystWorkflow = new AnalystWorkflowState(),
                    GuidedHunt = null
                });
            }

            return hosts;
        }

        private static List<FullLogHostSummary> BuildHostSummariesFromCases(IEnumerable<CaseData> cases)
        {
            var hosts = new List<FullLogHostSummary>();
            if (cases == null) return hosts;

            foreach (CaseData c in cases)
            {
                if (c == null) continue;
                hosts.Add(new FullLogHostSummary
                {
                    Host = c.Hostname ?? "",
                    CaseId = c.CaseID ?? "",
                    SourceFormat = c.SourceFormat ?? "",
                    SourceEvidenceSha256 = c.SourceEvidenceSha256 ?? "",
                    EvidenceDigest = c.EvidenceDigest ?? "",
                    Uac = c.UacEvidence,
                    FactCount = c.FactStore != null ? c.FactStore.Count : 0,
                    FactSourceCounts = BuildFactSourceCounts(c.FactStore != null ? c.FactStore.Facts : null),
                    LoadWarnings = c.LoadWarnings != null ? new List<string>(c.LoadWarnings) : new List<string>(),
                    CollectionCoverageStatus = c.CollectionCoverage != null ? (c.CollectionCoverage.OverallStatus ?? "") : "",
                    OperatorAcknowledgedRisks = c.CollectionCoverage != null && c.CollectionCoverage.OperatorAcknowledgedRisks,
                    RestrictedSteps = c.CollectionCoverage != null && c.CollectionCoverage.RestrictedSteps != null
                        ? new List<string>(c.CollectionCoverage.RestrictedSteps)
                        : new List<string>(),
                    SkippedByProfile = c.CollectionCoverage != null && c.CollectionCoverage.SkippedByProfile != null
                        ? new List<string>(c.CollectionCoverage.SkippedByProfile)
                        : new List<string>(),
                    OutputTargetClass = c.CollectionCoverage != null ? (c.CollectionCoverage.OutputTargetClass ?? "") : "",
                    CollectionModeProfile = c.CollectionCoverage != null && !string.IsNullOrWhiteSpace(c.CollectionCoverage.CollectionModeProfile)
                        ? CollectionModeProfileHelper.Normalize(c.CollectionCoverage.CollectionModeProfile)
                        : "",
                    FactStoreFreshnessStatus = c.FactStoreFreshnessStatus ?? "",
                    FactStoreFreshnessDetail = c.FactStoreFreshnessDetail ?? "",
                    FactStoreBuildMode = c.FactStoreBuildMode ?? "",
                    FactStoreBuildGeneratedAt = c.FactStoreBuildGeneratedAt ?? "",
                    FactStoreBuildDetail = c.FactStoreBuildDetail ?? "",
                    FactStoreBuildInputs = c.FactStoreBuildInputs != null
                        ? new List<FactStoreInputFingerprint>(c.FactStoreBuildInputs)
                        : new List<FactStoreInputFingerprint>(),
                    AnalystWorkflow = c.AnalystWorkflow ?? new AnalystWorkflowState(),
                    GuidedHunt = GuidedHuntPack.Evaluate(c),
                    MemoryAcquisition = c.MemoryAcquisitionMeta,
                    MemoryAnalysis = c.MemoryAnalysisMeta
                });
            }

            return hosts;
        }

        private static List<string> BuildAggregatedLoadWarnings(IEnumerable<CaseData> cases)
        {
            var warnings = new List<string>();
            if (cases == null) return warnings;

            foreach (CaseData c in cases)
            {
                if (c == null || c.LoadWarnings == null || c.LoadWarnings.Count == 0) continue;
                string host = string.IsNullOrWhiteSpace(c.Hostname) ? "host" : c.Hostname;
                foreach (string warning in c.LoadWarnings)
                {
                    if (string.IsNullOrWhiteSpace(warning)) continue;
                    warnings.Add(host + ": " + warning);
                }
            }

            return warnings;
        }

        private static List<string> BuildExportParserNotes(IEnumerable<Fact> facts, IEnumerable<string> loadWarnings, IEnumerable<FullLogHostSummary> hosts = null)
        {
            var notes = new List<string>();
            notes.Add("This export preserves observed facts only. Any guided_hunt content remains a separate explainable overlay and does not modify exported facts.");
            notes.Add("TimeKind and TimeConfidence describe whether a timestamp comes from an event record, metadata, observation, or remains unknown.");
            notes.Add("SourceFile identifies the originating artifact file when known; RawRef points back to the original row or record when available.");
            notes.Add("CollectionStep, CollectionStatus, CollectionPrivilege, ParseLevel, and FallbackUsed provide fact-level provenance for downstream review.");

            var factList = facts != null ? facts.Where(f => f != null).ToList() : new List<Fact>();
            if (factList.Any(f => !string.IsNullOrWhiteSpace(f.ParserNote)))
                notes.Add("ParserNote is present only when a fact needed extra parsing context, such as message-derived paths, ambiguous autorun values, missing process paths, or USN rows without full paths.");
            notes.AddRange(ParserNoteSummaryBuilder.BuildFactParserNoteLines(factList, 10));
            if (factList.Any(f => (f.Source ?? "").StartsWith("EventLog", StringComparison.OrdinalIgnoreCase)))
                notes.Add("EventLog facts are primarily derived from filtered CSV plus structured EventData fields exported from event XML.");
            if (factList.Any(f => string.Equals(f.Source, "ScheduledTask", StringComparison.OrdinalIgnoreCase)))
                notes.Add("ScheduledTask facts describe task definitions, not task execution times; corroborate with Event Logs for runtime activity.");
            if (factList.Any(f => string.Equals(f.Source, "Service", StringComparison.OrdinalIgnoreCase)))
                notes.Add("Service facts describe service configuration observed at collection time; they do not prove install time, start time, or execution without corroborating artifacts.");
            if (factList.Any(f => string.Equals(f.Source, "StoredCredential", StringComparison.OrdinalIgnoreCase)))
                notes.Add("StoredCredential facts represent credentials currently listed by cmdkey at collection time; target-server parsing is heuristic because cmdkey output is text-formatted.");
            if (factList.Any(f => string.Equals(f.Source, "KerberosTicketCache", StringComparison.OrdinalIgnoreCase)))
                notes.Add("KerberosTicketCache facts represent cached tickets observed by klist; timeline uses ticket Start Time when parseable, otherwise ObservedAtUtc.");
            if (factList.Any(f => string.Equals(f.Source, "Autorun", StringComparison.OrdinalIgnoreCase)))
                notes.Add("Autorun facts represent persistence entries observed at collection time; registry values may include raw command strings when no executable path could be normalized.");
            if (factList.Any(f => string.Equals(f.Source, "MFT", StringComparison.OrdinalIgnoreCase)))
                notes.Add("MFT facts are file-system metadata observations, not direct execution events.");
            if (factList.Any(f => string.Equals(f.Source, "USN", StringComparison.OrdinalIgnoreCase)))
                notes.Add("USN facts reflect journal rows as collected; some rows may only correlate at FileName level when the original output lacked full paths.");
            if (factList.Any(f => string.Equals(f.Source, "Amcache", StringComparison.OrdinalIgnoreCase)))
                notes.Add("Amcache facts are reconstructed from registry hive branches; field names differ by OS build and parser notes flag partial rows.");
            if (factList.Any(f => string.Equals(f.Source, "ShimCache", StringComparison.OrdinalIgnoreCase)))
                notes.Add("ShimCache facts are entry-level execution candidates reconstructed from binary cache data and should be corroborated with stronger execution artifacts.");
            if (factList.Any(f => string.Equals(f.Source, "SRUMNetwork", StringComparison.OrdinalIgnoreCase) || string.Equals(f.Source, "SRUMApp", StringComparison.OrdinalIgnoreCase)))
                notes.Add("SRUM facts come from stable core tables only; provider/table availability depends on local ESE/OLE DB support and Windows version.");
            if (loadWarnings != null && loadWarnings.Any(w => !string.IsNullOrWhiteSpace(w)))
                notes.Add("Load warnings are preserved separately and should be reviewed before drawing conclusions from missing or capped artifacts.");
            notes.Add("Host summaries may include collection_coverage_status and fact_store_freshness_status so downstream analysis can distinguish collection gaps from stale caches.");
            if (hosts != null && hosts.Any(h => h != null && !string.IsNullOrWhiteSpace(h.CollectionModeProfile)))
            notes.Add("Host summaries may include collection_mode_profile when the intake case recorded collection_coverage.json from a profile-aware collector build.");
            notes.Add("Host summaries may also include analyst_workflow so bookmarks, notes, tags, and hypotheses can travel with exported review packs.");
            if (hosts != null && hosts.Any(h => h != null && h.GuidedHunt != null && h.GuidedHunt.Enabled))
                notes.Add("Host summaries may include guided_hunt results: ATT&CK-mapped, explainable rule hits and hypothesis templates layered on top of facts without modifying the Fact Store.");
            if (hosts != null && hosts.Any(h => h != null && (h.MemoryAcquisition != null || h.MemoryAnalysis != null)))
                notes.Add(MemoryHandoffHelper.CoverageVsSidecarGuidance);

            return notes;
        }

        private static string SerializeFactToJson(Fact f, DataContractJsonSerializer serializer)
        {
            using (var ms = new MemoryStream())
            {
                serializer.WriteObject(ms, f);
                return Encoding.UTF8.GetString(ms.ToArray());
            }
        }

        /// <summary>
        /// Build a FactStore from raw query rows, fail-soft. Internal so it can be unit-tested
        /// without a live SQLite DLL. Skips (and counts) individual unreadable rows; throws
        /// InvalidDataException only for an unsupported DB-wide schema version or total corruption.
        /// </summary>
        internal static FactStore BuildStoreFromRows(List<Dictionary<string, object>> rows, string caseId, string hostname, string dbPathForLog, out int skippedRows)
        {
            skippedRows = 0;
            var store = new FactStore();
            store.CaseId = caseId;
            store.Hostname = hostname;
            var serializer = new DataContractJsonSerializer(typeof(Fact));
            int rowCount = 0;
            if (rows != null)
            {
                foreach (var row in rows)
                {
                    rowCount++;
                    object schemaObj;
                    int rowSchemaVersion;
                    if (row == null || !row.TryGetValue("SchemaVersion", out schemaObj) || schemaObj == null
                        || !int.TryParse(schemaObj.ToString(), out rowSchemaVersion))
                    {
                        // Missing/unparseable version on a single row: skip it, keep the rest.
                        skippedRows++;
                        continue;
                    }
                    if (!IsSupportedSchemaVersion(rowSchemaVersion))
                    {
                        // Schema version is a DB-wide property: an unsupported version means the whole
                        // cache is from an incompatible build. Fail hard so the caller prompts a rebuild
                        // rather than silently loading half of it.
                        throw new InvalidDataException("fact_store.db schema version " + rowSchemaVersion + " is not supported; rebuild Fact Store.");
                    }
                    Fact f = DeserializeFactFromRow(row, serializer);
                    if (f == null)
                    {
                        skippedRows++;
                        continue;
                    }
                    store.Facts.Add(f);
                }
            }
            // Distinguish a legitimately empty cache from total corruption.
            if (rowCount > 0 && store.Facts.Count == 0)
                throw new InvalidDataException("fact_store.db contains " + rowCount + " row(s) but none were readable; rebuild Fact Store.");
            store.BuildEntityIndex();
            if (skippedRows > 0)
                Logger.Warning("FactStorePersistence: skipped " + skippedRows + " unreadable fact row(s)" + (string.IsNullOrEmpty(dbPathForLog) ? "" : " in " + dbPathForLog));
            return store;
        }

        private static Fact DeserializeFactFromRow(Dictionary<string, object> row, DataContractJsonSerializer serializer)
        {
            object jsonObj;
            if (!row.TryGetValue("DetailsJson", out jsonObj) || jsonObj == null) return null;
            string json = jsonObj.ToString();
            if (string.IsNullOrEmpty(json)) return null;
            try
            {
                using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(json)))
                {
                    var f = (Fact)serializer.ReadObject(ms);
                    if (f != null && row.ContainsKey("Id")) f.Id = row["Id"] != null ? row["Id"].ToString() : null;
                    if (f != null && row.ContainsKey("Time"))
                    {
                        string t = row["Time"] != null ? row["Time"].ToString() : null;
                        if (!string.IsNullOrEmpty(t))
                        {
                            DateTime dt;
                            if (DateTime.TryParse(t, null, System.Globalization.DateTimeStyles.RoundtripKind, out dt)) f.Time = dt;
                        }
                    }
                    if (f != null && row.ContainsKey("Source")) f.Source = row["Source"] != null ? (row["Source"].ToString() ?? f.Source) : f.Source;
                    FactTimeMetadata.ApplyDefaultsIfMissing(f);
                    return f;
                }
            }
            catch (Exception ex) { Logger.Warning("FactStorePersistence LoadFromSqlite: " + (ex.Message ?? "")); return null; }
        }

        #region SQLite via reflection (no compile-time reference) — cached MethodInfo

        private static readonly object _sqliteInitLock = new object();
        private static Assembly _sqliteAssembly;
        private static bool _sqlitePermanentlyUnavailable;
        private static bool _sqliteLoadedModulesVerified;
        private static bool _sqliteVerifiedInteropPathsFrozen;
        private static FileStream _sqliteManagedValidationLock;
        private static readonly List<FileStream> _sqliteInteropValidationLocks = new List<FileStream>();
        private static readonly List<string> _verifiedSqliteInteropPaths = new List<string>();

        private const uint LoadLibrarySearchFlagsAltered = 0x00000008;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr LoadLibraryEx(string lpFileName, IntPtr hFile, uint dwFlags);

        // Cached types and methods to avoid per-call GetType/GetMethod overhead
        private static Type _connType;
        private static Type _cmdType;
        private static Type _paramType;
        private static System.Reflection.MethodInfo _miOpen;
        private static System.Reflection.MethodInfo _miClose;
        private static System.Reflection.MethodInfo _miExecNonQuery;
        private static System.Reflection.MethodInfo _miExecReader;
        private static System.Reflection.MethodInfo _miBeginTrans;
        private static System.Reflection.MethodInfo _miAddParam;
        private static System.Reflection.MethodInfo _miReaderRead;
        private static System.Reflection.MethodInfo _miReaderGetName;
        private static System.Reflection.MethodInfo _miReaderGetValue;
        private static System.Reflection.MethodInfo _miReaderFieldCount;
        private static System.Reflection.PropertyInfo _piParameters;

        internal static readonly Version SqliteMinimumAssemblyVersion = new Version(1, 0, 118, 0);

        /// <summary>Pure version-floor check (no signature / disk I/O beyond reading assembly metadata).</summary>
        internal static bool MeetsSqliteVersionFloor(Version assemblyVersion)
        {
            if (assemblyVersion == null) return false;
            return assemblyVersion >= SqliteMinimumAssemblyVersion;
        }

        internal static bool MeetsSqliteVersionFloorAtPath(string path, out string reason)
        {
            reason = "";
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path))
                {
                    reason = "assembly missing";
                    return false;
                }
                AssemblyName name = AssemblyName.GetAssemblyName(path);
                if (!MeetsSqliteVersionFloor(name.Version))
                {
                    reason = "version " + (name.Version != null ? name.Version.ToString() : "unknown") +
                        " is below minimum " + SqliteMinimumAssemblyVersion;
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                reason = ex.Message ?? "version read failed";
                return false;
            }
        }

        // Official System.Data.SQLite binaries are signed by the maintainer's EV certificate. The thumbprint and
        // the CN ("Joe" / "Joseph") change when the certificate is renewed; the organisation, its registration
        // number, and its jurisdiction do not, so those are pinned. The chain must also end at one of the
        // DigiCert roots the official certificates chain to, so a root added to a compromised host cannot issue a
        // certificate with the same subject.
        internal const string SqliteSignerOrganizationPrefix = "Mistachkin Systems";
        internal const string SqliteSignerRegistrationNumber = "364617-96";
        internal const string SqliteSignerJurisdictionState = "Oregon";
        internal const string SqliteSignerJurisdictionCountry = "US";

        /// <summary>SHA-1 thumbprints of the roots of the official signing chains: DigiCert Trusted Root G4
        /// (valid to 2038) and DigiCert High Assurance EV Root CA (valid to 2031).</summary>
        internal static readonly string[] SqliteSignerRootThumbprints =
        {
            "DDFB16CD4931C973A2037D3FC83A4D7D775D05E4",
            "5FB7EE0633E259DBAD0C4C9AE6D38F1A61C7DC25"
        };

        /// <summary>
        /// Pure pin check on the DER-encoded signer subject. Requires exactly one O starting with
        /// "Mistachkin Systems", one SERIALNUMBER 364617-96, and one EV jurisdiction of each kind (Oregon, US).
        /// The subject is read attribute by attribute, so text tricks in a value (newlines, quotes) cannot add
        /// attributes; a value containing a control character makes the subject unreadable and fails the pin.
        /// </summary>
        internal static bool MatchesSqliteSignerPin(byte[] subjectDer)
        {
            List<KeyValuePair<string, string>> attributes;
            if (!X500NameReader.TryRead(subjectDer, out attributes)) return false;
            string org = X500NameReader.SingleValue(attributes, X500NameReader.OidOrganization);
            string serial = X500NameReader.SingleValue(attributes, X500NameReader.OidSerialNumber);
            string state = X500NameReader.SingleValue(attributes, X500NameReader.OidJurisdictionState);
            string country = X500NameReader.SingleValue(attributes, X500NameReader.OidJurisdictionCountry);
            if (org == null || serial == null || state == null || country == null) return false;
            return org.StartsWith(SqliteSignerOrganizationPrefix, StringComparison.Ordinal)
                && string.Equals(serial, SqliteSignerRegistrationNumber, StringComparison.Ordinal)
                && string.Equals(state, SqliteSignerJurisdictionState, StringComparison.Ordinal)
                && string.Equals(country, SqliteSignerJurisdictionCountry, StringComparison.Ordinal);
        }

        /// <summary>Pure check that a chain root thumbprint is one of the pinned DigiCert roots.</summary>
        internal static bool IsPinnedSqliteSignerRoot(string rootThumbprint)
        {
            if (string.IsNullOrEmpty(rootThumbprint)) return false;
            foreach (string pinned in SqliteSignerRootThumbprints)
            {
                if (string.Equals(pinned, rootThumbprint, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        /// <summary>
        /// Signed by the pinned System.Data.SQLite signer through a chain ending at a pinned root, and not known to
        /// be revoked. The certificates come from the WinVerifyTrust run that validated them, through the held
        /// validation lock when there is one.
        /// </summary>
        private static bool IsSignedByPinnedSqliteSignerAtPath(string path, string label, FileStream held, out string reason)
        {
            reason = "";
            try
            {
                IR_Collect.SignatureHelper.CodeLoadSignature sig =
                    IR_Collect.SignatureHelper.VerifyForCodeLoad(path, held != null ? held.SafeFileHandle : null);
                if (!sig.Trusted)
                {
                    reason = label + " signature rejected: " + sig.Detail;
                    return false;
                }
                if (!MatchesSqliteSignerPin(sig.Signer.SubjectName.RawData))
                {
                    reason = label + " is signed by '" + sig.Signer.Subject + "', not by the official System.Data.SQLite signer ("
                        + SqliteSignerOrganizationPrefix + ", registration " + SqliteSignerRegistrationNumber + ")";
                    return false;
                }
                if (!IsPinnedSqliteSignerRoot(sig.Root.Thumbprint))
                {
                    reason = label + " chains to root '" + sig.Root.Subject + "' (" + sig.Root.Thumbprint
                        + "), which is not a root of the official System.Data.SQLite signing chain";
                    return false;
                }
                if (sig.RevocationUnknown)
                    Logger.Warning(label + ": " + sig.Detail + "; accepted because the signature, signer, and root are otherwise valid.");
                return true;
            }
            catch (Exception ex)
            {
                reason = label + " signature check failed: " + (ex.Message ?? "");
                return false;
            }
        }

        /// <summary>Pure check of a native module's fixed file version (VS_FIXEDFILEINFO) against the floor.</summary>
        internal static bool MeetsSqliteInteropFileVersionFloor(int major, int minor, int build, int revision)
        {
            if (major < 0 || minor < 0 || build < 0 || revision < 0) return false;
            return MeetsSqliteVersionFloor(new Version(major, minor, build, revision));
        }

        private static bool MeetsSqliteInteropFileVersionFloorAtPath(string path, out string reason)
        {
            reason = "";
            try
            {
                FileVersionInfo info = FileVersionInfo.GetVersionInfo(path);
                if (MeetsSqliteInteropFileVersionFloor(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart))
                    return true;
                reason = "SQLite.Interop.dll file version " + info.FileMajorPart + "." + info.FileMinorPart + "."
                    + info.FileBuildPart + "." + info.FilePrivatePart + " is below minimum " + SqliteMinimumAssemblyVersion;
                return false;
            }
            catch (Exception ex)
            {
                reason = "SQLite.Interop.dll version read failed: " + (ex.Message ?? "");
                return false;
            }
        }

        private static IEnumerable<string> EnumerateSqliteInteropCandidates(string managedDllPath)
        {
            string dir = Path.GetDirectoryName(managedDllPath) ?? "";
            yield return Path.Combine(dir, "SQLite.Interop.dll");
            yield return Path.Combine(dir, "x86", "SQLite.Interop.dll");
            yield return Path.Combine(dir, "x64", "SQLite.Interop.dll");
        }

        /// <summary>The validation lock held for <paramref name="interopPath"/>, or null.</summary>
        private static FileStream FindHeldInteropLock(string interopPath)
        {
            foreach (FileStream held in _sqliteInteropValidationLocks)
            {
                try
                {
                    if (held != null && string.Equals(held.Name, interopPath, StringComparison.OrdinalIgnoreCase))
                        return held;
                }
                catch { }
            }
            return null;
        }

        /// <summary>First interop candidate that exists on disk now but is not in <paramref name="validated"/>, or null.</summary>
        internal static string FindSqliteInteropCandidateNotIn(string managedDllPath, IList<string> validated)
        {
            foreach (string candidate in EnumerateSqliteInteropCandidates(managedDllPath))
            {
                if (!File.Exists(candidate)) continue;
                bool known = false;
                if (validated != null)
                {
                    foreach (string v in validated)
                    {
                        if (string.Equals(v, candidate, StringComparison.OrdinalIgnoreCase))
                        {
                            known = true;
                            break;
                        }
                    }
                }
                if (!known) return candidate;
            }
            return null;
        }

        /// <summary>True if SQLite preload override config or environment is present (fail-closed).</summary>
        internal static bool SqlitePreloadOverridePresent(string managedDllPath, Func<string, string> getEnvironmentVariable)
        {
            if (string.IsNullOrEmpty(managedDllPath)) return false;
            string dir = Path.GetDirectoryName(managedDllPath) ?? "";
            string configPath = Path.Combine(dir, "System.Data.SQLite.dll.config");
            if (File.Exists(configPath)) return true;
            if (getEnvironmentVariable == null) return false;
            if (!string.IsNullOrEmpty(getEnvironmentVariable("No_PreLoadSQLite"))) return true;
            string[] names = new string[]
            {
                "PreLoadSQLite_32_AssemblyDirectory",
                "PreLoadSQLite_32_InteropDirectory",
                "PreLoadSQLite_32_Directory",
                "PreLoadSQLite_32_File",
                "PreLoadSQLite_64_AssemblyDirectory",
                "PreLoadSQLite_64_InteropDirectory",
                "PreLoadSQLite_64_Directory",
                "PreLoadSQLite_64_File",
                "PreLoadSQLite_AssemblyDirectory",
                "PreLoadSQLite_InteropDirectory",
                "PreLoadSQLite_Directory",
                "PreLoadSQLite_File"
            };
            foreach (string n in names)
            {
                if (!string.IsNullOrEmpty(getEnvironmentVariable(n))) return true;
            }
            return false;
        }

        internal static bool SqlitePreloadOverridePresentFromProcessEnvironment(string managedDllPath)
        {
            if (SqlitePreloadOverridePresent(managedDllPath, delegate(string name) { return Environment.GetEnvironmentVariable(name); }))
                return true;
            try
            {
                foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
                {
                    string key = entry.Key != null ? entry.Key.ToString() : "";
                    if (string.IsNullOrEmpty(key)) continue;
                    if (string.Equals(key, "No_PreLoadSQLite", StringComparison.OrdinalIgnoreCase))
                        return true;
                    if (key.StartsWith("PreLoadSQLite_", StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }
            catch { /* best-effort */ }
            return false;
        }

        internal static bool IsLoadedSqliteInteropModuleAllowed(string moduleFullPath, IList<string> verifiedInteropPathsNormalized)
        {
            if (string.IsNullOrEmpty(moduleFullPath)) return false;
            if (verifiedInteropPathsNormalized == null || verifiedInteropPathsNormalized.Count == 0)
                return false;
            string full;
            try { full = Path.GetFullPath(moduleFullPath); }
            catch { return false; }
            foreach (string allowed in verifiedInteropPathsNormalized)
            {
                if (string.IsNullOrEmpty(allowed)) continue;
                if (string.Equals(full, allowed, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static void DisableSqliteForProcess(string reason)
        {
            _sqlitePermanentlyUnavailable = true;
            _sqliteAssembly = null;
            _connType = null;
            Logger.Warning(reason);
        }

        private static bool EnsureSqliteInteropModulesMatchVerified()
        {
            var normalized = new List<string>();
            foreach (string p in _verifiedSqliteInteropPaths)
            {
                try { normalized.Add(Path.GetFullPath(p)); }
                catch { return false; }
            }
            try
            {
                Process proc = Process.GetCurrentProcess();
                foreach (ProcessModule mod in proc.Modules)
                {
                    if (mod == null || mod.ModuleName == null) continue;
                    if (!string.Equals(mod.ModuleName, "SQLite.Interop.dll", StringComparison.OrdinalIgnoreCase))
                        continue;
                    string fileName = mod.FileName ?? "";
                    if (!IsLoadedSqliteInteropModuleAllowed(fileName, normalized))
                    {
                        DisableSqliteForProcess("SQLite.Interop.dll loaded from unexpected path '" + fileName +
                            "'; SQLite features disabled for this process.");
                        return false;
                    }
                }
            }
            catch (Exception ex)
            {
                DisableSqliteForProcess("SQLite native module verification failed: " + (ex.Message ?? "") +
                    "; SQLite features disabled for this process.");
                return false;
            }
            return true;
        }

        private static bool IsInteropPathForCurrentProcessArch(string path)
        {
            string norm;
            try { norm = Path.GetFullPath(path).Replace('/', '\\'); }
            catch { return false; }
            bool is64 = Environment.Is64BitProcess;
            bool hasX86 = norm.IndexOf("\\x86\\", StringComparison.OrdinalIgnoreCase) >= 0;
            bool hasX64 = norm.IndexOf("\\x64\\", StringComparison.OrdinalIgnoreCase) >= 0;
            if (is64)
            {
                if (hasX64) return true;
                return !hasX86 && !hasX64;
            }
            if (hasX86) return true;
            return !hasX86 && !hasX64;
        }

        private static void TryPreloadSingleVerifiedInteropForProcess(IList<string> interopVerified)
        {
            if (interopVerified == null || interopVerified.Count == 0) return;
            var forArch = new List<string>();
            foreach (string p in interopVerified)
            {
                if (IsInteropPathForCurrentProcessArch(p))
                    forArch.Add(p);
            }
            if (forArch.Count != 1) return;
            string preload = forArch[0];
            try
            {
                string full = Path.GetFullPath(preload);
                IntPtr h = LoadLibraryEx(full, IntPtr.Zero, LoadLibrarySearchFlagsAltered);
                if (h == IntPtr.Zero)
                {
                    int error = Marshal.GetLastWin32Error();
                    // ERROR_MOD_NOT_FOUND usually means a native dependency of the interop (for example a VC
                    // runtime placed next to the EXE) was not found, because DLLs loaded by name are searched
                    // in System32 only (NativeDllSearchPolicy).
                    string hint = error == 126
                        ? " A native dependency was not found: use a statically linked System.Data.SQLite build or install its VC++ runtime system-wide."
                        : "";
                    Logger.Warning("System.Data.SQLite: LoadLibraryEx preload failed for " + full + " (error " + error + ")." + hint);
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("System.Data.SQLite: interop preload failed: " + (ex.Message ?? ""));
            }
        }

        /// <summary>
        /// True only if <paramref name="path"/> carries a valid, Authenticode-trusted signature and meets the minimum version.
        /// Fail-safe: any error or a non-trusted status returns false (do not load).
        /// </summary>
        internal static bool IsTrustedSqliteModule(string path)
        {
            return TryValidateSqliteModule(path, null);
        }

        private static bool TryValidateSqliteModule(string path, FileStream heldManaged)
        {
            string reason;
            if (!MeetsSqliteVersionFloorAtPath(path, out reason))
            {
                Logger.Warning("System.Data.SQLite.dll refused: " + reason + "; SQLite features disabled.");
                return false;
            }
            if (!IsSignedByPinnedSqliteSignerAtPath(path, "System.Data.SQLite.dll", heldManaged, out reason))
            {
                Logger.Warning("System.Data.SQLite.dll present but " + reason +
                    ". Refusing to load it to avoid DLL planting / stale-engine risk; SQLite features disabled. Use the official signed System.Data.SQLite build.");
                return false;
            }
            foreach (string interop in EnumerateSqliteInteropCandidates(path))
            {
                if (!File.Exists(interop)) continue;
                if (!MeetsSqliteInteropFileVersionFloorAtPath(interop, out reason))
                {
                    Logger.Warning(reason + " (" + interop + "); refusing SQLite load.");
                    return false;
                }
                if (!IsSignedByPinnedSqliteSignerAtPath(interop, "SQLite.Interop.dll", FindHeldInteropLock(interop), out reason))
                {
                    Logger.Warning("SQLite.Interop.dll beside managed module: " + reason +
                        "; refusing SQLite load (interop must be signed by the official System.Data.SQLite signer).");
                    return false;
                }
            }
            Logger.Info("System.Data.SQLite.dll trusted (version, signer pin, and signature verified).");
            return true;
        }

        private static Assembly GetSqliteAssembly()
        {
            lock (_sqliteInitLock)
            {
                return GetSqliteAssemblyLocked();
            }
        }

        private static Assembly GetSqliteAssemblyLocked()
        {
            if (_sqlitePermanentlyUnavailable) return null;
            if (_sqliteAssembly != null) return _sqliteAssembly;
            string baseDir = AppDomain.CurrentDomain.BaseDirectory ?? "";
            string path = Path.Combine(baseDir, "System.Data.SQLite.dll");
            if (!File.Exists(path)) return null;
            if (SqlitePreloadOverridePresentFromProcessEnvironment(path))
            {
                DisableSqliteForProcess("System.Data.SQLite.dll refused: preload override config or PreLoadSQLite_/No_PreLoadSQLite environment detected; SQLite features disabled.");
                return null;
            }
            try
            {
                if (_sqliteManagedValidationLock == null)
                    _sqliteManagedValidationLock = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                var interopOnDisk = new List<string>();
                foreach (string interop in EnumerateSqliteInteropCandidates(path))
                {
                    if (!File.Exists(interop)) continue;
                    interopOnDisk.Add(interop);
                    bool alreadyHeld = false;
                    foreach (FileStream held in _sqliteInteropValidationLocks)
                    {
                        try
                        {
                            if (held != null && string.Equals(held.Name, interop, StringComparison.OrdinalIgnoreCase))
                            {
                                alreadyHeld = true;
                                break;
                            }
                        }
                        catch { }
                    }
                    if (!alreadyHeld)
                    {
                        try
                        {
                            _sqliteInteropValidationLocks.Add(new FileStream(interop, FileMode.Open, FileAccess.Read, FileShare.Read));
                        }
                        catch (Exception ex)
                        {
                            Logger.Warning("System.Data.SQLite: could not open interop for validation lock: " + interop + " (" + (ex.Message ?? "") + ")");
                            return null;
                        }
                    }
                }
                // Validate the managed DLL and every interop candidate (version floor + Authenticode)
                // while their handles are held, BEFORE any native code is mapped: LoadLibraryEx runs
                // DllMain, so preloading an unverified interop would execute it before rejection.
                if (!TryValidateSqliteModule(path, _sqliteManagedValidationLock)) return null;
                if (!_sqliteVerifiedInteropPathsFrozen)
                {
                    foreach (string p in interopOnDisk)
                        _verifiedSqliteInteropPaths.Add(p);
                    _sqliteVerifiedInteropPathsFrozen = true;
                }
                // A candidate that was absent during validation is not locked. If one has appeared since,
                // System.Data.SQLite's own preload could map it before the loaded-module check rejects it, so
                // refuse now, before any native code is loaded. This narrows the window but cannot close it.
                string appeared = FindSqliteInteropCandidateNotIn(path, interopOnDisk);
                if (appeared != null)
                {
                    DisableSqliteForProcess("SQLite.Interop.dll appeared after validation at '" + appeared +
                        "'; SQLite features disabled for this process.");
                    return null;
                }
                TryPreloadSingleVerifiedInteropForProcess(interopOnDisk);
                _sqliteAssembly = Assembly.LoadFrom(path);
                _connType  = _sqliteAssembly.GetType("System.Data.SQLite.SQLiteConnection");
                _cmdType   = _sqliteAssembly.GetType("System.Data.SQLite.SQLiteCommand");
                _paramType = _sqliteAssembly.GetType("System.Data.SQLite.SQLiteParameter");

                if (_connType != null)
                {
                    _miOpen       = _connType.GetMethod("Open");
                    _miClose      = _connType.GetMethod("Close");
                    _miBeginTrans = _connType.GetMethod("BeginTransaction", Type.EmptyTypes);
                }
                if (_cmdType != null)
                {
                    _miExecNonQuery = _cmdType.GetMethod("ExecuteNonQuery");
                    _miExecReader   = _cmdType.GetMethod("ExecuteReader", Type.EmptyTypes);
                    _piParameters   = _cmdType.GetProperty("Parameters");
                }
                return _sqliteAssembly;
            }
            catch (Exception ex) { Logger.Warning("GetSqliteAssembly: " + (ex.Message ?? "")); _sqliteAssembly = null; return null; }
        }

        private static object CreateSqliteConnection(string dbPath)
        {
            lock (_sqliteInitLock)
            {
                if (_sqlitePermanentlyUnavailable) return null;
                if (GetSqliteAssemblyLocked() == null || _connType == null) return null;
                object conn = null;
                try
                {
                    conn = Activator.CreateInstance(_connType, "Data Source=" + dbPath);
                    _miOpen.Invoke(conn, null);
                    if (!_sqliteLoadedModulesVerified)
                    {
                        if (!EnsureSqliteInteropModulesMatchVerified())
                        {
                            CloseConnection(conn, dbPath);
                            return null;
                        }
                        _sqliteLoadedModulesVerified = true;
                    }
                    return conn;
                }
                catch (Exception ex)
                {
                    CloseConnection(conn, dbPath);
                    Logger.Warning("CreateSqliteConnection: " + (ex.Message ?? ""));
                    return null;
                }
            }
        }

        private static void CloseConnection(object conn, string dbPath)
        {
            if (conn == null) return;
            // Close and Dispose are attempted independently so a throwing Close() cannot skip Dispose().
            try
            {
                if (_miClose != null) _miClose.Invoke(conn, null);
            }
            catch (Exception ex) { Logger.Warning("CloseConnection (close): " + (ex.Message ?? "")); }
            try
            {
                var d = conn as IDisposable; if (d != null) d.Dispose();
            }
            catch (Exception ex) { Logger.Warning("CloseConnection (dispose): " + (ex.Message ?? "")); }
        }

        private static void CreateTable(object conn, string dbPath)
        {
            ExecuteNonQuery(conn, "CREATE TABLE IF NOT EXISTS " + TableName + " (Id TEXT, Time TEXT, Source TEXT, EntityKey TEXT, DetailsJson TEXT, SchemaVersion INTEGER)");
            ExecuteNonQuery(conn, "CREATE INDEX IF NOT EXISTS idx_facts_time ON " + TableName + "(Time)");
            ExecuteNonQuery(conn, "CREATE INDEX IF NOT EXISTS idx_facts_source ON " + TableName + "(Source)");
            ExecuteNonQuery(conn, "CREATE INDEX IF NOT EXISTS idx_facts_entity ON " + TableName + "(EntityKey)");
        }

        private static void ExecuteNonQuery(object conn, string sql)
        {
            if (_cmdType == null || _miExecNonQuery == null) return;
            object cmd = Activator.CreateInstance(_cmdType, sql, conn);
            try { _miExecNonQuery.Invoke(cmd, null); }
            finally { var c = cmd as IDisposable; if (c != null) c.Dispose(); }
        }

        private static void InsertRow(object conn, string dbPath, string id, string timeStr, string source, string entityKey, string detailsJson)
        {
            if (_cmdType == null || _miExecNonQuery == null) return;
            string sql = "INSERT INTO " + TableName + " (Id, Time, Source, EntityKey, DetailsJson, SchemaVersion) VALUES (@id, @t, @src, @ek, @json, @ver)";
            object cmd = Activator.CreateInstance(_cmdType, sql, conn);
            try
            {
                AddParameter(cmd, "@id",   id);
                AddParameter(cmd, "@t",    timeStr);
                AddParameter(cmd, "@src",  source);
                AddParameter(cmd, "@ek",   entityKey);
                AddParameter(cmd, "@json", detailsJson);
                AddParameter(cmd, "@ver",  (object)SchemaVersion);
                _miExecNonQuery.Invoke(cmd, null);
            }
            finally { var c = cmd as IDisposable; if (c != null) c.Dispose(); }
        }

        private static void AddParameter(object cmd, string name, object value)
        {
            if (_paramType == null || _piParameters == null) return;
            if (_miAddParam == null)
                _miAddParam = _piParameters.PropertyType.GetMethod("Add", new[] { _paramType });
            object param = Activator.CreateInstance(_paramType, name, value ?? DBNull.Value);
            object parameters = _piParameters.GetValue(cmd, null);
            if (parameters != null && _miAddParam != null)
                _miAddParam.Invoke(parameters, new[] { param });
        }

        private static object BeginTransaction(object conn, string dbPath)
        {
            if (conn == null || _miBeginTrans == null) return null;
            try { return _miBeginTrans.Invoke(conn, null); }
            catch (Exception ex) { Logger.Warning("BeginTransaction: " + (ex.Message ?? "")); return null; }
        }

        private static void CommitTransaction(object trans, string dbPath)
        {
            if (trans == null) return;
            try
            {
                var miCommit = trans.GetType().GetMethod("Commit");
                if (miCommit != null) miCommit.Invoke(trans, null);
            }
            catch (Exception ex) { Logger.Warning("CommitTransaction: " + (ex.Message ?? "")); }
        }

        private static List<Dictionary<string, object>> ExecuteQuery(object conn, string dbPath, string sql)
        {
            if (_cmdType == null || _miExecReader == null) return null;
            object cmd = Activator.CreateInstance(_cmdType, sql, conn);
            var list = new List<Dictionary<string, object>>();
            try
            {
                object reader = _miExecReader.Invoke(cmd, null);
                if (reader == null) return list;
                Type rType = reader.GetType();
                if (_miReaderRead       == null) _miReaderRead       = rType.GetMethod("Read");
                if (_miReaderGetName    == null) _miReaderGetName    = rType.GetMethod("GetName",    new[] { typeof(int) });
                if (_miReaderGetValue   == null) _miReaderGetValue   = rType.GetMethod("GetValue",   new[] { typeof(int) });
                if (_miReaderFieldCount == null) _miReaderFieldCount = rType.GetMethod("get_FieldCount");
                try
                {
                    while (true)
                    {
                        object ok = _miReaderRead.Invoke(reader, null);
                        if (ok == null || !(bool)ok) break;
                        int fieldCount = (int)_miReaderFieldCount.Invoke(reader, null);
                        var row = new Dictionary<string, object>(fieldCount, StringComparer.OrdinalIgnoreCase);
                        for (int i = 0; i < fieldCount; i++)
                        {
                            string colName = (string)_miReaderGetName.Invoke(reader, new object[] { i });
                            object val     = _miReaderGetValue.Invoke(reader, new object[] { i });
                            if (val != null && val != DBNull.Value) row[colName] = val;
                        }
                        list.Add(row);
                    }
                }
                finally { var rd = reader as IDisposable; if (rd != null) rd.Dispose(); }
            }
            finally { var c = cmd as IDisposable; if (c != null) c.Dispose(); }
            return list;
        }

        /// <summary>從 Chrome/Chromium History SQLite 讀取 URL 與最後造訪時間。無 DLL 或非 Chrome 格式時傳回 null。</summary>
        public static List<Tuple<string, DateTime>> TryGetChromeHistory(string dbPath, int maxRows = 5000)
        {
            if (string.IsNullOrEmpty(dbPath) || !File.Exists(dbPath)) return null;
            object conn = CreateSqliteConnection(dbPath);
            if (conn == null) return null;
            try
            {
                var rows = ExecuteQuery(conn, dbPath, "SELECT url, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT " + Math.Max(1, Math.Min(maxRows, 50000)));
                if (rows == null || rows.Count == 0) return null;
                var result = new List<Tuple<string, DateTime>>();
                var wkt = new DateTime(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                foreach (var row in rows)
                {
                    object urlObj; if (!row.TryGetValue("url", out urlObj) || urlObj == null) continue;
                    string url = urlObj.ToString();
                    if (string.IsNullOrEmpty(url)) continue;
                    object ltObj; row.TryGetValue("last_visit_time", out ltObj);
                    long t = 0;
                    if (ltObj != null && ltObj != DBNull.Value)
                    {
                        if (ltObj is long) t = (long)ltObj;
                        else if (ltObj is int) t = (int)ltObj;
                        else long.TryParse(ltObj.ToString(), out t);
                    }
                    DateTime dt = default(DateTime);
                    if (t > 0) dt = wkt.AddTicks(t * 10).ToLocalTime();
                    result.Add(Tuple.Create(url, dt));
                }
                return result.Count > 0 ? result : null;
            }
            catch (Exception ex) { Logger.Warning("TryGetChromeHistory: " + (ex.Message ?? "")); return null; }
            finally { CloseConnection(conn, dbPath); }
        }

        /// <summary>從 Firefox places.sqlite 讀取 URL 與最後造訪時間。無 DLL 或非 Firefox 格式時傳回 null。</summary>
        public static List<Tuple<string, DateTime>> TryGetFirefoxHistory(string dbPath, int maxRows = 5000)
        {
            if (string.IsNullOrEmpty(dbPath) || !File.Exists(dbPath)) return null;
            object conn = CreateSqliteConnection(dbPath);
            if (conn == null) return null;
            try
            {
                var rows = ExecuteQuery(conn, dbPath, "SELECT url, last_visit_date FROM moz_places WHERE last_visit_date IS NOT NULL AND url IS NOT NULL AND url != '' ORDER BY last_visit_date DESC LIMIT " + Math.Max(1, Math.Min(maxRows, 50000)));
                if (rows == null || rows.Count == 0) return null;
                var result = new List<Tuple<string, DateTime>>();
                var unixEpoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                foreach (var row in rows)
                {
                    object urlObj; if (!row.TryGetValue("url", out urlObj) || urlObj == null) continue;
                    string url = urlObj.ToString();
                    if (string.IsNullOrEmpty(url)) continue;
                    object lvObj; row.TryGetValue("last_visit_date", out lvObj);
                    long microsec = 0;
                    if (lvObj != null && lvObj != DBNull.Value)
                    {
                        if (lvObj is long) microsec = (long)lvObj;
                        else if (lvObj is int) microsec = (int)lvObj;
                        else long.TryParse(lvObj.ToString(), out microsec);
                    }
                    DateTime dt = default(DateTime);
                    if (microsec > 0) dt = unixEpoch.AddTicks(microsec * 10).ToLocalTime();
                    result.Add(Tuple.Create(url, dt));
                }
                return result.Count > 0 ? result : null;
            }
            catch (Exception ex) { Logger.Warning("TryGetFirefoxHistory: " + (ex.Message ?? "")); return null; }
            finally { CloseConnection(conn, dbPath); }
        }

        #endregion
    }
}
