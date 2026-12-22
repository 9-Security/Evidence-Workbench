using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils;

namespace IR_Collect.Analysis
{
    /// <summary>
    /// Phase 3.1 - the "analysis layer" front door. Ingests a folder or supported evidence archive
    /// (another tool's triage output, a UAC archive, or an unzipped native case), runs the SAME facts-only
    /// correlation pipeline a loaded case uses (FactStoreBuildCoordinator + GuidedHunt), and emits a
    /// summary_v3 JSON. No live host, no GUI. This is what turns the Workbench from "a collector that also
    /// analyzes" into "an analyzer you can point at anyone's collection".
    /// </summary>
    public static class AnalysisCli
    {
        /// <param name="folderArg">A folder/archive path, or "-" to read the path from stdin.</param>
        /// <param name="outFile">Optional output JSON path.</param>
        public static int Run(string folderArg, string outFile, TextWriter console)
        {
            var loaded = new System.Collections.Generic.List<CaseData>();
            try { return RunCore(folderArg, outFile, console, loaded); }
            finally { foreach (CaseData c in loaded) CaseManager.CleanupHeadless(c, string.IsNullOrEmpty(outFile), console); }
        }

        private static int RunCore(string folderArg, string outFile, TextWriter console, System.Collections.Generic.List<CaseData> loaded)
        {
            string folder = folderArg;
            if (folder == "-")
            {
                // Read the folder path from stdin (standard input).
                try { folder = (Console.In.ReadLine() ?? "").Trim(); } catch { folder = ""; }
            }
            if (string.IsNullOrWhiteSpace(folder))
            {
                console.WriteLine("[!] -analyze needs an evidence folder/archive path (or '-' to read it from stdin).");
                return 2;
            }

            CaseData c;
            try { c = CaseManager.LoadHeadless(folder, loaded); }
            catch (Exception ex)
            {
                console.WriteLine("[!] Could not load evidence: " + ex.Message);
                return 1;
            }

            try
            {
                FactStoreBuildResult build = FactStoreBuildCoordinator.BuildConfigured(c);
                c.FactStore = build.Store;
                console.WriteLine("[+] Fact Store build mode: " + build.BuildMode +
                    (string.IsNullOrWhiteSpace(build.Detail) ? "." : " - " + build.Detail));
            }
            catch (Exception ex)
            {
                console.WriteLine("[!] Analysis failed while building facts: " + ex.Message);
                return 1;
            }

            SummaryPayload payload = BuildHeadlessSummary(c);
            string json = SummaryExport.Serialize(payload);

            string outPath = outFile;
            if (string.IsNullOrEmpty(outPath))
                outPath = CaseManager.GetAnalysisOutputPath(c, "ir_analysis.json");
            bool outputWritten = true;
            try
            {
                AtomicFile.WriteAllText(outPath, json, new UTF8Encoding(false));
                CaseManager.RefreshAnalysisWorkspaceManifest(c);
            }
            catch (Exception ex)
            {
                console.WriteLine("[!] Could not write " + outPath + ": " + ex.Message);
                outPath = "(not written)";
                outputWritten = false;
            }

            int guidedMatches = (payload.GuidedHunt != null && payload.GuidedHunt.RuleMatches != null)
                ? payload.GuidedHunt.RuleMatches.Count : 0;
            // Concise human-facing summary (reliable even when winexe stdout piping is flaky).
            console.WriteLine("[+] Analyzed " + (string.IsNullOrEmpty(c.Hostname) ? "host" : c.Hostname) + ": "
                + payload.FactCount + " facts across " + payload.FactSourceCounts.Count + " source(s) from "
                + payload.ArtifactsCount + " artifact file(s); " + guidedMatches + " guided-hunt match(es).");
            console.WriteLine("[+] Summary JSON: " + outPath);
            return outputWritten ? 0 : 1;
        }

        /// <summary>
        /// Build the summary_v3 payload headlessly (no GUI helpers) from a CaseData whose FactStore has
        /// already been built. Mirrors the schema MainForm.BuildSummaryPayload emits for the GUI export.
        /// </summary>
        public static SummaryPayload BuildHeadlessSummary(CaseData c)
        {
            var p = new SummaryPayload();
            p.GeneratedAt = DateTime.UtcNow.ToString("o");
            p.ExportSchema = "summary_v3";
            p.ToolName = BuildInfo.ToolName;
            p.ToolVersion = BuildInfo.Version;
            p.AnalysisMode = "facts_only";
            p.Host = c.Hostname;
            p.CaseId = c.CaseID;
            p.ArtifactsCount = c.Artifacts != null ? c.Artifacts.Count : 0;
            p.MftCount = c.MftEntries != null ? c.MftEntries.Count : 0;

            List<Fact> facts = (c.FactStore != null && c.FactStore.Facts != null) ? c.FactStore.Facts : new List<Fact>();
            p.FactCount = facts.Count;
            p.FactSourceCounts = new Dictionary<string, int>();
            p.EntityTypeCounts = new Dictionary<string, int>();
            var notes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Fact f in facts)
            {
                if (f == null) continue;
                string src = string.IsNullOrEmpty(f.Source) ? "(unknown)" : f.Source;
                int n; p.FactSourceCounts.TryGetValue(src, out n); p.FactSourceCounts[src] = n + 1;
                if (f.EntityRefs != null)
                {
                    foreach (EntityRef e in f.EntityRefs)
                    {
                        if (e == null || string.IsNullOrEmpty(e.Type)) continue;
                        int m; p.EntityTypeCounts.TryGetValue(e.Type, out m); p.EntityTypeCounts[e.Type] = m + 1;
                    }
                }
                if (f.FallbackUsed && !string.IsNullOrWhiteSpace(f.ParserNote))
                    notes.Add((string.IsNullOrEmpty(f.Source) ? "" : f.Source + ": ") + f.ParserNote);
            }
            p.ParserNotes = notes.ToList();
            p.FactSamples = facts.Take(100).ToList();
            p.EvidenceDigest = c.EvidenceDigest;
            p.Evidence = c.EvidenceFiles;
            p.SourceFormat = c.SourceFormat;
            p.SourceEvidenceSha256 = c.SourceEvidenceSha256;
            p.Uac = c.UacEvidence;
            p.WindowsHost = c.WindowsHost;
            p.LoadWarnings = c.LoadWarnings != null ? new List<string>(c.LoadWarnings) : new List<string>();
            p.CollectionCoverage = c.CollectionCoverage;
            p.FactStoreStatus = c.FactStore != null ? (c.FactStore.Count > 0 ? "ready" : "empty") : "not built";
            p.FactStoreFreshnessStatus = c.FactStoreFreshnessStatus ?? "";
            p.FactStoreFreshnessDetail = c.FactStoreFreshnessDetail ?? "";
            p.FactStoreBuildMode = c.FactStoreBuildMode ?? "";
            p.FactStoreBuildGeneratedAt = c.FactStoreBuildGeneratedAt ?? "";
            p.FactStoreBuildDetail = c.FactStoreBuildDetail ?? "";
            p.FactStoreBuildInputs = c.FactStoreBuildInputs != null
                ? new List<FactStoreInputFingerprint>(c.FactStoreBuildInputs)
                : new List<FactStoreInputFingerprint>();
            p.MemoryAcquisition = c.MemoryAcquisitionMeta;
            p.MemoryAnalysis = c.MemoryAnalysisMeta;
            p.AnalystWorkflow = c.AnalystWorkflow ?? new AnalystWorkflowState();
            if (c.CollectionCoverage != null && !string.IsNullOrWhiteSpace(c.CollectionCoverage.CollectionModeProfile))
                p.CollectionModeProfile = CollectionModeProfileHelper.Normalize(c.CollectionCoverage.CollectionModeProfile);
            else
                p.CollectionModeProfile = "";
            try { p.GuidedHunt = GuidedHuntPack.Evaluate(c); } catch { p.GuidedHunt = null; }
            return p;
        }
    }
}
