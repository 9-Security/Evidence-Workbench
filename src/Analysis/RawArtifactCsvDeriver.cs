using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using IR_Collect.Collectors;
using IR_Collect.Utils;

namespace IR_Collect.Analysis
{
    /// <summary>
    /// Phase 3.1b: when an ingested folder contains RAW hive/ESE files (Amcache.hve / SYSTEM / SRUDB.dat)
    /// but not the derived CSVs the normalizers read, parse them offline with the Workbench's own validated
    /// parsers and write canonical collector CSVs to the requested analysis output root (via the shared
    /// ExecutionArtifactCsvWriter, so the format cannot drift). This is what lets `-analyze` produce
    /// Amcache/ShimCache/SRUM facts from a foreign triage package. Existing output CSVs are never overwritten. Best-effort: a parser that falls back
    /// (Amcache and the ShimCache mount fallback need 'reg load' = admin) writes nothing and records a warning so the caller can
    /// re-run elevated. SRUM uses the native ESE reader and needs no elevation.
    /// </summary>
    public static class RawArtifactCsvDeriver
    {
        public static void DeriveInto(string folder, List<string> warnings)
        {
            DeriveInto(folder, folder, warnings);
        }

        public static void DeriveInto(string sourceRoot, string outputRoot, List<string> warnings, WindowsTree tree = null)
        {
            if (string.IsNullOrEmpty(sourceRoot) || !Directory.Exists(sourceRoot)) return;
            if (string.IsNullOrEmpty(outputRoot)) return;
            Directory.CreateDirectory(outputRoot);
            try { DeriveSrum(sourceRoot, outputRoot, warnings, tree); } catch (Exception ex) { Warn(warnings, "SRUM derive failed: " + ex.Message); }
            try { DeriveAmcache(sourceRoot, outputRoot, warnings, tree); } catch (Exception ex) { Warn(warnings, "Amcache derive failed: " + ex.Message); }
            try { DeriveShimCache(sourceRoot, outputRoot, warnings, tree); } catch (Exception ex) { Warn(warnings, "ShimCache derive failed: " + ex.Message); }
        }

        private static void DeriveSrum(string sourceRoot, string outputRoot, List<string> warnings, WindowsTree tree)
        {
            string appCsv = Path.Combine(outputRoot, ArtifactNames.SrumAppUsageCsv);
            string netCsv = Path.Combine(outputRoot, ArtifactNames.SrumNetworkUsageCsv);
            if (File.Exists(appCsv) || File.Exists(netCsv)) return; // collector CSVs already present
            string db = tree != null ? tree.SrumPath : FindFirst(sourceRoot, "SRUDB.dat");
            if (db == null) return;
            SrumExportResult export = TreeSrumRecovery.ExportSrum(db);
            if (export != null && (export.AppRows.Count > 0 || export.NetworkRows.Count > 0))
            {
                ExecutionArtifactCsvWriter.WriteSrumCsvs(export, netCsv, appCsv);
                return;
            }
            if (export != null && export.IsDirtyShutdown)
            {
                TreeSrumRecoveryResult recovery = TreeSrumRecovery.TryRecoverAndExport(db, sourceRoot, outputRoot);
                if (warnings != null && recovery != null && !string.IsNullOrEmpty(recovery.CleanupWarning))
                    warnings.Add(recovery.CleanupWarning);
                if (recovery != null && recovery.Recovered && recovery.Export != null &&
                    (recovery.Export.AppRows.Count > 0 || recovery.Export.NetworkRows.Count > 0))
                {
                    ExecutionArtifactCsvWriter.WriteSrumCsvs(recovery.Export, netCsv, appCsv);
                    if (warnings != null && !string.IsNullOrEmpty(recovery.Notice))
                        warnings.Add(recovery.Notice);
                    return;
                }
                string suffix = NoteSuffix(export.ParserNotes);
                if (recovery != null && !string.IsNullOrEmpty(recovery.FailureReason))
                    suffix = (suffix == "." ? ": " : suffix + "; ") + recovery.FailureReason;
                Warn(warnings, "SRUDB.dat present but no SRUM rows parsed" + suffix);
                return;
            }
            Warn(warnings, "SRUDB.dat present but no SRUM rows parsed" + NoteSuffix(export != null ? export.ParserNotes : null));
        }

        private static void DeriveAmcache(string sourceRoot, string outputRoot, List<string> warnings, WindowsTree tree)
        {
            string progCsv = Path.Combine(outputRoot, ArtifactNames.AmcacheProgramsCsv);
            string fileCsv = Path.Combine(outputRoot, ArtifactNames.AmcacheFilesCsv);
            if (File.Exists(progCsv) || File.Exists(fileCsv)) return;
            string hive = tree != null ? tree.AmcachePath : FindFirst(sourceRoot, "Amcache.hve");
            if (hive == null) return;
            AmcacheParseResult parsed = AmcacheParser.ParseHive(hive);
            if (parsed != null)
                for (int i = 0; i < Math.Min(3, parsed.OperationalNotes.Count); i++)
                {
                    string note = parsed.OperationalNotes[i];
                    Warn(warnings, note.Length <= 300 ? note : note.Substring(0, 297) + "...");
                }
            if (parsed == null || (parsed.Files.Count == 0 && parsed.Programs.Count == 0))
            {
                Warn(warnings, "Amcache.hve present but no rows parsed" + (parsed != null && parsed.RegLoadFailed ? " (reg load fallback failed; elevation may be required)" : "") + NoteSuffix(parsed != null ? parsed.ParserNotes : null));
                return;
            }
            if (parsed.RecoveryFailed)
                Warn(warnings, "Amcache rows come from the offline hive reader after " +
                    (parsed.DirtyReplayFailed ? "incomplete transaction-log replay" : "an offline reader failure") +
                    " (reg load recovery failed" +
                    (parsed.RegLoadFailed ? "; elevation may be required" : "") + "); recent entries may be missing.");
            if (parsed.Incomplete || parsed.LogsSkipped)
                Warn(warnings, "Amcache rows may be incomplete. " + string.Join(" ", parsed.ParserNotes));
            ExecutionArtifactCsvWriter.WriteAmcacheCsvs(parsed, progCsv, fileCsv);
        }

        private static void DeriveShimCache(string sourceRoot, string outputRoot, List<string> warnings, WindowsTree tree)
        {
            string entriesCsv = Path.Combine(outputRoot, ArtifactNames.ShimCacheEntriesCsv);
            if (File.Exists(entriesCsv)) return;
            string sys = tree != null ? tree.SystemHivePath : FindFirst(sourceRoot, "SYSTEM");
            if (sys == null) return;
            ShimCacheParseResult parsed = ShimCacheParser.ParseFromHiveFile(sys);
            // A still-mounted hive or a left-behind copy needs attention whether or not rows are written, and even
            // if writing the CSV fails below.
            if (parsed != null)
                for (int i = 0; i < Math.Min(3, parsed.OperationalNotes.Count); i++)
                {
                    string note = parsed.OperationalNotes[i];
                    Warn(warnings, note.Length <= 300 ? note : note.Substring(0, 297) + "...");
                }
            if (parsed == null || parsed.Entries.Count == 0)
            {
                string recovery = parsed != null && parsed.RecoveryFailed
                    ? parsed.ParserNotes.FirstOrDefault(n => n.StartsWith("reg load recovery failed", StringComparison.Ordinal)) : null;
                Warn(warnings, "SYSTEM hive present but no ShimCache entries parsed" +
                    (parsed != null && parsed.RegLoadFailed ? " (reg load fallback failed; elevation may be required)" : "") + NoteSuffix(parsed != null ? parsed.ParserNotes : null) +
                    (recovery == null || recovery == parsed.ParserNotes[0] ? "" : "; " + (recovery.Length <= 300 ? recovery : recovery.Substring(0, 297) + "...")));
            }
            else
            {
                ExecutionArtifactCsvWriter.WriteShimCacheEntriesCsv(parsed, entriesCsv);
                if (parsed.RecoveryFailed)
                    Warn(warnings, "ShimCache rows come from the offline SYSTEM reader after incomplete transaction-log replay (reg load recovery failed" +
                        (parsed.RegLoadFailed ? "; elevation may be required" : "") + "); recent entries may be missing.");
            }
        }

        // Find a file by exact name (case-insensitive) under root; null if absent. Files under a
        // Windows path are skipped: they belong to another host that lies next to this collector's output.
        private static string FindFirst(string root, string fileName)
        {
            try
            {
                foreach (string f in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
                    if (string.Equals(Path.GetFileName(f), fileName, StringComparison.OrdinalIgnoreCase) &&
                        !WindowsTreeIntake.IsWindowsArtifactPath(f.Substring(root.Length).TrimStart('\\', '/')))
                        return f;
            }
            catch { }
            return null;
        }

        private static string NoteSuffix(List<string> notes)
        {
            if (notes == null || notes.Count == 0) return ".";
            return ": " + notes[0];
        }

        private static void Warn(List<string> warnings, string msg)
        {
            if (warnings != null) warnings.Add("Raw-artifact derive: " + msg);
        }
    }
}
