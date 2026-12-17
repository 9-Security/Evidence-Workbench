#if INCLUDE_TESTS
using System;
using System.IO;
using System.Linq;
using System.IO.Compression;
using System.Collections.Generic;
using System.Diagnostics;
using IR_Collect.Analysis;
namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TempCleanup_boundaries()
        {
            string root = CreateTempDir("Case_");
            string other = CreateTempDir("Other_");
            string nested = Path.Combine(other, "Case_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(nested);
                string file = Path.Combine(root, "nested", "readonly.txt");
                Directory.CreateDirectory(Path.GetDirectoryName(file));
                File.WriteAllText(file, "synthetic");
                File.SetAttributes(file, FileAttributes.ReadOnly);
                File.SetAttributes(Path.GetDirectoryName(file), FileAttributes.ReadOnly);
                CaseManager.DeleteOwnedTempDirectory(root);
                CaseManager.DeleteOwnedTempDirectory(other);
                CaseManager.DeleteOwnedTempDirectory(nested);
                return !Directory.Exists(root) && Directory.Exists(other) && Directory.Exists(nested);
            }
            finally { if (Directory.Exists(root)) CaseManager.DeleteOwnedTempDirectory(root); Directory.Delete(other, true); }
        }

        private static bool TempCleanup_junction()
        {
            string root = CreateTempDir("Case_");
            string target = CreateTempDir("Other_");
            string file = Path.Combine(target, "keep.txt");
            string junction = Path.Combine(root, "link");
            try
            {
                File.WriteAllText(file, "synthetic");
                var start = new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + Path.Combine(root, "link") + "\" \"" + target + "\"");
                start.UseShellExecute = false;
                start.CreateNoWindow = true;
                start.RedirectStandardOutput = true;
                start.RedirectStandardError = true;
                using (var process = Process.Start(start))
                {
                    string reason = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
                    process.WaitForExit();
                    if (process.ExitCode != 0) { Console.WriteLine("SKIP junction: " + reason); return true; }
                }
                bool removed = CaseManager.RemoveCase(new CaseData { CachePath = root });
                return !removed && Directory.Exists(root) && Directory.Exists(target) && File.Exists(file);
            }
            finally
            {
                if (Directory.Exists(junction)) Directory.Delete(junction, false);
                CaseManager.DeleteOwnedTempDirectory(root);
                Directory.Delete(target, true);
            }
        }

        private static bool TempCleanup_locked_workspace()
        {
            string workspace = CreateTempDir("Analysis_");
            string extraction = CreateTempDir("Case_");
            try
            {
                string file = Path.Combine(workspace, "locked.txt");
                using (var held = new FileStream(file, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
                {
                    bool removed = CaseManager.RemoveCase(new CaseData
                        { AnalysisPath = workspace, CachePath = extraction });
                    return !removed && Directory.Exists(workspace) && !Directory.Exists(extraction);
                }
            }
            finally
            {
                CaseManager.DeleteOwnedTempDirectory(workspace);
                CaseManager.DeleteOwnedTempDirectory(extraction);
            }
        }

        private static HashSet<string> TempCleanup_snapshot()
        {
            return new HashSet<string>(Directory.GetDirectories(Path.GetTempPath())
                .Where(p => Path.GetFileName(p).StartsWith("Case_") || Path.GetFileName(p).StartsWith("Analysis_")),
                StringComparer.OrdinalIgnoreCase);
        }

        private static bool TempCleanup_analysis()
        {
            string privateTemp = CreateTempDir("SyntheticCleanup_");
            string savedTemp = Environment.GetEnvironmentVariable("TEMP");
            string savedTmp = Environment.GetEnvironmentVariable("TMP");
            string saved = Environment.GetEnvironmentVariable("EVIDW_KEEP_WORKSPACE");
            try
            {
                Environment.SetEnvironmentVariable("TEMP", privateTemp);
                Environment.SetEnvironmentVariable("TMP", privateTemp);
                string source = Path.Combine(privateTemp, "source");
                Directory.CreateDirectory(source);
                File.WriteAllText(Path.Combine(source, "evidence.txt"), "synthetic evidence");
                Environment.SetEnvironmentVariable("EVIDW_KEEP_WORKSPACE", null);
                if (!TempCleanup_run(source, Path.Combine(source, "out.json"), false, false)) return false;
                string archive = Path.Combine(privateTemp, "evidence.zip");
                using (var zip = ZipFile.Open(archive, ZipArchiveMode.Create))
                using (var writer = new StreamWriter(zip.CreateEntry("evidence.txt").Open()))
                    writer.Write("synthetic evidence");
                if (!TempCleanup_run(archive, Path.Combine(privateTemp, "zip-out.json"), false, false)) return false;
                if (!TempCleanup_run(source, null, true, false)) return false;
                string blocker = Path.Combine(source, "blocker");
                File.WriteAllText(blocker, "file");
                if (!TempCleanup_run(source, Path.Combine(blocker, "out.json"), false, true)) return false;
                Environment.SetEnvironmentVariable("EVIDW_KEEP_WORKSPACE", "1");
                return TempCleanup_run(source, Path.Combine(source, "kept.json"), true, false);
            }
            finally
            {
                Environment.SetEnvironmentVariable("EVIDW_KEEP_WORKSPACE", saved);
                Environment.SetEnvironmentVariable("TEMP", savedTemp);
                Environment.SetEnvironmentVariable("TMP", savedTmp);
                Directory.Delete(privateTemp, true);
            }
        }

        private static bool TempCleanup_run(string source, string output, bool keep, bool fail)
        {
            var before = TempCleanup_snapshot();
            var log = new StringWriter();
            int code = AnalysisCli.Run(source, output, log);
            var added = TempCleanup_snapshot().Except(before).ToList();
            try
            {
                if ((code != 0) != fail) return false;
                if (!keep) return added.Count == 0 && (fail || File.Exists(output));
                return added.Count > 0 && added.All(p => log.ToString().Contains(p)) &&
                    (output != null ? File.Exists(output) :
                    added.Any(p => File.Exists(Path.Combine(p, "ir_analysis.json"))));
            }
            finally { foreach (string dir in added) CaseManager.DeleteOwnedTempDirectory(dir); }
        }
    }
}
#endif
