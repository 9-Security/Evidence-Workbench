using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using IR_Collect.Utils;

namespace IR_Collect.Collectors
{
    public static class ExecutionArtifactCollector
    {
        public static void Collect(string outputDir)
        {
            Console.WriteLine("[*] Collecting Execution / Persistence Extension Artifacts...");
            string executionDir = Path.Combine(outputDir, ArtifactNames.ExecutionArtifactsFolder);
            Directory.CreateDirectory(executionDir);

            var failed = new List<string>();
            if (!CollectBamDam(outputDir)) failed.Add("BAM/DAM");
            if (!CollectBitsJobs(outputDir)) failed.Add("BITS Jobs");
            if (!CollectWmiPersistence(outputDir)) failed.Add("WMI Persistence");
            if (!CollectShimCache(outputDir)) failed.Add("ShimCache");
            if (!CollectShimCacheEntries(outputDir)) failed.Add("ShimCache Entries");
            if (!CollectAmcache(executionDir)) failed.Add("Amcache");
            if (!CollectAmcacheStructured(executionDir, outputDir)) failed.Add("Amcache Structured");
            if (!CollectSrum(executionDir)) failed.Add("SRUM");
            if (!CollectSrumStructured(executionDir, outputDir)) failed.Add("SRUM Structured");

            if (failed.Count > 0)
                throw new InvalidOperationException("Execution artifact collection incomplete: " + string.Join(", ", failed.ToArray()));
        }

        private static bool CollectBamDam(string outputDir)
        {
            string outFile = Path.Combine(outputDir, ArtifactNames.BamDamCsv);
            try
            {
                using (var sw = new StreamWriter(outFile, false, new UTF8Encoding(false)))
                {
                    sw.WriteLine("Source,User,RegistryPath,ValueName,Path,LastExecutionTime,DataLength,Details");
                    WriteBamDamBranch(sw, "BAM", @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings");
                    WriteBamDamBranch(sw, "DAM", @"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings");
                }
                Console.WriteLine("    + BAM/DAM collected.");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine("    ! Error collecting BAM/DAM: " + ex.Message);
                Logger.Warning("ExecutionArtifactCollector.BAMDAM: " + ex.Message);
                return false;
            }
        }

        private static void WriteBamDamBranch(StreamWriter sw, string sourceName, string registryPath)
        {
            using (RegistryKey root = Registry.LocalMachine.OpenSubKey(registryPath))
            {
                if (root == null)
                    return;

                foreach (string sid in root.GetSubKeyNames())
                {
                    using (RegistryKey userKey = root.OpenSubKey(sid))
                    {
                        if (userKey == null)
                            continue;

                        string user = ResolveUserFromSid(sid);
                        foreach (string valueName in userKey.GetValueNames())
                        {
                            try
                            {
                                object rawValue = userKey.GetValue(valueName);
                                byte[] data = rawValue as byte[];
                                DateTime lastExec = TryParseBamFileTime(data);
                                string details = data != null && data.Length > 0 ? ("BinaryLength=" + data.Length.ToString(CultureInfo.InvariantCulture)) : "No binary payload";
                                sw.WriteLine(string.Join(",", new string[]
                                {
                                    CsvUtils.EscapeField(sourceName),
                                    CsvUtils.EscapeField(user),
                                    CsvUtils.EscapeField(@"HKLM\" + registryPath + "\\" + sid),
                                    CsvUtils.EscapeField(valueName),
                                    CsvUtils.EscapeField(valueName),
                                    CsvUtils.EscapeField(lastExec.Year > 1980 ? lastExec.ToString("yyyy-MM-dd HH:mm:ss") : ""),
                                    CsvUtils.EscapeField(data != null ? data.Length.ToString(CultureInfo.InvariantCulture) : "0"),
                                    CsvUtils.EscapeField(details)
                                }));
                            }
                            catch (Exception ex)
                            {
                                Logger.Warning("ExecutionArtifactCollector.BAMDAM row: " + ex.Message);
                            }
                        }
                    }
                }
            }
        }

        private static bool CollectBitsJobs(string outputDir)
        {
            string outFile = Path.Combine(outputDir, ArtifactNames.BitsJobsCsv);
            try
            {
                string script =
                    "& { " +
                    "if (Get-Command Get-BitsTransfer -ErrorAction SilentlyContinue) { " +
                    "Get-BitsTransfer -AllUsers | Select-Object DisplayName,OwnerAccount,JobState,Priority,CreationTime,ModificationTime,TransferType," +
                    "@{Name='RemoteName';Expression={ if ($_.FileList) { ($_.FileList | ForEach-Object { $_.RemoteName }) -join '; ' } else { '' } }}," +
                    "@{Name='LocalName';Expression={ if ($_.FileList) { ($_.FileList | ForEach-Object { $_.LocalName }) -join '; ' } else { '' } }}," +
                    "Description | ConvertTo-Csv -NoTypeInformation } }";

                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = IR_Collect.Collector.CommandHelper.ResolveSystemTool("powershell");
                psi.Arguments = "-NoProfile -Command \"" + script.Replace("\"", "\\\"") + "\"";
                IR_Collect.Collector.CommandHelper.ApplyNoDefaultCurrentDirectoryInExePath(psi);
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.StandardOutputEncoding = Encoding.UTF8;
                psi.StandardErrorEncoding = Encoding.UTF8;

                string output;
                string error;
                using (Process p = Process.Start(psi))
                {
                    output = p.StandardOutput.ReadToEnd();
                    error = p.StandardError.ReadToEnd();
                    p.WaitForExit();
                    if (p.ExitCode != 0)
                        throw new InvalidOperationException(string.IsNullOrWhiteSpace(error) ? ("powershell exit code " + p.ExitCode) : error.Trim());
                }

                if (string.IsNullOrWhiteSpace(output))
                    output = "DisplayName,OwnerAccount,JobState,Priority,CreationTime,ModificationTime,TransferType,RemoteName,LocalName,Description\r\n";

                File.WriteAllText(outFile, CsvUtils.EncodeQuotedLineBreaks(output), new UTF8Encoding(false));
                Console.WriteLine("    + BITS jobs collected.");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine("    ! Error collecting BITS jobs: " + ex.Message);
                Logger.Warning("ExecutionArtifactCollector.BITS: " + ex.Message);
                return false;
            }
        }

        private static bool CollectWmiPersistence(string outputDir)
        {
            string outFile = Path.Combine(outputDir, ArtifactNames.WmiPersistenceCsv);
            try
            {
                using (var sw = new StreamWriter(outFile, false, new UTF8Encoding(false)))
                {
                    sw.WriteLine("Class,Name,Filter,Consumer,Query,Path,Details");
                    WriteWmiRows(sw, "__EventFilter", new string[] { "Name", "Query", "EventNamespace", "QueryLanguage" });
                    WriteWmiRows(sw, "CommandLineEventConsumer", new string[] { "Name", "ExecutablePath", "CommandLineTemplate", "WorkingDirectory" });
                    WriteWmiRows(sw, "ActiveScriptEventConsumer", new string[] { "Name", "ScriptingEngine", "ScriptText" });
                    WriteWmiRows(sw, "LogFileEventConsumer", new string[] { "Name", "Filename", "Text" });
                    WriteWmiRows(sw, "NTEventLogEventConsumer", new string[] { "Name", "Category", "EventType", "SourceName" });
                    WriteWmiBindingRows(sw);
                }
                Console.WriteLine("    + WMI persistence collected.");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine("    ! Error collecting WMI persistence: " + ex.Message);
                Logger.Warning("ExecutionArtifactCollector.WMI: " + ex.Message);
                return false;
            }
        }

        private static void WriteWmiRows(StreamWriter sw, string className, string[] propertyNames)
        {
            try
            {
                using (var searcher = new ManagementObjectSearcher(@"root\subscription", "SELECT * FROM " + className))
                using (ManagementObjectCollection rows = searcher.Get())
                {
                    foreach (ManagementBaseObject row in rows)
                    {
                        string name = SafeWmiValue(row, "Name");
                        string filter = "";
                        string consumer = "";
                        string query = SafeWmiValue(row, "Query");
                        string path = SafeWmiValue(row, "ExecutablePath", "Filename");
                        string details = BuildWmiDetails(row, propertyNames);

                        sw.WriteLine(string.Join(",", new string[]
                        {
                            CsvUtils.EscapeField(className),
                            CsvUtils.EscapeField(name),
                            CsvUtils.EscapeField(filter),
                            CsvUtils.EscapeField(consumer),
                            CsvUtils.EscapeField(query),
                            CsvUtils.EscapeField(path),
                            CsvUtils.EscapeField(details)
                        }));
                    }
                }
            }
            catch (ManagementException ex)
            {
                Logger.Warning("ExecutionArtifactCollector.WMI query " + className + ": " + ex.Message);
            }
        }

        private static void WriteWmiBindingRows(StreamWriter sw)
        {
            try
            {
                using (var searcher = new ManagementObjectSearcher(@"root\subscription", "SELECT * FROM __FilterToConsumerBinding"))
                using (ManagementObjectCollection rows = searcher.Get())
                {
                    foreach (ManagementBaseObject row in rows)
                    {
                        string filter = SafeWmiValue(row, "Filter");
                        string consumer = SafeWmiValue(row, "Consumer");
                        string details = BuildWmiDetails(row, new string[] { "CreatorSID", "DeliverSynchronously", "MaintainSecurityContext", "SlowDownProviders" });
                        sw.WriteLine(string.Join(",", new string[]
                        {
                            CsvUtils.EscapeField("__FilterToConsumerBinding"),
                            CsvUtils.EscapeField(""),
                            CsvUtils.EscapeField(filter),
                            CsvUtils.EscapeField(consumer),
                            CsvUtils.EscapeField(""),
                            CsvUtils.EscapeField(""),
                            CsvUtils.EscapeField(details)
                        }));
                    }
                }
            }
            catch (ManagementException ex)
            {
                Logger.Warning("ExecutionArtifactCollector.WMI bindings: " + ex.Message);
            }
        }

        private static bool CollectShimCache(string outputDir)
        {
            string outFile = Path.Combine(outputDir, ArtifactNames.ShimCacheCsv);
            try
            {
                using (var sw = new StreamWriter(outFile, false, new UTF8Encoding(false)))
                {
                    sw.WriteLine("RegistryPath,ValueName,ValueType,DataLength,Sha256Prefix,Details");
                    const string registryPath = @"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache";
                    using (RegistryKey key = Registry.LocalMachine.OpenSubKey(registryPath))
                    {
                        if (key != null)
                        {
                            foreach (string valueName in key.GetValueNames())
                            {
                                object value = key.GetValue(valueName);
                                RegistryValueKind kind = key.GetValueKind(valueName);
                                byte[] data = value as byte[];
                                string hashPrefix = data != null && data.Length > 0 ? ComputeSha256Prefix(data) : "";
                                sw.WriteLine(string.Join(",", new string[]
                                {
                                    CsvUtils.EscapeField(@"HKLM\" + registryPath),
                                    CsvUtils.EscapeField(valueName),
                                    CsvUtils.EscapeField(kind.ToString()),
                                    CsvUtils.EscapeField(data != null ? data.Length.ToString(CultureInfo.InvariantCulture) : "0"),
                                    CsvUtils.EscapeField(hashPrefix),
                                    CsvUtils.EscapeField("Raw shimcache registry value; parse offline against SYSTEM hive for entry-level reconstruction.")
                                }));
                            }
                        }
                    }
                }
                Console.WriteLine("    + ShimCache metadata collected.");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine("    ! Error collecting ShimCache metadata: " + ex.Message);
                Logger.Warning("ExecutionArtifactCollector.ShimCache: " + ex.Message);
                return false;
            }
        }

        private static bool CollectShimCacheEntries(string outputDir)
        {
            string outFile = Path.Combine(outputDir, ArtifactNames.ShimCacheEntriesCsv);
            try
            {
                ShimCacheParseResult parsed = ShimCacheParser.ParseFromLiveRegistry();
                ExecutionArtifactCsvWriter.WriteShimCacheEntriesCsv(parsed, outFile);
                Console.WriteLine("    + ShimCache entry-level CSV exported.");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine("    ! Error exporting ShimCache entries: " + ex.Message);
                Logger.Warning("ExecutionArtifactCollector.ShimCacheEntries: " + ex.Message);
                return false;
            }
        }

        private static bool CollectAmcache(string executionDir)
        {
            string src = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "AppCompat", "Programs", "Amcache.hve");
            string dest = Path.Combine(executionDir, Path.GetFileName(ArtifactNames.AmcacheHive));
            try
            {
                CopyAmcacheSet(src, dest, CopyAmcacheFile);
                Console.WriteLine("    + Amcache hive and available transaction logs copied.");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine("    ! Error collecting Amcache hive: " + ex.Message);
                Logger.Warning("ExecutionArtifactCollector.Amcache: " + ex.Message);
                return false;
            }
        }
        internal static void CopyAmcacheSet(string source, string destination, Action<string, string, bool> copy)
        {
            var failures = new List<string>();
            foreach (string suffix in new[] { "", ".LOG1", ".LOG2" })
            {
                try
                {
                    copy(source + suffix, destination + suffix, suffix.Length != 0);
                }
                catch (Exception ex)
                {
                    failures.Add(Path.GetFileName(source + suffix) + ": " + ex.Message);
                }
            }
            if (failures.Count != 0) throw new IOException(string.Join("; ", failures.ToArray()));
        }

        internal static void CopyAmcacheWithCleanup(string destination, Action copy)
        {
            try { copy(); }
            catch
            {
                try { File.Delete(destination); }
                catch (Exception cleanup) { Logger.Warning("Amcache partial copy cleanup failed: " + cleanup.Message); }
                throw;
            }
        }

        private static void CopyAmcacheFile(string source, string destination, bool optional = false)
        {
            CopyAmcacheWithCleanup(destination, delegate
            {
                string method = "normal file copy";
                try
                {
                    string status;
                    using (var handle = SystemCollector.OpenModuleFile(source, out status, true, true))
                    {
                        if (handle == null)
                        {
                            if (optional && status == "Missing")
                            {
                                Console.WriteLine("    + " + Path.GetFileName(source) + " not present");
                                return;
                            }
                            throw new IOException("Amcache source refused: " + status);
                        }
                        using (var input = new FileStream(handle, FileAccess.Read))
                        {
                            if (input.Length > 1073741824L) throw new IOException("Amcache size cap exceeded");
                            using (var output = new FileStream(destination, FileMode.Create, FileAccess.Write))
                            {
                                byte[] buffer = new byte[65536];
                                long total = 0;
                                int count;
                                while ((count = input.Read(buffer, 0, buffer.Length)) != 0)
                                {
                                    total += count;
                                    if (total > 1073741824L) throw new IOException("Amcache size cap exceeded");
                                    output.Write(buffer, 0, count);
                                }
                            }
                        }
                    }
                }
                catch (IOException ex)
                {
                    int code = System.Runtime.InteropServices.Marshal.GetHRForException(ex);
                    if ((code != unchecked((int)0x80070020) && code != unchecked((int)0x80070021)) ||
                    !new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator)) throw;
                    // A normal read can hit a lock violation after a partial write; raw copy recreates the file.
                    IR_Collect.MFT.RawNtfsFileReader.Copy(source, destination);
                    method = "raw NTFS read";
                }
                string message = Path.GetFileName(source) + " copied through " + method;
                Console.WriteLine("    + " + message);
                Logger.Info(message);
            });
        }

        private static bool CollectAmcacheStructured(string executionDir, string outputDir)
        {
            string hivePath = Path.Combine(executionDir, Path.GetFileName(ArtifactNames.AmcacheHive));
            if (!File.Exists(hivePath))
            {
                Console.WriteLine("    ! Amcache structured CSV skipped: collected hive is missing.");
                Logger.Warning("Amcache structured CSV skipped: collected hive is missing.");
                return true; // CollectAmcache already records the acquisition failure.
            }
            string programsCsv = Path.Combine(outputDir, ArtifactNames.AmcacheProgramsCsv);
            string filesCsv = Path.Combine(outputDir, ArtifactNames.AmcacheFilesCsv);
            try
            {
                AmcacheParseResult parsed = AmcacheParser.ParseHive(hivePath);
                bool incomplete = ReportAmcacheNotes(parsed, Console.WriteLine, message => Logger.Warning(message));
                ExecutionArtifactCsvWriter.WriteAmcacheCsvs(parsed, programsCsv, filesCsv);
                if (incomplete) return false;
                Console.WriteLine("    + Amcache structured CSV exported.");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine("    ! Error exporting Amcache structured CSV: " + ex.Message);
                Logger.Warning("ExecutionArtifactCollector.AmcacheStructured: " + ex.Message);
                return false;
            }
        }

        internal static bool ReportAmcacheNotes(AmcacheParseResult parsed, Action<string> print, Action<string> log)
        {
            foreach (string note in parsed.OperationalNotes.Concat(parsed.ParserNotes))
            {
                print("    ! Amcache structured CSV: " + note);
                log("Amcache structured CSV: " + note);
            }
            return parsed.Failed || parsed.OperationalNotes.Count != 0;
        }

        private static bool CollectSrum(string executionDir)
        {
            string srcDb = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "sru", "SRUDB.dat");
            string destDb = Path.Combine(executionDir, Path.GetFileName(ArtifactNames.SrumDb));
            try
            {
                if (!File.Exists(srcDb))
                    throw new FileNotFoundException("SRUDB.dat not found.", srcDb);

                if (!TryCopyLockedFileWithEsentutl(srcDb, destDb))
                    CopySrumDatabaseNoFollow(srcDb, destDb);

                string srcDir = Path.GetDirectoryName(srcDb) ?? "";
                string logName = Path.GetFileName(ArtifactNames.SrumLog);
                string jrsName = Path.GetFileName(ArtifactNames.SrumJrs);
                CopyIfExists(Path.Combine(srcDir, logName), Path.Combine(executionDir, logName));
                CopyIfExists(Path.Combine(srcDir, jrsName), Path.Combine(executionDir, jrsName));
                Console.WriteLine("    + SRUM database copied.");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine("    ! Error collecting SRUM database: " + ex.Message);
                Logger.Warning("ExecutionArtifactCollector.SRUM: " + ex.Message);
                return false;
            }
        }

        private static bool CollectSrumStructured(string executionDir, string outputDir)
        {
            string dbPath = Path.Combine(executionDir, Path.GetFileName(ArtifactNames.SrumDb));
            string networkCsv = Path.Combine(outputDir, ArtifactNames.SrumNetworkUsageCsv);
            string appCsv = Path.Combine(outputDir, ArtifactNames.SrumAppUsageCsv);
            try
            {
                SrumExportResult export = SrumExporter.Export(dbPath);
                ExecutionArtifactCsvWriter.WriteSrumCsvs(export, networkCsv, appCsv);
                Console.WriteLine("    + SRUM structured CSV exported.");
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine("    ! Error exporting SRUM structured CSV: " + ex.Message);
                Logger.Warning("ExecutionArtifactCollector.SrumStructured: " + ex.Message);
                return false;
            }
        }

        private static bool TryCopyLockedFileWithEsentutl(string srcPath, string destPath)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = IR_Collect.Collector.CommandHelper.ResolveSystemTool("esentutl");
                psi.Arguments = "/y \"" + srcPath + "\" /d \"" + destPath + "\" /o";
                IR_Collect.Collector.CommandHelper.ApplyNoDefaultCurrentDirectoryInExePath(psi);
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                using (Process p = Process.Start(psi))
                {
                    string stdErr = p.StandardError.ReadToEnd();
                    p.StandardOutput.ReadToEnd();
                    p.WaitForExit();
                    if (p.ExitCode == 0 && File.Exists(destPath))
                        return true;
                    if (!string.IsNullOrWhiteSpace(stdErr))
                        Logger.Warning("ExecutionArtifactCollector.esentutl: " + stdErr.Trim());
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("ExecutionArtifactCollector.esentutl copy: " + ex.Message);
            }
            return false;
        }

        // Fallback when esentutl fails: a no-follow copy to the exact name the SRUM export reads.
        private static void CopySrumDatabaseNoFollow(string srcDb, string destDb)
        {
            // esentutl may leave a partial file behind; it is ours, in the private output folder.
            if (File.Exists(destDb)) File.Delete(destDb);
            string written, error;
            SourceCopyOutcome outcome = NoFollowSourceCopy.Copy(srcDb, destDb, NoFollowSourceCopy.SrumMaxBytes,
                NoFollowSourceCopy.NoStepBudget, true, out written, out error);
            if (outcome != SourceCopyOutcome.Copied)
                throw new IOException("SRUDB.dat copy failed (" + outcome + "): " + error);
            if (!string.Equals(written, Path.GetFullPath(destDb), StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(written);
                throw new IOException("SRUDB.dat copy target was taken.");
            }
        }

        private static void CopyIfExists(string srcPath, string destPath)
        {
            try
            {
                if (!File.Exists(srcPath))
                    return;
                string written, error;
                SourceCopyOutcome outcome = NoFollowSourceCopy.Copy(srcPath, destPath, NoFollowSourceCopy.SrumMaxBytes,
                    NoFollowSourceCopy.NoStepBudget, true, out written, out error);
                if (outcome != SourceCopyOutcome.Copied && outcome != SourceCopyOutcome.Missing)
                    Logger.Warning("ExecutionArtifactCollector.CopyIfExists: " + outcome + ": " + error);
            }
            catch (Exception ex)
            {
                Logger.Warning("ExecutionArtifactCollector.CopyIfExists: " + ex.Message);
            }
        }

        private static DateTime TryParseBamFileTime(byte[] data)
        {
            if (data == null || data.Length < 8)
                return DateTime.MinValue;

            foreach (int offset in new int[] { 0, 8 })
            {
                if (data.Length < offset + 8)
                    continue;
                try
                {
                    long fileTime = BitConverter.ToInt64(data, offset);
                    if (fileTime <= 0)
                        continue;
                    DateTime dt = DateTime.FromFileTimeUtc(fileTime).ToLocalTime();
                    if (dt.Year >= 2000 && dt.Year <= 2100)
                        return dt;
                }
                catch { }
            }

            return DateTime.MinValue;
        }

        private static string ResolveUserFromSid(string sid)
        {
            try
            {
                using (RegistryKey prof = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid))
                {
                    if (prof == null)
                        return sid;
                    string path = prof.GetValue("ProfileImagePath") as string;
                    return string.IsNullOrWhiteSpace(path) ? sid : Path.GetFileName(path);
                }
            }
            catch
            {
                return sid;
            }
        }

        private static string SafeWmiValue(ManagementBaseObject row, params string[] propertyNames)
        {
            if (row == null || propertyNames == null)
                return "";

            foreach (string propertyName in propertyNames)
            {
                try
                {
                    object value = row[propertyName];
                    if (value == null)
                        continue;
                    string text = value.ToString();
                    if (!string.IsNullOrWhiteSpace(text))
                        return EventLogDataHelper.SanitizeSingleLine(text);
                }
                catch { }
            }
            return "";
        }

        private static string BuildWmiDetails(ManagementBaseObject row, string[] propertyNames)
        {
            var parts = new List<string>();
            if (propertyNames != null)
            {
                foreach (string propertyName in propertyNames)
                {
                    string value = SafeWmiValue(row, propertyName);
                    if (string.IsNullOrWhiteSpace(value))
                        continue;
                    if (value.Length > 400)
                        value = value.Substring(0, 397) + "...";
                    parts.Add(propertyName + "=" + value);
                }
            }
            return string.Join("; ", parts.ToArray());
        }

        private static string ComputeSha256Prefix(byte[] data)
        {
            if (data == null || data.Length == 0)
                return "";
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(data);
                return BitConverter.ToString(hash).Replace("-", "").Substring(0, 16);
            }
        }
    }
}
