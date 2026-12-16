using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using IR_Collect;
using IR_Collect.Utils;

namespace IR_Collect.Collectors
{
    // Checks hash of critical system files
    public static class IntegrityCollector
    {
        internal static bool IntegrityCoverageGap;
        private static readonly string[] CriticalFiles = new string[] 
        {
            "cmd.exe",
            "powershell.exe",
            "svchost.exe",
            "explorer.exe",
            "lsass.exe",
            "csrss.exe",
            "winlogon.exe",
            "services.exe",
            "smss.exe",
            "taskmgr.exe",
            "regedit.exe",
            "notepad.exe",
            "user32.dll",
            "kernel32.dll",
            "ntdll.dll"
        };

        public static void Collect(string outputDir)
        {
            Console.WriteLine("[*] Collecting File Integrity (System32)...");
            string outFile = Path.Combine(outputDir, ArtifactNames.FileIntegrityCsv);
            string sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
            bool hadHashErrors = false;
            IntegrityCoverageGap = false;

            try
            {
                using (StreamWriter sw = new StreamWriter(outFile, false, new System.Text.UTF8Encoding(false)))
                {
                    sw.WriteLine("FileName,Path,SHA256,SignatureStatus,Signer,Status");

                    // 1. Critical Binaries
                    foreach (var file in CriticalFiles)
                    {
                        string path = Path.Combine(sys32, file);
                        if (file == "powershell.exe")
                            path = Path.Combine(sys32, @"WindowsPowerShell\v1.0\powershell.exe");
                        if (!WriteFileHash(sw, file, path)) hadHashErrors = true;
                    }

                    // 2. Hosts File
                    string hostsPath = Path.Combine(sys32, @"drivers\etc\hosts");
                    if (!WriteFileHash(sw, "hosts", hostsPath)) hadHashErrors = true;

                    // 3. Startup Folders
                    if (!ScanDirectory(sw, Environment.GetFolderPath(Environment.SpecialFolder.Startup, Environment.SpecialFolderOption.DoNotVerify))) hadHashErrors = true;
                    if (!ScanDirectory(sw, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup, Environment.SpecialFolderOption.DoNotVerify))) hadHashErrors = true;
                }
                Console.WriteLine("    + Integrity hashes collected (Binaries + Hosts + Startup).");
                IntegrityCoverageGap = hadHashErrors;
                if (hadHashErrors)
                    Logger.Warning("One or more integrity files were unreadable, missing or redirected; collection continued.");
            }
            catch (Exception ex)
            {
                Console.WriteLine("    ! Error collecting integrity: " + ex.Message);
                Logger.Warning("IntegrityCollector: " + ex.Message);
                throw;
            }
        }

        internal static bool ScanDirectory(StreamWriter sw, string dir)
        {
            if (string.IsNullOrEmpty(dir)) return true;
            string folderStatus;
            if (!SystemCollector.ValidateLocalFolder(dir, out folderStatus)) { if (folderStatus == "Missing") return true; WriteIntegrityRow(sw, "Startup", dir, "", folderStatus, "", folderStatus); return false; }
            if (!Directory.Exists(dir)) return true;
            bool ok = true;
            try
            {
               foreach(var file in Directory.GetFiles(dir))
               {
                   if (!WriteFileHash(sw, Path.GetFileName(file), file)) ok = false;
               }
            }
            catch (Exception ex) { Logger.Warning("IntegrityCollector: " + ex.Message); ok = false; }
            return ok;
        }

        internal static bool WriteFileHash(StreamWriter sw, string name, string path)
        {
            SystemCollector.ProcessBinaryMetadata metadata;
            try { metadata = SystemCollector.ModulePathReadStatus(path) != null
                ? new SystemCollector.ProcessBinaryMetadata { Hash = "", Signer = "", SignatureStatus = SystemCollector.ModulePathReadStatus(path) }
                : SystemCollector.ReadProcessBinaryMetadata(path); }
            catch { metadata = new SystemCollector.ProcessBinaryMetadata { Hash = "", Signer = "", SignatureStatus = "Unreadable" }; }
            string status = string.IsNullOrEmpty(metadata.Hash) ? metadata.SignatureStatus : "Present";
            WriteIntegrityRow(sw, name, path, metadata.Hash, metadata.SignatureStatus, metadata.Signer, status);
            if (status == "Redirected-NotRead" || status == "Missing") Logger.Warning("IntegrityCollector: " + status + ": " + path);
            return !string.IsNullOrEmpty(metadata.Hash) && IntegrityStatusComplete(status);
        }

        internal static bool IntegrityStatusComplete(string status)
        {
            return status == "Present";
        }

        internal static void WriteIntegrityRow(TextWriter sw, params string[] fields)
        {
            for (int i = 0; i < fields.Length; i++) fields[i] = CsvUtils.EscapeField(fields[i]);
            sw.WriteLine(string.Join(",", fields));
        }
    }
}
