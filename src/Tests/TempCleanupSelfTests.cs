#if INCLUDE_TESTS
using System;
using Tree = IR_Collect.Utils.HandleTreeDelete;
using System.Security.AccessControl;
using System.Security.Principal;
using System.IO;
using System.Runtime.InteropServices;
using IR_Collect.Utils;
using System.Linq;
using System.IO.Compression;
using System.Collections.Generic;
using System.Diagnostics;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        [DllImport("kernel32.dll", EntryPoint = "CreateDirectoryW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool MakeLongDirectory(string path, IntPtr security);
        [DllImport("kernel32.dll", EntryPoint = "CopyFileW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool CopyLongFile(string source, string destination, bool exclusive);
        [DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool MakeCleanupLink(string link, string target, IntPtr security);

        private static void CleanupFixtureFailure(string path, string reason)
        {
            string message = HandleTreeDelete.SafeText(reason);
            if (new DriveInfo(Path.GetPathRoot(path)).DriveFormat == "NTFS")
                throw new InvalidOperationException(message);
            Console.WriteLine("SKIP " + message);
        }

        private static bool TempCleanup_read_denied_file()
        {
            string root = CreateTempDir("Case_");
            string file = Path.Combine(root, "denied.txt");
            FileSecurity original = null;
            try
            {
                File.WriteAllText(file, "fixture");
                original = File.GetAccessControl(file, AccessControlSections.Access);
                var acl = File.GetAccessControl(file, AccessControlSections.Access);
                using (var user = WindowsIdentity.GetCurrent())
                    acl.AddAccessRule(new FileSystemAccessRule(user.User, FileSystemRights.ReadData, AccessControlType.Deny));
                File.SetAccessControl(file, acl);
                try { File.ReadAllText(file); return false; }
                catch (UnauthorizedAccessException) { }
                CaseManager.DeleteOwnedTempDirectory(root);
                return !Directory.Exists(root);
            }
            finally
            {
                if (original != null && File.Exists(file))
                {
                    original.SetSecurityDescriptorBinaryForm(original.GetSecurityDescriptorBinaryForm(), AccessControlSections.Access);
                    File.SetAccessControl(file, original);
                }
                if (Directory.Exists(root)) Directory.Delete(root, true);
            }
        }

        private static bool TempCleanup_missing()
        {
            string path = Path.Combine(Path.GetTempPath(), "Case_" + Guid.NewGuid().ToString("N"));
            CaseManager.DeleteOwnedTempDirectory(path);
            return !Directory.Exists(path);
        }

        private static bool TempCleanup_root_mismatch()
        {
            string root = CreateTempDir("Case_");
            string keep = Path.Combine(root, "keep.txt");
            try
            {
                File.WriteAllText(keep, "safe");
                Tree.FinalPathForTest = path => path + "_other";
                CaseManager.DeleteOwnedTempDirectory(root);
                return false;
            }
            catch (UnsafeTreeEntryException ex)
            {
                return ex.Message.Contains("unexpected root location") && File.ReadAllText(keep) == "safe";
            }
            finally
            {
                Tree.FinalPathForTest = null;
                if (Directory.Exists(root)) Directory.Delete(root, true);
            }
        }

        private static bool TempCleanup_guid_final_path()
        {
            string root = CreateTempDir("Case_");
            try
            {
                File.WriteAllText(Path.Combine(root, "test.txt"), "fixture");
                Tree.FailDosFinalPathForTest = true;
                bool guid = false;
                Tree.FinalPathForTest = path =>
                {
                    guid = path.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase);
                    return path;
                };
                CaseManager.DeleteOwnedTempDirectory(root);
                return guid && !Directory.Exists(root) && TempCleanup_root_mismatch();
            }
            finally
            {
                Tree.FinalPathForTest = null;
                Tree.FailDosFinalPathForTest = false;
                if (Directory.Exists(root)) Directory.Delete(root, true);
            }
        }

        private static bool TempCleanup_inaccessible_root()
        {
            string root = CreateTempDir("Case_");
            string keep = Path.Combine(root, "keep.txt");
            try
            {
                File.WriteAllText(keep, "safe");
                var acl = Directory.GetAccessControl(root, AccessControlSections.Access);
                byte[] original = acl.GetSecurityDescriptorBinaryForm();
                using (var user = WindowsIdentity.GetCurrent())
                    acl.AddAccessRule(new FileSystemAccessRule(user.User, FileSystemRights.ListDirectory |
                        FileSystemRights.Delete | FileSystemRights.ReadAttributes, AccessControlType.Deny));
                Directory.SetAccessControl(root, acl);
                bool removed;
                try
                {
                    if (Tree.RootOpenErrorForTest(root) != 5) return false;
                    removed = CaseManager.RemoveCase(new CaseData { CachePath = root });
                }
                finally
                {
                    acl.SetSecurityDescriptorBinaryForm(original, AccessControlSections.Access);
                    Directory.SetAccessControl(root, acl);
                }
                return !removed && Directory.Exists(root) && File.ReadAllText(keep) == "safe";
            }
            finally
            {
                if (Directory.Exists(root)) Directory.Delete(root, true);
            }
        }

        private static bool TempCleanup_race_swap_plain()
        {
            if (new DriveInfo(Path.GetPathRoot(Path.GetTempPath())).DriveFormat != "NTFS")
            {
                Console.WriteLine("SKIP plain swap needs NTFS file IDs");
                return true;
            }
            return CheckPlainSwap(true) && CheckPlainSwap(false);
        }

        private static bool CheckPlainSwap(bool directory)
        {
            string root = CreateTempDir("Case_");
            string sub = Path.Combine(root, directory ? "sub" : "keep.txt");
            string keep = directory ? Path.Combine(sub, "keep.txt") : sub;
            try
            {
                if (directory) Directory.CreateDirectory(sub);
                else File.WriteAllText(sub, "old");
                Tree.BeforeOpenChildForTest = delegate(string path)
                {
                    if (path != sub) return;
                    if (directory)
                    {
                        Directory.Move(sub, sub + ".old");
                        Directory.CreateDirectory(sub);
                    }
                    else File.Move(sub, sub + ".old");
                    File.WriteAllText(keep, "replacement");
                };
                CaseManager.DeleteOwnedTempDirectory(root);
                return false;
            }
            catch (UnsafeTreeEntryException ex)
            {
                return ex.Message.Contains("entry identity changed") && File.ReadAllText(keep) == "replacement";
            }
            finally
            {
                Tree.BeforeOpenChildForTest = null;
                if (Directory.Exists(root)) Directory.Delete(root, true);
            }
        }

        private const int RecordSize = (Tree.NameOffset + 16 + 7) & ~7;

        private static byte[] CleanupRecords(params string[] names)
        {
            byte[] data = new byte[RecordSize * names.Length];
            for (int i = 0; i < names.Length; i++)
            {
                int start = i * RecordSize;
                if (i + 1 < names.Length)
                    BitConverter.GetBytes(RecordSize).CopyTo(data, start + Tree.NextOffset);
                byte[] bytes = System.Text.Encoding.Unicode.GetBytes(names[i]);
                BitConverter.GetBytes(bytes.Length).CopyTo(data, start + Tree.LengthOffset);
                BitConverter.GetBytes(0xFEDCBA9876543210UL).CopyTo(data, start + Tree.IdOffset);
                bytes.CopyTo(data, start + Tree.NameOffset);
            }
            return data;
        }

        private static bool RejectCleanupRecord(byte[] data, string expected)
        {
            try { Tree.ParseNames(data, "fixture", new List<Tree.Entry>()); }
            catch (UnsafeTreeEntryException ex) { return ex.Message.Contains(expected); }
            return false;
        }

        private static bool TempCleanup_dir_record_parser()
        {
            var entries = new List<Tree.Entry>();
            Tree.ParseNames(CleanupRecords("test"), "fixture", entries);
            if (entries.Count != 1 || entries[0].Name != "test" || entries[0].FileId != 0xFEDCBA9876543210UL)
                return false;
            entries.Clear();
            Tree.ParseNames(CleanupRecords(".", "a", "..", "\u6e2c\u8a66"), "fixture", entries);
            if (entries.Count != 2 || entries[0].Name != "a" || entries[1].Name != "\u6e2c\u8a66") return false;
            foreach (int next in new[] { RecordSize - 1, Tree.NameOffset - 8, RecordSize * 3 })
            {
                byte[] data = CleanupRecords("a", "b");
                if (next < RecordSize) CleanupRecords("b").CopyTo(data, next);
                BitConverter.GetBytes(next).CopyTo(data, Tree.NextOffset);
                if (!RejectCleanupRecord(data, "invalid directory offset")) return false;
            }
            foreach (int length in new[] { 3, RecordSize - Tree.NameOffset + 2 })
            {
                byte[] data = CleanupRecords("a", "b");
                BitConverter.GetBytes(length).CopyTo(data, Tree.LengthOffset);
                if (!RejectCleanupRecord(data, "invalid directory name length")) return false;
            }
            return RejectCleanupRecord(new byte[Tree.NameOffset - 1], "truncated directory record") &&
                RejectCleanupRecord(CleanupRecords(@"a\b"), "invalid child name");
        }

        private static bool TempCleanup_dir_info_layout()
        {
            Type t = typeof(HandleTreeDelete.DirectoryRecord);
            string[] fields = { "NextEntryOffset", "FileAttributes", "FileNameLength", "EaSize",
                "ShortNameLength", "ShortName", "FileId", "FileName" };
            int[] offsets = { Tree.NextOffset, Tree.AttributesOffset, Tree.LengthOffset, Tree.EaOffset,
                Tree.ShortLengthOffset, Tree.ShortNameOffset, Tree.IdOffset, Tree.NameOffset };
            for (int i = 0; i < fields.Length; i++)
                if (Marshal.OffsetOf(t, fields[i]).ToInt32() != offsets[i]) return false;
            return true;
        }

        private static bool TempCleanup_root_final_path()
        {
            string alias = CreateTempDir("Alias_");
            string target = CreateTempDir("Other_");
            try
            {
                Directory.Delete(alias, false);
                if (!MakeCleanupJunction(alias, target)) return true;
                string leaf = "Case_" + Guid.NewGuid().ToString("N");
                string root = Path.Combine(target, leaf);
                Directory.CreateDirectory(root);
                File.WriteAllText(Path.Combine(root, "seed.txt"), "synthetic");
                HandleTreeDelete.DeleteTree(Path.Combine(alias, leaf));
                return Directory.Exists(alias) && Directory.Exists(target) && !Directory.Exists(root);
            }
            finally
            {
                if (Directory.Exists(alias)) Directory.Delete(alias, false);
                Directory.Delete(target, true);
            }
        }

        private static bool TempCleanup_legacy_disposition()
        {
            try
            {
                HandleTreeDelete.ForceLegacyDispositionForTest = true;
                return TempCleanup_boundaries() && TempCleanup_hardlink_readonly();
            }
            finally { HandleTreeDelete.ForceLegacyDispositionForTest = false; }
        }

        private static bool TempCleanup_long_paths()
        {
            string root = CreateTempDir("Case_");
            try
            {
                string source = Path.Combine(root, "seed.txt");
                File.WriteAllText(source, "synthetic");
                string path = @"\\?\" + root;
                while (path.Length < 410)
                {
                    path += "\\" + new string('a', 80);
                    if (!MakeLongDirectory(path, IntPtr.Zero)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                }
                if (!CopyLongFile(source, path + @"\deep.txt", true)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                CaseManager.DeleteOwnedTempDirectory(root);
                return !Directory.Exists(root);
            }
            finally { CaseManager.DeleteOwnedTempDirectory(root); }
        }

        private static bool TempCleanup_hardlink_readonly()
        {
            string root = CreateTempDir("Case_");
            string outside = CreateTempDir("Other_");
            string file = Path.Combine(outside, "keep.txt");
            string link = Path.Combine(root, "link.txt");
            try
            {
                File.WriteAllText(file, "synthetic");
                File.SetAttributes(file, FileAttributes.ReadOnly);
                if (!MakeCleanupLink(link, file, IntPtr.Zero))
                {
                    CleanupFixtureFailure(root, "hard link Win32 " + Marshal.GetLastWin32Error());
                    return true;
                }
                try
                {
                    CaseManager.DeleteOwnedTempDirectory(root);
                    if (HandleTreeDelete.ForceLegacyDispositionForTest || Directory.Exists(root)) return false;
                }
                catch (IOException ex)
                {
                    if (!ex.Message.Contains("refusing to change read-only hard link") || !File.Exists(link))
                        return false;
                }
                return File.Exists(file) && File.ReadAllText(file) == "synthetic" &&
                    (File.GetAttributes(file) & FileAttributes.ReadOnly) != 0;
            }
            finally
            {
                if (File.Exists(file)) File.SetAttributes(file, FileAttributes.Normal);
                CaseManager.DeleteOwnedTempDirectory(root);
                Directory.Delete(outside, true);
            }
        }

        private static bool MakeCleanupJunction(string link, string target)
        {
            var start = new ProcessStartInfo("cmd.exe", "/d /c mklink /J \"" + link + "\" \"" + target + "\"")
                { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            using (var process = Process.Start(start))
            {
                string output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
                process.WaitForExit();
                if (process.ExitCode == 0) return true;
                CleanupFixtureFailure(link, "mklink " + process.ExitCode + ": " + output);
                return false;
            }
        }

        private static bool TempCleanup_root_junction()
        {
            string root = CreateTempDir("Case_");
            string target = CreateTempDir("Other_");
            string file = Path.Combine(target, "keep.txt");
            try
            {
                File.WriteAllText(file, "synthetic");
                Directory.Delete(root, false);
                if (!MakeCleanupJunction(root, target)) return true;
                return !CaseManager.RemoveCase(new CaseData { CachePath = root }) &&
                    Directory.Exists(root) && Directory.Exists(target) && File.ReadAllText(file) == "synthetic";
            }
            finally
            {
                if (Directory.Exists(root)) Directory.Delete(root, false);
                Directory.Delete(target, true);
            }
        }

        private static bool TempCleanup_race_swap()
        {
            string root = CreateTempDir("Case_");
            string sub = Path.Combine(root, "sub");
            string target = CreateTempDir("Other_");
            string file = Path.Combine(target, "keep.txt");
            bool swapped = false, skipped = false;
            try
            {
                File.WriteAllText(file, "synthetic");
                Directory.CreateDirectory(sub);
                File.WriteAllText(Path.Combine(sub, "item.txt"), "synthetic");
                HandleTreeDelete.BeforeOpenChildForTest = delegate(string path)
                {
                    if (path != sub) return;
                    Directory.Move(sub, Path.Combine(root, "moved"));
                    swapped = MakeCleanupJunction(sub, target);
                    skipped = !swapped;
                };
                try { CaseManager.DeleteOwnedTempDirectory(root); }
                catch (IOException ex)
                {
                    return skipped || (swapped && ex.Message.Contains("reparse point") &&
                        Directory.Exists(sub) && File.ReadAllText(file) == "synthetic");
                }
                return skipped;
            }
            finally
            {
                HandleTreeDelete.BeforeOpenChildForTest = null;
                if (swapped && Directory.Exists(sub)) Directory.Delete(sub, false);
                CaseManager.DeleteOwnedTempDirectory(root);
                Directory.Delete(target, true);
            }
        }

        private static bool TempCleanup_many_entries()
        {
            string root = CreateTempDir("Case_");
            try
            {
                for (int i = 0; i < 3000; i++)
                    File.WriteAllText(Path.Combine(root, i + ".txt"), "synthetic");
                string sub = Path.Combine(root, "sub");
                Directory.CreateDirectory(sub);
                string file = Path.Combine(sub, "readonly.txt");
                File.WriteAllText(file, "synthetic");
                File.SetAttributes(file, FileAttributes.ReadOnly);
                File.SetAttributes(sub, FileAttributes.ReadOnly);
                CaseManager.DeleteOwnedTempDirectory(root);
                return !Directory.Exists(root);
            }
            finally { CaseManager.DeleteOwnedTempDirectory(root); }
        }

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

        private static bool TempCleanup_cache_count()
        {
            return CheckCleanupCount(FactStoreBuildCoordinator.ClearPersistentCache);
        }

        private static bool TempCleanup_tree_count()
        {
            return CheckCleanupCount(HandleTreeDelete.DeleteTree);
        }

        private static bool TempCleanup_tree_count_legacy()
        {
            HandleTreeDelete.ForceLegacyDispositionForTest = true;
            try { return CheckCleanupCount(HandleTreeDelete.DeleteTree); }
            finally { HandleTreeDelete.ForceLegacyDispositionForTest = false; }
        }

        private static bool CheckCleanupCount(Func<string, int> delete)
        {
            string root = CreateTempDir("Count_");
            try
            {
                string sub = Directory.CreateDirectory(Path.Combine(root, "a", "b")).FullName;
                File.WriteAllText(Path.Combine(root, "one"), "1");
                File.WriteAllText(Path.Combine(sub, "two"), "2");
                File.WriteAllText(Path.Combine(sub, "three"), "3");
                return delete(root) == 3 && !Directory.Exists(root);
            }
            finally { HandleTreeDelete.DeleteTree(root); }
        }

        private static bool TempCleanup_cache_missing()
        {
            return FactStoreBuildCoordinator.ClearPersistentCache(
                Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"))) == 0;
        }

        private static bool TempCleanup_cache_junction()
        {
            string root = CreateTempDir("Cache_");
            string target = CreateTempDir("Other_");
            string file = Path.Combine(target, "keep.txt");
            string junction = Path.Combine(root, "link");
            try
            {
                File.WriteAllText(file, "synthetic");
                if (!MakeCleanupJunction(junction, target)) return true;
                try { FactStoreBuildCoordinator.ClearPersistentCache(root); }
                catch (UnsafeTreeEntryException)
                {
                    return Directory.Exists(junction) && File.ReadAllText(file) == "synthetic";
                }
                return false;
            }
            finally
            {
                if (Directory.Exists(junction)) Directory.Delete(junction, false);
                HandleTreeDelete.DeleteTree(root);
                HandleTreeDelete.DeleteTree(target);
            }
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
                if (!MakeCleanupJunction(junction, target)) return true;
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
