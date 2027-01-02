#if INCLUDE_TESTS && ANALYSIS_ONLY
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using IR_Collect.Utils;
using Posix = IR_Collect.Utils.PosixPlatform;

namespace IR_Collect.Tests
{
    /// <summary>
    /// Self-tests of the platform layer for the .NET 10 analysis build (build/net10/EvidW.Analysis.Tests.csproj):
    /// private TEMP folder, tree delete and atomic replace. POSIX cases run only off Windows and are reported as
    /// skipped on Windows; the basics run on both, through the Windows code on Windows.
    /// </summary>
    internal static class PlatformSelfTests
    {
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);
        private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        private const UnixFileMode Everyone = OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.GroupWrite |
            UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

        internal static int RunAndWriteResultFile()
        {
            var sb = new StringBuilder();
            sb.AppendLine("Platform self-tests: " + RuntimeInformation.OSDescription + " " +
                RuntimeInformation.ProcessArchitecture.ToString());
            int failed = 0;
            failed += RunOne("Platform_atomic_replace_existing", AtomicReplaceExisting, sb);
            failed += RunOne("Platform_atomic_staging_in_other_folder_refused", AtomicOtherFolderRefused, sb);
            failed += RunOne("Platform_tree_delete_nested", TreeDeleteNested, sb);
            failed += RunOne("Platform_tree_delete_missing_root_returns_zero", TreeDeleteMissingRoot, sb);
            failed += RunOne("Platform_private_folder_create_once", PrivateFolderCreateOnce, sb);

            var posix = new List<KeyValuePair<string, Func<bool>>>();
            if (!OperatingSystem.IsWindows())
            {
                posix.Add(Test("Platform_posix_statx_and_open_flags", StatxAndOpenFlags));
                posix.Add(Test("Platform_posix_private_folder_mode_and_owner", PrivateFolderModeAndOwner));
                posix.Add(Test("Platform_posix_private_folder_open_parent_warns", PrivateFolderOpenParentWarns));
                posix.Add(Test("Platform_posix_private_folder_link_parent_warns", PrivateFolderLinkParentWarns));
                posix.Add(Test("Platform_posix_private_folder_sticky_parent_ok", PrivateFolderStickyParentOk));
                posix.Add(Test("Platform_posix_private_folder_parent_rules", PrivateFolderParentRules));
                posix.Add(Test("Platform_posix_tree_delete_links_not_followed", TreeDeleteLinksNotFollowed));
                posix.Add(Test("Platform_posix_tree_delete_root_link_or_file_refused", TreeDeleteRootLinkRefused));
                posix.Add(Test("Platform_posix_tree_delete_volume_root_guard", TreeDeleteVolumeRootGuard));
                posix.Add(Test("Platform_posix_tree_delete_unusual_names", TreeDeleteUnusualNames));
                posix.Add(Test("Platform_posix_tree_delete_non_utf8_name_reported", TreeDeleteNonUtf8Name));
                posix.Add(Test("Platform_posix_tree_delete_read_only_folder", TreeDeleteReadOnlyFolder));
                posix.Add(Test("Platform_posix_atomic_case_distinct_folders", AtomicCaseDistinctFolders));
                foreach (var test in posix) failed += RunOne(test.Key, test.Value, sb);
            }
            else
            {
                sb.AppendLine("SKIP: Platform_posix_* (POSIX only; 13 tests)");
            }

            sb.AppendLine();
            sb.AppendLine(failed == 0 ? "SUMMARY: 0 failed (all passed)." : "SUMMARY: " + failed + " failed.");
            string outPath = Path.Combine(Path.GetTempPath(), BuildInfo.SelfTestResultFileName);
            try
            {
                File.WriteAllText(outPath, sb.ToString(), Utf8);
            }
            catch (Exception ex)
            {
                sb.AppendLine("WARN: could not write result file: " + ex.Message);
            }
            Console.Write(sb.ToString());
            return failed > 0 ? 1 : 0;
        }

        private static KeyValuePair<string, Func<bool>> Test(string name, Func<bool> test)
        {
            return new KeyValuePair<string, Func<bool>>(name, test);
        }

        private static int RunOne(string name, Func<bool> test, StringBuilder sb)
        {
            try
            {
                if (test())
                {
                    sb.AppendLine("PASS: " + name);
                    return 0;
                }
                sb.AppendLine("FAIL: " + name + " (returned false)");
            }
            catch (Exception ex)
            {
                sb.AppendLine("FAIL: " + name + " - " + ex.GetType().Name + ": " + ex.Message.Replace("\n", "\\n"));
            }
            return 1;
        }

        private sealed class CheckFailed : Exception
        {
            internal CheckFailed(string message) : base(message) { }
        }

        private static void Check(bool condition, string what)
        {
            if (!condition) throw new CheckFailed(what);
        }

        private static T Expect<T>(Action action, string what) where T : Exception
        {
            try
            {
                action();
            }
            catch (T ex)
            {
                return ex;
            }
            throw new CheckFailed(what + ": no " + typeof(T).Name);
        }

        // A fresh folder under TEMP; on POSIX mode 0700 so the parent checks of the private folder stay quiet.
        private static string NewBase()
        {
            string dir = Path.Combine(Path.GetTempPath(), "evidw_platform_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(dir, OwnerOnly);
            return dir;
        }

        private static void RemoveBase(string dir)
        {
            try
            {
                if (!OperatingSystem.IsWindows() && Directory.Exists(dir))
                {
                    foreach (string sub in Directory.EnumerateDirectories(dir, "*", new EnumerationOptions {
                        RecurseSubdirectories = true, AttributesToSkip = 0, IgnoreInaccessible = true }))
                    {
                        if (new DirectoryInfo(sub).LinkTarget == null) File.SetUnixFileMode(sub, OwnerOnly);
                    }
                }
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
            catch (Exception ex)
            {
                Console.WriteLine("WARN: test folder not removed: " + ex.Message);
            }
        }

        private static string[] StagingFiles(string dir)
        {
            return Directory.GetFiles(dir, "*.partial-*", new EnumerationOptions { AttributesToSkip = 0 });
        }

        // ---- both platforms ----

        private static bool AtomicReplaceExisting()
        {
            string dir = NewBase();
            try
            {
                string destination = Path.Combine(dir, "out.json");
                File.WriteAllText(destination, "old", Utf8);
                AtomicFile.WriteAllText(destination, "new", Utf8);
                Check(File.ReadAllText(destination, Utf8) == "new", "WriteAllText content");
                Check(StagingFiles(dir).Length == 0, "staging file left after WriteAllText");

                string temp = AtomicFile.CreateTempPath(destination);
                Check(Path.GetDirectoryName(temp) == dir, "staging file is in the destination folder");
                File.WriteAllText(temp, "newer", Utf8);
                AtomicFile.Commit(temp, destination);
                Check(File.ReadAllText(destination, Utf8) == "newer", "Commit content");
                Check(!File.Exists(temp) && StagingFiles(dir).Length == 0, "staging file left after Commit");

                string fresh = Path.Combine(dir, "fresh.json");
                temp = AtomicFile.CreateTempPath(fresh);
                File.WriteAllText(temp, "first", Utf8);
                AtomicFile.Commit(temp, fresh);
                Check(File.ReadAllText(fresh, Utf8) == "first" && !File.Exists(temp), "Commit to a new destination");
                Check(Directory.GetFileSystemEntries(dir).Length == 2, "only the two destinations remain");
                return true;
            }
            finally { RemoveBase(dir); }
        }

        private static bool AtomicOtherFolderRefused()
        {
            string dir = NewBase();
            try
            {
                string destination = Path.Combine(dir, "out.json");
                string other = Directory.CreateDirectory(Path.Combine(dir, "other")).FullName;
                string temp = Path.Combine(other, ".out.json.partial-x.tmp");
                File.WriteAllText(temp, "new", Utf8);
                Expect<IOException>(() => AtomicFile.Commit(temp, destination), "staging file in another folder");
                Check(!File.Exists(destination) && File.Exists(temp), "nothing moved");
                Expect<FileNotFoundException>(() => AtomicFile.Commit(Path.Combine(dir, "missing.tmp"), destination),
                    "missing staging file");
                return true;
            }
            finally { RemoveBase(dir); }
        }

        private static bool TreeDeleteNested()
        {
            string dir = NewBase();
            try
            {
                string root = Path.Combine(dir, "root");
                Directory.CreateDirectory(Path.Combine(root, "a", "b"));
                Directory.CreateDirectory(Path.Combine(root, "empty"));
                File.WriteAllText(Path.Combine(root, "d.txt"), "d", Utf8);
                File.WriteAllText(Path.Combine(root, "a", "e.txt"), "e", Utf8);
                File.WriteAllText(Path.Combine(root, "a", "b", "c.txt"), "c", Utf8);
                File.WriteAllText(Path.Combine(root, ".hidden"), "h", Utf8);
                int deleted = HandleTreeDelete.DeleteTree(root);
                Check(deleted == 4, "deleted file count " + deleted + ", expected 4");
                Check(!Directory.Exists(root), "root removed");
                Check(Directory.Exists(dir), "parent kept");
                return true;
            }
            finally { RemoveBase(dir); }
        }

        private static bool TreeDeleteMissingRoot()
        {
            string dir = NewBase();
            try
            {
                Check(HandleTreeDelete.DeleteTree(Path.Combine(dir, "missing")) == 0, "missing root");
                Check(HandleTreeDelete.DeleteTree(Path.Combine(dir, "missing", "deeper")) == 0, "missing parent");
                return true;
            }
            finally { RemoveBase(dir); }
        }

        private static bool PrivateFolderCreateOnce()
        {
            string dir = NewBase();
            try
            {
                string folder = Path.Combine(dir, "private");
                string warning = PrivateDirectory.Create(folder);
                Check(Directory.Exists(folder), "private folder created");
                Check(warning.Length == 0 || PrivateDirectory.IsTempWarning(warning), "unknown warning: " + warning);
                Check(warning.IndexOf(dir, StringComparison.OrdinalIgnoreCase) < 0, "warning carries the path");
                var ex = Expect<IOException>(() => PrivateDirectory.Create(folder), "second create of the same folder");
                Check(ex.Message.IndexOf(dir, StringComparison.OrdinalIgnoreCase) < 0, "error carries the path: " + ex.Message);
                return true;
            }
            finally { RemoveBase(dir); }
        }

        // ---- POSIX only ----

        [DllImport("libc.so.6", EntryPoint = "mkdir", SetLastError = true)]
        private static extern int MakeDirectoryBytes(byte[] path, uint mode);

        [DllImport("libc.so.6", EntryPoint = "rmdir", SetLastError = true)]
        private static extern int RemoveDirectoryBytes(byte[] path);

        // The effective uid from /proc/self/status ("Uid: real effective saved fs"), independent of geteuid and statx.
        private static uint EffectiveUidFromProc()
        {
            foreach (string line in File.ReadAllLines("/proc/self/status"))
            {
                if (!line.StartsWith("Uid:", StringComparison.Ordinal)) continue;
                string[] parts = line.Substring(4).Split(new[] { '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries);
                return uint.Parse(parts[1], CultureInfo.InvariantCulture);
            }
            throw new CheckFailed("no Uid line in /proc/self/status");
        }

        private static Posix.FileStatus StatNoFollow(string path)
        {
            Posix.FileStatus status;
            int error;
            Check(Posix.TryStat(Posix.AT_FDCWD, path, Posix.AT_SYMLINK_NOFOLLOW, out status, out error),
                "statx failed, errno " + error);
            return status;
        }

        private static bool Exists(string path)
        {
            Posix.FileStatus status;
            int error;
            return Posix.TryStat(Posix.AT_FDCWD, path, Posix.AT_SYMLINK_NOFOLLOW, out status, out error);
        }

        // Cross-checks the statx offsets and the O_DIRECTORY / O_NOFOLLOW values against independent sources.
        [UnsupportedOSPlatform("windows")]
        private static bool StatxAndOpenFlags()
        {
            string dir = NewBase();
            try
            {
                uint euid = EffectiveUidFromProc();
                Check(Posix.EffectiveUserId == euid, "geteuid " + Posix.EffectiveUserId + " != /proc " + euid);

                string file = Path.Combine(dir, "file.txt");
                File.WriteAllText(file, "x", Utf8);
                File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
                Posix.FileStatus fileStatus = StatNoFollow(file);
                Check(fileStatus.Type == Posix.S_IFREG, "file type 0x" + fileStatus.Type.ToString("X"));
                Check(fileStatus.Permissions == 0x1A0, "file mode 0" + Convert.ToString(fileStatus.Permissions, 8) + ", expected 0640");
                Check(fileStatus.Uid == euid, "file uid " + fileStatus.Uid + " != " + euid);

                string sub = Directory.CreateDirectory(Path.Combine(dir, "sub")).FullName;
                File.SetUnixFileMode(sub, OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.GroupExecute);
                Posix.FileStatus dirStatus = StatNoFollow(sub);
                Check(dirStatus.IsDirectory && dirStatus.Permissions == 0x1E8, "folder type/mode 0" + Convert.ToString(dirStatus.Mode, 8));
                Check((uint)File.GetUnixFileMode(sub) == dirStatus.Permissions, "mode differs from File.GetUnixFileMode");

                string other = Path.Combine(dir, "other.txt");
                File.WriteAllText(other, "y", Utf8);
                Posix.FileStatus otherStatus = StatNoFollow(other);
                Check(otherStatus.Inode != fileStatus.Inode && otherStatus.Inode != 0, "inodes of two files");
                Check(otherStatus.Device == fileStatus.Device && otherStatus.Device != 0, "device of two files");

                string link = Path.Combine(dir, "link");
                Directory.CreateSymbolicLink(link, sub);
                Check(StatNoFollow(link).IsLink, "link type");

                int error;
                using (Posix.Descriptor opened = Posix.OpenDirectory(Posix.AT_FDCWD, sub, false, out error))
                {
                    Check(opened != null, "open folder, errno " + error);
                    Posix.FileStatus byFd = Posix.Stat(opened);
                    Check(byFd.SameObject(dirStatus) && byFd.Mode == dirStatus.Mode, "statx by descriptor");
                    Check(Posix.ListNames(opened).Count == 0, "empty folder lists nothing");
                }
                using (Posix.Descriptor opened = Posix.OpenDirectory(Posix.AT_FDCWD, link, false, out error))
                    Check(opened == null && (error == Posix.ENOTDIR || error == Posix.ELOOP), "O_NOFOLLOW on a link, errno " + error);
                using (Posix.Descriptor opened = Posix.OpenDirectory(Posix.AT_FDCWD, link, true, out error))
                    Check(opened != null && Posix.Stat(opened).SameObject(dirStatus), "following a link, errno " + error);
                using (Posix.Descriptor opened = Posix.OpenDirectory(Posix.AT_FDCWD, file, true, out error))
                    Check(opened == null && error == Posix.ENOTDIR, "O_DIRECTORY on a file, errno " + error);
                using (Posix.Descriptor opened = Posix.OpenDirectory(Posix.AT_FDCWD, dir, false, out error))
                {
                    Check(opened != null, "open base");
                    var names = Posix.ListNames(opened);
                    names.Sort(StringComparer.Ordinal);
                    Check(string.Join("|", names) == "file.txt|link|other.txt|sub", "names " + string.Join("|", names));
                    Posix.FileStatus relative;
                    Check(Posix.TryStat(opened.Value, "file.txt", Posix.AT_SYMLINK_NOFOLLOW, out relative, out error) &&
                        relative.SameObject(fileStatus), "statx relative to a descriptor");
                }
                return true;
            }
            finally { RemoveBase(dir); }
        }

        [UnsupportedOSPlatform("windows")]
        private static void CheckPrivate(string folder)
        {
            Check(Directory.Exists(folder), "private folder exists");
            Check(File.GetUnixFileMode(folder) == OwnerOnly, "mode " + File.GetUnixFileMode(folder));
            Posix.FileStatus status = StatNoFollow(folder);
            Check(status.IsDirectory && status.Permissions == 0x1C0, "statx mode 0" + Convert.ToString(status.Mode, 8));
            Check(status.Uid == EffectiveUidFromProc(), "owner " + status.Uid);
        }

        private static void CheckWarning(string warning, string dir, string location)
        {
            Check(warning.Length != 0, "expected a warning");
            Check(PrivateDirectory.IsTempWarning(warning), "IsTempWarning: " + warning);
            Check(warning.IndexOf(dir, StringComparison.Ordinal) < 0 && warning.IndexOf("evidw_platform_", StringComparison.Ordinal) < 0,
                "warning carries a path: " + warning);
            Check(warning.Contains(location), "warning location: " + warning);
        }

        [UnsupportedOSPlatform("windows")]
        private static bool PrivateFolderModeAndOwner()
        {
            string dir = NewBase();
            try
            {
                string folder = Path.Combine(dir, "private");
                string warning = PrivateDirectory.Create(folder);
                Check(warning == "", "TEMP and its parents must be private for this test; warning: " + warning);
                CheckPrivate(folder);
                var ex = Expect<IOException>(() => PrivateDirectory.Create(folder), "second create");
                Check(ex.Message.Contains("errno 17"), "EEXIST expected: " + ex.Message);
                Check(ex.Message.IndexOf(dir, StringComparison.Ordinal) < 0, "error carries the path");
                // Missing parents are created as before.
                string nested = Path.Combine(dir, "new", "parent", "private");
                string nestedWarning = PrivateDirectory.Create(nested);
                CheckPrivate(nested);
                Check(nestedWarning == "", "nested warning: " + nestedWarning);
                return true;
            }
            finally { RemoveBase(dir); }
        }

        [UnsupportedOSPlatform("windows")]
        private static bool PrivateFolderOpenParentWarns()
        {
            string dir = NewBase();
            try
            {
                string open = Directory.CreateDirectory(Path.Combine(dir, "open")).FullName;
                File.SetUnixFileMode(open, Everyone);
                string folder = Path.Combine(open, "private");
                CheckWarning(PrivateDirectory.Create(folder), dir, "the TEMP folder itself");
                CheckPrivate(folder);

                // One level higher: the open folder is the parent of TEMP.
                string temp = Directory.CreateDirectory(Path.Combine(open, "temp")).FullName;
                File.SetUnixFileMode(temp, OwnerOnly);
                string deeper = Path.Combine(temp, "private");
                CheckWarning(PrivateDirectory.Create(deeper), dir, "a folder 1 level above TEMP");
                CheckPrivate(deeper);
                return true;
            }
            finally { RemoveBase(dir); }
        }

        [UnsupportedOSPlatform("windows")]
        private static bool PrivateFolderLinkParentWarns()
        {
            string dir = NewBase();
            try
            {
                string real = Directory.CreateDirectory(Path.Combine(dir, "real")).FullName;
                File.SetUnixFileMode(real, OwnerOnly);
                string link = Path.Combine(dir, "link");
                Directory.CreateSymbolicLink(link, real);
                CheckWarning(PrivateDirectory.Create(Path.Combine(link, "private")), dir, "the TEMP folder itself");
                CheckPrivate(Path.Combine(real, "private"));
                return true;
            }
            finally { RemoveBase(dir); }
        }

        [UnsupportedOSPlatform("windows")]
        private static bool PrivateFolderStickyParentOk()
        {
            string dir = NewBase();
            try
            {
                string sticky = Directory.CreateDirectory(Path.Combine(dir, "sticky")).FullName;
                File.SetUnixFileMode(sticky, Everyone | UnixFileMode.StickyBit);
                Check(StatNoFollow(sticky).Permissions == 0x3FF, "sticky folder mode");
                string folder = Path.Combine(sticky, "private");
                string warning = PrivateDirectory.Create(folder);
                Check(warning == "", "1777 parent must not warn; warning: " + warning);
                CheckPrivate(folder);
                return true;
            }
            finally { RemoveBase(dir); }
        }

        private static bool PrivateFolderParentRules()
        {
            const uint dir = 0x4000, link = 0xA000, file = 0x8000;
            Check(!PrivateDirectory.IsReplaceablePosixFolder(dir | 0x3FF, 0, 1000), "root 1777 (/tmp)");
            Check(!PrivateDirectory.IsReplaceablePosixFolder(dir | 0x3FF, 1000, 1000), "own 1777");
            Check(!PrivateDirectory.IsReplaceablePosixFolder(dir | 0x1ED, 0, 1000), "root 0755");
            Check(!PrivateDirectory.IsReplaceablePosixFolder(dir | 0x1C0, 1000, 1000), "own 0700");
            Check(PrivateDirectory.IsReplaceablePosixFolder(dir | 0x1FF, 0, 1000), "root 0777");
            Check(PrivateDirectory.IsReplaceablePosixFolder(dir | 0x1FD, 1000, 1000), "own 0775");
            Check(PrivateDirectory.IsReplaceablePosixFolder(dir | 0x1FA, 1000, 1000), "own 0772");
            Check(PrivateDirectory.IsReplaceablePosixFolder(dir | 0x1ED, 1234, 1000), "other owner 0755");
            Check(PrivateDirectory.IsReplaceablePosixFolder(dir | 0x3FF, 1234, 1000), "other owner 1777");
            Check(PrivateDirectory.IsReplaceablePosixFolder(link | 0x1FF, 0, 1000), "link");
            Check(PrivateDirectory.IsReplaceablePosixFolder(file | 0x1A4, 0, 1000), "file");
            return true;
        }

        private static string OutsideFolder(string dir, out string keep)
        {
            string outside = Directory.CreateDirectory(Path.Combine(dir, "outside")).FullName;
            keep = Path.Combine(outside, "keep.txt");
            File.WriteAllText(keep, "keep", Utf8);
            return outside;
        }

        [UnsupportedOSPlatform("windows")]
        private static bool TreeDeleteLinksNotFollowed()
        {
            string dir = NewBase();
            try
            {
                string keep;
                string outside = OutsideFolder(dir, out keep);
                string root = Directory.CreateDirectory(Path.Combine(dir, "root", "sub")).Parent.FullName;
                Directory.CreateSymbolicLink(Path.Combine(root, "dirlink"), outside);
                Directory.CreateSymbolicLink(Path.Combine(root, "sub", "dirlink2"), outside);
                File.CreateSymbolicLink(Path.Combine(root, "filelink"), keep);
                File.CreateSymbolicLink(Path.Combine(root, "dangling"), Path.Combine(dir, "nothing"));
                File.WriteAllText(Path.Combine(root, "sub", "file.txt"), "f", Utf8);
                int deleted = HandleTreeDelete.DeleteTree(root);
                Check(deleted == 5, "deleted count " + deleted + ", expected 5");
                Check(!Exists(root), "root removed");
                Check(Directory.Exists(outside) && File.ReadAllText(keep, Utf8) == "keep", "outside folder and file survive");
                Check(Directory.GetFileSystemEntries(outside).Length == 1, "outside folder unchanged");
                return true;
            }
            finally { RemoveBase(dir); }
        }

        [UnsupportedOSPlatform("windows")]
        private static bool TreeDeleteRootLinkRefused()
        {
            string dir = NewBase();
            try
            {
                string keep;
                string outside = OutsideFolder(dir, out keep);
                string link = Path.Combine(dir, "rootlink");
                Directory.CreateSymbolicLink(link, outside);
                Expect<UnsafeTreeEntryException>(() => HandleTreeDelete.DeleteTree(link), "root that is a link");
                Check(File.ReadAllText(keep, Utf8) == "keep", "link target survives");
                Check(StatNoFollow(link).IsLink, "link left in place");

                // A trailing separator must not make the link count as its target.
                Expect<UnsafeTreeEntryException>(() => HandleTreeDelete.DeleteTree(link + "/"), "link root with trailing slash");
                Check(File.ReadAllText(keep, Utf8) == "keep", "link target survives trailing slash");

                string fileRoot = Path.Combine(dir, "plain.txt");
                File.WriteAllText(fileRoot, "p", Utf8);
                Expect<UnsafeTreeEntryException>(() => HandleTreeDelete.DeleteTree(fileRoot), "root that is a file");
                Check(File.Exists(fileRoot), "file root left in place");
                return true;
            }
            finally { RemoveBase(dir); }
        }

        // Only the guard is exercised: the test never passes "/" to DeleteTree. DeleteTree calls this guard first.
        private static bool TreeDeleteVolumeRootGuard()
        {
            foreach (string root in new[] { "/", "//", "/./", "/tmp/.." })
                Check(HandleTreeDelete.IsPosixVolumeRoot(Path.GetFullPath(root)), "guard does not refuse " + root);
            Check(!HandleTreeDelete.IsPosixVolumeRoot("/tmp"), "/tmp is not a volume root");
            Check(!HandleTreeDelete.IsPosixVolumeRoot("/a"), "/a is not a volume root");
            return true;
        }

        [UnsupportedOSPlatform("windows")]
        private static bool TreeDeleteUnusualNames()
        {
            string dir = NewBase();
            try
            {
                string root = Directory.CreateDirectory(Path.Combine(dir, "root")).FullName;
                string[] files = { "line\nbreak.txt", "\u65e5\u672c\u8a9e-\u00fc.txt", "sp ace", "tab\there", "back\\slash" };
                foreach (string name in files) File.WriteAllText(Path.Combine(root, name), name, Utf8);
                string sub = Directory.CreateDirectory(Path.Combine(root, "\u30c7\u30a3\u30ec\u30af\u30c8\u30ea\n")).FullName;
                File.WriteAllText(Path.Combine(sub, "\u30d5\u30a1\u30a4\u30eb.txt"), "f", Utf8);
                int deleted = HandleTreeDelete.DeleteTree(root);
                Check(deleted == files.Length + 1, "deleted count " + deleted);
                Check(!Exists(root), "root removed");
                return true;
            }
            finally { RemoveBase(dir); }
        }

        private static byte[] NulTerminated(byte[] path)
        {
            var result = new byte[path.Length + 1];
            Buffer.BlockCopy(path, 0, result, 0, path.Length);
            return result;
        }

        [UnsupportedOSPlatform("windows")]
        private static bool TreeDeleteNonUtf8Name()
        {
            string dir = NewBase();
            byte[] bad = null;
            try
            {
                string root = Directory.CreateDirectory(Path.Combine(dir, "root")).FullName;
                File.WriteAllText(Path.Combine(root, "ok.txt"), "ok", Utf8);
                byte[] candidate = NulTerminated(Utf8.GetBytes(root + "/bad").Concat(new byte[] { 0xFF, 0xFE }).ToArray());
                Check(MakeDirectoryBytes(candidate, 0x1C0) == 0, "mkdir of a non-UTF-8 name, errno " + Marshal.GetLastPInvokeError());
                bad = candidate;
                var ex = Expect<UnsafeTreeEntryException>(() => HandleTreeDelete.DeleteTree(root), "non-UTF-8 name");
                Check(ex.Message.Contains("not valid UTF-8"), "message: " + ex.Message);
                Check(Directory.Exists(root), "root left in place");
                Check(RemoveDirectoryBytes(bad) == 0, "non-UTF-8 folder still there, errno " + Marshal.GetLastPInvokeError());
                bad = null;
                return true;
            }
            finally
            {
                if (bad != null) RemoveDirectoryBytes(bad);
                RemoveBase(dir);
            }
        }

        [UnsupportedOSPlatform("windows")]
        private static bool TreeDeleteReadOnlyFolder()
        {
            string dir = NewBase();
            try
            {
                string root = Directory.CreateDirectory(Path.Combine(dir, "root", "locked")).Parent.FullName;
                string locked = Path.Combine(root, "locked");
                File.WriteAllText(Path.Combine(locked, "inside.txt"), "i", Utf8);
                File.SetUnixFileMode(Path.Combine(locked, "inside.txt"), UnixFileMode.UserRead);
                File.SetUnixFileMode(locked, UnixFileMode.UserRead | UnixFileMode.UserExecute);
                int deleted = HandleTreeDelete.DeleteTree(root);
                Check(deleted == 1, "deleted count " + deleted);
                Check(!Exists(root), "root removed");
                return true;
            }
            finally { RemoveBase(dir); }
        }

        [UnsupportedOSPlatform("windows")]
        private static bool AtomicCaseDistinctFolders()
        {
            string dir = NewBase();
            try
            {
                string upper = Directory.CreateDirectory(Path.Combine(dir, "Case")).FullName;
                string lower = Directory.CreateDirectory(Path.Combine(dir, "case")).FullName;
                string temp = Path.Combine(upper, ".out.json.partial-x.tmp");
                File.WriteAllText(temp, "new", Utf8);
                string destination = Path.Combine(lower, "out.json");
                Expect<IOException>(() => AtomicFile.Commit(temp, destination), "folders that differ only in case");
                Check(!File.Exists(destination) && File.Exists(temp), "nothing moved");
                AtomicFile.Commit(temp, Path.Combine(upper, "out.json"));
                Check(File.ReadAllText(Path.Combine(upper, "out.json"), Utf8) == "new", "same folder still works");
                return true;
            }
            finally { RemoveBase(dir); }
        }
    }
}
#endif
