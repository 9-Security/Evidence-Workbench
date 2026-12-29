#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using IR_Collect.Collectors;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        // An output path through a junction is refused before any collector runs: the new empty folder is removed
        // through its handle and the message carries no path.
        private static bool CollectionOutput_junction_in_requested_path()
        {
            return InPrivateTestFolder(root => {
                string realA = Directory.CreateDirectory(Path.Combine(root, "realA")).FullName;
                string link = Path.Combine(root, "link");
                if (!MakeCleanupJunction(link, realA)) return false;
                try
                {
                    return RefusedOutputMessage(Path.Combine(link, "IR_Output_CASE-J")) == PrivateDirectory.LinkedPathError &&
                        Directory.GetFileSystemEntries(realA).Length == 0;
                }
                finally
                {
                    try { if (Directory.Exists(link)) Directory.Delete(link, false); } catch { }
                }
            });
        }

        // null when the output folder is accepted (its handle is then closed), else the refusal message.
        private static string RefusedOutputMessage(string path)
        {
            try
            {
                using (Collector.CreateCollectionOutputDirectory(path)) { }
                return null;
            }
            catch (PrivateDirectory.OutputPathRefusedException ex) { return ex.Message; }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "CreateDirectoryW", SetLastError = true)]
        private static extern bool CreateDirectoryRaw(string path, IntPtr security);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "RemoveDirectoryW", SetLastError = true)]
        private static extern bool RemoveDirectoryRaw(string path);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "CreateFileW", SetLastError = true)]
        private static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileRaw(string path, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", EntryPoint = "DeviceIoControl", SetLastError = true)]
        private static extern bool DeviceIoControlBytes(Microsoft.Win32.SafeHandles.SafeFileHandle handle, uint code,
            byte[] input, int inputSize, IntPtr output, int outputSize, out int returned, IntPtr overlapped);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetShortPathNameW", SetLastError = true)]
        private static extern uint GetShortPathNameRaw(string path, StringBuilder buffer, uint size);

        // A junction to a target that Win32 path rules cannot name (such as a folder whose name ends in a dot).
        private static bool MakeRawJunction(string link, string target, StringBuilder sb)
        {
            Directory.CreateDirectory(link);
            byte[] substitute = Encoding.Unicode.GetBytes(@"\??\" + target), print = Encoding.Unicode.GetBytes(target);
            int pathBytes = substitute.Length + 2 + print.Length + 2;
            var data = new byte[16 + pathBytes];
            BitConverter.GetBytes(0xA0000003u).CopyTo(data, 0);
            BitConverter.GetBytes((ushort)(8 + pathBytes)).CopyTo(data, 4);
            BitConverter.GetBytes((ushort)substitute.Length).CopyTo(data, 10);
            BitConverter.GetBytes((ushort)(substitute.Length + 2)).CopyTo(data, 12);
            BitConverter.GetBytes((ushort)print.Length).CopyTo(data, 14);
            substitute.CopyTo(data, 16);
            print.CopyTo(data, 16 + substitute.Length + 2);
            using (var handle = CreateFileRaw(link, 0x40000000, 0, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero))
            {
                int returned;
                if (!handle.IsInvalid && DeviceIoControlBytes(handle, 0x000900A4, data, data.Length, IntPtr.Zero, 0, out returned, IntPtr.Zero))
                    return true;
                sb.AppendLine("NOTE: raw junction failed (Win32 " + Marshal.GetLastWin32Error() + ")");
                return false;
            }
        }

        // A real folder named "real." reached through a junction: re-normalizing its path would give the look-alike
        // "real", so the path is refused. Naming the dotted folder directly is refused before anything is created.
        private static bool CollectionOutput_dot_folder_behind_junction(StringBuilder sb)
        {
            return InPrivateTestFolder(root => {
                string dotted = Path.Combine(root, "real") + ".";
                string lookalike = Directory.CreateDirectory(Path.Combine(root, "real")).FullName;
                if (!CreateDirectoryRaw(@"\\?\" + dotted, IntPtr.Zero))
                {
                    sb.AppendLine("NOTE: cannot create the dotted folder (Win32 " + Marshal.GetLastWin32Error() + ")");
                    return false;
                }
                string link = Path.Combine(root, "link");
                try
                {
                    if (!MakeRawJunction(link, dotted, sb)) return false;
                    string linked = RefusedOutputMessage(Path.Combine(link, "IR_Output_CASE-D"));
                    string direct = RefusedOutputMessage(dotted + @"\IR_Output_CASE-E");
                    if (linked == PrivateDirectory.LinkedPathError && direct == PrivateDirectory.RewrittenNameError &&
                        !Directory.Exists(Path.Combine(link, "IR_Output_CASE-D")) && Directory.GetFileSystemEntries(lookalike).Length == 0)
                        return true;
                    sb.AppendLine("NOTE: dotted folder: linked=" + (linked ?? "accepted") + " direct=" + (direct ?? "accepted"));
                    return false;
                }
                finally
                {
                    try { if (Directory.Exists(link)) Directory.Delete(link, false); } catch { }
                    RemoveDirectoryRaw(@"\\?\" + dotted);
                }
            });
        }

        // A plain path and its 8.3 form name the real folder: both are accepted.
        private static bool CollectionOutput_plain_and_short_paths_accepted(StringBuilder sb)
        {
            return InPrivateTestFolder(root => {
                string longFolder = Directory.CreateDirectory(Path.Combine(root, "LongFolderNameForShortTest")).FullName;
                if (RefusedOutputMessage(Path.Combine(longFolder, "IR_Output_CASE-P")) != null) return false;
                var buffer = new StringBuilder(32768);
                uint length = GetShortPathNameRaw(longFolder, buffer, (uint)buffer.Capacity);
                string shortFolder = length == 0 || length >= buffer.Capacity ? longFolder : buffer.ToString();
                if (string.Equals(shortFolder, longFolder, StringComparison.OrdinalIgnoreCase))
                {
                    sb.AppendLine("NOTE: no 8.3 names on this volume; the short-path case was not exercised");
                    return true;
                }
                return RefusedOutputMessage(Path.Combine(shortFolder, "IR_Output_CASE-S")) == null &&
                    Directory.Exists(Path.Combine(longFolder, "IR_Output_CASE-S"));
            });
        }

        // Names that Win32 normalization rewrites are refused in any segment.
        private static bool CollectionOutput_rewritten_names_refused()
        {
            string[] refused = { @"C:\data\X.\out", @"C:\data\X \out", @"C:\data\CON\out", @"C:\data\nul.txt\out", @"C:\data\out." };
            foreach (string path in refused)
            {
                try { PrivateDirectory.RefuseRewrittenNames(path); return false; }
                catch (PrivateDirectory.OutputPathRefusedException ex)
                {
                    if (ex.Message != PrivateDirectory.RewrittenNameError) return false;
                }
            }
            PrivateDirectory.RefuseRewrittenNames(@"C:\data\.hidden\IR_Output_CASE-1");
            PrivateDirectory.RefuseRewrittenNames(@"\\server\share\IR_Output_CASE-1");
            PrivateDirectory.RefuseRewrittenNames(@"..\IR_Output_CASE-1");
            PrivateDirectory.RefuseRewrittenNames(@"\\?\C:\data\IR_Output_CASE-1");
            return true;
        }

        // Live Amcache/SRUM working copies: the elevated principal set when elevated, unchanged otherwise.
        private static bool LiveCopyTemp_elevated_principals()
        {
            return InPrivateTestFolder(root => {
                string plain = Path.Combine(root, "IRCOL_HIVE_plain"), elevated = Path.Combine(root, "IRCOL_HIVE_elevated");
                try
                {
                    PrivateDirectory.ElevatedForTest = false;
                    PrivateDirectory.CreateForLiveCopy(plain);
                    PrivateDirectory.ElevatedForTest = true;
                    PrivateDirectory.CreateForLiveCopy(elevated);
                }
                finally { PrivateDirectory.ElevatedForTest = null; }
                return HasPrivateRules(plain, true) && HasElevatedLiveRules(elevated);
            });
        }

        // Forced elevated: the folder gets the output principal set of this token (SYSTEM + Administrators when the
        // token has Administrators enabled; the user set otherwise, as a non-admin test run has).
        private static bool HasElevatedLiveRules(string path)
        {
            SecurityIdentifier owner;
            var expected = new HashSet<SecurityIdentifier>(PrivateDirectory.OutputPrincipals(true, out owner));
            DirectorySecurity acl = Directory.GetAccessControl(path);
            bool ok = acl.AreAccessRulesProtected;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                ok &= rule.AccessControlType == AccessControlType.Allow && !rule.IsInherited &&
                    expected.Remove((SecurityIdentifier)rule.IdentityReference);
            return ok && expected.Count == 0;
        }

        // Elevated Amcache/SRUM working folders go to the held sibling folder <output>.work-<GUID> (output DACL, never
        // inside the output tree) and are deleted only after an identity check. Unelevated runs keep TEMP.
        private static bool LiveWork_next_to_output_when_elevated()
        {
            return InPrivateTestFolder(root => {
                string output = Path.Combine(root, "IR_Output_CASE-W");
                using (Collector.CreateCollectionOutputDirectory(output))
                {
                    PrivateDirectory.LiveCopyFolder plain = null;
                    try
                    {
                        PrivateDirectory.BeginLiveWork(output);
                        PrivateDirectory.ElevatedForTest = true;
                        PrivateDirectory.LiveCopyFolder hive = PrivateDirectory.CreateLiveCopyFolder("IRCOL_HIVE_");
                        PrivateDirectory.LiveCopyFolder ese = EseReader.CreateTempDirectory();
                        PrivateDirectory.ElevatedForTest = false;
                        plain = PrivateDirectory.CreateLiveCopyFolder("IRCOL_HIVE_");
                        string work = Path.GetDirectoryName(hive.FolderPath);
                        Guid unused;
                        if (!string.Equals(Path.GetDirectoryName(work), root, StringComparison.OrdinalIgnoreCase) ||
                            !Path.GetFileName(work).StartsWith("IR_Output_CASE-W" + PrivateDirectory.LiveWorkSuffix, StringComparison.Ordinal) ||
                            !Guid.TryParseExact(Path.GetFileName(work).Substring(("IR_Output_CASE-W" + PrivateDirectory.LiveWorkSuffix).Length), "N", out unused))
                            return false;
                        if (!hive.CheckIdentity || !ese.CheckIdentity || plain.CheckIdentity ||
                            !string.Equals(Path.GetDirectoryName(hive.FolderPath), work, StringComparison.OrdinalIgnoreCase) ||
                            !string.Equals(Path.GetDirectoryName(ese.FolderPath), work, StringComparison.OrdinalIgnoreCase) ||
                            !plain.FolderPath.StartsWith(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase) ||
                            plain.FolderPath.StartsWith(work, StringComparison.OrdinalIgnoreCase) ||
                            !HasElevatedLiveRules(work) || !HasElevatedLiveRules(hive.FolderPath) ||
                            Directory.GetFileSystemEntries(output).Length != 0) return false;
                        // The working folder is held like the output folder: it cannot be renamed away.
                        bool held = false;
                        try { Directory.Move(work, work + "_moved"); }
                        catch (IOException) { held = true; }
                        catch (UnauthorizedAccessException) { held = true; }
                        if (!held) return false;
                        // A folder swapped in under the same name is left in place.
                        File.WriteAllText(Path.Combine(hive.FolderPath, "Amcache.hve"), "copy");
                        string moved = hive.FolderPath + "_moved";
                        Directory.Move(hive.FolderPath, moved);
                        Directory.CreateDirectory(hive.FolderPath);
                        File.WriteAllText(Path.Combine(hive.FolderPath, "other.txt"), "keep");
                        bool refused = false;
                        try { hive.Delete(); }
                        catch (UnsafeTreeEntryException) { refused = true; }
                        if (!refused || !File.Exists(Path.Combine(hive.FolderPath, "other.txt"))) return false;
                        HandleTreeDelete.DeleteTree(hive.FolderPath);
                        Directory.Move(moved, hive.FolderPath);
                        hive.Delete();
                        File.WriteAllText(Path.Combine(ese.FolderPath, "SRUDB.dat"), "db");
                        if (PrivateDirectory.EndLiveWork() != "" || Directory.Exists(work)) return false;
                    }
                    finally
                    {
                        PrivateDirectory.ElevatedForTest = null;
                        PrivateDirectory.EndLiveWork();
                        if (plain != null) plain.Delete();
                    }
                }
                return LiveWork_leftover_warns_and_packaging_continues(root);
            });
        }

        // A working copy that cannot be removed (for example a hive that stays loaded) is reported with fixed text;
        // the ZIP is still made from the output folder, which never contains it.
        private static bool LiveWork_leftover_warns_and_packaging_continues(string root)
        {
            string output = Path.Combine(root, "IR_Output_CASE-L");
            string work = null;
            string warning;
            using (Collector.CreateCollectionOutputDirectory(output))
            {
                try
                {
                    PrivateDirectory.BeginLiveWork(output);
                    PrivateDirectory.ElevatedForTest = true;
                    PrivateDirectory.LiveCopyFolder hive = PrivateDirectory.CreateLiveCopyFolder("IRCOL_HIVE_");
                    work = Path.GetDirectoryName(hive.FolderPath);
                    string locked = Path.Combine(hive.FolderPath, "Amcache.hve");
                    File.WriteAllText(locked, "loaded");
                    using (new FileStream(locked, FileMode.Open, FileAccess.Read, FileShare.Read))
                        warning = PrivateDirectory.EndLiveWork();
                }
                finally
                {
                    PrivateDirectory.ElevatedForTest = null;
                    PrivateDirectory.EndLiveWork();
                }
                File.WriteAllText(Path.Combine(output, "system_info.txt"), "leftover test", new UTF8Encoding(false));
            }
            if (warning != PrivateDirectory.LiveWorkLeftWarning || warning.Contains(root) || !Directory.Exists(work) ||
                !Path.GetFileName(work).StartsWith("IR_Output_CASE-L" + PrivateDirectory.LiveWorkSuffix, StringComparison.Ordinal)) return false;
            Collector.PackResult pack = Collector.PackDir(output, Path.Combine(root, "CASE-L.zip"));
            using (ZipArchive zip = ZipFile.OpenRead(pack.ZipPath))
            {
                if (zip.Entries.Count != 1 || zip.Entries[0].Name != "system_info.txt") return false;
            }
            var result = new Collector.CollectionResult { FailedSteps = new List<string>(),
                CoverageReport = new CollectionCoverageReport { OverallStatus = "complete" }, WorkingCopyWarning = warning };
            return MainForm.BuildCollectionCompletionMessage(false, false, result).Contains("Working copies: " + PrivateDirectory.LiveWorkLeftWarning);
        }

        // When the sibling working folder is not protected, a held folder in %SystemRoot%\Temp is used (here a test
        // folder stands in for it) after the same link and parent checks; when those fail, no working copy is made.
        private static bool LiveWork_fallback_is_checked_and_held(StringBuilder sb)
        {
            return InPrivateTestFolder(root => {
                string output = Path.Combine(root, "IR_Output_CASE-T");
                string fallback = Directory.CreateDirectory(Path.Combine(root, "WindowsTemp")).FullName;
                string realOther = Directory.CreateDirectory(Path.Combine(root, "other")).FullName;
                string linked = Path.Combine(root, "linkedTemp");
                if (!MakeCleanupJunction(linked, realOther)) return false;
                using (Collector.CreateCollectionOutputDirectory(output))
                {
                    try
                    {
                        PrivateDirectory.ElevatedForTest = true;
                        PrivateDirectory.RejectLiveWorkSiblingForTest = true;
                        bool parentsSafe = PrivateDirectory.CheckCollectionOutputParents(Path.Combine(fallback, "x")).Length == 0;
                        // A fallback location reached through a junction is refused: no working copy, no folder made.
                        PrivateDirectory.LiveWorkFallbackBaseForTest = linked;
                        PrivateDirectory.BeginLiveWork(output);
                        bool refused = false;
                        try { PrivateDirectory.CreateLiveCopyFolder("IRCOL_HIVE_"); }
                        catch (IOException) { refused = true; }
                        if (!refused || Directory.GetFileSystemEntries(realOther).Length != 0) return false;
                        PrivateDirectory.EndLiveWork();

                        PrivateDirectory.LiveWorkFallbackBaseForTest = fallback;
                        PrivateDirectory.BeginLiveWork(output);
                        if (!parentsSafe)
                        {
                            // The folders above the test folder can be replaced by other accounts: refused as well.
                            refused = false;
                            try { PrivateDirectory.CreateLiveCopyFolder("IRCOL_HIVE_"); }
                            catch (IOException) { refused = true; }
                            sb.AppendLine("NOTE: test folder parents are replaceable; the accepted fallback case was checked as refused");
                            return refused && Directory.GetFileSystemEntries(fallback).Length == 0;
                        }
                        PrivateDirectory.LiveCopyFolder hive = PrivateDirectory.CreateLiveCopyFolder("IRCOL_HIVE_");
                        string work = Path.GetDirectoryName(hive.FolderPath);
                        if (!hive.CheckIdentity ||
                            !string.Equals(Path.GetDirectoryName(work), fallback, StringComparison.OrdinalIgnoreCase) ||
                            !Path.GetFileName(work).StartsWith(PrivateDirectory.LiveWorkTempPrefix, StringComparison.Ordinal) ||
                            Directory.GetDirectories(root, "IR_Output_CASE-T" + PrivateDirectory.LiveWorkSuffix + "*").Length != 0 ||
                            !HasElevatedLiveRules(work)) return false;
                        bool held = false;
                        try { Directory.Move(work, work + "_moved"); }
                        catch (IOException) { held = true; }
                        catch (UnauthorizedAccessException) { held = true; }
                        return held && PrivateDirectory.EndLiveWork() == "" && !Directory.Exists(work);
                    }
                    finally
                    {
                        PrivateDirectory.LiveWorkFallbackBaseForTest = null;
                        PrivateDirectory.RejectLiveWorkSiblingForTest = false;
                        PrivateDirectory.ElevatedForTest = null;
                        PrivateDirectory.EndLiveWork();
                        try { if (Directory.Exists(linked)) Directory.Delete(linked, false); } catch { }
                    }
                }
            });
        }

        // A parent that allows traverse but denies listing does not stop the output folder: each component is opened
        // itself, and the unlisted component is compared case-insensitively. Junctions are still refused.
        private static bool CollectionOutput_unlisted_parent_accepted(StringBuilder sb)
        {
            return InPrivateTestFolder(root => {
                string parent = Directory.CreateDirectory(Path.Combine(root, "nolist")).FullName;
                var deny = new FileSystemAccessRule(System.Security.Principal.WindowsIdentity.GetCurrent().User,
                    FileSystemRights.ListDirectory, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Deny);
                DirectorySecurity acl = Directory.GetAccessControl(parent);
                acl.AddAccessRule(deny);
                Directory.SetAccessControl(parent, acl);
                try
                {
                    bool listDenied = false;
                    try { Directory.GetFileSystemEntries(parent); }
                    catch (UnauthorizedAccessException) { listDenied = true; }
                    if (!listDenied)
                    {
                        sb.AppendLine("NOTE: listing could not be denied in the test folder; unlisted-parent case skipped");
                        return true;
                    }
                    string message = RefusedOutputMessage(Path.Combine(parent, "IR_Output_CASE-N"));
                    if (message == null) return true;
                    sb.AppendLine("NOTE: unlisted parent refused: " + message);
                    return false;
                }
                finally
                {
                    acl = Directory.GetAccessControl(parent);
                    acl.RemoveAccessRuleSpecific(deny);
                    Directory.SetAccessControl(parent, acl);
                }
            });
        }

        // Host names that point back to this computer, and the path forms that carry a network host.
        private static bool CollectionOutput_loopback_hosts()
        {
            string[] local = { "localhost", "LOCALHOST", "127.0.0.1", "127.4.5.6", "::1", "[::1]", ".", Environment.MachineName,
                Environment.MachineName.ToLowerInvariant(), System.Net.Dns.GetHostName(), "localhost." };
            foreach (string host in local) if (!PrivateDirectory.IsLocalHostName(host)) return false;
            string[] remote = { "fileserver-not-this-host", "10.255.255.254", "", null };
            foreach (string host in remote) if (PrivateDirectory.IsLocalHostName(host)) return false;
            Func<string, bool> remoteDrive = drive => true;
            if (PrivateDirectory.NetworkHost(@"Z:\x", remoteDrive, drive => null) != "" ||
                PrivateDirectory.NetworkHost(@"Z:\x", remoteDrive, drive => @"\\LOCALHOST\share") != "LOCALHOST" ||
                PrivateDirectory.NetworkHost(@"Z:\x", drive => false, drive => null) != null ||
                PrivateDirectory.LoopbackProblem("") != PrivateDirectory.UnconfirmedPathError ||
                PrivateDirectory.LoopbackProblem("localhost") != PrivateDirectory.LoopbackError ||
                PrivateDirectory.LoopbackProblem("fileserver-not-this-host") != null || PrivateDirectory.LoopbackProblem(null) != null)
                return false;
            return PrivateDirectory.NetworkHost(@"\\localhost\C$\x") == "localhost" &&
                PrivateDirectory.NetworkHost(@"\\?\UNC\srv\share\x") == "srv" &&
                PrivateDirectory.NetworkHost(@"\\srv") == "srv" &&
                PrivateDirectory.NetworkHost(@"\\?\C:\x") == null &&
                PrivateDirectory.NetworkHost(@"\\.\C:\x") == null &&
                PrivateDirectory.NetworkHost(Path.GetTempPath()) == null &&
                RefusedOutputMessage(@"\\localhost\C$\IRCollect-not-created\IR_Output_CASE-LB") == PrivateDirectory.LoopbackError &&
                RefusedOutputMessage(@"\\127.0.0.1\C$\IRCollect-not-created\IR_Output_CASE-LB") == PrivateDirectory.LoopbackError;
        }

        // Ordinal comparison of the real path (drive letter excepted) and the component walk.
        private static bool CollectionOutput_real_path_comparison()
        {
            string stored;
            return PrivateDirectory.SameRealPath(@"D:\Data\Out", @"d:\Data\Out") &&
                PrivateDirectory.SameRealPath(@"D:\Data\Out", @"D:\data\Out", new[] { false, true }) &&
                !PrivateDirectory.SameRealPath(@"D:\Data\Out", @"D:\data\Out", new[] { true, true }) &&
                !PrivateDirectory.SameRealPath(@"D:\Data\Out", @"D:\Data\out", new[] { false, true }) &&
                !PrivateDirectory.SameRealPath(@"D:\Data\Out", @"D:\Data\Out\x", new[] { true, true, true }) &&
                !PrivateDirectory.SameRealPath(@"D:\Data\Out", @"D:\data\Out") &&
                !PrivateDirectory.SameRealPath(@"D:\Data\Out", null) &&
                PrivateDirectory.WalkRequestedPath(@"\\server\share\x", out stored) == PrivateDirectory.UnconfirmedPathError &&
                PrivateDirectory.WalkRequestedPath(Path.GetTempPath().TrimEnd('\\'), out stored) == null &&
                string.Equals(stored, Path.GetTempPath().TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        }

        // A junction whose name differs from its target only by case, inside a case-sensitive folder, is refused.
        private static bool CollectionOutput_case_only_junction_refused(StringBuilder sb)
        {
            return InPrivateTestFolder(root => {
                string folder = Directory.CreateDirectory(Path.Combine(root, "cs")).FullName;
                var start = new System.Diagnostics.ProcessStartInfo("fsutil.exe", "file setCaseSensitiveInfo \"" + folder + "\" enable")
                    { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
                int exit;
                using (var process = System.Diagnostics.Process.Start(start))
                {
                    process.StandardOutput.ReadToEnd();
                    process.StandardError.ReadToEnd();
                    process.WaitForExit();
                    exit = process.ExitCode;
                }
                if (exit != 0)
                {
                    sb.AppendLine("NOTE: case-sensitive folders unavailable (fsutil exit " + exit + "); case-only junction case skipped");
                    return true;
                }
                string real = Directory.CreateDirectory(Path.Combine(folder, "data")).FullName;
                string link = Path.Combine(folder, "Data");
                if (!MakeRawJunction(link, real, sb)) return false;
                try
                {
                    string message = RefusedOutputMessage(Path.Combine(link, "IR_Output_CASE-C"));
                    if (message == PrivateDirectory.LinkedPathError && Directory.GetFileSystemEntries(real).Length == 0 &&
                        RefusedOutputMessage(Path.Combine(real, "IR_Output_CASE-R")) == null)
                        return true;
                    sb.AppendLine("NOTE: case-only junction: " + (message ?? "accepted"));
                    return false;
                }
                finally
                {
                    try { RemoveDirectoryRaw(@"\\?\" + link); } catch { }
                }
            });
        }
    }
}
#endif
