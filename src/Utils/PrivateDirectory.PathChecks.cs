using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Utils
{
    internal static partial class PrivateDirectory
    {
        internal const string LinkedPathError =
            "The output path passes through a link or junction; run the tool from a real folder path.";
        internal const string UnconfirmedPathError =
            "The output folder's real path could not be confirmed; run the tool from a local NTFS folder with a drive letter.";
        internal const string LoopbackError =
            "The output path points back to this computer over the network; use the local path.";
        internal const string NetworkOutputWarning = "Network output: links and permissions are not verified.";
        internal const string RewrittenNameError =
            "The output path has a folder name that Windows rewrites (trailing dot or space, or a device name); run the tool from a real folder path.";

        /// <summary>An output path refused before any collector runs; the message carries no path.</summary>
        internal sealed class OutputPathRefusedException : IOException
        {
            internal OutputPathRefusedException(string message) : base(message) { }
        }

        /// <summary>
        /// Refuses a path with a segment that Win32 normalization rewrites (trailing dot or space, device names):
        /// a later path-based write could land in a look-alike folder.
        /// </summary>
        internal static void RefuseRewrittenNames(string path)
        {
            foreach (string part in path.Split('\\', '/'))
            {
                if (part.Length == 0 || part == "?" || (part.Length == 2 && part[1] == ':')) continue;
                if (!IR_Collect.Collectors.SystemCollector.UnsafeWin32Segment(part)) continue;
                Logger.Warning(RewrittenNameError + " " + HandleTreeDelete.SafeText(path));
                throw new OutputPathRefusedException(RewrittenNameError);
            }
        }

        // Collectors, reg save and esentutl write by path string, and the held handle locks the real parents but not
        // a link the requested path passes through. A local output folder is therefore refused, and removed through the
        // handle while it is still empty, when any component of the requested path is a name-surrogate reparse point
        // or the real path read from the handle is not exactly the requested one (as stored on disk). The real path is
        // never used instead: normalizing it again can rewrite names (X. -> X).
        private static void RefuseLinkedPath(SafeFileHandle handle, string path)
        {
            string final = HandleTreeDelete.FinalPath(handle, 0, false);
            string stored = null;
            bool[] exact = null;
            string problem = final == null ? UnconfirmedPathError : WalkRequestedPath(path, out stored, out exact);
            if (problem == null && !SameRealPath(final, stored, exact)) problem = LinkedPathError;
            if (problem == null) return;
            Logger.Warning(problem + " " + HandleTreeDelete.SafeText(path) + " -> " + HandleTreeDelete.SafeText(final ?? "(unknown)"));
            PrivateOutputFile.TryDeleteByHandle(handle, "refused output folder");
            throw new OutputPathRefusedException(problem);
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct FindData
        {
            internal uint Attributes;
            internal uint CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
            internal uint SizeHigh, SizeLow;
            internal uint ReparseTag, Reserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] internal string FileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] internal string AlternateFileName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string name, out FindData data);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FindClose(IntPtr handle);

        [StructLayout(LayoutKind.Sequential)]
        private struct AttributeTagInfo { internal uint Attributes, ReparseTag; }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, out AttributeTagInfo info, uint size);

        internal static string WalkRequestedPath(string path, out string stored)
        {
            bool[] exact;
            return WalkRequestedPath(path, out stored, out exact);
        }

        /// <summary>
        /// Walks a drive-letter path from the volume root. Each component's own object is opened without following it
        /// (FILE_FLAG_OPEN_REPARSE_POINT, read-attributes only, no list permission needed on the parent) and refused
        /// when it is a name-surrogate reparse point (junction, symlink, mount point) or not a folder. Returns null and
        /// the path spelled as stored on disk (8.3 names expanded) where the parent can be listed; a component whose
        /// parent cannot be listed keeps the requested spelling and <paramref name="exact"/> is false for it, so it is
        /// compared case-insensitively. Otherwise returns the refusal text.
        /// </summary>
        internal static string WalkRequestedPath(string path, out string stored, out bool[] exact)
        {
            stored = null;
            exact = null;
            if (path == null || path.Length < 3 || !char.IsLetter(path[0]) || path[1] != ':' || path[2] != '\\')
                return UnconfirmedPathError;
            string[] parts = path.Substring(3).Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            var spelled = new System.Text.StringBuilder(path.Substring(0, 3));
            var exactParts = new bool[parts.Length];
            for (int i = 0; i < parts.Length; i++)
            {
                string component = @"\\?\" + spelled + parts[i];
                using (var handle = CreateFileW(component, 0x80, 7, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero))
                {
                    AttributeTagInfo info;
                    if (handle.IsInvalid ||
                        !GetFileInformationByHandleEx(handle, 9, out info, (uint)Marshal.SizeOf(typeof(AttributeTagInfo))))
                        return UnconfirmedPathError;
                    if ((info.Attributes & 0x400) != 0 && (info.ReparseTag & 0x20000000) != 0) return LinkedPathError;
                    if ((info.Attributes & 0x10) == 0) return UnconfirmedPathError;
                }
                FindData data;
                IntPtr find = FindFirstFileW(component, out data);
                string name = parts[i];
                if (find != new IntPtr(-1))
                {
                    FindClose(find);
                    if (!string.IsNullOrEmpty(data.FileName)) { name = data.FileName; exactParts[i] = true; }
                }
                spelled.Append(name).Append('\\');
            }
            stored = spelled.ToString().TrimEnd('\\');
            exact = exactParts;
            return null;
        }

        // Exact comparison; only the drive letter may differ in case.
        internal static bool SameRealPath(string final, string stored)
        {
            return SameRealPath(final, stored, null);
        }

        // Component by component: Ordinal where the stored spelling is known (exact[i] true or exact null), otherwise
        // case-insensitive; the drive letter is always compared case-insensitively.
        internal static bool SameRealPath(string final, string stored, bool[] exact)
        {
            if (final == null || stored == null || final.Length < 2 || stored.Length < 2) return false;
            if (char.ToUpperInvariant(final[0]) != char.ToUpperInvariant(stored[0]) || final[1] != stored[1]) return false;
            string[] a = final.Substring(2).Split('\\'), b = stored.Substring(2).Split('\\');
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++)
            {
                // a[0] and b[0] are the empty text before the root backslash; component k is at index k + 1.
                bool ordinal = exact == null || i == 0 || (i - 1 < exact.Length && exact[i - 1]);
                if (!string.Equals(a[i], b[i], ordinal ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase)) return false;
            }
            return true;
        }

        /// <summary>The host of a UNC path or of the share behind a mapped drive; "" when a mapped drive cannot be resolved; null for local paths.</summary>
        internal static string NetworkHost(string path)
        {
            return NetworkHost(path, IsRemote, MappedDriveTarget);
        }

        internal static string NetworkHost(string path, Func<string, bool> remoteDrive, Func<string, string> mappedTarget)
        {
            string rest = null;
            if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) rest = path.Substring(8);
            else if (path.StartsWith(@"\\", StringComparison.Ordinal))
            {
                if (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\\.\", StringComparison.Ordinal)) return null;
                rest = path.Substring(2);
            }
            else if (path.Length >= 2 && path[1] == ':' && remoteDrive(path))
            {
                string unc = mappedTarget(path.Substring(0, 2));
                return unc == null || !unc.StartsWith(@"\\", StringComparison.Ordinal) ? "" : NetworkHost(unc, remoteDrive, mappedTarget);
            }
            if (rest == null) return null;
            int slash = rest.IndexOf('\\');
            return slash < 0 ? rest : rest.Substring(0, slash);
        }

        [DllImport("mpr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int WNetGetConnectionW(string localName, System.Text.StringBuilder remoteName, ref int length);

        private static string MappedDriveTarget(string drive)
        {
            int length = 1024;
            var buffer = new System.Text.StringBuilder(length);
            return WNetGetConnectionW(drive, buffer, ref length) == 0 ? buffer.ToString() : null;
        }

        /// <summary>True for names of this computer: localhost, loopback addresses and this computer's own addresses, ".", the NetBIOS name, the DNS host name or FQDN.</summary>
        internal static bool IsLocalHostName(string host)
        {
            if (string.IsNullOrEmpty(host)) return false;
            string name = host.Trim();
            if (name == ".") return true;
            name = name.TrimEnd('.').ToLowerInvariant();
            if (name.StartsWith("[") && name.EndsWith("]")) name = name.Substring(1, name.Length - 2);
            if (name.Length == 0) return false;
            if (name == "localhost" || name.StartsWith("127.") || name == "0--1.ipv6-literal.net") return true;
            System.Net.IPAddress address;
            if (System.Net.IPAddress.TryParse(name, out address))
            {
                if (System.Net.IPAddress.IsLoopback(address)) return true;
                try
                {
                    foreach (System.Net.IPAddress own in System.Net.Dns.GetHostAddresses(System.Net.Dns.GetHostName()))
                        if (own.Equals(address)) return true;
                }
                catch (Exception) { }
                return false;
            }
            foreach (string own in OwnHostNames())
                if (string.Equals(name, own, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static List<string> OwnHostNames()
        {
            var names = new List<string>();
            try { names.Add(Environment.MachineName); } catch (Exception) { }
            try
            {
                string dns = System.Net.Dns.GetHostName();
                names.Add(dns);
                string domain = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().DomainName;
                if (!string.IsNullOrEmpty(domain)) names.Add(dns + "." + domain);
            }
            catch (Exception) { }
            return names;
        }

        /// <summary>Refuses a UNC path or mapped drive that points back to this computer (before anything is created).</summary>
        internal static void RefuseLoopback(string path)
        {
            string problem = LoopbackProblem(NetworkHost(path));
            if (problem == null) return;
            Logger.Warning(problem + " " + HandleTreeDelete.SafeText(path));
            throw new OutputPathRefusedException(problem);
        }

        /// <summary>Null for a local path or another host; the loopback text for this computer; the "could not be
        /// confirmed" text for a network drive whose share cannot be resolved ("" from <see cref="NetworkHost(string)"/>).</summary>
        internal static string LoopbackProblem(string host)
        {
            if (host == null) return null;
            if (host.Length == 0) return UnconfirmedPathError;
            return IsLocalHostName(host) ? LoopbackError : null;
        }
    }
}
