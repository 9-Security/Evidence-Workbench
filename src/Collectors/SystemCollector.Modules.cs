using System;
using System.IO;
using System.Diagnostics;
using System.Collections.Generic;
using System.Text;
using System.Linq;
using IR_Collect.Utils;
namespace IR_Collect.Collectors
{
    public static partial class SystemCollector
    {
        internal const string ModuleHeader = "PID,ProcessName,ProcessPath,ModulePath,ModuleName,SHA256,SignatureStatus,Signer,FileVersion,CompanyName";
        internal enum ModuleAction { Truncate, Error, System, Large, Budget, Hash }
        internal enum ModulePathClass { Local, Remote, Redirected }
        private static readonly object DriveResolutionLock = new object();
        private static readonly Dictionary<string, string> DriveResolutions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string name, StringBuilder target, int length);
        private static string ResolveModuleDrive(string root)
        {
            lock (DriveResolutionLock)
            {
                string value;
                if (DriveResolutions.TryGetValue(root, out value)) return value;
                var target = new StringBuilder(32768);
                value = QueryDosDevice(root.Substring(0, 2), target, target.Capacity) == 0 ? null : target.ToString();
                DriveResolutions[root] = value;
                return value;
            }
        }
        internal static bool IsRemoteModulePath(string path) { return ClassifyModulePath(path) == ModulePathClass.Remote; }
        internal static bool IsRemoteModulePath(string path, Func<string, DriveType> driveType) { return ClassifyModulePath(path, driveType, ResolveModuleDrive) == ModulePathClass.Remote; }
        internal static bool IsRemoteModulePath(string path, Func<string, DriveType> driveType, Func<string, string> resolveDrive) { return ClassifyModulePath(path, driveType, resolveDrive) == ModulePathClass.Remote; }
        internal static ModulePathClass ClassifyModulePath(string path) { return ClassifyModulePath(path, root => new DriveInfo(root).DriveType, ResolveModuleDrive); }
        internal static string ModulePathReadStatus(string path) { var kind = ClassifyModulePath(path); return kind == ModulePathClass.Local ? null : kind + "-NotRead"; }
        internal static ModulePathClass ClassifyModulePath(string path, Func<string, DriveType> driveType, Func<string, string> resolveDrive)
        {
            string normalized;
            try { normalized = CanonicalizeBinaryPath(path ?? ""); } catch { return ModulePathClass.Redirected; }
            try
            {
                for (int hop = 0; hop <= 8; hop++)
                {
                    if (normalized.StartsWith(@"\Device\Mup", StringComparison.OrdinalIgnoreCase) || normalized.StartsWith(@"\Device\LanmanRedirector", StringComparison.OrdinalIgnoreCase) || normalized.StartsWith(@"\Device\WebDav", StringComparison.OrdinalIgnoreCase) || normalized.StartsWith(@"\??\UNC\", StringComparison.OrdinalIgnoreCase) || normalized.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase) || normalized.StartsWith(@"\\.\UNC\", StringComparison.OrdinalIgnoreCase)) return ModulePathClass.Remote;
                    if (normalized.StartsWith(@"\\.\") || normalized.StartsWith(@"\\?\")) return ModulePathClass.Redirected;
                    if (normalized.StartsWith(@"\\") || normalized.Contains("://")) return ModulePathClass.Remote;
                    if (normalized.Length < 3 || !char.IsLetter(normalized[0]) || normalized[1] != ':' || normalized[2] != '\\') return ModulePathClass.Redirected;
                    string root = normalized.Substring(0, 3);
                    string target = resolveDrive(root);
                    if (string.IsNullOrEmpty(target)) return ModulePathClass.Redirected;
                    if (target.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase) && target.Length >= 7 && target[5] == ':' && target[6] == '\\')
                    {
                        if (hop == 8) return ModulePathClass.Redirected;
                        normalized = CanonicalizeBinaryPath(target.Substring(4).TrimEnd('\\') + @"\" + normalized.Substring(3));
                        continue;
                    }
                    if (target.StartsWith(@"\Device\HarddiskVolume", StringComparison.OrdinalIgnoreCase) || target.StartsWith(@"\Device\CdRom", StringComparison.OrdinalIgnoreCase))
                    {
                        DriveType type = driveType(root);
                        return type == DriveType.Network ? ModulePathClass.Remote : type == DriveType.Fixed || type == DriveType.Removable || type == DriveType.CDRom ? ModulePathClass.Local : ModulePathClass.Redirected;
                    }
                    normalized = target;
                }
            }
            catch { }
            return ModulePathClass.Redirected;
        }
        internal static bool IsRedirectedModulePath(string path, Func<string, FileAttributes> attributes)
        {
            string root = Path.GetPathRoot(path);
            if (string.IsNullOrEmpty(root)) throw new IOException("Missing module root");
            string current = root;
            if ((attributes(current) & FileAttributes.ReparsePoint) != 0) return true;
            foreach (string component in path.Substring(root.Length).Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
            {
                current = Path.Combine(current, component);
                if ((attributes(current) & FileAttributes.ReparsePoint) != 0) return true;
            }
            return false;
        }
        internal static bool ParseModuleReparse(byte[] b, out string target, out bool relative, out bool mount)
        {
            target = null; relative = false; mount = false;
            if (b == null || b.Length < 8 || b.Length > 16384) return false;
            uint tag = BitConverter.ToUInt32(b, 0);
            int end = 8 + BitConverter.ToUInt16(b, 4);
            if (end > b.Length) return false;
            if (!ModuleNameSurrogate(tag)) return true;
            mount = tag == 0xA0000003;
            if (!mount && tag != 0xA000000C) return false;
            int start = mount ? 16 : 20;
            if (end < start) return false;
            int offset = BitConverter.ToUInt16(b, 8), length = BitConverter.ToUInt16(b, 10);
            int printOffset = BitConverter.ToUInt16(b, 12), printLength = BitConverter.ToUInt16(b, 14);
            if ((offset | length | printOffset | printLength) % 2 != 0 || length == 0 || start + offset + length > end || start + printOffset + printLength > end) return false;
            if (!mount) { uint flags = BitConverter.ToUInt32(b, 16); if (flags > 1) return false; relative = flags == 1; }
            target = Encoding.Unicode.GetString(b, start + offset, length);
            return target.IndexOf('\0') < 0;
        }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct ModuleTagInfo { public uint Attributes, Tag; }
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(Microsoft.Win32.SafeHandles.SafeFileHandle h, int kind, out ModuleTagInfo info, uint size);
        internal static bool ModuleNameSurrogate(uint tag) { return (tag & 0x20000000) != 0; }
        private static ModuleTagInfo ModuleTag(Microsoft.Win32.SafeHandles.SafeFileHandle h)
        {
            ModuleTagInfo info;
            if (!GetFileInformationByHandleEx(h, 9, out info, 8)) throw new IOException("Module attributes unavailable");
            return info;
        }
        internal static string ResolveModulePath(string path, Func<string, FileAttributes> attributes, Func<string, byte[]> read, Func<string, bool> remote)
        {
            int hops = 0;
            while (true)
            {
                if (remote(path)) return null;
                string root = Path.GetPathRoot(path), current = root;
                if (string.IsNullOrEmpty(root)) return null;
                string[] parts = path.Substring(root.Length).Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
                bool restart = false;
                for (int i = -1; i < parts.Length; i++)
                {
                    if (i >= 0) current = Path.Combine(current, parts[i]);
                    if ((attributes(current) & FileAttributes.ReparsePoint) == 0) continue;
                    string target; bool relative, mount;
                    try { if (!ParseModuleReparse(read(current), out target, out relative, out mount)) return null; }
                    catch { return null; }
                    if (target == null) continue;
                    if (++hops > 8) return null;
                    if (mount && System.Text.RegularExpressions.Regex.IsMatch(target, @"^\\\?\?\\Volume\{[0-9a-fA-F-]{36}\}\\$")) continue;
                    if (target.StartsWith(@"\??\", StringComparison.Ordinal)) target = target.Substring(4);
                    if (relative)
                    {
                        if (target.StartsWith(@"\") || target.StartsWith("/") || target.Contains(":")) return null;
                        target = IR_Collect.Analysis.GuidedHuntPack.NormalizeModulePath(Path.GetDirectoryName(current) + @"\" + target);
                    }
                    if (remote(target)) return null;
                    for (int j = i + 1; j < parts.Length; j++) target = Path.Combine(target, parts[j]);
                    path = target; restart = true; break;
                }
                if (!restart) return path;
            }
        }
        private static string ResolveModulePath(string path)
        {
            byte[] reparse = null;
            return ResolveModulePath(path, p => {
                string status;
                p = CanonicalizeBinaryPath(p);
                using (var h = OpenModuleHandle(p, true, out status))
                {
                    if (h == null) throw new PathReadException(status);
                    var info = ModuleTag(h);
                    reparse = null;
                    if ((info.Attributes & 0x400) != 0)
                    {
                        if (!ModuleNameSurrogate(info.Tag))
                        {
                            reparse = new byte[8];
                            Array.Copy(BitConverter.GetBytes(info.Tag), reparse, 4);
                            return (FileAttributes)info.Attributes;
                        }
                        reparse = new byte[16384]; uint count;
                        if (!IR_Collect.MFT.NativeMethods.ModuleDeviceIoControl(h, 0x900A8, IntPtr.Zero, 0, reparse, (uint)reparse.Length, out count, IntPtr.Zero)) throw new IOException("Reparse read failed");
                        Array.Resize(ref reparse, (int)count);
                    }
                    return (FileAttributes)info.Attributes;
                }
            }, p => reparse, p => { string classification = ModulePathReadStatus(p); if (classification != null) throw new PathReadException(classification); return false; });
        }
        internal static bool ValidModuleFinalPath(string path)
        {
            return path != null && System.Text.RegularExpressions.Regex.IsMatch(path, @"^\\Device\\(?:HarddiskVolume|CdRom)[0-9]+\\", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        }
        internal static string ModuleOpenStatus(uint status) { return status == 0xC000050B ? "Redirected-NotRead" : status == 0xC0000034 || status == 0xC000003A ? "Missing" : "Unreadable"; }
        private static string ModuleFinalPath(Microsoft.Win32.SafeHandles.SafeFileHandle handle)
        {
            var b = new StringBuilder(32768);
            uint n = IR_Collect.MFT.NativeMethods.GetFinalPathNameByHandleW(handle, b, (uint)b.Capacity, 2);
            return n > 0 && n < b.Capacity ? b.ToString() : null;
        }
        internal static bool TryGetModuleNtVolumePrefix(Microsoft.Win32.SafeHandles.SafeFileHandle handle, out string volumePrefix)
        {
            volumePrefix = null;
            if (handle == null || handle.IsInvalid) return false;
            string finalPath = ModuleFinalPath(handle);
            if (!ValidModuleFinalPath(finalPath)) return false;
            int thirdSlash = finalPath.IndexOf('\\', 8);
            if (thirdSlash <= 8) return false;
            volumePrefix = finalPath.Substring(0, thirdSlash + 1);
            return true;
        }
        internal static bool UnsafeWin32Segment(string part)
        {
            if (part == "." || part == "..") return false;
            string basename = part.Split('.', ':')[0].TrimEnd(' ');
            return part.EndsWith(".") || part.EndsWith(" ") || System.Text.RegularExpressions.Regex.IsMatch(basename, @"^(CON|NUL|AUX|PRN|CONIN\$|CONOUT\$|COM[0-9\u00B9\u00B2\u00B3]|LPT[0-9\u00B9\u00B2\u00B3])$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        }
        private sealed class PathReadException : IOException
        {
            internal readonly string Status;
            internal PathReadException(string status) : base(status) { Status = status; }
        }
        internal static string CanonicalizeBinaryPath(string path)
        {
            path = NormalizeObservedModulePath(path);
            if (path != null && path.Length >= 3 && char.IsLetter(path[0]) && path[1] == ':' && path[2] == '\\')
            {
                var parts = new List<string>();
                foreach (string part in path.Substring(3).Split('\\'))
                {
                    if (part == "." || part.Length == 0) continue;
                    if (part == "..") { if (parts.Count > 0) parts.RemoveAt(parts.Count - 1); }
                    else { if (UnsafeWin32Segment(part)) throw new PathReadException("Redirected-NotRead"); parts.Add(part); }
                }
                return path.Substring(0, 2) + @"\" + string.Join(@"\", parts);
            }
            return path;
        }
        internal static bool ValidateLocalFolder(string path, out string status)
        {
            return ValidateLocalFolder(path, out status, ModulePathReadStatus, delegate(string candidate) {
                string nativeStatus;
                return ValidateLocalFolderNative(candidate, out nativeStatus) ? null : nativeStatus;
            });
        }
        internal static bool ValidateLocalFolder(string path, out string status, Func<string, string> classify, Func<string, string> probe)
        {
            try
            {
                status = classify(path);
                if (status != null) return false;
                status = probe(CanonicalizeBinaryPath(path));
                return status == null;
            }
            catch (Exception ex) { status = ModuleReadFailure(ex); return false; }
        }
        internal static bool IsReparseDirectory(FileAttributes attributes)
        {
            bool rejected = (attributes & FileAttributes.ReparsePoint) != 0;
            if (rejected) RecordFolderRejection("Redirected-NotRead");
            return rejected;
        }
        private static bool ValidateLocalFolderNative(string path, out string status)
        {
            status = "Redirected-NotRead";
            try
            {
                status = ModulePathReadStatus(path); if (status != null) return false;
                path = CanonicalizeBinaryPath(path);
                uint result;
                using (var direct = OpenModuleHandle(path, true, out status, out result))
                {
                    if (direct != null && (ModuleTag(direct).Attributes & 0x10) == 0) { status = "Unreadable"; return false; }
                    if (direct != null && (ModuleTag(direct).Attributes & 0x10) != 0 && !ModuleNameSurrogate(ModuleTag(direct).Tag)) return true;
                    if (direct == null && !ModuleNeedsWalk(result)) return false;
                }
                string resolved = ResolveModulePath(path);
                if (resolved == null) { status = "Redirected-NotRead"; return false; }
                using (var h = OpenModuleHandle(resolved, true, out status))
                {
                    if (h == null) return false;
                    if ((ModuleTag(h).Attributes & 0x10) == 0) { status = "Unreadable"; return false; }
                    if ((ModuleTag(h).Attributes & 0x10) != 0 && !ModuleNameSurrogate(ModuleTag(h).Tag)) return true;
                }
            }
            catch (Exception ex) { status = ModuleReadFailure(ex); return false; }
            status = "Redirected-NotRead";
            return false;
        }
        internal static int FolderRejections;
        internal static void RecordFolderRejection(string status)
        {
            if (status != "Missing") FolderRejections++;
        }
        internal sealed class FolderWarnings : IDisposable
        {
            private int rejected;
            internal bool Accept(string path)
            {
                string status;
                if (ValidateLocalFolder(path, out status)) return true;
                RecordFolderRejection(status);
                if (status != "Missing" && ++rejected <= 20) Logger.Warning(status + ": skipped folder " + (path ?? "").Substring(0, Math.Min((path ?? "").Length, 200)));
                return false;
            }
            public void Dispose() { if (rejected > 20) Logger.Warning("Suppressed " + (rejected - 20) + " additional folder warnings."); }
        }
        internal static bool AcceptLocalFolder(string path)
        {
            string status;
            if (ValidateLocalFolder(path, out status)) return true;
                RecordFolderRejection(status);
            if (status != "Missing") Logger.Warning(status + ": skipped folder " + (path ?? "").Substring(0, Math.Min((path ?? "").Length, 200)));
            return false;
        }
        private static Microsoft.Win32.SafeHandles.SafeFileHandle OpenModuleFile(string path, out string status)
        { return OpenModuleFile(path, out status, false); }
        internal static Microsoft.Win32.SafeHandles.SafeFileHandle OpenModuleFile(string path, out string status, bool refuseLinks, bool throwOnSharingViolation = false, bool allowShareWrite = false)
        {
            path = CanonicalizeBinaryPath(path);
            uint result;
            var handle = OpenModuleHandle(path, false, out status, out result, false, allowShareWrite);
            if (throwOnSharingViolation && result == 0xC0000043) throw new System.IO.IOException("Sharing violation", unchecked((int)0x80070020));
            if (handle != null || !ModuleNeedsWalk(result)) return handle;
            if (refuseLinks) { status = "Redirected-NotRead"; return null; }
            string resolved = ResolveModulePath(path);
            if (resolved == null) { status = "Redirected-NotRead"; return null; }
            return OpenModuleHandle(resolved, false, out status, out result, false, allowShareWrite);
        }
        private static Microsoft.Win32.SafeHandles.SafeFileHandle OpenModuleHandle(string path, bool component, out string status)
        {
            uint result;
            return OpenModuleHandle(path, component, out status, out result);
        }
        internal static bool ModuleNeedsWalk(uint status) { return status == 0xC000050B; }
        // Win32 resolves "." and ".." in \\.\ paths above the drive letter (\\.\C:\..\UNC\h\s becomes \\.\UNC\h\s),
        // so a device-prefixed path is only treated as a drive path when nothing in it can be rewritten.
        private static bool HasWin32Rewrite(string rest)
        {
            if (rest.IndexOf('/') >= 0) return true;
            foreach (string segment in rest.Split('\\')) if (segment == "." || segment == "..") return true;
            return false;
        }
        internal static string NormalizeObservedModulePath(string path)
        {
            if (path == null) return null;
            if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + path.Substring(8);
            if (path.Length >= 7 && (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\\.\", StringComparison.Ordinal)) && char.IsLetter(path[4]) && path[5] == ':' && path[6] == '\\' && !HasWin32Rewrite(path.Substring(7))) return path.Substring(4);
            return path;
        }
        internal static Microsoft.Win32.SafeHandles.SafeFileHandle OpenModuleMetadata(string path, out string status)
        {
            uint result;
            return OpenModuleHandle(CanonicalizeBinaryPath(path), false, out status, out result, true);
        }
        internal static bool FinalPathMatches(string finalPath, string path)
        {
            if (finalPath == null || path == null || path.Length < 3 || path[1] != ':') return false;
            int volumeEnd = finalPath.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) ? finalPath.IndexOf('\\', 8) : -1;
            if (volumeEnd < 0) return false;
            return string.Equals(finalPath.Substring(volumeEnd).TrimEnd('\\'), path.Substring(2).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        }
        // NtCreateFile of <paramref name="name"/>, relative to <paramref name="root"/> when given. Returns null with the NTSTATUS on failure.
        private static Microsoft.Win32.SafeHandles.SafeFileHandle NtOpenModule(Microsoft.Win32.SafeHandles.SafeFileHandle root, string name, uint access, uint share, uint options, uint objectFlags, out uint result)
        {
            result = 0xC0000001;
            if (name == null || name.Length > 32766) return null;
            IntPtr text = IntPtr.Zero, unicode = IntPtr.Zero;
            bool added = false;
            try
            {
                if (root != null) root.DangerousAddRef(ref added);
                text = System.Runtime.InteropServices.Marshal.StringToHGlobalUni(name);
                var u = new IR_Collect.MFT.NativeMethods.ModuleUnicode { Length = (ushort)(name.Length * 2), MaximumLength = (ushort)(name.Length * 2 + 2), Buffer = text };
                unicode = System.Runtime.InteropServices.Marshal.AllocHGlobal(System.Runtime.InteropServices.Marshal.SizeOf(u));
                System.Runtime.InteropServices.Marshal.StructureToPtr(u, unicode, false);
                var a = new IR_Collect.MFT.NativeMethods.ModuleAttributes { Length = System.Runtime.InteropServices.Marshal.SizeOf(typeof(IR_Collect.MFT.NativeMethods.ModuleAttributes)), Root = root != null ? root.DangerousGetHandle() : IntPtr.Zero, Name = unicode, Flags = objectFlags };
                IR_Collect.MFT.NativeMethods.ModuleIo io;
                Microsoft.Win32.SafeHandles.SafeFileHandle h;
                result = IR_Collect.MFT.NativeMethods.NtCreateFile(out h, access, ref a, out io, IntPtr.Zero, 0, share, 1, options, IntPtr.Zero, 0);
                if (result == 0 && h != null && !h.IsInvalid) return h;
                if (h != null) h.Dispose();
                if (result == 0) result = 0xC0000001;
                return null;
            }
            finally
            {
                if (added) root.DangerousRelease();
                if (unicode != IntPtr.Zero) System.Runtime.InteropServices.Marshal.FreeHGlobal(unicode);
                if (text != IntPtr.Zero) System.Runtime.InteropServices.Marshal.FreeHGlobal(text);
            }
        }
        private static Microsoft.Win32.SafeHandles.SafeFileHandle OpenModuleHandleRaw(string path, bool component, out string status, out uint result, bool metadataOnly, bool allowShareWrite, uint objectFlags)
        {
            status = "Unreadable";
            uint share = (component || metadataOnly) ? 7u : (allowShareWrite ? 3u : 1u);
            var h = NtOpenModule(null, @"\??\" + path, (component || metadataOnly) ? 0x100080u : 0x80100000u, share, component ? 0x204020u : 0x60u, objectFlags, out result);
            if (h == null) { if (result != 0xC0000001) status = ModuleOpenStatus(result); return null; }
            try { if (!ValidModuleFinalPath(ModuleFinalPath(h) + (component ? @"\" : "")) || (!component && ModuleNameSurrogate(ModuleTag(h).Tag))) { status = "Redirected-NotRead"; h.Dispose(); return null; } }
            catch { h.Dispose(); throw; }
            return h;
        }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        internal struct ModuleIdentity
        {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
            internal string Key(long size) { return Volume + ":" + IndexHigh + ":" + IndexLow + ":" + Write.dwHighDateTime + ":" + Write.dwLowDateTime + ":" + size; }
        }
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle handle, out ModuleIdentity info);
        internal static bool TryGetModuleHandleMetadata(Microsoft.Win32.SafeHandles.SafeFileHandle handle, out long size, out DateTime writeUtc)
        {
            uint attributes;
            uint numberOfLinks;
            return TryGetModuleHandleMetadata(handle, out size, out writeUtc, out attributes, out numberOfLinks);
        }
        internal static bool TryGetModuleHandleMetadata(Microsoft.Win32.SafeHandles.SafeFileHandle handle, out long size, out DateTime writeUtc, out uint attributes)
        {
            uint numberOfLinks;
            return TryGetModuleHandleMetadata(handle, out size, out writeUtc, out attributes, out numberOfLinks);
        }
        internal static bool TryGetModuleHandleMetadata(Microsoft.Win32.SafeHandles.SafeFileHandle handle, out long size, out DateTime writeUtc, out uint attributes, out uint numberOfLinks)
        {
            size = -1L;
            writeUtc = DateTime.MinValue;
            attributes = 0u;
            numberOfLinks = 0u;
            if (handle == null || handle.IsInvalid) return false;
            ModuleIdentity info;
            if (!GetFileInformationByHandle(handle, out info)) return false;
            attributes = info.Attributes;
            numberOfLinks = info.Links;
            size = ((long)info.SizeHigh << 32) | (long)info.SizeLow;
            long ft = ((long)(uint)info.Write.dwHighDateTime << 32) | (long)(uint)info.Write.dwLowDateTime;
            if (ft > 0L)
            {
                try { writeUtc = DateTime.FromFileTimeUtc(ft); }
                catch (ArgumentOutOfRangeException) { writeUtc = DateTime.MinValue; }
            }
            return size >= 0L;
        }
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        internal struct ModuleFileId { public ulong Volume, Low, High; }
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(Microsoft.Win32.SafeHandles.SafeFileHandle h, int kind, out ModuleFileId info, uint size);
        internal static string BoundModuleSigner(string value) { return value != null && value.Length > 512 ? value.Substring(0, 509) + "..." : value; }
        internal static string ModuleCacheKey(string finalPath, ModuleFileId id, ModuleIdentity info, long size)
        {
            if (!ValidModuleFinalPath(finalPath) || IR_Collect.Analysis.GuidedHuntPack.HasModuleStream(finalPath)) return null;
            return finalPath.ToUpperInvariant() + ":" + id.High + ":" + id.Low + ":" + info.Write.dwHighDateTime + ":" + info.Write.dwLowDateTime + ":" + size;
        }
        internal static string HashModuleStream(Stream stream, long expectedSize)
        {
            stream.Seek(0, SeekOrigin.Begin);
            long count = 0;
            byte[] buffer = new byte[65536];
            using (var sha = System.Security.Cryptography.SHA256.Create())
            {
                int n;
                while ((n = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    count += n;
                    if (count > expectedSize) throw new IOException("Module size changed");
                    sha.TransformBlock(buffer, 0, n, buffer, 0);
                }
                if (count != expectedSize) throw new IOException("Module size changed");
                sha.TransformFinalBlock(buffer, 0, 0);
                return BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
            }
        }
        internal static string ModuleReadFailure(Exception ex)
        {
            if (ex is PathReadException) return ((PathReadException)ex).Status;
            return ex is FileNotFoundException || ex is DirectoryNotFoundException ? "Missing" : "Unreadable";
        }
        internal static string[] ModuleVersion(string path, bool system, long size,
            Dictionary<string, string[]> cache, Func<string, string[]> read)
        {
            if (system || size < 0 || size > (ModulePriority(path, false) == 0 ? PriorityModuleSizeLimit : ModuleSizeLimit)) return new[] { "", "" };
            string[] value;
            if (!cache.TryGetValue(path, out value))
            {
                value = new[] { "", "" };
                cache[path] = value; // Cache failures as well: never repeatedly probe a path.
                value = read(path);
                cache[path] = value;
            }
            return value;
        }
        internal static void WriteModuleHeader(TextWriter writer) { writer.WriteLine(ModuleHeader); }
        internal static void WriteModuleRow(TextWriter writer, params string[] fields)
        {
            if (fields.Length > 3) fields[3] = NormalizeObservedModulePath(fields[3]);
            for (int i = 0; i < fields.Length; i++) fields[i] = CsvUtils.EscapeField(fields[i]);
            writer.WriteLine(string.Join(",", fields));
        }
        internal static string ModuleCoverageNote = "";
        internal static bool ModuleCoverageGap;
        internal const long ModuleSizeLimit = 50L * 1024 * 1024, ModuleByteLimit = 2L * 1024 * 1024 * 1024;
        internal static bool ValidModuleHash(string hash) { return hash != null && System.Text.RegularExpressions.Regex.IsMatch(hash, @"\A[0-9a-fA-F]{64}\z"); }
        internal static bool ModuleBytesFit(long used, long size) { return size >= 0 && size <= ModuleByteLimit - used; }
        internal static int ModulePriority(string path, bool signed) { return IR_Collect.Analysis.GuidedHuntPack.IsModuleWritableLocation(path) ? 0 : signed ? 1 : 2; }
        internal const long PriorityModuleSizeLimit = 256L * 1024 * 1024;
        internal const int ModuleRowLimit = 200000, ModuleHashLimit = 5000;
        internal static bool IsSystemModule(string path, string windows)
        {
            if (IR_Collect.Analysis.GuidedHuntPack.HasModuleStream(path) || IR_Collect.Analysis.GuidedHuntPack.IsWritableWindowsModulePath(path, windows)) return false;
            return UnderModuleFolder(path, Path.Combine(windows, "System32")) ||
            UnderModuleFolder(path, Path.Combine(windows, "SysWOW64")) ||
            UnderModuleFolder(path, Path.Combine(windows, "WinSxS")) ||
            UnderModuleFolder(path, Path.Combine(windows, @"Microsoft.NET\assembly")) ||
            IR_Collect.Analysis.GuidedHuntPack.NormalizeModulePath(path).StartsWith(windows.TrimEnd('\\') + @"\assembly\NativeImages_", StringComparison.OrdinalIgnoreCase);
        }
        internal static bool UnderModuleFolder(string path, string folder)
        {
            try
            {
                return IR_Collect.Analysis.GuidedHuntPack.NormalizeModulePath(path).StartsWith(IR_Collect.Analysis.GuidedHuntPack.NormalizeModulePath(folder).TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }
        internal static ModuleAction ModuleDecision(int rows, bool system, long size, bool cached, int hashes, bool error, int priority = 2)
        {
            if (rows >= ModuleRowLimit) return ModuleAction.Truncate;
            if (error) return ModuleAction.Error;
            if (system) return ModuleAction.System;
            if (size > (priority == 0 ? PriorityModuleSizeLimit : ModuleSizeLimit)) return ModuleAction.Large;
            if (!cached && hashes >= ModuleHashLimit) return ModuleAction.Budget;
            return ModuleAction.Hash;
        }
        internal static bool RetryModuleSnapshot(Func<int> attempt)
        {
            for (int i = 0; i < 4; i++)
            {
                int error = attempt();
                if (error == 0) return true;
                if (error != 24) return false; // ERROR_BAD_LENGTH
            }
            return false;
        }
        internal static bool ModuleOmissions(int denied, int unknown, int failed) { return denied > 0 || unknown > 0 || failed > 0; }
        internal static bool ModuleAccessDenied(int error) { return error == 5; }
        internal static bool AcceptModulePid(int pid, uint owner) { return pid != 0 && pid != 4 && owner == (uint)pid; }
        internal static string ExpandModuleLongPath(string path, Func<string, string> expand)
        {
            if (string.IsNullOrEmpty(path) || !path.Contains("~")) return path;
            try { string value = expand(path); return string.IsNullOrEmpty(value) ? path : value; } catch { return path; }
        }
        private static string LongModulePath(string path, Microsoft.Win32.SafeHandles.SafeFileHandle handle)
        {
            var buffer = new StringBuilder(32768);
            uint length = IR_Collect.MFT.NativeMethods.GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, 0);
            return length > 0 && length < buffer.Capacity ? IR_Collect.Analysis.GuidedHuntPack.NormalizeModulePath(buffer.ToString()) : path;
        }
        private static List<string[]> SnapshotModules(int pid, int limit)
        {
            if (pid == 0 || pid == 4) return new List<string[]>();
            List<string[]> result = null;
            int lastError = 0;
            bool ok = RetryModuleSnapshot(delegate
            {
                var entries = new List<string[]>();
                using (var snapshot = IR_Collect.MFT.NativeMethods.CreateToolhelp32Snapshot(0x08 | 0x10, (uint)pid))
                {
                    if (snapshot.IsInvalid) return lastError = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    var entry = new IR_Collect.MFT.NativeMethods.ModuleEntry();
                    entry.Size = (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(IR_Collect.MFT.NativeMethods.ModuleEntry));
                    if (!IR_Collect.MFT.NativeMethods.Module32FirstW(snapshot, ref entry))
                        return lastError = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    do
                    {
                        if (AcceptModulePid(pid, entry.ProcessId)) entries.Add(new[] { entry.Path, entry.Name, entry.Path.Length >= 259 ? "Unreadable" : "" });
                        if (entries.Count >= limit) { result = entries; return 0; }
                        entry.Size = (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(IR_Collect.MFT.NativeMethods.ModuleEntry));
                    } while (IR_Collect.MFT.NativeMethods.Module32NextW(snapshot, ref entry));
                    int error = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    if (error != 18) return error;
                    result = entries;
                    return 0;
                }
            });
            if (!ok && ModuleAccessDenied(lastError)) throw new System.ComponentModel.Win32Exception(5);
            return ok ? result : null;
        }
        private static void CollectLoadedModules(string outputDir, Dictionary<string, ProcessBinaryMetadata> cache)
        {
            int wow64Enumerated = 0, wow64Failed = 0, snapshotFallbacks = 0, architectureUnknown = 0;
            int accessDenied = 0;
            int rows = 0, skipped = 0, errors = 0, failures = 0, remote = 0, redirected = 0;
            long bytes = 0;
            bool byteBudget = false;
            var pending = new List<string[]>();
            var targets = new Dictionary<string[], string>();
            var moduleCache = new Dictionary<string, ProcessBinaryMetadata>(StringComparer.OrdinalIgnoreCase);
            bool truncated = false, budget = false;
            ModuleCoverageGap = false;
            ModuleCoverageNote = "";
            var large = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (var writer = new StreamWriter(Path.Combine(outputDir, ArtifactNames.LoadedModulesCsv), false,
                    new UTF8Encoding(false)))
                {
                    WriteModuleHeader(writer);
                    Process[] processes = Process.GetProcesses();
                    try
                    {
                        foreach (Process process in processes)
                        {
                            if (truncated) break;
                            try
                            {
                                if (process.Id == 0 || process.Id == 4) continue;
                                bool wow64 = false;
                                IntPtr handle = IR_Collect.MFT.NativeMethods.OpenProcess(0x1000, false, (uint)process.Id);
                                if (handle != IntPtr.Zero)
                                {
                                    try { if (!IR_Collect.MFT.NativeMethods.IsWow64Process(handle, out wow64)) architectureUnknown++; }
                                    finally { IR_Collect.MFT.NativeMethods.CloseHandle(handle); }
                                }
                                else architectureUnknown++;
                                var modules = SnapshotModules(process.Id, ModuleRowLimit - rows + 1);
                                if (wow64) { if (modules == null) wow64Failed++; else wow64Enumerated++; }
                                if (modules == null)
                                {
                                    snapshotFallbacks++;
                                    modules = new List<string[]>();
                                    foreach (ProcessModule fallback in process.Modules)
                                    {
                                        modules.Add(new[] { fallback.FileName, fallback.ModuleName });
                                        if (modules.Count > ModuleRowLimit - rows) break;
                                    }
                                }
                                string processPath = "";
                                try { processPath = process.MainModule.FileName; } catch { }
                                foreach (string[] module in modules)
                                {
                                    if (rows >= ModuleRowLimit)
                                    {
                                        truncated = true;
                                        break;
                                    }
                                    string resolvedPath = null;
                                    string path = "", name = "", version = "", company = "";
                                    var metadata = new ProcessBinaryMetadata();
                                    bool system = false;
                                    try
                                    {
                                        path = module[0];
                                        name = module[1];
                                        path = NormalizeObservedModulePath(IR_Collect.Analysis.GuidedHuntPack.NormalizeModulePath(path));
                                        if (module.Length > 2 && module[2] == "Unreadable") { metadata.SignatureStatus = "Unreadable"; errors++; }
                                        else if (ModulePathReadStatus(path) != null)
                                        {
                                            metadata.SignatureStatus = ModulePathReadStatus(path);
                                            remote++;
                                        }
                                        else
                                        {
                                        resolvedPath = path;
                                        string originalPath = path;
                                        path = resolvedPath;
                                        system = IsSystemModule(path,
                                        Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows");
                                        if (string.Equals(originalPath, resolvedPath, StringComparison.OrdinalIgnoreCase)) originalPath = path;
                                        resolvedPath = path;
                                        path = originalPath;
                                        }
                                    }
                                    catch (Exception ex) { errors++; metadata.SignatureStatus = ModuleReadFailure(ex); path = module[0]; }
                                    string[] fields =
                                    {
                                        process.Id.ToString(), process.ProcessName, processPath, path, name,
                                        metadata.Hash, metadata.SignatureStatus, metadata.Signer, version, company
                                    };
                                    pending.Add(fields);
                                    targets[fields] = resolvedPath ?? path;
                                    rows++;
                                }
                            }
                            catch (System.ComponentModel.Win32Exception ex)
                            {
                                if (ModuleAccessDenied(ex.NativeErrorCode)) accessDenied++; else skipped++;
                            }
                            catch
                            {
                                skipped++;
                            }
                        }
                    }
                    finally
                    {
                        foreach (Process process in processes) process.Dispose();
                    }
                    foreach (var fields in pending.OrderBy(f => { ProcessBinaryMetadata m; return ModulePriority(targets[f], cache.TryGetValue(f[2], out m) && (m.SignatureStatus == "Signed-Trusted" || m.SignatureStatus == "Signed" || m.SignatureStatus == "Valid")); }).ThenBy(f => f[3], StringComparer.OrdinalIgnoreCase))
                    {
                        string path = targets[fields];
                        if (fields[6] == "Unreadable" || fields[6] == "Missing" || fields[6] == "Remote-NotRead" || fields[6] == "Redirected-NotRead") continue;
                        if (IsSystemModule(path, Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows")) continue;
                        try
                        {
                            string openStatus;
                            using (var held = OpenModuleFile(path, out openStatus))
                            {
                            if (held == null) { fields[6] = openStatus; if (openStatus == "Redirected-NotRead") redirected++; else errors++; continue; }
                            path = LongModulePath(path, held);
                            fields[3] = NormalizeObservedModulePath(path);
                            if (IsSystemModule(path, Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows")) continue;
                            long size;
                            if (!IR_Collect.MFT.NativeMethods.GetFileSizeEx(held, out size)) throw new IOException("Module size unavailable");
                            ProcessBinaryMetadata metadata;
                            ModuleIdentity identity;
                            if (!GetFileInformationByHandle(held, out identity)) throw new IOException("Module identity unavailable");
                            ModuleFileId fileId;
                            string cacheKey = null;
                            try { if (!IR_Collect.Analysis.GuidedHuntPack.HasModuleStream(path) && GetFileInformationByHandleEx(held, 18, out fileId, 24)) cacheKey = ModuleCacheKey(ModuleFinalPath(held), fileId, identity, size); }
                            catch (EntryPointNotFoundException) { }
                            metadata = null;
                            bool cached = cacheKey != null && moduleCache.TryGetValue(cacheKey, out metadata);
                            var decision = ModuleDecision(0, false, size, cached, paths.Count, false, ModulePriority(path, false));
                            if (decision == ModuleAction.Large) { large.Add(path); fields[6] = "no hash (size limit)"; }
                            else if (decision == ModuleAction.Budget) { budget = true; fields[6] = "no hash (budget)"; }
                            else if (!cached && !ModuleBytesFit(bytes, size)) { byteBudget = true; fields[6] = "no hash (budget)"; }
                            else
                            {
                                if (!cached) { bytes += size; paths.Add(cacheKey ?? path); }
                                if (!cached)
                                {
                                    metadata = new ProcessBinaryMetadata();
                                    metadata.SignatureStatus = SignatureHelper.GetModuleSignatureStatus(path, held, out metadata.Signer);
                                    using (var stream = new FileStream(held, FileAccess.Read))
                                        metadata.Hash = HashModuleStream(stream, size);
                                    if (cacheKey != null) moduleCache[cacheKey] = metadata;
                                }
                                fields[5] = metadata.Hash; fields[6] = metadata.SignatureStatus; fields[7] = BoundModuleSigner(metadata.Signer);
                                if (!ValidModuleHash(fields[5])) fields[6] = "Unreadable";
                            }
                            }
                        }
                        catch (Exception ex) { errors++; fields[6] = ModuleReadFailure(ex); }
                        if (!ValidModuleHash(fields[5])) failures++;
                    }
                    foreach (var fields in pending) WriteModuleRow(writer, fields);
                }
            }
            catch
            {
                skipped++;
            }
            ModuleCoverageGap = ModuleOmissions(accessDenied, architectureUnknown, wow64Failed) || redirected > 0 || remote > 0 || failures > 0 || byteBudget || errors > 0 || skipped > 0 || large.Count > 0 || truncated || budget;
            ModuleCoverageNote = "Loaded modules: skipped processes=" + skipped + "; access denied (not elevated/protected)=" + accessDenied + "; rows truncated=" + truncated +
            "; WOW64 enumerated=" + wow64Enumerated + "; WOW64 failed=" + wow64Failed + "; snapshot fallbacks=" + snapshotFallbacks + "; architecture unknown=" + architectureUnknown + "; remote modules not read=" + remote + "; redirected modules not read=" + redirected + "; hash failures=" + failures + "; hash bytes=" + bytes + "; hash byte budget=" + ModuleByteLimit + "; hash byte budget reached=" + byteBudget + "; hash budget reached=" + budget + "; files too large=" + large.Count + "; module errors=" + errors + "; rows=" + rows;
        }
    }
}
