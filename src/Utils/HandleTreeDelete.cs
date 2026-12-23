using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Native = IR_Collect.MFT.NativeMethods;

namespace IR_Collect.Utils
{
    internal static class HandleTreeDelete
    {
        // DELETE, LIST_DIRECTORY, READ_ATTRIBUTES, WRITE_ATTRIBUTES, SYNCHRONIZE
        private const uint Access = 0x10000 | 1 | 0x80 | 0x100 | 0x100000;
        private const uint Share = 3; // read and write, never delete
#if INCLUDE_TESTS
        internal static Action<string> BeforeOpenChildForTest;
#endif
        [StructLayout(LayoutKind.Sequential)]
        private struct HandleInfo
        {
            internal FileAttributes Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME Creation, AccessTime, Write;
            internal uint VolumeSerialNumber, SizeHigh, SizeLow, NumberOfLinks, IndexHigh, IndexLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BasicInfo
        {
            internal long Creation, AccessTime, Write, Change;
            internal FileAttributes Attributes;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out HandleInfo info);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind,
            [In, Out] byte[] buffer, int size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind,
            ref uint disposition, int size);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind,
            ref BasicInfo info, int size);

        private static IOException Failure(string path, int error)
        {
            return new IOException(path + ": cleanup failed (Win32 " + error + ")");
        }

        /// <summary>Missing roots are ignored. On failure earlier deletions stand and the root remains.</summary>
        internal static void DeleteTree(string root)
        {
            string path = Path.GetFullPath(root);
            if (path.Length <= Path.GetPathRoot(path).Length) throw new IOException("Refusing volume root");
            path = path.TrimEnd('\\');
            string extended = path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path :
                path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path.Substring(2) : @"\\?\" + path;
            using (var handle = CreateFileW(extended, Access, Share, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero))
            {
                if (handle.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 2 || error == 3) return;
                    throw Failure(path, error);
                }
                HandleInfo info = Inspect(handle, path);
                if ((info.Attributes & FileAttributes.Directory) == 0)
                    throw new IOException(path + ": expected directory");
                DeleteDirectory(handle, path, info, 0, new byte[65536]);
            }
        }

        private static void CheckReparse(FileAttributes attributes, string path)
        {
            if ((attributes & FileAttributes.ReparsePoint) == 0) return;
            string message = path + ": reparse point in temporary folder; cleanup stopped, delete it by hand";
            Logger.Warning(message);
            throw new IOException(message);
        }

        private static HandleInfo Inspect(SafeFileHandle handle, string path)
        {
            HandleInfo info;
            if (!GetFileInformationByHandle(handle, out info))
                throw Failure(path, Marshal.GetLastWin32Error());
            CheckReparse(info.Attributes, path);
            return info;
        }

        private static void DeleteDirectory(SafeFileHandle parent, string path, HandleInfo info, int depth, byte[] buffer)
        {
            if (depth >= 256) throw new IOException(path + ": cleanup depth limit reached");
            foreach (string name in ListNames(parent, path, buffer))
            {
                string display = path + "\\" + name;
#if INCLUDE_TESTS
                var hook = BeforeOpenChildForTest;
                if (hook != null) hook(display);
#endif
                using (var child = OpenChild(parent, name, display))
                {
                    if (child == null) continue;
                    HandleInfo current = Inspect(child, display);
                    if (current.VolumeSerialNumber != info.VolumeSerialNumber)
                        throw new IOException(display + ": volume changed");
                    if ((current.Attributes & FileAttributes.Directory) != 0)
                        DeleteDirectory(child, display, current, depth + 1, buffer);
                    else DeleteEntry(child, display, current);
                }
            }
            DeleteEntry(parent, path, info);
        }

        private static List<string> ListNames(SafeFileHandle parent, string path, byte[] buffer)
        {
            var names = new List<string>();
            int kind = 15; // FileFullDirectoryRestartInfo
            while (true)
            {
                // The API supplies no byte count. Clear stale records and bound the last one by capacity.
                Array.Clear(buffer, 0, buffer.Length);
                if (!GetFileInformationByHandleEx(parent, kind, buffer, buffer.Length))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 18) return names;
                    throw Failure(path, error);
                }
                kind = 14; // FileFullDirectoryInfo
                ParseNames(buffer, path, names);
            }
        }

        private static void ParseNames(byte[] data, string path, List<string> names)
        {
            // FILE_FULL_DIR_INFO: NextEntryOffset 0, attributes 56, name bytes 60, UTF-16 name 68.
            const int header = 68;
            for (int offset = 0; ; )
            {
                int left = data.Length - offset;
                if (left < header) throw new IOException(path + ": truncated directory record");
                uint next = BitConverter.ToUInt32(data, offset);
                uint length = BitConverter.ToUInt32(data, offset + 60);
                if (next != 0 && (next < header || next > left - header || next % 8 != 0))
                    throw new IOException(path + ": invalid directory offset");
                int size = next == 0 ? left : (int)next;
                if (length == 0 || length % 2 != 0 || length > size - header)
                    throw new IOException(path + ": invalid directory name length");
                // Preserve raw UTF-16 code units, including unpaired surrogates.
                var chars = new char[length / 2];
                Buffer.BlockCopy(data, offset + header, chars, 0, (int)length);
                string name = new string(chars);
                if (name.IndexOfAny(new[] { '\\', '/', '\0', ':' }) >= 0)
                    throw new IOException(path + ": invalid child name");
                if (name != "." && name != "..")
                {
                    CheckReparse((FileAttributes)BitConverter.ToUInt32(data, offset + 56), path + "\\" + name);
                    names.Add(name);
                }
                if (next == 0) return;
                offset += size;
            }
        }

        private static SafeFileHandle OpenChild(SafeFileHandle parent, string name, string path)
        {
            ushort bytes = checked((ushort)(name.Length * 2));
            var unicode = new Native.ModuleUnicode { Length = bytes, MaximumLength = bytes };
            var attributes = new Native.ModuleAttributes {
                Length = Marshal.SizeOf(typeof(Native.ModuleAttributes)), Root = parent.DangerousGetHandle(), Flags = 0x40
            };
            try
            {
                unicode.Buffer = Marshal.StringToHGlobalUni(name);
                attributes.Name = Marshal.AllocHGlobal(Marshal.SizeOf(unicode));
                Marshal.StructureToPtr(unicode, attributes.Name, false);
                Native.ModuleIo io;
                SafeFileHandle child;
                uint status = Native.NtCreateFile(out child, Access, ref attributes, out io, IntPtr.Zero,
                    0, Share, 1, 0x00200000 | 0x20, IntPtr.Zero, 0);
                if (status == 0) return child;
                if (child != null) child.Dispose();
                if (status == 0xC0000034 || status == 0xC000003A) return null;
                throw new IOException(path + ": NtCreateFile NTSTATUS 0x" + status.ToString("X8"));
            }
            finally
            {
                GC.KeepAlive(parent);
                Marshal.FreeHGlobal(attributes.Name);
                Marshal.FreeHGlobal(unicode.Buffer);
            }
        }

        private static void DeleteEntry(SafeFileHandle handle, string path, HandleInfo info)
        {
            uint flags = 1 | 2 | 0x10; // delete, POSIX semantics, ignore read-only
            if (SetFileInformationByHandle(handle, 21, ref flags, 4)) return;
            int error = Marshal.GetLastWin32Error();
            if (error != 87 && error != 1 && error != 50) throw Failure(path, error);

            info = Inspect(handle, path);
            if ((info.Attributes & FileAttributes.ReadOnly) != 0)
            {
                if ((info.Attributes & FileAttributes.Directory) == 0 && info.NumberOfLinks > 1)
                    throw new IOException(path + ": refusing to change read-only hard link");
                var basic = new BasicInfo { Attributes = info.Attributes & ~FileAttributes.ReadOnly };
                if (basic.Attributes == 0) basic.Attributes = FileAttributes.Normal;
                if (!SetFileInformationByHandle(handle, 0, ref basic, Marshal.SizeOf(basic)))
                    throw Failure(path, Marshal.GetLastWin32Error());
            }
            flags = 1; // FileDispositionInfo.DeleteFile
            if (!SetFileInformationByHandle(handle, 4, ref flags, 4))
                throw Failure(path, Marshal.GetLastWin32Error());
        }
    }
}
