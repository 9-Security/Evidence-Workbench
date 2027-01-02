using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Native = IR_Collect.MFT.NativeMethods;

namespace IR_Collect.Utils
{
    internal sealed class UnsafeTreeEntryException : IOException
    {
        internal readonly bool Logged;
        internal UnsafeTreeEntryException(string message, bool logged = false) : base(message)
        {
            Logged = logged;
        }
    }

    internal static partial class HandleTreeDelete
    {
        // DELETE, LIST_DIRECTORY, READ_ATTRIBUTES, WRITE_ATTRIBUTES, SYNCHRONIZE
        private const uint Access = 0x10000 | 1 | 0x80 | 0x100 | 0x100000;
        private const uint Share = 3; // read and write, never delete
#if INCLUDE_TESTS
        internal static Func<string, string> FinalPathForTest;
        internal static bool FailDosFinalPathForTest;
        internal static bool ForceLegacyDispositionForTest;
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
            return new IOException(SafeText(path) + ": cleanup failed (Win32 " + error + ")");
        }

        private static SafeFileHandle OpenRoot(string path)
        {
            return CreateFileW(Extended(path), Access, Share, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero);
        }

#if INCLUDE_TESTS
        internal static int RootOpenErrorForTest(string path)
        {
            using (var handle = OpenRoot(path))
                return handle.IsInvalid ? Marshal.GetLastWin32Error() : 0;
        }
#endif

        /// <summary>Missing roots are ignored. On failure earlier deletions stand and the root remains.</summary>
        internal static int DeleteTree(string root)
        {
#if ANALYSIS_ONLY
            if (!OperatingSystem.IsWindows()) return DeleteTreePosix(root);
#endif
            return DeleteTree(root, null, 0, 0, false);
        }

        /// <summary>
        /// With <paramref name="checkIdentity"/>, deletes the tree only when the folder opened by name is the expected
        /// one (volume serial and file ID, as captured from a handle held earlier). <paramref name="beforeOpen"/>, when
        /// given, runs right before the root is opened, for the caller to close a handle that does not share delete access.
        /// </summary>
        internal static int DeleteTree(string root, Action beforeOpen, uint expectedVolume, ulong expectedId, bool checkIdentity)
        {
            string path = Path.GetFullPath(root);
            if (path.Length <= Path.GetPathRoot(path).Length) throw new IOException("Refusing volume root");
            path = path.TrimEnd('\\');
            if (beforeOpen != null) beforeOpen();
            using (var handle = OpenRoot(path))
            {
                if (handle.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 2 || error == 3) return 0;
                    throw Failure(path, error);
                }
                HandleInfo info = Inspect(handle, path);
                if ((info.Attributes & FileAttributes.Directory) == 0)
                    throw new UnsafeTreeEntryException(SafeText(path) + ": expected directory");
                if (checkIdentity && (info.VolumeSerialNumber != expectedVolume ||
                    (((ulong)info.IndexHigh << 32) | info.IndexLow) != expectedId))
                    throw new UnsafeTreeEntryException(SafeText(path) + ": not the folder created for this collection; left in place");
                VerifyRoot(handle, path);
                return DeleteDirectory(handle, path, info, 0, new byte[65536]);
            }
        }

        /// <summary>Volume serial and file ID of an open file or folder.</summary>
        internal static bool TryGetIdentity(SafeFileHandle handle, out uint volume, out ulong id)
        {
            HandleInfo info;
            volume = 0;
            id = 0;
            if (handle == null || handle.IsInvalid || !GetFileInformationByHandle(handle, out info)) return false;
            volume = info.VolumeSerialNumber;
            id = ((ulong)info.IndexHigh << 32) | info.IndexLow;
            return true;
        }

        internal static string SafeText(string text)
        {
            if (text != null && text.Length > 400) text = "..." + text.Substring(text.Length - 400);
            return TreeSrumRecovery.SanitizeWarningText(text, 520);
        }

        internal static string SafeMessage(Exception ex)
        {
            return TreeSrumRecovery.SanitizeWarningText(ex.Message, 1200);
        }

        private static string Extended(string path)
        {
            return path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path :
                path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path.Substring(2) : @"\\?\" + path;
        }

        internal static string FinalPath(SafeFileHandle handle, uint flags, bool isRoot)
        {
#if INCLUDE_TESTS
            if (flags == 0 && FailDosFinalPathForTest) return null;
#endif
            var buffer = new System.Text.StringBuilder(32768);
            uint length = Native.GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, flags);
            if (length == 0 || length >= buffer.Capacity) return null;
            string value = buffer.ToString().TrimEnd('\\');
            if (flags == 0)
            {
                if (value.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                    value = @"\\" + value.Substring(8);
                else if (value.StartsWith(@"\\?\", StringComparison.Ordinal))
                    value = value.Substring(4);
            }
#if INCLUDE_TESTS
            if (isRoot && FinalPathForTest != null) return FinalPathForTest(value);
#endif
            return value;
        }

        private static void VerifyRoot(SafeFileHandle root, string path)
        {
            string parentPath = Path.GetDirectoryName(path);
            using (var parent = CreateFileW(Extended(parentPath), 0x80, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero))
            {
                if (parent.IsInvalid)
                    throw new UnsafeTreeEntryException(SafeText(path) + ": cannot open parent");
                string actual = FinalPath(root, 0, true);
                string resolvedParent = FinalPath(parent, 0, false);
                if (actual == null || resolvedParent == null)
                {
                    // Resolve both as VOLUME_NAME_GUID when DOS names are unavailable.
                    actual = FinalPath(root, 1, true);
                    resolvedParent = FinalPath(parent, 1, false);
                    if (actual == null || resolvedParent == null)
                        throw new UnsafeTreeEntryException(SafeText(path) + ": cannot resolve final path");
                }
                string expected = resolvedParent + "\\" + Path.GetFileName(path);
                if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
                    throw new UnsafeTreeEntryException(SafeText(path) + ": unexpected root location");
            }
        }

        private static void CheckReparse(FileAttributes attributes, string path)
        {
            if ((attributes & FileAttributes.ReparsePoint) == 0) return;
            string message = SafeText(path) + ": reparse point in temporary folder; cleanup stopped, delete it by hand";
            Logger.Warning(message);
            throw new UnsafeTreeEntryException(message, true);
        }

        internal static void CheckDirectoryHandle(SafeFileHandle handle, string path)
        {
            if ((Inspect(handle, path).Attributes & FileAttributes.Directory) == 0)
                throw new IOException(SafeText(path) + ": expected directory");
        }

        private static HandleInfo Inspect(SafeFileHandle handle, string path)
        {
            HandleInfo info;
            if (!GetFileInformationByHandle(handle, out info))
                throw Failure(path, Marshal.GetLastWin32Error());
            CheckReparse(info.Attributes, path);
            return info;
        }

        private static int DeleteDirectory(SafeFileHandle parent, string path, HandleInfo info, int depth, byte[] buffer)
        {
            if (depth >= 256) throw new UnsafeTreeEntryException(SafeText(path) + ": cleanup depth limit reached");
            int files = 0;
            foreach (var entry in ListNames(parent, path, buffer))
            {
                string name = entry.Name;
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
                        throw new UnsafeTreeEntryException(SafeText(display) + ": volume changed");
                    ulong id = ((ulong)current.IndexHigh << 32) | current.IndexLow;
                    // Skip zero and FILE_INVALID_FILE_ID. We do not compare 128-bit ReFS IDs.
                    if (entry.FileId != 0 && entry.FileId != ulong.MaxValue && entry.FileId != id)
                        throw new UnsafeTreeEntryException(SafeText(display) + ": entry identity changed");
                    if ((current.Attributes & FileAttributes.Directory) != 0)
                        files += DeleteDirectory(child, display, current, depth + 1, buffer);
                    else
                    {
                        DeleteEntry(child, display, current);
                        files++;
                    }
                }
            }
            DeleteEntry(parent, path, info);
            return files;
        }

        internal static bool IsReparsePoint(SafeFileHandle handle, string path)
        {
            HandleInfo info;
            if (!GetFileInformationByHandle(handle, out info))
                throw Failure(path, Marshal.GetLastWin32Error());
            return (info.Attributes & FileAttributes.ReparsePoint) != 0;
        }

        internal static bool IsEmptyDirectory(SafeFileHandle handle, string path)
        {
            return ListNames(handle, path, new byte[65536], true).Count == 0;
        }

        private static List<Entry> ListNames(SafeFileHandle parent, string path, byte[] buffer, bool firstOnly = false)
        {
            var names = new List<Entry>();
            int kind = 11; // FileIdBothDirectoryRestartInfo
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
                kind = 10; // FileIdBothDirectoryInfo
                ParseNames(buffer, path, names);
                if (firstOnly && names.Count != 0) return names;
            }
        }

#if INCLUDE_TESTS
        [StructLayout(LayoutKind.Sequential)]
        internal struct DirectoryRecord
        {
            internal uint NextEntryOffset, FileIndex;
            internal long Creation, AccessTime, Write, Change, EndOfFile, AllocationSize;
            internal uint FileAttributes, FileNameLength, EaSize;
            internal byte ShortNameLength;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 12)]
            internal ushort[] ShortName;
            internal long FileId;
            internal ushort FileName;
        }
#endif
        internal struct Entry
        {
            internal string Name;
            internal ulong FileId;
        }

        // FILE_ID_BOTH_DIR_INFO
        internal const int NextOffset = 0, AttributesOffset = 56, LengthOffset = 60,
            EaOffset = 64, ShortLengthOffset = 68, ShortNameOffset = 70, IdOffset = 96, NameOffset = 104;

        internal static void ParseNames(byte[] data, string path, List<Entry> names)
        {
            for (int offset = 0; ; )
            {
                int left = data.Length - offset;
                if (left < NameOffset) throw new UnsafeTreeEntryException(SafeText(path) + ": truncated directory record");
                uint next = BitConverter.ToUInt32(data, offset + NextOffset);
                uint length = BitConverter.ToUInt32(data, offset + LengthOffset);
                if (next != 0 && (next < NameOffset || next > left - NameOffset || next % 8 != 0))
                    throw new UnsafeTreeEntryException(SafeText(path) + ": invalid directory offset");
                int size = next == 0 ? left : (int)next;
                if (length == 0 || length % 2 != 0 || length > size - NameOffset)
                    throw new UnsafeTreeEntryException(SafeText(path) + ": invalid directory name length");
                // Preserve raw UTF-16 code units, including unpaired surrogates.
                var chars = new char[length / 2];
                Buffer.BlockCopy(data, offset + NameOffset, chars, 0, (int)length);
                string name = new string(chars);
                if (name.IndexOfAny(new[] { '\\', '/', '\0', ':' }) >= 0)
                    throw new UnsafeTreeEntryException(SafeText(path) + ": invalid child name");
                if (name != "." && name != "..")
                {
                    CheckReparse((FileAttributes)BitConverter.ToUInt32(data, offset + AttributesOffset), path + "\\" + name);
                    names.Add(new Entry { Name = name, FileId = BitConverter.ToUInt64(data, offset + IdOffset) });
                }
                if (next == 0) return;
                offset += size;
            }
        }

        private static SafeFileHandle OpenChild(SafeFileHandle parent, string name, string path)
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                SafeFileHandle child;
                uint status = OpenRelative(parent, name, Access, 1, out child);
                if (status == 0xC0000103) // STATUS_NOT_A_DIRECTORY
                {
                    status = OpenRelative(parent, name, 0x10000 | 0x80 | 0x100000, 0x40, out child);
                    if (status == 0xC00000BA) continue; // STATUS_FILE_IS_A_DIRECTORY
                }
                if (status == 0) return child;
                if (status == 0xC0000034 || status == 0xC000003A) return null;
                throw OpenFailure(path, status);
            }
            throw OpenFailure(path, 0xC00000BA);
        }

        private static IOException OpenFailure(string path, uint status)
        {
            return new IOException(SafeText(path) + ": NtCreateFile NTSTATUS 0x" + status.ToString("X8"));
        }

        private static uint OpenRelative(SafeFileHandle parent, string name, uint access, uint options,
            out SafeFileHandle child)
        {
            bool pinned = false;
            ushort bytes = checked((ushort)(name.Length * 2));
            var unicode = new Native.ModuleUnicode { Length = bytes, MaximumLength = bytes };
            var attributes = new Native.ModuleAttributes {
                Length = Marshal.SizeOf(typeof(Native.ModuleAttributes)), Flags = 0
            };
            try
            {
                parent.DangerousAddRef(ref pinned);
                attributes.Root = parent.DangerousGetHandle();
                unicode.Buffer = Marshal.StringToHGlobalUni(name);
                attributes.Name = Marshal.AllocHGlobal(Marshal.SizeOf(unicode));
                Marshal.StructureToPtr(unicode, attributes.Name, false);
                Native.ModuleIo io;
                uint status = Native.NtCreateFile(out child, access, ref attributes, out io, IntPtr.Zero,
                    0, name.Length == 0 ? 7u : Share, 1, 0x00200000 | 0x20 | options, IntPtr.Zero, 0);
                if (status != 0 && child != null) child.Dispose();
                return status;
            }
            finally
            {
                if (pinned) parent.DangerousRelease();
                Marshal.FreeHGlobal(attributes.Name);
                Marshal.FreeHGlobal(unicode.Buffer);
            }
        }

        private static void DeleteEntry(SafeFileHandle handle, string path, HandleInfo info)
        {
#if INCLUDE_TESTS
            if (!ForceLegacyDispositionForTest)
#endif
            {
                uint extended = 1 | 2 | 0x10; // delete, POSIX semantics, ignore read-only
                if (SetFileInformationByHandle(handle, 21, ref extended, 4)) return;
                int error = Marshal.GetLastWin32Error();
                if (error != 87 && error != 1 && error != 50) throw Failure(path, error);
            }

            info = Inspect(handle, path);
            if ((info.Attributes & FileAttributes.ReadOnly) != 0)
            {
                if ((info.Attributes & FileAttributes.Directory) != 0)
                    ClearReadOnly(handle, path, info);
                else
                    ClearFileReadOnly(handle, path, info);
            }
            uint flags = 1;
            if (!SetFileInformationByHandle(handle, 4, ref flags, 4))
                throw Failure(path, Marshal.GetLastWin32Error());
        }

        private static void ClearFileReadOnly(SafeFileHandle handle, string path, HandleInfo info)
        {
            if (info.NumberOfLinks > 1)
                throw new UnsafeTreeEntryException(SafeText(path) + ": refusing to change read-only hard link");
            SafeFileHandle writable;
            uint status = OpenRelative(handle, "", 0x100 | 0x80 | 0x100000, 0, out writable);
            if (status != 0) throw OpenFailure(path, status);
            using (writable)
            {
                HandleInfo current = Inspect(writable, path);
                if (current.VolumeSerialNumber != info.VolumeSerialNumber ||
                    current.IndexHigh != info.IndexHigh || current.IndexLow != info.IndexLow)
                    throw new UnsafeTreeEntryException(SafeText(path) + ": file identity changed");
                if (current.NumberOfLinks > 1)
                    throw new UnsafeTreeEntryException(SafeText(path) + ": refusing to change read-only hard link");
                ClearReadOnly(writable, path, current);
            }
        }

        private static void ClearReadOnly(SafeFileHandle handle, string path, HandleInfo info)
        {
            var basic = new BasicInfo { Attributes = info.Attributes & ~FileAttributes.ReadOnly };
            if (basic.Attributes == 0) basic.Attributes = FileAttributes.Normal;
            if (!SetFileInformationByHandle(handle, 0, ref basic, Marshal.SizeOf(basic)))
                throw Failure(path, Marshal.GetLastWin32Error());
        }
    }
}
