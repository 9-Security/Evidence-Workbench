using System;
using System.Runtime.InteropServices;
// using System.ComponentModel;
using Microsoft.Win32.SafeHandles;
using System.IO;

namespace IR_Collect.MFT
{
    public static class NativeMethods
    {
        [StructLayout(LayoutKind.Sequential)]
        internal struct ModuleUnicode { internal ushort Length, MaximumLength; internal IntPtr Buffer; }
        [StructLayout(LayoutKind.Sequential)]
        internal struct ModuleAttributes { internal int Length; internal IntPtr Root, Name; internal uint Flags; internal IntPtr Security, Quality; }
        [StructLayout(LayoutKind.Sequential)]
        internal struct ModuleIo { internal IntPtr Status, Information; }
        [DllImport("ntdll.dll")]
        internal static extern uint NtCreateFile(out SafeFileHandle handle, uint access, ref ModuleAttributes attributes, out ModuleIo io, IntPtr allocation, uint fileAttributes, uint share, uint disposition, uint options, IntPtr ea, uint eaLength);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, System.Text.StringBuilder path, uint length, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool GetFileSizeEx(SafeFileHandle handle, out long size);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint GetLongPathNameW(string path, System.Text.StringBuilder buffer, uint capacity);
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct ModuleEntry
        {
            internal uint Size, ModuleId, ProcessId, GlobalUsage, ProcessUsage;
            internal IntPtr BaseAddress;
            internal uint BaseSize;
            internal IntPtr ModuleHandle;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] internal string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] internal string Path;
        }
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags, uint pid);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool Module32FirstW(SafeFileHandle snapshot, ref ModuleEntry entry);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool Module32NextW(SafeFileHandle snapshot, ref ModuleEntry entry);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool IsWow64Process(IntPtr process, out bool wow64);

        [DllImport("kernel32.dll", EntryPoint = "DeviceIoControl", SetLastError = true)]
        internal static extern bool ModuleDeviceIoControl(SafeFileHandle handle, uint code, IntPtr input, uint inputSize, byte[] output, uint outputSize, out uint returned, IntPtr overlapped);
        public const uint GENERIC_READ = 0x80000000;
        public const uint FILE_SHARE_READ = 0x00000001;
        public const uint FILE_SHARE_WRITE = 0x00000002;
        public const uint FILE_SHARE_DELETE = 0x00000004;
        public const uint OPEN_EXISTING = 3;
        public const uint FILE_ATTRIBUTE_NORMAL = 0x80;
        public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        public const uint FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        public static extern SafeFileHandle CreateFile(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool ReadFile(
            SafeFileHandle hFile,
            [Out] byte[] lpBuffer,
            uint nNumberOfBytesToRead,
            out uint lpNumberOfBytesRead,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetFilePointerEx(
            SafeFileHandle hFile,
            long liDistanceToMove,
            out long lpNewFilePointer,
            uint dwMoveMethod);

        public const uint FILE_BEGIN = 0;

        // Enable SeBackupPrivilege to allow reading protected files like $MFT when possible.
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool CloseHandle(IntPtr hObject);

        private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private const int ERROR_NOT_ALL_ASSIGNED = 1300;

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        public static bool EnableBackupPrivilege(out string status)
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token))
            {
                int err = Marshal.GetLastWin32Error();
                status = "OpenProcessToken failed (Win32=" + err + ")";
                return false;
            }

            try
            {
                LUID luid;
                if (!LookupPrivilegeValue(null, "SeBackupPrivilege", out luid))
                {
                    int err = Marshal.GetLastWin32Error();
                    status = "LookupPrivilegeValue failed (Win32=" + err + ")";
                    return false;
                }

                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES
                {
                    PrivilegeCount = 1,
                    Luid = luid,
                    Attributes = SE_PRIVILEGE_ENABLED
                };

                if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                {
                    int err = Marshal.GetLastWin32Error();
                    status = "AdjustTokenPrivileges failed (Win32=" + err + ")";
                    return false;
                }

                int lastErr = Marshal.GetLastWin32Error();
                if (lastErr == ERROR_NOT_ALL_ASSIGNED)
                {
                    status = "SeBackupPrivilege not assigned (Win32=1300)";
                    return false;
                }

                status = "SeBackupPrivilege enabled";
                return true;
            }
            finally
            {
                CloseHandle(token);
            }
        }
    }

    public class RawDiskReader : IDisposable
    {
        private SafeFileHandle _handle;
        private string _drivePath;

        public RawDiskReader(string driveLetter)
        {
            // format: \\.\C: — require single A-Z to prevent path traversal
            if (string.IsNullOrWhiteSpace(driveLetter)) throw new ArgumentException("Drive letter is required.", "driveLetter");
            char c = driveLetter.Trim().ToUpperInvariant()[0];
            if (c < 'A' || c > 'Z') throw new ArgumentException("Drive letter must be A-Z.", "driveLetter");
            _drivePath = string.Format(@"\\.\{0}:", c);
            _handle = NativeMethods.CreateFile(
                _drivePath,
                NativeMethods.GENERIC_READ,
                NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE | NativeMethods.FILE_SHARE_DELETE,
                IntPtr.Zero,
                NativeMethods.OPEN_EXISTING,
                0,
                IntPtr.Zero);

            if (_handle.IsInvalid)
            {
                throw new Exception("Error code: " + Marshal.GetLastWin32Error());
            }
        }

        internal long GetLength()
        {
            const uint IoctlDiskGetLengthInfo = 0x0007405C;
            byte[] length = new byte[8];
            uint returned;
            if (!NativeMethods.ModuleDeviceIoControl(_handle, IoctlDiskGetLengthInfo,
                IntPtr.Zero, 0, length, (uint)length.Length, out returned, IntPtr.Zero) || returned < 8)
                throw new System.IO.IOException("Cannot query raw volume length.");
            long value = BitConverter.ToInt64(length, 0);
            if (value <= 0) throw new System.IO.IOException("Invalid raw volume length.");
            return value;
        }

        public void Seek(long offset)
        {
            long newPtr;
            if (!NativeMethods.SetFilePointerEx(_handle, offset, out newPtr, NativeMethods.FILE_BEGIN))
            {
                throw new Exception("Error code: " + Marshal.GetLastWin32Error());
            }
        }

        public int Read(byte[] buffer, int offset, int count)
        {
            uint bytesRead;
            // Native ReadFile writes directly to buffer[0], so we might need a temp buffer if offset != 0
            // but for simplicity we assume full buffer read or handle offset carefully.
            // Simplified for now: always read to start of buffer
            byte[] tempBuf = new byte[count];
            if (!NativeMethods.ReadFile(_handle, tempBuf, (uint)count, out bytesRead, IntPtr.Zero))
            {
                throw new Exception("Error code: " + Marshal.GetLastWin32Error());
            }
            Array.Copy(tempBuf, 0, buffer, offset, (int)bytesRead);
            return (int)bytesRead;
        }

        public void Dispose()
        {
            if (_handle != null && !_handle.IsInvalid)
            {
                _handle.Close();
            }
        }
    }
}
