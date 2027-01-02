#if ANALYSIS_ONLY
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;

namespace IR_Collect.Utils
{
    /// <summary>
    /// libc calls for the .NET 10 analysis build on Linux (glibc; x64 and arm64). Only calls whose structs have one
    /// layout on every Linux architecture are used: statx instead of stat/lstat, and folder listing through
    /// /proc/self/fd/N instead of readdir. The Windows builds (Framework and net10 on Windows) never call this class.
    /// </summary>
    internal static class PosixPlatform
    {
        // glibc's runtime name; the analysis build targets Debian/Ubuntu with glibc.
        private const string Libc = "libc.so.6";

        // errno values: include/uapi/asm-generic/errno-base.h and errno.h (the same on x86_64 and arm64).
        internal const int ENOENT = 2, EACCES = 13, EEXIST = 17, ENOTDIR = 20, EISDIR = 21, EINVAL = 22,
            ENOTEMPTY = 39, ELOOP = 40;

        // include/uapi/linux/fcntl.h
        internal const int AT_FDCWD = -100;
        internal const int AT_SYMLINK_NOFOLLOW = 0x100, AT_REMOVEDIR = 0x200, AT_EMPTY_PATH = 0x1000;

        // include/uapi/asm-generic/fcntl.h: O_RDONLY 00, O_CLOEXEC 02000000 (the same on x86_64 and arm64).
        private const int O_RDONLY = 0, O_CLOEXEC = 0x80000;

        // include/uapi/linux/stat.h
        private const uint STATX_TYPE = 0x1, STATX_MODE = 0x2, STATX_UID = 0x8, STATX_INO = 0x100;
        private const uint NeededMask = STATX_TYPE | STATX_MODE | STATX_UID | STATX_INO;
        internal const uint S_IFMT = 0xF000, S_IFDIR = 0x4000, S_IFLNK = 0xA000, S_IFREG = 0x8000; // 0170000 0040000 0120000 0100000
        internal const uint S_ISVTX = 0x200; // 01000
        internal const uint PermissionBits = 0xFFF; // 07777

        /// <summary>
        /// struct statx from include/uapi/linux/stat.h: one fixed 256-byte layout on every Linux architecture.
        /// Offsets: stx_mask 0, stx_uid 20, stx_mode 28 (u16), stx_ino 32, stx_dev_major 136, stx_dev_minor 140.
        /// </summary>
        [StructLayout(LayoutKind.Explicit, Size = 256)]
        private struct StatxBuffer
        {
            [FieldOffset(0)] internal uint Mask;
            [FieldOffset(20)] internal uint Uid;
            [FieldOffset(28)] internal ushort Mode;
            [FieldOffset(32)] internal ulong Inode;
            [FieldOffset(136)] internal uint DeviceMajor;
            [FieldOffset(140)] internal uint DeviceMinor;
        }

        /// <summary>File type and permission bits, owner, inode and device of one file system object.</summary>
        internal struct FileStatus
        {
            internal uint Mode;
            internal uint Uid;
            internal ulong Inode;
            internal ulong Device;

            internal uint Type { get { return Mode & S_IFMT; } }
            internal bool IsDirectory { get { return Type == S_IFDIR; } }
            internal bool IsLink { get { return Type == S_IFLNK; } }
            internal uint Permissions { get { return Mode & PermissionBits; } }
            internal bool SameObject(FileStatus other) { return Inode == other.Inode && Device == other.Device; }
        }

        [DllImport(Libc, SetLastError = true)]
        private static extern int mkdir([MarshalAs(UnmanagedType.LPUTF8Str)] string path, uint mode);

        // openat is variadic (mode is read only with O_CREAT or O_TMPFILE, which are never passed here), so it is
        // declared without the mode argument.
        [DllImport(Libc, SetLastError = true)]
        private static extern int openat(int dirfd, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

        [DllImport(Libc, SetLastError = true)]
        private static extern int close(int fd);

        [DllImport(Libc, SetLastError = true)]
        private static extern int fchmod(int fd, uint mode);

        [DllImport(Libc, SetLastError = true)]
        private static extern int fsync(int fd);

        [DllImport(Libc)]
        private static extern uint geteuid();

        [DllImport(Libc, SetLastError = true)]
        private static extern int unlinkat(int dirfd, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

        [DllImport(Libc, SetLastError = true)]
        private static extern int rename([MarshalAs(UnmanagedType.LPUTF8Str)] string from,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string to);

        // glibc 2.28 or later (Debian 10, Ubuntu 18.10).
        [DllImport(Libc, SetLastError = true)]
        private static extern int statx(int dirfd, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags,
            uint mask, out StatxBuffer buffer);

        /// <summary>
        /// O_DIRECTORY | O_NOFOLLOW differ by architecture. x86_64 uses include/uapi/asm-generic/fcntl.h
        /// (O_DIRECTORY 00200000, O_NOFOLLOW 00400000); arm64 uses arch/arm64/include/uapi/asm/fcntl.h
        /// (O_DIRECTORY 040000, O_NOFOLLOW 0100000). Other architectures are refused rather than guessed.
        /// </summary>
        private static int DirectoryFlag(out int noFollow)
        {
            switch (RuntimeInformation.ProcessArchitecture)
            {
                case Architecture.X64:
                    noFollow = 0x20000;
                    return 0x10000;
                case Architecture.Arm64:
                    noFollow = 0x8000;
                    return 0x4000;
                default:
                    throw new PlatformNotSupportedException("The analysis build supports Linux on x64 and arm64 only.");
            }
        }

        internal static uint EffectiveUserId { get { return geteuid(); } }

        private static int LastError() { return Marshal.GetLastPInvokeError(); }

        // A string with NUL would be cut short by the marshaller and name another file.
        private static void CheckName(string path)
        {
            if (path == null || path.IndexOf('\0') >= 0) throw new ArgumentException("Path contains a NUL character.");
        }

        /// <summary>An open file descriptor; Dispose closes it.</summary>
        internal sealed class Descriptor : IDisposable
        {
            internal int Value { get; private set; }

            internal Descriptor(int value) { Value = value; }

            public void Dispose()
            {
                if (Value < 0) return;
                close(Value);
                Value = -1;
            }
        }

        /// <summary>mkdir(2) with the given mode (the umask still applies). False with errno on failure.</summary>
        internal static bool MakeDirectory(string path, uint mode, out int error)
        {
            CheckName(path);
            error = 0;
            if (mkdir(path, mode) == 0) return true;
            error = LastError();
            return false;
        }

        /// <summary>
        /// Opens a folder for listing (O_RDONLY | O_DIRECTORY | O_CLOEXEC), relative to <paramref name="dirfd"/>
        /// (or <see cref="AT_FDCWD"/>). Without <paramref name="follow"/> the last component must not be a link
        /// (O_NOFOLLOW; Linux then fails with ENOTDIR or ELOOP). Null with errno on failure.
        /// </summary>
        internal static Descriptor OpenDirectory(int dirfd, string path, bool follow, out int error)
        {
            CheckName(path);
            int noFollow;
            int flags = O_RDONLY | O_CLOEXEC | DirectoryFlag(out noFollow) | (follow ? 0 : noFollow);
            error = 0;
            int fd = openat(dirfd, path, flags);
            if (fd >= 0) return new Descriptor(fd);
            error = LastError();
            return null;
        }

        /// <summary>statx(2) of <paramref name="path"/> relative to <paramref name="dirfd"/>. False with errno on failure.</summary>
        internal static bool TryStat(int dirfd, string path, int flags, out FileStatus status, out int error)
        {
            CheckName(path);
            status = new FileStatus();
            error = 0;
            StatxBuffer buffer;
            if (statx(dirfd, path, flags, NeededMask, out buffer) != 0)
            {
                error = LastError();
                return false;
            }
            if ((buffer.Mask & NeededMask) != NeededMask)
            {
                error = EINVAL;
                return false;
            }
            status.Mode = buffer.Mode;
            status.Uid = buffer.Uid;
            status.Inode = buffer.Inode;
            status.Device = ((ulong)buffer.DeviceMajor << 32) | buffer.DeviceMinor;
            return true;
        }

        /// <summary>statx(2) of an open descriptor (AT_EMPTY_PATH). Throws with errno on failure.</summary>
        internal static FileStatus Stat(Descriptor fd)
        {
            FileStatus status;
            int error;
            if (!TryStat(fd.Value, "", AT_EMPTY_PATH, out status, out error))
                throw new IOException("statx failed (errno " + error.ToString(CultureInfo.InvariantCulture) + ")");
            return status;
        }

        /// <summary>fchmod(2). False with errno on failure.</summary>
        internal static bool ChangeMode(Descriptor fd, uint mode, out int error)
        {
            error = 0;
            if (fchmod(fd.Value, mode) == 0) return true;
            error = LastError();
            return false;
        }

        /// <summary>unlinkat(2): removes a name, never what a link points to. False with errno on failure.</summary>
        internal static bool Unlink(int dirfd, string name, bool directory, out int error)
        {
            CheckName(name);
            error = 0;
            if (unlinkat(dirfd, name, directory ? AT_REMOVEDIR : 0) == 0) return true;
            error = LastError();
            return false;
        }

        /// <summary>
        /// Names in an open folder, read through /proc/self/fd/N: the kernel resolves that entry to the same folder
        /// object as the descriptor, even after the folder was renamed or its path was replaced. Names are decoded as
        /// UTF-8; bytes that are not valid UTF-8 come back as U+FFFD and then do not name the entry any more.
        /// </summary>
        internal static List<string> ListNames(Descriptor fd)
        {
            if (!Directory.Exists("/proc/self/fd"))
                throw new IOException("/proc is not mounted; cannot list a folder through its descriptor");
            string folder = "/proc/self/fd/" + fd.Value.ToString(CultureInfo.InvariantCulture);
            var options = new EnumerationOptions {
                AttributesToSkip = 0, IgnoreInaccessible = false, RecurseSubdirectories = false,
                ReturnSpecialDirectories = false, MatchType = MatchType.Simple
            };
            var names = new List<string>();
            foreach (string entry in Directory.EnumerateFileSystemEntries(folder, "*", options))
                names.Add(entry.Substring(folder.Length + 1));
            return names;
        }

        /// <summary>
        /// Replaces <paramref name="destination"/> with <paramref name="temp"/> (same folder): fsync the staging file,
        /// rename(2) over the destination (atomic on one file system), then fsync the folder so the rename is durable.
        /// </summary>
        internal static void ReplaceFile(string temp, string destination)
        {
            CheckName(temp);
            CheckName(destination);
            int error;
            using (Descriptor file = OpenFile(temp, out error))
            {
                if (file == null || fsync(file.Value) != 0)
                {
                    if (file != null) error = LastError();
                    throw new IOException("Atomic output publication failed.", new Win32Exception(error));
                }
            }
            if (rename(temp, destination) != 0)
                throw new IOException("Atomic output publication failed.", new Win32Exception(LastError()));
            using (Descriptor folder = OpenDirectory(AT_FDCWD, Path.GetDirectoryName(destination), true, out error))
            {
                // Some file systems do not sync folders (EINVAL); the rename itself already happened.
                if (folder == null || (fsync(folder.Value) != 0 && LastError() != EINVAL))
                    Logger.Warning("AtomicFile: folder sync after publication failed");
            }
        }

        private static Descriptor OpenFile(string path, out int error)
        {
            int noFollow;
            DirectoryFlag(out noFollow);
            error = 0;
            int fd = openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC | noFollow);
            if (fd >= 0) return new Descriptor(fd);
            error = LastError();
            return null;
        }
    }
}
#endif
