#if ANALYSIS_ONLY
using System;
using System.Globalization;
using System.IO;
using Posix = IR_Collect.Utils.PosixPlatform;

namespace IR_Collect.Utils
{
    /// <summary>
    /// Private TEMP folder for the analysis build on Linux: mkdir with mode 0700, then checks through a descriptor
    /// (O_NOFOLLOW) that the new folder is a directory, empty, mode 0700 and owned by the effective user. A file system
    /// that ignores modes (vfat/exFAT, some FUSE or 9p mounts) gives the Volume warning, as FAT does on Windows. Folders
    /// above TEMP that other accounts could replace give the same warn-only texts as on Windows.
    /// </summary>
    internal static partial class PrivateDirectory
    {
        private const uint PosixPrivateMode = 0x1C0; // 0700
        private const uint GroupOrOtherWrite = 0x12; // 0022
        private const int PosixParentLimit = 64;

        private static string CreatePosix(string path)
        {
            Wording words = TempWording;
            path = Path.GetFullPath(path);
            string parent = Path.GetDirectoryName(path);
            if (string.IsNullOrEmpty(parent)) throw new IOException("Cannot create " + words.Name + " at a volume root.");
            if (!Directory.Exists(parent)) Directory.CreateDirectory(parent);
            string parentWarning = CheckParentsPosix(parent, words);

            int error;
            if (!Posix.MakeDirectory(path, PosixPrivateMode, out error))
            {
                Logger.Warning("Cannot create " + words.Name + " (errno " + Errno(error) + ") " + HandleTreeDelete.SafeText(path));
                throw new IOException("Cannot create " + words.Name + " (errno " + Errno(error) + ").");
            }
#if INCLUDE_TESTS
            if (BeforeOpenForTest != null) BeforeOpenForTest(path);
#endif
            using (Posix.Descriptor folder = Posix.OpenDirectory(Posix.AT_FDCWD, path, false, out error))
            {
                if (folder == null)
                {
                    Logger.Warning("Cannot open " + words.Name + " (errno " + Errno(error) + "); left behind " + HandleTreeDelete.SafeText(path));
                    throw new IOException("Cannot open " + words.Name + " (errno " + Errno(error) + "); folder left behind.");
                }
                try
                {
                    if (!Posix.Stat(folder).IsDirectory) throw new PrivateCheckException("new folder is not a directory");
                    if (Posix.ListNames(folder).Count != 0) throw new PrivateCheckException("new folder is not empty");
                    string permission = PosixPermissionWarning(folder, words);
                    string warning = (permission + " " + parentWarning).Trim();
                    if (warning.Length != 0) Logger.Warning(warning + " " + HandleTreeDelete.SafeText(path));
                    return warning;
                }
                catch (Exception ex)
                {
                    // Never delete here: the opened object may not be the folder we created.
                    Logger.Warning(words.CheckFailed + ": " + HandleTreeDelete.SafeMessage(ex) +
                        "; left behind " + HandleTreeDelete.SafeText(path));
                    string detail = ex is PrivateCheckException ? ex.Message : "see log";
                    throw new IOException(words.CheckFailed + " (" + detail + "); folder left behind.", ex);
                }
            }
        }

        private static string Errno(int error) { return error.ToString(CultureInfo.InvariantCulture); }

        // fchmod 0700 and read the mode back. A mode that does not stick means the file system does not keep
        // permissions: a warning, not a failure. Where modes stick, the folder must belong to the effective user.
        private static string PosixPermissionWarning(Posix.Descriptor folder, Wording words)
        {
            int error;
            bool changed = Posix.ChangeMode(folder, PosixPrivateMode, out error);
            Posix.FileStatus status = Posix.Stat(folder);
            if (status.Permissions != PosixPrivateMode)
            {
                if (!changed) Logger.Warning("fchmod of the " + words.Name + " failed (errno " + Errno(error) + ")");
                return words.Volume;
            }
            if (status.Uid != Posix.EffectiveUserId)
                throw new PrivateCheckException("new folder is not owned by the current user");
            return "";
        }

        /// <summary>
        /// Walks from the TEMP folder up to "/" without following links and warns (never fails) at the first folder
        /// that is a link, is writable by group or others without the sticky bit, or belongs to neither root nor the
        /// effective user. A root-owned sticky world-writable folder such as /tmp (1777) is fine.
        /// </summary>
        private static string CheckParentsPosix(string parent, Wording words)
        {
            string folder = parent;
            try
            {
                uint user = Posix.EffectiveUserId;
                for (int level = 0; folder != null; level++)
                {
                    if (level >= PosixParentLimit) throw new IOException();
                    Posix.FileStatus status;
                    int error;
                    if (!Posix.TryStat(Posix.AT_FDCWD, folder, Posix.AT_SYMLINK_NOFOLLOW, out status, out error))
                        throw new IOException();
                    if (IsReplaceablePosixFolder(status.Mode, status.Uid, user))
                    {
                        string warning = words.Risk + words.Location(level) + words.Advice;
                        Logger.Warning(warning + " " + HandleTreeDelete.SafeText(folder));
                        return warning;
                    }
                    folder = Path.GetDirectoryName(folder);
                }
                return "";
            }
            catch (Exception)
            {
                Logger.Warning(words.Check + " " + HandleTreeDelete.SafeText(folder));
                return words.Check;
            }
        }

        internal static bool IsReplaceablePosixFolder(uint mode, uint owner, uint user)
        {
            if ((mode & Posix.S_IFMT) != Posix.S_IFDIR) return true; // a link, or not a folder at all
            if ((mode & GroupOrOtherWrite) != 0 && (mode & Posix.S_ISVTX) == 0) return true;
            return owner != 0 && owner != user;
        }
    }
}
#endif
