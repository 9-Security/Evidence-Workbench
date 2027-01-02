#if ANALYSIS_ONLY
using System;
using System.Globalization;
using System.IO;
using Posix = IR_Collect.Utils.PosixPlatform;

namespace IR_Collect.Utils
{
    /// <summary>
    /// Tree delete for the analysis build on Linux, the descriptor counterpart of the handle-based Windows code: every
    /// folder is opened with O_NOFOLLOW and listed through its descriptor, every entry is examined with statx without
    /// following links, and names are removed with unlinkat relative to the folder descriptor. A link is removed
    /// itself, never what it points to; a mount point inside the tree stops the cleanup.
    /// </summary>
    internal static partial class HandleTreeDelete
    {
        private const int PosixDepthLimit = 256;
        private const uint OwnerAll = 0x1C0; // 0700

        /// <summary>True for "/" and any full path whose length is the root length (after trailing separators).</summary>
        internal static bool IsPosixVolumeRoot(string fullPath)
        {
            string root = Path.GetPathRoot(fullPath);
            return string.IsNullOrEmpty(root) || fullPath.TrimEnd('/').Length == 0 || fullPath.Length <= root.Length;
        }

        private static IOException PosixFailure(string path, int error)
        {
            return new IOException(SafeText(path) + ": cleanup failed (errno " + error.ToString(CultureInfo.InvariantCulture) + ")");
        }

        private static int DeleteTreePosix(string root)
        {
            string path = Path.GetFullPath(root);
            if (IsPosixVolumeRoot(path)) throw new IOException("Refusing volume root");
            path = path.TrimEnd('/');
            string parentPath = Path.GetDirectoryName(path);
            string name = Path.GetFileName(path);
            if (string.IsNullOrEmpty(parentPath) || string.IsNullOrEmpty(name)) throw new IOException("Refusing volume root");

            int error;
            // The parent may be reached through links (as on Windows); the root itself must not be a link.
            using (Posix.Descriptor parent = Posix.OpenDirectory(Posix.AT_FDCWD, parentPath, true, out error))
            {
                if (parent == null)
                {
                    if (error == Posix.ENOENT || error == Posix.ENOTDIR) return 0;
                    throw PosixFailure(path, error);
                }
                using (Posix.Descriptor folder = Posix.OpenDirectory(parent.Value, name, false, out error))
                {
                    if (folder == null)
                    {
                        if (error == Posix.ENOENT) return 0;
                        // O_DIRECTORY | O_NOFOLLOW: a file fails with ENOTDIR, a link with ENOTDIR or ELOOP.
                        if (error == Posix.ENOTDIR || error == Posix.ELOOP)
                            throw new UnsafeTreeEntryException(SafeText(path) + ": expected directory, not a file or link; left in place");
                        throw PosixFailure(path, error);
                    }
                    Posix.FileStatus status = Posix.Stat(folder);
                    if (!status.IsDirectory)
                        throw new UnsafeTreeEntryException(SafeText(path) + ": expected directory");
                    int files = DeletePosixDirectory(folder, path, status, 0);
                    RemovePosixDirectory(parent, name, path, status);
                    return files;
                }
            }
        }

        // Deletes everything inside the open folder; the caller removes the folder itself.
        private static int DeletePosixDirectory(Posix.Descriptor folder, string path, Posix.FileStatus status, int depth)
        {
            if (depth >= PosixDepthLimit) throw new UnsafeTreeEntryException(SafeText(path) + ": cleanup depth limit reached");
            MakePosixFolderWritable(folder, path, status);
            int files = 0;
            foreach (string name in Posix.ListNames(folder))
            {
                string display = path + "/" + name;
#if INCLUDE_TESTS
                var hook = BeforeOpenChildForTest;
                if (hook != null) hook(display);
#endif
                Posix.FileStatus current;
                int error;
                if (!Posix.TryStat(folder.Value, name, Posix.AT_SYMLINK_NOFOLLOW, out current, out error))
                {
                    if (error == Posix.ENOENT && IsGone(name, display)) continue;
                    throw PosixFailure(display, error);
                }
                if (current.Device != status.Device)
                    throw new UnsafeTreeEntryException(SafeText(display) + ": volume changed");
                if (current.IsDirectory)
                {
                    using (Posix.Descriptor child = Posix.OpenDirectory(folder.Value, name, false, out error))
                    {
                        if (child == null)
                        {
                            if (error == Posix.ENOENT && IsGone(name, display)) continue;
                            if (error == Posix.ENOTDIR || error == Posix.ELOOP)
                                throw new UnsafeTreeEntryException(SafeText(display) + ": entry identity changed");
                            throw PosixFailure(display, error);
                        }
                        Posix.FileStatus opened = Posix.Stat(child);
                        if (!opened.IsDirectory || !opened.SameObject(current))
                            throw new UnsafeTreeEntryException(SafeText(display) + ": entry identity changed");
                        files += DeletePosixDirectory(child, display, opened, depth + 1);
                        RemovePosixDirectory(folder, name, display, opened);
                    }
                }
                else
                {
                    // Files, links, FIFOs, sockets and device nodes: unlinkat removes the name only.
                    if (!Posix.Unlink(folder.Value, name, false, out error))
                    {
                        if (error == Posix.ENOENT && IsGone(name, display)) continue;
                        if (error == Posix.EISDIR)
                            throw new UnsafeTreeEntryException(SafeText(display) + ": entry identity changed");
                        throw PosixFailure(display, error);
                    }
                    files++;
                }
            }
            return files;
        }

        /// <summary>
        /// An entry that disappeared between listing and use is skipped (the folder removal then fails if anything is
        /// left). A name that is not valid UTF-8 was decoded with U+FFFD and no longer names the entry: that is
        /// reported as a failure of the entry, so the cleanup stops instead of leaving data silently.
        /// </summary>
        private static bool IsGone(string name, string display)
        {
            if (name.IndexOf('\uFFFD') < 0) return true;
            string message = SafeText(display) + ": name is not valid UTF-8; cleanup stopped, delete it by hand";
            Logger.Warning(message);
            throw new UnsafeTreeEntryException(message, true);
        }

        // The Windows code clears read-only; here the owner gets rwx on its own folder so entries can be listed and removed.
        private static void MakePosixFolderWritable(Posix.Descriptor folder, string path, Posix.FileStatus status)
        {
            if ((status.Permissions & OwnerAll) == OwnerAll || status.Uid != Posix.EffectiveUserId) return;
            int error;
            if (!Posix.ChangeMode(folder, status.Permissions | OwnerAll, out error)) throw PosixFailure(path, error);
        }

        private static void RemovePosixDirectory(Posix.Descriptor parent, string name, string display, Posix.FileStatus expected)
        {
            Posix.FileStatus current;
            int error;
            if (!Posix.TryStat(parent.Value, name, Posix.AT_SYMLINK_NOFOLLOW, out current, out error))
                throw PosixFailure(display, error);
            if (!current.SameObject(expected))
                throw new UnsafeTreeEntryException(SafeText(display) + ": entry identity changed");
            if (!Posix.Unlink(parent.Value, name, true, out error)) throw PosixFailure(display, error);
        }
    }
}
#endif
