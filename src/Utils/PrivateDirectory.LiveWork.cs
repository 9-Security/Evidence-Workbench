using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Utils
{
    internal static partial class PrivateDirectory
    {
        /// <summary>A private working folder for a live copy (Amcache hive, SRUM database), see <see cref="CreateLiveCopyFolder"/>.</summary>
        internal sealed class LiveCopyFolder
        {
            internal string FolderPath;
            internal string Warning = "";
            internal uint Volume;
            internal ulong FileId;
            /// <summary>True when the folder is inside the held output folder; deletion then checks its identity.</summary>
            internal bool CheckIdentity;

            /// <summary>Removes the folder tree (see <see cref="HandleTreeDelete.DeleteTree(string, Action, uint, ulong, bool)"/>).</summary>
            internal void Delete()
            {
                if (!string.IsNullOrEmpty(FolderPath)) HandleTreeDelete.DeleteTree(FolderPath, null, Volume, FileId, CheckIdentity);
            }
        }

        /// <summary>Suffix (followed by a GUID) of the working folder created next to the collection output folder.</summary>
        internal const string LiveWorkSuffix = ".work-";
        /// <summary>Prefix of the held working folder in %SystemRoot%\Temp used when the sibling cannot be used.</summary>
        internal const string LiveWorkTempPrefix = "IRCOL_WORK_";

        /// <summary>Fixed text for the collection result when working copies could not be removed (the name is logged).</summary>
        internal const string LiveWorkLeftWarning = "Working copies could not be removed; see the log for the folder.";

        private static readonly object liveWorkLock = new object();
        private static string liveWorkRoot;
        private static Outcome liveWorkFolder;
        private static string liveWorkPath;

        /// <summary>
        /// While a collection holds its private output folder, elevated working copies go to a held private sibling
        /// folder <c>&lt;output&gt;.work-&lt;GUID&gt;</c> (created on first use, same checks and DACL as the output folder), or
        /// to a checked, held private folder in %SystemRoot%\Temp when the sibling is not protected, so they never enter the ZIP. Call
        /// <see cref="EndLiveWork"/> when the collectors are done.
        /// </summary>
        internal static void BeginLiveWork(string outputDir)
        {
            EndLiveWork();
            lock (liveWorkLock) liveWorkRoot = Path.GetFullPath(outputDir).TrimEnd('\\');
        }

        /// <summary>
        /// Stops placing working copies next to the output and removes the working folder (identity-checked, its held
        /// handle closed right before). Never throws: returns "" or <see cref="LiveWorkLeftWarning"/> after logging and
        /// printing the folder that was left behind. Packaging continues either way.
        /// </summary>
        internal static string EndLiveWork()
        {
            Outcome held;
            string path;
            lock (liveWorkLock)
            {
                held = liveWorkFolder;
                path = liveWorkPath;
                liveWorkRoot = null;
                liveWorkFolder = null;
                liveWorkPath = null;
            }
            if (held == null) return "";
            try
            {
                HandleTreeDelete.DeleteTree(path, held.Dispose, held.Volume, held.FileId, true);
                if (!Directory.Exists(path)) return "";
            }
            catch (Exception ex)
            {
                Logger.Warning("Working copies cleanup: " + HandleTreeDelete.SafeMessage(ex));
            }
            finally { held.Dispose(); }
            string note = "Working copies could not be removed: " + HandleTreeDelete.SafeText(path);
            Logger.Warning(note);
            try { Console.WriteLine("[!] " + note); } catch (Exception) { }
            return LiveWorkLeftWarning;
        }

        /// <summary>
        /// Creates a private working folder named <paramref name="prefix"/> plus a GUID. Elevated during a collection:
        /// inside the held working folder (see <see cref="BeginLiveWork"/>), with its identity kept for the deletion;
        /// throws when no held working folder can be created. Otherwise: in TEMP, as before.
        /// </summary>
        internal static LiveCopyFolder CreateLiveCopyFolder(string prefix)
        {
            var folder = new LiveCopyFolder();
            string name = prefix + Guid.NewGuid().ToString("N");
            if (IsElevated())
            {
                lock (liveWorkLock)
                {
                    string work = HeldLiveWork();
                    if (work != null)
                    {
                        folder.FolderPath = Path.Combine(work, name);
                        using (Outcome outcome = Create(folder.FolderPath, TempWording, false, true, true))
                        {
                            folder.Warning = outcome.Warning ?? "";
                            folder.Volume = outcome.Volume;
                            folder.FileId = outcome.FileId;
                        }
                        folder.CheckIdentity = true;
                        return folder;
                    }
                }
            }
            folder.FolderPath = Path.Combine(Path.GetTempPath(), name);
            folder.Warning = CreateForLiveCopy(folder.FolderPath);
            return folder;
        }

        // Under liveWorkLock. Outside a collection: null. Otherwise creates the held working folder once: the sibling
        // <output>.work-<GUID> (create-new, link refusal, output DACL) when it is protected without warnings, else a
        // TEMP folder with the same principal set; both keep their handle without delete sharing until EndLiveWork.
        private static string HeldLiveWork()
        {
            if (liveWorkRoot == null) return null;
            if (liveWorkPath != null) return liveWorkPath;
            string guid = Guid.NewGuid().ToString("N");
            string work = liveWorkRoot + LiveWorkSuffix + guid;
            Outcome held = IsRemote(liveWorkRoot) ? null : TryHoldLiveWork(work, false, "next to the output");
            if (held == null)
            {
                // Not the user's environment TEMP: a folder the unelevated half of the account may control.
                string fallbackBase = LiveWorkFallbackBase();
                work = fallbackBase == null ? null : Path.Combine(fallbackBase, LiveWorkTempPrefix + guid);
                held = work == null ? null : TryHoldLiveWork(work, true, "in the Windows TEMP folder");
            }
            if (held == null)
                throw new IOException("No checked private working folder could be created; elevated working copies are not made.");
            liveWorkFolder = held;
            liveWorkPath = work;
            Logger.Info("Elevated working copies use " + HandleTreeDelete.SafeText(work));
            return work;
        }

        // Create-new with the output checks (link walk, final path, DACL) and a held handle; accepted only when
        // protected without any warning (with checkParents, also none about the folders above).
        private static Outcome TryHoldLiveWork(string path, bool checkParents, string where)
        {
            Outcome outcome = null;
            try
            {
                outcome = Create(path, LiveWorkWording, checkParents, true, true);
                bool rejected = outcome.Status != Protected || !string.IsNullOrEmpty(outcome.Warning);
#if INCLUDE_TESTS
                rejected |= !checkParents && RejectLiveWorkSiblingForTest;
#endif
                if (!rejected) return outcome;
                Logger.Warning("Working folder " + where + " is not protected; not used.");
                PrivateOutputFile.TryDeleteByHandle(outcome.Handle, "unprotected working folder");
                outcome.Dispose();
                return null;
            }
            catch (Exception ex)
            {
                if (outcome != null) outcome.Dispose();
                Logger.Warning("Working folder not created " + where + ": " + HandleTreeDelete.SafeMessage(ex));
                return null;
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetWindowsDirectoryW(System.Text.StringBuilder buffer, uint size);

        // %SystemRoot%\Temp from GetWindowsDirectory (not from the environment); null when unavailable.
        private static string LiveWorkFallbackBase()
        {
#if INCLUDE_TESTS
            if (LiveWorkFallbackBaseForTest != null) return LiveWorkFallbackBaseForTest;
#endif
            var buffer = new System.Text.StringBuilder(260);
            uint length = GetWindowsDirectoryW(buffer, (uint)buffer.Capacity);
            if (length == 0 || length >= buffer.Capacity) return null;
            return Path.Combine(buffer.ToString(), "Temp");
        }
    }
}
