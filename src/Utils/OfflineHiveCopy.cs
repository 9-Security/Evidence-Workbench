using System;
using System.Collections.Generic;
using System.IO;
using IR_Collect.Collectors;
namespace IR_Collect.Utils
{
    internal sealed class OfflineHiveCopy
    {
        internal bool LogsSkipped { get; private set; }
        internal string HivePath { get; private set; }
        internal string DirectoryPath { get; private set; }
        private PrivateDirectory.LiveCopyFolder folder;
        /// <summary>A refusal decided by the evidence screen or the copy budget, as opposed to a temp-side failure.</summary>
        private sealed class HiveReadException : IOException
        {
            internal string Status { get; private set; }
            internal HiveReadException(string status) : base(status) { Status = status; }
        }

        internal static OfflineHiveCopy Create(string source, IList<string> notes, long limit = 1073741824L, IList<string> cleanupNotes = null)
        {
            if (string.IsNullOrEmpty(source) || source.EndsWith(".") || source.EndsWith(" ")) { notes.Add("Hive not read: unsafe name"); return null; }
            try { source = Path.GetFullPath(source); }
            catch (Exception) { notes.Add("Hive not read: Unreadable " + SafeLeaf(source)); return null; }
            var copy = new OfflineHiveCopy();
            try
            {
                // Elevated live collection: the working copy goes into a held private working folder next to the output
                // (or in %SystemRoot%\Temp), never inside the output tree, so the unelevated half of the same account
                // cannot read it or swap the folder and it never enters the ZIP.
                copy.folder = PrivateDirectory.CreateLiveCopyFolder("IRCOL_HIVE_");
                copy.DirectoryPath = copy.folder.FolderPath;
                copy.HivePath = Path.Combine(copy.DirectoryPath, Path.GetFileName(source));
                long remaining = limit;
                Probe(source, copy.HivePath, false, ref remaining);
                foreach (string suffix in new[] { ".LOG", ".LOG1", ".LOG2", ".idx" })
                    copy.CopySidecar(source, copy.HivePath, suffix, notes, ref remaining);
                return copy;
            }
            catch (HiveReadException ex)
            {
                notes.Add("Hive not read: " + (ex.Status == "copy size limit" ? "Unreadable" : ex.Status) + " " + Path.GetFileName(source));
                if (ex.Status == "copy size limit") notes.Add("Hive and logs exceed total copy size limit (default 1 GiB).");
                copy.Cleanup(false, cleanupNotes ?? notes);
                return null;
            }
            catch (Exception ex)
            {
                notes.Add("Hive not read: temporary copy failed (" + ex.Message + ") " + Path.GetFileName(source));
                copy.Cleanup(false, cleanupNotes ?? notes);
                return null;
            }
        }

        // Transaction logs and the Velociraptor index are optional: a refused or unreadable one is skipped
        // with a note so that one planted sidecar cannot suppress the whole hive.
        internal const string SparseNote = "Velociraptor sparse index present; hive was read as stored";
        internal const string LogSkippedPrefix = "Hive log skipped: ";

        internal static bool CheckSource(string source, out string status)
        {
            long unused = 0;
            status = "unsafe name";
            if (source.EndsWith(".") || source.EndsWith(" ")) return false;
            try { return Probe(Path.GetFullPath(source), null, false, ref unused); }
            catch (HiveReadException ex) { status = ex.Status; }
            catch (Exception) { status = "Unreadable"; }
            return false;
        }

        internal static bool HasCompanion(string source, string suffix)
        {
            // A refused companion (reparse point, remote, non-regular) counts as present for logs and is never
            // opened again: following it with File.Exists could reach a remote share.
            try
            {
                string lower = suffix.ToLowerInvariant();
                return ProbeCompanion(source, suffix) || (lower != suffix && ProbeCompanion(source, lower));
            }
            catch (HiveReadException) { return suffix != ".idx"; }
            catch (Exception) { return false; }
        }

        private static bool ProbeCompanion(string source, string suffix)
        {
            long unused = 0;
            return Probe(source + suffix, null, true, ref unused);
        }

        private void CopySidecar(string source, string hiveCopy, string suffix, IList<string> notes, ref long remaining)
        {
            string destination = hiveCopy + suffix;
            string current = source + suffix;
            try
            {
                if (suffix == ".idx")
                {
                    if (HasCompanion(source, suffix)) notes.Add(SparseNote);
                    return;
                }
                bool found = Probe(current, destination, true, ref remaining);
                if (!found)
                {
                    current = source + suffix.ToLowerInvariant();
                    found = Probe(current, destination, true, ref remaining);
                }
            }
            catch (HiveReadException ex)
            {
                LogsSkipped = true;
                notes.Add(LogSkippedPrefix + (ex.Status == "copy size limit" ? "over copy size limit" : ex.Status) + " " + Path.GetFileName(current));
            }
        }

        private static string SafeLeaf(string path)
        {
            try { return Path.GetFileName(path); } catch (Exception) { return "(invalid name)"; }
        }

        private static bool Probe(string source, string destination, bool optional, ref long remaining)
        {
            string status = SystemCollector.ModulePathReadStatus(source);
            if (status != null) throw new HiveReadException(status);
            using (var handle = SystemCollector.OpenModuleFile(source, out status, true))
            {
                if (handle == null) { if (optional && status == "Missing") return false; throw new HiveReadException(status ?? "Unreadable"); }
                if (destination == null) return true;
                try
                {
                    using (var input = new FileStream(handle, FileAccess.Read))
                    {
                        if (input.Length > remaining) throw new HiveReadException("copy size limit");
                        using (var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        {
                            byte[] buffer = new byte[65536];
                            int count;
                            while ((count = input.Read(buffer, 0, buffer.Length)) != 0)
                            {
                                if (count > remaining) throw new HiveReadException("copy size limit");
                                remaining -= count;
                                output.Write(buffer, 0, count);
                            }
                        }
                    }
                }
                catch (IOException ex)
                {
                    // Never leave a truncated hive or log in the copy folder: reg load would use it.
                    try { if (File.Exists(destination)) File.Delete(destination); } catch (Exception) { }
                    if (ex is HiveReadException) throw;
                    throw new HiveReadException("Unreadable");
                }
            }
            return true;
        }
        internal static string UnloadFailureNote(string mount, string folder, string error)
        { return "reg unload failed; mount=" + mount + "; temporary hive copy retained=" + folder + "; error=" + error; }
        internal void RecordUnloadFailure(string mount, string error, IList<string> notes)
        {
            string note = UnloadFailureNote(mount, DirectoryPath, error);
            notes.Add(note); Logger.Warning(note);
        }
        internal void Cleanup(bool stillLoaded, IList<string> notes)
        {
            if (stillLoaded || string.IsNullOrEmpty(DirectoryPath)) return;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                try { folder.Delete(); return; }
                catch (Exception ex)
                {
                    var unsafeEntry = ex as UnsafeTreeEntryException;
                    if (unsafeEntry == null && attempt < 3) { System.Threading.Thread.Sleep(200); continue; }
                    string note = "Temporary hive cleanup failed: " + HandleTreeDelete.SafeText(DirectoryPath) + ": " + HandleTreeDelete.SafeMessage(ex);
                    notes.Add(note);
                    if (unsafeEntry == null || !unsafeEntry.Logged) Logger.Warning(note);
                    return;
                }
            }
        }
    }
}
