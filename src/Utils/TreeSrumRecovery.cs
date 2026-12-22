using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Utils
{
    internal sealed class EsentutlRunResult
    {
        internal int ExitCode;
        internal bool TimedOut;
        internal bool GrewPastCap;
        internal long GrowthCapBytes;
        internal bool MeasurementFailed;
        internal bool LowFreeSpace;
        internal bool FreeSpaceCheckFailed;
        internal long AvailableFreeSpaceBytes;
        internal bool JobAssignFailed;
        internal bool CouldNotStop;
        internal string ErrorMessage;
        internal string StdOut;
        internal string StdErr;
    }

    internal sealed class TreeSrumRecoveryResult
    {
        internal bool Recovered;
        internal SrumExportResult Export;
        internal string Notice;
        internal string FailureReason;
        internal string CleanupWarning;
    }

    /// <summary>
    /// Recovers a dirty-shutdown (<c>JET_err -550</c>) offline SRUM database (<c>SRUDB.dat</c>)
    /// by copying the database and its beside-database <c>SRU</c> transaction logs read-only into
    /// a protected private folder isolated by handle identity under the analysis workspace,
    /// running <c>esentutl /r SRU</c> inside a non-inheritable kill-on-close Windows Job Object
    /// exclusively on that private copy with free-space and growth caps, reading the recovered copy
    /// while holding the private folder handle without delete sharing, and removing the private
    /// folder through a verified handle. Evidence files are never opened for writing and no
    /// evidence path is passed to <c>esentutl</c>.
    /// </summary>
    internal static partial class TreeSrumRecovery
    {
        internal const string BaseName = "SRU";
        internal const int MaxLogAndJrsFiles = 64;
        internal const long MaxDatabaseBytes = 1024L * 1024L * 1024L;
        internal const long MaxTotalCopyBytes = 2L * 1024L * 1024L * 1024L;
        internal const long MinFreeSpaceMarginBytes = 1024L * 1024L * 1024L;
        internal const long MaxPrivateDirGrowthCapBytes = 4L * 1024L * 1024L * 1024L;
        internal const long MaxPrivateDirGrowthOverCopyBytes = 2L * 1024L * 1024L * 1024L;
        internal const int EsentutlTimeoutMs = 120000;
        internal const int GrowthPollIntervalMs = 500;
        internal const int StopConfirmTimeoutMs = 5000;
        internal const int MaxDirectoryEntriesScanned = 4096;

        internal const string RecoveryLoadNotice =
            "SRUDB.dat was dirty; transaction logs were replayed on a private copy (evidence unchanged).";
        internal const string RecoveredRowParserNote =
            "Read after ESE transaction-log recovery on a private copy (evidence unchanged).";

        private const int MaxCapturedOutputChars = 8192;
        private const int MaxWarningSnippetChars = 200;

#if INCLUDE_TESTS
        internal static Func<string, string, string, int, EsentutlRunResult> RunEsentutlForTest;
        internal static Func<string, string, string, IEsentutlProcess> StartEsentutlProcessForTest;
        internal static Func<string, SrumExportResult> ExportSrumForTest;
        internal static Func<string, SafeFileHandle, string> GetFinalPathForTest;
        internal static Func<string, long?> GetAvailableFreeSpaceBytesForTest;
        internal static Func<string, long?> MeasurePrivateDirSizeForTest;
        internal static Func<string, int?> FailMeasureEntryOpenWin32ErrorForTest;
        internal static Action<string> OnBeforeCreatePrivateDirForTest;
        internal static Action<string> OnAfterCreatePrivateDirForTest;
        internal static Func<string, string> FailDaclVerificationForTest;
        internal static Action<string> OnBeforeCopySourceFileForTest;
        internal static Func<string, Stream, Stream> WrapCopySourceStreamForTest;
        internal static Func<string, IEnumerable<string>> EnumerateSruDirectoryForTest;
        internal static long? MaxDatabaseBytesForTest;
        internal static long? MaxTotalCopyBytesForTest;
        internal static int? MaxLogAndJrsFilesForTest;
        internal static int? MaxDirectoryEntriesScannedForTest;
        internal static int? EsentutlTimeoutMsForTest;
        internal static int? GrowthPollIntervalMsForTest;
        internal static int? StopConfirmTimeoutMsForTest;
        internal static long? MaxPrivateDirGrowthCapBytesForTest;
        internal static long? MaxPrivateDirGrowthOverCopyBytesForTest;
#endif

        internal static SrumExportResult ExportSrum(string dbPath)
        {
#if INCLUDE_TESTS
            if (ExportSrumForTest != null)
                return ExportSrumForTest(dbPath);
#endif
            return SrumExporter.Export(dbPath);
        }

        internal static TreeSrumRecoveryResult TryRecoverAndExport(string dbPath, string sourceRoot, string outputRoot)
        {
            var result = new TreeSrumRecoveryResult();
            if (string.IsNullOrWhiteSpace(dbPath))
                return result;

            string privateDir = null;
            PrivateDirIdentity privateDirIdentity = null;
            SafeFileHandle privateDirHandle = null;
            bool privateDirCreated = false;
            bool privateDirTrusted = false;
            bool skipPrivateCleanup = false;
            SrumSelectionResult selection = null;

            try
            {
                selection = SelectSrumRecoverySet(dbPath, true);
                if (selection == null || selection.DatabaseMissing)
                    return result;

                if (selection.Status != SrumSelectionStatus.Eligible)
                {
                    result.FailureReason = selection.SkipReason;
                    return result;
                }

                string evidenceRootFinal;
                string sruDirFinal;
                string isolationErr;
                if (!TryResolveEvidenceFinalPaths(sourceRoot, selection.SruDir, out evidenceRootFinal, out sruDirFinal, out isolationErr))
                {
                    result.FailureReason = isolationErr;
                    return result;
                }

                string chosenParent;
                if (!TryValidateAndPrepareParentDirectory(outputRoot, evidenceRootFinal, sruDirFinal, out chosenParent, out isolationErr))
                {
                    result.FailureReason = isolationErr;
                    return result;
                }

                if (!TryCreateAndVerifyPrivateDirectory(
                    chosenParent,
                    evidenceRootFinal,
                    sruDirFinal,
                    out privateDir,
                    out privateDirHandle,
                    out privateDirIdentity,
                    out privateDirCreated,
                    out privateDirTrusted,
                    out isolationErr))
                {
                    result.FailureReason = isolationErr;
                    return result;
                }

                string cleanPrivateDir = Path.GetFullPath(privateDir).TrimEnd('\\', '/');

                long requiredFreeBytes = ComputeRequiredFreeSpaceBytes(selection.TotalBytes);
                long availableFreeBytes;
                if (!TryGetAvailableFreeSpaceBytes(cleanPrivateDir, out availableFreeBytes))
                {
                    result.FailureReason = "recovery skipped: could not determine free disk space on private workspace volume";
                    return result;
                }
                if (availableFreeBytes < requiredFreeBytes)
                {
                    result.FailureReason = "recovery skipped: insufficient free disk space on private workspace volume (need " +
                        FormatByteSize(requiredFreeBytes) + ", available " + FormatByteSize(availableFreeBytes) + ")";
                    return result;
                }

                bool alreadyGone;
                string idReason;
                if (!VerifyPrivateDirectoryIdentity(cleanPrivateDir, privateDirHandle, privateDirIdentity, false, out alreadyGone, out idReason))
                {
                    result.FailureReason = "recovery stopped: private folder identity changed before copy (" +
                        SanitizeWarningText(idReason, 120) + ")";
                    return result;
                }

                long maxDbBytes = GetEffectiveMaxDatabaseBytes();
                long remainingTotal = GetEffectiveMaxTotalCopyBytes();
                long actualCopiedBytes = 0L;

                string copiedDbPath = Path.Combine(cleanPrivateDir, "SRUDB.dat");
                string copyErr;
                long dbCopied;
                if (!CopyFromHeldHandle(
                    selection.Database.HeldHandle,
                    selection.Database.FullPath,
                    selection.Database.Size,
                    copiedDbPath,
                    maxDbBytes,
                    ref remainingTotal,
                    out dbCopied,
                    out copyErr))
                {
                    result.FailureReason = copyErr;
                    return result;
                }
                actualCopiedBytes += dbCopied;
                selection.Database.Dispose();

                for (int i = 0; i < selection.Sidecars.Count; i++)
                {
                    SelectedSruFile item = selection.Sidecars[i];
                    string destPath = Path.Combine(cleanPrivateDir, item.Leaf);
                    long sideCopied;
                    if (!CopyFromHeldHandle(
                        item.HeldHandle,
                        item.FullPath,
                        item.Size,
                        destPath,
                        remainingTotal,
                        ref remainingTotal,
                        out sideCopied,
                        out copyErr))
                    {
                        result.FailureReason = copyErr;
                        return result;
                    }
                    actualCopiedBytes += sideCopied;
                    item.Dispose();
                }

                if (!VerifyPrivateDirectoryIdentity(cleanPrivateDir, privateDirHandle, privateDirIdentity, false, out alreadyGone, out idReason))
                {
                    result.FailureReason = "recovery stopped: private folder identity changed before esentutl (" +
                        SanitizeWarningText(idReason, 120) + ")";
                    return result;
                }

                int timeoutMs = GetEffectiveEsentutlTimeoutMs();
                long growthCapBytes = ComputeEffectiveGrowthCapBytes(actualCopiedBytes);
                long requiredBeforeEsentutlBytes = ComputeRequiredFreeSpaceBeforeEsentutlBytes(actualCopiedBytes, growthCapBytes);
                long availableBeforeEsentutlBytes;
                if (!TryGetAvailableFreeSpaceBytes(cleanPrivateDir, out availableBeforeEsentutlBytes))
                {
                    result.FailureReason = "recovery skipped: could not determine free disk space on private workspace volume before esentutl";
                    return result;
                }
                if (availableBeforeEsentutlBytes < requiredBeforeEsentutlBytes)
                {
                    result.FailureReason = "recovery skipped: insufficient free disk space on private workspace volume before esentutl (need " +
                        FormatByteSize(requiredBeforeEsentutlBytes) + ", available " +
                        FormatByteSize(availableBeforeEsentutlBytes) + ")";
                    return result;
                }

                EsentutlRunResult run;
                try
                {
                    string exe = IR_Collect.Collector.CommandHelper.ResolveSystemTool("esentutl");
                    string args = BuildEsentutlArguments(cleanPrivateDir);
                    run = RunEsentutl(
                        exe,
                        args,
                        cleanPrivateDir,
                        privateDirIdentity,
                        privateDirHandle,
                        timeoutMs,
                        growthCapBytes);
                }
                catch (Exception ex)
                {
                    result.FailureReason = "esentutl failed to start: " + SanitizeWarningText(ex.Message, MaxWarningSnippetChars);
                    return result;
                }

                if (run == null)
                {
                    result.FailureReason = "esentutl returned no result";
                    return result;
                }

                if (run.CouldNotStop)
                {
                    skipPrivateCleanup = true;
                    string prefix = BuildUnstoppedPrefix(run, timeoutMs, growthCapBytes);
                    string safePrivateDir = SanitizeWarningText(cleanPrivateDir, 260);
                    result.FailureReason = prefix + "esentutl could not be stopped; private folder not deleted: " + safePrivateDir;
                    Logger.Warning("TreeSrumRecovery: " + result.FailureReason);
                    return result;
                }

                if (run.JobAssignFailed)
                {
                    result.FailureReason = "recovery skipped: could not assign esentutl to job object";
                    return result;
                }

                if (run.GrewPastCap)
                {
                    long reportedCap = run.GrowthCapBytes > 0L ? run.GrowthCapBytes : growthCapBytes;
                    result.FailureReason = "recovery stopped: private copy grew past " + FormatByteSize(reportedCap);
                    return result;
                }

                if (run.MeasurementFailed)
                {
                    result.FailureReason = "recovery stopped: private copy could not be measured";
                    return result;
                }

                if (run.LowFreeSpace)
                {
                    result.FailureReason = "recovery stopped: free disk space on private workspace volume fell below " +
                        FormatByteSize(MinFreeSpaceMarginBytes) + " (available " +
                        FormatByteSize(run.AvailableFreeSpaceBytes) + ")";
                    return result;
                }

                if (run.FreeSpaceCheckFailed)
                {
                    result.FailureReason = "recovery stopped: could not determine free disk space on private workspace volume during replay";
                    return result;
                }

                if (run.TimedOut)
                {
                    string snippet = SelectAndSanitizeOutputLine(run.StdOut, run.StdErr);
                    result.FailureReason = "esentutl timed out after " +
                        (timeoutMs / 1000).ToString(CultureInfo.InvariantCulture) + "s" +
                        (snippet.Length > 0 ? ": " + snippet : "");
                    return result;
                }

                if (!string.IsNullOrEmpty(run.ErrorMessage))
                {
                    result.FailureReason = "esentutl failed: " + SanitizeWarningText(run.ErrorMessage, MaxWarningSnippetChars);
                    return result;
                }

                if (!VerifyPrivateDirectoryIdentity(cleanPrivateDir, privateDirHandle, privateDirIdentity, false, out alreadyGone, out idReason))
                {
                    result.FailureReason = "recovery stopped: private folder identity changed after esentutl (" +
                        SanitizeWarningText(idReason, 120) + ")";
                    return result;
                }

                // Always measure the private folder once more after esentutl exits (for any exit code)
                // before accepting the result, catching growth that completed before a poll tick.
                long postExitBytes;
                if (!TryMeasurePrivateDirectorySize(
                    cleanPrivateDir,
                    privateDirIdentity,
                    privateDirHandle,
                    growthCapBytes,
                    out postExitBytes))
                {
                    result.FailureReason = "recovery stopped: private copy could not be measured";
                    return result;
                }
                if (postExitBytes > growthCapBytes)
                {
                    result.FailureReason = "recovery stopped: private copy grew past " + FormatByteSize(growthCapBytes);
                    return result;
                }

                if (run.ExitCode != 0)
                {
                    string snippet = SelectAndSanitizeOutputLine(run.StdOut, run.StdErr);
                    result.FailureReason = "esentutl exited with " +
                        run.ExitCode.ToString(CultureInfo.InvariantCulture) +
                        (snippet.Length > 0 ? ": " + snippet : "");
                    return result;
                }

                if (!VerifyPrivateDirectoryIdentity(cleanPrivateDir, privateDirHandle, privateDirIdentity, false, out alreadyGone, out idReason))
                {
                    result.FailureReason = "recovery stopped: private folder identity changed before export (" +
                        SanitizeWarningText(idReason, 120) + ")";
                    return result;
                }

                SrumExportResult recovered = ExportSrum(copiedDbPath);
                GC.KeepAlive(privateDirHandle);

                if (recovered == null || (recovered.AppRows.Count == 0 && recovered.NetworkRows.Count == 0))
                {
                    string note = recovered != null && recovered.ParserNotes != null && recovered.ParserNotes.Count > 0
                        ? SanitizeWarningText(recovered.ParserNotes[0], MaxWarningSnippetChars)
                        : "no rows parsed";
                    result.FailureReason = "after log recovery on a private copy: " + note;
                    return result;
                }

                TagRecoveredRows(recovered);
                result.Recovered = true;
                result.Export = recovered;
                result.Notice = RecoveryLoadNotice;
                return result;
            }
            catch (Exception ex)
            {
                result.FailureReason = "recovery failed: " + SanitizeWarningText(ex.Message, MaxWarningSnippetChars);
                return result;
            }
            finally
            {
                if (selection != null)
                    selection.Dispose();

                if (skipPrivateCleanup)
                {
                    if (privateDirHandle != null)
                    {
                        privateDirHandle.Dispose();
                        privateDirHandle = null;
                    }
                }
                else if (privateDirCreated && !string.IsNullOrEmpty(privateDir))
                {
                    result.CleanupWarning = privateDirTrusted
                        ? CleanupPrivateDirectory(privateDir, ref privateDirHandle, privateDirIdentity)
                        : CleanupUntrustedEmptyPrivateDirectory(privateDir, ref privateDirHandle, privateDirIdentity);
                }
                else if (privateDirHandle != null)
                {
                    privateDirHandle.Dispose();
                    privateDirHandle = null;
                }
            }
        }

        private static string BuildUnstoppedPrefix(EsentutlRunResult run, int timeoutMs, long growthCapBytes)
        {
            if (run.GrewPastCap)
                return "recovery stopped: private copy grew past " + FormatByteSize(run.GrowthCapBytes > 0L ? run.GrowthCapBytes : growthCapBytes) + "; ";
            if (run.MeasurementFailed)
                return "recovery stopped: private copy could not be measured; ";
            if (run.LowFreeSpace)
                return "recovery stopped: free disk space fell below " + FormatByteSize(MinFreeSpaceMarginBytes) + "; ";
            if (run.FreeSpaceCheckFailed)
                return "recovery stopped: free disk space could not be checked; ";
            if (run.TimedOut)
                return "esentutl timed out after " + (timeoutMs / 1000).ToString(CultureInfo.InvariantCulture) + "s; ";
            return "";
        }

        internal static string BuildEsentutlArguments(string privateDir)
        {
            if (string.IsNullOrWhiteSpace(privateDir))
                throw new ArgumentException("Private recovery directory is required.", "privateDir");
            string cleanDir = Path.GetFullPath(privateDir).TrimEnd('\\', '/');
            if (cleanDir.Length == 0 || cleanDir.IndexOf('"') >= 0 || (cleanDir.Length == 2 && cleanDir[1] == ':'))
                throw new InvalidOperationException("Invalid private recovery directory path.");
            return "/r " + BaseName + " /l \"" + cleanDir + "\" /s \"" + cleanDir + "\" /d \"" + cleanDir + "\" /i /o";
        }

        private static void TagRecoveredRows(SrumExportResult export)
        {
            if (export == null)
                return;
            for (int i = 0; i < export.NetworkRows.Count; i++)
            {
                SrumNetworkRecord row = export.NetworkRows[i];
                if (row != null)
                    row.ParserNote = AppendParserNote(row.ParserNote, RecoveredRowParserNote);
            }
            for (int i = 0; i < export.AppRows.Count; i++)
            {
                SrumAppRecord row = export.AppRows[i];
                if (row != null)
                    row.ParserNote = AppendParserNote(row.ParserNote, RecoveredRowParserNote);
            }
        }

        private static string AppendParserNote(string existing, string suffix)
        {
            if (string.IsNullOrWhiteSpace(existing))
                return suffix;
            if (existing.IndexOf(suffix, StringComparison.OrdinalIgnoreCase) >= 0)
                return existing;
            return existing.TrimEnd() + " " + suffix;
        }

        internal static string SelectAndSanitizeOutputLine(string stdOut, string stdErr)
        {
            string chosen = PickFirstRelevantLine(stdErr, true);
            if (string.IsNullOrEmpty(chosen))
                chosen = PickFirstRelevantLine(stdOut, true);
            return SanitizeWarningText(chosen, MaxWarningSnippetChars);
        }

        private static string PickFirstRelevantLine(string text, bool preferErrorLine)
        {
            if (string.IsNullOrWhiteSpace(text))
                return "";

            string firstNonEmpty = "";
            string[] lines = text.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < lines.Length; i++)
            {
                string trimmed = lines[i].Trim();
                if (trimmed.Length == 0)
                    continue;
                if (firstNonEmpty.Length == 0)
                    firstNonEmpty = trimmed;
                if (preferErrorLine &&
                    (trimmed.StartsWith("Operation terminated with error", StringComparison.OrdinalIgnoreCase) ||
                     trimmed.StartsWith("Error:", StringComparison.OrdinalIgnoreCase)))
                {
                    return trimmed;
                }
            }
            return firstNonEmpty;
        }
    }
}
