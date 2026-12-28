using System;
using System.Collections.Generic;
using System.Globalization;
using IR_Collect.Utils.Regf;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using BranchMap = System.Collections.Generic.Dictionary<string, System.Collections.Generic.Dictionary<string, string>>;
using System.IO;
using System.Linq;
using System.Text;

namespace IR_Collect.Utils
{
    public sealed class AmcacheProgramRecord
    {
        public string RegistryKey { get; set; }
        public string ProgramName { get; set; }
        public string Publisher { get; set; }
        public string Version { get; set; }
        public string ProductName { get; set; }
        public string InstallDate { get; set; }
        public string UninstallString { get; set; }
        public string ProgramId { get; set; }
        public string ParserNote { get; set; }
    }

    public sealed class AmcacheFileRecord
    {
        public string RegistryKey { get; set; }
        public string Path { get; set; }
        public string FileName { get; set; }
        public string Hash { get; set; }
        public string ProductName { get; set; }
        public string Publisher { get; set; }
        public string ProgramId { get; set; }
        public string FirstObservedTime { get; set; }
        public string ExecutedTime { get; set; }
        public string ParserNote { get; set; }
    }

    public sealed class AmcacheParseResult
    {
        public List<AmcacheProgramRecord> Programs { get; private set; }
        public List<AmcacheFileRecord> Files { get; private set; }
        public List<string> ParserNotes { get; private set; }
        public bool FallbackUsed { get; set; }
        public bool Incomplete { get; set; }
        public readonly List<string> OperationalNotes = new List<string>();
        public bool RegLoadFailed { get; set; }
        internal bool DirtyReplayFailed { get; set; }
        public bool RecoveryFailed { get; set; }
        public bool LogsSkipped { get; set; }
        public bool Failed { get { return FallbackUsed || Incomplete || LogsSkipped || RecoveryFailed; } }

        public AmcacheParseResult()
        {
            Programs = new List<AmcacheProgramRecord>();
            Files = new List<AmcacheFileRecord>();
            ParserNotes = new List<string>();
        }
    }

    public static class AmcacheParser
    {
        private const string LegacyProgramsBranch = @"Root\Programs";
        private const string LegacyFilesBranch = @"Root\File";
        // Value names containing '\0' are skipped by both readers, so this reserved key cannot collide.
        private const string LastWriteKey = "\0LastWrite";
        private static readonly DateTime UnixEpochUtc = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        private static readonly long MinInstallUnixSeconds = (long)(new DateTime(1990, 1, 1, 0, 0, 0, DateTimeKind.Utc) - UnixEpochUtc).TotalSeconds;
        private static readonly long MaxInstallUnixSecondsExclusive = (long)(new DateTime(2101, 1, 1, 0, 0, 0, DateTimeKind.Utc) - UnixEpochUtc).TotalSeconds;

        public static AmcacheParseResult ParseHive(string hivePath)
        {
            var result = new AmcacheParseResult();
            if (string.IsNullOrWhiteSpace(hivePath))
            {
                result.FallbackUsed = true;
                result.ParserNotes.Add("Amcache hive not found; wrote header-only CSV.");
                return result;
            }

            var reader = new AmcacheParseResult();
            bool recover;
            string failure;
            try { failure = ReadOffline(hivePath, reader, out recover); }
            catch (Exception ex)
            {
                if (IsCritical(ex)) throw;
                recover = false;
                failure = "failed: " + Shorten(ex.Message, 200);
            }
            if (failure == null && !recover) return reader;

            string fallbackNote = "Offline Amcache reader " +
                (failure ?? "could not fully replay dirty hive logs") + "; trying reg load.";
#if INCLUDE_TESTS
            if (MountForTest != null) result = MountForTest(result);
            else
#endif
                result = ReadMounted(hivePath, result);
            if ((!recover && reader.Programs.Count + reader.Files.Count == 0) || (!result.Failed && !result.RegLoadFailed && result.Programs.Count + result.Files.Count > 0))
            {
                result.ParserNotes.Add(fallbackNote);
                return result;
            }

            reader.RecoveryFailed = true;
            reader.DirtyReplayFailed = recover;
            reader.Incomplete = true;
            if (failure != null) reader.ParserNotes.Add("Offline Amcache reader " + failure);
            reader.RegLoadFailed = result.RegLoadFailed;
            reader.LogsSkipped = result.LogsSkipped;
            reader.OperationalNotes.AddRange(result.OperationalNotes);
            reader.ParserNotes.Add("reg load recovery failed: " +
                (result.ParserNotes.Count > 0 ? Shorten(result.ParserNotes[0], 300) : "no entries"));
            foreach (string note in result.ParserNotes)
                if (note.StartsWith(OfflineHiveCopy.LogSkippedPrefix, StringComparison.Ordinal) && !reader.ParserNotes.Contains(note))
                    reader.ParserNotes.Add(note);
            return reader;
        }

#if INCLUDE_TESTS
        [ThreadStatic] internal static Func<AmcacheParseResult, AmcacheParseResult> MountForTest;
        [ThreadStatic] internal static Func<string, MountedKey> OpenForTest;
        [ThreadStatic] internal static int KeyLimitForTest;
        [ThreadStatic] internal static int PathsForTest, WorkForTest;
        [ThreadStatic] internal static int OutputForTest;
#endif
        private static string ReadOffline(string path, AmcacheParseResult result, out bool recover)
        {
            recover = false;
            // Same screen as the copy path. A TOCTOU gap remains when TryOpen reopens the file.
            string refusal;
            if (!OfflineHiveCopy.CheckSource(path, out refusal))
            {
                result.FallbackUsed = true;
                result.ParserNotes.Add("Hive not read: " + refusal + " Amcache.hve");
                return null;
            }
            RegfHive hive;
            RegfOpenStatus status;
            string error;
            if (!RegfHive.TryOpen(path, out hive, out status, out error))
            {
                if (status == RegfOpenStatus.WorkLimit || status == RegfOpenStatus.TooLarge)
                {
                    Limited(result, null);
                    return null;
                }
                return "open failed (" + status + "): " + Shorten(error ?? "", 200);
            }

            using (hive)
            {
                long before = ShimCacheParser.DiagnosticCount(hive);
                var budget = new ReadBudget();
#if INCLUDE_TESTS
                if (PathsForTest > 0) budget.Paths = PathsForTest;
                if (OutputForTest > 0) budget.Output = OutputForTest;
#endif
                try
                {
                    ReadBranches(result, branch =>
                    {
                        var map = new BranchMap(StringComparer.OrdinalIgnoreCase);
                        try { return ReadBranch(hive, branch, result, budget, map); }
                        catch (Exception ex)
                        {
                            if (IsCritical(ex)) throw;
                            budget.RecordFailure(ex);
                            return map;
                        }
                    }, () => budget.InvalidNames || budget.Failure != null);
                }
                catch (Exception ex)
                {
                    if (IsCritical(ex)) throw;
                    budget.RecordFailure(ex);
                }
                ReportDepth(result, budget);
                if (hive.ChecksumMismatch) result.ParserNotes.Add("Amcache hive checksum mismatch.");
                if (hive.IsDirty || hive.LogsApplied || hive.LogsPartiallyApplied)
                    result.ParserNotes.Add("Dirty Amcache hive: logs " +
                        (hive.LogsPartiallyApplied ? "partially applied" : hive.LogsApplied ? "applied" : "not applied") +
                        ". " + hive.DirtyReason);
                if (ReaderLimited(hive)) Limited(result, null);
                if (result.Incomplete)
                {
                    if (budget.Failure != null) result.ParserNotes.Add("Offline Amcache reader " + budget.Failure);
                    return null;
                }
                if (budget.Failure != null) return "failed: " + budget.Failure;
                if (hive.IsStopped || ShimCacheParser.DiagnosticCount(hive) != before)
                    return "lookup incomplete (corrupt or limited registry entries)";
                recover = hive.IsDirty && (!hive.LogsApplied || hive.LogsPartiallyApplied) &&
                    (hive.DirtyReason != RegfLogReplay.ReasonNoLogs ||
                     OfflineHiveCopy.HasCompanion(path, ".LOG") || OfflineHiveCopy.HasCompanion(path, ".LOG1") ||
                     OfflineHiveCopy.HasCompanion(path, ".LOG2"));
                if (OfflineHiveCopy.HasCompanion(path, ".idx")) result.ParserNotes.Add(OfflineHiveCopy.SparseNote);
                return null;
            }
        }

        private static bool ReaderLimited(RegfHive hive)
        {
            return hive.WorkLimitHit || hive.SubkeyLimitKeys != 0 || hive.ValueLimitKeys != 0 ||
                hive.ValueDataLimitKeys != 0 || hive.OversizedValuesSkipped != 0;
        }

        private const int MaxBranchFailures = 64;

        private static bool IsCritical(Exception ex)
        {
            return ex is OutOfMemoryException || ex is StackOverflowException ||
                ex is AccessViolationException || ex is System.Threading.ThreadAbortException ||
                ex is AppDomainUnloadedException || ex is System.Runtime.InteropServices.SEHException;
        }

        private sealed class ReadBudget
        {
            // Conservative cumulative charges include popped frames and both branch maps.
            public long Work = RegfStorage.MaxCellReadsPerHive;
            private readonly System.Diagnostics.Stopwatch elapsed = System.Diagnostics.Stopwatch.StartNew();

            public bool Charge(long units)
            {
                return (Work -= units) >= 0 && elapsed.ElapsedMilliseconds < 300000;
            }

            public int Paths = 16 * 1024 * 1024;
            public int Output = 32 * 1024 * 1024;
            public long Skipped, Links;

            // Bound diagnostics even when every sibling is unreadable.
            public bool InvalidNames;
            public string Failure;
            public void RecordFailure(Exception ex)
            {
                if (Failure == null) Failure = Shorten(ex.Message, 200) ?? "";
            }
        }

        private sealed class Frame
        {
            public RegfKey Key;
            public Frame Parent;
            public int Depth, Length;
            public string Name;

            public string PathText()
            {
                return Parent == null ? Name : Parent.PathText() + "\\" + Name;
            }
        }

        private static BranchMap ReadBranch(RegfHive hive, string branch, AmcacheParseResult result, ReadBudget budget, BranchMap map)
        {
            RegfKey root;
            if (!hive.TryOpenKey(branch, out root)) return null;
            int limit = 100000;
#if INCLUDE_TESTS
            if (KeyLimitForTest > 0) limit = KeyLimitForTest;
#endif
            var pending = new Stack<Frame>();
            var seen = new HashSet<uint>();
            int failures = 0;
            if ((budget.Paths -= branch.Length) < 0) return Limited(result, map);
            pending.Push(new Frame { Key = root, Name = branch, Length = branch.Length });
            while (pending.Count != 0 && !hive.IsStopped)
            {
                if (!budget.Charge(0)) return Limited(result, map);
                var item = pending.Pop();
                try
                {
                    var key = item.Key;
                    if (!seen.Add(key.CellOffset)) throw new InvalidDataException("Repeated Amcache key");
                    if (seen.Count > limit) return Limited(result, map);
                    var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var value in key.EnumerateValues())
                    {
                        if ((budget.Paths -= value.Name.Length) < 0) return Limited(result, map);
                        if (value.Name.IndexOf('\0') >= 0 || !names.Add(value.Name)) { budget.InvalidNames = true; continue; }
                        switch (value.Type)
                        {
                            case RegfValueType.Sz:
                            case RegfValueType.ExpandSz:
                            case RegfValueType.MultiSz:
                            case RegfValueType.Dword:
                            case RegfValueType.Qword:
                            case RegfValueType.Binary:
                                break;
                            default: continue;
                        }
                        string text = ValueText(value, budget.Output, hive);
                        if (text == null || (budget.Output -= text.Length) < 0) return Limited(result, map);
                        values[value.Name] = text;
                    }
                    if (values.Count != 0)
                    {
                        if ((budget.Paths -= item.Length) < 0) return Limited(result, map);
                        if (string.Equals(branch, LegacyFilesBranch, StringComparison.OrdinalIgnoreCase))
                        {
                            string lastWrite = FormatLastWriteUtc(key.LastWritten);
                            if (lastWrite.Length != 0)
                            {
                                if ((budget.Output -= lastWrite.Length) < 0) return Limited(result, map);
                                values[LastWriteKey] = lastWrite;
                            }
                        }
                        map.Add(item.PathText(), values);
                    }
                    int skipped;
                    var offsets = key.ReadSubkeyOffsets(limit, out skipped);
                    if (item.Depth == 3)
                    {
                        budget.Skipped += (long)offsets.Length + skipped;
                        continue;
                    }
                    int available = limit - seen.Count - pending.Count;
                    if (skipped != 0 || offsets.Length > available) Limited(result, map);
                    var siblings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var retained = new List<Frame>();
                    for (int i = 0; i < Math.Min(offsets.Length, available); ++i)
                    {
                        if (!budget.Charge(1)) return Limited(result, map);
                        try
                        {
                            RegfKey child;
                            if (!key.TryOpenChildByOffset(offsets[i], out child))
                            {
                                if (ReaderLimited(hive)) return Limited(result, map);
                                if (budget.Failure == null) budget.Failure = "Unreadable Amcache subkey";
                                if (++failures >= MaxBranchFailures) return map;
                                continue;
                            }
                            if (!ValidChildName(child.Name) || !siblings.Add(child.Name)) { budget.InvalidNames = true; continue; }
                            if (!FitsChildPath(item.Length, child.Name.Length) ||
                                (budget.Paths -= child.Name.Length) < 0) return Limited(result, map);
                            retained.Add(new Frame { Key = child, Parent = item, Name = child.Name,
                                Depth = item.Depth + 1, Length = item.Length + 1 + child.Name.Length });
                        }
                        catch (Exception ex)
                        {
                            if (IsCritical(ex)) throw;
                            budget.RecordFailure(ex);
                            if (++failures >= MaxBranchFailures) return map;
                        }
                    }
                    for (int i = retained.Count - 1; i >= 0; --i) pending.Push(retained[i]);
                }
                catch (Exception ex)
                {
                    if (IsCritical(ex)) throw;
                    budget.RecordFailure(ex);
                    if (++failures >= MaxBranchFailures) return map;
                }
            }
            return map;
        }

        private static bool ValidChildName(string name)
        {
            return !string.IsNullOrEmpty(name) && name.IndexOf('\0') < 0 && name.IndexOf('\\') < 0;
        }

        internal static bool FitsChildPath(int parentLength, int nameLength)
        {
            return nameLength <= 1024 - parentLength - 1;
        }

        private static BranchMap Limited(AmcacheParseResult result, BranchMap map)
        {
            result.Incomplete = true;
            const string note = "Amcache registry reader limit reached; results incomplete.";
            if (!result.ParserNotes.Contains(note)) result.ParserNotes.Add(note);
            return map;
        }

        private static string ValueText(RegfValue value, int available, RegfHive hive)
        {
            if (value.Type == RegfValueType.Binary && value.DataLength > available / 2) return null;
            byte[] data;
            if (!value.TryReadBytes(out data))
            {
                if (ReaderLimited(hive)) return null;
                throw new InvalidDataException("Unreadable Amcache value");
            }
            uint number;
            if (value.Type == RegfValueType.Dword && data.Length == 4 && value.TryGetDword(out number))
                return FormatValue(unchecked((int)number), available);
            if (value.Type == RegfValueType.Qword && data.Length == 8)
                return FormatValue(BitConverter.ToInt64(data, 0), available);
            if (data.Length % 2 == 0)
            {
                string text;
                if ((value.Type == RegfValueType.Sz || value.Type == RegfValueType.ExpandSz) && value.TryReadText(out text))
                    return FormatValue(text, available);
                if (value.Type == RegfValueType.MultiSz)
                {
                    text = Encoding.Unicode.GetString(data);
                    int end = text.IndexOf("\0\0", StringComparison.Ordinal);
                    return FormatValue((end < 0 ? text : text.Substring(0, end)).TrimEnd('\0').Split('\0'), available);
                }
            }
            return FormatValue(data, available);
        }

        private static string FormatValue(object value, int available)
        {
            if (value is string)
            {
                string text = (string)value;
                int end = text.IndexOf('\0');
                return end < 0 ? text : text.Substring(0, end);
            }
            if (value is int) return "0x" + ((int)value).ToString("x");
            if (value is long) return "0x" + ((long)value).ToString("x");
            if (value is string[]) return string.Join(@"\0", (string[])value);
            var data = value as byte[];
            if (data == null) throw new InvalidDataException("Unreadable mounted Amcache value");
            if (data.Length > available / 2) return null;
            const string digits = "0123456789ABCDEF";
            var hex = new char[data.Length * 2];
            for (int i = 0; i < data.Length; i++)
            {
                hex[i * 2] = digits[data[i] >> 4];
                hex[i * 2 + 1] = digits[data[i] & 15];
            }
            return new string(hex);
        }

        private static AmcacheParseResult ReadMounted(string hivePath, AmcacheParseResult result)
        {
            string mount = "IRCOL_AMCACHE_" + Guid.NewGuid().ToString("N");
            string mountFull = "HKU\\" + mount;
            OfflineHiveCopy copy = null;
            bool loaded = false;
            try
            {
                copy = OfflineHiveCopy.Create(hivePath, result.ParserNotes, cleanupNotes: result.OperationalNotes);
                if (copy == null)
                {
                    result.FallbackUsed = true;
                    result.ParserNotes.Insert(0, "Amcache hive copy could not be made.");
                    return result;
                }
                result.LogsSkipped = copy.LogsSkipped;
                string loadErr;
                bool loadTimedOut;
                if (!ShimCacheParser.RunReg("load \"" + mountFull + "\" \"" + copy.HivePath + "\"", out loadErr, out loadTimedOut))
                {
                    result.FallbackUsed = true;
                    // A timeout or a reg.exe start failure is not a privilege problem.
                    result.RegLoadFailed = !loadTimedOut && !loadErr.StartsWith(ShimCacheParser.RunFailure, StringComparison.Ordinal);
                    result.ParserNotes.Insert(0, (result.RegLoadFailed ? "reg load failed for Amcache hive (admin?): " : "") + Shorten(loadErr, 200));
                    if (loadTimedOut)
                    {
                        // The load may still complete if reg.exe did not exit, or the mount may be unreadable:
                        // treat both as mounted so unload is attempted and a failed unload keeps the copy.
                        loaded = loadErr.Contains(ShimCacheParser.ExitUnconfirmed);
                        if (!loaded)
                        {
                            try { using (var key = Registry.Users.OpenSubKey(mount)) loaded = key != null; }
                            catch (Exception) { loaded = true; }
                        }
                    }
                    return result;
                }
                loaded = true;

                var budget = new ReadBudget();
#if INCLUDE_TESTS
                if (WorkForTest > 0) budget.Work = WorkForTest;
                if (OutputForTest > 0) budget.Output = OutputForTest;
#endif
                ReadBranches(result, branch =>
                {
                    var map = new BranchMap(StringComparer.OrdinalIgnoreCase);
                    try { return ReadMountedBranch(mount, branch, result, budget, map); }
                    catch (Exception ex)
                    {
                        if (IsCritical(ex)) throw;
                        budget.RecordFailure(ex);
                        return map;
                    }
                }, () => budget.InvalidNames || budget.Failure != null);
                if (budget.Failure != null)
                {
                    result.Incomplete = true;
                    result.ParserNotes.Insert(0, "Amcache parser exception: " + budget.Failure);
                }
                if (!budget.Charge(0)) Limited(result, null);
                ReportDepth(result, budget);
            }
            catch (Exception ex)
            {
                if (IsCritical(ex)) throw;
                result.FallbackUsed = true;
                result.Incomplete = true;
                result.ParserNotes.Insert(0, "Amcache parser exception: " + Shorten(ex.Message, 220));
            }
            finally
            {
                try
                {
                    if (loaded)
                    {
                        string unloadErr;
                        bool timeout;
                        loaded = !ShimCacheParser.RunReg("unload \"" + mountFull + "\"", out unloadErr, out timeout);
                        if (loaded) copy.RecordUnloadFailure(mountFull, unloadErr, result.OperationalNotes);
                    }
                }
                finally { if (copy != null) copy.Cleanup(loaded, result.OperationalNotes); }
            }

            return result;
        }

        private static void ReadBranches(AmcacheParseResult result, Func<string, BranchMap> read, Func<bool> failed = null)
        {
            bool legacyPrograms = false;
            var programs = read(@"Root\InventoryApplication");
            if (programs == null)
            {
                programs = read(LegacyProgramsBranch);
                legacyPrograms = programs != null;
            }
            if (programs != null) ParseProgramBranch(result, programs, legacyPrograms);
            if (result.Incomplete) return;
            bool legacyFiles = false;
            var files = read(@"Root\InventoryApplicationFile");
            if (files == null)
            {
                files = read(LegacyFilesBranch);
                legacyFiles = files != null;
            }
            if (files != null) ParseFileBranch(result, files, legacyFiles);
            if (result.Incomplete || (failed != null && failed()) || result.Programs.Count + result.Files.Count > 0) return;
            result.FallbackUsed = true;
            result.ParserNotes.Add(programs == null && files == null
                ? @"No Amcache program/file branch found (looked for modern Root\InventoryApplication[File] and legacy Root\Programs / Root\File)."
                : "Amcache branch present but empty after parsing; schema variant?");
        }

        private static void ParseProgramBranch(AmcacheParseResult result, BranchMap map, bool legacy)
        {
            foreach (var kv in map)
            {
                var values = kv.Value;
                string name = legacy
                    ? Pick(values, "0", "Name", "DisplayName")
                    : Pick(values, "Name", "DisplayName");
                string publisher = legacy
                    ? Pick(values, "2", "Publisher")
                    : Pick(values, "Publisher");
                string version = legacy
                    ? Pick(values, "1", "Version", "DisplayVersion")
                    : Pick(values, "Version", "DisplayVersion");
                string product = Pick(values, "ProductName");
                string installDate;
                if (legacy)
                {
                    installDate = ParseUnixSecondsIso(Pick(values, "a"));
                    if (string.IsNullOrEmpty(installDate))
                        installDate = Pick(values, "InstallDate", "InstallDateFromLinkFile", "InstallDateArpLastModified");
                }
                else
                {
                    installDate = Pick(values, "InstallDate", "InstallDateFromLinkFile", "InstallDateArpLastModified");
                }
                string uninstall = Pick(values, "UninstallString");
                string programId = Pick(values, "ProgramId");
                if (legacy && string.IsNullOrWhiteSpace(programId))
                    programId = ProgramIdFromKey(kv.Key);
                if (IsMostlyEmpty(name, publisher, version, product, programId))
                    continue;

                result.Programs.Add(new AmcacheProgramRecord
                {
                    RegistryKey = kv.Key,
                    ProgramName = name,
                    Publisher = publisher,
                    Version = version,
                    ProductName = product,
                    InstallDate = installDate,
                    UninstallString = uninstall,
                    ProgramId = programId,
                    ParserNote = legacy
                        ? @"Legacy Amcache program row (Root\Programs); fields vary by Windows build."
                        : "Program row reconstructed from Amcache program branch; fields vary by Windows build."
                });
            }
        }

        private static void ParseFileBranch(AmcacheParseResult result, BranchMap map, bool legacy)
        {
            foreach (var kv in map)
            {
                var values = kv.Value;
                string path = legacy
                    ? Pick(values, "15", "LowerCaseLongPath", "LongPath", "Path")
                    : Pick(values, "LowerCaseLongPath", "LongPath", "Path");
                string fileName = Pick(values, "Name", "OriginalFileName");
                if (string.IsNullOrWhiteSpace(fileName) && !string.IsNullOrWhiteSpace(path))
                    fileName = SafeFileName(path);
                string hash = "";
                if (legacy)
                {
                    // Legacy Root\File stores the hash as value 101 = "0000" + 40-hex SHA1.
                    string legacyFileId = NormalizeSha1(Pick(values, "101"));
                    if (!string.IsNullOrWhiteSpace(legacyFileId) && legacyFileId.Length >= 40)
                        hash = legacyFileId.Substring(legacyFileId.Length - 40);
                    if (!IsHex(hash)) hash = "";
                }
                if (string.IsNullOrWhiteSpace(hash))
                    hash = NormalizeSha1(Pick(values, "Sha1", "SHA1"));
                if (string.IsNullOrWhiteSpace(hash))
                {
                    // Modern InventoryApplicationFile stores the hash as FileId = "0000" + 40-hex SHA1.
                    string fileId = NormalizeSha1(Pick(values, "FileId"));
                    if (!string.IsNullOrWhiteSpace(fileId) && fileId.Length >= 40)
                        hash = fileId.Substring(fileId.Length - 40);
                }
                string product = legacy
                    ? Pick(values, "0", "ProductName")
                    : Pick(values, "ProductName");
                string publisher = legacy
                    ? Pick(values, "1", "Publisher", "CompanyName")
                    : Pick(values, "Publisher", "CompanyName");
                string programId = legacy
                    ? Pick(values, "100", "ProgramId")
                    : Pick(values, "ProgramId");
                string keyLastWrite = legacy ? Pick(values, LastWriteKey) : "";
                string firstObserved = !string.IsNullOrEmpty(keyLastWrite)
                    ? keyLastWrite
                    : Pick(values, "LinkDate", "CreatedTimestamp", "CreatedTime", "Timestamp");
                string executed = legacy
                    ? ""
                    : Pick(values, "LastRunTime", "LastModifiedTime");

                if (IsMostlyEmpty(path, fileName, hash, programId, product, publisher))
                    continue;

                var noteParts = new List<string>();
                noteParts.Add(!legacy
                    ? "Amcache file row reconstructed from registry values"
                    : string.IsNullOrEmpty(keyLastWrite)
                        ? @"Legacy Amcache file row (Root\File); key last write time unavailable."
                        : @"Legacy Amcache file row (Root\File); FirstObservedTime is the key's last write time.");
                if (string.IsNullOrWhiteSpace(path))
                    noteParts.Add("path not present in this schema variant");
                if (string.IsNullOrWhiteSpace(hash))
                    noteParts.Add("sha1 missing");

                result.Files.Add(new AmcacheFileRecord
                {
                    RegistryKey = kv.Key,
                    Path = path,
                    FileName = fileName,
                    Hash = hash,
                    ProductName = product,
                    Publisher = publisher,
                    ProgramId = programId,
                    FirstObservedTime = firstObserved,
                    ExecutedTime = executed,
                    ParserNote = string.Join("; ", noteParts.ToArray())
                });
            }
        }

        private static void ReportDepth(AmcacheParseResult result, ReadBudget budget)
        {
            if (budget.InvalidNames)
            {
                result.Incomplete = true;
                result.ParserNotes.Add("Invalid or duplicate Amcache registry names skipped.");
            }
            if (budget.Links > 0)
            {
                result.Incomplete = true;
                result.ParserNotes.Add("Amcache symbolic link keys skipped: " + budget.Links);
            }
            if (budget.Skipped > 0)
            {
                result.Incomplete = true;
                result.ParserNotes.Add("Amcache depth limit reached; skipped subtrees: " + budget.Skipped);
            }
        }

        internal sealed class MountedKey : IDisposable
        {
            public RegistryKey Handle;
            public uint SubKeys, MaxChild, Values, MaxName, MaxData;
            public DateTime LastWritten;
            public uint LinkType;
            public Func<string[]> Children;
            public Func<uint, int, string> NameAt;
            public Func<string, ValueInfo> Query;
            public Func<string, ValueInfo, object> Read;
            public void Dispose() { if (Handle != null) Handle.Dispose(); }
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegOpenKeyEx(SafeRegistryHandle parent, string name, int options,
            int access, out SafeRegistryHandle key);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegQueryValueEx(SafeRegistryHandle key, string name, IntPtr reserved,
            out uint type, [Out] byte[] data, ref uint size);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegEnumValue(SafeRegistryHandle key, uint index, [Out] char[] name,
            ref uint length, IntPtr reserved, IntPtr type, IntPtr data, IntPtr size);

        internal struct ValueInfo
        {
            public uint Type, Size;
        }

        private static object ReadMountedValue(SafeRegistryHandle handle, string name, ValueInfo info)
        {
            uint size = info.Size, type;
            var data = new byte[Math.Max(1u, size)];
            int error = RegQueryValueEx(handle, name, IntPtr.Zero, out type, data, ref size);
            if (error == 234) return null;
            if (error != 0) throw new System.ComponentModel.Win32Exception(error);
            if (type != info.Type || size != info.Size) return null;
            if (size == 0) data = new byte[0];
            if (type == 4 && size == 4) return BitConverter.ToInt32(data, 0);
            if (type == 11 && size == 8) return BitConverter.ToInt64(data, 0);
            if ((type == 1 || type == 2 || type == 7) && size % 2 == 0)
            {
                string text = Encoding.Unicode.GetString(data);
                if (type != 7) return text;
                int end = text.IndexOf("\0\0", StringComparison.Ordinal);
                return (end < 0 ? text : text.Substring(0, end)).TrimEnd('\0').Split('\0');
            }
            return data;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegQueryInfoKey(SafeRegistryHandle key, IntPtr cls, IntPtr length,
            IntPtr reserved, out uint children, out uint maxChild, IntPtr maxClass, out uint values,
            out uint maxName, out uint maxData, IntPtr security, out long written);

        private static MountedKey OpenMounted(string mount, string path)
        {
#if INCLUDE_TESTS
            if (OpenForTest != null) return OpenForTest(path);
#endif
            // OPEN_LINK protects only the last component of each open.
            using (var root = Registry.Users.Handle)
                return OpenComponent(root, (mount + "\\" + path).Split('\\'), 0);
        }

        private static MountedKey OpenComponent(SafeRegistryHandle parent, string[] parts, int index)
        {
            const int OpenLink = 8, KeyRead = 0x20019;
            SafeRegistryHandle handle;
            int error = RegOpenKeyEx(parent, parts[index], OpenLink, KeyRead, out handle);
            var result = new MountedKey();
            bool transferred = false;
            try
            {
                if (error == 2) return null;
                if (error != 0) throw new System.ComponentModel.Win32Exception(error);
                uint size = 0, type;
                error = RegQueryValueEx(handle, "SymbolicLinkValue", IntPtr.Zero, out type, null, ref size);
                if (error == 0 && type == 6) return new MountedKey { LinkType = type };
                if (error != 0 && error != 2) throw new System.ComponentModel.Win32Exception(error);
                if (index + 1 < parts.Length) return OpenComponent(handle, parts, index + 1);

                long lastWrite;
                error = RegQueryInfoKey(handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                    out result.SubKeys, out result.MaxChild, IntPtr.Zero, out result.Values,
                    out result.MaxName, out result.MaxData, IntPtr.Zero, out lastWrite);
                if (error != 0) throw new System.ComponentModel.Win32Exception(error);
                result.LastWritten = RegfBinary.FromFileTimeUtcOrMin(lastWrite);
                var key = RegistryKey.FromHandle(handle);
                result.Handle = key;
                // Subkey names are bounded by Windows at 255 chars and we cap the count first.
                result.Children = key.GetSubKeyNames;
                char[] buffer = null;
                result.NameAt = (i, capacity) =>
                {
                    if (buffer == null) buffer = new char[capacity];
                    uint length = (uint)capacity;
                    int code = RegEnumValue(handle, i, buffer, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                    if (code == 234) return null;
                    if (code != 0) throw new System.ComponentModel.Win32Exception(code);
                    return new string(buffer, 0, (int)length);
                };
                result.Query = name =>
                {
                    var info = new ValueInfo();
                    int code = RegQueryValueEx(handle, name, IntPtr.Zero, out info.Type, null, ref info.Size);
                    if (code != 0) throw new System.ComponentModel.Win32Exception(code);
                    return info;
                };
                result.Read = (name, info) => ReadMountedValue(handle, name, info);
                transferred = true;
                return result;
            }
            finally
            {
                if (!transferred && handle != null) handle.Dispose();
            }
        }

        private static BranchMap ReadMountedBranch(string mount, string branch, AmcacheParseResult result, ReadBudget budget, BranchMap map)
        {
            int remaining = 100000;
#if INCLUDE_TESTS
            if (KeyLimitForTest > 0) remaining = KeyLimitForTest;
#endif
            var pending = new Stack<Frame>();
            pending.Push(new Frame { Name = branch, Length = branch.Length });
            while (pending.Count > 0)
            {
                var item = pending.Pop();
                string path = item.PathText();
                // Child keys were charged before enumerating the parent.
                if (!budget.Charge(item.Parent == null ? 1 : 0)) return Limited(result, map);
                try
                {
                    using (var key = OpenMounted(mount, path))
                    {
                        if (key == null && item.Parent == null) return null;
                        if (key == null) throw new IOException("Unreadable mounted Amcache subkey");
                        if (item.Parent == null && (budget.Paths -= branch.Length) < 0) return Limited(result, map);
                        remaining--;
                        if (key.LinkType == 6) { budget.Links++; continue; }
                        // Cached nk maxima are untrusted. Charge each actual value before allocation.
                        if (key.Values > RegfKey.MaxValuesPerKey ||
                            (item.Depth < 3 && key.SubKeys > remaining - pending.Count))
                            return Limited(result, map);
                        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        long bytes = 0;
                        for (uint i = 0; i < key.Values; i++)
                        {
                            if (!budget.Charge(1)) return Limited(result, map);
                            int capacity = Math.Min(RegfValueReader.MaxValueNameChars + 1, budget.Paths + 1);
                            string name = key.NameAt(i, capacity);
                            if (name == null || name.Length >= capacity) return Limited(result, map);
                            budget.Paths -= name.Length;
                            if (name.IndexOf('\0') >= 0 || !names.Add(name)) { budget.InvalidNames = true; continue; }
                            var info = key.Query(name);
                            if (info.Size > RegfValueReader.MaxValueDataBytes ||
                                (bytes += info.Size) > RegfKey.MaxValueDataBytesPerKey) return Limited(result, map);
                            var kind = (RegistryValueKind)info.Type;
                            if (kind != RegistryValueKind.String && kind != RegistryValueKind.ExpandString &&
                                kind != RegistryValueKind.MultiString && kind != RegistryValueKind.Binary &&
                                kind != RegistryValueKind.DWord && kind != RegistryValueKind.QWord) continue;
                            if (kind == RegistryValueKind.Binary && info.Size * 2L > budget.Output)
                                return Limited(result, map);
                            object raw = key.Read(name, info);
                            if (raw == null) return Limited(result, map);
                            string text = FormatValue(raw, budget.Output);
                            if (text == null || (budget.Output -= text.Length) < 0) return Limited(result, map);
                            values[name] = text;
                        }
                        if (values.Count > 0)
                        {
                            if ((budget.Paths -= path.Length) < 0) return Limited(result, map);
                            if (string.Equals(branch, LegacyFilesBranch, StringComparison.OrdinalIgnoreCase))
                            {
                                string lastWrite = FormatLastWriteUtc(key.LastWritten);
                                if (lastWrite.Length != 0)
                                {
                                    if ((budget.Output -= lastWrite.Length) < 0) return Limited(result, map);
                                    values[LastWriteKey] = lastWrite;
                                }
                            }
                            map.Add(path, values);
                        }
                        if (item.Depth == 3)
                        {
                            budget.Skipped += key.SubKeys;
                            continue;
                        }
                        if (!budget.Charge(key.SubKeys)) return Limited(result, map);
                        var children = key.Children();
                        var siblings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        int available = remaining - pending.Count;
                        if (children.Length > available) Limited(result, map);
                        int retained = 0;
                        for (int i = 0; i < Math.Min(available, children.Length); i++)
                        {
                            string child = children[i];
                            if (!ValidChildName(child) || !siblings.Add(child))
                            {
                                budget.InvalidNames = true;
                                continue;
                            }
                            if (!FitsChildPath(item.Length, child.Length) || (budget.Paths -= child.Length) < 0)
                                return Limited(result, map);
                            children[retained++] = child;
                        }
                        while (retained > 0)
                        {
                            string child = children[--retained];
                            pending.Push(new Frame { Parent = item, Name = child, Depth = item.Depth + 1,
                                Length = item.Length + 1 + child.Length });
                        }
                    }
                }
                catch (Exception ex) { if (IsCritical(ex)) throw; budget.RecordFailure(ex); }
            }
            return map;
        }

        private static string Pick(Dictionary<string, string> map, params string[] keys)
        {
            if (map == null || keys == null)
                return "";
            foreach (string key in keys)
            {
                string v;
                if (!string.IsNullOrWhiteSpace(key) && map.TryGetValue(key, out v) && !string.IsNullOrWhiteSpace(v))
                    return EventLogDataHelper.SanitizeSingleLine(v.Trim());
            }
            return "";
        }

        private static string NormalizeSha1(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return "";
            string v = value.Trim();
            int idx = v.IndexOf(':');
            if (idx >= 0 && idx < v.Length - 1)
                v = v.Substring(idx + 1).Trim();
            return v;
        }

        private static string SafeFileName(string path)
        {
            try
            {
                return Path.GetFileName(path ?? "");
            }
            catch
            {
                return "";
            }
        }

        private static bool IsMostlyEmpty(params string[] values)
        {
            return values == null || values.All(v => string.IsNullOrWhiteSpace(v));
        }

        private static bool IsHex(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            foreach (char c in text)
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
            return true;
        }

        private static string FormatLastWriteUtc(DateTime dt)
        {
            if (dt == DateTime.MinValue || dt.Year < 1980 || dt.Year > 2200)
                return "";
            DateTime utc = dt.Kind == DateTimeKind.Utc
                ? dt
                : (dt.Kind == DateTimeKind.Local ? dt.ToUniversalTime() : DateTime.SpecifyKind(dt, DateTimeKind.Utc));
            return utc.ToString("o", CultureInfo.InvariantCulture);
        }

        private static string ParseUnixSecondsIso(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
                return "";
            string s = raw.Trim();
            long seconds;
            bool parsed = s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                ? long.TryParse(s.Substring(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out seconds)
                : long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out seconds);
            if (!parsed || seconds < MinInstallUnixSeconds || seconds >= MaxInstallUnixSecondsExclusive)
                return "";
            return UnixEpochUtc.AddSeconds(seconds).ToString("o", CultureInfo.InvariantCulture);
        }

        private static string ProgramIdFromKey(string keyPath)
        {
            if (string.IsNullOrEmpty(keyPath))
                return "";
            if (!keyPath.StartsWith(LegacyProgramsBranch + "\\", StringComparison.OrdinalIgnoreCase))
                return "";
            int idx = keyPath.LastIndexOf('\\');
            if (idx < 0 || idx >= keyPath.Length - 1)
                return "";
            return EventLogDataHelper.SanitizeSingleLine(keyPath.Substring(idx + 1).Trim());
        }

        private static string Shorten(string text, int maxLen)
        {
            if (string.IsNullOrEmpty(text) || maxLen <= 0)
                return "";
            if (text.Length <= maxLen)
                return text;
            return text.Substring(0, maxLen - 3) + "...";
        }
    }
}
