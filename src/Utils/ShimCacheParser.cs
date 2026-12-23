using IR_Collect.Utils.Regf;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace IR_Collect.Utils
{
    public sealed class ShimCacheEntryRecord
    {
        public string RegistryPath { get; set; }
        public string ValueName { get; set; }
        public int EntryIndex { get; set; }
        public string Path { get; set; }
        public string FileName { get; set; }
        public string LastModifiedTime { get; set; }
        public string DataHashPrefix { get; set; }
        public string ParserNote { get; set; }
    }

    public sealed class ShimCacheParseResult
    {
        public List<ShimCacheEntryRecord> Entries { get; private set; }
        public List<string> ParserNotes { get; private set; }
        internal string NoteRegistryPath { get; set; }
        internal readonly List<string> OperationalNotes = new List<string>();
        internal bool RegLoadFailed { get; set; }
        /// <summary>Windows recovery of a dirty hive whose logs were not fully replayed failed; entries come from the
        /// offline reader (primary file plus any log pages it could replay).</summary>
        internal bool RecoveryFailed { get; set; }
        public bool FallbackUsed { get; set; }

        public ShimCacheParseResult()
        {
            Entries = new List<ShimCacheEntryRecord>();
            ParserNotes = new List<string>();
        }
    }

    public static class ShimCacheParser
    {
        private const string RegistryPath = @"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache";

        public static ShimCacheParseResult ParseFromLiveRegistry()
        {
            var result = new ShimCacheParseResult();
            using (RegistryKey key = Registry.LocalMachine.OpenSubKey(RegistryPath))
            {
                if (key == null)
                {
                    result.FallbackUsed = true;
                    result.ParserNotes.Add("ShimCache registry key not found.");
                    return result;
                }
                ParseKeyValues(key, result, @"HKLM\" + RegistryPath);
            }

            if (result.Entries.Count == 0)
            {
                result.FallbackUsed = true;
                result.ParserNotes.Add("ShimCache parser produced no entry-level rows.");
            }
            return result;
        }

        /// <summary>
        /// Read SYSTEM directly, mounting a disposable copy only if the reader cannot answer.
        /// </summary>
        public static ShimCacheParseResult ParseFromHiveFile(string systemHivePath)
        {
            var result = new ShimCacheParseResult();
            if (string.IsNullOrWhiteSpace(systemHivePath))
            {
                result.FallbackUsed = true;
                result.ParserNotes.Add("SYSTEM hive not found.");
                return result;
            }

            var reader = new ShimCacheParseResult();
            bool recover = false;
            string failure;
            try { failure = ReadOffline(systemHivePath, reader, out recover); }
            catch (Exception ex)
            {
                recover = false;
                failure = "failed (" + ex.GetType().Name + "): " + Shorten(ex.Message ?? "", 200);
            }
            if (failure == null && !recover) return FinishHiveParse(reader);

            result.ParserNotes.Add("Offline SYSTEM reader " +
                (failure ?? "could not fully replay dirty hive logs") + "; trying reg load.");
            string summary = result.ParserNotes[0];
#if INCLUDE_TESTS
            if (MountForTest != null) result = MountForTest(result);
            else
#endif
                result = ReadMounted(systemHivePath, result);
            result.ParserNotes.AddRange(result.OperationalNotes);
            if (!recover || result.Entries.Any(e => !string.IsNullOrEmpty(e.Path))) return result;

            // Windows could not improve on the primary hive. Preserve its rows and provenance.
            reader.OperationalNotes.AddRange(result.OperationalNotes);
            reader.RegLoadFailed = result.RegLoadFailed;
            reader.RecoveryFailed = true;
            reader.ParserNotes.Add("reg load recovery failed: " +
                (result.ParserNotes.Count > 0 && result.ParserNotes[0] != summary && !result.OperationalNotes.Contains(result.ParserNotes[0]) ? Shorten(result.ParserNotes[0], 300) : "no entries"));
            // Keep why a transaction log could not be used for recovery; other mounted parser notes do not apply.
            foreach (string note in result.ParserNotes)
                if (note.StartsWith(OfflineHiveCopy.LogSkippedPrefix, StringComparison.Ordinal) && !reader.ParserNotes.Contains(note))
                    reader.ParserNotes.Add(note);
            reader.ParserNotes.AddRange(result.OperationalNotes);
            return FinishHiveParse(reader);
        }

        private static ShimCacheParseResult ReadMounted(string systemHivePath, ShimCacheParseResult result)
        {
            string mount = "IRCOL_SHIM_" + Guid.NewGuid().ToString("N");
            string mountFull = "HKU\\" + mount;
            OfflineHiveCopy copy = null;
            bool loaded = false;
            try
            {
                copy = OfflineHiveCopy.Create(systemHivePath, result.ParserNotes, cleanupNotes: result.OperationalNotes);
                if (copy == null)
                {
                    result.FallbackUsed = true;
                    result.ParserNotes.Insert(0, "SYSTEM hive copy could not be made.");
                    return result;
                }
                string loadErr;
                bool loadTimedOut;
                if (!RunReg("load \"" + mountFull + "\" \"" + copy.HivePath + "\"", out loadErr, out loadTimedOut))
                {
                    result.FallbackUsed = true;
                    // A timeout or a reg.exe start failure is not a privilege problem.
                    result.RegLoadFailed = !loadTimedOut && !loadErr.StartsWith(RunFailure, StringComparison.Ordinal);
                    result.ParserNotes.Insert(0, (result.RegLoadFailed ? "reg load failed for SYSTEM hive (admin?): " : "") + Shorten(loadErr, 200));
                    if (loadTimedOut)
                    {
                        // The load may still complete if reg.exe did not exit, or the mount may be unreadable:
                        // treat both as mounted so unload is attempted and a failed unload keeps the copy.
                        loaded = loadErr.Contains(ExitUnconfirmed);
                        if (!loaded)
                        {
                            try { using (var key = Registry.Users.OpenSubKey(mount)) loaded = key != null; }
                            catch (Exception) { loaded = true; }
                        }
                    }
                    return result;
                }
                loaded = true;

                // A loaded SYSTEM hive has no CurrentControlSet link; use Select\Current to pick the set,
                // falling back to ControlSet001.
                uint current = 0;
                using (var sel = Registry.Users.OpenSubKey(mount + "\\Select"))
                {
                    object cur = sel == null ? null : sel.GetValue("Current");
                    // RegistryKey exposes the kind but not the stored byte length.
                    if (cur is int && sel.GetValueKind("Current") == RegistryValueKind.DWord)
                        current = unchecked((uint)(int)cur);
                }
                bool assumed;
                string cs = Analysis.Correlation.TreeRegistryFacts.ControlSetName(current, out assumed);
                if (assumed) result.ParserNotes.Add(AssumedControlSet);
                result.NoteRegistryPath = @"HKLM\SYSTEM\" + cs + @"\Control\Session Manager\AppCompatCache";
                string subPath = mount + "\\" + cs + "\\Control\\Session Manager\\AppCompatCache";
                using (var key = Registry.Users.OpenSubKey(subPath))
                {
                    if (key == null)
                    {
                        result.FallbackUsed = true;
                        result.ParserNotes.Insert(0, "AppCompatCache key not found in SYSTEM hive (" + cs + ").");
                        return result;
                    }
                    ParseKeyValues(key, result, result.NoteRegistryPath);
                }
            }
            catch (Exception ex)
            {
                result.FallbackUsed = true;
                result.ParserNotes.Insert(0, "ShimCache hive parse exception: " + Shorten(ex.Message, 200));
            }
            finally
            {
                try
                {
                    if (loaded)
                    {
                        string unloadErr;
                        bool timedOut;
                        loaded = !RunReg("unload \"" + mountFull + "\"", out unloadErr, out timedOut);
                        if (loaded) copy.RecordUnloadFailure(mountFull, unloadErr, result.OperationalNotes);
                    }
                }
                finally { if (copy != null) copy.Cleanup(loaded, result.OperationalNotes); }
            }

            return FinishHiveParse(result);
        }

        private const string AssumedControlSet = @"Select\Current missing or invalid; assumed ControlSet001.";

        // All counters are monotonic. Notes alone can be deduplicated or capped.
        internal static long DiagnosticCount(RegfHive hive)
        {
            return (long)hive.CorruptEntriesSkipped + hive.SubkeyLimitKeys + hive.ValueLimitKeys +
                hive.ValueDataLimitKeys + hive.OversizedValuesSkipped + (hive.DiagnosticsTruncated ? 1 : 0) +
                hive.Notes.Count;
        }

        private static string IncompleteLookup(RegfHive hive, int first)
        {
            return "lookup incomplete: " + (hive.Notes.Count > first ?
                Shorten(hive.Notes[first], 200) : "corrupt or limited registry entries");
        }

        private static bool IsTextOrNumber(RegfValueType type)
        {
            return type == RegfValueType.Sz || type == RegfValueType.ExpandSz || type == RegfValueType.MultiSz ||
                type == RegfValueType.Link || type == RegfValueType.Dword || type == RegfValueType.DwordBigEndian ||
                type == RegfValueType.Qword;
        }

        private static string ReadOffline(string path, ShimCacheParseResult result, out bool recover)
        {
            recover = false;
            // Same screen as the copy path. A TOCTOU gap remains when TryOpen reopens the file.
            string refusal;
            if (!OfflineHiveCopy.CheckSource(path, out refusal))
            {
                result.FallbackUsed = true;
                result.ParserNotes.Add("Hive not read: " + refusal + " SYSTEM");
                return null;
            }
            RegfHive hive;
            RegfOpenStatus status;
            string error;
            if (!RegfHive.TryOpen(path, out hive, out status, out error))
                return "open failed (" + status + "): " + Shorten(error ?? "", 200);

            using (hive)
            {
                long before = DiagnosticCount(hive);
                int first = hive.Notes.Count;
                // The reader reports a damaged list only once, so a later miss in the same list adds no new
                // diagnostic: judge the target lookup against the baseline taken before Select was read.
                long start = before;
                int startNote = first;
                bool assumed;
                string cs = Analysis.Correlation.TreeRegistryFacts.ResolveCurrentControlSet(hive, out assumed, requireRegDword: true);
                string subPath = cs + @"\Control\Session Manager\AppCompatCache";
                if (assumed && !hive.IsStopped && DiagnosticCount(hive) != before)
                    return IncompleteLookup(hive, first);
                result.NoteRegistryPath = @"HKLM\SYSTEM\" + subPath;
                before = start;
                first = startNote;
                RegfKey key;
                RegfValue value = null;
                bool foundKey = hive.TryOpenKey(subPath, out key);
                bool foundValue = foundKey && key.TryFindValue("AppCompatCache", out value);
                byte[] data = null;
                bool unexpected = foundValue && IsTextOrNumber(value.Type);
                bool readFailed = foundValue && !unexpected && !value.TryReadBytes(out data);

                // No note on a clean read: every parser note becomes a CSV row and a fact.
                if (hive.ChecksumMismatch) result.ParserNotes.Add("SYSTEM hive checksum mismatch.");
                if (hive.IsDirty || hive.LogsApplied || hive.LogsPartiallyApplied)
                    result.ParserNotes.Add("Dirty SYSTEM hive: logs " +
                        (hive.LogsPartiallyApplied ? "partially applied" : hive.LogsApplied ? "applied" : "not applied") +
                        ". " + hive.DirtyReason);
                if (hive.IsStopped)
                    return hive.WorkLimitHit ? "hit work limit" : hive.ReadErrorHit ? "hit read error" : "stopped";
                if (!foundValue && DiagnosticCount(hive) != before) return IncompleteLookup(hive, first);
                if (assumed) result.ParserNotes.Add(AssumedControlSet);
                if (readFailed) return "could not read AppCompatCache bytes";
                recover = hive.IsDirty && (!hive.LogsApplied || hive.LogsPartiallyApplied) &&
                    (hive.DirtyReason != RegfLogReplay.ReasonNoLogs ||
                     OfflineHiveCopy.HasCompanion(path, ".LOG") || OfflineHiveCopy.HasCompanion(path, ".LOG1") ||
                     OfflineHiveCopy.HasCompanion(path, ".LOG2"));
                if (OfflineHiveCopy.HasCompanion(path, ".idx")) result.ParserNotes.Add(OfflineHiveCopy.SparseNote);
                if (unexpected)
                {
                    result.FallbackUsed = true;
                    result.ParserNotes.Insert(0, "AppCompatCache value has unexpected type " + value.Type);
                    return null;
                }

                if (!foundKey)
                {
                    result.FallbackUsed = true;
                    result.ParserNotes.Insert(0, "AppCompatCache key not found in SYSTEM hive (" + cs + ").");
                }
                else
                {
                    ParseCacheBytes(data, result, result.NoteRegistryPath);
                }
                return null;
            }
        }

        internal static ShimCacheParseResult FinishHiveParse(ShimCacheParseResult result)
        {
            if (result.Entries.Count == 0 && !result.FallbackUsed)
            {
                result.FallbackUsed = true;
                result.ParserNotes.Add("ShimCache hive parse produced no entry-level rows.");
            }
            return result;
        }

        private static void ParseKeyValues(RegistryKey key, ShimCacheParseResult result, string regPathLabel)
        {
            // The cache lives solely in the "AppCompatCache" value. Sibling values in this key
            // (CacheMainSdb, SdbTime) are unrelated shim-DB state - parsing them only injects noise
            // (bare apphelp names) and a spurious fallback (SdbTime has no paths), so we read just the
            // canonical value, matching AppCompatCacheParser.
            ParseCacheBytes(key.GetValue("AppCompatCache") as byte[], result, regPathLabel);
        }

        private static void ParseCacheBytes(byte[] data, ShimCacheParseResult result, string regPathLabel)
        {
            if (data == null || data.Length == 0)
            {
                result.FallbackUsed = true;
                result.ParserNotes.Insert(0, "AppCompatCache value missing or empty under " + regPathLabel + ".");
                return;
            }
            int previousNotes = result.ParserNotes.Count;
            ParseSingleValue("AppCompatCache", data, regPathLabel, result);
            if (result.NoteRegistryPath != null && result.Entries.Count == 0 && result.ParserNotes.Count > previousNotes)
            {
                int last = result.ParserNotes.Count - 1;
                string reason = result.ParserNotes[last];
                result.ParserNotes.RemoveAt(last);
                result.ParserNotes.Insert(0, Shorten(reason, 300));
            }
        }

        /// <summary>
        /// Parse one AppCompatCache binary value. Prefers a structured Win8/Win10 walk (recovers each
        /// entry's LastModified FILETIME); falls back to the byte-scan heuristic for formats we do not
        /// structurally decode (XP/unknown). Exposed for unit tests via ParseValueBytesForTest.
        /// </summary>
        private static void ParseSingleValue(string valueName, byte[] data, string regPathLabel, ShimCacheParseResult result)
        {
            try
            {
                if (data == null || data.Length == 0)
                {
                    result.FallbackUsed = true;
                    result.ParserNotes.Add("ShimCache value '" + valueName + "' was not binary or empty.");
                    return;
                }

                string hashPrefix = ComputeSha256Prefix(data);

                // Preferred: structured Win8/Win10 ("00ts"/"10ts") entries, which carry a real per-entry
                // LastModified FILETIME the heuristic cannot recover.
                if (TryParseLegacyEntries(data, valueName, regPathLabel, hashPrefix, result))
                    return;
                if (TryParseWin10Entries(data, valueName, regPathLabel, hashPrefix, result))
                    return;

                // Fallback: byte-scan heuristic (no timestamps) for other/older formats.
                var paths = ExtractLikelyPaths(data);
                if (paths.Count == 0)
                {
                    result.FallbackUsed = true;
                    result.Entries.Add(new ShimCacheEntryRecord
                    {
                        RegistryPath = regPathLabel,
                        ValueName = valueName,
                        EntryIndex = 0,
                        Path = "",
                        FileName = "",
                        LastModifiedTime = "",
                        DataHashPrefix = hashPrefix,
                        ParserNote = "Entry-level reconstruction did not find reliable executable paths in this value; keep raw ShimCache metadata for offline parsing."
                    });
                    return;
                }

                for (int i = 0; i < paths.Count; i++)
                {
                    string p = paths[i];
                    result.Entries.Add(new ShimCacheEntryRecord
                    {
                        RegistryPath = regPathLabel,
                        ValueName = valueName,
                        EntryIndex = i + 1,
                        Path = p,
                        FileName = SafeFileName(p),
                        LastModifiedTime = "",
                        DataHashPrefix = hashPrefix,
                        ParserNote = "Path reconstructed from ShimCache binary entry stream (heuristic; no structured timestamp for this Windows version)."
                    });
                }
            }
            catch (Exception ex)
            {
                result.FallbackUsed = true;
                result.ParserNotes.Add("ShimCache parse failed for value '" + valueName + "': " + ex.Message);
            }
        }

        /// <summary>Test seam: structured+heuristic parse of a single AppCompatCache value's bytes.</summary>
        internal static ShimCacheParseResult ParseValueBytesForTest(string valueName, byte[] data)
        {
            var result = new ShimCacheParseResult();
            ParseSingleValue(valueName, data, "TEST", result);
            return result;
        }


        private static string StripNativePrefix(string path)
        {
            if (path.StartsWith(@"\??\UNC\", StringComparison.OrdinalIgnoreCase))
                return @"\\" + path.Substring(8);
            return path.StartsWith(@"\??\", StringComparison.Ordinal) ? path.Substring(4) : path;
        }

        private static bool TryParseLegacyEntries(byte[] data, string valueName, string regPathLabel,
            string hashPrefix, ShimCacheParseResult result)
        {
            if (data.Length < 8) return false;
            uint signature = BitConverter.ToUInt32(data, 0);
            bool win7 = signature == 0xBADC0FEE;
            if (!win7 && signature != 0xBADC0FFE) return false;
            int header = win7 ? 0x80 : 8;
            uint count = BitConverter.ToUInt32(data, 4);
            if (data.Length < header || count > 4096) return false;
            if (count == 0)
            {
                result.ParserNotes.Add("legacy ShimCache header with no entries");
                return false;
            }
            // Validate both complete layouts before emitting rows.
            var layouts = new List<bool>();
            foreach (bool x64 in new[] { true, false })
            {
                int stride = win7 ? (x64 ? 48 : 32) : (x64 ? 32 : 24);
                long tableEnd = checked((long)header + (long)count * stride);
                if (tableEnd > data.Length) continue;
                bool valid = true;
                for (int i = 0; i < (int)count; i++)
                {
                    int entry = checked(header + i * stride);
                    int length = BitConverter.ToUInt16(data, entry);
                    int maximum = BitConverter.ToUInt16(data, entry + 2);
                    ulong offset = x64 ? BitConverter.ToUInt64(data, entry + 8) : BitConverter.ToUInt32(data, entry + 4);
                    if ((x64 && BitConverter.ToUInt32(data, entry + 4) != 0) || length == 0 || (length & 1) != 0 || length > maximum || length > 4096 ||
                        offset < (ulong)tableEnd || offset > (ulong)data.Length ||
                        (ulong)length > (ulong)data.Length - offset)
                    { valid = false; break; }
                }
                if (valid) layouts.Add(x64);
            }
            if (layouts.Count > 1)
            {
                result.ParserNotes.Add("ambiguous legacy ShimCache layout");
                return false;
            }
            int initialCount = result.Entries.Count;
            foreach (bool x64 in layouts)
            {
                int stride = win7 ? (x64 ? 48 : 32) : (x64 ? 32 : 24);
                for (int i = 0; i < (int)count; i++)
                {
                    int entry = checked(header + i * stride);
                    int length = BitConverter.ToUInt16(data, entry);
                    ulong offset = x64 ? BitConverter.ToUInt64(data, entry + 8) : BitConverter.ToUInt32(data, entry + 4);
                    int timeOffset = entry + (x64 ? 16 : 8);
                    string path = StripNativePrefix(Encoding.Unicode.GetString(data, (int)offset, length).Trim('\0').Trim());
                    if (string.IsNullOrWhiteSpace(path)) continue;
                    string note = "Structured " + (win7 ? "Win7/Server 2008 R2" : "Vista/Server 2008") +
                        " AppCompatCache entry; LastModified is the file's mtime recorded at cache insertion (UTC).";
                    if (win7 && (BitConverter.ToUInt32(data, timeOffset + 8) & 2) != 0)
                        note += " Executed flag set.";
                    result.Entries.Add(new ShimCacheEntryRecord {
                        RegistryPath = regPathLabel, ValueName = valueName, EntryIndex = i + 1,
                        Path = path, FileName = SafeFileName(path),
                        LastModifiedTime = FileTimeToIso(BitConverter.ToInt64(data, timeOffset)),
                        DataHashPrefix = hashPrefix, ParserNote = note
                    });
                }
            }
            return result.Entries.Count > initialCount;
        }

        // ---- Structured Win8/Win10 AppCompatCache (the "00ts"/"10ts" entry format) ----------------
        //
        // Layout (Win10/Win11, "10ts"; Win8/8.1 is identical but "00ts"):
        //   header                : header-size bytes; the header-size DWORD at offset 0 also points
        //                           at the first entry (0x30 on early Win10, 0x34 on 1607+).
        //   per entry:
        //     0x00  signature      4   "10ts" / "00ts"
        //     0x04  unknown/seq    4
        //     0x08  entryDataSize  4   bytes that follow THIS field (path-len .. end of entry data)
        //     0x0C  pathSize       2   bytes of UTF-16LE path
        //     0x0E  path           pathSize
        //     +     lastModified   8   FILETIME (UTC)
        //     +     dataSize       4
        //     +     data           dataSize
        // We locate the first entry from the header DWORD when it is sane, else scan for the signature,
        // then walk entries by their self-describing sizes (robust to header-version drift).

        private static bool TryParseWin10Entries(byte[] data, string valueName, string regPathLabel, string hashPrefix, ShimCacheParseResult result)
        {
            if (data == null || data.Length < 16) return false;

            int start = BitConverter.ToInt32(data, 0); // header size == offset to first record on Win8/10
            if (start < 4 || start > data.Length - 12 || !IsEntrySig(data, start))
            {
                start = FindFirstSig(data);
                if (start < 0) return false;
            }

            int pos = start;
            int index = 0;
            bool any = false;
            // Bound the walk so a malformed length cannot spin; real caches are well under this.
            while (pos + 14 <= data.Length && IsEntrySig(data, pos) && index < 100000)
            {
                int p = pos + 8;                                    // skip signature + unknown/seq
                int entryDataSize = BitConverter.ToInt32(data, p); p += 4;
                if (entryDataSize < 2) break;
                long entryEndL = (long)p + entryDataSize;
                if (entryEndL <= p || entryEndL > data.Length) break;
                int entryEnd = (int)entryEndL;

                int pathSize = BitConverter.ToUInt16(data, p); p += 2;
                if (pathSize < 0 || p + pathSize > entryEnd) break;
                string path = Encoding.Unicode.GetString(data, p, pathSize).Trim('\0').Trim();
                p += pathSize;

                string lmtIso = "";
                if (p + 8 <= entryEnd)
                    lmtIso = FileTimeToIso(BitConverter.ToInt64(data, p));

                if (!string.IsNullOrEmpty(path))
                {
                    result.Entries.Add(new ShimCacheEntryRecord
                    {
                        RegistryPath = regPathLabel,
                        ValueName = valueName,
                        EntryIndex = ++index,
                        Path = path,
                        FileName = SafeFileName(path),
                        LastModifiedTime = lmtIso,
                        DataHashPrefix = hashPrefix,
                        ParserNote = "Structured Win8/Win10 AppCompatCache entry; LastModified is the file's mtime recorded at cache insertion (UTC)."
                    });
                    any = true;
                }
                pos = entryEnd;
            }
            return any;
        }

        private static bool IsEntrySig(byte[] d, int off)
        {
            if (off < 0 || off + 4 > d.Length) return false;
            // "10ts" (Win10/11) or "00ts" (Win8/8.1)
            return d[off + 1] == 0x30 && d[off + 2] == 0x74 && d[off + 3] == 0x73
                && (d[off] == 0x31 || d[off] == 0x30);
        }

        private static int FindFirstSig(byte[] d)
        {
            for (int i = 0; i + 4 <= d.Length; i++)
                if (IsEntrySig(d, i)) return i;
            return -1;
        }

        private static string FileTimeToIso(long fileTime)
        {
            if (fileTime <= 0) return "";
            try
            {
                DateTime dt = DateTime.FromFileTimeUtc(fileTime);
                if (dt.Year < 1980 || dt.Year > 2200) return "";
                return dt.ToString("o", System.Globalization.CultureInfo.InvariantCulture);
            }
            catch { return ""; }
        }

#if INCLUDE_TESTS
        [ThreadStatic] internal static Func<ShimCacheParseResult, ShimCacheParseResult> MountForTest;
        [ThreadStatic] internal static Func<ProcessStartInfo, int> ConfigureRegForTest;
        [ThreadStatic] internal static int QueryLimitForTest;
        [ThreadStatic] internal static Action FailRegForTest;
        [ThreadStatic] internal static bool ThrowAfterStartForTest;
#endif
        internal const string RunFailure = "reg.exe could not be run: ";
        internal const string ExitUnconfirmed = "; process exit unconfirmed";

        private static async System.Threading.Tasks.Task<string> ReadQueryOutput(Process process, int limit, Func<string, bool> consume)
        {
            var buffer = new char[8192];
            var text = new StringBuilder();
            var stream = process.StandardOutput;
            int count;
            while ((count = await stream.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false)) != 0)
            {
                int start = 0;
                for (int i = 0; i < count; i++)
                {
                    if (buffer[i] != '\r' && buffer[i] != '\n') continue;
                    if (i - start > limit - text.Length) return StopQuery(process);
                    text.Append(buffer, start, i - start);
                    if (text.Length != 0 && !consume(text.ToString())) return StopQuery(process);
                    text.Clear();
                    start = i + 1;
                }
                if (count - start > limit - text.Length) return StopQuery(process);
                text.Append(buffer, start, count - start);
            }
            return text.Length == 0 || consume(text.ToString()) ? "" : StopQuery(process);
        }

        private static string StopQuery(Process process)
        {
            try { process.Kill(); } catch (Exception) { }
            return null;
        }

        internal static bool RunReg(string command, out string stdErr, out bool timedOut, Func<string, bool> consume = null)
        {
            timedOut = false;
#if INCLUDE_TESTS
            if (FailRegForTest != null)
            {
                FailRegForTest();
                stdErr = "forced test failure";
                return false;
            }
#endif
            var psi = new ProcessStartInfo(IR_Collect.Collector.CommandHelper.ResolveSystemTool("reg"), command)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            IR_Collect.Collector.CommandHelper.ApplyNoDefaultCurrentDirectoryInExePath(psi);
            bool query = command.StartsWith("query ", StringComparison.OrdinalIgnoreCase);
            int timeout = query ? 300000 : 60000;
            int limit = 4 * 1024 * 1024; // Bound even an unterminated query line.
#if INCLUDE_TESTS
            if (QueryLimitForTest > 0) limit = QueryLimitForTest;
            if (ConfigureRegForTest != null) timeout = ConfigureRegForTest(psi);
#endif
            string verb = command.Split(' ')[0];
            Process p = null;
            try
            {
                p = Process.Start(psi);
#if INCLUDE_TESTS
                if (ThrowAfterStartForTest) throw new InvalidOperationException("test fault after start");
#endif
                var clock = Stopwatch.StartNew();
                var output = query ? ReadQueryOutput(p, limit, consume) : p.StandardOutput.ReadToEndAsync();
                var error = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(timeout) ||
                    !System.Threading.Tasks.Task.WaitAll(new System.Threading.Tasks.Task[] { output, error },
                        Math.Max(0, timeout - (int)clock.ElapsedMilliseconds)))
                {
                    timedOut = true;
                    try { p.Kill(); } catch (Exception) { }
                    stdErr = "reg " + verb + " timed out";
                    try { if (!p.WaitForExit(5000)) stdErr += ExitUnconfirmed + " after 5 seconds"; }
                    catch (Exception) { stdErr += ExitUnconfirmed; }
                    return false;
                }
                if (output.Result == null)
                {
                    stdErr = "reg query stdout key or character limit exceeded";
                    return false;
                }
                stdErr = error.Result;
                return p.ExitCode == 0;
            }
            catch (Exception ex)
            {
                if (p == null)
                {
                    stdErr = RunFailure + Shorten(ex.Message, 200);
                    return false;
                }
                // reg.exe started but its outcome is unknown: handle it like a timeout whose exit was not confirmed,
                // so the caller checks for a mount and keeps the copy if unloading fails.
                timedOut = true;
                try { p.Kill(); } catch (Exception) { }
                try { p.WaitForExit(5000); } catch (Exception) { }
                stdErr = "reg " + verb + " outcome unknown (" + Shorten(ex.Message, 200) + ")" + ExitUnconfirmed;
                return false;
            }
            finally
            {
                if (p != null) p.Dispose();
            }
        }

        private static string Shorten(string text, int maxLen)
        {
            if (string.IsNullOrWhiteSpace(text) || maxLen <= 0) return "";
            return text.Length <= maxLen ? text : text.Substring(0, maxLen - 3) + "...";
        }

        private static List<string> ExtractLikelyPaths(byte[] data)
        {
            var ordered = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string token in ExtractUtf16Tokens(data))
            {
                string path = NormalizeCandidatePath(token);
                if (string.IsNullOrWhiteSpace(path)) continue;
                if (seen.Add(path)) ordered.Add(path);
            }
            foreach (string token in ExtractAsciiTokens(data))
            {
                string path = NormalizeCandidatePath(token);
                if (string.IsNullOrWhiteSpace(path)) continue;
                if (seen.Add(path)) ordered.Add(path);
            }

            return ordered;
        }

        private static IEnumerable<string> ExtractUtf16Tokens(byte[] data)
        {
            if (data == null || data.Length < 4) yield break;
            string utf16 = Encoding.Unicode.GetString(data);
            foreach (string chunk in utf16.Split('\0'))
            {
                if (string.IsNullOrWhiteSpace(chunk)) continue;
                yield return chunk.Trim();
            }
        }

        private static IEnumerable<string> ExtractAsciiTokens(byte[] data)
        {
            if (data == null || data.Length == 0) yield break;
            string ascii = Encoding.ASCII.GetString(data);
            var sb = new StringBuilder();
            for (int i = 0; i < ascii.Length; i++)
            {
                char c = ascii[i];
                if (c >= 32 && c < 127)
                {
                    sb.Append(c);
                }
                else
                {
                    if (sb.Length > 6)
                        yield return sb.ToString();
                    sb.Clear();
                }
            }
            if (sb.Length > 6)
                yield return sb.ToString();
        }

        private static string NormalizeCandidatePath(string token)
        {
            if (string.IsNullOrWhiteSpace(token))
                return "";
            string v = StripNativePrefix(token.Trim().Trim('"'));
            if (v.Length < 5)
                return "";
            if (v.IndexOf(':') != 1 && !v.StartsWith(@"\\", StringComparison.OrdinalIgnoreCase))
                return "";
            if (v.IndexOf('\\') < 0 && v.IndexOf('/') < 0)
                return "";

            string lower = v.ToLowerInvariant();
            bool seemsExecutable =
                lower.EndsWith(".exe") || lower.EndsWith(".dll") || lower.EndsWith(".sys") ||
                lower.EndsWith(".bat") || lower.EndsWith(".cmd") || lower.EndsWith(".ps1") ||
                lower.Contains(@"\windows\") || lower.Contains(@"\program files\") || lower.Contains(@"\users\");
            if (!seemsExecutable)
                return "";

            return EventLogDataHelper.SanitizeSingleLine(v);
        }

        private static string SafeFileName(string path)
        {
            try { return Path.GetFileName(path ?? ""); }
            catch { return ""; }
        }

        private static string ComputeSha256Prefix(byte[] data)
        {
            if (data == null || data.Length == 0)
                return "";
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(data);
                return BitConverter.ToString(hash).Replace("-", "").Substring(0, 16);
            }
        }
    }
}
