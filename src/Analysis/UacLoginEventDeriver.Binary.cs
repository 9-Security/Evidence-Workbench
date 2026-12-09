using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using IR_Collect.Utils;

namespace IR_Collect.Analysis
{
    /// <summary>
    /// Binary Linux glibc utmp/wtmp/btmp parsing for <see cref="UacLoginEventDeriver"/>:
    /// anchored path classification, per-kind newest-first budgets, structural
    /// validation, and pairing with the text sources they supersede.
    /// </summary>
    public static partial class UacLoginEventDeriver
    {
        private static bool IsBinaryLoginFile(string root, string file, string expectedKind)
        {
            string kind;
            string normalized = "/" + ToRelativeSourcePath(root, file)
                .Replace('\\', '/').TrimStart('/').ToLowerInvariant();
            return TryClassifyBinaryLoginPath(normalized, out kind) &&
                string.Equals(kind, expectedKind, StringComparison.Ordinal);
        }

        private static bool TryClassifyBinaryLoginPath(string normalizedPath, out string kind)
        {
            kind = null;
            if (string.IsNullOrEmpty(normalizedPath) || normalizedPath[0] != '/')
                return false;

            string[] segments = normalizedPath.Trim('/').Split(new char[] { '/' }, StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length < 3)
                return false;

            int rootIndex = -1;
            for (int i = 0; i < segments.Length; i++)
            {
                if (IsRootMarkerSegment(segments[i]))
                {
                    rootIndex = i;
                    break;
                }
            }
            if (rootIndex < 0 || rootIndex > 1)
                return false;

            string[] afterRoot = new string[segments.Length - rootIndex - 1];
            Array.Copy(segments, rootIndex + 1, afterRoot, 0, afterRoot.Length);
            if (afterRoot.Length == 3 &&
                string.Equals(afterRoot[0], "var", StringComparison.Ordinal) &&
                string.Equals(afterRoot[1], "log", StringComparison.Ordinal))
            {
                string name = afterRoot[2];
                if (IsCompressedRotationName(name))
                    return false;
                if (IsWtmpBinaryFileName(name))
                {
                    kind = "wtmp";
                    return true;
                }
                if (IsBtmpBinaryFileName(name))
                {
                    kind = "btmp";
                    return true;
                }
                return false;
            }

            if (afterRoot.Length == 2 &&
                string.Equals(afterRoot[0], "run", StringComparison.Ordinal) &&
                string.Equals(afterRoot[1], "utmp", StringComparison.Ordinal))
            {
                kind = "utmp";
                return true;
            }

            if (afterRoot.Length == 3 &&
                string.Equals(afterRoot[0], "var", StringComparison.Ordinal) &&
                string.Equals(afterRoot[1], "run", StringComparison.Ordinal) &&
                string.Equals(afterRoot[2], "utmp", StringComparison.Ordinal))
            {
                kind = "utmp";
                return true;
            }
            return false;
        }

        private static bool IsRootMarkerSegment(string segment)
        {
            return string.Equals(segment, "root", StringComparison.Ordinal) ||
                string.Equals(segment, "[root]", StringComparison.Ordinal);
        }

        private static bool IsCompressedRotationName(string name)
        {
            string value = (name ?? "").ToLowerInvariant();
            return value.EndsWith(".gz", StringComparison.Ordinal) ||
                value.EndsWith(".xz", StringComparison.Ordinal) ||
                value.EndsWith(".lzma", StringComparison.Ordinal) ||
                value.EndsWith(".bz2", StringComparison.Ordinal) ||
                value.EndsWith(".zst", StringComparison.Ordinal);
        }

        private static bool IsWtmpBinaryFileName(string name)
        {
            return MatchesRotatedLoginDbName(name, "wtmp");
        }

        private static bool IsBtmpBinaryFileName(string name)
        {
            return MatchesRotatedLoginDbName(name, "btmp");
        }

        private static bool MatchesRotatedLoginDbName(string name, string baseName)
        {
            if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(baseName))
                return false;
            if (string.Equals(name, baseName, StringComparison.Ordinal))
                return true;
            string dotted = baseName + ".";
            if (name.StartsWith(dotted, StringComparison.Ordinal) && name.Length > dotted.Length &&
                IsAllDigits(name.Substring(dotted.Length)))
                return true;
            string dashed = baseName + "-";
            if (name.StartsWith(dashed, StringComparison.Ordinal) && name.Length == dashed.Length + 8 &&
                IsAllDigits(name.Substring(dashed.Length)))
                return true;
            return false;
        }

        private static bool IsAllDigits(string value)
        {
            if (string.IsNullOrEmpty(value))
                return false;
            for (int i = 0; i < value.Length; i++)
            {
                if (value[i] < '0' || value[i] > '9')
                    return false;
            }
            return true;
        }

        private static int EffectiveMaxTextRows()
        {
#if INCLUDE_TESTS
            if (TestMaxTextRowsOverride.HasValue)
                return TestMaxTextRowsOverride.Value;
#endif
            return MaxRows;
        }

        private static long EffectiveMaxBinarySourceBytes()
        {
#if INCLUDE_TESTS
            if (TestMaxBinarySourceBytesOverride.HasValue)
                return TestMaxBinarySourceBytesOverride.Value;
#endif
            return MaxBinarySourceBytes;
        }

        private static int EffectiveMaxBinaryRowsPerKind()
        {
#if INCLUDE_TESTS
            if (TestMaxBinaryRowsPerKindOverride.HasValue)
                return TestMaxBinaryRowsPerKindOverride.Value;
#endif
            return MaxBinaryRowsPerKind;
        }

        // Newest-first file order for ingestion: current database, then dated rotations (newest
        // date first), then numeric rotations (.1 before .2). Output order reverses this per kind.
        private static void ParseBinaryLoginKind(string root, string kind, List<string> files,
            List<LoginEventRow> rows, HashSet<string> seen, List<string> warnings,
            Dictionary<string, BinaryLoginParseOutcome> outcomesBySource)
        {
            if (files == null || files.Count == 0)
                return;

            List<string> ordered = OrderBinaryLoginFilesNewestFirst(root, kind, files);
            if (ordered.Count > MaxBinaryRotationFilesPerKind)
            {
                AddWarning(warnings, "UAC derive: more than " +
                    MaxBinaryRotationFilesPerKind.ToString(CultureInfo.InvariantCulture) +
                    " binary " + kind + " files were present; only the " +
                    MaxBinaryRotationFilesPerKind.ToString(CultureInfo.InvariantCulture) +
                    " newest were read; " +
                    (ordered.Count - MaxBinaryRotationFilesPerKind).ToString(CultureInfo.InvariantCulture) +
                    " not read: " + string.Join(", ", ordered.Skip(MaxBinaryRotationFilesPerKind).Take(5)
                        .Select(f => NormalizeLoginSourcePath(ToRelativeSourcePath(root, f))).ToArray()) +
                    (ordered.Count - MaxBinaryRotationFilesPerKind > 5 ? ", ..." : "") + ".");
                ordered = ordered.GetRange(0, MaxBinaryRotationFilesPerKind);
            }

            int kindBudget = EffectiveMaxBinaryRowsPerKind();
            var kindRowsChronological = new List<LoginEventRow>();
            bool kindBudgetExhausted = false;
            string oldestKeptTime = "";
            int skippedByBudget = 0;
            var skippedFiles = new List<string>();

            foreach (string file in ordered)
            {
                if (kindBudgetExhausted)
                {
                    string skippedSource = NormalizeLoginSourcePath(ToRelativeSourcePath(root, file));
                    outcomesBySource[skippedSource] = new BinaryLoginParseOutcome();
                    skippedFiles.Add(skippedSource);
                    continue;
                }

                List<LoginEventRow> fileRows;
                BinaryLoginParseOutcome outcome = ParseBinaryLoginFile(
                    root, file, kind, kindBudget, warnings, out fileRows);
                outcomesBySource[outcome.SourcePath] = outcome;

                if (fileRows != null && fileRows.Count > 0)
                    kindRowsChronological.InsertRange(0, fileRows);

                kindBudget = Math.Max(0, kindBudget - (fileRows != null ? fileRows.Count : 0));
                if (outcome.KindBudgetExhausted || kindBudget <= 0)
                {
                    kindBudgetExhausted = true;
                    skippedByBudget += outcome.SkippedByKindBudgetCount;
                    if (kindRowsChronological.Count > 0)
                        oldestKeptTime = kindRowsChronological[0].TimeUtc;
                }
            }

            if (kindBudgetExhausted)
            {
                AddWarning(warnings, "UAC derive: binary " + kind +
                    " login records were capped at " +
                    EffectiveMaxBinaryRowsPerKind().ToString(CultureInfo.InvariantCulture) +
                    " rows; " + skippedByBudget.ToString(CultureInfo.InvariantCulture) +
                    " record(s) of the file where the cap was reached were not read" +
                    (skippedFiles.Count == 0 ? "" :
                        "; " + skippedFiles.Count.ToString(CultureInfo.InvariantCulture) +
                        " older file(s) were not read: " + string.Join(", ", skippedFiles.Take(5).ToArray()) +
                        (skippedFiles.Count > 5 ? ", ..." : "")) +
                    "; oldest kept TimeUtc was " +
                    (string.IsNullOrEmpty(oldestKeptTime) ? "(unknown)" : oldestKeptTime) + ".");
            }

            for (int i = 0; i < kindRowsChronological.Count; i++)
            {
                LoginEventRow row = kindRowsChronological[i];
                if (!seen.Add(BuildDedupKey(row)))
                    continue;
                rows.Add(row);
            }
        }

        private static BinaryLoginParseOutcome ParseBinaryLoginFile(string root, string file, string kind,
            int kindRowBudget, List<string> warnings, out List<LoginEventRow> chronologicalRows)
        {
            chronologicalRows = new List<LoginEventRow>();
            var outcome = new BinaryLoginParseOutcome();
            outcome.SourcePath = NormalizeLoginSourcePath(ToRelativeSourcePath(root, file));
            string source = outcome.SourcePath;
            string sourceType = kind + "-binary";
            try
            {
                long fileLength;
                long readStart = 0;
                int recordCount = 0;
                long baseRecordIndex = 0;
                bool tailWindowed = false;
                var buffer = new byte[UtmpRecordSize];
                using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    fileLength = fs.Length;
                    if (fileLength <= 0)
                        return outcome;

                    long maxBytes = EffectiveMaxBinarySourceBytes();
                    if (fileLength > maxBytes)
                    {
                        tailWindowed = true;
                        readStart = fileLength - maxBytes;
                        readStart -= readStart % UtmpRecordSize;
                        AddWarning(warnings, "UAC derive: only the last " +
                            (maxBytes / (1024 * 1024)).ToString(CultureInfo.InvariantCulture) +
                            " MiB of binary login file were read; earlier records were skipped: " + source);
                    }

                    int trailingBytes = (int)(fileLength % UtmpRecordSize);
                    if (trailingBytes != 0)
                    {
                        AddWarning(warnings, "UAC derive: binary login file has " +
                            trailingBytes.ToString(CultureInfo.InvariantCulture) +
                            " trailing bytes after the last full utmp record: " + source);
                    }

                    long readableLength = fileLength - readStart - trailingBytes;
                    if (readableLength < UtmpRecordSize)
                        return outcome;

                    recordCount = (int)(readableLength / UtmpRecordSize);
                    baseRecordIndex = readStart / UtmpRecordSize;
                    if (baseRecordIndex > long.MaxValue - recordCount)
                    {
                        AddWarning(warnings, "UAC derive: binary login file record index is too large: " + source);
                        return outcome;
                    }

                    int probeCount = Math.Min(16, recordCount);
                    for (int i = 0; i < probeCount; i++)
                    {
                        if (!ReadExactRecord(fs, readStart + (long)i * UtmpRecordSize, buffer))
                        {
                            AddWarning(warnings, "UAC derive: binary login file could not be read: " + source);
                            return outcome;
                        }
                        if (!IsStructurallyValidUtmpRecord(buffer))
                        {
                            AddWarning(warnings, "UAC derive: binary login file is not a supported glibc utmp database: " + source);
                            return outcome;
                        }
                    }

                    bool[] validity = new bool[recordCount];
                    int invalidCount = 0;
                    for (int i = probeCount; i < recordCount; i++)
                    {
                        if (!ReadExactRecord(fs, readStart + (long)i * UtmpRecordSize, buffer))
                        {
                            AddWarning(warnings, "UAC derive: binary login file could not be read: " + source);
                            return outcome;
                        }
                        validity[i] = IsStructurallyValidUtmpRecord(buffer);
                        if (!validity[i])
                            invalidCount++;
                    }
                    for (int i = 0; i < probeCount; i++)
                        validity[i] = true;

                    if (recordCount > 0 && invalidCount * 100 > recordCount)
                    {
                        AddWarning(warnings, "UAC derive: binary login file is not a supported glibc utmp database: " + source);
                        return outcome;
                    }

                    if (invalidCount > 0)
                    {
                        outcome.Incomplete = true;
                        AddWarning(warnings, "UAC derive: binary login file skipped " +
                            invalidCount.ToString(CultureInfo.InvariantCulture) +
                            " structurally invalid utmp record(s): " + source);
                    }

                    bool failureKind = string.Equals(kind, "btmp", StringComparison.Ordinal);
                    var collectedNewestFirst = new List<LoginEventRow>();
                    using (var parseStream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    {
                        for (int i = recordCount - 1; i >= 0; i--)
                        {
                            if (!validity[i])
                                continue;
                            if (collectedNewestFirst.Count >= kindRowBudget)
                            {
                                outcome.KindBudgetExhausted = true;
                                break;
                            }
                            if (!ReadExactRecord(parseStream, readStart + (long)i * UtmpRecordSize, buffer))
                            {
                                outcome.Incomplete = true;
                                continue;
                            }
                            LoginEventRow row;
                            long lineNumber = baseRecordIndex + i + 1;
                            if (!TryParseBinaryUtmpRecord(buffer, failureKind, sourceType, source,
                                    lineNumber, out row))
                                continue;
                            collectedNewestFirst.Add(row);
                        }
                    }

                    collectedNewestFirst.Reverse();
                    chronologicalRows = collectedNewestFirst;
                    int validTotal = 0;
                    for (int i = 0; i < recordCount; i++)
                    {
                        if (validity[i])
                            validTotal++;
                    }
                    outcome.ProducedRows = chronologicalRows.Count > 0;
                    outcome.TailWindowed = tailWindowed;
                    outcome.SkippedByKindBudgetCount = Math.Max(0, validTotal - chronologicalRows.Count);
                    if (chronologicalRows.Count > 0)
                        outcome.OldestKeptTimeUtc = chronologicalRows[0].TimeUtc;
                }
            }
            catch (Exception ex)
            {
                AddWarning(warnings, "UAC derive: binary login file could not be read: " + source + ": " +
                    (ex.Message ?? ""));
            }
            return outcome;
        }

        private static bool ReadExactRecord(FileStream fs, long position, byte[] buffer)
        {
            if (fs.Seek(position, SeekOrigin.Begin) != position)
                return false;
            int read = 0;
            while (read < buffer.Length)
            {
                int chunk = fs.Read(buffer, read, buffer.Length - read);
                if (chunk <= 0)
                    return false;
                read += chunk;
            }
            return true;
        }

        private static bool IsStructurallyValidUtmpRecord(byte[] buffer)
        {
            if (buffer == null || buffer.Length < UtmpRecordSize)
                return false;
            short recordType = BitConverter.ToInt16(buffer, 0);
            if (recordType < 0 || recordType > 9)
                return false;
            // tv_sec is signed; a host clock set before 1970 is evidence, so the
            // value is kept (as epoch-utc-implausible), never a reason to reject.
            int tvUsec = BitConverter.ToInt32(buffer, 344);
            return tvUsec >= 0 && tvUsec < 1000000;
        }

        private static bool TryParseBinaryUtmpRecord(byte[] buffer, bool failureKind, string sourceType,
            string source, long lineNumber, out LoginEventRow row)
        {
            row = null;
            short recordType = BitConverter.ToInt16(buffer, 0);
            if (recordType == 0)
                return false;

            string action;
            if (failureKind)
                action = "LoginFailureObserved";
            else
            {
                action = MapUtmpAction(recordType);
                if (string.IsNullOrEmpty(action))
                    return false;
            }

            row = new LoginEventRow();
            row.Action = action;
            row.User = SanitizeUtmpUtf8Field(buffer, 44, 32);
            row.Terminal = SanitizeUtmpUtf8Field(buffer, 8, 32);
            row.ProcessId = BitConverter.ToInt32(buffer, 4).ToString(CultureInfo.InvariantCulture);
            row.RecordId = SanitizeUtmpUtf8Field(buffer, 40, 4);
            row.SourceType = sourceType;
            row.SourcePath = source;
            row.LineNumber = lineNumber;

            short eTermination = BitConverter.ToInt16(buffer, 332);
            short eExit = BitConverter.ToInt16(buffer, 334);
            int session = BitConverter.ToInt32(buffer, 336);
            int tvSec = BitConverter.ToInt32(buffer, 340);
            int tvUsec = BitConverter.ToInt32(buffer, 344);
            row.Details = "ut_type=" + recordType.ToString(CultureInfo.InvariantCulture) +
                ";session=" + session.ToString(CultureInfo.InvariantCulture) +
                ";exit=" + eTermination.ToString(CultureInfo.InvariantCulture) + "/" +
                eExit.ToString(CultureInfo.InvariantCulture);

            if (tvSec == 0)
                row.TimeParseStatus = "timestamp-missing";
            else
            {
                DateTime utc = UnixEpochUtc().AddSeconds(tvSec).AddTicks((long)tvUsec * 10L);
                string stamp = utc.ToString("o", CultureInfo.InvariantCulture);
                row.Time = stamp;
                row.TimeUtc = stamp;
                long maxTvSec = ToUnixSeconds(DateTime.UtcNow.AddDays(2));
                if (tvSec < MinPlausibleTvSec || tvSec > maxTvSec)
                    row.TimeParseStatus = "epoch-utc-implausible";
                else
                    row.TimeParseStatus = "epoch-utc";
            }

            string hostField = SanitizeUtmpUtf8Field(buffer, 76, 256);
            if (failureKind || UtmpHostIsRemote(recordType))
            {
                SetRemote(row, hostField);
                string address = ParseUtmpAddress(buffer, 348);
                if (!string.IsNullOrEmpty(address))
                    row.RemoteAddress = address;
            }
            else if (!string.IsNullOrWhiteSpace(hostField))
            {
                row.Details += ";kernel=" + SanitizeKernelDetailValue(hostField);
            }
            return true;
        }

        // ut_addr_v6 holds the address bytes in network order: an IPv4 address in
        // the first four bytes with the rest zero, or a full IPv6 address.
        private static string ParseUtmpAddress(byte[] buffer, int offset)
        {
            bool tailZero = true;
            for (int i = 4; i < 16; i++)
            {
                if (buffer[offset + i] != 0)
                {
                    tailZero = false;
                    break;
                }
            }
            bool headZero = buffer[offset] == 0 && buffer[offset + 1] == 0 &&
                buffer[offset + 2] == 0 && buffer[offset + 3] == 0;
            if (tailZero && headZero)
                return "";
            int length = tailZero ? 4 : 16;
            byte[] bytes = new byte[length];
            Buffer.BlockCopy(buffer, offset, bytes, 0, length);
            return new IPAddress(bytes).ToString();
        }

        private static string SanitizeUtmpUtf8Field(byte[] buffer, int offset, int length)
        {
            int end = offset;
            int limit = offset + length;
            while (end < limit && buffer[end] != 0)
                end++;
            int count = end - offset;
            if (count <= 0)
                return "";
            return SanitizeUtmpUtf8String(Encoding.UTF8.GetString(buffer, offset, count));
        }

        private static string SanitizeUtmpUtf8String(string decoded)
        {
            if (string.IsNullOrEmpty(decoded))
                return "";
            StringBuilder builder = null;
            for (int i = 0; i < decoded.Length; i++)
            {
                char ch = decoded[i];
                if (char.IsHighSurrogate(ch) && i + 1 < decoded.Length && char.IsLowSurrogate(decoded[i + 1]))
                {
                    // Check the scalar's own category: supplementary Format
                    // characters such as U+E0001 must not pass as a pair.
                    if (IsReplacedUtmpCategory(CharUnicodeInfo.GetUnicodeCategory(decoded, i)))
                    {
                        if (builder == null)
                        {
                            builder = new StringBuilder();
                            builder.Append(decoded, 0, i);
                        }
                        builder.Append('\uFFFD');
                    }
                    else if (builder != null)
                    {
                        builder.Append(ch);
                        builder.Append(decoded[i + 1]);
                    }
                    i++;
                    continue;
                }
                if (ShouldReplaceUtmpChar(ch))
                {
                    if (builder == null)
                    {
                        builder = new StringBuilder();
                        builder.Append(decoded, 0, i);
                    }
                    builder.Append('\uFFFD');
                }
                else if (builder != null)
                {
                    builder.Append(ch);
                }
            }
            return builder != null ? builder.ToString() : decoded;
        }

        private static bool ShouldReplaceUtmpChar(char ch)
        {
            return IsReplacedUtmpCategory(char.GetUnicodeCategory(ch));
        }

        private static bool IsReplacedUtmpCategory(UnicodeCategory category)
        {
            return category == UnicodeCategory.Control ||
                category == UnicodeCategory.Format ||
                category == UnicodeCategory.LineSeparator ||
                category == UnicodeCategory.ParagraphSeparator;
        }

        private static string SanitizeKernelDetailValue(string value)
        {
            if (string.IsNullOrEmpty(value))
                return "";
            return value.Replace(";", "_").Replace("=", "_");
        }

        private static DateTime UnixEpochUtc()
        {
            return new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        }

        private static long ToUnixSeconds(DateTime utc)
        {
            return (long)(utc.ToUniversalTime() - UnixEpochUtc()).TotalSeconds;
        }

        private static void AddWarning(List<string> warnings, string message)
        {
            if (warnings != null)
                warnings.Add(message);
        }

        private sealed class BinaryLoginParseOutcome
        {
            public string SourcePath = "";
            public bool ProducedRows;
            public bool TailWindowed;
            public bool KindBudgetExhausted;
            // Invalid records were skipped or a record could not be read.
            public bool Incomplete;
            public int SkippedByKindBudgetCount;
            public string OldestKeptTimeUtc = "";

            public bool FullyParsed
            {
                get { return ProducedRows && !TailWindowed && !KindBudgetExhausted && !Incomplete; }
            }
        }

        private static string NormalizeLoginSourcePath(string relativePath)
        {
            return (relativePath ?? "").Replace('\\', '/').TrimStart('/');
        }

        private static bool IsCurrentLoginDbRelativePath(string normalizedRelativePath, string kind)
        {
            string path = "/" + NormalizeLoginSourcePath(normalizedRelativePath).ToLowerInvariant();
            string classifiedKind;
            if (!TryClassifyBinaryLoginPath(path, out classifiedKind) ||
                !string.Equals(classifiedKind, kind, StringComparison.Ordinal))
                return false;
            string name = Path.GetFileName(path) ?? "";
            if (string.Equals(kind, "wtmp", StringComparison.Ordinal))
                return string.Equals(name, "wtmp", StringComparison.Ordinal);
            if (string.Equals(kind, "btmp", StringComparison.Ordinal))
                return string.Equals(name, "btmp", StringComparison.Ordinal);
            return string.Equals(name, "utmp", StringComparison.Ordinal);
        }

        // The collection a path belongs to: the folders before the root marker
        // (binary) or before live_response (text), lower case; "" at the top.
        private static string CollectionScope(string relativePath, bool text)
        {
            string[] segments = NormalizeLoginSourcePath(relativePath).ToLowerInvariant()
                .Split(new char[] { '/' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < segments.Length; i++)
            {
                bool marker = text
                    ? string.Equals(segments[i], "live_response", StringComparison.Ordinal)
                    : IsRootMarkerSegment(segments[i]);
                if (marker)
                    return string.Join("/", segments, 0, i);
            }
            return "\u0000no-scope";
        }

        private static string TextSourceScope(string root, string file)
        {
            return CollectionScope(ToRelativeSourcePath(root, file), true);
        }

        private static bool ShouldSuppressTextForCurrentDb(
            Dictionary<string, BinaryLoginParseOutcome> outcomes, string kind, string textScope)
        {
            if (outcomes == null)
                return false;
            foreach (KeyValuePair<string, BinaryLoginParseOutcome> entry in outcomes)
            {
                if (!IsCurrentLoginDbRelativePath(entry.Key, kind))
                    continue;
                if (!string.Equals(CollectionScope(entry.Key, false), textScope, StringComparison.Ordinal))
                    continue;
                if (entry.Value != null && entry.Value.FullyParsed)
                    return true;
            }
            return false;
        }

        private static bool ShouldSuppressUtmpdumpForBinary(
            Dictionary<string, BinaryLoginParseOutcome> outcomes, string mappedRelativeSource, string textScope)
        {
            if (outcomes == null || string.IsNullOrEmpty(mappedRelativeSource))
                return false;
            // The dump name carries the path from the root marker on; the parsed
            // file may sit under one wrapper folder, so compare from the marker.
            string key = StripWrapperBeforeRootMarker(NormalizeLoginSourcePath(mappedRelativeSource));
            foreach (KeyValuePair<string, BinaryLoginParseOutcome> entry in outcomes)
            {
                if (entry.Value == null)
                    continue;
                if (string.Equals(StripWrapperBeforeRootMarker(entry.Key), key, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(CollectionScope(entry.Key, false), textScope, StringComparison.Ordinal) &&
                    entry.Value.FullyParsed)
                    return true;
            }
            return false;
        }

        private static string StripWrapperBeforeRootMarker(string relativePath)
        {
            string[] segments = (relativePath ?? "").Replace('\\', '/').Trim('/')
                .Split(new char[] { '/' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < segments.Length && i <= 1; i++)
            {
                string lower = segments[i].ToLowerInvariant();
                if (IsRootMarkerSegment(lower))
                    return string.Join("/", segments, i, segments.Length - i).ToLowerInvariant();
            }
            return string.Join("/", segments).ToLowerInvariant();
        }

        private static bool TryMapUtmpdumpNameToBinarySource(string fileName, out string relativeSourcePath)
        {
            relativeSourcePath = null;
            if (!IsUtmpdumpName(fileName))
                return false;

            string stem = fileName.Substring("utmpdump_".Length);
            if (stem.EndsWith(".txt", StringComparison.Ordinal))
                stem = stem.Substring(0, stem.Length - 4);

            string prefix = "";
            if (stem.StartsWith("[root]", StringComparison.Ordinal))
            {
                prefix = "[root]/";
                stem = stem.Substring("[root]".Length).TrimStart('_', '/');
            }
            else if (stem.StartsWith("root", StringComparison.Ordinal))
            {
                prefix = "root/";
                stem = stem.Substring("root".Length).TrimStart('_', '/');
            }

            stem = stem.Replace('_', '/');
            if (string.IsNullOrEmpty(stem))
                return false;
            relativeSourcePath = NormalizeLoginSourcePath(prefix + stem);
            return true;
        }

        private static List<string> OrderBinaryLoginFilesNewestFirst(string root, string kind, List<string> files)
        {
            return files
                .Select(f => new { File = f, Relative = NormalizeLoginSourcePath(ToRelativeSourcePath(root, f)) })
                .OrderBy(x => GetBinaryLoginFileRecencyRank(kind, Path.GetFileName(x.Relative) ?? ""))
                .ThenByDescending(x => GetBinaryLoginFileDatedRotationKey(Path.GetFileName(x.Relative) ?? ""))
                .ThenBy(x => GetBinaryLoginFileNumericRotationKey(Path.GetFileName(x.Relative) ?? ""))
                .ThenBy(x => x.Relative, StringComparer.OrdinalIgnoreCase)
                .Select(x => x.File)
                .ToList();
        }

        // Lower rank is newer. 0 = current database file, 1 = dated rotation, 2 = numeric rotation.
        private static int GetBinaryLoginFileRecencyRank(string kind, string fileName)
        {
            string baseName = string.Equals(kind, "utmp", StringComparison.Ordinal) ? "utmp" : kind;
            if (string.Equals(fileName, baseName, StringComparison.Ordinal))
                return 0;
            if ((fileName ?? "").StartsWith(baseName + "-", StringComparison.Ordinal) &&
                fileName.Length == baseName.Length + 9 &&
                IsAllDigits(fileName.Substring(baseName.Length + 1)))
            {
                // A dated rotation whose suffix is not a real calendar date, or a
                // date after the analysis day (UTC) plus one day of time-zone margin
                // for hosts ahead of UTC, cannot be the newest rotation:
                // rank it last so it cannot take the budget of genuine ones.
                DateTime stamp;
                bool real = DateTime.TryParseExact(fileName.Substring(baseName.Length + 1), "yyyyMMdd",
                    CultureInfo.InvariantCulture, DateTimeStyles.None, out stamp);
                return real && stamp <= DateTime.UtcNow.Date.AddDays(1) ? 1 : 3;
            }
            if ((fileName ?? "").StartsWith(baseName + ".", StringComparison.Ordinal))
                return 2;
            return 3;
        }

        private static int GetBinaryLoginFileDatedRotationKey(string fileName)
        {
            int dash = (fileName ?? "").LastIndexOf('-');
            if (dash < 0)
                return 0;
            string suffix = fileName.Substring(dash + 1);
            if (suffix.Length != 8 || !IsAllDigits(suffix))
                return 0;
            int value;
            return int.TryParse(suffix, NumberStyles.Integer, CultureInfo.InvariantCulture, out value) ? value : 0;
        }

        private static int GetBinaryLoginFileNumericRotationKey(string fileName)
        {
            int dot = (fileName ?? "").LastIndexOf('.');
            if (dot < 0)
                return int.MaxValue;
            string suffix = fileName.Substring(dot + 1);
            if (!IsAllDigits(suffix))
                return int.MaxValue;
            int value;
            return int.TryParse(suffix, NumberStyles.Integer, CultureInfo.InvariantCulture, out value) ? value : int.MaxValue;
        }
    }
}
