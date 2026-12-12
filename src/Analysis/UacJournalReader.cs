using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace IR_Collect.Analysis
{
    public sealed class JournalReadResult
    {
        public string RejectionReason = "";
        public bool Truncated;
        public int DiscoveredEntries;
        public int ResolvedEntries;
        public int InvalidItems;
        public int CompressedFieldCount;
        public int BinaryFieldCount;
        public int ClippedFieldCount;
        public readonly List<JournalParsedEntry> Entries = new List<JournalParsedEntry>();
    }

    public sealed class JournalParsedEntry
    {
        /// <summary>1-based index in the file's offset-sorted discovered entry list (stable for a given file).</summary>
        public int EntryIndex;
        public long EntryOffset;
        public ulong Seqnum;
        public ulong RealtimeUsec;
        public string BootId = "";
        public string TimeUtc = "";
        public string TimeParseStatus = "";
        public int CompressedFields;
        public int BinaryFields;
        public int ClippedFields;
        public readonly HashSet<string> ClippedFieldNames = new HashSet<string>(StringComparer.Ordinal);
        public int InvalidUtf8Fields;
        public readonly HashSet<string> InvalidUtf8FieldNames = new HashSet<string>(StringComparer.Ordinal);
        public readonly Dictionary<string, string> Fields = new Dictionary<string, string>(StringComparer.Ordinal);
    }

    public static partial class UacJournalReader
    {
        public const long MaxJournalFileBytes = 512L * 1024 * 1024;
        private const int MinimumHeaderBytes = 208;
        private const int MaximumHeaderBytes = 4096;
        private const int MaxEntryArrays = 100000;
        private const int MaxEntriesPerFile = 2000000;
        private const int MaxLinearScanObjects = 16000000;
        private const int MaxItemsPerEntry = 1024;
        private const int MaxNameProbeBytes = 65;
        private const int MaxValueReadBytes = 16 * 1024;
        private const int MaxValueChars = 4096;
#if INCLUDE_TESTS
        internal static int? TestMaxItemResolutionsOverride;
        internal static int? TestMaxEntriesPerFileOverride;
        internal static int? TestMaxValueCharsOverride;
#endif

        private const byte ObjectData = 1;
        private const byte ObjectEntry = 3;
        private const byte ObjectEntryArray = 6;

        private const uint HeaderIncompatibleMask = 1U | 2U | 4U | 8U | 16U;
        private const uint FlagCompact = 16U;
        private const byte ObjCompressedXz = 1;
        private const byte ObjCompressedLz4 = 2;
        private const byte ObjCompressedZstd = 4;

        private static readonly DateTime EpochUtc = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        private static readonly DateTime MinPlausibleUtc = new DateTime(1990, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        private static readonly string[] KeptFieldNames = new string[]
        {
            "MESSAGE", "PRIORITY", "SYSLOG_IDENTIFIER", "SYSLOG_FACILITY", "SYSLOG_PID", "_PID", "_UID", "_BOOT_ID",
            "_GID", "_COMM", "_EXE", "_CMDLINE", "_SYSTEMD_UNIT", "_HOSTNAME", "_TRANSPORT"
        };

        private sealed class ParseContext
        {
            public UacJournalBufferedRead Reader;
            public long RegionStart;
            public long RegionEnd;
            public bool Compact;
            public JournalReadResult FileResult;
            public JournalDataFieldCache DataCache = new JournalDataFieldCache();
            public JournalWorkBudget Budget;
            public string SourcePath = "";

            public bool ConsumeItemResolution()
            {
                if (Budget != null && !Budget.TryConsume(1, SourcePath))
                {
                    FileResult.Truncated = true;
                    return false;
                }
                return true;
            }
        }

        public static JournalReadResult Read(string path, Func<JournalParsedEntry, bool> accept, int maxAccepted)
        {
            return Read(path, accept, maxAccepted, null);
        }

        public static JournalReadResult Read(string path, Func<JournalParsedEntry, bool> accept, int maxAccepted, string sourcePathForBudget)
        {
            var result = new JournalReadResult();
            if (string.IsNullOrWhiteSpace(path))
            {
                result.RejectionReason = "path is empty";
                return result;
            }
            if (maxAccepted < 0) maxAccepted = 0;

            try
            {
                FileInfo info = new FileInfo(path);
                if (!info.Exists)
                {
                    result.RejectionReason = "file not found";
                    return result;
                }
                if (info.Length > MaxJournalFileBytes)
                {
                    result.RejectionReason = "file exceeds MaxJournalFileBytes";
                    return result;
                }
                if (info.Length < MinimumHeaderBytes)
                {
                    result.RejectionReason = "file shorter than minimum header";
                    return result;
                }

                JournalWorkBudget budget = JournalWorkBudget.Current;
                if (budget == null)
                    budget = new JournalWorkBudget();
#if INCLUDE_TESTS
                if (TestMaxItemResolutionsOverride.HasValue)
                    JournalWorkBudget.TestUnitLimitOverride = TestMaxItemResolutionsOverride;
#endif

                string sourcePath = string.IsNullOrEmpty(sourcePathForBudget) ? path : sourcePathForBudget;
                if (string.IsNullOrEmpty(sourcePathForBudget))
                {
                    try { sourcePath = Path.GetFileName(path) ?? path; } catch { }
                }

                using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    var buffered = new UacJournalBufferedRead(stream, budget, sourcePath);
                    byte[] header = ReadExact(buffered, 0, Math.Min(MaximumHeaderBytes, (int)Math.Min(info.Length, MaximumHeaderBytes)));
                    if (!ValidateHeader(header, info.Length, result))
                        return result;

                    ulong headerSize = ReadUInt64Le(header, 88);
                    ulong arenaSize = ReadUInt64Le(header, 96);
                    ulong entryArrayOffset = ReadUInt64Le(header, 176);

                    long regionStart = (long)headerSize;
                    long fileLength = info.Length;
                    long regionEnd = fileLength;
                    if (arenaSize > 0)
                    {
                        ulong used;
                        if (TryAddU64(headerSize, arenaSize, out used))
                            regionEnd = (long)Math.Min((ulong)fileLength, used);
                    }
                    if (regionEnd <= regionStart)
                    {
                        result.RejectionReason = "empty journal arena";
                        return result;
                    }

                    bool compact = (ReadUInt32Le(header, 12) & FlagCompact) != 0;
                    var entryOffsets = DiscoverEntryOffsets(buffered, regionStart, regionEnd, entryArrayOffset, compact, result, budget, sourcePath);
                    result.DiscoveredEntries = entryOffsets.Count;

                    var ctx = new ParseContext
                    {
                        Reader = buffered,
                        RegionStart = regionStart,
                        RegionEnd = regionEnd,
                        Compact = compact,
                        FileResult = result,
                        Budget = budget,
                        SourcePath = sourcePath
                    };

                    int accepted = 0;
                    for (int i = entryOffsets.Count - 1; i >= 0; i--)
                    {
                        if (accepted >= maxAccepted)
                            break;
                        if (budget != null && !budget.CanContinue(sourcePath))
                        {
                            result.Truncated = true;
                            budget.NotePartialFile(sourcePath);
                            break;
                        }

                        long entryOffset = entryOffsets[i];
                        int stableIndex = i + 1;
                        JournalParsedEntry entry;
                        if (!TryParseEntry(ctx, entryOffset, stableIndex, out entry))
                            continue;

                        result.ResolvedEntries++;
                        if (accept != null && !accept(entry))
                            continue;
                        result.Entries.Add(entry);
                        accepted++;
                    }
                }
            }
            catch (Exception ex)
            {
                result.RejectionReason = ex.Message ?? "journal read failed";
            }
#if INCLUDE_TESTS
            finally
            {
                if (TestMaxItemResolutionsOverride.HasValue)
                    JournalWorkBudget.TestUnitLimitOverride = null;
            }
#endif
            return result;
        }

        internal static int MaxEntriesPerFileLimit
        {
            get
            {
#if INCLUDE_TESTS
                if (TestMaxEntriesPerFileOverride.HasValue)
                    return TestMaxEntriesPerFileOverride.Value;
#endif
                return MaxEntriesPerFile;
            }
        }

        private static bool ValidateHeader(byte[] header, long fileLength, JournalReadResult result)
        {
            if (header == null || header.Length < MinimumHeaderBytes)
            {
                result.RejectionReason = "header truncated";
                return false;
            }
            if (!string.Equals(Encoding.ASCII.GetString(header, 0, 8), "LPKSHHRH", StringComparison.Ordinal))
            {
                result.RejectionReason = "invalid signature";
                return false;
            }
            ulong headerSize = ReadUInt64Le(header, 88);
            if (headerSize < MinimumHeaderBytes || headerSize > MaximumHeaderBytes)
            {
                result.RejectionReason = "header_size out of range";
                return false;
            }
            uint incompatible = ReadUInt32Le(header, 12);
            if ((incompatible & ~HeaderIncompatibleMask) != 0)
            {
                result.RejectionReason = "unknown incompatible journal flags";
                return false;
            }
            ulong arenaSize = ReadUInt64Le(header, 96);
            ulong used;
            if (TryAddU64(headerSize, arenaSize, out used) && used > (ulong)fileLength)
                result.Truncated = true;
            return true;
        }

        private static bool EntryHasResolvableItem(UacJournalBufferedRead reader, long offset, long regionEnd,
            bool compact, ObjectHeader hdr)
        {
            int itemStep = compact ? 4 : 16;
            long itemsStart = offset + 64;
            long itemsEnd = offset + (long)hdr.Size;
            if (itemsStart >= itemsEnd)
                return false;
            long itemOffset = itemsStart;
            if (compact)
            {
                uint u;
                if (!reader.ReadItemUInt32(itemOffset, out u))
                    return false;
                return u != 0;
            }
            ulong ptr;
            if (!reader.ReadItemUInt64(itemOffset, out ptr))
                return false;
            return ptr != 0;
        }

        private static bool TryParseEntry(ParseContext ctx, long offset, int stableEntryIndex, out JournalParsedEntry entry)
        {
            entry = null;
            if (ctx.Budget != null && !ctx.Budget.CanContinue(ctx.SourcePath))
            {
                ctx.FileResult.Truncated = true;
                return false;
            }
            ObjectHeader hdr;
            if (!TryReadObjectHeader(ctx.Reader, offset, ctx.RegionEnd, out hdr) || hdr.Type != ObjectEntry || hdr.Size < 64)
                return false;

            entry = new JournalParsedEntry();
            entry.EntryIndex = stableEntryIndex;
            entry.EntryOffset = offset;
            ulong seq, rt;
            if (!ctx.Reader.ReadDataUInt64(offset + 16, out seq) || !ctx.Reader.ReadDataUInt64(offset + 24, out rt))
                return false;
            entry.Seqnum = seq;
            entry.RealtimeUsec = rt;
            entry.BootId = ReadBootId(ctx.Reader, offset + 40);
            ApplyTime(entry);

            int itemStep = ctx.Compact ? 4 : 16;
            long itemsStart = offset + 64;
            long itemsEnd = offset + (long)hdr.Size;
            int maxItems = (int)Math.Min(MaxItemsPerEntry, (itemsEnd - itemsStart) / itemStep);
            for (int i = 0; i < maxItems; i++)
            {
                if (ctx.Budget != null && !ctx.Budget.CanContinue(ctx.SourcePath))
                {
                    ctx.FileResult.Truncated = true;
                    break;
                }
                long itemOffset = itemsStart + i * itemStep;
                if (itemOffset + itemStep > itemsEnd)
                    break;
                long dataOffset;
                if (ctx.Compact)
                {
                    uint u;
                    if (!ctx.Reader.ReadItemUInt32(itemOffset, out u)) break;
                    dataOffset = (long)u;
                }
                else
                {
                    ulong u;
                    if (!ctx.Reader.ReadItemUInt64(itemOffset, out u)) break;
                    dataOffset = (long)u;
                }
                if (dataOffset == 0)
                    continue;
                string fieldName;
                if (!TryResolveDataField(ctx, dataOffset, entry, out fieldName))
                    ctx.FileResult.InvalidItems++;
            }
            return true;
        }

        private static bool TryResolveDataField(ParseContext ctx, long dataOffset, JournalParsedEntry entry, out string fieldName)
        {
            fieldName = "";
            if (!ctx.ConsumeItemResolution())
                return false;

            if (!IsValidObjectOffset(dataOffset, ctx.RegionStart, ctx.RegionEnd))
                return false;

            JournalDataFieldCache.CachedData cached;
            if (ctx.DataCache.TryGet(dataOffset, out cached))
                return ApplyCachedData(cached, entry, ctx, out fieldName);

            bool ok = TryResolveDataFieldUncached(ctx, dataOffset, entry, out fieldName, out cached);
            ctx.DataCache.Store(dataOffset, cached);
            return ok;
        }

        private static bool ApplyCachedData(JournalDataFieldCache.CachedData cached, JournalParsedEntry entry, ParseContext ctx, out string fieldName)
        {
            var fileResult = ctx.FileResult;
            fieldName = cached.FieldName ?? "";
            if (!cached.Known || cached.Invalid)
                return false;
            if (cached.Compressed)
            {
                fileResult.CompressedFieldCount++;
                entry.CompressedFields++;
                return false;
            }
            if (cached.Binary)
            {
                fileResult.BinaryFieldCount++;
                entry.BinaryFields++;
                return false;
            }
            if (cached.HasValue && !string.IsNullOrEmpty(fieldName) && !entry.Fields.ContainsKey(fieldName))
                entry.Fields[fieldName] = cached.Value;
            if (cached.Clipped)
            {
                fileResult.ClippedFieldCount++;
                entry.ClippedFields++;
                if (!string.IsNullOrEmpty(fieldName))
                    entry.ClippedFieldNames.Add(fieldName);
            }
            if (cached.InvalidUtf8 && !string.IsNullOrEmpty(fieldName))
                MarkInvalidUtf8(entry, fieldName);
            return !string.IsNullOrEmpty(fieldName);
        }

        private static bool TryResolveDataFieldUncached(ParseContext ctx, long dataOffset, JournalParsedEntry entry,
            out string fieldName, out JournalDataFieldCache.CachedData cacheOut)
        {
            cacheOut = new JournalDataFieldCache.CachedData();
            fieldName = "";
            long regionStart = ctx.RegionStart;
            long regionEnd = ctx.RegionEnd;
            var reader = ctx.Reader;
            var fileResult = ctx.FileResult;

            if (!IsValidObjectOffset(dataOffset, regionStart, regionEnd))
                return false;
            ObjectHeader hdr;
            if (!TryReadObjectHeader(reader, dataOffset, regionEnd, out hdr) || hdr.Type != ObjectData)
            {
                cacheOut.Known = true;
                cacheOut.Invalid = true;
                return false;
            }
            long minSize = ctx.Compact ? 72 : 64;
            if (hdr.Size < (ulong)minSize)
            {
                cacheOut.Known = true;
                cacheOut.Invalid = true;
                return false;
            }

            if ((hdr.Flags & (ObjCompressedXz | ObjCompressedLz4 | ObjCompressedZstd)) != 0)
            {
                fileResult.CompressedFieldCount++;
                entry.CompressedFields++;
                cacheOut.Known = true;
                cacheOut.Compressed = true;
                return false;
            }

            long payloadStart = dataOffset + (ctx.Compact ? 72 : 64);
            long payloadEnd = dataOffset + (long)hdr.Size;
            int payloadAvail = (int)Math.Min(int.MaxValue, Math.Max(0, payloadEnd - payloadStart));
            if (payloadAvail <= 0)
            {
                cacheOut.Known = true;
                cacheOut.Invalid = true;
                return false;
            }

            int nameProbe = Math.Min(MaxNameProbeBytes, payloadAvail);
            byte[] nameBuf = new byte[nameProbe];
            if (!reader.ReadDataBytes(payloadStart, nameProbe, nameBuf, 0))
            {
                cacheOut.Known = true;
                cacheOut.Invalid = true;
                return false;
            }
            int eq = IndexOfByte(nameBuf, (byte)'=');
            if (eq <= 0)
            {
                cacheOut.Known = true;
                cacheOut.Invalid = true;
                return false;
            }

            string name = Encoding.ASCII.GetString(nameBuf, 0, eq);
            if (!IsValidFieldName(name))
            {
                cacheOut.Known = true;
                cacheOut.Invalid = true;
                return false;
            }

            cacheOut.FieldName = name;
            cacheOut.Known = true;
            fieldName = name;

            if (!IsKeptFieldName(name))
                return true;

            int valueStartInPayload = eq + 1;
            int valueAvailInPayload = payloadAvail - valueStartInPayload;
            if (valueAvailInPayload <= 0)
            {
                cacheOut.Binary = true;
                fileResult.BinaryFieldCount++;
                entry.BinaryFields++;
                return false;
            }

            int valueRead = Math.Min(MaxValueReadBytes, valueAvailInPayload);
            byte[] valueBytes = new byte[valueRead];
            if (!reader.ReadDataBytes(payloadStart + valueStartInPayload, valueRead, valueBytes, 0))
            {
                cacheOut.Invalid = true;
                return false;
            }

            bool clippedAtSource = valueRead < valueAvailInPayload;
            int valueLen = valueRead;
            if (clippedAtSource)
                valueLen = TrimIncompleteUtf8Tail(valueBytes, valueLen);
            if (valueLen <= 0)
            {
                cacheOut.Binary = true;
                fileResult.BinaryFieldCount++;
                entry.BinaryFields++;
                return false;
            }
            // Strict decoding first. Linux names are raw bytes, so a kept field (for example a sudo
            // MESSAGE whose PWD holds a non-UTF-8 byte) is not discarded: it is decoded leniently with
            // U+FFFD and flagged invalid_utf8, and auth rows built from it are downgraded to unverified.
            string decoded;
            bool invalidUtf8 = false;
            try { decoded = new UTF8Encoding(false, true).GetString(valueBytes, 0, valueLen); }
            catch (DecoderFallbackException)
            {
                decoded = new UTF8Encoding(false, false).GetString(valueBytes, 0, valueLen);
                invalidUtf8 = true;
            }
            cacheOut.InvalidUtf8 = invalidUtf8;
            bool embeddedControl = Utf8ValueHasEmbeddedControl(valueBytes, valueLen);

            int maxValueChars = MaxValueChars;
#if INCLUDE_TESTS
            if (TestMaxValueCharsOverride.HasValue)
                maxValueChars = TestMaxValueCharsOverride.Value;
#endif
            string value = UntrustedText.SanitizeUtf8String(decoded);
            if (!clippedAtSource)
                value = UntrustedText.Clip(value, maxValueChars);
            bool clipped = clippedAtSource || (!clippedAtSource && value.Length >= maxValueChars);
            cacheOut.Clipped = clipped;
            cacheOut.HasValue = true;
            cacheOut.Value = value;

            if (invalidUtf8)
                MarkInvalidUtf8(entry, name);
            if (!entry.Fields.ContainsKey(name))
            {
                entry.Fields[name] = value;
                if (clipped)
                {
                    fileResult.ClippedFieldCount++;
                    entry.ClippedFields++;
                    entry.ClippedFieldNames.Add(name);
                }
            }
            else if (clipped)
            {
                fileResult.ClippedFieldCount++;
                entry.ClippedFields++;
                entry.ClippedFieldNames.Add(name);
            }
            return true;
        }

        private static void MarkInvalidUtf8(JournalParsedEntry entry, string fieldName)
        {
            if (entry.InvalidUtf8FieldNames.Add(fieldName))
                entry.InvalidUtf8Fields++;
        }

        private static int TrimIncompleteUtf8Tail(byte[] bytes, int length)
        {
            if (length <= 0)
                return 0;
            int scanStart = Math.Max(0, length - 4);
            int leadIndex = -1;
            for (int i = length - 1; i >= scanStart; i--)
            {
                byte b = bytes[i];
                if ((b & 0xC0) != 0x80)
                {
                    leadIndex = i;
                    break;
                }
            }
            if (leadIndex < 0)
                return length;
            byte lead = bytes[leadIndex];
            int expected = Utf8SequenceLength(lead);
            if (expected <= 1)
                return length;
            int available = length - leadIndex;
            if (available < expected)
                return leadIndex;
            return length;
        }

        private static int Utf8SequenceLength(byte lead)
        {
            if ((lead & 0x80) == 0)
                return 1;
            if ((lead & 0xE0) == 0xC0)
                return 2;
            if ((lead & 0xF0) == 0xE0)
                return 3;
            if ((lead & 0xF8) == 0xF0)
                return 4;
            return 1;
        }

        private static bool IsKeptFieldName(string name)
        {
            foreach (string kept in KeptFieldNames)
            {
                if (string.Equals(kept, name, StringComparison.Ordinal))
                    return true;
            }
            return false;
        }

        private static void ApplyTime(JournalParsedEntry entry)
        {
            if (entry.RealtimeUsec == 0)
            {
                entry.TimeParseStatus = "timestamp-missing";
                return;
            }
            try
            {
                DateTime utc = EpochUtc.AddTicks(checked((long)entry.RealtimeUsec * 10L));
                entry.TimeUtc = utc.ToString("o", CultureInfo.InvariantCulture);
                DateTime max = DateTime.UtcNow.AddDays(2);
                if (utc < MinPlausibleUtc || utc > max)
                    entry.TimeParseStatus = "epoch-utc-implausible";
                else
                    entry.TimeParseStatus = "epoch-utc";
            }
            catch
            {
                entry.TimeParseStatus = "timestamp-missing";
            }
        }

        private static bool IsValidFieldName(string name)
        {
            if (string.IsNullOrEmpty(name) || name.Length > 64)
                return false;
            for (int i = 0; i < name.Length; i++)
            {
                char ch = name[i];
                if (ch >= 'A' && ch <= 'Z') continue;
                if (ch >= '0' && ch <= '9') continue;
                if (ch == '_') continue;
                return false;
            }
            return true;
        }

        private static bool IsValidObjectOffset(long offset, long regionStart, long regionEnd)
        {
            return offset >= regionStart && offset + 16 <= regionEnd && (offset & 7L) == 0;
        }

        private struct ObjectHeader
        {
            public byte Type;
            public byte Flags;
            public ulong Size;
        }

        private static bool TryReadObjectHeader(UacJournalBufferedRead reader, long offset, long regionEnd, out ObjectHeader hdr)
        {
            hdr = default(ObjectHeader);
            if (offset + 16 > regionEnd)
                return false;
            byte[] bytes = new byte[16];
            if (!reader.ReadDataBytes(offset, 16, bytes, 0))
                return false;
            hdr.Type = bytes[0];
            hdr.Flags = bytes[1];
            hdr.Size = ReadUInt64Le(bytes, 8);
            if (hdr.Size > (ulong)(regionEnd - offset))
                return false;
            return true;
        }

        private static string ReadBootId(UacJournalBufferedRead reader, long offset)
        {
            byte[] bytes = new byte[16];
            if (!reader.ReadDataBytes(offset, 16, bytes, 0))
                return "";
            var sb = new StringBuilder(32);
            for (int i = 0; i < 16; i++)
                sb.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
        }

        private static byte[] ReadExact(UacJournalBufferedRead reader, long offset, int count)
        {
            byte[] buffer = new byte[count];
            if (!reader.ReadDataBytes(offset, count, buffer, 0))
                throw new EndOfStreamException("unexpected end of journal file");
            return buffer;
        }

        private static uint ReadUInt32Le(byte[] bytes, int offset)
        {
            return (uint)(bytes[offset] |
                (bytes[offset + 1] << 8) |
                (bytes[offset + 2] << 16) |
                (bytes[offset + 3] << 24));
        }

        private static ulong ReadUInt64Le(byte[] bytes, int offset)
        {
            ulong value = 0;
            for (int i = 7; i >= 0; i--)
                value = (value << 8) | bytes[offset + i];
            return value;
        }

        private static bool TryAddU64(ulong left, ulong right, out ulong value)
        {
            value = left + right;
            return value >= left;
        }

        private static int IndexOfByte(byte[] buffer, byte value)
        {
            for (int i = 0; i < buffer.Length; i++)
                if (buffer[i] == value) return i;
            return -1;
        }

        private static bool Utf8ValueHasEmbeddedControl(byte[] valueBytes, int valueLen)
        {
            for (int bi = 0; bi < valueLen; bi++)
            {
                byte b = valueBytes[bi];
                if (b == 0)
                    return true;
                if (b < 0x20 && b != (byte)'\n' && b != (byte)'\r')
                    return true;
                if (b == 0x7F)
                    return true;
            }
            return false;
        }
    }
}
