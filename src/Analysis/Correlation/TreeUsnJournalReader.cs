using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security;
using System.Text;
using Microsoft.Win32.SafeHandles;
using IR_Collect.Collectors;

namespace IR_Collect.Analysis.Correlation
{
    internal struct TreeUsnRecord
    {
        internal long FileOffset;
        internal ulong Frn;
        internal ulong ParentFrn;
        internal long Usn;
        internal long FileTime;
        internal uint Reason;
        internal uint FileAttributes;
        internal string FileName;
        internal bool IsCleanPathName;
    }

    internal sealed class TreeUsnReadResult
    {
        internal readonly List<TreeUsnRecord> Records = new List<TreeUsnRecord>();
        internal int OlderRecords;
        internal int KeptOlderKeys;
        internal int DroppedOlderKeys;
        internal long SkippedPrefixBytes;
        internal long ResyncCount;
        internal bool OpenFailed;
        internal string OpenFailureReason;
        internal bool ReadError;
    }

    /// <summary>
    /// Bounded, read-only scanner for raw NTFS USN change journals (<c>$J</c>).
    /// Reads at most the last 1 GiB starting at a 4,096-byte page boundary, skips zero pages quickly,
    /// parses V2/V3 records, skips V4 and other versions by length, resyncs on corrupt headers by 8 bytes,
    /// and retains the newest 50,000 valid records plus up to 150,000 older key records in journal order (oldest to newest).
    /// </summary>
    internal static class TreeUsnJournalReader
    {
        internal const int PageSize = 4096;
        internal const long DefaultMaxReadBytes = 1024L * 1024L * 1024L;
        internal const int MaxKeptRecords = 50000;
        internal const int MaxOlderKeyRecords = 150000;
        private const int ChunkPages = 16;
        private const int ChunkBytes = PageSize * ChunkPages;
        private const int MinV2Length = 60;
        private const int MinV3Length = 76;
        private const int MinV4Length = 64;
        private const int MaxNameBytes = 510; // 255 UTF-16 code units

#if INCLUDE_TESTS
        internal static long? MaxReadBytesForTest;
        internal static int? MaxKeptRecordsForTest;
        internal static int? MaxOlderKeyRecordsForTest;
        internal static Action<string, long> OnBeforeReadChunkForTest;
        internal static Action<int> OnScanBytesForTest;
#endif

        private static readonly KeyValuePair<uint, string>[] ReasonFlags =
        {
            new KeyValuePair<uint, string>(0x00000001u, "DATA_OVERWRITE"),
            new KeyValuePair<uint, string>(0x00000002u, "DATA_EXTEND"),
            new KeyValuePair<uint, string>(0x00000004u, "DATA_TRUNCATION"),
            new KeyValuePair<uint, string>(0x00000010u, "NAMED_DATA_OVERWRITE"),
            new KeyValuePair<uint, string>(0x00000020u, "NAMED_DATA_EXTEND"),
            new KeyValuePair<uint, string>(0x00000040u, "NAMED_DATA_TRUNCATION"),
            new KeyValuePair<uint, string>(0x00000100u, "FILE_CREATE"),
            new KeyValuePair<uint, string>(0x00000200u, "FILE_DELETE"),
            new KeyValuePair<uint, string>(0x00000400u, "EA_CHANGE"),
            new KeyValuePair<uint, string>(0x00000800u, "SECURITY_CHANGE"),
            new KeyValuePair<uint, string>(0x00001000u, "RENAME_OLD_NAME"),
            new KeyValuePair<uint, string>(0x00002000u, "RENAME_NEW_NAME"),
            new KeyValuePair<uint, string>(0x00004000u, "INDEXABLE_CHANGE"),
            new KeyValuePair<uint, string>(0x00008000u, "BASIC_INFO_CHANGE"),
            new KeyValuePair<uint, string>(0x00010000u, "HARD_LINK_CHANGE"),
            new KeyValuePair<uint, string>(0x00020000u, "COMPRESSION_CHANGE"),
            new KeyValuePair<uint, string>(0x00040000u, "ENCRYPTION_CHANGE"),
            new KeyValuePair<uint, string>(0x00080000u, "OBJECT_ID_CHANGE"),
            new KeyValuePair<uint, string>(0x00100000u, "REPARSE_POINT_CHANGE"),
            new KeyValuePair<uint, string>(0x00200000u, "STREAM_CHANGE"),
            new KeyValuePair<uint, string>(0x00400000u, "TRANSACTED_CHANGE"),
            new KeyValuePair<uint, string>(0x00800000u, "INTEGRITY_CHANGE"),
            new KeyValuePair<uint, string>(0x01000000u, "DESIRED_STORAGE_CLASS_CHANGE"),
            new KeyValuePair<uint, string>(0x80000000u, "CLOSE")
        };

        private static readonly KeyValuePair<uint, string>[] AttributeFlags =
        {
            new KeyValuePair<uint, string>(0x00000001u, "READONLY"),
            new KeyValuePair<uint, string>(0x00000002u, "HIDDEN"),
            new KeyValuePair<uint, string>(0x00000004u, "SYSTEM"),
            new KeyValuePair<uint, string>(0x00000010u, "DIRECTORY"),
            new KeyValuePair<uint, string>(0x00000020u, "ARCHIVE"),
            new KeyValuePair<uint, string>(0x00000040u, "DEVICE"),
            new KeyValuePair<uint, string>(0x00000080u, "NORMAL"),
            new KeyValuePair<uint, string>(0x00000100u, "TEMPORARY"),
            new KeyValuePair<uint, string>(0x00000200u, "SPARSE_FILE"),
            new KeyValuePair<uint, string>(0x00000400u, "REPARSE_POINT"),
            new KeyValuePair<uint, string>(0x00000800u, "COMPRESSED"),
            new KeyValuePair<uint, string>(0x00001000u, "OFFLINE"),
            new KeyValuePair<uint, string>(0x00002000u, "NOT_CONTENT_INDEXED"),
            new KeyValuePair<uint, string>(0x00004000u, "ENCRYPTED"),
            new KeyValuePair<uint, string>(0x00008000u, "INTEGRITY_STREAM"),
            new KeyValuePair<uint, string>(0x00020000u, "NO_SCRUB_DATA"),
            new KeyValuePair<uint, string>(0x00040000u, "EA"),
            new KeyValuePair<uint, string>(0x00080000u, "PINNED"),
            new KeyValuePair<uint, string>(0x00100000u, "UNPINNED"),
            new KeyValuePair<uint, string>(0x00400000u, "RECALL_ON_DATA_ACCESS")
        };

        internal static FileStream OpenRegularReadOnlyStream(string path, int bufferSize, out string error)
        {
            error = null;
            if (string.IsNullOrWhiteSpace(path))
            {
                error = "missing path";
                return null;
            }

            string fullPath;
            try { fullPath = Path.GetFullPath(path); }
            catch (Exception)
            {
                error = "invalid path";
                return null;
            }

            string pathStatus = SystemCollector.ModulePathReadStatus(fullPath);
            if (pathStatus != null)
            {
                error = pathStatus;
                return null;
            }

            try
            {
                FileAttributes attrs = File.GetAttributes(fullPath);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    error = "reparse point";
                    return null;
                }
                if ((attrs & FileAttributes.Directory) != 0)
                {
                    error = "directory";
                    return null;
                }
            }
            catch (FileNotFoundException)
            {
                error = "missing";
                return null;
            }
            catch (DirectoryNotFoundException)
            {
                error = "missing";
                return null;
            }
            catch (Exception)
            {
                error = "unreadable";
                return null;
            }

            SafeFileHandle handle = null;
            try
            {
                string openStatus;
                handle = SystemCollector.OpenModuleFile(fullPath, out openStatus, true);
                if (handle == null)
                {
                    error = string.IsNullOrEmpty(openStatus) ? "unreadable" : openStatus;
                    return null;
                }
                FileStream stream = new FileStream(handle, FileAccess.Read, bufferSize);
                handle = null;
                return stream;
            }
            catch (IOException)
            {
                error = "unreadable";
                return null;
            }
            catch (UnauthorizedAccessException)
            {
                error = "access denied";
                return null;
            }
            catch (SecurityException)
            {
                error = "access denied";
                return null;
            }
            catch (Exception)
            {
                error = "unreadable";
                return null;
            }
            finally
            {
                if (handle != null)
                {
                    try { handle.Dispose(); } catch { }
                }
            }
        }

        internal static TreeUsnReadResult ReadFile(string path)
        {
            var result = new TreeUsnReadResult();
            string openError;
            FileStream stream = OpenRegularReadOnlyStream(path, ChunkBytes, out openError);
            if (stream == null)
            {
                result.OpenFailed = true;
                result.OpenFailureReason = openError ?? "unreadable";
                return result;
            }

            long maxReadBytes = DefaultMaxReadBytes;
            int maxKept = MaxKeptRecords;
            int maxKeys = MaxOlderKeyRecords;
#if INCLUDE_TESTS
            if (MaxReadBytesForTest.HasValue && MaxReadBytesForTest.Value >= PageSize)
                maxReadBytes = MaxReadBytesForTest.Value;
            if (MaxKeptRecordsForTest.HasValue && MaxKeptRecordsForTest.Value > 0)
                maxKept = MaxKeptRecordsForTest.Value;
            if (MaxOlderKeyRecordsForTest.GetValueOrDefault() > 0)
                maxKeys = MaxOlderKeyRecordsForTest.Value;
#endif

            using (stream)
            {
                long fileLength;
                try { fileLength = stream.Length; }
                catch (IOException)
                {
                    result.ReadError = true;
                    return result;
                }

                if (fileLength <= 0L)
                    return result;

                long startOffset = 0L;
                if (fileLength > maxReadBytes)
                {
                    long rawStart = fileLength - maxReadBytes;
                    long rem = rawStart & ((long)PageSize - 1L);
                    startOffset = rem == 0L ? rawStart : (rawStart + ((long)PageSize - rem));
                    if (startOffset > fileLength) startOffset = fileLength;
                    result.SkippedPrefixBytes = startOffset;
                }

                if (startOffset >= fileLength)
                    return result;

                try
                {
                    if (startOffset > 0L)
                        stream.Seek(startOffset, SeekOrigin.Begin);
                }
                catch (IOException)
                {
                    result.ReadError = true;
                    return result;
                }

                var window = new RecordWindow(maxKept, maxKeys);
                byte[] chunk = new byte[ChunkBytes];
                long currentFileOffset = startOffset;
                long bytesRemaining = fileLength - startOffset;

                while (bytesRemaining > 0L)
                {
                    int want = (int)Math.Min((long)chunk.Length, bytesRemaining);
                    int got = 0;
                    try
                    {
#if INCLUDE_TESTS
                        if (OnBeforeReadChunkForTest != null)
                            OnBeforeReadChunkForTest(path, currentFileOffset);
#endif
                        while (got < want)
                        {
                            int n = stream.Read(chunk, got, want - got);
                            if (n <= 0) break;
                            got += n;
                        }
                    }
                    catch (IOException)
                    {
                        result.ReadError = true;
                        break;
                    }

                    if (got <= 0)
                        break;

                    int pageOffset = 0;
                    while (pageOffset < got)
                    {
                        int pageLen = Math.Min(PageSize, got - pageOffset);
                        ScanPage(
                            chunk, pageOffset, pageLen, currentFileOffset + pageOffset,
                            window, ref result.ResyncCount);
                        pageOffset += PageSize;
                    }

                    currentFileOffset += got;
                    bytesRemaining -= got;
                    if (got < want)
                        break;
                }

                window.CopyTo(result);
            }

            return result;
        }

        private static void ScanPage(
            byte[] buffer,
            int pageStart,
            int pageLen,
            long pageFileOffset,
            RecordWindow window,
            ref long resyncCount)
        {
            int pageEnd = pageStart + pageLen;
            int pos = 0;
            while (pos < pageLen)
            {
                int remaining = pageLen - pos;
                if (remaining < 8)
                    break;

                int abs = pageStart + pos;
                uint recordLength = ReadUInt32LE(buffer, abs);
#if INCLUDE_TESTS
                if (OnScanBytesForTest != null)
                    OnScanBytesForTest(4);
#endif
                if (recordLength == 0u)
                {
                    int firstNonZeroAbs = FindFirstNonZero(buffer, abs + 4, pageEnd);
                    if (firstNonZeroAbs < 0)
                        break;

                    int firstNonZeroInPage = firstNonZeroAbs - pageStart;
                    int nextPos = firstNonZeroInPage & ~7;
                    if (nextPos + 8 <= pageLen && firstNonZeroInPage >= nextPos + 4)
                    {
                        resyncCount += ((nextPos - pos) >> 3) + 1;
                        pos = nextPos + 8;
                    }
                    else
                    {
                        resyncCount += (nextPos - pos) >> 3;
                        pos = nextPos;
                    }
                    continue;
                }

                if ((recordLength & 7u) != 0u || recordLength > (uint)remaining)
                {
                    resyncCount++;
                    pos += 8;
                    continue;
                }

                ushort major = ReadUInt16LE(buffer, abs + 4);
                int recLen = (int)recordLength;
                if (major == 2)
                {
                    TreeUsnRecord rec;
                    if (TryParseV2(buffer, abs, recLen, pageFileOffset + pos, out rec))
                    {
                        window.Push(rec);
                        pos += recLen;
                        continue;
                    }
                    resyncCount++;
                    pos += 8;
                    continue;
                }

                if (major == 3)
                {
                    TreeUsnRecord rec;
                    if (TryParseV3(buffer, abs, recLen, pageFileOffset + pos, out rec))
                    {
                        window.Push(rec);
                        pos += recLen;
                        continue;
                    }
                    resyncCount++;
                    pos += 8;
                    continue;
                }

                if (major == 4)
                {
                    if (recLen >= MinV4Length)
                    {
                        pos += recLen;
                        continue;
                    }
                    resyncCount++;
                    pos += 8;
                    continue;
                }

                if (major == 0)
                {
                    resyncCount++;
                    pos += 8;
                    continue;
                }

                // Other future/non-V2/V3 versions with valid aligned in-page length: skip by length.
                pos += recLen;
            }
        }

        private static bool TryParseV2(
            byte[] buffer, int offset, int recordLength, long fileOffset, out TreeUsnRecord rec)
        {
            rec = default(TreeUsnRecord);
            if (recordLength < MinV2Length)
                return false;

            ushort nameLength = ReadUInt16LE(buffer, offset + 0x38);
            ushort nameOffset = ReadUInt16LE(buffer, offset + 0x3A);
            if (!ValidateNameBounds(nameOffset, nameLength, MinV2Length, recordLength))
                return false;

            bool hasUnsafe;
            string name = DecodeUtf16Name(buffer, offset + nameOffset, nameLength, out hasUnsafe);
            rec.FileOffset = fileOffset;
            rec.Frn = ReadUInt64LE(buffer, offset + 0x08);
            rec.ParentFrn = ReadUInt64LE(buffer, offset + 0x10);
            rec.Usn = ReadInt64LE(buffer, offset + 0x18);
            rec.FileTime = ReadInt64LE(buffer, offset + 0x20);
            rec.Reason = ReadUInt32LE(buffer, offset + 0x28);
            rec.FileAttributes = ReadUInt32LE(buffer, offset + 0x34);
            rec.FileName = name;
            rec.IsCleanPathName = IsCleanPathSegment(name, hasUnsafe);
            return true;
        }

        private static bool TryParseV3(
            byte[] buffer, int offset, int recordLength, long fileOffset, out TreeUsnRecord rec)
        {
            rec = default(TreeUsnRecord);
            if (recordLength < MinV3Length)
                return false;

            ushort nameLength = ReadUInt16LE(buffer, offset + 0x48);
            ushort nameOffset = ReadUInt16LE(buffer, offset + 0x4A);
            if (!ValidateNameBounds(nameOffset, nameLength, MinV3Length, recordLength))
                return false;

            bool hasUnsafe;
            string name = DecodeUtf16Name(buffer, offset + nameOffset, nameLength, out hasUnsafe);
            rec.FileOffset = fileOffset;
            // V3 uses 16-byte FILE_ID_128; NTFS stores the 64-bit FRN in the low 8 bytes.
            rec.Frn = ReadUInt64LE(buffer, offset + 0x08);
            rec.ParentFrn = ReadUInt64LE(buffer, offset + 0x18);
            rec.Usn = ReadInt64LE(buffer, offset + 0x28);
            rec.FileTime = ReadInt64LE(buffer, offset + 0x30);
            rec.Reason = ReadUInt32LE(buffer, offset + 0x38);
            rec.FileAttributes = ReadUInt32LE(buffer, offset + 0x44);
            rec.FileName = name;
            rec.IsCleanPathName = IsCleanPathSegment(name, hasUnsafe);
            return true;
        }

        private static bool ValidateNameBounds(int nameOffset, int nameLength, int minHeaderSize, int recordLength)
        {
            return nameOffset >= minHeaderSize &&
                nameOffset <= recordLength &&
                nameLength >= 2 &&
                (nameLength & 1) == 0 &&
                nameLength <= MaxNameBytes &&
                nameLength <= recordLength - nameOffset;
        }

        private sealed class RecordWindow
        {
            private readonly Queue<TreeUsnRecord> _recent;
            private Queue<TreeUsnRecord> _keys;
            private readonly int _recentLimit;
            private readonly int _keyLimit;
            private int _older;
            private int _droppedKeys;

            internal RecordWindow(int recentLimit, int keyLimit)
            {
                _recentLimit = recentLimit;
                _keyLimit = keyLimit;
                _recent = new Queue<TreeUsnRecord>(recentLimit);
            }

            internal void Push(TreeUsnRecord record)
            {
                // Only evictions can enter the older queue, so the windows never overlap.
                if (_recent.Count == _recentLimit)
                {
                    TreeUsnRecord older = _recent.Dequeue();
                    _older++;
                    const uint operations = 0x100u | 0x200u | 0x2000u;
                    if ((older.Reason & 0x80000000u) != 0 && (older.Reason & operations) != 0)
                    {
                        if (_keys == null) _keys = new Queue<TreeUsnRecord>(_keyLimit);
                        if (_keys.Count == _keyLimit)
                        {
                            _keys.Dequeue();
                            _droppedKeys++;
                        }
                        _keys.Enqueue(older);
                    }
                }
                _recent.Enqueue(record);
            }

            internal void CopyTo(TreeUsnReadResult result)
            {
                result.OlderRecords = _older;
                result.KeptOlderKeys = _keys == null ? 0 : _keys.Count;
                result.DroppedOlderKeys = _droppedKeys;
                result.Records.Capacity = result.KeptOlderKeys + _recent.Count;
                if (_keys != null) result.Records.AddRange(_keys);
                result.Records.AddRange(_recent);
            }
        }

        private static string DecodeUtf16Name(byte[] buffer, int offset, int byteLength, out bool hasUnsafeChar)
        {
            hasUnsafeChar = false;
            int charCount = byteLength >> 1;
            var sb = new StringBuilder(charCount);
            for (int i = 0; i < charCount; i++)
            {
                int pos = offset + (i << 1);
                char ch = (char)(buffer[pos] | (buffer[pos + 1] << 8));
                if (char.IsHighSurrogate(ch))
                {
                    if (i + 1 < charCount)
                    {
                        int nextPos = offset + ((i + 1) << 1);
                        char low = (char)(buffer[nextPos] | (buffer[nextPos + 1] << 8));
                        if (char.IsLowSurrogate(low))
                        {
                            UnicodeCategory pairCat = CharUnicodeInfo.GetUnicodeCategory(new string(new[] { ch, low }), 0);
                            if (IsUnsafeCategory(pairCat))
                            {
                                hasUnsafeChar = true;
                                sb.Append('\uFFFD');
                            }
                            else
                            {
                                sb.Append(ch);
                                sb.Append(low);
                            }
                            i++;
                            continue;
                        }
                    }
                    hasUnsafeChar = true;
                    sb.Append('\uFFFD');
                }
                else if (char.IsLowSurrogate(ch) || IsUnsafeCategory(char.GetUnicodeCategory(ch)))
                {
                    hasUnsafeChar = true;
                    sb.Append('\uFFFD');
                }
                else
                {
                    sb.Append(ch);
                }
            }
            return sb.ToString();
        }

        internal static bool IsCleanPathSegment(string segment, bool hasUnsafeChar)
        {
            if (hasUnsafeChar || string.IsNullOrWhiteSpace(segment))
                return false;
            string trimmed = segment.Trim();
            if (string.Equals(trimmed, ".", StringComparison.Ordinal) ||
                string.Equals(trimmed, "..", StringComparison.Ordinal))
                return false;
            // Characters Windows does not allow in a file name cannot be part of a real path ("x:y" would read as a stream).
            return segment.IndexOfAny(ForbiddenNameChars) < 0;
        }

        private static readonly char[] ForbiddenNameChars = { '\\', '/', ':', '*', '?', '"', '<', '>', '|' };

        private static bool IsUnsafeCategory(UnicodeCategory category)
        {
            return category == UnicodeCategory.Control ||
                category == UnicodeCategory.Format ||
                category == UnicodeCategory.LineSeparator ||
                category == UnicodeCategory.ParagraphSeparator;
        }

        private static int FindFirstNonZero(byte[] buffer, int start, int end)
        {
            int i = start;
            int end8 = end - 7;
            while (i < end8)
            {
                if (buffer[i] != 0 || buffer[i + 1] != 0 || buffer[i + 2] != 0 || buffer[i + 3] != 0 ||
                    buffer[i + 4] != 0 || buffer[i + 5] != 0 || buffer[i + 6] != 0 || buffer[i + 7] != 0)
                    break;
                i += 8;
            }
            while (i < end)
            {
                if (buffer[i] != 0)
                {
#if INCLUDE_TESTS
                    if (OnScanBytesForTest != null)
                        OnScanBytesForTest((i - start) + 1);
#endif
                    return i;
                }
                i++;
            }
#if INCLUDE_TESTS
            if (OnScanBytesForTest != null)
                OnScanBytesForTest(end - start);
#endif
            return -1;
        }

        internal static DateTime DecodeUsnFileTime(long fileTime)
        {
            if (fileTime <= 0L)
                return DateTime.MinValue;
            try
            {
                DateTime dt = DateTime.FromFileTimeUtc(fileTime);
                if (dt.Year < 1980 || dt.Year > 2100)
                    return DateTime.MinValue;
                return dt;
            }
            catch (ArgumentOutOfRangeException)
            {
                return DateTime.MinValue;
            }
        }

        internal static string FormatReasonFlags(uint reason)
        {
            return FormatBitFlags(reason, ReasonFlags);
        }

        internal static string FormatFileAttributes(uint attributes)
        {
            return FormatBitFlags(attributes, AttributeFlags);
        }

        internal static string FormatFileReference(ulong frn)
        {
            return "0x" + frn.ToString("x16", CultureInfo.InvariantCulture);
        }

        private static string FormatBitFlags(uint value, KeyValuePair<uint, string>[] table)
        {
            if (value == 0u)
                return "";
            var parts = new List<string>();
            uint remaining = value;
            for (int i = 0; i < table.Length; i++)
            {
                uint mask = table[i].Key;
                if ((remaining & mask) != 0u)
                {
                    parts.Add(table[i].Value);
                    remaining &= ~mask;
                }
            }
            if (remaining != 0u)
                parts.Add("0x" + remaining.ToString("X8", CultureInfo.InvariantCulture));
            return string.Join(", ", parts.ToArray());
        }

        internal static ushort ReadUInt16LE(byte[] data, int offset)
        {
            return (ushort)(data[offset] | (data[offset + 1] << 8));
        }

        internal static uint ReadUInt32LE(byte[] data, int offset)
        {
            return (uint)data[offset] |
                ((uint)data[offset + 1] << 8) |
                ((uint)data[offset + 2] << 16) |
                ((uint)data[offset + 3] << 24);
        }

        internal static ulong ReadUInt64LE(byte[] data, int offset)
        {
            ulong lo = ReadUInt32LE(data, offset);
            ulong hi = ReadUInt32LE(data, offset + 4);
            return lo | (hi << 32);
        }

        internal static long ReadInt64LE(byte[] data, int offset)
        {
            return unchecked((long)ReadUInt64LE(data, offset));
        }
    }
}
