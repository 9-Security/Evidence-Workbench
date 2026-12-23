using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using IR_Collect.MFT;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Analysis.Correlation
{
    /// <summary>
    /// Random-access directory path resolver over a volume's raw <c>$MFT</c> for tree USN records.
    /// Validates record size (1,024 or 4,096 from record 0), strict update-sequence fixup,
    /// sequence number, in-use/directory flags, base record identity, and depth (&lt;= 256,
    /// including on cache hits) at every parent step up to root record 5, with bounded directory
    /// caching (65,536 entries, 16 Mi chars) and read limits (1,000,000 records, 1 GiB read).
    /// </summary>
    internal sealed class TreeUsnMftPathResolver : IDisposable
    {
        internal const int MaxCachedDirectories = 65536;
        internal const long MaxCachedDirectoryChars = 16L * 1024L * 1024L;
        internal const int MaxMftRecordReads = 1000000;
        internal const long MaxMftBytesRead = 1024L * 1024L * 1024L;
        internal const int MaxDirectoryDepth = 256;
        internal const int MaxResolvedPathChars = 8192;
        private const int MinRecordSize = 1024;
        private const int LargeRecordSize = 4096;
        private const ulong RootRecordNumber = 5UL;
        private const ulong RecordNumberMask = 0x0000FFFFFFFFFFFFUL;

#if INCLUDE_TESTS
        internal static int? MaxMftRecordReadsForTest;
        internal static long? MaxMftBytesReadForTest;
        internal static int? MaxCachedDirectoriesForTest;
        internal static long? MaxCachedDirectoryCharsForTest;
        internal static Action<string, ulong> OnBeforeReadRecordForTest;
#endif

        private struct CachedDirectory
        {
            internal bool Resolved;
            internal string RelativePath;
            internal int Depth;
        }

        private FileStream _stream;
        private readonly string _mftPath;
        private readonly string _driveLetter;
        private readonly int _recordSize;
        private readonly long _totalRecords;
        private readonly int _maxReads;
        private readonly long _maxBytesRead;
        private readonly int _maxCacheEntries;
        private readonly long _maxCacheChars;
        private readonly byte[] _recordBuffer;
        private readonly byte[] _extBuffer;
        private readonly Dictionary<ulong, CachedDirectory> _dirCache = new Dictionary<ulong, CachedDirectory>();
        private int _recordReads;
        private long _bytesRead;
        private long _cachedDirChars;
        private bool _recordReadBudgetHit;
        private bool _byteReadBudgetHit;
        private bool _budgetHit;
        private bool _readErrorHit;
        private bool _disposed;

        private TreeUsnMftPathResolver(
            FileStream stream,
            string mftPath,
            string driveLetter,
            int recordSize,
            long totalRecords,
            long initialBytesRead,
            int maxReads,
            long maxBytesRead,
            int maxCacheEntries,
            long maxCacheChars)
        {
            _stream = stream;
            _mftPath = mftPath ?? "";
            _driveLetter = NormalizeDriveLetter(driveLetter);
            _recordSize = recordSize;
            _totalRecords = totalRecords;
            _bytesRead = initialBytesRead;
            _maxReads = maxReads;
            _maxBytesRead = maxBytesRead;
            _maxCacheEntries = maxCacheEntries;
            _maxCacheChars = maxCacheChars;
            _recordBuffer = new byte[recordSize];
            _extBuffer = new byte[recordSize];
        }

        internal bool HasDriveLetter { get { return !string.IsNullOrEmpty(_driveLetter); } }
        internal string DriveLetter { get { return _driveLetter; } }
        internal bool ReadBudgetHit { get { return _budgetHit; } }
        internal bool RecordReadBudgetHit { get { return _recordReadBudgetHit; } }
        internal bool ByteReadBudgetHit { get { return _byteReadBudgetHit; } }
        internal bool ReadErrorHit { get { return _readErrorHit; } }
        internal int RecordReads { get { return _recordReads; } }
        internal long BytesRead { get { return _bytesRead; } }
        internal int CachedDirectoryCount { get { return _dirCache.Count; } }
        internal long CachedDirectoryChars { get { return _cachedDirChars; } }
        internal int RecordSize { get { return _recordSize; } }

        internal static TreeUsnMftPathResolver TryOpen(string mftPath, string driveLetter, out string openError)
        {
            openError = null;
            // No read-ahead: each lookup reads one record, so the byte budget counts what is read from the file.
            FileStream stream = TreeUsnJournalReader.OpenRegularReadOnlyStream(mftPath, 1, out openError);
            if (stream == null)
                return null;

            try
            {
                long fileLength = stream.Length;
                int recordSize;
                long headerBytesRead;
                string detectError;
                if (!TryDetectRecordSize(stream, fileLength, out recordSize, out headerBytesRead, out detectError))
                {
                    try { stream.Dispose(); } catch { }
                    openError = detectError;
                    return null;
                }
                long totalRecords = fileLength / (long)recordSize;

                int maxReads = MaxMftRecordReads;
                long maxBytesRead = MaxMftBytesRead;
                int maxCache = MaxCachedDirectories;
                long maxCacheChars = MaxCachedDirectoryChars;
#if INCLUDE_TESTS
                if (MaxMftRecordReadsForTest.HasValue && MaxMftRecordReadsForTest.Value >= 0)
                    maxReads = MaxMftRecordReadsForTest.Value;
                if (MaxMftBytesReadForTest.HasValue && MaxMftBytesReadForTest.Value >= 0L)
                    maxBytesRead = MaxMftBytesReadForTest.Value;
                if (MaxCachedDirectoriesForTest.HasValue && MaxCachedDirectoriesForTest.Value >= 0)
                    maxCache = MaxCachedDirectoriesForTest.Value;
                if (MaxCachedDirectoryCharsForTest.HasValue && MaxCachedDirectoryCharsForTest.Value >= 0L)
                    maxCacheChars = MaxCachedDirectoryCharsForTest.Value;
#endif
                return new TreeUsnMftPathResolver(
                    stream, mftPath, driveLetter, recordSize, totalRecords, headerBytesRead,
                    maxReads, maxBytesRead, maxCache, maxCacheChars);
            }
            catch (IOException)
            {
                try { stream.Dispose(); } catch { }
                openError = "read error";
                return null;
            }
            catch (Exception)
            {
                try { stream.Dispose(); } catch { }
                openError = "unreadable";
                return null;
            }
        }

        internal bool LastLookupBlockedByBudget { get; private set; }

        /// <summary>
        /// Resolves <paramref name="parentFrn"/> to a directory prefix: when the drive letter is known,
        /// returns <c>C:</c> (for root 5) or <c>C:\a\b</c>; when unknown, returns <c>\</c> (for root 5)
        /// or <c>\a\b</c>.
        /// </summary>
        internal bool TryResolveDirectory(ulong parentFrn, out string directoryPath)
        {
            LastLookupBlockedByBudget = false;
            directoryPath = null;
            if (_disposed)
                return false;

            CachedDirectory cached;
            if (_dirCache.TryGetValue(parentFrn, out cached))
            {
                if (!cached.Resolved)
                    return false;
                directoryPath = FormatDirectoryPath(cached.RelativePath);
                return true;
            }
            if (_budgetHit || _readErrorHit)
            {
                LastLookupBlockedByBudget = _budgetHit;
                return false;
            }

            var visitedRecordNumbers = new HashSet<ulong>();
            var chainFrns = new List<ulong>(8);
            var chainNames = new List<string>(8);

            ulong currentFrn = parentFrn;
            string baseRelPath = null;
            int baseDepth = 0;
            bool resolved = false;
            bool failedByDepth = false;

            for (int step = 0; step <= MaxDirectoryDepth; step++)
            {
                if (step > 0 && _dirCache.TryGetValue(currentFrn, out cached))
                {
                    if (cached.Resolved)
                    {
                        if (cached.Depth + step > MaxDirectoryDepth)
                        {
                            failedByDepth = true;
                        }
                        else
                        {
                            baseRelPath = cached.RelativePath;
                            baseDepth = cached.Depth;
                            resolved = true;
                        }
                    }
                    break;
                }

                ulong recNum = currentFrn & RecordNumberMask;
                ushort expectedSeq = (ushort)(currentFrn >> 48);
                if (!visitedRecordNumbers.Add(recNum))
                    break;

                string segmentName;
                ulong nextParentFrn;
                if (!TryReadDirectoryRecord(recNum, expectedSeq, out segmentName, out nextParentFrn))
                {
                    if (_budgetHit || _readErrorHit)
                    {
                        LastLookupBlockedByBudget = _budgetHit;
                        return false;
                    }
                    break;
                }

                if (recNum == RootRecordNumber)
                {
                    baseRelPath = "";
                    baseDepth = 0;
                    CachePut(currentFrn, new CachedDirectory { Resolved = true, RelativePath = "", Depth = 0 });
                    resolved = true;
                    break;
                }

                if (step == MaxDirectoryDepth)
                {
                    failedByDepth = true;
                    break;
                }

                chainFrns.Add(currentFrn);
                chainNames.Add(segmentName);
                currentFrn = nextParentFrn;
            }

            if (resolved)
            {
                int maxRelChars = HasDriveLetter ? (MaxResolvedPathChars - 2) : MaxResolvedPathChars;
                string currentRel = baseRelPath;
                int currentDepth = baseDepth;
                for (int i = chainFrns.Count - 1; i >= 0; i--)
                {
                    currentDepth++;
                    string nextRel = currentRel + "\\" + chainNames[i];
                    if (nextRel.Length > maxRelChars)
                    {
                        for (int j = i; j >= 0; j--)
                            CachePut(chainFrns[j], default(CachedDirectory));
                        return false;
                    }
                    currentRel = nextRel;
                    CachePut(chainFrns[i], new CachedDirectory
                    {
                        Resolved = true,
                        RelativePath = currentRel,
                        Depth = currentDepth
                    });
                }
                directoryPath = FormatDirectoryPath(currentRel);
                return true;
            }

            if (failedByDepth)
            {
                CachePut(parentFrn, default(CachedDirectory));
            }
            else
            {
                for (int i = 0; i < chainFrns.Count; i++)
                    CachePut(chainFrns[i], default(CachedDirectory));
                CachePut(currentFrn, default(CachedDirectory));
            }
            return false;
        }

        private bool TryReadDirectoryRecord(
            ulong recordNumber, ushort expectedSeq, out string dirName, out ulong parentFrn)
        {
            dirName = null;
            parentFrn = 0UL;

            if (recordNumber > uint.MaxValue || (long)recordNumber >= _totalRecords)
                return false;
            if (!TryReadRawRecord(recordNumber, _recordBuffer))
                return false;

            if (!HasFileSignature(_recordBuffer))
                return false;

            if (!MftParser.ApplyUsnFixupStrict(_recordBuffer, _recordSize))
                return false;

            ushort actualSeq = TreeUsnJournalReader.ReadUInt16LE(_recordBuffer, 0x10);
            ushort firstAttrOffset = TreeUsnJournalReader.ReadUInt16LE(_recordBuffer, 0x14);
            ushort flags = TreeUsnJournalReader.ReadUInt16LE(_recordBuffer, 0x16);
            ulong baseRef = TreeUsnJournalReader.ReadUInt64LE(_recordBuffer, 0x20);

            bool inUse = (flags & 0x01) != 0;
            bool isDirectory = (flags & 0x02) != 0;
            if (!inUse || !isDirectory || actualSeq != expectedSeq || (baseRef & RecordNumberMask) != 0UL)
                return false;

            if (recordNumber == RootRecordNumber)
            {
                dirName = "";
                parentFrn = 0UL;
                return true;
            }

            if (firstAttrOffset < 0x2A || firstAttrOffset >= _recordSize)
                return false;

            MftParser.MftEntry entry;
            try { entry = MftParser.ParseRecord(_recordBuffer, (uint)recordNumber, true); }
            catch (Exception) { return false; }

            if (entry == null)
                return false;

            // If only a DOS/POSIX name (or none) was found in the base record and resident $ATTRIBUTE_LIST
            // points to extension $FILE_NAME records, follow them to recover the Win32 long name.
            if (entry.FileNameNamespaceRank < 2 &&
                entry.FileNameExtensionRecordReferences != null &&
                entry.FileNameExtensionRecordReferences.Count > 0)
            {
                TryUpgradeFromExtensionRecords(entry, recordNumber, expectedSeq);
                if (_budgetHit || _readErrorHit)
                    return false;
            }

            if (entry.FileNameNamespaceRank < 0 || string.IsNullOrEmpty(entry.FileName))
                return false;

            bool hasUnsafe = ShellItemHelpers.ContainsUnsafeChar(entry.FileName);
            if (!TreeUsnJournalReader.IsCleanPathSegment(entry.FileName, hasUnsafe))
                return false;

            dirName = entry.FileName;
            parentFrn = entry.ParentFileReference;
            return true;
        }

        private void TryUpgradeFromExtensionRecords(
            MftParser.MftEntry baseEntry, ulong baseRecordNumber, ushort baseSeq)
        {
            if (baseSeq == 0)
                return;

            for (int i = 0; i < baseEntry.FileNameExtensionRecordReferences.Count; i++)
            {
                ulong extRef = baseEntry.FileNameExtensionRecordReferences[i];
                ulong extNum = extRef & RecordNumberMask;
                ushort extExpectedSeq = (ushort)(extRef >> 48);
                if (extExpectedSeq == 0 || extNum == baseRecordNumber || extNum > uint.MaxValue || (long)extNum >= _totalRecords)
                    continue;
                if (!TryReadRawRecord(extNum, _extBuffer))
                {
                    if (_budgetHit || _readErrorHit) return;
                    continue;
                }
                if (!HasFileSignature(_extBuffer))
                    continue;
                if (!MftParser.ApplyUsnFixupStrict(_extBuffer, _recordSize))
                    continue;

                ushort extFlags = TreeUsnJournalReader.ReadUInt16LE(_extBuffer, 0x16);
                if ((extFlags & 0x01) == 0)
                    continue;
                ushort extFirstAttr = TreeUsnJournalReader.ReadUInt16LE(_extBuffer, 0x14);
                if (extFirstAttr < 0x2A || extFirstAttr >= _recordSize)
                    continue;

                MftParser.MftEntry ext;
                try { ext = MftParser.ParseRecord(_extBuffer, (uint)extNum, true); }
                catch (Exception) { continue; }

                if (ext == null ||
                    ext.RecordSequenceNumber != extExpectedSeq ||
                    ext.BaseRecordNumber != baseRecordNumber ||
                    ext.BaseRecordSequenceNumber == 0 ||
                    ext.BaseRecordSequenceNumber != baseSeq ||
                    ext.FileNameNamespaceRank <= baseEntry.FileNameNamespaceRank ||
                    string.IsNullOrEmpty(ext.FileName))
                    continue;

                baseEntry.FileName = ext.FileName;
                baseEntry.ParentFileReference = ext.ParentFileReference;
                baseEntry.FileNameNamespaceRank = ext.FileNameNamespaceRank;
            }
        }

        private bool TryReadRawRecord(ulong recordNumber, byte[] dest)
        {
            if (_budgetHit || _readErrorHit || _disposed || _stream == null)
                return false;
            if (_recordReads >= _maxReads)
            {
                _recordReadBudgetHit = true;
                _budgetHit = true;
                return false;
            }
            if (_bytesRead >= _maxBytesRead || (long)_recordSize > _maxBytesRead - _bytesRead)
            {
                _byteReadBudgetHit = true;
                _budgetHit = true;
                return false;
            }

            long offset;
            try { offset = checked((long)recordNumber * (long)_recordSize); }
            catch (OverflowException) { return false; }

            if (offset < 0L || offset > _stream.Length - _recordSize)
                return false;

            _recordReads++;
            _bytesRead += _recordSize;
            try
            {
#if INCLUDE_TESTS
                if (OnBeforeReadRecordForTest != null)
                    OnBeforeReadRecordForTest(_mftPath, recordNumber);
#endif
                _stream.Seek(offset, SeekOrigin.Begin);
                int total = 0;
                while (total < _recordSize)
                {
                    int n = _stream.Read(dest, total, _recordSize - total);
                    if (n <= 0) return false;
                    total += n;
                }
                return true;
            }
            catch (IOException)
            {
                _readErrorHit = true;
                return false;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
        }

        private void CachePut(ulong frn, CachedDirectory entry)
        {
            if (_dirCache.ContainsKey(frn))
                return;
            if (_dirCache.Count >= _maxCacheEntries)
                return;
            int chars = entry.RelativePath != null ? entry.RelativePath.Length : 0;
            if (chars > 0 && (_cachedDirChars >= _maxCacheChars || (long)chars > _maxCacheChars - _cachedDirChars))
                return;
            _dirCache.Add(frn, entry);
            _cachedDirChars += chars;
        }

        private string FormatDirectoryPath(string relPath)
        {
            if (HasDriveLetter)
                return _driveLetter + ":" + (relPath ?? "");
            return string.IsNullOrEmpty(relPath) ? "\\" : relPath;
        }

        private static bool TryDetectRecordSize(
            FileStream stream, long fileLength, out int recordSize, out long bytesRead, out string error)
        {
            recordSize = 0;
            bytesRead = 0L;
            error = null;
            if (fileLength < MinRecordSize)
            {
                error = "MFT file is smaller than 1,024 bytes";
                return false;
            }

            byte[] header = new byte[0x30];
            stream.Seek(0L, SeekOrigin.Begin);
            int total = 0;
            while (total < header.Length)
            {
                int n = stream.Read(header, total, header.Length - total);
                if (n <= 0) break;
                total += n;
            }
            bytesRead = total;
            if (total < header.Length || !HasFileSignature(header))
            {
                error = "invalid MFT record 0 header";
                return false;
            }

            uint allocatedSize = TreeUsnJournalReader.ReadUInt32LE(header, 0x1C);
            if (allocatedSize != MinRecordSize && allocatedSize != LargeRecordSize)
            {
                error = "unsupported MFT record size " + allocatedSize.ToString(CultureInfo.InvariantCulture) +
                    " (expected 1024 or 4096)";
                return false;
            }
            if ((long)allocatedSize > fileLength)
            {
                error = "MFT file is shorter than record 0 size";
                return false;
            }
            recordSize = (int)allocatedSize;
            return true;
        }

        private static bool HasFileSignature(byte[] buffer)
        {
            return buffer != null && buffer.Length >= 4 &&
                buffer[0] == 0x46 && buffer[1] == 0x49 && buffer[2] == 0x4C && buffer[3] == 0x45;
        }

        internal static string NormalizeDriveLetter(string drive)
        {
            if (!string.IsNullOrEmpty(drive) && drive.Length == 1)
            {
                char c = char.ToUpperInvariant(drive[0]);
                if (c >= 'A' && c <= 'Z')
                    return c.ToString();
            }
            return null;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            if (_stream != null)
            {
                try { _stream.Dispose(); } catch { }
                _stream = null;
            }
        }
    }
}
