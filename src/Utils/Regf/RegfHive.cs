using System;
using System.Collections.Generic;
using System.IO;
using System.Security;

namespace IR_Collect.Utils.Regf
{
    public sealed partial class RegfHive : IDisposable
    {
        private const int MaxPathDepth = 256;

#if INCLUDE_TESTS
        internal static Action<string> OnTryOpenForTest;
#endif

        private readonly RegfStorage _storage;
        private readonly RegfNodeCache _cache;
        private bool _disposed;

        private RegfHive(
            RegfStorage storage,
            uint primarySeq,
            uint secondarySeq,
            bool isDirty,
            bool logsApplied,
            bool logsPartiallyApplied,
            string dirtyReason,
            DateTime lastWritten,
            uint majorVersion,
            uint minorVersion,
            bool checksumMismatch)
        {
            _storage = storage;
            _cache = new RegfNodeCache();
            PrimarySequence = primarySeq;
            SecondarySequence = secondarySeq;
            IsDirty = isDirty;
            LogsApplied = logsApplied;
            LogsPartiallyApplied = logsPartiallyApplied;
            DirtyReason = dirtyReason;
            LastWritten = lastWritten;
            MajorVersion = majorVersion;
            MinorVersion = minorVersion;
            ChecksumMismatch = checksumMismatch;
            if (checksumMismatch)
                AddNote("Base block checksum mismatch.");
        }

        internal RegfStorage Storage { get { return _storage; } }
        internal RegfNodeCache Cache { get { return _cache; } }
        internal bool IsDisposed { get { return _disposed; } }
        internal bool IsStopped { get { return _disposed || _storage.WorkLimitHit || _storage.ReadErrorHit; } }

        public uint PrimarySequence { get; private set; }
        public uint SecondarySequence { get; private set; }
        public bool IsDirty { get; private set; }
        public bool LogsApplied { get; private set; }
        public bool LogsPartiallyApplied { get; private set; }
        public string DirtyReason { get; private set; }
        public DateTime LastWritten { get; private set; }
        public uint MajorVersion { get; private set; }
        public uint MinorVersion { get; private set; }
        public bool ChecksumMismatch { get; private set; }
        public RegfKey RootKey { get; private set; }

        public bool WorkLimitHit { get { return _storage.WorkLimitHit; } }
        public bool ReadErrorHit { get { return _storage.ReadErrorHit; } }

        public static bool TryOpen(string path, out RegfHive hive, out string error)
        {
            RegfOpenStatus status;
            return TryOpen(path, null, out hive, out status, out error);
        }

        internal static bool TryOpen(string path, out RegfHive hive, out RegfOpenStatus status, out string error)
        {
            return TryOpen(path, null, out hive, out status, out error);
        }

        internal static bool TryOpen(
            string path,
            Dictionary<long, byte[]> pageOverlay,
            out RegfHive hive,
            out RegfOpenStatus status,
            out string error)
        {
            hive = null;
            status = RegfOpenStatus.Unreadable;
            error = null;

#if INCLUDE_TESTS
            if (OnTryOpenForTest != null)
                OnTryOpenForTest(path);
#endif

            if (string.IsNullOrWhiteSpace(path))
            {
                error = "Hive path is empty.";
                return false;
            }

            FileStream stream = null;
            bool fileOpened = false;
            try
            {
                stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                fileOpened = true;
                long fileLength = stream.Length;
                if (fileLength > RegfBinary.MaxHiveBytes)
                {
                    status = RegfOpenStatus.TooLarge;
                    error = "Hive exceeds 512 MiB limit.";
                    DisposeQuietly(stream);
                    stream = null;
                    return false;
                }
                if (fileLength < RegfBinary.MinHiveBytes)
                {
                    status = RegfOpenStatus.Corrupt;
                    error = "Hive file is smaller than minimum size (8192 bytes).";
                    DisposeQuietly(stream);
                    stream = null;
                    return false;
                }

                var baseBlock = new byte[RegfBinary.BaseBlockSize];
#if INCLUDE_TESTS
                if (RegfStorage.OnBeforeReadRawForTest != null)
                    RegfStorage.OnBeforeReadRawForTest(path, 0L, baseBlock.Length);
#endif
                int total = 0;
                while (total < baseBlock.Length)
                {
                    int read = stream.Read(baseBlock, total, baseBlock.Length - total);
                    if (read <= 0)
                    {
                        status = RegfOpenStatus.Corrupt;
                        error = "Hive file ended before base block completed.";
                        DisposeQuietly(stream);
                        stream = null;
                        return false;
                    }
                    total += read;
                }

                if (baseBlock[0] != (byte)'r' || baseBlock[1] != (byte)'e' ||
                    baseBlock[2] != (byte)'g' || baseBlock[3] != (byte)'f')
                {
                    status = RegfOpenStatus.Corrupt;
                    error = "Invalid regf signature.";
                    DisposeQuietly(stream);
                    stream = null;
                    return false;
                }

                uint primarySeq = RegfBinary.ReadUInt32LE(baseBlock, 0x04);
                uint secondarySeq = RegfBinary.ReadUInt32LE(baseBlock, 0x08);
                long lastWrittenFt = RegfBinary.ReadInt64LE(baseBlock, 0x0C);
                uint majorVersion = RegfBinary.ReadUInt32LE(baseBlock, 0x14);
                uint minorVersion = RegfBinary.ReadUInt32LE(baseBlock, 0x18);
                uint fileType = RegfBinary.ReadUInt32LE(baseBlock, 0x1C);
                uint fileFormat = RegfBinary.ReadUInt32LE(baseBlock, 0x20);
                uint rootCellOffset = RegfBinary.ReadUInt32LE(baseBlock, 0x24);
                uint binsDataSize = RegfBinary.ReadUInt32LE(baseBlock, 0x28);
                uint storedChecksum = RegfBinary.ReadUInt32LE(baseBlock, 0x1FC);

                if (majorVersion != 1u || minorVersion < 2u || minorVersion > 6u)
                {
                    status = RegfOpenStatus.Corrupt;
                    error = "Unsupported regf version " + majorVersion + "." + minorVersion + ".";
                    DisposeQuietly(stream);
                    stream = null;
                    return false;
                }
                if (fileType != 0u)
                {
                    status = RegfOpenStatus.Corrupt;
                    error = "Unsupported regf file type " + fileType + ".";
                    DisposeQuietly(stream);
                    stream = null;
                    return false;
                }
                if (fileFormat != 1u)
                {
                    status = RegfOpenStatus.Corrupt;
                    error = "Unsupported regf file format " + fileFormat + ".";
                    DisposeQuietly(stream);
                    stream = null;
                    return false;
                }
                if (binsDataSize == 0u || (binsDataSize & 4095u) != 0u ||
                    (long)RegfBinary.BaseBlockSize + (long)binsDataSize > fileLength)
                {
                    status = RegfOpenStatus.Corrupt;
                    error = "Invalid hive bins data size.";
                    DisposeQuietly(stream);
                    stream = null;
                    return false;
                }

                uint expectedChecksum = RegfBinary.ComputeBaseBlockChecksum(baseBlock);
                bool checksumMismatch = storedChecksum != expectedChecksum;

                Dictionary<long, byte[]> effectiveOverlay = pageOverlay;
                long effectiveBinsDataSize = (long)binsDataSize;
                bool isDirty = primarySeq != secondarySeq;
                bool logsApplied = false;
                bool logsPartiallyApplied = false;
                string dirtyReason = null;
                long initialCellReads = 0L;
                long initialLogBytesRead = 0L;

                // Replay transaction logs strictly in memory before any hbin/cell index or node cache is built.
                if (effectiveOverlay == null && isDirty)
                {
                    RegfLogReplayResult replay = RegfLogReplay.TryReplay(
                        path, stream.SafeFileHandle, fileLength, secondarySeq, binsDataSize);
                    if (replay.Applied)
                    {
                        effectiveOverlay = replay.PageOverlay;
                        effectiveBinsDataSize = replay.EffectiveBinsDataSize;
                        logsApplied = true;
                        logsPartiallyApplied = replay.Partial;
                        isDirty = replay.Partial;
                        dirtyReason = replay.Partial ? replay.FailureReason : null;
                        initialCellReads = replay.WorkUnitsConsumed;
                        initialLogBytesRead = replay.BytesRead;
                    }
                    else
                    {
                        dirtyReason = replay.FailureReason;
                    }
                }

                var storage = new RegfStorage(
                    stream, path, fileLength, effectiveBinsDataSize, effectiveOverlay,
                    initialCellReads, initialLogBytesRead);
                stream = null;

                var candidate = new RegfHive(
                    storage,
                    primarySeq,
                    secondarySeq,
                    isDirty,
                    logsApplied,
                    logsPartiallyApplied,
                    dirtyReason,
                    RegfBinary.FromFileTimeUtcOrMin(lastWrittenFt),
                    majorVersion,
                    minorVersion,
                    checksumMismatch);

                if (!storage.TryEnsureFirstHbinValid())
                {
                    ClassifyOpenFailure(storage, "Missing or invalid first hbin header.", out status, out error);
                    candidate.Dispose();
                    return false;
                }

                RegfKeyRecord rootRecord;
                if (!RegfKey.TryReadKeyRecord(candidate, rootCellOffset, out rootRecord))
                {
                    ClassifyOpenFailure(storage, "Root nk cell is invalid or unreadable.", out status, out error);
                    candidate.Dispose();
                    return false;
                }

                candidate.RootKey = new RegfKey(candidate, rootRecord);
                hive = candidate;
                status = RegfOpenStatus.Ok;
                return true;
            }
            catch (IOException ex)
            {
                DisposeQuietly(stream);
                status = fileOpened ? RegfOpenStatus.ReadError : RegfOpenStatus.Unreadable;
                error = ex.Message ?? (fileOpened ? "I/O error while reading hive base block." : "Hive could not be opened.");
                return false;
            }
            catch (UnauthorizedAccessException ex)
            {
                DisposeQuietly(stream);
                status = RegfOpenStatus.Unreadable;
                error = ex.Message ?? "Hive access denied.";
                return false;
            }
            catch (SecurityException ex)
            {
                DisposeQuietly(stream);
                status = RegfOpenStatus.Unreadable;
                error = ex.Message ?? "Hive access denied.";
                return false;
            }
            catch (NotSupportedException ex)
            {
                DisposeQuietly(stream);
                status = RegfOpenStatus.Unreadable;
                error = ex.Message ?? "Hive path is not supported.";
                return false;
            }
            catch (ArgumentException ex)
            {
                DisposeQuietly(stream);
                status = RegfOpenStatus.Unreadable;
                error = ex.Message ?? "Hive path is invalid.";
                return false;
            }
            catch (Exception ex)
            {
                DisposeQuietly(stream);
                status = RegfOpenStatus.UnexpectedError;
                error = ex.Message ?? "Unexpected error opening hive.";
                return false;
            }
        }

        private static void ClassifyOpenFailure(
            RegfStorage storage,
            string corruptMessage,
            out RegfOpenStatus status,
            out string error)
        {
            if (storage.WorkLimitHit)
            {
                status = RegfOpenStatus.WorkLimit;
                error = "Hive work budget exceeded while opening root key.";
            }
            else if (storage.ReadErrorHit)
            {
                status = RegfOpenStatus.ReadError;
                error = "I/O error while reading hive.";
            }
            else
            {
                status = RegfOpenStatus.Corrupt;
                error = corruptMessage;
            }
        }

        public bool TryOpenKey(string pathBelowRoot, out RegfKey key)
        {
            key = null;
            if (IsStopped || RootKey == null) return false;
            if (string.IsNullOrEmpty(pathBelowRoot))
            {
                key = RootKey;
                return true;
            }

            string[] segments = pathBelowRoot.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length > MaxPathDepth) return false;

            RegfKey current = RootKey;
            for (int i = 0; i < segments.Length; i++)
            {
                if (IsStopped) return false;
                RegfKey next;
                if (!current.TryOpenSubkey(segments[i], out next))
                    return false;
                current = next;
            }
            key = current;
            return true;
        }

        private static void DisposeQuietly(FileStream stream)
        {
            if (stream != null)
            {
                try { stream.Dispose(); } catch { }
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            _storage.Dispose();
        }
    }
}
