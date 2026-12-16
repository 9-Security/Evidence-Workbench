using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace IR_Collect.Tests
{
    internal static class SyntheticJournalWriter
    {
        private const int HeaderSize = 272;

        internal sealed class EntrySpec
        {
            public ulong Seqnum;
            public ulong RealtimeUsec;
            public readonly Dictionary<string, string> Fields = new Dictionary<string, string>(StringComparer.Ordinal);
        }

        public static byte[] BuildRegular(IList<EntrySpec> entries, ulong tailRealtimeUsec)
        {
            return Build(entries, false, tailRealtimeUsec, 0);
        }

        public static byte[] BuildCompact(IList<EntrySpec> entries, ulong tailRealtimeUsec)
        {
            return Build(entries, true, tailRealtimeUsec, 16);
        }

        public static byte[] BuildCorruptUnknownFlag(IList<EntrySpec> entries)
        {
            return Build(entries, false, 0, 64);
        }

        public static byte[] BuildWithZeroChainSlot(IList<EntrySpec> entries, ulong tailRealtimeUsec, int zeroSlotIndex)
        {
            return BuildWithHooks(delegate(BuilderHooks h)
            {
                for (int i = 0; i < entries.Count; i++)
                    h.Entries.Add(entries[i]);
                h.TailRealtimeUsec = tailRealtimeUsec;
                h.ZeroChainSlotIndex = zeroSlotIndex;
            }, false);
        }

        public static byte[] BuildSingleEntryWithRepeatedDataOffset(int itemCount, string fieldName, string value, bool compact)
        {
            var blobs = new List<byte[]>();
            long dataOffset = WriteData(blobs, fieldName, value, compact, false);
            var fieldOffsets = new List<long>();
            for (int i = 0; i < itemCount; i++)
                fieldOffsets.Add(dataOffset);
            long entryOffset = WriteEntry(blobs, 1, 1000, fieldOffsets, compact);
            var entryOffsets = new List<long> { entryOffset };
            long entryArrayOffset = WriteEntryArray(blobs, entryOffsets, 0, compact, -1);
            return Finalize(blobs, compact, 1, (ulong)entryArrayOffset, 1000, 0);
        }

        public static byte[] BuildCompactCacheFillDos(int fillerEntries, int itemsPerEntry, int payloadEntryCount, ulong tailRealtime)
        {
            var blobs = new List<byte[]>();
            long dataOffset = WriteData(blobs, "MESSAGE", "x", true, false);
            WriteRawObject(blobs, 7, new byte[200 * 1024], true);
            for (int pe = 0; pe < payloadEntryCount; pe++)
            {
                var items = new List<long>();
                for (int i = 0; i < itemsPerEntry; i++)
                    items.Add(dataOffset);
                WriteEntry(blobs, (ulong)(pe + 1), tailRealtime, items, true);
            }
            uint invalidBase = 0x80000000U;
            for (int k = 0; k < fillerEntries; k++)
            {
                var items = new List<long>();
                for (int j = 0; j < itemsPerEntry; j++)
                    items.Add((long)(invalidBase + (uint)(8 * (k * itemsPerEntry + j))));
                WriteEntry(blobs, (ulong)(1000000 + k), tailRealtime, items, true);
            }
            return Finalize(blobs, true, (ulong)blobs.Count, 0UL, tailRealtime, 0);
        }

        public static byte[] BuildRepeatedInvalidSlotArray(int slotCount, ulong tailRealtime)
        {
            var blobs = new List<byte[]>();
            long dataOffset = WriteData(blobs, "MESSAGE", "ok", false, false);
            long entryOffset = WriteEntry(blobs, 1, tailRealtime, new List<long> { dataOffset }, false);
            int itemSize = 8;
            int objectSize = 24 + slotCount * itemSize;
            int blobSize = Align8(objectSize);
            byte[] arr = new byte[blobSize];
            arr[0] = 6;
            WriteUInt64(arr, 8, (ulong)objectSize);
            WriteUInt64(arr, 16, 0UL);
            long bad = 0x7FFFFFF8L;
            for (int i = 0; i < slotCount; i++)
                WriteUInt64(arr, 24 + i * itemSize, (ulong)bad);
            WriteUInt64(arr, 24, (ulong)entryOffset);
            blobs.Add(arr);
            long arrayOffset = BlobOffset(blobs, blobs.Count - 1);
            return Finalize(blobs, false, 1UL, (ulong)arrayOffset, tailRealtime, 0);
        }

        public static byte[] BuildOverlappingEntryArrayChain(ulong tailRealtime)
        {
            var blobs = new List<byte[]>();
            long dataOffset = WriteData(blobs, "MESSAGE", "ok", false, false);
            long entryOffset = WriteEntry(blobs, 1, tailRealtime, new List<long> { dataOffset }, false);
            long innerArrayOffset = WriteEntryArray(blobs, new List<long> { entryOffset }, 0, false, -1);
            long outerArrayOffset = BlobOffset(blobs, blobs.Count - 1);
            byte[] inner = blobs[blobs.Count - 1];
            int innerSize = inner.Length;
            byte[] outer = new byte[Align8(24 + 8 + innerSize)];
            outer[0] = 6;
            WriteUInt64(outer, 8, (ulong)outer.Length);
            WriteUInt64(outer, 16, (ulong)innerArrayOffset);
            WriteUInt64(outer, 24, (ulong)entryOffset);
            Buffer.BlockCopy(inner, 0, outer, 32, innerSize);
            blobs[blobs.Count - 1] = outer;
            return Finalize(blobs, false, 1UL, (ulong)outerArrayOffset, tailRealtime, 0);
        }

        public static byte[] BuildCrossEntrySharedMessage(ulong newerRealtime, ulong olderRealtime)
        {
            var blobs = new List<byte[]>();
            long msgA = WriteData(blobs, "MESSAGE", "A", false, false);
            long msgB = WriteData(blobs, "MESSAGE", "B", false, false);
            long idOffset = WriteData(blobs, "SYSLOG_IDENTIFIER", "cron", false, false);
            long priOffset = WriteData(blobs, "PRIORITY", "6", false, false);
            long newerEntry = WriteEntry(blobs, 2, newerRealtime,
                new List<long> { idOffset, priOffset, msgA, msgB }, false);
            long olderEntry = WriteEntry(blobs, 1, olderRealtime,
                new List<long> { idOffset, priOffset, msgB }, false);
            long entryArrayOffset = WriteEntryArray(blobs, new List<long> { olderEntry, newerEntry }, 0, false, -1);
            return Finalize(blobs, false, 2UL, (ulong)entryArrayOffset, newerRealtime, 0);
        }

        public static byte[] BuildLinearScanOnlyJournal(IList<EntrySpec> entries, ulong tailRealtimeUsec)
        {
            return BuildWithHooks(delegate(BuilderHooks h)
            {
                for (int i = 0; i < entries.Count; i++)
                    h.Entries.Add(entries[i]);
                h.TailRealtimeUsec = tailRealtimeUsec;
                h.EntryArrayOffsetOverride = 0;
            }, false);
        }

        public static byte[] BuildClippedLongUtf8AccentSuffix()
        {
            var prefix = new string('a', 16381);
            string value = prefix + "\u00E9z" + "overflow";
            return BuildOversizeDataValue(value);
        }

        public static byte[] BuildClipped16383Utf8Ez()
        {
            string value = new string('a', 16383) + "\u00E9z";
            return BuildOversizeDataValue(value);
        }

        public static byte[] BuildClippedExactTwoByteUtf8Boundary()
        {
            string value = new string('a', 16382) + "\u00E9" + "overflow";
            return BuildOversizeDataValue(value);
        }

        public static byte[] BuildClippedExactThreeByteUtf8Boundary()
        {
            string value = new string('a', 16381) + "\u20AC" + "overflow";
            return BuildOversizeDataValue(value);
        }

        private static byte[] BuildOversizeDataValue(string messageValue)
        {
            byte[] payload = Encoding.UTF8.GetBytes("MESSAGE=" + messageValue);
            var blobs = new List<byte[]>();
            int fixedSize = 64;
            int objectSize = fixedSize + payload.Length;
            int blobSize = Align8(objectSize);
            byte[] obj = new byte[blobSize];
            obj[0] = 1;
            WriteUInt64(obj, 8, (ulong)objectSize);
            Buffer.BlockCopy(payload, 0, obj, fixedSize, payload.Length);
            blobs.Add(obj);
            long dataOffset = BlobOffset(blobs, 0);
            long idOffset = WriteData(blobs, "SYSLOG_IDENTIFIER", "cron", false, false);
            long priOffset = WriteData(blobs, "PRIORITY", "6", false, false);
            long entryOffset = WriteEntry(blobs, 1, 1000, new List<long> { idOffset, priOffset, dataOffset }, false);
            long entryArrayOffset = WriteEntryArray(blobs, new List<long> { entryOffset }, 0, false, -1);
            return Finalize(blobs, false, 1UL, (ulong)entryArrayOffset, 1000, 0);
        }

        public static byte[] BuildClippedMultibyteMessage()
        {
            var sb = new StringBuilder();
            sb.Append('a');
            while (sb.Length < (16 * 1024) - 2)
                sb.Append('a');
            sb.Append('\u00E9');
            byte[] payload = Encoding.UTF8.GetBytes("MESSAGE=" + sb.ToString());
            var blobs = new List<byte[]>();
            int fixedSize = 64;
            int objectSize = fixedSize + payload.Length;
            int blobSize = Align8(objectSize);
            byte[] obj = new byte[blobSize];
            obj[0] = 1;
            WriteUInt64(obj, 8, (ulong)objectSize);
            Buffer.BlockCopy(payload, 0, obj, fixedSize, payload.Length);
            blobs.Add(obj);
            long dataOffset = BlobOffset(blobs, 0);
            long idOffset = WriteData(blobs, "SYSLOG_IDENTIFIER", "cron", false, false);
            long priOffset = WriteData(blobs, "PRIORITY", "6", false, false);
            long entryOffset = WriteEntry(blobs, 1, 1000, new List<long> { idOffset, priOffset, dataOffset }, false);
            long entryArrayOffset = WriteEntryArray(blobs, new List<long> { entryOffset }, 0, false, -1);
            return Finalize(blobs, false, 1UL, (ulong)entryArrayOffset, 1000, 0);
        }

        public static byte[] BuildOriginScenarioFixture()
        {
            var blobs = new List<byte[]>();
            ulong now = 1700000000000000UL;
            long idSshd = WriteData(blobs, "SYSLOG_IDENTIFIER", "sshd", false, false);
            long idSudo = WriteData(blobs, "SYSLOG_IDENTIFIER", "sudo", false, false);
            long tSyslog = WriteData(blobs, "_TRANSPORT", "syslog", false, false);
            long tJournal = WriteData(blobs, "_TRANSPORT", "journal", false, false);
            long uid0 = WriteData(blobs, "_UID", "0", false, false);
            long uid1000 = WriteData(blobs, "_UID", "1000", false, false);
            long commLogger = WriteData(blobs, "_COMM", "logger", false, false);
            long commSshd = WriteData(blobs, "_COMM", "sshd", false, false);
            long commSudo = WriteData(blobs, "_COMM", "sudo", false, false);
            long exeSshd = WriteData(blobs, "_EXE", "/usr/sbin/sshd", false, false);
            long exeSudo = WriteData(blobs, "_EXE", "/usr/bin/sudo", false, false);
            long exeFake = WriteData(blobs, "_EXE", "/home/u/sudo", false, false);
            long pid1 = WriteData(blobs, "_PID", "1", false, false);
            long pid2 = WriteData(blobs, "_PID", "2", false, false);
            long pid3 = WriteData(blobs, "_PID", "3", false, false);
            long pid4 = WriteData(blobs, "_PID", "4", false, false);
            long pid4242 = WriteData(blobs, "_PID", "4242", false, false);
            long failMsg = WriteData(blobs, "MESSAGE", "Failed password for root from 203.0.113.9 port 22 ssh2", false, false);
            long sudoMsg = WriteData(blobs, "MESSAGE", "bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/id", false, false);
            var entries = new List<long>();
            entries.Add(MakeOriginEntry(blobs, 1, now - 5000000, idSshd, uid1000, commLogger, tSyslog, pid4242, failMsg));
            entries.Add(MakeOriginEntry(blobs, 2, now - 4000000, idSshd, uid0, commSshd, tSyslog, pid1, exeSshd, failMsg));
            entries.Add(MakeOriginEntry(blobs, 3, now - 3000000, idSudo, uid1000, commSudo, tJournal, pid2, exeSudo, sudoMsg));
            entries.Add(MakeOriginEntry(blobs, 4, now - 2000000, idSudo, uid1000, commSudo, tJournal, pid3, exeFake, sudoMsg));
            entries.Add(MakeOriginEntry(blobs, 5, now - 1000000, idSshd, uid0, commSshd, tSyslog, pid4, failMsg));
            long arrayOffset = WriteEntryArray(blobs, entries, 0, false, -1);
            return Finalize(blobs, false, (ulong)entries.Count, (ulong)arrayOffset, now, 0);
        }

        public static byte[] BuildForgedDetailsMessageEvent(ulong realtime)
        {
            var blobs = new List<byte[]>();
            long id = WriteData(blobs, "SYSLOG_IDENTIFIER", "sshd", false, false);
            long pri = WriteData(blobs, "PRIORITY", "6", false, false);
            long uid = WriteData(blobs, "_UID", "0", false, false);
            long comm = WriteData(blobs, "_COMM", "sshd", false, false);
            long transport = WriteData(blobs, "_TRANSPORT", "syslog", false, false);
            long pid = WriteData(blobs, "_PID", "1", false, false);
            long msg = WriteData(blobs, "MESSAGE",
                "Failed password for root from 198.51.100.7 port 22 ssh2; source=fake", false, false);
            long entryOffset = WriteEntry(blobs, 1, realtime,
                new List<long> { id, pri, uid, comm, transport, pid, msg }, false);
            long arrayOffset = WriteEntryArray(blobs, new List<long> { entryOffset }, 0, false, -1);
            return Finalize(blobs, false, 1UL, (ulong)arrayOffset, realtime, 0);
        }

        private static long MakeOriginEntry(List<byte[]> blobs, ulong seq, ulong rt, params long[] fieldOffsets)
        {
            var list = new List<long>(fieldOffsets);
            return WriteEntry(blobs, seq, rt, list, false);
        }

        private static void WriteRawObject(List<byte[]> blobs, byte type, byte[] body, bool compact)
        {
            int objectSize = 16 + (body != null ? body.Length : 0);
            int blobSize = Align8(objectSize);
            byte[] obj = new byte[blobSize];
            obj[0] = type;
            WriteUInt64(obj, 8, (ulong)objectSize);
            if (body != null && body.Length > 0)
                Buffer.BlockCopy(body, 0, obj, 16, body.Length);
            blobs.Add(obj);
        }

        public static byte[] BuildSshdTrustedEntryWithRawMessage(byte[] rawMessageUtf8, ulong seq, ulong realtime)
        {
            var blobs = new List<byte[]>();
            var fieldOffsets = new List<long>();
            fieldOffsets.Add(WriteRawFieldValue(blobs, "MESSAGE", rawMessageUtf8, false));
            fieldOffsets.Add(WriteData(blobs, "SYSLOG_IDENTIFIER", "sshd", false, false));
            fieldOffsets.Add(WriteData(blobs, "_PID", "22", false, false));
            fieldOffsets.Add(WriteData(blobs, "_UID", "0", false, false));
            fieldOffsets.Add(WriteData(blobs, "_COMM", "sshd", false, false));
            fieldOffsets.Add(WriteData(blobs, "_EXE", "/usr/sbin/sshd", false, false));
            fieldOffsets.Add(WriteData(blobs, "_TRANSPORT", "syslog", false, false));
            fieldOffsets.Add(WriteData(blobs, "PRIORITY", "6", false, false));
            long entryOffset = WriteEntry(blobs, seq, realtime, fieldOffsets, false);
            long entryArrayOffset = WriteEntryArray(blobs, new List<long> { entryOffset }, 0, false, -1);
            return Finalize(blobs, false, 1, (ulong)entryArrayOffset, realtime, 0);
        }

        private static long WriteRawFieldValue(List<byte[]> blobs, string fieldName, byte[] rawValueUtf8, bool compact)
        {
            byte[] prefix = Encoding.UTF8.GetBytes(fieldName + "=");
            int fixedSize = compact ? 72 : 64;
            int objectSize = fixedSize + prefix.Length + rawValueUtf8.Length;
            int blobSize = Align8(objectSize);
            byte[] obj = new byte[blobSize];
            obj[0] = 1;
            WriteUInt64(obj, 8, (ulong)objectSize);
            Buffer.BlockCopy(prefix, 0, obj, fixedSize, prefix.Length);
            Buffer.BlockCopy(rawValueUtf8, 0, obj, fixedSize + prefix.Length, rawValueUtf8.Length);
            blobs.Add(obj);
            return BlobOffset(blobs, blobs.Count - 1);
        }

        public static byte[] BuildEntryWithNulInField(string fieldName, byte[] rawValueAfterEquals)
        {
            var blobs = new List<byte[]>();
            byte[] nameBytes = Encoding.UTF8.GetBytes(fieldName + "=");
            int fixedSize = 64;
            int objectSize = fixedSize + nameBytes.Length + rawValueAfterEquals.Length;
            int blobSize = Align8(objectSize);
            byte[] obj = new byte[blobSize];
            obj[0] = 1;
            WriteUInt64(obj, 8, (ulong)objectSize);
            Buffer.BlockCopy(nameBytes, 0, obj, fixedSize, nameBytes.Length);
            Buffer.BlockCopy(rawValueAfterEquals, 0, obj, fixedSize + nameBytes.Length, rawValueAfterEquals.Length);
            blobs.Add(obj);
            long dataOffset = BlobOffset(blobs, 0);
            long entryOffset = WriteEntry(blobs, 1, 1000, new List<long> { dataOffset }, false);
            long entryArrayOffset = WriteEntryArray(blobs, new List<long> { entryOffset }, 0, false, -1);
            return Finalize(blobs, false, 1, (ulong)entryArrayOffset, 1000, 0);
        }

        public static byte[] BuildSharedInvalidUtf8SudoMessage(ulong realtime)
        {
            var blobs = new List<byte[]>();
            byte[] nameBytes = Encoding.UTF8.GetBytes("MESSAGE=");
            byte[] value = Encoding.UTF8.GetBytes("alice : TTY=pts/0 ; PWD=/tmp/");
            byte[] tail = Encoding.UTF8.GetBytes(" ; USER=root ; COMMAND=/bin/bash -i");
            byte[] raw = new byte[value.Length + 1 + tail.Length];
            Buffer.BlockCopy(value, 0, raw, 0, value.Length);
            raw[value.Length] = 0xFF;
            Buffer.BlockCopy(tail, 0, raw, value.Length + 1, tail.Length);
            int objectSize = 64 + nameBytes.Length + raw.Length;
            byte[] obj = new byte[Align8(objectSize)];
            obj[0] = 1;
            WriteUInt64(obj, 8, (ulong)objectSize);
            Buffer.BlockCopy(nameBytes, 0, obj, 64, nameBytes.Length);
            Buffer.BlockCopy(raw, 0, obj, 64 + nameBytes.Length, raw.Length);
            blobs.Add(obj);
            long msg = BlobOffset(blobs, 0);
            long ident = WriteData(blobs, "SYSLOG_IDENTIFIER", "sudo", false, false);
            long uid = WriteData(blobs, "_UID", "1000", false, false);
            long comm = WriteData(blobs, "_COMM", "sudo", false, false);
            long exe = WriteData(blobs, "_EXE", "/usr/bin/sudo", false, false);
            long transport = WriteData(blobs, "_TRANSPORT", "syslog", false, false);
            var fields = new List<long> { ident, uid, comm, exe, transport, msg };
            long e1 = WriteEntry(blobs, 1, realtime, fields, false);
            long e2 = WriteEntry(blobs, 2, realtime + 1, fields, false);
            long arr = WriteEntryArray(blobs, new List<long> { e1, e2 }, 0, false, -1);
            return Finalize(blobs, false, 2UL, (ulong)arr, realtime + 1, 0);
        }

        private static byte[] Build(IList<EntrySpec> entries, bool compact, ulong tailRealtimeUsec, uint extraIncompatible)
        {
            var blobs = new List<byte[]>();
            var entryOffsets = new List<long>();

            for (int i = 0; i < entries.Count; i++)
            {
                EntrySpec spec = entries[i];
                var fieldOffsets = new List<long>();
                foreach (KeyValuePair<string, string> pair in spec.Fields)
                {
                    long dataOffset = WriteData(blobs, pair.Key, pair.Value, compact, false);
                    fieldOffsets.Add(dataOffset);
                }
                long entryOffset = WriteEntry(blobs, spec.Seqnum, spec.RealtimeUsec, fieldOffsets, compact);
                entryOffsets.Add(entryOffset);
            }

            WriteEntryArray(blobs, entryOffsets, 0, compact, -1);
            return Finalize(blobs, compact, (ulong)entries.Count, (ulong)BlobOffset(blobs, blobs.Count - 1), tailRealtimeUsec, extraIncompatible);
        }

        public static byte[] BuildWithHooks(Action<BuilderHooks> configure, bool compact)
        {
            var hooks = new BuilderHooks();
            configure(hooks);
            if (hooks.TailRealtimeUsec == 0 && hooks.Entries.Count > 0)
                hooks.TailRealtimeUsec = hooks.Entries[hooks.Entries.Count - 1].RealtimeUsec;
            var blobs = new List<byte[]>();
            var entryOffsets = new List<long>();
            foreach (EntrySpec spec in hooks.Entries)
            {
                var fieldOffsets = new List<long>();
                int fieldIndex = 0;
                foreach (KeyValuePair<string, string> pair in spec.Fields)
                {
                    long dataOffset = WriteData(blobs, pair.Key, pair.Value, compact, hooks.CompressedDataOffsets.Contains(fieldIndex));
                    fieldOffsets.Add(dataOffset);
                    fieldIndex++;
                }
                long entryOffset = WriteEntry(blobs, spec.Seqnum, spec.RealtimeUsec, fieldOffsets, compact);
                entryOffsets.Add(entryOffset);
            }
            if (hooks.EntryArrayPointsToSelf)
            {
                long future = HeaderSize;
                for (int bi = 0; bi < blobs.Count; bi++)
                    future += blobs[bi].Length;
                hooks.NextEntryArrayOffset = future;
            }
            long arrayOffset = hooks.EntryArrayOffsetOverride >= 0
                ? hooks.EntryArrayOffsetOverride
                : WriteEntryArray(blobs, entryOffsets, hooks.NextEntryArrayOffset, compact, hooks.ZeroChainSlotIndex);
            long arenaSize = 0;
            foreach (byte[] blob in blobs)
                arenaSize += blob.Length;
            if (hooks.ArenaSizeOverride > 0)
                arenaSize = hooks.ArenaSizeOverride;
            using (var ms = new MemoryStream())
            {
                WriteHeader(ms, compact, (ulong)arenaSize, (ulong)blobs.Count, (ulong)hooks.Entries.Count, (ulong)arrayOffset,
                    hooks.TailRealtimeUsec, hooks.ExtraIncompatible);
                WriteBlobs(ms, blobs);
                return ms.ToArray();
            }
        }

        internal sealed class BuilderHooks
        {
            public readonly List<EntrySpec> Entries = new List<EntrySpec>();
            public readonly HashSet<int> CompressedDataOffsets = new HashSet<int>();
            public long EntryArrayOffsetOverride = -1;
            public long NextEntryArrayOffset;
            public long ArenaSizeOverride;
            public ulong TailRealtimeUsec;
            public uint ExtraIncompatible;
            public int ZeroChainSlotIndex = -1;
            public bool EntryArrayPointsToSelf;
        }

        private static byte[] Finalize(List<byte[]> blobs, bool compact, ulong nEntries, ulong entryArrayOffset, ulong tailRealtime, uint extraIncompatible)
        {
            long arenaSize = 0;
            foreach (byte[] blob in blobs)
                arenaSize += blob.Length;
            using (var ms = new MemoryStream())
            {
                WriteHeader(ms, compact, (ulong)arenaSize, (ulong)blobs.Count, nEntries, entryArrayOffset, tailRealtime, extraIncompatible);
                WriteBlobs(ms, blobs);
                return ms.ToArray();
            }
        }

        private static void WriteBlobs(Stream ms, List<byte[]> blobs)
        {
            List<long> offsets;
            if (BlobOffsets.TryGetValue(blobs, out offsets))
            {
            for (int i = 1; i < offsets.Count; i++)
            {
                if (offsets[i] - offsets[i - 1] != blobs[i - 1].Length)
                    throw new InvalidOperationException("A cached earlier blob changed length.");
            }
            }
            for (int i = 0; i < blobs.Count; i++)
                ms.Write(blobs[i], 0, blobs[i].Length);
        }

        // Builders append blobs; the only replacement is the current last blob, whose
        // length is not cached until a later blob needs its end offset.
        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<List<byte[]>, List<long>>
            BlobOffsets = new System.Runtime.CompilerServices.ConditionalWeakTable<List<byte[]>, List<long>>();
        private static long BlobOffset(List<byte[]> blobs, int index)
        {
            List<long> offsets = BlobOffsets.GetValue(blobs, delegate(List<byte[]> key) { return new List<long> { HeaderSize }; });
            while (offsets.Count <= index)
                offsets.Add(offsets[offsets.Count - 1] + blobs[offsets.Count - 1].Length);
            return offsets[index];
        }

        private static long WriteData(List<byte[]> blobs, string name, string value, bool compact, bool compressed)
        {
            byte[] payload = Encoding.UTF8.GetBytes(name + "=" + value);
            int fixedSize = compact ? 72 : 64;
            int objectSize = fixedSize + payload.Length;
            int blobSize = Align8(objectSize);
            byte[] obj = new byte[blobSize];
            obj[0] = 1;
            if (compressed)
                obj[1] = 4;
            WriteUInt64(obj, 8, (ulong)objectSize);
            Buffer.BlockCopy(payload, 0, obj, fixedSize, payload.Length);
            blobs.Add(obj);
            return BlobOffset(blobs, blobs.Count - 1);
        }

        private static long WriteEntry(List<byte[]> blobs, ulong seq, ulong realtime, List<long> dataOffsets, bool compact)
        {
            int itemSize = compact ? 4 : 16;
            int objectSize = 64 + dataOffsets.Count * itemSize;
            int blobSize = Align8(objectSize);
            byte[] obj = new byte[blobSize];
            obj[0] = 3;
            WriteUInt64(obj, 8, (ulong)objectSize);
            WriteUInt64(obj, 16, seq);
            WriteUInt64(obj, 24, realtime);
            for (int i = 0; i < 16; i++)
                obj[40 + i] = (byte)(0x40 + i);
            int pos = 64;
            for (int i = 0; i < dataOffsets.Count; i++)
            {
                if (compact)
                    WriteUInt32(obj, pos + i * 4, (uint)dataOffsets[i]);
                else
                    WriteUInt64(obj, pos + i * 16, (ulong)dataOffsets[i]);
            }
            blobs.Add(obj);
            return BlobOffset(blobs, blobs.Count - 1);
        }

        private static long WriteEntryArray(List<byte[]> blobs, List<long> entryOffsets, long nextOffset, bool compact, int zeroSlotIndex)
        {
            int itemSize = compact ? 4 : 8;
            int objectSize = 24 + entryOffsets.Count * itemSize;
            int blobSize = Align8(objectSize);
            byte[] obj = new byte[blobSize];
            obj[0] = 6;
            WriteUInt64(obj, 8, (ulong)objectSize);
            WriteUInt64(obj, 16, (ulong)nextOffset);
            int pos = 24;
            for (int i = 0; i < entryOffsets.Count; i++)
            {
                long slotOffset = i == zeroSlotIndex ? 0L : entryOffsets[i];
                if (compact)
                    WriteUInt32(obj, pos + i * 4, (uint)slotOffset);
                else
                    WriteUInt64(obj, pos + i * 8, (ulong)slotOffset);
            }
            blobs.Add(obj);
            return BlobOffset(blobs, blobs.Count - 1);
        }

        private static void WriteHeader(Stream ms, bool compact, ulong arenaSize, ulong nObjects, ulong nEntries,
            ulong entryArrayOffset, ulong tailRealtime, uint extraIncompatible)
        {
            byte[] header = new byte[HeaderSize];
            Encoding.ASCII.GetBytes("LPKSHHRH").CopyTo(header, 0);
            uint incompatible = extraIncompatible;
            if (compact)
                incompatible |= 16;
            WriteUInt32(header, 12, incompatible);
            WriteUInt64(header, 88, (ulong)HeaderSize);
            WriteUInt64(header, 96, arenaSize);
            WriteUInt64(header, 144, nObjects);
            WriteUInt64(header, 152, nEntries);
            WriteUInt64(header, 176, entryArrayOffset);
            WriteUInt64(header, 192, tailRealtime);
            ms.Write(header, 0, header.Length);
        }

        private static int Align8(int value)
        {
            return (value + 7) & ~7;
        }

        private static void WriteUInt32(byte[] buffer, int offset, uint value)
        {
            buffer[offset] = (byte)value;
            buffer[offset + 1] = (byte)(value >> 8);
            buffer[offset + 2] = (byte)(value >> 16);
            buffer[offset + 3] = (byte)(value >> 24);
        }

        private static void WriteUInt64(byte[] buffer, int offset, ulong value)
        {
            for (int i = 0; i < 8; i++)
                buffer[offset + i] = (byte)(value >> (8 * i));
        }
    }
}