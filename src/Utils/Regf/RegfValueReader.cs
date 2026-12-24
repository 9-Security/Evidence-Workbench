using System;

namespace IR_Collect.Utils.Regf
{
    internal static class RegfValueReader
    {
        internal const int MaxValueNameChars = 16383;
        internal const int MaxValueDataBytes = 1024 * 1024; // 1 MiB
        internal const int BigDataSegmentMaxBytes = 16344;
        private const int VkHeaderSize = 0x14;
        private const ushort ValueCompNameFlag = 0x0001;
        private static readonly byte[] EmptyBytes = new byte[0];

        private struct VkHeader
        {
            internal long PayloadOffset;
            internal ushort NameLength;
            internal bool IsCompressed;
            internal bool IsResident;
            internal uint ActualSize;
            internal uint DataOffset;
            internal uint TypeCode;
        }

        internal static bool TryReadValueHeader(
            RegfHive hive,
            RegfKey ownerKey,
            uint vkOffset,
            int slotIndex,
            out RegfValue value)
        {
            value = null;
            uint keyOffset = ownerKey != null ? ownerKey.CellOffset : RegfBinary.NilOffset;
            VkHeader hdr;
            if (!TryReadVkHeaderCore(hive, keyOffset, vkOffset, slotIndex, out hdr))
                return false;

            string name = RegfValue.DefaultValueName;
            if (hdr.NameLength > 0)
            {
                if (!TryReadVkName(hive, keyOffset, hdr, slotIndex, out name))
                    return false;
            }

            value = new RegfValue(
                hive,
                ownerKey,
                vkOffset,
                name,
                (RegfValueType)hdr.TypeCode,
                hdr.IsResident,
                hdr.ActualSize,
                hdr.DataOffset);
            return true;
        }

        internal static bool TryReadMatchingValueHeader(
            RegfHive hive,
            RegfKey ownerKey,
            uint vkOffset,
            int slotIndex,
            string targetName,
            bool matchDefault,
            out RegfValue value)
        {
            value = null;
            uint keyOffset = ownerKey != null ? ownerKey.CellOffset : RegfBinary.NilOffset;
            VkHeader hdr;
            if (!TryReadVkHeaderCore(hive, keyOffset, vkOffset, slotIndex, out hdr))
                return false;

            string name = RegfValue.DefaultValueName;
            if (hdr.NameLength == 0)
            {
                if (!matchDefault)
                    return false;
            }
            else
            {
                int charCount = hdr.IsCompressed ? hdr.NameLength : (hdr.NameLength / 2);
                if (charCount != targetName.Length)
                    return false;
                if (!TryReadVkName(hive, keyOffset, hdr, slotIndex, out name))
                    return false;
                if (!string.Equals(name, targetName, StringComparison.OrdinalIgnoreCase))
                    return false;
            }

            value = new RegfValue(
                hive,
                ownerKey,
                vkOffset,
                name,
                (RegfValueType)hdr.TypeCode,
                hdr.IsResident,
                hdr.ActualSize,
                hdr.DataOffset);
            return true;
        }

        private static bool TryReadVkHeaderCore(RegfHive hive, uint keyOffset, uint vkOffset, int slotIndex, out VkHeader hdr)
        {
            hdr = new VkHeader();
            if (hive.IsStopped) return false;

            long payloadOffset, payloadSize;
            if (!hive.Storage.TryReadAllocatedCellHeader(vkOffset, out payloadOffset, out payloadSize) ||
                payloadSize < VkHeaderSize)
            {
                RecordHeaderCorrupt(hive, keyOffset, slotIndex);
                return false;
            }

            var header = new byte[VkHeaderSize];
            if (!hive.Storage.TryReadBins(payloadOffset, header, 0, VkHeaderSize))
            {
                RecordHeaderCorrupt(hive, keyOffset, slotIndex);
                return false;
            }

            if (header[0] != (byte)'v' || header[1] != (byte)'k')
            {
                RecordHeaderCorrupt(hive, keyOffset, slotIndex);
                return false;
            }

            ushort nameLength = RegfBinary.ReadUInt16LE(header, 0x02);
            uint rawDataSize = RegfBinary.ReadUInt32LE(header, 0x04);
            uint dataOffset = RegfBinary.ReadUInt32LE(header, 0x08);
            uint typeCode = RegfBinary.ReadUInt32LE(header, 0x0C);
            ushort flags = RegfBinary.ReadUInt16LE(header, 0x10);

            bool isCompressed = (flags & ValueCompNameFlag) != 0;
            if (!RegfBinary.ValidateNameLength(nameLength, isCompressed, MaxValueNameChars) ||
                (long)VkHeaderSize + (long)nameLength > payloadSize)
            {
                RecordHeaderCorrupt(hive, keyOffset, slotIndex);
                return false;
            }

            bool isResident = (rawDataSize & 0x80000000u) != 0u;
            uint actualSize = rawDataSize & 0x7FFFFFFFu;
            if (isResident && actualSize > 4u)
            {
                RecordHeaderCorrupt(hive, keyOffset, slotIndex);
                return false;
            }

            hdr.PayloadOffset = payloadOffset;
            hdr.NameLength = nameLength;
            hdr.IsCompressed = isCompressed;
            hdr.IsResident = isResident;
            hdr.ActualSize = actualSize;
            hdr.DataOffset = dataOffset;
            hdr.TypeCode = typeCode;
            return true;
        }

        private static bool TryReadVkName(RegfHive hive, uint keyOffset, VkHeader hdr, int slotIndex, out string name)
        {
            name = RegfValue.DefaultValueName;
            var nameBytes = new byte[hdr.NameLength];
            if (!hive.Storage.TryReadBins(hdr.PayloadOffset + VkHeaderSize, nameBytes, 0, hdr.NameLength))
            {
                RecordHeaderCorrupt(hive, keyOffset, slotIndex);
                return false;
            }
            if (!RegfBinary.TryDecodeName(nameBytes, 0, hdr.NameLength, hdr.IsCompressed, MaxValueNameChars, out name))
            {
                RecordHeaderCorrupt(hive, keyOffset, slotIndex);
                return false;
            }
            return true;
        }

        private static void RecordHeaderCorrupt(RegfHive hive, uint keyOffset, int slotIndex)
        {
            if (hive.IsStopped) return;
            if (hive.TryMarkValueSlotDiagnosed(keyOffset, slotIndex))
                hive.RecordCorruptEntry();
        }

        internal static bool TryReadValueData(
            RegfHive hive,
            RegfKey ownerKey,
            uint vkOffset,
            bool isResident,
            uint actualSize,
            uint dataOffset,
            out byte[] data)
        {
            data = null;
            if (hive.IsStopped) return false;
            if (ownerKey != null && ownerKey.ValueDataLimitHit) return false;

            uint keyOffset = ownerKey != null ? ownerKey.CellOffset : RegfBinary.NilOffset;

            if (isResident)
            {
                if (actualSize > 4u)
                {
                    if (hive.TryMarkValueDataDiagnosed(keyOffset, vkOffset))
                        hive.RecordCorruptEntry();
                    return false;
                }
                if (actualSize == 0u)
                {
                    data = EmptyBytes;
                    return true;
                }
                if (ownerKey != null && !ownerKey.TryConsumeValueDataBytes(actualSize))
                    return false;
                var inline = new byte[actualSize];
                for (int i = 0; i < (int)actualSize; i++)
                    inline[i] = (byte)((dataOffset >> (i * 8)) & 0xFFu);
                data = inline;
                return true;
            }

            if (actualSize == 0u)
            {
                data = EmptyBytes;
                return true;
            }
            if (actualSize > (uint)MaxValueDataBytes)
            {
                if (hive.TryMarkValueDataDiagnosed(keyOffset, vkOffset))
                    hive.RecordOversizedValue();
                return false;
            }

            if (hive.MinorVersion >= 4u && actualSize > (uint)BigDataSegmentMaxBytes)
                return TryReadBigData(hive, ownerKey, keyOffset, vkOffset, dataOffset, (int)actualSize, out data);

            return TryReadDirectData(hive, ownerKey, keyOffset, vkOffset, dataOffset, (int)actualSize, out data);
        }

        private static bool TryReadDirectData(
            RegfHive hive,
            RegfKey ownerKey,
            uint keyOffset,
            uint vkOffset,
            uint dataOffset,
            int actualSize,
            out byte[] data)
        {
            data = null;
            long payloadOffset, payloadSize;
            if (!hive.Storage.TryReadAllocatedCellHeader(dataOffset, out payloadOffset, out payloadSize) ||
                payloadSize < actualSize)
            {
                RecordDataCorrupt(hive, keyOffset, vkOffset);
                return false;
            }

            if (ownerKey != null && !ownerKey.TryConsumeValueDataBytes(actualSize))
                return false;
            if (!hive.Storage.TryConsumeBytes(actualSize))
                return false;

            var buffer = new byte[actualSize];
            if (!hive.Storage.TryReadBinsPrecharged(payloadOffset, buffer, 0, actualSize))
            {
                RecordDataCorrupt(hive, keyOffset, vkOffset);
                return false;
            }
            data = buffer;
            return true;
        }

        private static bool TryReadBigData(
            RegfHive hive,
            RegfKey ownerKey,
            uint keyOffset,
            uint vkOffset,
            uint dbOffset,
            int actualSize,
            out byte[] data)
        {
            data = null;
            long[] segPayloadOffsets;
            int[] segChunks;
            if (!TryMapSegments(hive, keyOffset, vkOffset, dbOffset, actualSize, out segPayloadOffsets, out segChunks))
                return false;

            // Charge key and per-hive byte budgets only when allocating, and keep the hive byte charge even if reading fails.
            if (ownerKey != null && !ownerKey.TryConsumeValueDataBytes(actualSize))
                return false;
            if (!hive.Storage.TryConsumeBytes(actualSize))
                return false;

            var result = new byte[actualSize];
            int written = 0;
            for (int i = 0; i < segChunks.Length; i++)
            {
                if (hive.IsStopped) return false;
                if (!hive.Storage.TryReadBinsPrecharged(segPayloadOffsets[i], result, written, segChunks[i]))
                {
                    RecordDataCorrupt(hive, keyOffset, vkOffset);
                    return false;
                }
                written += segChunks[i];
            }

            data = result;
            return true;
        }

        internal static bool TryMapSegments(RegfHive hive, uint keyOffset, uint vkOffset,
            uint dbOffset, int actualSize, out long[] segPayloadOffsets, out int[] segChunks)
        {
            segPayloadOffsets = null;
            segChunks = null;
            long dbPayloadOffset, dbPayloadSize;
            if (!hive.Storage.TryReadAllocatedCellHeader(dbOffset, out dbPayloadOffset, out dbPayloadSize) ||
                dbPayloadSize < 8L)
            {
                RecordDataCorrupt(hive, keyOffset, vkOffset);
                return false;
            }

            var dbHeader = new byte[8];
            if (!hive.Storage.TryReadBins(dbPayloadOffset, dbHeader, 0, 8) ||
                dbHeader[0] != (byte)'d' || dbHeader[1] != (byte)'b')
            {
                RecordDataCorrupt(hive, keyOffset, vkOffset);
                return false;
            }

            ushort segmentCount = RegfBinary.ReadUInt16LE(dbHeader, 2);
            uint segmentListOffset = RegfBinary.ReadUInt32LE(dbHeader, 4);
            int expectedSegments = (actualSize + BigDataSegmentMaxBytes - 1) / BigDataSegmentMaxBytes;
            if (segmentCount == 0 || segmentCount != expectedSegments || segmentListOffset == dbOffset)
            {
                RecordDataCorrupt(hive, keyOffset, vkOffset);
                return false;
            }

            long listPayloadOffset, listPayloadSize;
            if (!hive.Storage.TryReadAllocatedCellHeader(segmentListOffset, out listPayloadOffset, out listPayloadSize) ||
                (long)segmentCount * 4L > listPayloadSize)
            {
                RecordDataCorrupt(hive, keyOffset, vkOffset);
                return false;
            }

            var listBytes = new byte[segmentCount * 4];
            if (!hive.Storage.TryReadBins(listPayloadOffset, listBytes, 0, listBytes.Length))
            {
                RecordDataCorrupt(hive, keyOffset, vkOffset);
                return false;
            }

            // Validate the whole segment table first (self/list refs, sort-based duplicates, allocated cell starts & sizes).
            var segOffsets = new uint[segmentCount];
            for (int i = 0; i < segmentCount; i++)
            {
                uint segOffset = RegfBinary.ReadUInt32LE(listBytes, i * 4);
                if (segOffset == dbOffset || segOffset == segmentListOffset)
                {
                    RecordDataCorrupt(hive, keyOffset, vkOffset);
                    return false;
                }
                segOffsets[i] = segOffset;
            }
            if (RegfBinary.HasDuplicateOffsets(segOffsets))
            {
                RecordDataCorrupt(hive, keyOffset, vkOffset);
                return false;
            }

            segPayloadOffsets = new long[segmentCount];
            segChunks = new int[segmentCount];
            int remaining = actualSize;
            for (int i = 0; i < segmentCount; i++)
            {
                if (hive.IsStopped) return false;
                int chunk = Math.Min(remaining, BigDataSegmentMaxBytes);
                long segPayloadOffset, segPayloadSize;
                if (!hive.Storage.TryReadAllocatedCellHeader(segOffsets[i], out segPayloadOffset, out segPayloadSize) ||
                    segPayloadSize < chunk)
                {
                    RecordDataCorrupt(hive, keyOffset, vkOffset);
                    return false;
                }
                segPayloadOffsets[i] = segPayloadOffset;
                segChunks[i] = chunk;
                remaining -= chunk;
            }
            if (remaining != 0)
            {
                RecordDataCorrupt(hive, keyOffset, vkOffset);
                return false;
            }

            return true;
        }

        private static void RecordDataCorrupt(RegfHive hive, uint keyOffset, uint vkOffset)
        {
            if (hive.IsStopped) return;
            if (hive.TryMarkValueDataDiagnosed(keyOffset, vkOffset))
                hive.RecordCorruptEntry();
        }
    }
}
