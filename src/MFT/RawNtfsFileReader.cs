using System;
using System.IO;
using System.Collections.Generic;
using System.Text;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
namespace IR_Collect.MFT
{
    // Bounded raw reader: validate listed extents before copying evidence.
    internal static class RawNtfsFileReader
    {
        // NTFS FILE record, attribute headers, and boot-sector fields.
        private const ulong FileReferenceNumberMask = 0xFFFFFFFFFFFFUL;
        private const int FileReferenceSequenceShift = 48;
        private const int RunLengthMask = 15;
        private const int RunOffsetShift = 4;
        private const int SignBit = 128;
        private const int UpdateSequenceWordSize = 2;
        private const int AttributeTypeSize = 4;
        private const uint AttributeTerminator = uint.MaxValue;
        private const uint VolumeNameDos = 0;
        private const int FileSignatureLength = 4;
        private const int FixupOffset = 4;
        private const int FixupCountOffset = 6;
        private const int MinimumFixupOffset = 8;
        private const int FileHeaderSize = 48;
        private const int FirstAttributeOffset = 20;
        private const int UsedRecordSizeOffset = 24;
        private const int RecordFlagsOffset = 0x16;
        private const int SequenceNumberOffset = 16;
        private const int RecordNumberOffset = 44;
        private const int BaseReferenceOffset = 32;
        private const int AttributeInstanceOffset = 14;
        private const int AttributeLengthOffset = 4;
        private const int AttributeFormOffset = 8;
        private const int AttributeNameLengthOffset = 9;
        private const int AttributeFlagsOffset = 0xc;
        private const int ResidentSizeOffset = 16;
        private const int ResidentValueOffset = 20;
        private const int LowestVcnOffset = 16;
        private const int HighestVcnOffset = 24;
        private const int RunListOffset = 32;
        private const int CompressionUnitOffset = 34;
        private const int AllocatedSizeOffset = 40;
        private const int DataSizeOffset = 48;
        private const int InitializedSizeOffset = 56;
        private const int BootOemOffset = 3;
        private const int BootOemLength = 8;
        private const int BootSectorSizeOffset = 11;
        private const int BootClusterSectorsOffset = 13;
        private const int BootRecordSizeOffset = 64;
        private const int BootTotalSectorsOffset = 40;
        private const int BootMftClusterOffset = 48;
        private const int BootSerialOffset = 72;
        private const int FixupStride = 512;
        private const int AttributeHeaderSize = 16;
        private const int ResidentHeaderSize = 24;
        private const int NonresidentHeaderSize = 64;
        private const int AttributeListType = 0x20;
        private const int DataAttributeType = 0x80;
        private const int UnsupportedDataFlags = 0x4001;
        private const int RecordTypeMask = 0x3;
        private const int InUseFileFlag = 1;
        private const int LargeClusterEncoding = 244;
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern uint QueryDosDevice(string name, StringBuilder target, int length);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileInformationByHandle(SafeFileHandle handle, out Info info);
        [StructLayout(LayoutKind.Sequential)] struct Info
        {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }
        internal sealed class Run
        {
            internal long Lcn, Count;
        }
        internal sealed class Data
        {
            internal byte[] Resident;
            internal List<Run> Runs;
            internal long Size, Initialized, Allocated, Highest;
        }
        static void Need(bool condition, string reason)
        {
            if (!condition) throw new IOException("Raw NTFS: " + reason);
        }
        static ushort U16(byte[] bytes, int offset)
        {
            return BitConverter.ToUInt16(bytes, offset);
        }
        static long I64(byte[] bytes, int offset)
        {
            return BitConverter.ToInt64(bytes, offset);
        }
        internal static void Fixup(byte[] record)
        {
            Need(record.Length >= FileHeaderSize && Encoding.ASCII.GetString(record, 0, FileSignatureLength) == "FILE", "invalid FILE record");
            int sector = FixupStride;
            int fixupOffset = U16(record, FixupOffset), fixupCount = U16(record, FixupCountOffset);
            Need(sector >= 512 && record.Length % sector == 0 && fixupCount == record.Length / sector + 1 && fixupOffset >= MinimumFixupOffset && fixupOffset + fixupCount * UpdateSequenceWordSize <= sector - UpdateSequenceWordSize, "invalid fixup array");
            for (int i = 1; i < fixupCount; i++)
            {
                int sectorEnd = i * sector - UpdateSequenceWordSize;
                Need(U16(record, sectorEnd) == U16(record, fixupOffset), "torn FILE record");
                record[sectorEnd] = record[fixupOffset + i * UpdateSequenceWordSize];
                record[sectorEnd + 1] = record[fixupOffset + i * UpdateSequenceWordSize + 1];
            }
        }
        internal static List<Run> Decode(byte[] bytes, int position, int end)
        {
            var runs = new List<Run>();
            long lcn = 0;
            while (position < end)
            {
                int header = bytes[position++];
                if (header == 0) return runs;
                int countBytes = header & RunLengthMask, deltaBytes = header >> RunOffsetShift;
                Need(countBytes > 0 && countBytes <= 8 && deltaBytes <= 8 && position + countBytes + deltaBytes <= end && runs.Count < 65536, "invalid or excessive runs");
                long count = 0, delta = 0;
                for (int i = 0; i < countBytes; i++) count |= (long)bytes[position++] << (8 * i);
                for (int i = 0; i < deltaBytes; i++) delta |= (long)bytes[position++] << (8 * i);
                if (deltaBytes > 0 && deltaBytes < 8 && (bytes[position - 1] & SignBit) != 0) delta |= -1L << (8 * deltaBytes);
                if (deltaBytes > 0) lcn = checked(lcn + delta);
                Need(count > 0 && lcn >= 0, "invalid run extent");
                runs.Add(new Run
                {
                    Lcn = deltaBytes == 0 ? -1 : lcn,
                    Count = count
                });
            }
            throw new IOException("Raw NTFS: unterminated run list");
        }
        internal static Data Parse(byte[] record, long cap)
        {
            Data result = null;
            int usedBytes = BitConverter.ToInt32(record, UsedRecordSizeOffset), attributeOffset = U16(record, FirstAttributeOffset);
            Need(usedBytes <= record.Length && attributeOffset >= FileHeaderSize, "invalid attribute bounds");
            while (attributeOffset <= usedBytes - AttributeTypeSize)
            {
                uint type = BitConverter.ToUInt32(record, attributeOffset);
                if (type == AttributeTerminator)
                {
                    Need(result != null, "missing unnamed DATA");
                    return result;
                }
                Need(attributeOffset <= usedBytes - AttributeHeaderSize, "short attribute");
                int attributeLength = BitConverter.ToInt32(record, attributeOffset + AttributeLengthOffset);
                Need(attributeLength >= ResidentHeaderSize && attributeLength <= usedBytes - attributeOffset, "invalid attribute length");
                Need(type != AttributeListType, "ATTRIBUTE_LIST unsupported");
                if (type == DataAttributeType && record[attributeOffset + AttributeNameLengthOffset] == 0)
                {
                    Need(result == null, "multiple DATA extents unsupported");
                    Need((U16(record, attributeOffset + AttributeFlagsOffset) & UnsupportedDataFlags) == 0, "compressed/encrypted DATA unsupported");
                    result = new Data();
                    if (record[attributeOffset + AttributeFormOffset] == 0)
                    {
                        int size = BitConverter.ToInt32(record, attributeOffset + ResidentSizeOffset), start = U16(record, attributeOffset + ResidentValueOffset);
                        Need(size >= 0 && size <= cap && start >= ResidentHeaderSize && start <= attributeLength - size, "resident size cap or bounds");
                        result.Resident = new byte[size];
                        Array.Copy(record, attributeOffset + start, result.Resident, 0, size);
                        result.Size = result.Initialized = size;
                    }
                    else
                    {
                        Need(attributeLength >= NonresidentHeaderSize && I64(record, attributeOffset + LowestVcnOffset) == 0 && U16(record, attributeOffset + CompressionUnitOffset) == 0, "split/compressed DATA unsupported");
                        result.Allocated = I64(record, attributeOffset + AllocatedSizeOffset);
                        result.Highest = I64(record, attributeOffset + HighestVcnOffset);
                        result.Size = I64(record, attributeOffset + DataSizeOffset);
                        result.Initialized = I64(record, attributeOffset + InitializedSizeOffset);
                        Need(result.Highest >= 0 && result.Highest < long.MaxValue && result.Allocated >= result.Size && result.Size >= 0 && result.Size <= cap && result.Initialized >= 0 && result.Initialized <= result.Size, "DATA size cap or bounds");
                        int start = U16(record, attributeOffset + RunListOffset);
                        Need(start >= NonresidentHeaderSize && start < attributeLength, "invalid run offset");
                        result.Runs = Decode(record, attributeOffset + start, attributeOffset + attributeLength);
                    }
                }
                attributeOffset += attributeLength;
            }
            throw new IOException("Raw NTFS: missing attribute terminator");
        }
        // The synthetic record contains only the bounded attribute and a terminator.
        // Rebase VCNs and clear continuation sizes so Parse can reuse DATA validation;
        // Resolve validates original VCN continuity and whole-stream sizes afterwards.
        static Data AttributeData(byte[] record, int offset, long cap, out long lowest)
        {
            int length = BitConverter.ToInt32(record, offset + AttributeLengthOffset);
            byte[] single = new byte[FileHeaderSize + length + 4];
            Array.Copy(record, offset, single, FileHeaderSize, length);
            BitConverter.GetBytes((ushort)FileHeaderSize).CopyTo(single, FirstAttributeOffset);
            BitConverter.GetBytes(single.Length).CopyTo(single, UsedRecordSizeOffset);
            BitConverter.GetBytes((uint)DataAttributeType).CopyTo(single, FileHeaderSize);
            BitConverter.GetBytes(uint.MaxValue).CopyTo(single, FileHeaderSize + length);
            Need(single[FileHeaderSize + AttributeFormOffset] == 0 || length >= NonresidentHeaderSize, "short nonresident attribute");
            lowest = single[FileHeaderSize + AttributeFormOffset] == 0 ? 0 : I64(single, FileHeaderSize + LowestVcnOffset);
            Need(lowest >= 0, "negative lowest VCN");
            if (single[FileHeaderSize + AttributeFormOffset] != 0)
            {
                long highest = I64(single, FileHeaderSize + HighestVcnOffset);
                Need(highest >= lowest, "invalid VCN range");
                BitConverter.GetBytes(0L).CopyTo(single, FileHeaderSize + LowestVcnOffset);
                BitConverter.GetBytes(highest - lowest).CopyTo(single, FileHeaderSize + HighestVcnOffset);
                if (lowest != 0)
                {
                    BitConverter.GetBytes(0L).CopyTo(single, FileHeaderSize + AllocatedSizeOffset);
                    BitConverter.GetBytes(0L).CopyTo(single, FileHeaderSize + DataSizeOffset);
                    BitConverter.GetBytes(0L).CopyTo(single, FileHeaderSize + InitializedSizeOffset);
                }
            }
            return Parse(single, cap);
        }
        static List<int> Attributes(byte[] record)
        {
            Need(record.Length >= FileHeaderSize, "short record");
            int used = BitConverter.ToInt32(record, UsedRecordSizeOffset), offset = U16(record, FirstAttributeOffset);
            Need(used <= record.Length && offset >= FileHeaderSize, "invalid attribute bounds");
            var offsets = new List<int>();
            while (offset <= used - AttributeTypeSize)
            {
                if (BitConverter.ToUInt32(record, offset) == uint.MaxValue) return offsets;
                Need(offset <= used - ResidentHeaderSize, "short attribute");
                int length = BitConverter.ToInt32(record, offset + AttributeLengthOffset);
                Need(length >= ResidentHeaderSize && length <= used - offset, "invalid attribute length");
                offsets.Add(offset);
                offset += length;
            }
            throw new IOException("Raw NTFS: missing attribute terminator");
        }
        internal static Data Resolve(byte[] record, ulong reference, long cap,
            Func<long, int, byte[]> read, Func<ulong, byte[]> readRecord, int cluster, long volumeBytes,
            Action<Data> progress)
        {
            byte[] list = null;
            foreach (int offset in Attributes(record))
                if (BitConverter.ToUInt32(record, offset) == AttributeListType)
                {
                    Need(list == null && record[offset + AttributeNameLengthOffset] == 0, "duplicate/named ATTRIBUTE_LIST");
                    long low;
                    Data value = AttributeData(record, offset, 262144, out low);
                    Need(low == 0 && value.Initialized == value.Size, "split/uninitialized ATTRIBUTE_LIST");
                    ValidateRuns(value, cluster, volumeBytes);
                    list = ReadData(read, value, 0, (int)value.Size, cluster);
                }
            if (list == null) return Parse(record, cap);
            var entries = new List<Tuple<long, ulong, ushort>>();
            var identities = new HashSet<string>();
            int cursor = 0, count = 0;
            while (cursor < list.Length)
            {
                Need(++count <= 4096 && cursor <= list.Length - 26, "ATTRIBUTE_LIST entry bounds");
                int length = U16(list, cursor + 4);
                Need(length >= 26 && length % 8 == 0 && length <= list.Length - cursor, "ATTRIBUTE_LIST entry length/alignment");
                int nameLength = list[cursor + 6], nameOffset = list[cursor + 7];
                Need(nameLength == 0 || (nameOffset >= 26 && nameOffset + nameLength * 2 <= length), "ATTRIBUTE_LIST name bounds");
                if (BitConverter.ToUInt32(list, cursor) == DataAttributeType && nameLength == 0)
                {
                    long low = I64(list, cursor + 8);
                    ulong target = BitConverter.ToUInt64(list, cursor + 16);
                    ushort instance = U16(list, cursor + 24);
                    Need(low >= 0 && identities.Add(target.ToString() + ":" + instance), "duplicate/cyclic DATA entry");
                    entries.Add(Tuple.Create(low, target, instance));
                }
                cursor += length;
            }
            entries.Sort(delegate(Tuple<long, ulong, ushort> a, Tuple<long, ulong, ushort> b) { return a.Item1.CompareTo(b.Item1); });
            var records = new Dictionary<ulong, byte[]>();
            records.Add(reference, record);
            var recordNumbers = new HashSet<ulong>();
            recordNumbers.Add(reference & FileReferenceNumberMask);
            Data merged = null;
            long next = 0;
            foreach (var entry in entries)
            {
                Need(entry.Item1 == next, "non-contiguous DATA extents");
                byte[] target;
                if (!records.TryGetValue(entry.Item2, out target))
                {
                    Need(records.Count <= 512, "extension record cap");
                    Need(recordNumbers.Add(entry.Item2 & FileReferenceNumberMask), "cyclic record reference");
                    target = readRecord(entry.Item2);
                    Fixup(target);
                    records.Add(entry.Item2, target);
                }
                Need((U16(target, RecordFlagsOffset) & RecordTypeMask) == InUseFileFlag
                    && U16(target, SequenceNumberOffset) == (ushort)(entry.Item2 >> FileReferenceSequenceShift)
                    && BitConverter.ToUInt32(target, RecordNumberOffset) == (entry.Item2 & FileReferenceNumberMask)
                    && BitConverter.ToUInt64(target, BaseReferenceOffset) == (entry.Item2 == reference ? 0UL : reference),
                    "wrong DATA record base/reference");
                Data extent = null;
                foreach (int offset in Attributes(target))
                    if (BitConverter.ToUInt32(target, offset) == DataAttributeType && target[offset + AttributeNameLengthOffset] == 0 && U16(target, offset + AttributeInstanceOffset) == entry.Item3)
                    {
                        Need(extent == null, "duplicate attribute instance");
                        long low;
                        extent = AttributeData(target, offset, cap, out low);
                        Need(low == entry.Item1, "DATA entry VCN mismatch");
                    }
                Need(extent != null, "missing listed DATA extent");
                if (extent.Resident != null)
                {
                    Need(entries.Count == 1 && entry.Item1 == 0, "mixed/resident DATA extents");
                    int dataCount = 0;
                    foreach (int offset in Attributes(target))
                        if (BitConverter.ToUInt32(target, offset) == DataAttributeType && target[offset + AttributeNameLengthOffset] == 0) dataCount++;
                    Need(dataCount == 1, "multiple resident DATA attributes");
                    return extent;
                }
                // Extent zero carries whole-stream allocation, not its local run size.
                long allocation = extent.Allocated;
                extent.Allocated = 0;
                ValidateRuns(extent, cluster, volumeBytes);
                extent.Allocated = allocation;
                next = checked(next + extent.Highest + 1);
                if (merged == null) merged = extent;
                else merged.Runs.AddRange(extent.Runs);
                Need(merged.Runs.Count <= 65536, "merged run cap");
                merged.Highest = next - 1;
                if (progress != null) progress(merged);
            }
            Need(merged != null, "missing listed DATA");
            ValidateRuns(merged, cluster, volumeBytes);
            return merged;
        }
        internal static void ValidateRuns(Data data, int cluster, long volumeBytes)
        {
            if (data.Resident != null) return;
            long total = 0;
            foreach (Run run in data.Runs)
            {
                Need(run.Count <= long.MaxValue - total, "run total overflow");
                total += run.Count;
                Need(run.Lcn < 0 || (run.Lcn <= volumeBytes / cluster && run.Count <= volumeBytes / cluster - run.Lcn), "run outside volume");
            }
            Need(total == data.Highest + 1 && total >= data.Allocated / cluster + (data.Allocated % cluster == 0 ? 0 : 1), "VCN range mismatch");
        }
        internal static byte[] ReadData(Func<long, int, byte[]> read, Data data, long offset, int count, int cluster)
        {
            Need(offset >= 0 && count >= 0 && offset <= data.Size - count, "read outside DATA");
            byte[] output = new byte[count];
            if (data.Resident != null)
            {
                Array.Copy(data.Resident, (int)offset, output, 0, count);
                return output;
            }
            long cursor = 0;
            int done = 0;
            foreach (Run run in data.Runs)
            {
                long length = checked(run.Count * cluster), end = checked(cursor + length);
                if (offset < end && done < count)
                {
                    long within = offset - cursor;
                    int take = (int)Math.Min(count - done, end - offset);
                    int actual = (int)Math.Max(0, Math.Min(take, data.Initialized - offset));
                    if (run.Lcn >= 0 && actual > 0)
                    {
                        byte[] chunk = read(checked(run.Lcn * cluster + within), actual);
                        Need(chunk.Length == actual, "short volume read");
                        Array.Copy(chunk, 0, output, done, actual);
                    }
                    done += take;
                    offset += take;
                }
                cursor = end;
                if (done == count) return output;
            }
            Need(done == count, "incomplete DATA runs");
            return output;
        }
        private static string ValidateSource(ref string source)
        {
            Need(new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator), "administrator required");
            Need(source.Length >= 3 && source[1] == ':' && source[2] == '\\' && source.IndexOf(':', 2) < 0, "local absolute path required");
            source = Path.GetFullPath(source);
            string root = Path.GetPathRoot(source);
            var target = new StringBuilder(32768);
            Need(QueryDosDevice(root.Substring(0, 2), target, target.Capacity) != 0 && target.ToString().StartsWith(@"\Device\HarddiskVolume", StringComparison.OrdinalIgnoreCase), "redirected/subst volume refused");
            var drive = new DriveInfo(root);
            Need(drive.DriveType == DriveType.Fixed && drive.DriveFormat == "NTFS", "fixed NTFS volume required");
            return root;
        }
        private static void CopyData(string destination, Func<long, int, byte[]> read, Data data, int cluster)
        {
            using (var output = new FileStream(destination, FileMode.Create, FileAccess.Write))
            for (long offset = 0; offset < data.Size; )
            {
                int count = (int)Math.Min(65536, data.Size - offset);
                byte[] bytes = ReadData(read, data, offset, count, cluster);
                output.Write(bytes, 0, count);
                offset += count;
            }
        }
        // NTFS boot sector geometry; alignment changes only after validation.
        private static byte[] ReadBootSector(Func<long, int, byte[]> read, ref int alignment, ref long volumeBytes, out int sector, out int cluster, out int code)
        {
            byte[] boot = read(0, 4096);
            Need(Encoding.ASCII.GetString(boot, BootOemOffset, BootOemLength) == "NTFS    ", "invalid NTFS boot sector");
            Need(boot[BootClusterSectorsOffset] < LargeClusterEncoding, "large cluster encoding unsupported");
            sector = U16(boot, BootSectorSizeOffset);
            cluster = checked(sector * boot[BootClusterSectorsOffset]);
            code = (sbyte)boot[BootRecordSizeOffset];
            Need(sector >= 512 && sector <= 4096 && (sector & (sector - 1)) == 0 && cluster > 0 && cluster <= 2097152 && code != 0 && code >= -16, "invalid geometry");
            alignment = sector;
            long declaredBytes = checked(I64(boot, BootTotalSectorsOffset) * sector);
            Need(declaredBytes > 0 && declaredBytes <= volumeBytes, "boot geometry exceeds volume");
            volumeBytes = declaredBytes;
            return boot;
        }
        // Resolve the file reference through the unnamed DATA of $MFT.
        private static byte[] ReadFileRecord(Func<long, int, byte[]> read, byte[] boot, Info info, int sector, int cluster, int code, long volumeBytes, out Data mft)
        {
            int recordSize = code < 0 ? 1 << -code : checked(code * cluster);
            Need(recordSize >= 512 && recordSize <= 65536, "invalid record size");
            byte[] zero = read(checked(I64(boot, BootMftClusterOffset) * cluster), recordSize);
            Fixup(zero);
            Data available = null;
            ulong zeroReference = (ulong)U16(zero, SequenceNumberOffset) << FileReferenceSequenceShift;
            Need(BitConverter.ToUInt32(zero, RecordNumberOffset) == 0
                && (U16(zero, RecordFlagsOffset) & RecordTypeMask) == InUseFileFlag
                && BitConverter.ToUInt64(zero, BaseReferenceOffset) == 0, "invalid MFT base identity");
            // Seed the bootstrap with the base record DATA extent, then grow in VCN order.
            foreach (int offset in Attributes(zero))
            {
                if (BitConverter.ToUInt32(zero, offset) == DataAttributeType && zero[offset + AttributeNameLengthOffset] == 0)
                {
                    long low;
                    Data seed = AttributeData(zero, offset, long.MaxValue, out low);
                    if (low == 0)
                    {
                        Need(available == null && seed.Resident == null, "duplicate/resident MFT seed");
                        long allocation = seed.Allocated;
                        seed.Allocated = 0; // Whole-stream allocation can exceed this bootstrap extent.
                        ValidateRuns(seed, cluster, volumeBytes);
                        seed.Allocated = allocation;
                        available = seed;
                    }
                }
            }
            mft = Resolve(zero, zeroReference, long.MaxValue, read, delegate(ulong target)
            {
                Need(available != null, "MFT bootstrap extent unavailable");
                return ReadData(read, available, checked((long)(target & FileReferenceNumberMask) * recordSize), recordSize, cluster);
            }, cluster, volumeBytes, delegate(Data partial) { available = partial; });
            ValidateRuns(mft, cluster, volumeBytes);
            ulong reference = ((ulong)info.IndexHigh << 32) | info.IndexLow;
            long number = (long)(reference & FileReferenceNumberMask);
            byte[] record = ReadData(read, mft, checked(number * recordSize), recordSize, cluster);
            Fixup(record);
            Need((U16(record, RecordFlagsOffset) & RecordTypeMask) == InUseFileFlag && U16(record, SequenceNumberOffset) == (ushort)(reference >> FileReferenceSequenceShift), "stale or non-file record");
            Need(BitConverter.ToUInt32(record, RecordNumberOffset) == number, "record number mismatch");
            return record;
        }
        internal static void Copy(string source, string destination, long cap = 1073741824L)
        {
            string root = ValidateSource(ref source);
            string openStatus;
            using (var handle = Collectors.SystemCollector.OpenModuleMetadata(source, out openStatus))
            {
                Info info = new Info();
                Need(handle != null && !handle.IsInvalid && GetFileInformationByHandle(handle, out info), "cannot resolve file record: " + openStatus);
                using (var disk = new RawDiskReader(root.Substring(0, 1)))
                {
                    int alignment = 4096;
                    long volumeBytes = disk.GetLength();
                    Need(volumeBytes >= alignment, "volume too small for boot read");
                    Func<long, int, byte[]> read = delegate(long offset, int count)
                    {
                        // Raw volume reads must be sector aligned, including resident-sized requests.
                        Need(offset >= 0 && count >= 0 && offset <= volumeBytes - count, "read outside volume");
                        long start = offset / alignment * alignment;
                        int length = checked((int)(((offset - start + count + alignment - 1) / alignment) * alignment));
                        Need(start <= volumeBytes - length, "aligned read outside volume");
                        byte[] block = new byte[length];
                        disk.Seek(start);
                        Need(disk.Read(block, 0, length) == length, "short volume read");
                        byte[] bytes = new byte[count];
                        Array.Copy(block, (int)(offset - start), bytes, 0, count);
                        return bytes;
                    };
                    int sector, cluster, code;
                    byte[] boot = ReadBootSector(read, ref alignment, ref volumeBytes, out sector, out cluster, out code);
                    Need(info.Volume == BitConverter.ToUInt32(boot, BootSerialOffset), "volume identity mismatch");
                    var finalPath = new StringBuilder(32768);
                    uint finalLength = NativeMethods.GetFinalPathNameByHandleW(handle, finalPath, (uint)finalPath.Capacity, VolumeNameDos);
                    Need(finalLength > 0 && finalLength < finalPath.Capacity && string.Equals(Collectors.SystemCollector.NormalizeObservedModulePath(finalPath.ToString()), source, StringComparison.OrdinalIgnoreCase), "source identity mismatch");
                    Data mft;
                    byte[] record = ReadFileRecord(read, boot, info, sector, cluster, code, volumeBytes, out mft);
                    int recordSize = record.Length;
                    ulong reference = ((ulong)info.IndexHigh << 32) | info.IndexLow;
                    Data data = Resolve(record, reference, cap, read, delegate(ulong target)
                    { return ReadData(read, mft, checked((long)(target & FileReferenceNumberMask) * recordSize), recordSize, cluster); }, cluster, volumeBytes, null);
                    ValidateRuns(data, cluster, volumeBytes);
                    Need(((ulong)info.SizeHigh << 32 | info.SizeLow) == (ulong)data.Size, "file size mismatch");
                    CopyData(destination, read, data, cluster);
                }
            }
        }
    }
}
