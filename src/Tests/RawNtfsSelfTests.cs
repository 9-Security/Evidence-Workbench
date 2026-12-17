#if INCLUDE_TESTS
using System;
using System.IO;
using System.Reflection;
using System.Text;
using IR_Collect.MFT;

namespace IR_Collect.Tests
{
    internal static class RawNtfsSelfTests
    {
        private const int FirstAttribute = 80;
        private const int FirstAttributeOffset = 20;
        private const int UsedSizeOffset = 24;
        private const int AttributeLengthOffset = 4;
        private const int FormOffset = 8;
        private const int FlagsOffset = 12;
        private const int LowestVcnOffset = 16;
        private const int HighestVcnOffset = 24;
        private const int RunOffset = 32;
        private const int AllocatedOffset = 40;
        private const int SizeOffset = 48;
        private const int InitializedOffset = 56;
        private const int NonresidentHeader = 64;
        private const int ResidentHeader = 24;
        private const int ResidentSizeOffset = 16;
        private const int ResidentValueOffset = 20;
        private const int BootOemOffset = 3;
        private const int DataType = 0x80;
        private const int AttributeListType = 0x20;
        private const int CompressedFlag = 1;
        private const int EncryptedFlag = 0x4000;
        private const int UsaOffsetField = 4;
        private const int UsaCountField = 6;
        private const int UsaOffset = 48;
        private const int FixupStride = 512;
        private const int ClusterSize = 4096;
        private const int BootSectorSizeOffset = 11;
        private const int BootClusterOffset = 13;
        private const int BootTotalSectorsOffset = 40;
        private const int BootRecordSizeOffset = 64;

        private static void Put32(byte[] bytes, int offset, int value)
        {
            Array.Copy(BitConverter.GetBytes(value), 0, bytes, offset, 4);
        }

        private static void Put64(byte[] bytes, int offset, long value)
        {
            Array.Copy(BitConverter.GetBytes(value), 0, bytes, offset, 8);
        }

        private static void Put16(byte[] bytes, int offset, ushort value)
        {
            Array.Copy(BitConverter.GetBytes(value), 0, bytes, offset, 2);
        }

        // A single unnamed DATA attribute followed by the NTFS end marker.
        private static byte[] Record(bool nonresident)
        {
            byte[] record = new byte[1024];
            Put16(record, FirstAttributeOffset, FirstAttribute);
            int length = nonresident ? 72 : 32;
            Put32(record, UsedSizeOffset, FirstAttribute + length + 4);
            Put32(record, FirstAttribute, DataType);
            Put32(record, FirstAttribute + AttributeLengthOffset, length);
            Put32(record, FirstAttribute + length, -1);
            if (nonresident)
            {
                record[FirstAttribute + FormOffset] = 1;
                Put16(record, FirstAttribute + RunOffset, NonresidentHeader);
                Put64(record, FirstAttribute + HighestVcnOffset, 1);
                Put64(record, FirstAttribute + AllocatedOffset, 8192);
                Put64(record, FirstAttribute + SizeOffset, 8192);
                Put64(record, FirstAttribute + InitializedOffset, 8192);
                byte[] runs = { 0x11, 2, 5, 0 };
                Array.Copy(runs, 0, record, FirstAttribute + NonresidentHeader, runs.Length);
            }
            else
            {
                Put32(record, FirstAttribute + ResidentSizeOffset, 3);
                Put16(record, FirstAttribute + ResidentValueOffset, ResidentHeader);
                record[FirstAttribute + ResidentHeader] = 1;
                record[FirstAttribute + ResidentHeader + 1] = 2;
                record[FirstAttribute + ResidentHeader + 2] = 3;
            }
            return record;
        }

        private static void Check(bool condition, string name)
        {
            if (!condition) throw new Exception(name);
        }

        private static void Refuses(Action action, string name)
        {
            try { action(); }
            catch (IOException) { return; }
            throw new Exception("Expected raw NTFS refusal: " + name);
        }

        private static void Overflows(Action action, string name)
        {
            try { action(); }
            catch (OverflowException) { return; }
            throw new Exception("Expected checked overflow: " + name);
        }

        private static void TestFixups(int length, int sector)
        {
            byte[] record = new byte[length];
            Encoding.ASCII.GetBytes("FILE").CopyTo(record, 0);
            Put16(record, UsaOffsetField, UsaOffset);
            Put16(record, UsaCountField, (ushort)(length / FixupStride + 1));
            Put16(record, UsaOffset, 0xABCD);
            for (int i = 1; i <= length / FixupStride; i++)
            {
                Put16(record, UsaOffset + i * 2, (ushort)(0x1200 + i));
                Put16(record, i * FixupStride - 2, 0xABCD);
            }
            byte[] torn = (byte[])record.Clone();
            torn[length - 2] ^= 1;
            Refuses(delegate { RawNtfsFileReader.Fixup(torn); }, "torn record");
            RawNtfsFileReader.Fixup(record);
            for (int i = 1; i <= length / FixupStride; i++)
                Check(BitConverter.ToUInt16(record, i * FixupStride - 2) == 0x1200 + i, "USA replacement");
        }

        private static void TestParse()
        {
            byte[] resident = Record(false);
            var data = RawNtfsFileReader.Parse(resident, 3);
            Check(data.Resident.Length == 3 && data.Resident[2] == 3, "resident DATA");
            Refuses(delegate { RawNtfsFileReader.Parse(resident, 2); }, "resident cap");
            foreach (ushort flag in new ushort[] { CompressedFlag, EncryptedFlag })
            {
                byte[] record = Record(true);
                Put16(record, FirstAttribute + FlagsOffset, flag);
                Refuses(delegate { RawNtfsFileReader.Parse(record, 8192); }, "DATA flags");
            }
            int[] offsets = { LowestVcnOffset, InitializedOffset, AllocatedOffset, HighestVcnOffset, SizeOffset };
            long[] values = { 1, 8193, 8191, long.MaxValue, long.MaxValue };
            for (int i = 0; i < offsets.Length; i++)
            {
                byte[] record = Record(true);
                Put64(record, FirstAttribute + offsets[i], values[i]);
                Refuses(delegate { RawNtfsFileReader.Parse(record, 8192); }, "nonresident bounds");
            }
            byte[] list = Record(false);
            Put32(list, FirstAttribute, AttributeListType);
            Refuses(delegate { RawNtfsFileReader.Parse(list, 8192); }, "ATTRIBUTE_LIST");
            byte[] valid = Record(true);
            data = RawNtfsFileReader.Parse(valid, 8192);
            RawNtfsFileReader.ValidateRuns(data, ClusterSize, 8 * ClusterSize);
            Refuses(delegate { RawNtfsFileReader.ValidateRuns(data, ClusterSize, 6 * ClusterSize); }, "LCN beyond volume");
            Put64(valid, FirstAttribute + HighestVcnOffset, 0);
            data = RawNtfsFileReader.Parse(valid, 8192);
            Refuses(delegate { RawNtfsFileReader.ValidateRuns(data, ClusterSize, 8 * ClusterSize); }, "VCN/run total mismatch");
        }

        private static void TestRuns()
        {
            byte[] encoded = { 0x11, 1, 2, 0x01, 1, 0x11, 1, 1, 0 };
            var runs = RawNtfsFileReader.Decode(encoded, 0, encoded.Length);
            Check(runs.Count == 3 && runs[1].Lcn == -1 && runs[2].Lcn == 3, "sparse runs");
            byte[] volume = new byte[32];
            volume[8] = 42;
            volume[12] = 99;
            var data = new RawNtfsFileReader.Data { Runs = runs, Size = 10, Initialized = 9 };
            byte[] output = RawNtfsFileReader.ReadData(delegate(long offset, int count)
            {
                byte[] bytes = new byte[count];
                Array.Copy(volume, (int)offset, bytes, 0, count);
                return bytes;
            }, data, 0, 10, 4);
            Check(output[0] == 42 && output[4] == 0 && output[8] == 99 && output[9] == 0, "sparse and initialized bytes");
            Refuses(delegate { RawNtfsFileReader.Decode(new byte[] { 0x11, 1 }, 0, 2); }, "truncated run");
            byte[] overflow = { 0x81, 1, 255, 255, 255, 255, 255, 255, 255, 127, 0x11, 1, 1, 0 };
            Overflows(delegate { RawNtfsFileReader.Decode(overflow, 0, overflow.Length); }, "LCN addition");
            runs[0].Count = long.MaxValue;
            Refuses(delegate { RawNtfsFileReader.ValidateRuns(data, 1, long.MaxValue); }, "extent outside volume");
            runs[0].Lcn = -1;
            Refuses(delegate { RawNtfsFileReader.ValidateRuns(data, 1, long.MaxValue); }, "run total overflow");
            Overflows(delegate { RawNtfsFileReader.ReadData(null, data, 0, 1, ClusterSize); }, "run byte length");
        }

        // Exercise the production boot parser without exposing a new production API.
        private static void TestBoot(byte clusterByte, long sectors, bool overflow)
        {
            byte[] boot = new byte[4096];
            Encoding.ASCII.GetBytes("NTFS    ").CopyTo(boot, BootOemOffset);
            Put16(boot, BootSectorSizeOffset, 512);
            boot[BootClusterOffset] = clusterByte;
            boot[BootRecordSizeOffset] = 0xF6;
            Put64(boot, BootTotalSectorsOffset, sectors);
            Func<long, int, byte[]> read = delegate(long offset, int count) { return boot; };
            MethodInfo method = typeof(RawNtfsFileReader).GetMethod("ReadBootSector", BindingFlags.NonPublic | BindingFlags.Static);
            Check(method != null, "boot parser available");
            Action invoke = delegate
            {
                try { method.Invoke(null, new object[] { read, 4096, long.MaxValue, 0, 0, 0 }); }
                catch (TargetInvocationException error) { throw error.InnerException; }
            };
            if (overflow) Overflows(invoke, "boot volume size");
            else Refuses(invoke, "large cluster encoding");
        }

        private static void TestAttributeList()
        {
            byte[] root = Record(false);
            Put16(root, 16, 1); Put16(root, 22, 1);
            Put32(root, FirstAttribute, AttributeListType);
            Put32(root, FirstAttribute + 4, 88);
            Put32(root, FirstAttribute + 16, 64);
            Put32(root, UsedSizeOffset, FirstAttribute + 92);
            Put32(root, FirstAttribute + 88, -1);
            byte[][] extensions = { Record(true), Record(true) };
            for (int i = 0; i < 2; i++)
            {
                int e = FirstAttribute + 24 + i * 32;
                Put32(root, e, DataType); Put16(root, e + 4, 32);
                Put64(root, e + 8, i * 2); Put64(root, e + 16, (1L << 48) | (uint)(i + 1));
                byte[] r = extensions[i];
                Encoding.ASCII.GetBytes("FILE").CopyTo(r, 0);
                Put16(r, 4, 48); Put16(r, 6, 3); Put16(r, 48, 123);
                Put16(r, 510, 123); Put16(r, 1022, 123);
                Put16(r, 16, 1); Put16(r, 22, 1); Put64(r, 32, 1L << 48); Put32(r, 44, i + 1);
                Put64(r, FirstAttribute + 16, i * 2); Put64(r, FirstAttribute + 24, i * 2 + 1);
                if (i == 0) { Put64(r, FirstAttribute + 40, 16384); Put64(r, FirstAttribute + 48, 16384); Put64(r, FirstAttribute + 56, 16384); }
            }
            Func<byte[], RawNtfsFileReader.Data> resolve = delegate(byte[] b)
            {
                return RawNtfsFileReader.Resolve(b, 1UL << 48, 16384, delegate(long o, int n)
                { byte[] value = new byte[n]; Array.Copy(root, FirstAttribute + 24, value, 0, n); return value; },
                delegate(ulong r) { return (byte[])extensions[(int)(r & 0xFFFF) - 1].Clone(); }, ClusterSize, 16 * ClusterSize, null);
            };
            Check(resolve(root).Runs.Count == 2, "listed extents merged");
            byte[] bad = (byte[])root.Clone(); Put64(bad, FirstAttribute + 24 + 32 + 8, 3);
            Refuses(delegate { resolve(bad); }, "extent gap");
            bad = (byte[])root.Clone(); Put64(bad, FirstAttribute + 24 + 32 + 8, 1);
            Refuses(delegate { resolve(bad); }, "extent overlap");
            bad = (byte[])root.Clone(); Put64(bad, FirstAttribute + 24 + 32 + 16, (1L << 48) | 1);
            Refuses(delegate { resolve(bad); }, "duplicate entry");
            Put16(bad, FirstAttribute + 24 + 32 + 24, 1);
            Refuses(delegate { resolve(bad); }, "repeated extension different instance");
            foreach (ushort length in new ushort[] { 24, 31, 65528 })
            { bad = (byte[])root.Clone(); Put16(bad, FirstAttribute + 24 + 4, length); Refuses(delegate { resolve(bad); }, "entry bounds"); }
            Put64(extensions[1], 32, 2L << 48);
            Refuses(delegate { resolve(root); }, "wrong base");
            Put64(extensions[1], 32, 1L << 48);
            byte[] residentRoot = Record(false);
            Put16(residentRoot, 16, 1); Put16(residentRoot, 22, 1);
            int listOffset = FirstAttribute + 32;
            Array.Copy(root, FirstAttribute, residentRoot, listOffset, 56);
            Put32(residentRoot, listOffset + 4, 56);
            Put32(residentRoot, listOffset + 16, 32);
            Put64(residentRoot, listOffset + 24 + 16, 1L << 48);
            Put32(residentRoot, listOffset + 56, -1);
            Put32(residentRoot, UsedSizeOffset, listOffset + 60);
            Check(resolve(residentRoot).Resident.Length == 3, "resident listed DATA");
            byte[] multiple = (byte[])residentRoot.Clone();
            Put32(multiple, listOffset + 4, 88);
            Put32(multiple, listOffset + 16, 64);
            Entry(multiple, listOffset + 56, 2, 1);
            Put32(multiple, listOffset + 88, -1);
            Put32(multiple, UsedSizeOffset, listOffset + 92);
            Refuses(delegate { resolve(multiple); }, "resident DATA plus second listed DATA");
            Put32(residentRoot, 44, 7);
            Refuses(delegate { resolve(residentRoot); }, "cached record zero identity");
            Put32(residentRoot, 44, 0);
            Put16(residentRoot, 22, 3);
            Refuses(delegate { resolve(residentRoot); }, "record zero directory");
            byte[] nonresident = Record(true); Put32(nonresident, FirstAttribute, AttributeListType);
            Put64(nonresident, FirstAttribute + 24, 1);
            Put64(nonresident, FirstAttribute + 48, 64); Put64(nonresident, FirstAttribute + 56, 64);
            Check(resolve(nonresident).Runs.Count == 2, "nonresident list");
        }

        private static void Seal(byte[] r, int number, long basis)
        {
            Encoding.ASCII.GetBytes("FILE").CopyTo(r, 0);
            Put16(r, 4, 48); Put16(r, 6, (ushort)(r.Length / 512 + 1));
            Put16(r, 16, 1); Put16(r, 22, 1); Put64(r, 32, basis); Put32(r, 44, number);
            Put16(r, 48, 123);
            for (int i = 1; i <= r.Length / 512; i++)
            {
                Put16(r, 48 + i * 2, BitConverter.ToUInt16(r, i * 512 - 2));
                Put16(r, i * 512 - 2, 123);
            }
        }

        private static void Entry(byte[] r, int p, long low, int number)
        {
            Put32(r, p, DataType); Put16(r, p + 4, 32);
            Put64(r, p + 8, low); Put64(r, p + 16, (1L << 48) | (uint)number);
        }

        private static void TestMergedCap()
        {
            // Each extent is below the individual run limit; only their sum exceeds it.
            const int count = 256, runs = 257;
            byte[] root = new byte[16384];
            Put16(root, 20, FirstAttribute); Put16(root, 16, 1); Put16(root, 22, 1);
            Put32(root, FirstAttribute, AttributeListType);
            Put32(root, FirstAttribute + 4, 24 + count * 32);
            Put32(root, FirstAttribute + 16, count * 32); Put16(root, FirstAttribute + 20, 24);
            Put32(root, 24, FirstAttribute + 24 + count * 32 + 4);
            Put32(root, FirstAttribute + 24 + count * 32, -1);
            for (int i = 0; i < count; i++) Entry(root, FirstAttribute + 24 + i * 32, i * runs, i + 1);
            int reads = 0;
            try
            {
                RawNtfsFileReader.Resolve(root, 1UL << 48, long.MaxValue, null, delegate(ulong reference)
                {
                    int n = (int)(reference & 0xFFFF);
                    byte[] r = new byte[2048]; Array.Copy(Record(true), r, 1024);
                    Put32(r, FirstAttribute + 4, 840); Put32(r, 24, FirstAttribute + 844);
                    Put32(r, FirstAttribute + 840, -1);
                    Put64(r, FirstAttribute + 16, (n - 1) * runs);
                    Put64(r, FirstAttribute + 24, n * runs - 1);
                    long size = (long)count * runs * ClusterSize;
                    Put64(r, FirstAttribute + 40, size); Put64(r, FirstAttribute + 48, size);
                    Put64(r, FirstAttribute + 56, size);
                    for (int j = 0; j < runs; j++)
                    {
                        int p = FirstAttribute + 64 + j * 3;
                        r[p] = 0x11; r[p + 1] = 1; r[p + 2] = 1;
                    }
                    r[FirstAttribute + 64 + runs * 3] = 0;
                    Seal(r, n, 1L << 48); reads++; return r;
                }, ClusterSize, 100000L * ClusterSize, null);
            }
            catch (IOException error)
            {
                Check(reads == count && error.Message.Contains("merged run cap"), "merged cap refusal reason");
                return;
            }
            throw new Exception("Expected merged run cap refusal");
        }

        private static void TestBootstrap()
        {
            byte[] zero = Record(true);
            Put64(zero, FirstAttribute + 40, 16384); Put64(zero, FirstAttribute + 48, 16384);
            Put64(zero, FirstAttribute + 56, 16384);
            int list = FirstAttribute + 72;
            Put32(zero, list, AttributeListType); Put32(zero, list + 4, 88);
            Put32(zero, list + 16, 64); Put16(zero, list + 20, 24);
            Entry(zero, list + 24, 0, 0); Entry(zero, list + 56, 2, 1);
            Put32(zero, list + 88, -1); Put32(zero, 24, list + 92); Seal(zero, 0, 0);
            byte[] extension = Record(true);
            Put64(extension, FirstAttribute + 16, 2); Put64(extension, FirstAttribute + 24, 3);
            extension[FirstAttribute + 66] = 10; Seal(extension, 1, 1L << 48);
            byte[] target = Record(false); Seal(target, 8, 0);
            byte[] volume = new byte[16 * ClusterSize];
            Array.Copy(extension, 0, volume, 5 * ClusterSize + 1024, 1024);
            Array.Copy(target, 0, volume, 10 * ClusterSize, 1024);
            byte[] boot = new byte[512]; Put64(boot, 48, 5);
            MethodInfo method = typeof(RawNtfsFileReader).GetMethod("ReadFileRecord", BindingFlags.NonPublic | BindingFlags.Static);
            Check(method != null, "bootstrap method available");
            Type type = method.GetParameters()[2].ParameterType;
            object info = Activator.CreateInstance(type);
            type.GetField("IndexLow").SetValue(info, (uint)8);
            type.GetField("IndexHigh").SetValue(info, (uint)0x10000);
            Func<byte[], byte[]> invoke = delegate(byte[] root)
            {
                Array.Copy(root, 0, volume, 5 * ClusterSize, 1024);
                Func<long, int, byte[]> read = delegate(long offset, int length)
                {
                    byte[] bytes = new byte[length]; Array.Copy(volume, (int)offset, bytes, 0, length); return bytes;
                };
                object[] args = { read, boot, info, 512, ClusterSize, -10, (long)volume.Length, null };
                try { return (byte[])method.Invoke(null, args); }
                catch (TargetInvocationException error) { throw error.InnerException; }
            };
            byte[] result = invoke(zero);
            Check(BitConverter.ToInt32(result, 44) == 8 && result[FirstAttribute + 26] == 3,
                "target beyond first MFT extent");
            byte[] duplicate = Record(true);
            Array.Copy(duplicate, FirstAttribute, duplicate, FirstAttribute + 72, 72);
            Put32(duplicate, FirstAttribute + 144, -1);
            Put32(duplicate, UsedSizeOffset, FirstAttribute + 148);
            Seal(duplicate, 0, 0);
            Refuses(delegate { invoke(duplicate); }, "duplicate record-zero seed");
            byte[] bad = (byte[])zero.Clone(); Put32(bad, 44, 7);
            Refuses(delegate { invoke(bad); }, "bootstrap wrong record number");
            bad = (byte[])zero.Clone(); Put16(bad, 22, 0);
            Refuses(delegate { invoke(bad); }, "bootstrap not in use");
            bad = (byte[])zero.Clone(); Put64(bad, 32, 1L << 48);
            Refuses(delegate { invoke(bad); }, "bootstrap nonzero base reference");
        }
        internal static bool Run()
        {
            var parsed = new IR_Collect.Utils.AmcacheParseResult();
            Check(!parsed.Failed, "clean Amcache result");
            parsed.LogsSkipped = true;
            Check(parsed.Failed, "skipped logs fail Amcache step");
            parsed.LogsSkipped = false;
            parsed.Incomplete = true;
            Check(parsed.Failed, "parser exception fails Amcache step");
            parsed.Incomplete = false;
            parsed.ParserNotes.Add("dirty parser exception Hive log skipped");
            Check(!parsed.Failed, "Amcache notes do not determine status");
            TestFixups(1024, 512);
            TestFixups(4096, 4096);
            TestParse();
            TestAttributeList();
            TestRuns();
            TestMergedCap(); TestBootstrap();
            TestBoot(0xF4, 1024, false);
            TestBoot(0xFF, 1024, false);
            TestBoot(8, long.MaxValue, true);
            return true;
        }
    }
}
#endif