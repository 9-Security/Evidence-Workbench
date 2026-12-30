#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private const string RecentRoot = "C/Users/p/AppData/Roaming/Microsoft/Windows/Recent/";
        private const string AutomaticFile = RecentRoot + "AutomaticDestinations/a.automaticDestinations-ms";
        private const string CustomFile = RecentRoot + "CustomDestinations/b.customDestinations-ms";
        private const string TreeMarker = "C/Windows/Prefetch/sample.pf";

        private static byte[] DestinationLink()
        {
            var link = new byte[160];
            Action<int,uint> put = (offset,value) => BitConverter.GetBytes(value).CopyTo(link,offset);
            put(0,76);
            new Guid("00021401-0000-0000-C000-000000000046").ToByteArray().CopyTo(link,4);
            put(20,2);
            put(76,84);
            put(80,28);
            put(84,1);
            put(88,28);
            put(92,52);
            put(100,80);
            put(104,24);
            put(108,3);
            put(116,16);
            Encoding.ASCII.GetBytes(@"E:\sample.txt").CopyTo(link,128);
            return link;
        }

        private static byte[] DestinationContainer(uint version, uint count, bool duplicate = false, bool empty = false)
        {
            var bytes = BuildJumpListCfbFixture(@"E:\a", @"E:\b");
            Array.Clear(bytes, 1152, 384);
            Array.Clear(bytes, 2048, bytes.Length - 2048);
            if (!empty)
            {
                WriteCfbDirectoryEntry(bytes, 1024, "Root Entry", 5, 3, 192);
                WriteCfbUInt32(bytes, 1536, 1);
                WriteCfbUInt32(bytes, 1540, 2);
                WriteCfbUInt32(bytes, 1544, 0xfffffffe);
                WriteCfbDirectoryEntry(bytes, 1152, "000a", 2, 0, 160);
                DestinationLink().CopyTo(bytes, 2048);
            }
            WriteCfbDirectoryEntry(bytes, 1280, "DestList", 2, 4, 4096);
            var records = new byte[4096];
            WriteCfbUInt32(records, 0, version);
            WriteCfbUInt32(records, 4, count);
            if (count > 0) WriteCfbUInt32(records, 8, 1);
            int start = 32;
            for (int index = 0; index < 2 && index < count; index++)
            {
                int size = version == 1 ? 114 : 130;
                records[start+72] = 65;
                WriteCfbUInt32(records, start+88, duplicate ? 10u : (uint)(10+index));
                if (index == 0) BitConverter.GetBytes(new DateTime(2021,1,1,0,0,0,DateTimeKind.Utc).ToFileTimeUtc()).CopyTo(records,start+100);
                else WriteCfbUInt32(records,start+108,uint.MaxValue);
                if (version > 1) WriteCfbUInt32(records,start+116,7);
                WriteCfbUInt16(records,start+size-2,4);
                Encoding.Unicode.GetBytes(@"E:\d").CopyTo(records,start+size);
                start += size + 8 + (version == 1 ? 0 : 4);
            }
            if (count > 2) WriteCfbUInt16(records,start+128,ushort.MaxValue);
            records.Take(512).ToArray().CopyTo(bytes,2560);
            return bytes;
        }

        private static bool TreeJumpLists()
        {
            foreach (uint version in new uint[] {1,2,3,4,5,6})
            {
                var result = TreeJumpListParser.Parse(DestinationContainer(version,2),true);
                if (result.Entries.Count != 2 || result.Issues.Count != 0) throw new Exception("DestList " + result.Note);
                var first = result.Entries[0];
                if (first.Fields["Path"] != @"E:\sample.txt" || first.Fields["DestListPath"] != @"E:\d" ||
                    first.Fields["Pinned"] != "true" || first.Fields["DestListHost"] != "A" || first.Access.Value.Year != 2021 ||
                    (version == 1 ? first.Fields.ContainsKey("AccessCount") : first.Fields["AccessCount"] != "7"))
                    throw new Exception("DestList metadata");
                var second = result.Entries[1];
                if (second.Access.HasValue || !second.Note.Contains("missing") || second.Fields["Pinned"] != "false") return false;
            }
            return true;
        }

        private static bool JumpDiagnostics()
        {
            var category = new byte[24];
            category[0] = 2;
            category[4] = category[12] = category[16] = 1;
            WriteCfbUInt32(category,20,0xBABFFBAB);
            var builtIn = TreeJumpListParser.Parse(category,false);
            if (builtIn.Entries.Any() || builtIn.Issues.Any()) return false;
            var orphan = TreeJumpListParser.Parse(DestinationContainer(4,0),true).Entries.Single();
            if (!orphan.Note.Contains("without") || orphan.Access.HasValue) return false;
            var empty = TreeJumpListParser.Parse(DestinationContainer(3,0,false,true),true);
            if (empty.Entries.Any() || empty.Issues.Any()) return false;
            if (!TreeJumpListParser.Parse(DestinationContainer(4,2,true),true).Note.Contains("duplicate")) return false;
            var truncated = TreeJumpListParser.Parse(DestinationContainer(4,uint.MaxValue),true);
            if (truncated.Entries.Count != 2 || !truncated.Note.Contains("truncated")) return false;
            var unknown = TreeJumpListParser.Parse(DestinationContainer(99,1),true);
            if (!unknown.Fallback || !unknown.Note.Contains("99") || !unknown.Entries.Any()) return false;
            if (!TreeJumpListParser.Parse(new byte[7],true).Issues.Any()) return false;
            return true;
        }

        private static bool JumpAdjacent()
        {
            var link = DestinationLink();
            var malformed = TreeJumpListParser.Parse(Enumerable.Repeat(link.Take(20),4096).SelectMany(header => header).ToArray(),false);
            if (malformed.Entries.Any() || malformed.Issues["malformed LNK"] != 4096) return false;
            var adjacent = Enumerable.Repeat(link.Take(20),5000).SelectMany(header => header).ToArray();
            if (TreeJumpListParser.Parse(adjacent,false).Issues["entry limit"] != 904) return false;
            return true;
        }

        private static bool JumpEmpty()
        {
            foreach (ulong length in new ulong[] { 0,32 })
            {
                var bytes = DestinationContainer(3,0,false,true);
                WriteCfbDirectoryEntry(bytes,1024,"Root Entry",5,3,64);
                WriteCfbUInt32(bytes,1536,0xfffffffe);
                WriteCfbDirectoryEntry(bytes,1280,"DestList",2,0,length);
                if (!CleanJump(bytes,true,0)) return false;
                WriteCfbUInt32(bytes,2048,3);
                WriteCfbDirectoryEntry(bytes,1408,"destlistPROPERTYstore",2,0,0);
                if (!CleanJump(bytes,true,0)) return false;
            }
            var populated = DestinationContainer(4,1);
            WriteCfbDirectoryEntry(populated,1408,"DestListPropertyStore",2,0,0);
            if (!CleanJump(populated,true,1)) return false;
            WriteCfbDirectoryEntry(populated,1408,"invalid",2,0,0);
            if (!TreeJumpListParser.Parse(populated,true).Issues.ContainsKey("invalid stream name")) return false;
            var category = new byte[24];
            category[0] = 2;
            category[4] = category[12] = 1;
            WriteCfbUInt32(category,16,uint.MaxValue);
            WriteCfbUInt32(category,20,0xBABFFBAB);
            return CleanJump(category,false,0);
        }

        private static bool CleanJump(byte[] bytes, bool automatic, int count)
        {
            var parsed = TreeJumpListParser.Parse(bytes,automatic);
            return parsed.Entries.Count == count && !parsed.Fallback && !parsed.Issues.Any() && parsed.Note == "";
        }

        private static bool JumpRejectedStream()
        {
            // Stream B starts in a final sector that holds 1 of its bytes: two warnings (trailing sector, short chain).
            var bytes = DestinationContainer(4,1);
            WriteCfbDirectoryEntry(bytes,1408,"B",2,(uint)((bytes.Length-512)/512),5000);
            Array.Resize(ref bytes,bytes.Length+1);
            var warnings = Collectors.OleCompoundFileReader.Read(bytes).Warnings;
            var parsed = TreeJumpListParser.Parse(bytes,true);
            if (!(warnings.Count == 2 && warnings.Any(message => message.Contains("truncated trailing sector")) &&
                !warnings.Any(message => message.Contains("invalid sector")) &&
                parsed.Issues["malformed container"] == warnings.Count &&
                warnings.All(message => parsed.Note.Contains(message)) && parsed.Entries.Count == 1 && !parsed.Fallback))
                throw new Exception("trailing stream: " + string.Join(" | ", warnings));
            // A stream declared larger than the 8 MiB stream limit is refused, and the rest is still read.
            var huge = DestinationContainer(4,1);
            WriteCfbDirectoryEntry(huge,1408,"B",2,4,0x40000000);
            var hugeParsed = TreeJumpListParser.Parse(huge,true);
            return Collectors.OleCompoundFileReader.Read(huge).Warnings.Any(message => message.Contains("exceeds the supported size limit")) &&
                hugeParsed.Issues.ContainsKey("malformed container") && hugeParsed.Entries.Count == 1 && !hugeParsed.Fallback;
        }

        private static bool JumpDenseRepeated()
        {
            var bytes = new byte[16*1024*1024];
            Encoding.ASCII.GetBytes("C:\\x\0").CopyTo(bytes,0);
            for (int filled = 5; filled < bytes.Length; filled *= 2)
                Buffer.BlockCopy(bytes,0,bytes,filled,Math.Min(filled,bytes.Length-filled));
            return TimedJumpFallback(bytes,1);
        }

        private static bool JumpDenseUninterrupted()
        {
            var bytes = new byte[16*1024*1024];
            for (int index = 0; index < bytes.Length; index++) bytes[index] = (byte)@"C:\"[index % 3];
            var timer = System.Diagnostics.Stopwatch.StartNew();
            var parsed = TreeJumpListParser.Parse(bytes,true);
            return timer.Elapsed.TotalSeconds < 30 && parsed.Entries.Count > 0 && parsed.Issues["fallback path limit"] == 1 &&
                parsed.Note.Contains("65536-position limit") && parsed.TextPositions == 65536;
        }

        private static bool JumpDenseDistinct()
        {
            const int size = 16*1024*1024;
            var text = new StringBuilder(size+32);
            while (text.Length < size) text.Append(@"C:\").Append(text.Length).Append('\0');
            return TimedJumpFallback(Encoding.ASCII.GetBytes(text.ToString(0,size)),4096);
        }

        private static bool TimedJumpFallback(byte[] bytes, int count)
        {
            var timer = System.Diagnostics.Stopwatch.StartNew();
            var parsed = TreeJumpListParser.Parse(bytes,true);
            return timer.Elapsed.TotalSeconds < 30 && parsed.Fallback && parsed.Entries.Count == count;
        }

        private static bool JumpFallbackLimit()
        {
            string text = string.Concat(Enumerable.Range(0,5000).Select(index => @"C:\" + index + "\0"));
            var parsed = TreeJumpListParser.Parse(Encoding.ASCII.GetBytes(text),true);
            return parsed.Fallback && parsed.Entries.Count == 4096 && parsed.Issues["fallback path limit"] == 1 &&
                parsed.Entries.Last().Fields["Path"] == @"C:\4095" && parsed.Note.Contains("4096-entry limit");
        }

        private static bool JumpFallbackLimitBoundary()
        {
            string drives = string.Concat(Enumerable.Range(0,4096).Select(index => @"C:\" + index + "\0"));
            string shares = string.Concat(Enumerable.Range(0,4096).Select(index => @"\\server\share\" + index + "\0"));
            foreach (string full in new[] { drives, shares })
            {
                var exact = TreeJumpListParser.Parse(Encoding.ASCII.GetBytes(full),true);
                if (exact.Entries.Count != 4096 || exact.Issues.ContainsKey("fallback path limit")) return false;
                foreach (string extra in new[] { @"D:\x", "https://host/x", @"\\server\share\x" })
                {
                    var parsed = TreeJumpListParser.Parse(Encoding.ASCII.GetBytes(full+extra+"\0"),true);
                    if (parsed.Entries.Count != 4096 || parsed.Issues["fallback path limit"] != 1) return false;
                }
            }
            return true;
        }

        private static bool JumpFallbackFacts()
        {
            string root = Path.Combine(Path.GetTempPath(),Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var data = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree() };
                Action<string,byte[]> add = (name,bytes) =>
                {
                    File.WriteAllBytes(Path.Combine(root,name),bytes);
                    string original = RecentRoot + "AutomaticDestinations/" + name + ".automaticDestinations-ms";
                    data.WindowsTree.JumpListFiles.Add(new TreeLnkFile { FilePath = Path.Combine(root,name),
                        OriginalPath = original, RelativePath = original.Substring(2), Profile = "p" });
                };
                var dense = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("C:\\x\0",66000)));
                for (int index = 0; index < 17; index++) add("f"+index,dense);
                add("good",DestinationContainer(4,1));
                var facts = FactStore.BuildFromCase(data).Facts.Where(item => item.Source == "JumpList").ToList();
                var recovered = facts.Where(item => item.FallbackUsed).ToList();
                return recovered.Count == 16 && facts.Count == 17 &&
                    recovered.All(item => item.ParserNote.Contains("not verified that the application listed it")) &&
                    facts.Single(item => !item.FallbackUsed).ParserNote.StartsWith("The application listed the item.") &&
                    data.LoadWarnings.Any(item => item.Contains("case fallback limit: 1"));
            }
            finally { TryDeleteDir(root); }
        }

        private static bool JumpCustomContainer()
        {
            var blank = new byte[76];
            Array.Copy(DestinationLink(),blank,20);
            var header = new byte[12];
            header[0] = 2;
            var footer = BitConverter.GetBytes(0xBABFFBAB);
            BitConverter.GetBytes(130000000000000000L).CopyTo(blank,28);
            var loose = TreeJumpListParser.Parse(blank,false);
            if (loose.Entries.Any() || loose.Issues["LNK without destination"] != 1) return false;
            var carved = TreeJumpListParser.Parse(DestinationLink(),false);
            if (!carved.Fallback || carved.Entries.Count != 1 || !carved.Issues.ContainsKey("damaged custom container")) return false;
            if (!CleanJump(header.Concat(DestinationLink()).Concat(footer).ToArray(),false,1)) return false;
            var unread = TreeJumpListParser.Parse(header.Concat(blank).Concat(footer).ToArray(),false);
            if (unread.Fallback || !unread.Entries.Single().Note.Contains("target not readable") ||
                !unread.Entries.Single().Fields.ContainsKey("TargetCreated")) return false;
            // A relative path of two characters that is cut off must not be read from the footer.
            var cut = blank.Concat(new byte[] { 2,0 }).ToArray();
            cut[20] = 0x88;
            return !TreeJumpListParser.Parse(header.Concat(cut).Concat(footer).ToArray(),false).Entries.Any();
        }

        private static bool JumpVolumes()
        {
            var files = new List<EvidenceFile> {
                new EvidenceFile { RelPath = "VSS1/C/$MFT" },
                new EvidenceFile { RelPath = "group/" + RecentRoot.Substring(2) + "a.lnk" }
            };
            var warnings = new List<string>();
            if (WindowsTreeIntake.Inspect("",files,warnings).LnkFiles.Count != 1) return false;
            files.Add(new EvidenceFile { RelPath = AutomaticFile });
            files.Add(new EvidenceFile { RelPath = "group/$MFT" });
            var tree = WindowsTreeIntake.Inspect("",files,warnings);
            if (tree.LnkFiles.Count != 1 || string.IsNullOrEmpty(tree.MftPath)) return false;
            files.Clear();
            files.Add(new EvidenceFile { RelPath = "VSS1/C/$MFT" });
            files.Add(new EvidenceFile { RelPath = "group/" + AutomaticFile.Substring(2) });
            files.Add(new EvidenceFile { RelPath = "group/$MFT" });
            return WindowsTreeIntake.Inspect("",files,warnings).MftPath.Contains("VSS1");
        }

        private static bool JumpLinkIds()
        {
            string root = Path.Combine(Path.GetTempPath(),Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var tree = new WindowsTree();
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                string path = Path.Combine(root,"a");
                File.WriteAllBytes(path,DestinationLink());
                tree.LnkFiles.Add(new TreeLnkFile { FilePath = path, OriginalPath = RecentRoot+"a.lnk",
                    RelativePath = RecentRoot.Substring(2)+"a.lnk", Profile = "p" });
                var before = FactStore.BuildFromCase(data).Facts.Single(item => item.Id.StartsWith("TreeLnk_"));
                tree.JumpListFiles.Add(new TreeLnkFile { FilePath = path, OriginalPath = CustomFile,
                    RelativePath = CustomFile.Substring(2), Profile = "p" });
                var after = FactStore.BuildFromCase(data).Facts;
                return after.Any(item => item.Source == "JumpList") &&
                    after.Single(item => item.Id.StartsWith("TreeLnk_")).Id == before.Id;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool JumpInvalidTime()
        {
            var bytes = DestinationContainer(5,1);
            BitConverter.GetBytes(long.MaxValue).CopyTo(bytes,2560+32+100);
            var entry = TreeJumpListParser.Parse(bytes,true).Entries.Single();
            return !entry.Access.HasValue && entry.Note.Contains("invalid DestList FILETIME");
        }

        // Keep the first FAT sector in place and append nine more after the contiguous DestList.
        private static byte[] LargeJumpContainer(byte[] records)
        {
            var bytes = DestinationContainer(4,0,false,true);
            int end = 4 + (records.Length + 511) / 512;
            Array.Resize(ref bytes,(end+10)*512);
            WriteCfbUInt32(bytes,0x2c,10);
            for (int index = 1; index < 10; index++)
                WriteCfbUInt32(bytes,0x4c+4*index,(uint)(end+index-1));
            for (int sector = 4; sector < 1280; sector++)
            {
                int table = sector < 128 ? 1 : end + sector/128;
                uint next = sector < end-1 ? (uint)(sector+1) : sector == end-1 ? 0xfffffffeu :
                    sector < end+9 ? 0xfffffffdu : uint.MaxValue;
                WriteCfbUInt32(bytes,table*512+4*(sector%128),next);
            }
            WriteCfbDirectoryEntry(bytes,1280,"DestList",2,4,(ulong)records.Length);
            records.CopyTo(bytes,2560);
            return bytes;
        }

        private static bool JumpRecordLimit()
        {
            var records = new byte[32+4097*134];
            WriteCfbUInt32(records,0,4);
            WriteCfbUInt32(records,4,4097);
            for (int index = 0; index < 4097; index++)
                WriteCfbUInt32(records,32+134*index+88,(uint)(index+1));
            var parsed = TreeJumpListParser.Parse(LargeJumpContainer(records),true);
            return parsed.Entries.Count == 4096 && parsed.Issues["entry limit"] == 1;
        }

        private static bool JumpSurrogate()
        {
            string path = new string('a',4095) + "\U0001F600";
            var records = new byte[32+134+2*path.Length];
            WriteCfbUInt32(records,0,4);
            WriteCfbUInt32(records,4,1);
            WriteCfbUInt16(records,32+128,(ushort)path.Length);
            Encoding.Unicode.GetBytes(path).CopyTo(records,32+130);
            var entry = TreeJumpListParser.Parse(LargeJumpContainer(records),true).Entries.Single();
            return entry.Fields["Path"] == path.Substring(0,4095) && entry.Note.Contains("truncated");
        }

        private static string PropertyStorePath(int index)
        {
            return @"E:\p" + index + new string('x', 1500);
        }

        // Windows 10/11 entries: the 4 bytes after the path give the size of a serialized property store that follows.
        // A store size above 0 writes a "1SPS" store; below 0 writes only the field (older layouts, no store).
        // Long paths keep the stream out of the mini stream.
        private static byte[] PropertyStoreRecords(int[] stores)
        {
            var parts = new List<byte>();
            parts.AddRange(new byte[32]);
            for (int index = 0; index < stores.Length; index++)
            {
                var record = new byte[130];
                BitConverter.GetBytes((uint)(index + 1)).CopyTo(record, 88);
                string name = PropertyStorePath(index);
                BitConverter.GetBytes((ushort)name.Length).CopyTo(record, 128);
                parts.AddRange(record);
                parts.AddRange(Encoding.Unicode.GetBytes(name));
                int size = stores[index];
                parts.AddRange(BitConverter.GetBytes((uint)Math.Abs(size)));
                if (size <= 0) continue;
                var store = new byte[size];
                BitConverter.GetBytes((uint)(size - 4)).CopyTo(store, 0);
                Encoding.ASCII.GetBytes("1SPS").CopyTo(store, 4);
                parts.AddRange(store);
            }
            var records = parts.ToArray();
            WriteCfbUInt32(records, 0, 6);
            WriteCfbUInt32(records, 4, (uint)stores.Length);
            return records;
        }

        private static bool JumpPropertyStore()
        {
            var paths = Enumerable.Range(0, 3).Select(PropertyStorePath).ToArray();
            var good = TreeJumpListParser.Parse(LargeJumpContainer(PropertyStoreRecords(new[] { 900, 0, 5167 })), true);
            if (good.Entries.Count != 3 || good.Issues.Count != 0 ||
                !good.Entries.Select(entry => entry.Fields["Path"]).SequenceEqual(paths))
                throw new Exception("property store skip: " + good.Entries.Count + " " + good.Note);
            // A non-zero field with no property store after it: the next entry follows directly, as before.
            var old = TreeJumpListParser.Parse(LargeJumpContainer(PropertyStoreRecords(new[] { -1, -7, 0 })), true);
            if (old.Entries.Count != 3 || old.Issues.Count != 0 ||
                !old.Entries.Select(entry => entry.Fields["Path"]).SequenceEqual(paths))
                throw new Exception("field without store: " + old.Entries.Count + " " + old.Note);
            // The last store ends exactly at the end of the stream.
            var exact = TreeJumpListParser.Parse(LargeJumpContainer(PropertyStoreRecords(new[] { 0, 0, 8 })), true);
            if (exact.Entries.Count != 3 || exact.Issues.Count != 0) throw new Exception("exact end: " + exact.Note);
            // A property store whose size runs past the stream, or is under 8: that entry is kept, and the entries
            // after it stop there instead of being read from the wrong offset.
            foreach (uint size in new[] { 1000000u, uint.MaxValue, 7u })
            {
                var records = PropertyStoreRecords(new[] { 0, 4200, 0 });
                int field = 32 + (130 + 2 * PropertyStorePath(0).Length + 4) + 130 + 2 * PropertyStorePath(1).Length;
                WriteCfbUInt32(records, field, size);
                var past = TreeJumpListParser.Parse(LargeJumpContainer(records), true);
                if (past.Entries.Count != 2 || past.Issues["truncated entries"] != 1 ||
                    past.Issues["unreadable property store"] != 1 || !past.Entries[1].Note.Contains("property store unreadable"))
                    throw new Exception("store size " + size + ": " + past.Entries.Count + " " + past.Note);
            }
            return true;
        }

        // FAT sector 0, directory sector 1, DestList in sectors 2..10, where sector 10 holds only the stream's last
        // bytes: Windows writes Jump Lists without padding the final sector.
        private static byte[] UnpaddedDestListFile(int missing)
        {
            string path = @"E:\" + new string('u', 1966);
            var records = new byte[32 + 130 + 2 * path.Length + 4];
            WriteCfbUInt32(records, 0, 4);
            WriteCfbUInt32(records, 4, 1);
            WriteCfbUInt32(records, 32 + 88, 1);
            WriteCfbUInt16(records, 32 + 128, (ushort)path.Length);
            Encoding.Unicode.GetBytes(path).CopyTo(records, 32 + 130);
            int tail = records.Length - 8 * 512;
            var file = new byte[512 + 10 * 512 + tail - missing];
            new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }.CopyTo(file, 0);
            WriteCfbUInt16(file, 0x18, 0x3E);
            WriteCfbUInt16(file, 0x1A, 3);
            WriteCfbUInt16(file, 0x1C, 0xFFFE);
            WriteCfbUInt16(file, 0x1E, 9);
            WriteCfbUInt16(file, 0x20, 6);
            WriteCfbUInt32(file, 0x2C, 1);
            WriteCfbUInt32(file, 0x30, 1);
            WriteCfbUInt32(file, 0x38, 4096);
            WriteCfbUInt32(file, 0x3C, 0xFFFFFFFE);
            WriteCfbUInt32(file, 0x44, 0xFFFFFFFE);
            for (int i = 0; i < 109; i++) WriteCfbUInt32(file, 0x4C + 4 * i, i == 0 ? 0u : 0xFFFFFFFFu);
            for (int i = 0; i < 128; i++)
                WriteCfbUInt32(file, 512 + 4 * i, i == 0 ? 0xFFFFFFFDu : i == 1 || i == 10 ? 0xFFFFFFFEu :
                    i < 10 ? (uint)(i + 1) : 0xFFFFFFFFu);
            WriteCfbDirectoryEntry(file, 1024, "Root Entry", 5, 0xFFFFFFFE, 0);
            WriteCfbUInt32(file, 1024 + 76, 1);
            WriteCfbDirectoryEntry(file, 1152, "DestList", 2, 2, (ulong)records.Length);
            Array.Copy(records, 0, file, 1536, Math.Min(records.Length, file.Length - 1536));
            return file;
        }

        private static bool JumpUnpaddedLastSector()
        {
            var whole = TreeJumpListParser.Parse(UnpaddedDestListFile(0), true);
            if (whole.Entries.Count != 1 || whole.Issues.Count != 0 || whole.Entries[0].Fields["Path"].Length != 1969)
                throw new Exception("unpadded last sector: " + whole.Entries.Count + " " + whole.Note);
            // A file cut inside the stream's last bytes is still reported as incomplete.
            var cut = TreeJumpListParser.Parse(UnpaddedDestListFile(4), true);
            return cut.Issues.ContainsKey("malformed container") && cut.Note.Contains("truncated trailing sector");
        }

        // The directory (sector 10) sits in a final sector of 256 bytes, with DestList in whole sectors 1..9: only
        // stream data may end in a partial sector, so the directory is not read and no stream is recovered from it.
        private static bool JumpPartialDirectorySector()
        {
            string path = @"E:\" + new string('d', 2214);
            var records = new byte[32 + 130 + 2 * path.Length + 4];
            WriteCfbUInt32(records, 0, 4);
            WriteCfbUInt32(records, 4, 1);
            WriteCfbUInt32(records, 32 + 88, 1);
            WriteCfbUInt16(records, 32 + 128, (ushort)path.Length);
            Encoding.Unicode.GetBytes(path).CopyTo(records, 32 + 130);
            var file = new byte[512 + 10 * 512 + 256];
            new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }.CopyTo(file, 0);
            WriteCfbUInt16(file, 0x18, 0x3E);
            WriteCfbUInt16(file, 0x1A, 3);
            WriteCfbUInt16(file, 0x1C, 0xFFFE);
            WriteCfbUInt16(file, 0x1E, 9);
            WriteCfbUInt16(file, 0x20, 6);
            WriteCfbUInt32(file, 0x2C, 1);
            WriteCfbUInt32(file, 0x30, 10);
            WriteCfbUInt32(file, 0x38, 4096);
            WriteCfbUInt32(file, 0x3C, 0xFFFFFFFE);
            WriteCfbUInt32(file, 0x44, 0xFFFFFFFE);
            for (int i = 0; i < 109; i++) WriteCfbUInt32(file, 0x4C + 4 * i, i == 0 ? 0u : 0xFFFFFFFFu);
            for (int i = 0; i < 128; i++)
                WriteCfbUInt32(file, 512 + 4 * i, i == 0 ? 0xFFFFFFFDu : i == 9 || i == 10 ? 0xFFFFFFFEu :
                    i < 9 ? (uint)(i + 1) : 0xFFFFFFFFu);
            records.CopyTo(file, 1024);
            WriteCfbDirectoryEntry(file, 5632, "Root Entry", 5, 0xFFFFFFFE, 0);
            WriteCfbUInt32(file, 5632 + 76, 1);
            WriteCfbDirectoryEntry(file, 5760, "DestList", 2, 1, (ulong)records.Length);
            var compound = Collectors.OleCompoundFileReader.Read(file);
            return !compound.IsComplete && compound.Streams.Count == 0 &&
                compound.Warnings.Any(warning => warning.Contains("directory chain references an invalid sector"));
        }

        private static bool JumpPropertyStoreEdges()
        {
            // The last entry's field is not zero but fewer than 8 bytes follow: no store can be there, so it is read as before.
            var tail = TreeJumpListParser.Parse(LargeJumpContainer(PropertyStoreRecords(new[] { 0, 0, -9 })), true);
            if (tail.Entries.Count != 3 || tail.Issues.Count != 0) throw new Exception("short tail: " + tail.Note);
            // A duplicate entry number whose property store is unreadable: the duplicate is dropped and the rest stop.
            var records = PropertyStoreRecords(new[] { 0, 4200, 0 });
            int second = 32 + 130 + 2 * PropertyStorePath(0).Length + 4;
            WriteCfbUInt32(records, second + 88, 1);
            WriteCfbUInt32(records, second + 130 + 2 * PropertyStorePath(1).Length, 1000000);
            var dup = TreeJumpListParser.Parse(LargeJumpContainer(records), true);
            return dup.Entries.Count == 1 && dup.Entries[0].Fields["Path"] == PropertyStorePath(0) &&
                dup.Issues["duplicate entry number"] == 1 &&
                dup.Issues["unreadable property store"] == 1 && dup.Issues["truncated entries"] == 1;
        }

        // The mini FAT (sector 3) sits in a final sector of 64 bytes; DestList lives in the mini stream (sector 2).
        // Only stream data may end in a partial sector, so the mini FAT is not read and DestList cannot be rebuilt.
        private static bool JumpPartialMiniFatSector()
        {
            var records = new byte[32 + 130 + 8 + 4];
            WriteCfbUInt32(records, 0, 4);
            WriteCfbUInt32(records, 4, 1);
            WriteCfbUInt32(records, 32 + 88, 1);
            WriteCfbUInt16(records, 32 + 128, 4);
            Encoding.Unicode.GetBytes(@"E:\m").CopyTo(records, 32 + 130);
            var file = new byte[512 + 3 * 512 + 64];
            new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }.CopyTo(file, 0);
            WriteCfbUInt16(file, 0x18, 0x3E);
            WriteCfbUInt16(file, 0x1A, 3);
            WriteCfbUInt16(file, 0x1C, 0xFFFE);
            WriteCfbUInt16(file, 0x1E, 9);
            WriteCfbUInt16(file, 0x20, 6);
            WriteCfbUInt32(file, 0x2C, 1);
            WriteCfbUInt32(file, 0x30, 1);
            WriteCfbUInt32(file, 0x38, 4096);
            WriteCfbUInt32(file, 0x3C, 3);
            WriteCfbUInt32(file, 0x40, 1);
            WriteCfbUInt32(file, 0x44, 0xFFFFFFFE);
            for (int i = 0; i < 109; i++) WriteCfbUInt32(file, 0x4C + 4 * i, i == 0 ? 0u : 0xFFFFFFFFu);
            for (int i = 0; i < 128; i++)
                WriteCfbUInt32(file, 512 + 4 * i, i == 0 ? 0xFFFFFFFDu : i <= 3 ? 0xFFFFFFFEu : 0xFFFFFFFFu);
            WriteCfbDirectoryEntry(file, 1024, "Root Entry", 5, 2, 512);
            WriteCfbUInt32(file, 1024 + 76, 1);
            WriteCfbDirectoryEntry(file, 1152, "DestList", 2, 0, (ulong)records.Length);
            records.CopyTo(file, 1536);
            // Mini chain 0 -> 1 -> 2: if the partial mini FAT were read, DestList would be rebuilt whole.
            for (int i = 0; i < 16; i++) WriteCfbUInt32(file, 2048 + 4 * i, i < 2 ? (uint)(i + 1) : i == 2 ? 0xFFFFFFFEu : 0xFFFFFFFFu);
            var compound = Collectors.OleCompoundFileReader.Read(file);
            var dest = compound.Streams.FirstOrDefault(stream => stream.Name == "DestList");
            return !compound.IsComplete && (dest == null || dest.Data.Length < records.Length) &&
                compound.Warnings.Any(warning => warning.Contains("mini FAT chain references an invalid sector"));
        }

        private static bool JumpTreeIntake()
        {
            var custom = DestinationLink().Concat(DestinationLink()).ToArray();
            var warnings = new List<string>();
            var files = Enumerable.Range(0,2001).Select(index => new EvidenceFile {
                RelPath = AutomaticFile.Replace("/a.", "/" + index + ".") }).ToList();
            if (WindowsTreeIntake.Inspect("",files,warnings) != null) return false;
            files.Add(new EvidenceFile { RelPath = TreeMarker });
            files.Add(new EvidenceFile { RelPath = CustomFile.Replace("C/","D/") });
            var tree = WindowsTreeIntake.Inspect("",files,warnings);
            if (tree.JumpListFiles.Count != 2000 || !warnings.Any(message => message.Contains("2,000")) ||
                !warnings.Any(message => message.Contains("other volumes skipped: 1"))) return false;
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            CaseData loaded = null;
            try
            {
                string zip = Path.Combine(root,"j.zip");
                using (var archive = ZipFile.Open(zip,ZipArchiveMode.Create))
                {
                    foreach (string name in new[] { TreeMarker, AutomaticFile, CustomFile })
                    {
                        byte[] content = name == TreeMarker ? new byte[1] :
                            name == AutomaticFile ? DestinationContainer(4,2) : custom;
                        using (var output = archive.CreateEntry(name).Open()) output.Write(content,0,content.Length);
                    }
                }
                loaded = CaseManager.LoadCase(zip);
                if (!CheckTreeJumpFacts(loaded)) throw new Exception("ZIP Jump Lists");
                string folder = Path.Combine(root,"f");
                ZipFile.ExtractToDirectory(zip,folder);
                var folderCase = CaseManager.LoadCaseFromFolder(folder);
                try { return CheckTreeJumpFacts(folderCase); }
                finally { CaseManager.RemoveCase(folderCase); }
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(root);
            }
        }

        private static bool JumpFileTimes()
        {
            string root = Path.Combine(Path.GetTempPath(),Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try { CheckJumpLimits(root); return true; }
            finally { TryDeleteDir(root); }
        }

        private static void CheckJumpLimits(string root)
        {
            string staged = ArchiveIntake.LongPathFolder + "/k/b.customDestinations-ms";
            var warnings = new List<string>();
            var files = new[] { new EvidenceFile { RelPath = TreeMarker }, new EvidenceFile { RelPath = staged } };
            var tree = WindowsTreeIntake.Inspect(root,files,warnings,new Dictionary<string,string> { { staged,CustomFile } });
            var file = tree.JumpListFiles.Single();
            if (file.OriginalPath != CustomFile) throw new Exception("Jump List staging");
            file.FilePath = Path.Combine(root,"j");
            File.WriteAllBytes(file.FilePath,DestinationLink());
            var data = new CaseData { ExtractPath = root, WindowsTree = tree };
            var stamp = new DateTime(2020,1,1,0,0,0,DateTimeKind.Utc);
            data.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry {
                InUse = true, FullPath = file.RelativePath, StdModified = stamp });
            var fact = FactStore.BuildFromCase(data).Facts.Single(item => item.Source == "JumpList");
            if (fact.Time != stamp || !fact.ParserNote.Contains("$MFT") ||
                !fact.EntityRefs.Any(entity => entity.Type == "AppId" && entity.Value == "b"))
                throw new Exception("Jump List metadata");
            data.MftEntries.Single().StdModified = DateTime.MinValue;
            fact = FactStore.BuildFromCase(data).Facts.Single(item => item.Source == "JumpList");
            if (fact.Time != File.GetLastWriteTimeUtc(file.FilePath) || !fact.ParserNote.Contains("tree filesystem"))
                throw new Exception("Jump List invalid MFT time");
            using (var output = File.Create(file.FilePath)) output.SetLength(16777217);
            tree.JumpListFiles.Add(new TreeLnkFile { OriginalPath = AutomaticFile, FilePath = Path.Combine(root,"missing") });
            data.LoadWarnings.Clear();
            FactStore.BuildFromCase(data);
            string warning = data.LoadWarnings.Single(message => message.StartsWith("Jump List load"));
            if (!warning.Contains("oversized: 1") || !warning.Contains("unreadable: 1"))
                throw new Exception("Jump List warning totals");
        }

        private static bool CheckTreeJumpFacts(CaseData data)
        {
            var facts = FactStore.BuildFromCase(data).Facts.Where(fact => fact.Source == "JumpList").ToList();
            bool valid = facts.Count == 4 && facts.Select(fact => fact.RawRef).Distinct().Count() == 4 &&
                facts.Count(fact => fact.SourceFile.EndsWith(CustomFile.Substring(2)) && fact.TimeKind == "MetadataTime") == 2 &&
                facts.Count(fact => fact.SourceFile.EndsWith(AutomaticFile.Substring(2)) && fact.TimeConfidence == "Medium") == 1;
            if (!valid) throw new Exception(string.Join(",",facts.Select(fact => fact.RawRef + fact.TimeConfidence + fact.TimeKind)) + string.Join(",",data.LoadWarnings));
            return valid;
        }
    }
}
#endif
