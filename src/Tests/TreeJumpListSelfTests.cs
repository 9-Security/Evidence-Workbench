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
            var bytes = DestinationContainer(4,1);
            WriteCfbDirectoryEntry(bytes,1408,"B",2,4,0x40000000);
            Array.Resize(ref bytes,bytes.Length+1);
            var warnings = Collectors.OleCompoundFileReader.Read(bytes).Warnings;
            var parsed = TreeJumpListParser.Parse(bytes,true);
            return warnings.Count >= 2 && parsed.Issues["malformed container"] == warnings.Count &&
                warnings.All(message => parsed.Note.Contains(message)) && parsed.Entries.Count == 1 && !parsed.Fallback;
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
