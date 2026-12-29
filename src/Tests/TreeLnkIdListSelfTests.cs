#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static readonly Guid IdListMyComputer = new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D");

        // Shell item without the 2-byte list terminator the test helpers append.
        private static byte[] IdItem(byte[] itemWithTerminator)
        {
            return itemWithTerminator.Take(itemWithTerminator.Length - 2).ToArray();
        }

        private static byte[] IdListOf(bool terminator, params byte[][] items)
        {
            var list = new List<byte>();
            foreach (byte[] item in items) list.AddRange(item);
            if (terminator) list.AddRange(new byte[2]);
            return list.ToArray();
        }

        // LNK with an IDList (list bytes after the 2-byte IDListSize) and an optional ANSI LinkInfo LocalBasePath.
        private static byte[] IdListLnk(byte[] list, string localBasePath = null, int? declaredListSize = null)
        {
            var bytes = new List<byte>();
            var header = new byte[76];
            BitConverter.GetBytes(76u).CopyTo(header, 0);
            new Guid("00021401-0000-0000-C000-000000000046").ToByteArray().CopyTo(header, 4);
            BitConverter.GetBytes(localBasePath == null ? 1u : 3u).CopyTo(header, 20);
            bytes.AddRange(header);
            bytes.AddRange(BitConverter.GetBytes((ushort)(declaredListSize ?? list.Length)));
            bytes.AddRange(list);
            if (localBasePath != null)
            {
                var info = new byte[84];
                Action<int, uint> put = (offset, value) => BitConverter.GetBytes(value).CopyTo(info, offset);
                put(0, 84); put(4, 28); put(8, 1); put(12, 28); put(16, 52); put(24, 80);
                put(28, 24); put(32, 3); put(40, 16);
                Encoding.ASCII.GetBytes(localBasePath).CopyTo(info, 52);
                bytes.AddRange(info);
            }
            return bytes.ToArray();
        }

        private static byte[] MyComputerCDriveList(params string[] names)
        {
            var items = new List<byte[]>();
            items.Add(IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListMyComputer)));
            items.Add(IdItem(TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\")));
            for (int i = 0; i < names.Length; i++)
                items.Add(IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(i == names.Length - 1 ? (byte)0x32 : (byte)0x31,
                    "SHORT~" + i, names[i])));
            return IdListOf(true, items.ToArray());
        }

        private static string FieldOf(Dictionary<string, string> fields, string key)
        {
            string value;
            return fields.TryGetValue(key, out value) ? value : null;
        }

        private static bool TreeLnkIdList_paths(StringBuilder log)
        {
            // My Computer + drive + nested long names: Path is the file system path, IdListPath the shell path.
            var info = TreeLnkParser.Parse(IdListLnk(MyComputerCDriveList("Users", "alice", "Report 2026.docx")));
            var f = info.Fields;
            if (FieldOf(f, "Path") != @"C:\Users\alice\Report 2026.docx" || !info.PathFromIdList ||
                FieldOf(f, "IdListPath") != @"My Computer\C:\Users\alice\Report 2026.docx" ||
                FieldOf(f, "IdListKinds") != "RootFolder;Volume;FileEntry;FileEntry;FileEntry" ||
                !FieldOf(f, "ParserNote").Contains(TreeLnkParser.IdListPathNote) || f.ContainsKey("LocalBasePath"))
                return LogFailCheck(log, "IdList_my_computer", string.Join("|", f.Select(x => x.Key + "=" + x.Value)));

            // Known folder root: the user profile GUID is the fixed name "User Folder", never a name from the analysis host.
            var known = TreeLnkParser.Parse(IdListLnk(IdListOf(true,
                IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("59031A47-3F72-44A7-89C5-5595FE6B30EE"))),
                IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "A.TXT", "a.txt"))))).Fields;
            if (FieldOf(known, "Path") != @"User Folder\a.txt" || FieldOf(known, "IdListPath") != @"User Folder\a.txt")
                return LogFailCheck(log, "IdList_known_folder", FieldOf(known, "IdListPath"));
            var docs = TreeLnkParser.Parse(IdListLnk(IdListOf(true,
                IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("D3162B92-9365-467A-956B-92703ACA08AF"))),
                IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "B.TXT", "b.txt"))))).Fields;
            if (FieldOf(docs, "Path") != @"Documents\b.txt" || FieldOf(docs, "IdListKinds") != "RootFolder;FileEntry")
                return LogFailCheck(log, "IdList_documents", FieldOf(docs, "Path"));

            // ZIP folder: the item after a .zip file entry is read as ZIP contents; no file system path.
            var zip = TreeLnkParser.Parse(IdListLnk(IdListOf(true,
                IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListMyComputer)),
                IdItem(TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"D:\")),
                IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "ARCHIVE.ZIP", "archive.zip")),
                IdItem(TreeUserActivityR2TestHelpers.BuildZipContentsItem(0x34, "inner")),
                IdItem(TreeUserActivityR2TestHelpers.BuildZipContentsItem(0x34, "doc.txt"))))).Fields;
            if (FieldOf(zip, "Path") != @"My Computer\D:\archive.zip\inner\doc.txt" ||
                FieldOf(zip, "IdListKinds") != "RootFolder;Volume;FileEntry;ZipContents;ZipContents")
                return LogFailCheck(log, "IdList_zip", FieldOf(zip, "Path") + " / " + FieldOf(zip, "IdListKinds"));

            // Delegate (0x74 CFSF) item with a long name, and a control panel item.
            var del = TreeLnkParser.Parse(IdListLnk(IdListOf(true,
                IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListMyComputer)),
                IdItem(TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\")),
                IdItem(TreeUserActivityTestHelpers.BuildDelegateItem("PHOTOS~1", "Photos 2026"))))).Fields;
            if (FieldOf(del, "Path") != @"C:\Photos 2026" || FieldOf(del, "IdListKinds") != "RootFolder;Volume;Delegate")
                return LogFailCheck(log, "IdList_delegate", FieldOf(del, "Path") + " / " + FieldOf(del, "IdListKinds"));
            var panel = TreeLnkParser.Parse(IdListLnk(IdListOf(true,
                IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("26EE0668-A00A-44D7-9371-BEB064C98683"))),
                IdItem(TreeUserActivityTestHelpers.BuildControlPanelItem(new Guid("36EEF7DB-88AD-4E81-AD49-0E313F0C35F8")))))).Fields;
            if (FieldOf(panel, "Path") != @"Control Panel\Windows Update")
                return LogFailCheck(log, "IdList_control_panel", FieldOf(panel, "Path"));

            // An undecoded item keeps its place as <unknown>, is named in the parser note and gives no Path.
            var unknown = TreeLnkParser.Parse(IdListLnk(IdListOf(true,
                IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListMyComputer)),
                IdItem(TreeUserActivityTestHelpers.BuildUnknownTypeItem(0x99)),
                IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "P.JPG", "p.jpg"))))).Fields;
            if (FieldOf(unknown, "IdListPath") != @"My Computer\<unknown>\p.jpg" ||
                FieldOf(unknown, "IdListKinds") != "RootFolder;Unknown;FileEntry" || unknown.ContainsKey("Path") ||
                !FieldOf(unknown, "ParserNote").Contains("undecoded item"))
                return LogFailCheck(log, "IdList_unknown", FieldOf(unknown, "IdListPath"));

            // A 0x1F users property view (search results, portable devices) is no root folder GUID: <unknown>, not a fake GUID.
            var view = new byte[40];
            BitConverter.GetBytes((ushort)40).CopyTo(view, 0);
            view[2] = 0x1F;
            BitConverter.GetBytes((ushort)30).CopyTo(view, 4);
            BitConverter.GetBytes(0x23A3DFD5u).CopyTo(view, 6);
            var search = TreeLnkParser.Parse(IdListLnk(IdListOf(true, view,
                IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "Q.TXT", "q.txt"))))).Fields;
            if (FieldOf(search, "IdListPath") != @"<unknown>\q.txt" || FieldOf(search, "IdListKinds") != "Unknown;FileEntry" ||
                search.ContainsKey("Path"))
                return LogFailCheck(log, "IdList_users_property_view", FieldOf(search, "IdListPath"));

            // The Internet root with a URI item: Path is the URI itself.
            var web = TreeLnkParser.Parse(IdListLnk(IdListOf(true,
                IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("871C5380-42A0-1069-A2EA-08002B30309D"))),
                IdItem(TreeUserActivityTestHelpers.BuildUriItem("http://example.test/a?b=1", true))))).Fields;
            if (FieldOf(web, "Path") != "http://example.test/a?b=1" ||
                FieldOf(web, "IdListPath") != @"The Internet\http://example.test/a?b=1" || FieldOf(web, "IdListKinds") != "RootFolder;Uri")
                return LogFailCheck(log, "IdList_uri", FieldOf(web, "Path") + " / " + FieldOf(web, "IdListPath"));

            // LinkInfo and IDList: Path stays the LinkInfo path, IdListPath is separate and there is no IDList note.
            var both = TreeLnkParser.Parse(IdListLnk(MyComputerCDriveList("temp", "x.txt"), @"E:\other.txt"));
            if (FieldOf(both.Fields, "Path") != @"E:\other.txt" || both.PathFromIdList ||
                FieldOf(both.Fields, "IdListPath") != @"My Computer\C:\temp\x.txt" ||
                (FieldOf(both.Fields, "ParserNote") ?? "").Contains(TreeLnkParser.IdListPathNote))
                return LogFailCheck(log, "IdList_with_linkinfo", string.Join("|", both.Fields.Select(x => x.Key + "=" + x.Value)));
            return true;
        }

        private static bool TreeLnkIdList_malformed(StringBuilder log)
        {
            byte[] root = IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListMyComputer));
            byte[] drive = IdItem(TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\"));
            const string linkInfoPath = @"E:\kept.txt";
            var cases = new List<KeyValuePair<string, byte[]>>();
            foreach (ushort size in new ushort[] { 1, 2 })
                cases.Add(new KeyValuePair<string, byte[]>("size " + size,
                    IdListOf(false, root, BitConverter.GetBytes(size), new byte[6])));
            byte[] past = IdListOf(false, root, BitConverter.GetBytes((ushort)500), new byte[6]);
            cases.Add(new KeyValuePair<string, byte[]>("past end", past));
            cases.Add(new KeyValuePair<string, byte[]>("no terminator", IdListOf(false, root, drive)));
            cases.Add(new KeyValuePair<string, byte[]>("odd tail", IdListOf(false, root, drive, new byte[] { 7 })));
            var many = new List<byte[]> { root, drive };
            for (int i = 0; i < 70; i++) many.Add(IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "D" + i)));
            cases.Add(new KeyValuePair<string, byte[]>("item cap", IdListOf(true, many.ToArray())));
            var longNames = new List<byte[]> { root, drive };
            for (int i = 0; i < 8; i++)
                longNames.Add(IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "L" + i, new string((char)('a' + i), 900))));
            cases.Add(new KeyValuePair<string, byte[]>("long path", IdListOf(true, longNames.ToArray())));

            foreach (var item in cases)
            {
                // With LinkInfo: the shortcut and its LinkInfo path survive; without: no Path from a partial list.
                Dictionary<string, string> withInfo = null, alone = null;
                try
                {
                    withInfo = TreeLnkParser.Parse(IdListLnk(item.Value, linkInfoPath)).Fields;
                    alone = TreeLnkParser.Parse(IdListLnk(item.Value)).Fields;
                }
                catch (Exception ex) { return LogFailCheck(log, "IdList_malformed_throw", item.Key + ": " + ex.Message); }
                string note = FieldOf(withInfo, "ParserNote") ?? "";
                if (FieldOf(withInfo, "Path") != linkInfoPath || !note.Contains("Shell item list") ||
                    FieldOf(withInfo, "IdListPath") == null || !FieldOf(withInfo, "IdListPath").StartsWith(@"My Computer"))
                    return LogFailCheck(log, "IdList_malformed_linkinfo", item.Key + ": " + string.Join("|", withInfo.Select(x => x.Key + "=" + x.Value)));
                if (alone.Count == 0 || alone.ContainsKey("Path") || FieldOf(alone, "IdListPath").Length > TreeLnkIdList.MaxPathChars ||
                    alone.Keys.Any(k => k.EndsWith("Note") && k != "ParserNote"))
                    return LogFailCheck(log, "IdList_malformed_alone", item.Key + ": " + string.Join("|", alone.Select(x => x.Key + "=" + x.Value)));
            }
            var capped = TreeLnkIdList.Decode(IdListOf(true, many.ToArray()), 0, IdListOf(true, many.ToArray()).Length);
            if (capped.Items != TreeLnkIdList.MaxItems || capped.Complete || !capped.Note.Contains("more than 64"))
                return LogFailCheck(log, "IdList_item_cap", capped.Items + " " + capped.Note);

            // Bytes after the terminator are noted; the items before it are complete.
            var trailing = TreeLnkParser.Parse(IdListLnk(IdListOf(false, root, drive, new byte[] { 0, 0, 9, 9 }))).Fields;
            if (FieldOf(trailing, "Path") != @"C:\" || !FieldOf(trailing, "ParserNote").Contains("bytes after its terminator"))
                return LogFailCheck(log, "IdList_trailing", string.Join("|", trailing.Select(x => x.Key + "=" + x.Value)));
            // A declared list size past the file still rejects the shortcut as before.
            if (TreeLnkParser.Parse(IdListLnk(IdListOf(true, root), null, 4000)).Fields.Count != 0)
                return LogFailCheck(log, "IdList_size_past_file");
            // An empty list (only the terminator) or one with nothing decodable adds no IDList fields.
            var empty = TreeLnkParser.Parse(IdListLnk(IdListOf(true), linkInfoPath)).Fields;
            if (empty.ContainsKey("IdListPath") || FieldOf(empty, "Path") != linkInfoPath)
                return LogFailCheck(log, "IdList_empty");
            var undecoded = TreeLnkParser.Parse(IdListLnk(IdListOf(true, IdItem(TreeUserActivityTestHelpers.BuildUnknownTypeItem(0x99))))).Fields;
            if (undecoded.ContainsKey("IdListPath") || undecoded.ContainsKey("Path") || !FieldOf(undecoded, "ParserNote").Contains("undecoded"))
                return LogFailCheck(log, "IdList_undecoded");
            // Random damage and every truncated list: the unguarded decoder (DecodeCore) must not throw (an exception
            // fails this test through RunOne), the guarded path must swallow none, and the LinkInfo path always survives.
            byte[] good = IdListLnk(MyComputerCDriveList("dir", "file.txt"), linkInfoPath);
            int listEnd = 78 + BitConverter.ToUInt16(good, 76);
            int caughtBefore = TreeLnkIdList.CaughtExceptionsForTest;
            var rng = new Random(20261229);
            for (int n = 0; n < 2000; n++)
            {
                byte[] damaged = (byte[])good.Clone();
                for (int k = 0; k < 4; k++) damaged[78 + rng.Next(listEnd - 78)] = (byte)rng.Next(256);
                TreeLnkIdList.DecodeCore(damaged, 78, listEnd);
                TreeLnkIdList.DecodeCore(damaged, 78, 78 + rng.Next(listEnd - 78 + 1));
                var fields = TreeLnkParser.Parse(damaged).Fields;
                if (FieldOf(fields, "Path") != linkInfoPath) return LogFailCheck(log, "IdList_fuzz", n.ToString());
            }
            for (int n = 78; n <= listEnd; n++) TreeLnkIdList.DecodeCore(good, 78, n);
            for (int n = 0; n < good.Length; n++) TreeLnkParser.Parse(good.Take(n).ToArray());
            if (TreeLnkIdList.CaughtExceptionsForTest != caughtBefore)
                return LogFailCheck(log, "IdList_fuzz_swallowed", (TreeLnkIdList.CaughtExceptionsForTest - caughtBefore).ToString());

            // The existing LNK fixtures parse as before (none has an IDList). The two LocalBasePath fixtures have no
            // VolumeID, so this parser rejects them as it did before; the header-only one keeps its header fields.
            foreach (var fixture in FixtureCorpus.Build().Where(x => x.Format == "lnk"))
            {
                var parsed = TreeLnkParser.Parse(fixture.Content);
                var fields = parsed.Fields;
                bool expected = fixture.RelativePath.EndsWith("no_linkinfo_flag.lnk")
                    ? fields.Count == 1 && FieldOf(fields, "TargetSize") == "0"
                    : fields.Count == 0;
                if (!expected || parsed.PathFromIdList)
                    return LogFailCheck(log, "IdList_fixture", fixture.RelativePath + ": " + string.Join("|", fields.Select(x => x.Key + "=" + x.Value)));
            }
            return true;
        }

        // IDList-only link padded to the 160-byte stream size the jump list test container uses.
        private static byte[] IdListDestinationLink()
        {
            var link = IdListLnk(IdListOf(true,
                IdItem(TreeUserActivityTestHelpers.BuildRootFolderItem(IdListMyComputer)),
                IdItem(TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\")),
                IdItem(TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "A.TXT"))));
            if (link.Length > 160) throw new InvalidOperationException("link too long");
            Array.Resize(ref link, 160);
            return link;
        }

        private static bool TreeLnkIdList_jump_lists_and_facts(StringBuilder log)
        {
            // Automatic: the DestList name stays the Path when present; the decoded list is IdListPath, without its note.
            var bytes = DestinationContainer(4, 2);
            IdListDestinationLink().CopyTo(bytes, 2048);
            var first = TreeJumpListParser.Parse(bytes, true).Entries[0];
            if (first.Fields["Path"] != @"E:\d" || first.Fields["IdListPath"] != @"My Computer\C:\A.TXT" ||
                first.Fields.ContainsKey("DestListPath") || first.Note.Contains(TreeLnkParser.IdListPathNote))
                return LogFailCheck(log, "IdList_jump_destlist", string.Join("|", first.Fields.Select(x => x.Key + "=" + x.Value)) + first.Note);
            // Without a DestList name the decoded path becomes the Path.
            bytes = DestinationContainer(4, 1);
            IdListDestinationLink().CopyTo(bytes, 2048);
            WriteCfbUInt16(bytes, 2560 + 32 + 130 - 2, 0);
            var noName = TreeJumpListParser.Parse(bytes, true).Entries[0];
            if (noName.Fields["Path"] != @"C:\A.TXT" || !noName.Note.Contains(TreeLnkParser.IdListPathNote))
                return LogFailCheck(log, "IdList_jump_no_name", string.Join("|", noName.Fields.Select(x => x.Key + "=" + x.Value)) + noName.Note);
            // Custom destination: the link is no longer "target not readable".
            var header = new byte[12];
            header[0] = 2;
            var custom = TreeJumpListParser.Parse(header.Concat(IdListDestinationLink().Take(147)).Concat(BitConverter.GetBytes(0xBABFFBAB)).ToArray(), false);
            if (custom.Fallback || custom.Entries.Count != 1 || custom.Entries[0].Fields["Path"] != @"C:\A.TXT" ||
                custom.Entries[0].Note.Contains("target not readable"))
                return LogFailCheck(log, "IdList_jump_custom", custom.Note + " / " + (custom.Entries.Count > 0 ? custom.Entries[0].Note : ""));

            // Tree LNK facts carry Path, IdListPath and IdListKinds as entities.
            string root = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            Directory.CreateDirectory(root);
            try
            {
                var tree = new WindowsTree();
                var data = new CaseData { ExtractPath = root, WindowsTree = tree };
                string path = Path.Combine(root, "a");
                File.WriteAllBytes(path, IdListLnk(MyComputerCDriveList("Users", "p", "notes.txt")));
                tree.LnkFiles.Add(new TreeLnkFile { FilePath = path, OriginalPath = RecentRoot + "a.lnk",
                    RelativePath = RecentRoot.Substring(2) + "a.lnk", Profile = "p" });
                var fact = FactStore.BuildFromCase(data).Facts.Single(item => item.Id.StartsWith("TreeLnk_"));
                if (!fact.EntityRefs.Any(e => e.Type == "Path" && e.Value == @"C:\Users\p\notes.txt") ||
                    !fact.EntityRefs.Any(e => e.Type == "IdListPath" && e.Value == @"My Computer\C:\Users\p\notes.txt") ||
                    !fact.EntityRefs.Any(e => e.Type == "IdListKinds") || !fact.ParserNote.Contains(TreeLnkParser.IdListPathNote))
                    return LogFailCheck(log, "IdList_tree_fact", string.Join("|", fact.EntityRefs.Select(e => e.Type + "=" + e.Value)));
            }
            finally { TryDeleteDir(root); }
            if (FactStoreBuildCoordinator.WindowsRulesRevision < 24) return LogFailCheck(log, "IdList_revision");
            return true;
        }
    }
}
#endif
