#if INCLUDE_TESTS
using System;
using System.Text;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeUserActivity_ShellItemDecoderTypesAndVersions(StringBuilder log)
        {
            // 1. 0x1F Root Folder GUIDs (mapped, profile-aware, and unknown).
            ShellItemDecodeResult myComp = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D")));
            ShellItemDecodeResult profWithUser = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("59031A47-3F72-44A7-89C5-5595FE6B30EE")), "alice");
            ShellItemDecodeResult profNoUser = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("59031A47-3F72-44A7-89C5-5595FE6B30EE")));
            ShellItemDecodeResult prof2WithUser = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("5E6C858F-0E22-4760-9AFE-EA3317B67173")), "bob");
            ShellItemDecodeResult recycle = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("645FF040-5081-101B-9F08-00AA002F954E")));
            ShellItemDecodeResult network = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("F02C1A0D-BE21-4350-88B0-7367FC96EF3C")));
            ShellItemDecodeResult quickAccess = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("679F85CB-0220-4080-B29B-5540CC05AAB6")));
            Guid unknownGuid = new Guid("11223344-5566-7788-99AA-BBCCDDEEFF00");
            ShellItemDecodeResult unknownRoot = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildRootFolderItem(unknownGuid));

            if (myComp.Segment != "My Computer" || myComp.Kind != ShellItemKind.RootFolder ||
                profWithUser.Segment != @"Users\alice" || profNoUser.Segment != "User Folder" ||
                prof2WithUser.Segment != @"Users\bob" || recycle.Segment != "Recycle Bin" ||
                network.Segment != "Network" || quickAccess.Segment != "Quick Access" ||
                unknownRoot.Segment != "{11223344-5566-7788-99AA-BBCCDDEEFF00}")
                return LogFailCheck(log, "ShellItemRootFolders", "root folder mismatch");

            // 2. Volume items (0x2F, 0x2E, 0x23, 0x25, 0x29, 0x2A) + GUID fallback.
            byte[] volTypes = { 0x2E, 0x2F, 0x23, 0x25, 0x29, 0x2A };
            for (int i = 0; i < volTypes.Length; i++)
            {
                ShellItemDecodeResult v = ShellItemDecoder.Decode(
                    TreeUserActivityTestHelpers.BuildVolumeItem(volTypes[i], @"C:\"));
                if (v.Segment != @"C:\" || v.Kind != ShellItemKind.Volume)
                    return LogFailCheck(log, "ShellItemVolume", "type 0x" + volTypes[i].ToString("X2") + " got " + v.Segment);
            }
            Guid volGuid = new Guid("AABBCCDD-1122-3344-5566-77889900AABB");
            ShellItemDecodeResult volFallback = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildVolumeItem(0x2E, null, volGuid, 0x80));
            if (volFallback.Segment != "{AABBCCDD-1122-3344-5566-77889900AABB}" || volFallback.Kind != ShellItemKind.RootFolder)
                return LogFailCheck(log, "ShellItemVolumeGuid", "got " + volFallback.Segment + ", kind=" + volFallback.Kind);

            // 3. File entry 0x31/0x32/0x35 + extension block versions 3, 7, 8, 9 + FAT times.
            DateTime created = new DateTime(2025, 4, 12, 9, 14, 22, DateTimeKind.Unspecified);
            DateTime accessed = new DateTime(2026, 6, 18, 17, 5, 40, DateTimeKind.Unspecified);
            ushort[] versions = { 3, 7, 8, 9 };
            for (int i = 0; i < versions.Length; i++)
            {
                string longName = "LongFolder_v" + versions[i];
                ShellItemDecodeResult fe = ShellItemDecoder.Decode(
                    TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "LONGFO~1", longName, versions[i], created, accessed));
                if (fe.Kind != ShellItemKind.FileEntry || fe.Segment != longName ||
                    !fe.HasCreatedTime || fe.CreatedLocal != created ||
                    !fe.HasAccessedTime || fe.AccessedLocal != accessed)
                    return LogFailCheck(log, "ShellItemBeefV" + versions[i],
                        "seg=" + fe.Segment + ", created=" + fe.HasCreatedTime + ", accessed=" + fe.HasAccessedTime);
            }
            ShellItemDecodeResult shortOnly = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildFileEntryItem(0x32, "REPORT.TXT"));
            ShellItemDecodeResult unicode0x35 = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildFileEntryItem(0x35, "UniFolder", null, 9, null, null, true));
            ShellItemDecodeResult ascii0x35 = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildFileEntryItem(0x35, "DOCS", "DocumentsLong", 9));
            if (shortOnly.Segment != "REPORT.TXT" || unicode0x35.Segment != "UniFolder" || ascii0x35.Segment != "DocumentsLong")
                return LogFailCheck(log, "ShellItemFileVariants",
                    "short=" + shortOnly.Segment + ", u35=" + unicode0x35.Segment + ", a35=" + ascii0x35.Segment);

            // 4. Network location 0x40..0x4F.
            ShellItemDecodeResult net = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildNetworkLocationItem(0x47, @"\\filesrv\share", 0x00));
            if (net.Kind != ShellItemKind.NetworkLocation || net.Segment != @"\\filesrv\share")
                return LogFailCheck(log, "ShellItemNetwork", "got " + net.Segment);

            // 5. URI 0x61 (ASCII, Unicode, sub-data header, compact header, and 1,024-char bound).
            ShellItemDecodeResult uriAscii = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildUriItem("http://example.com/a", false, false, false));
            ShellItemDecodeResult uriUni = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildUriItem("https://example.org/b", true, true, false));
            ShellItemDecodeResult uriCompact = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildUriItem("ftp://host.local/pub", true, false, true));
            string longUrl = "https://example.com/" + new string('x', 1500);
            ShellItemDecodeResult uriBounded = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildUriItem(longUrl, false, false, false));
            if (uriAscii.Kind != ShellItemKind.Uri || uriAscii.Segment != "http://example.com/a" ||
                uriUni.Segment != "https://example.org/b" || uriCompact.Segment != "ftp://host.local/pub" ||
                uriBounded.Segment == null || uriBounded.Segment.Length != 1024)
                return LogFailCheck(log, "ShellItemUri",
                    "ascii=" + uriAscii.Segment + ", uni=" + uriUni.Segment + ", compact=" + uriCompact.Segment +
                    ", boundedLen=" + (uriBounded.Segment != null ? uriBounded.Segment.Length : -1));

            // 6. Control panel 0x71.
            Guid cpGuid = new Guid("21EC2020-3AEA-1069-A2DD-08002B30309D");
            ShellItemDecodeResult cp = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildControlPanelItem(cpGuid));
            if (cp.Kind != ShellItemKind.ControlPanel || cp.Segment != "{21EC2020-3AEA-1069-A2DD-08002B30309D}")
                return LogFailCheck(log, "ShellItemControlPanel", "got " + cp.Segment);

            // 7. Delegate 0x74 (post-GUID BEEF0004, compact inner BEEF0004, and non-CFSF).
            ShellItemDecodeResult delPost = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildDelegateItem("DOWNLO~1", "Downloads", 9, true, true, created, accessed));
            ShellItemDecodeResult delCompact = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildDelegateItem("DOCUME~1", "Documents", 8, false, true));
            ShellItemDecodeResult delBad = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildDelegateItem("BAD", null, 9, false, false));
            if (delPost.Kind != ShellItemKind.Delegate || delPost.Segment != "Downloads" || !delPost.HasCreatedTime ||
                delCompact.Kind != ShellItemKind.Delegate || delCompact.Segment != "Documents" ||
                delBad.Segment != null || delBad.Note != "shell item type 0x74 not decoded")
                return LogFailCheck(log, "ShellItemDelegate",
                    "post=" + delPost.Segment + ", compact=" + delCompact.Segment + ", badNote=" + delBad.Note);

            // 8. 0x00 property store / MTP and unknown type 0x55.
            ShellItemDecodeResult unk00 = ShellItemDecoder.Decode(TreeUserActivityTestHelpers.BuildUnknownTypeItem(0x00));
            ShellItemDecodeResult unk55 = ShellItemDecoder.Decode(TreeUserActivityTestHelpers.BuildUnknownTypeItem(0x55));
            if (unk00.Segment != null || unk00.Note != "shell item type 0x00 not decoded" ||
                unk55.Segment != null || unk55.Note != "shell item type 0x55 not decoded")
                return LogFailCheck(log, "ShellItemUnknown", "0x00=" + unk00.Note + ", 0x55=" + unk55.Note);

            return true;
        }

        private static bool TreeUserActivity_ShellItemMalformedNeverThrows(StringBuilder log)
        {
            byte[][] badInputs =
            {
                null,
                new byte[0],
                new byte[] { 0x01 },
                new byte[] { 0x00, 0x00 },
                new byte[] { 0x00, 0x00, 0x31, 0x00 },             // size 0
                new byte[] { 0x01, 0x00, 0x31, 0x00 },             // size 1
                new byte[] { 0x02, 0x00, 0x31, 0x00 },             // size 2
                new byte[] { 0xFF, 0x00, 0x31, 0x00, 0x00 },       // size past end
                new byte[] { 0xFF, 0xFF, 0x31, 0x00, 0x00 },       // huge size 65535
                new byte[] { 0x08, 0x00, 0x1F, 0x00, 1, 2, 3, 4 }, // short 0x1F
                new byte[] { 0x10, 0x00, 0x71, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, // short 0x71
                new byte[] { 0x0E, 0x00, 0x31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },       // short 0x31
                new byte[] { 0x05, 0x00, 0x47, 0, 0 },             // short 0x47
                new byte[] { 0x04, 0x00, 0x61, 0x80 },             // short 0x61
                new byte[] { 0x0C, 0x00, 0x74, 0, 0, 0, (byte)'C', (byte)'F', (byte)'S', (byte)'F', 0xFF, 0xFF } // bad 0x74
            };

            for (int i = 0; i < badInputs.Length; i++)
            {
                ShellItemDecodeResult r = ShellItemDecoder.Decode(badInputs[i]);
                if (r == null || r.Segment != null || string.IsNullOrEmpty(r.Note))
                    return LogFailCheck(log, "MalformedCase" + i, "expected null segment + note");
            }

            // Name without null terminator (2,000 bytes -> bounded to 1,024 chars, never throws).
            var noTerm = new byte[14 + 2000];
            SyntheticRegfBuilder.WriteUInt16LE(noTerm, 0, (ushort)noTerm.Length);
            noTerm[2] = 0x31;
            for (int i = 14; i < noTerm.Length; i++) noTerm[i] = (byte)'A';
            ShellItemDecodeResult noTermRes = ShellItemDecoder.Decode(noTerm);
            if (noTermRes.Segment == null || noTermRes.Segment.Length != 1024 || string.IsNullOrEmpty(noTermRes.Note))
                return LogFailCheck(log, "MalformedNoTerm", "len=" + (noTermRes.Segment != null ? noTermRes.Segment.Length : -1));

            // Extension block size past end -> falls back to short name with note, never throws.
            var extPast = new byte[14 + 6 + 12];
            SyntheticRegfBuilder.WriteUInt16LE(extPast, 0, (ushort)extPast.Length);
            extPast[2] = 0x31;
            extPast[14] = (byte)'D'; extPast[15] = (byte)'I'; extPast[16] = (byte)'R'; extPast[17] = (byte)'1';
            // Offset 20: extension block claiming size 500 (past end 32).
            SyntheticRegfBuilder.WriteUInt16LE(extPast, 20, 500);
            SyntheticRegfBuilder.WriteUInt16LE(extPast, 22, 9);
            SyntheticRegfBuilder.WriteUInt32LE(extPast, 24, 0xBEEF0004u);
            ShellItemDecodeResult extPastRes = ShellItemDecoder.Decode(extPast);
            if (extPastRes.Segment != "DIR1" || string.IsNullOrEmpty(extPastRes.Note))
                return LogFailCheck(log, "MalformedExtPastEnd", "seg=" + extPastRes.Segment + ", note=" + extPastRes.Note);

            // Extension block size < 8 (must not infinite-loop!).
            SyntheticRegfBuilder.WriteUInt16LE(extPast, 20, 4);
            ShellItemDecodeResult extTinyRes = ShellItemDecoder.Decode(extPast);
            if (extTinyRes.Segment != "DIR1")
                return LogFailCheck(log, "MalformedExtTiny", "seg=" + extTinyRes.Segment);

            // Nested 0x74 inside 0x74 (must NOT recurse).
            var nested74 = new byte[40];
            SyntheticRegfBuilder.WriteUInt16LE(nested74, 0, 40);
            nested74[2] = 0x74;
            SyntheticRegfBuilder.WriteUInt16LE(nested74, 4, 24);
            nested74[6] = (byte)'C'; nested74[7] = (byte)'F'; nested74[8] = (byte)'S'; nested74[9] = (byte)'F';
            SyntheticRegfBuilder.WriteUInt16LE(nested74, 10, 20);
            nested74[12] = 0x74;
            ShellItemDecodeResult nestedRes = ShellItemDecoder.Decode(nested74);
            if (nestedRes.Segment != null || string.IsNullOrEmpty(nestedRes.Note))
                return LogFailCheck(log, "MalformedNested74", "expected null segment");

            // Invalid FAT timestamps in BEEF0004 (Feb 30, hour 25) -> ignored cleanly, long name still decoded.
            byte[] badFatItem = TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "BADFAT", "GoodLongName", 9);
            // Patch invalid FAT date (Feb 30 = month 2, day 30) and time (hour 25) at BEEF0004 +8 / +12.
            int extOff = 14 + 8; // "BADFAT\0\0" = 8 bytes
            SyntheticRegfBuilder.WriteUInt16LE(badFatItem, extOff + 8, (ushort)((45 << 9) | (2 << 5) | 30));
            SyntheticRegfBuilder.WriteUInt16LE(badFatItem, extOff + 10, (ushort)(25 << 11));
            SyntheticRegfBuilder.WriteUInt16LE(badFatItem, extOff + 12, (ushort)((45 << 9) | (13 << 5) | 1));
            ShellItemDecodeResult badFatRes = ShellItemDecoder.Decode(badFatItem);
            if (badFatRes.Segment != "GoodLongName" || badFatRes.HasCreatedTime || badFatRes.HasAccessedTime)
                return LogFailCheck(log, "MalformedBadFat", "seg=" + badFatRes.Segment);

            return true;
        }

        private static byte[] BuildCdBurnItem(byte[] inner, int declaredInnerSize)
        {
            var item = new byte[20 + inner.Length];
            int size = item.Length;
            item[0] = (byte)(size & 0xFF);
            item[1] = (byte)(size >> 8);
            item[2] = 0x00;
            item[4] = (byte)'A'; item[5] = (byte)'u'; item[6] = (byte)'g'; item[7] = (byte)'M';
            item[8] = 4;
            item[12] = 2;
            item[18] = 1;
            Buffer.BlockCopy(inner, 0, item, 20, inner.Length);
            item[20] = (byte)(declaredInnerSize & 0xFF);
            item[21] = (byte)(declaredInnerSize >> 8);
            return item;
        }

        private static bool TreeUserActivity_ShellItemCdBurnAndNames(StringBuilder log)
        {
            byte[] inner = TreeUserActivityTestHelpers.BuildFileEntryItem(0x31, "PROJEC~1", "Project files", 9);
            int innerSize = inner[0] | (inner[1] << 8);
            ShellItemDecodeResult ok = ShellItemDecoder.Decode(BuildCdBurnItem(inner, innerSize));
            if (ok.Segment != "Project files" || ok.Kind != ShellItemKind.FileEntry)
                return LogFailCheck(log, "CdBurnItem", "segment=" + (ok.Segment ?? "<null>") + ", kind=" + ok.Kind);

            ShellItemDecodeResult tooBig = ShellItemDecoder.Decode(BuildCdBurnItem(inner, inner.Length + 1));
            if (tooBig.Segment != null)
                return LogFailCheck(log, "CdBurnInnerPastEnd", "segment=" + tooBig.Segment);

            byte[] notFile = (byte[])inner.Clone();
            notFile[2] = 0x1F;
            ShellItemDecodeResult wrongType = ShellItemDecoder.Decode(BuildCdBurnItem(notFile, innerSize));
            if (wrongType.Segment != null)
                return LogFailCheck(log, "CdBurnInnerNotFileEntry", "segment=" + wrongType.Segment);

            ShellItemDecodeResult recent = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildRootFolderItem(new Guid("22877A6D-37A1-461A-91B0-DBDA5AAEBC99")));
            if (recent.Segment != "Recent Places")
                return LogFailCheck(log, "RecentPlacesName", "segment=" + (recent.Segment ?? "<null>"));

            const string userPrograms = "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}\\Tools\\a.lnk";
            string good = IR_Collect.Analysis.Correlation.TreeRegistryFacts.TryExpandUserAssistKnownFolder(userPrograms, "C", "bob");
            if (good != @"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Tools\a.lnk")
                return LogFailCheck(log, "UserProgramsExpansion", "expanded=" + (good ?? "<null>"));
            string[] badProfiles = { "..", ".", "a\\b", "a/b" };
            for (int i = 0; i < badProfiles.Length; i++)
            {
                if (IR_Collect.Analysis.Correlation.TreeRegistryFacts.TryExpandUserAssistKnownFolder(userPrograms, "C", badProfiles[i]) != null)
                    return LogFailCheck(log, "UserProgramsBadProfile", "profile=" + badProfiles[i]);
            }
            return true;
        }
    }
}
#endif
