#if INCLUDE_TESTS
using System;
using System.IO;
using System.Text;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeUserActivity_R2_ShellItemReviewAndNewLayouts(StringBuilder log)
        {
            return VerifyR2BeefV3AndDelegateLayouts(log) &&
                VerifyR2ClassMaskAnd0x2EGuid(log) &&
                VerifyR2Variable00KnownFolderAndPropertyView(log) &&
                VerifyR2ControlPanelAndZipContents(log);
        }

        private static bool VerifyR2BeefV3AndDelegateLayouts(StringBuilder log)
        {
            // A1: BEEF0004 v3 with non-zero localized-name size at +0x12 (0x0041 would read as 'A' if offset were 0x12).
            DateTime created = new DateTime(2025, 3, 14, 10, 20, 30, DateTimeKind.Unspecified);
            DateTime accessed = new DateTime(2026, 7, 1, 16, 40, 0, DateTimeKind.Unspecified);
            byte[] v3Block = TreeUserActivityTestHelpers.BuildBeef0004Block(3, "QuarterlyReports", created, accessed, 0x0041);
            byte[] v3Item;
            using (var ms = new MemoryStream())
            {
                var hdr = new byte[14];
                hdr[2] = 0x31;
                ms.Write(hdr, 0, hdr.Length);
                byte[] shortBytes = Encoding.ASCII.GetBytes("QUARTE~1\0\0");
                ms.Write(shortBytes, 0, shortBytes.Length);
                ms.Write(v3Block, 0, v3Block.Length);
                byte[] raw = ms.ToArray();
                SyntheticRegfBuilder.WriteUInt16LE(raw, 0, (ushort)raw.Length);
                v3Item = TreeUserActivityTestHelpers.AppendTerminator(raw);
            }
            ShellItemDecodeResult v3Res = ShellItemDecoder.Decode(v3Item);
            if (v3Res.Kind != ShellItemKind.FileEntry || v3Res.Segment != "QuarterlyReports" ||
                !v3Res.HasCreatedTime || v3Res.CreatedLocal != created ||
                !v3Res.HasAccessedTime || v3Res.AccessedLocal != accessed)
                return LogFailCheck(log, "R2BeefV3LocSize", "seg=" + (v3Res.Segment ?? "<null>") + ", note=" + (v3Res.Note ?? ""));

            // A2: Real 0x74 CFSF layout built independently: +10 is inner body size excluding its own 2 bytes;
            // body starts at +12 (0x31), short name at +24, two 16-byte GUIDs at +12+innerSize, BEEF0004 at +12+innerSize+32.
            byte[] delFull = TreeUserActivityTestHelpers.BuildDelegateItem(
                "SYNTH~1", "SyntheticDriveFolder", 9, true, true, created, accessed, true);
            ShellItemDecodeResult delFullRes = ShellItemDecoder.Decode(delFull);
            if (delFullRes.Kind != ShellItemKind.Delegate || delFullRes.Segment != "SyntheticDriveFolder" ||
                !delFullRes.HasCreatedTime || delFullRes.CreatedLocal != created)
                return LogFailCheck(log, "R2DelegateFull", "seg=" + (delFullRes.Segment ?? "<null>") + ", note=" + (delFullRes.Note ?? ""));

            // A2 edge case: inner short name + NUL ends EXACTLY at +12 + innerSize (no trailing padding, no BEEF0004).
            byte[] delExactShort = TreeUserActivityTestHelpers.BuildDelegateItem(
                "EXACTNAME", null, 9, true, true, null, null, false);
            ShellItemDecodeResult delExactShortRes = ShellItemDecoder.Decode(delExactShort);
            if (delExactShortRes.Kind != ShellItemKind.Delegate || delExactShortRes.Segment != "EXACTNAME" ||
                !string.IsNullOrEmpty(delExactShortRes.Note))
                return LogFailCheck(log, "R2DelegateExactShort", "seg=" + (delExactShortRes.Segment ?? "<null>") + ", note=" + (delExactShortRes.Note ?? ""));

            // Same exact inner size WITH a post-GUID BEEF0004 immediately after the two GUIDs at +12+innerSize+32.
            byte[] delExactLong = TreeUserActivityTestHelpers.BuildDelegateItem(
                "EXACT~1", "ExactBoundaryLongName", 9, true, true, null, null, false);
            ShellItemDecodeResult delExactLongRes = ShellItemDecoder.Decode(delExactLong);
            if (delExactLongRes.Kind != ShellItemKind.Delegate || delExactLongRes.Segment != "ExactBoundaryLongName")
                return LogFailCheck(log, "R2DelegateExactLong", "seg=" + (delExactLongRes.Segment ?? "<null>"));

            return true;
        }

        private static bool VerifyR2ClassMaskAnd0x2EGuid(StringBuilder log)
        {
            // C1: 0xC3 real network item (class 0x40 with high bit set) + provider & description strings.
            ShellItemDecodeResult netC3 = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0xC3NetworkItem(@"\\filesrv01\share", "Microsoft Network", "Team Share"));
            if (netC3.Kind != ShellItemKind.NetworkLocation || netC3.Segment != @"\\filesrv01\share" || !string.IsNullOrEmpty(netC3.Note))
                return LogFailCheck(log, "R2Net0xC3", "kind=" + netC3.Kind + ", seg=" + (netC3.Segment ?? "<null>"));

            // C1: High-bit file entry (0xB1 -> class 0x30) and volume (0xAF -> class 0x20); 0x85/0x9F stay undecoded.
            ShellItemDecodeResult feB1 = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildFileEntryItem(0xB1, "HIGHBIT", "HighBitFolder", 9));
            ShellItemDecodeResult volAf = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildVolumeItem(0xAF, @"E:\"));
            ShellItemDecodeResult unk85 = ShellItemDecoder.Decode(TreeUserActivityTestHelpers.BuildUnknownTypeItem(0x85));
            ShellItemDecodeResult unk9F = ShellItemDecoder.Decode(TreeUserActivityTestHelpers.BuildUnknownTypeItem(0x9F));
            if (feB1.Kind != ShellItemKind.FileEntry || feB1.Segment != "HighBitFolder" ||
                volAf.Kind != ShellItemKind.Volume || volAf.Segment != @"E:\" ||
                unk85.Segment != null || unk85.Note != "shell item type 0x85 not decoded" ||
                unk9F.Segment != null || unk9F.Note != "shell item type 0x9F not decoded")
                return LogFailCheck(log, "R2ClassMask", "fe=" + feB1.Segment + ", vol=" + volAf.Segment);

            // C2: 0x2E with GUID (size 0x14 and size 0x3A with extension block; flag 0x80 and flag 0x00 without drive).
            ShellItemDecodeResult dsk14 = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x2EGuidItem(new Guid("B4BFCC3A-DB2C-424C-B029-7FE99A87C641"), 0x80, false));
            ShellItemDecodeResult dl3A = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x2EGuidItem(new Guid("374DE290-123F-4565-9164-39C4925E467B"), 0x80, true));
            ShellItemDecodeResult doc00 = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x2EGuidItem(new Guid("D3162B92-9365-467A-956B-92703ACA08AF"), 0x00, false));
            ShellItemDecodeResult drive2F = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildVolumeItem(0x2F, @"C:\"));
            if (dsk14.Kind != ShellItemKind.RootFolder || dsk14.Segment != "Desktop" ||
                dl3A.Kind != ShellItemKind.RootFolder || dl3A.Segment != "Downloads" ||
                doc00.Kind != ShellItemKind.RootFolder || doc00.Segment != "Documents" ||
                drive2F.Kind != ShellItemKind.Volume || drive2F.Segment != @"C:\")
                return LogFailCheck(log, "R2Volume0x2E", "dsk=" + dsk14.Segment + ", dl=" + dl3A.Segment + ", doc=" + doc00.Segment);

            return true;
        }

        private static bool VerifyR2Variable00KnownFolderAndPropertyView(StringBuilder log)
        {
            // C3a: 0x00 Known Folder / Library (0x23FEBBEE at +6, GUID at +14).
            ShellItemDecodeResult musicLib = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x00KnownFolderItem(new Guid("2112AB0A-C86A-4FFE-A368-0DE96E47012E")));
            ShellItemDecodeResult picLib = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x00KnownFolderItem(new Guid("A990AE9F-A03B-4E80-94BC-9912D7504104")));
            ShellItemDecodeResult vidLib = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x00KnownFolderItem(new Guid("491E922F-5643-4AF4-A7EB-4E7A138D8174")));
            ShellItemDecodeResult docLib = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x00KnownFolderItem(new Guid("7B0DB17D-9CD2-4A93-9733-46CC89022E7C")));
            ShellItemDecodeResult userFolder = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x00KnownFolderItem(new Guid("374DE290-123F-4565-9164-39C4925E467B")));
            ShellItemDecodeResult unkKf = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x00KnownFolderItem(new Guid("01020304-0506-0708-090A-0B0C0D0E0F10")));
            if (musicLib.Segment != "Music Library" || picLib.Segment != "Pictures Library" ||
                vidLib.Segment != "Videos Library" || docLib.Segment != "Documents Library" ||
                userFolder.Segment != "Downloads" || unkKf.Segment != "{01020304-0506-0708-090A-0B0C0D0E0F10}")
                return LogFailCheck(log, "R2KnownFolder00", "music=" + musicLib.Segment + ", unk=" + unkKf.Segment);

            // C3b: Property view item with name property (id 10) AFTER another property (id 4), and after a different FMTID block.
            byte[] otherBlock = TreeUserActivityR2TestHelpers.Build1SpsBlock(
                TreeUserActivityR2TestHelpers.SyntheticOtherFmtid, true,
                TreeUserActivityR2TestHelpers.BuildLpwstrPropRecord(10u, "WrongFmtidValue"));
            byte[] storageBlock = TreeUserActivityR2TestHelpers.Build1SpsBlock(
                TreeUserActivityR2TestHelpers.StorageFmtid, true,
                TreeUserActivityR2TestHelpers.BuildLpwstrPropRecord(4u, "File folder"),
                TreeUserActivityR2TestHelpers.BuildLpwstrPropRecord(10u, "fileserver01"));
            ShellItemDecodeResult pvRes = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(otherBlock, storageBlock));
            if (pvRes.Kind != ShellItemKind.PropertyView || pvRes.Segment != "fileserver01")
                return LogFailCheck(log, "R2PropViewName", "kind=" + pvRes.Kind + ", seg=" + (pvRes.Segment ?? "<null>"));

            // C3b: Only id 4 (System.ItemTypeText) present -> NOT a name -> leave undecoded.
            byte[] id4OnlyBlock = TreeUserActivityR2TestHelpers.Build1SpsBlock(
                TreeUserActivityR2TestHelpers.StorageFmtid, true,
                TreeUserActivityR2TestHelpers.BuildLpwstrPropRecord(4u, "Network Server"));
            ShellItemDecodeResult id4Res = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(id4OnlyBlock));
            if (id4Res.Segment != null || id4Res.Note != "shell item type 0x00 not decoded")
                return LogFailCheck(log, "R2PropViewId4Only", "seg=" + (id4Res.Segment ?? "<null>") + ", note=" + (id4Res.Note ?? ""));

            // C3b: Truncated property record (claimed size past block end) and inflated VT_LPWSTR charCount -> never throws, undecoded.
            byte[] truncRecBlock = TreeUserActivityR2TestHelpers.Build1SpsBlock(
                TreeUserActivityR2TestHelpers.StorageFmtid, false,
                TreeUserActivityR2TestHelpers.BuildLpwstrPropRecord(4u, "Other"),
                TreeUserActivityR2TestHelpers.BuildTruncatedPropRecord(10u, 500u, 16));
            ShellItemDecodeResult truncRes = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(truncRecBlock));
            byte[] inflatedStrBlock = TreeUserActivityR2TestHelpers.Build1SpsBlock(
                TreeUserActivityR2TestHelpers.StorageFmtid, true,
                TreeUserActivityR2TestHelpers.BuildLpwstrPropRecord(10u, "Short", true));
            ShellItemDecodeResult inflatedRes = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x00PropertyViewItem(inflatedStrBlock));
            if (truncRes.Segment != null || inflatedRes.Segment != null)
                return LogFailCheck(log, "R2PropViewTruncated", "trunc=" + truncRes.Segment + ", inflated=" + inflatedRes.Segment);

            return true;
        }

        private static bool VerifyR2ControlPanelAndZipContents(StringBuilder log)
        {
            // C4: 0x01 Control Panel categories 0..11 + unknown id + wrong signature.
            string[] expectedCats =
            {
                "All Control Panel Items",
                "Appearance and Personalization",
                "Hardware and Sound",
                "Network and Internet",
                "Sound, Speech and Audio Devices",
                "System and Security",
                "Clock, Language, and Region",
                "Ease of Access",
                "Programs",
                "User Accounts and Family Safety",
                "Security Center",
                "Mobile PC"
            };
            for (uint i = 0; i < (uint)expectedCats.Length; i++)
            {
                ShellItemDecodeResult cat = ShellItemDecoder.Decode(
                    TreeUserActivityR2TestHelpers.Build0x01ControlPanelCategoryItem(i));
                if (cat.Kind != ShellItemKind.ControlPanel || cat.Segment != expectedCats[i])
                    return LogFailCheck(log, "R2CpCat" + i, "got " + (cat.Segment ?? "<null>"));
            }
            ShellItemDecodeResult catOther = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x01ControlPanelCategoryItem(99u));
            ShellItemDecodeResult catBadSig = ShellItemDecoder.Decode(
                TreeUserActivityR2TestHelpers.Build0x01ControlPanelCategoryItem(5u, 0x11223344u));
            if (catOther.Segment != "Category 99" || catBadSig.Segment != null || catBadSig.Note != "shell item type 0x01 not decoded")
                return LogFailCheck(log, "R2CpCatOther", "other=" + catOther.Segment + ", bad=" + catBadSig.Note);

            // C5: 0x71 Control Panel mapped GUIDs + unknown GUID.
            string[,] expectedCp =
            {
                { "36EEF7DB-88AD-4E81-AD49-0E313F0C35F8", "Windows Update" },
                { "ED834ED6-4B5A-4BFE-8F11-A626DCB6A921", "Personalization" },
                { "C555438B-3C23-4769-A71F-B6D3D9B6053A", "Display" },
                { "BB06C0E4-D293-4F75-8A90-CB05B6477EEE", "System" },
                { "60632754-C523-4B62-B45C-4172DA012619", "User Accounts" },
                { "7B81BE6A-CE2B-4676-A29E-EB907A5126C5", "Programs and Features" },
                { "D9EF8727-CAC2-4E60-809E-86F80A666C91", "BitLocker Drive Encryption" },
                { "BB64F8A7-BEE7-4E1A-AB8D-7D8273F7FDB6", "Action Center" },
                { "8E908FC9-BECC-40F6-915B-F4CA0E70D03D", "Network and Sharing Center" },
                { "4026492F-2F69-46B8-B9BF-5654FC07E423", "Windows Firewall" }
            };
            for (int i = 0; i < expectedCp.GetLength(0); i++)
            {
                ShellItemDecodeResult cp = ShellItemDecoder.Decode(
                    TreeUserActivityTestHelpers.BuildControlPanelItem(new Guid(expectedCp[i, 0])));
                if (cp.Kind != ShellItemKind.ControlPanel || cp.Segment != expectedCp[i, 1])
                    return LogFailCheck(log, "R2CpItem" + i, "got " + (cp.Segment ?? "<null>"));
            }
            ShellItemDecodeResult cpUnk = ShellItemDecoder.Decode(
                TreeUserActivityTestHelpers.BuildControlPanelItem(new Guid("99887766-5544-4332-8211-00AABBCCDDEE")));
            if (cpUnk.Segment != "{99887766-5544-4332-8211-00AABBCCDDEE}")
                return LogFailCheck(log, "R2CpItemUnk", "got " + (cpUnk.Segment ?? "<null>"));

            // C6: ZIP contents (0x1A, 0x34) under ZIP vs non-ZIP parent, plus invalid length fallback.
            byte[] zip1A = TreeUserActivityR2TestHelpers.BuildZipContentsItem(0x1A, "slides");
            ShellItemDecodeResult zipInZip = ShellItemDecoder.Decode(zip1A, null, true);
            ShellItemDecodeResult zipInDir = ShellItemDecoder.Decode(zip1A, null, false);
            byte[] zipBadLen = TreeUserActivityR2TestHelpers.BuildZipContentsItem(0x1A, "slides", 500u);
            ShellItemDecodeResult zipBadRes = ShellItemDecoder.Decode(zipBadLen, null, true);
            if (zipInZip.Kind != ShellItemKind.ZipContents || zipInZip.Segment != "slides" ||
                zipInDir.Segment != null || zipInDir.Note != "shell item type 0x1A not decoded" ||
                zipBadRes.Segment != null || zipBadRes.Note != "shell item type 0x1A not decoded")
                return LogFailCheck(log, "R2ZipContents",
                    "inZip=" + zipInZip.Segment + ", inDir=" + zipInDir.Note + ", bad=" + zipBadRes.Note);

            return true;
        }
    }
}
#endif
