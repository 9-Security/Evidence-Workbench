#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeUsbDevice_Win10Win7AndSerialUnique(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectUsbWin_");
            try
            {
                DateTime tFirst = new DateTime(2025, 1, 10, 8, 0, 0, DateTimeKind.Utc);
                DateTime tInstall = new DateTime(2025, 1, 10, 8, 1, 0, DateTimeKind.Utc);
                DateTime tConnect = new DateTime(2025, 6, 15, 12, 30, 45, DateTimeKind.Utc);
                DateTime tRemove = new DateTime(2025, 6, 15, 13, 0, 0, DateTimeKind.Utc);
                DateTime win7KeyTime = new DateTime(2021, 3, 14, 15, 9, 26, DateTimeKind.Utc);

                const string propsGuid = "{83da6326-97a6-4088-9453-a1923f573b29}";
                const string win10Class = "Disk&Ven_SanDisk&Prod_Cruzer_Glide_3.0&Rev_1.00";
                const string win10Inst = "4C530012450531101593&0";
                const string win10Serial = "4C530012450531101593";
                const string win10Friendly = "SanDisk Cruzer Glide 3.0 USB Device";
                const string win10Container = "{11111111-2222-3333-4444-555555555555}";
                const string volGuid = "{a1b2c3d4-e5f6-4789-9012-34567890abcd}";
                const string win10DevicePath = "_??_USBSTOR#" + win10Class + "#" + win10Inst + "#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";

                var sysB = new SyntheticRegfBuilder();
                sysB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 2u));

                // Windows 10 device with all four DEVPROP_TYPE_FILETIME (0xFFFF0010) timestamps.
                SyntheticRegfKey w10Key = sysB.Root.EnsurePath(@"ControlSet002\Enum\USBSTOR\" + win10Class + "\\" + win10Inst, win7KeyTime)
                    .AddValue(SyntheticRegfValue.Sz("FriendlyName", win10Friendly))
                    .AddValue(SyntheticRegfValue.Sz("ContainerID", win10Container));
                SyntheticRegfKey w10Props = w10Key.EnsurePath(@"Properties\" + propsGuid);
                w10Props.AddSubkey("0064").AddValue(MakeDevPropFileTime(tInstall));
                w10Props.AddSubkey("0065").AddValue(MakeDevPropFileTime(tFirst));
                w10Props.AddSubkey("0066").AddValue(MakeDevPropFileTime(tConnect));
                w10Props.AddSubkey("0067").AddValue(MakeDevPropFileTime(tRemove));

                // Windows 7 device with no Properties subkey.
                const string win7Class = "Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.00";
                const string win7Inst = "001CC0EC34E9BA81&0";
                const string win7Serial = "001CC0EC34E9BA81";
                sysB.Root.EnsurePath(@"ControlSet002\Enum\USBSTOR\" + win7Class + "\\" + win7Inst, win7KeyTime)
                    .AddValue(SyntheticRegfValue.Sz("FriendlyName", "Kingston DataTraveler USB Device"));

                // Non-unique Windows-generated serial ('&' at index 1).
                const string genClass = "CdRom&Ven_Generic&Prod_Flash&Rev_8.07";
                const string genInst = "7&12345678&0";
                sysB.Root.EnsurePath(@"ControlSet002\Enum\USBSTOR\" + genClass + "\\" + genInst, win7KeyTime)
                    .AddValue(SyntheticRegfValue.Sz("FriendlyName", "Generic Flash USB Device"));

                // Enum\USB VID/PID mapping: USBSTOR matches Win10; non-USBSTOR (usbhub) must NOT match Win7.
                sysB.Root.EnsurePath(@"ControlSet002\Enum\USB\VID_0781&PID_5571\" + win10Serial)
                    .AddValue(SyntheticRegfValue.Sz("Service", "USBSTOR"));
                sysB.Root.EnsurePath(@"ControlSet002\Enum\USB\VID_9999&PID_0001\" + win7Serial)
                    .AddValue(SyntheticRegfValue.Sz("Service", "usbhub"));

                sysB.Root.EnsurePath(@"ControlSet002\Enum\USB\VID_0781&PID_5571\7&12345678")
                    .AddValue(SyntheticRegfValue.Sz("Service", "USBSTOR"));
                // MountedDevices: drive letter, volume GUID, and an ignored 12-byte MBR signature.
                sysB.Root.EnsurePath("MountedDevices")
                    .AddValue(SyntheticRegfValue.Binary(@"\DosDevices\e:", Encoding.Unicode.GetBytes(win10DevicePath)))
                    .AddValue(SyntheticRegfValue.Binary(@"\??\Volume" + volGuid, Encoding.Unicode.GetBytes(win10DevicePath)))
                    .AddValue(SyntheticRegfValue.Binary(@"\DosDevices\C:", new byte[12]));

                var swB = new SyntheticRegfBuilder();
                swB.Root.EnsurePath(@"Microsoft\Windows Portable Devices\Devices\SWD#WPDBUSENUM#_??_USBSTOR#DISK&VEN_SANDISK&PROD_CRUZER_GLIDE_3.0&REV_1.00#" + win10Inst + "#{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}")
                    .AddValue(SyntheticRegfValue.Sz("FriendlyName", "Incident_drive"));

                var tree = new WindowsTree
                {
                    SystemHivePath = sysB.WriteTo(Path.Combine(root, "SYSTEM")),
                    SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                    SoftwareHivePath = swB.WriteTo(Path.Combine(root, "SOFTWARE")),
                    SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                };

                var data = new CaseData { WindowsTree = tree };
                var store = new FactStore();
                TreeRegistryFacts.Load(data, store);

                if (data.LoadWarnings.Count != 0)
                    return LogFailCheck(log, "TreeUsbDevice_Win10Win7", "unexpected warnings: " + string.Join(" | ", data.LoadWarnings.ToArray()));

                List<Fact> usbFacts = store.Facts.Where(f => f.Source == "UsbDevice").ToList();
                if (usbFacts.Count != 6)
                    return LogFailCheck(log, "TreeUsbDevice_Win10Win7", "expected 6 UsbDevice facts, got " + usbFacts.Count);
                if (usbFacts.Any(f => f.Action == "PortableDeviceRecorded"))
                    return LogFailCheck(log, "TreeUsbDevice_Win10Win7", "WPD label should attach to existing device, not emit PortableDeviceRecorded");

                List<Fact> w10Facts = usbFacts.Where(f => TaskEntity(f, "DeviceSerial") == win10Serial).ToList();
                if (w10Facts.Count != 4)
                    return LogFailCheck(log, "TreeUsbDevice_Win10Win7", "expected 4 Win10 facts, got " + w10Facts.Count);

                var expectedActions = new[] { "DeviceFirstInstalled", "DeviceInstalled", "DeviceLastConnected", "DeviceLastRemoved" };
                var expectedTimes = new[] { tFirst, tInstall, tConnect, tRemove };
                for (int i = 0; i < 4; i++)
                {
                    Fact f = w10Facts.FirstOrDefault(x => x.Action == expectedActions[i]);
                    bool ok = f != null &&
                        f.Id.StartsWith("TreeUsb_", StringComparison.Ordinal) &&
                        f.Time == expectedTimes[i] &&
                        f.Time.Kind == DateTimeKind.Utc &&
                        f.TimeKind == FactTimeMetadata.MetadataTimeKind &&
                        f.TimeConfidence == FactTimeMetadata.MediumConfidence &&
                        f.ParseLevel == FactProvenanceMetadata.StructuredParseLevel &&
                        !f.FallbackUsed &&
                        f.SourceFile == "C/Windows/System32/config/SYSTEM" &&
                        f.ParserNote == TreeRegistryFacts.UsbDeviceParserNote &&
                        TaskEntity(f, "DeviceVendor") == "SanDisk" &&
                        TaskEntity(f, "DeviceProduct") == "Cruzer_Glide_3.0" &&
                        TaskEntity(f, "DeviceRevision") == "1.00" &&
                        TaskEntity(f, "DeviceSerial") == win10Serial &&
                        TaskEntity(f, "SerialUnique") == "true" &&
                        TaskEntity(f, "DeviceClass") == win10Class &&
                        TaskEntity(f, "FriendlyName") == win10Friendly &&
                        TaskEntity(f, "VidPid") == "VID_0781&PID_5571" &&
                        TaskEntity(f, "DriveLetter") == "E:" &&
                        TaskEntity(f, "VolumeGuid") == volGuid &&
                        TaskEntity(f, "VolumeLabel") == "Incident_drive" &&
                        f.Details.Contains("ContainerID=" + win10Container) &&
                        f.Details.Contains("VolumeLabel=Incident_drive") &&
                        !f.Details.Contains("KeyLastWrite=");
                    if (!ok)
                        return LogFailCheck(log, "TreeUsbDevice_Win10Win7", "assertion failed for " + expectedActions[i]);
                }

                Fact w7Fact = usbFacts.FirstOrDefault(f => TaskEntity(f, "DeviceSerial") == win7Serial);
                bool w7Ok = w7Fact != null &&
                    w7Fact.Action == "DeviceRecorded" &&
                    w7Fact.Time == DateTime.MinValue &&
                    w7Fact.TimeKind == FactTimeMetadata.UnknownTimeKind &&
                    w7Fact.TimeConfidence == FactTimeMetadata.UnknownConfidence &&
                    w7Fact.FallbackUsed &&
                    TaskEntity(w7Fact, "DeviceVendor") == "Kingston" &&
                    TaskEntity(w7Fact, "DeviceProduct") == "DataTraveler" &&
                    TaskEntity(w7Fact, "DeviceRevision") == "1.00" &&
                    TaskEntity(w7Fact, "SerialUnique") == "true" &&
                    TaskEntity(w7Fact, "VidPid") == null &&
                    w7Fact.Details.Contains("KeyLastWrite=2021-03-14T15:09:26Z");
                if (!w7Ok)
                    return LogFailCheck(log, "TreeUsbDevice_Win10Win7", "Win7 DeviceRecorded check failed");

                Fact genFact = usbFacts.FirstOrDefault(f => TaskEntity(f, "DeviceSerial") == "7&12345678");
                bool genOk = genFact != null &&
                    TaskEntity(genFact, "VidPid") == null &&
                    genFact.Action == "DeviceRecorded" &&
                    TaskEntity(genFact, "SerialUnique") == "false" &&
                    TaskEntity(genFact, "DeviceClass") == genClass &&
                    genFact.Details.Contains("SerialUnique=false");
                if (!genOk)
                    return LogFailCheck(log, "TreeUsbDevice_Win10Win7", "non-unique serial check failed");

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeUsbDevice_EmdMgmtAndWpdOnly(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectUsbSw_");
            try
            {
                DateTime emdTime = new DateTime(2024, 9, 1, 10, 20, 30, DateTimeKind.Utc);
                var swB = new SyntheticRegfBuilder();
                SyntheticRegfKey emd = swB.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion\EMDMgmt");
                emd.AddSubkey("JOJ___Authorized USB_1551191358", false, "lh", emdTime);
                emd.AddSubkey("TO_B__IAMAN $_@_2657770370", false, "lh", emdTime);
                emd.AddSubkey("ED_Q___3389815368", false, "lh", emdTime);
                emd.AddSubkey("ED_Q__System Reserved_403308837", false, "lh", emdTime);
                emd.AddSubkey("_??_USBSTOR#Disk&Ven_SanDisk&Prod_Cruzer#4C530012450531101593&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}_MyUSB_123456", false, "lh", emdTime);
                // Invalid records must be skipped.
                emd.AddSubkey("BadRecord_notanumber", false, "lh", emdTime);
                emd.AddSubkey("BadRecord_99999999999", false, "lh", emdTime);
                emd.AddSubkey("NoUnderscore", false, "lh", emdTime);

                // WPD-only (no SYSTEM hive loaded) -> PortableDeviceRecorded fact.
                SyntheticRegfKey wpd = swB.Root.EnsurePath(@"Microsoft\Windows Portable Devices\Devices");
                wpd.AddSubkey("SWD#WPDBUSENUM#_??_USBSTOR#DISK&VEN_SANDISK&PROD_CRUZER_GLIDE_3.0&REV_1.00#4C530000261130109435&0#{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}")
                    .AddValue(SyntheticRegfValue.Sz("FriendlyName", "OnlySoftwareDrive"));
                wpd.AddSubkey("SWD#WPDBUSENUM#{00000000-0000-0000-0000-000000000001}")
                    .AddValue(SyntheticRegfValue.Sz("FriendlyName", "IgnoreNonUsb"));

                var data = new CaseData
                {
                    WindowsTree = new WindowsTree
                    {
                        SoftwareHivePath = swB.WriteTo(Path.Combine(root, "SOFTWARE")),
                        SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                    }
                };
                var store = new FactStore();
                TreeRegistryFacts.Load(data, store);

                if (data.LoadWarnings.Count != 0)
                    return LogFailCheck(log, "TreeUsbDevice_EmdMgmtAndWpdOnly", "unexpected warnings: " + string.Join(" | ", data.LoadWarnings.ToArray()));

                List<Fact> emdFacts = store.Facts.Where(f => f.Source == "EMDMgmt").ToList();
                if (emdFacts.Count != 5)
                    return LogFailCheck(log, "TreeUsbDevice_EmdMgmtAndWpdOnly", "expected 5 EMDMgmt facts, got " + emdFacts.Count);

                Fact f1 = emdFacts.FirstOrDefault(f => TaskEntity(f, "VolumeSerial") == "5C754D3E");
                Fact f2 = emdFacts.FirstOrDefault(f => TaskEntity(f, "VolumeSerial") == "9E6A5B82");
                Fact f3 = emdFacts.FirstOrDefault(f => TaskEntity(f, "VolumeSerial") == "CA0C7A48");
                Fact f4 = emdFacts.FirstOrDefault(f => TaskEntity(f, "VolumeSerial") == "180A0125");
                Fact f5 = emdFacts.FirstOrDefault(f => TaskEntity(f, "VolumeSerial") == "0001E240");

                bool emdOk =
                    f1 != null && f1.Id.StartsWith("TreeEmd_", StringComparison.Ordinal) &&
                    f1.Action == "VolumeObserved" &&
                    f1.Time == emdTime &&
                    f1.TimeKind == FactTimeMetadata.MetadataTimeKind &&
                    f1.TimeConfidence == FactTimeMetadata.MediumConfidence &&
                    f1.ParserNote == TreeRegistryFacts.EmdMgmtParserNote &&
                    TaskEntity(f1, "VolumeLabel") == "Authorized USB" &&
                    TaskEntity(f1, "DeviceSerial") == null &&
                    f2 != null && TaskEntity(f2, "VolumeLabel") == "IAMAN $_@" &&
                    f3 != null && TaskEntity(f3, "VolumeLabel") == null &&
                    f4 != null && TaskEntity(f4, "VolumeLabel") == "System Reserved" &&
                    f5 != null && TaskEntity(f5, "VolumeLabel") == "MyUSB" &&
                    TaskEntity(f5, "DeviceSerial") == "4C530012450531101593";
                if (!emdOk)
                    return LogFailCheck(log, "TreeUsbDevice_EmdMgmtAndWpdOnly", "EMDMgmt sample mismatch");

                List<Fact> wpdFacts = store.Facts.Where(f => f.Source == "UsbDevice").ToList();
                bool wpdOk = wpdFacts.Count == 1 &&
                    wpdFacts[0].Action == "PortableDeviceRecorded" &&
                    wpdFacts[0].Time == DateTime.MinValue &&
                    wpdFacts[0].TimeKind == FactTimeMetadata.UnknownTimeKind &&
                    wpdFacts[0].TimeConfidence == FactTimeMetadata.UnknownConfidence &&
                    wpdFacts[0].FallbackUsed &&
                    TaskEntity(wpdFacts[0], "DeviceSerial") == "4C530000261130109435" &&
                    TaskEntity(wpdFacts[0], "VolumeLabel") == "OnlySoftwareDrive";
                if (!wpdOk)
                    return LogFailCheck(log, "TreeUsbDevice_EmdMgmtAndWpdOnly", "WPD-only check failed");

                return true;
            }
            finally { TryDeleteDir(root); }
        }

        private static bool TreeUsbDevice_HostileInputsCapsAndRevision(StringBuilder log)
        {
            string root = CreateTempDir("IRCollectUsbHostile_");
            try
            {
                if (FactStoreBuildCoordinator.WindowsRulesRevision < 21)
                    return LogFailCheck(log, "TreeUsbDevice_Revision", "WindowsRulesRevision=" + FactStoreBuildCoordinator.WindowsRulesRevision);

                string hostileFriendly = "\u202E;Injected=1_" + new string('A', 2000);
                string hostileLabel = "\u202E;Evil=2_" + new string('L', 1500);
                const string propsGuid = "{83da6326-97a6-4088-9453-a1923f573b29}";
                const string devClass = "Disk&Ven_Bad&Prod_Len&Rev_1.0";
                const string devInst = "HOSTILE01&0";

                var sysB = new SyntheticRegfBuilder();
                sysB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
                SyntheticRegfKey devKey = sysB.Root.EnsurePath(@"ControlSet001\Enum\USBSTOR\" + devClass + "\\" + devInst)
                    .AddValue(SyntheticRegfValue.Sz("FriendlyName", hostileFriendly));
                SyntheticRegfKey props = devKey.EnsurePath(@"Properties\" + propsGuid);
                // Wrong lengths (4 bytes, 12 bytes) and out-of-range FILETIME (0) must be ignored cleanly.
                props.AddSubkey("0064").AddValue(new SyntheticRegfValue { Name = "", Type = (RegfValueType)0xFFFF0010u, Data = new byte[4] });
                props.AddSubkey("0065").AddValue(new SyntheticRegfValue { Name = "", Type = (RegfValueType)0xFFFF0010u, Data = new byte[12] });
                props.AddSubkey("0066").AddValue(new SyntheticRegfValue { Name = "", Type = (RegfValueType)0xFFFF0010u, Data = new byte[8] });

                // Hostile MountedDevices values: odd length, non-binary, oversized, and UTF-16 without USBSTOR#.
                sysB.Root.EnsurePath("MountedDevices")
                    .AddValue(SyntheticRegfValue.Binary(@"\DosDevices\F:", new byte[17]))
                    .AddValue(SyntheticRegfValue.Binary(@"\DosDevices\G:", new byte[51]))
                    .AddValue(SyntheticRegfValue.Binary(@"\DosDevices\H:", new byte[5000]))
                    .AddValue(SyntheticRegfValue.Sz(@"\DosDevices\I:", @"_??_USBSTOR#" + devClass + "#" + devInst + "#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"))
                    .AddValue(SyntheticRegfValue.Binary(@"\DosDevices\J:", Encoding.Unicode.GetBytes(@"DMIO:ID:not_a_usb_device_at_all")));

                var swB = new SyntheticRegfBuilder();
                swB.Root.EnsurePath(@"Microsoft\Windows Portable Devices\Devices\SWD#WPDBUSENUM#_??_USBSTOR#" + devClass + "#" + devInst + "#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}")
                    .AddValue(SyntheticRegfValue.Sz("FriendlyName", hostileLabel));

                var hostileData = new CaseData
                {
                    WindowsTree = new WindowsTree
                    {
                        SystemHivePath = sysB.WriteTo(Path.Combine(root, "HOSTILE_SYSTEM")),
                        SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                        SoftwareHivePath = swB.WriteTo(Path.Combine(root, "HOSTILE_SOFTWARE")),
                        SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
                    }
                };
                var hostileStore = new FactStore();
                TreeRegistryFacts.Load(hostileData, hostileStore);

                List<Fact> hostileFacts = hostileStore.Facts.Where(f => f.Source == "UsbDevice").ToList();
                bool hostileOk = hostileFacts.Count == 1 &&
                    hostileFacts[0].Action == "DeviceRecorded" &&
                    hostileFacts[0].Time == DateTime.MinValue &&
                    TaskEntity(hostileFacts[0], "DriveLetter") == null &&
                    (TaskEntity(hostileFacts[0], "FriendlyName") ?? "").Length == 1024 &&
                    (TaskEntity(hostileFacts[0], "VolumeLabel") ?? "").Length == 1024 &&
                    !hostileFacts[0].Details.Contains(";Injected=1") &&
                    !hostileFacts[0].Details.Contains(";Evil=2") &&
                    hostileFacts[0].Details.IndexOf('\u202E') < 0;
                if (!hostileOk)
                    return LogFailCheck(log, "TreeUsbDevice_Hostile", "hostile input validation failed");

                // Class cap test: 1,030 USBSTOR classes -> 6 skipped and reported via warning.
                var classCapB = new SyntheticRegfBuilder();
                classCapB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
                SyntheticRegfKey classRoot = classCapB.Root.EnsurePath(@"ControlSet001\Enum\USBSTOR");
                for (int c = 0; c < 1030; c++)
                    classRoot.AddSubkey("Disk&Ven_V&Prod_P" + c.ToString(CultureInfo.InvariantCulture) + "&Rev_1");
                var classCapData = new CaseData
                {
                    WindowsTree = new WindowsTree
                    {
                        SystemHivePath = classCapB.WriteTo(Path.Combine(root, "CLASSCAP_SYSTEM")),
                        SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM"
                    }
                };
                var classCapStore = new FactStore();
                TreeRegistryFacts.Load(classCapData, classCapStore);
                if (classCapStore.Facts.Count != 0 || !classCapData.LoadWarnings.Any(w => w.Contains("keys not read 6 in 1 hive")))
                    return LogFailCheck(log, "TreeUsbDevice_ClassCap", "warnings=" + string.Join(" | ", classCapData.LoadWarnings.ToArray()));

                // Device total cap test: 2 classes x 900 instances -> 1,024 with 776 skipped.
                var devCapB = new SyntheticRegfBuilder();
                devCapB.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
                SyntheticRegfKey devCapRoot = devCapB.Root.EnsurePath(@"ControlSet001\Enum\USBSTOR");
                for (int c = 0; c < 2; c++)
                {
                    SyntheticRegfKey cls = devCapRoot.AddSubkey("Disk&Ven_V&Prod_P" + c.ToString(CultureInfo.InvariantCulture) + "&Rev_1");
                    for (int n = 0; n < 900; n++)
                        cls.AddSubkey("S" + c.ToString(CultureInfo.InvariantCulture) + "_" + n.ToString(CultureInfo.InvariantCulture) + "&0");
                }
                var devCapData = new CaseData
                {
                    WindowsTree = new WindowsTree
                    {
                        SystemHivePath = devCapB.WriteTo(Path.Combine(root, "DEVCAP_SYSTEM")),
                        SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM"
                    }
                };
                var devCapStore = new FactStore();
                TreeRegistryFacts.Load(devCapData, devCapStore);
                int cappedCount = devCapStore.Facts.Count(f => f.Source == "UsbDevice");
                // Devices past the cap are dropped, so every emitted device fact says the list may be incomplete.
                if (cappedCount != 1024 || !devCapData.LoadWarnings.Any(w => w.Contains("keys not read 776 in 1 hive")) ||
                    devCapStore.Facts.Any(f => f.Source == "UsbDevice" && !f.ParserNote.Contains(TreeRegistryFacts.UsbDeviceIncompleteNote)))
                    return LogFailCheck(log, "TreeUsbDevice_DeviceCap", "count=" + cappedCount + ", warnings=" + string.Join(" | ", devCapData.LoadWarnings.ToArray()));

                return CheckUsbReviewCases(root, log);
            }
            finally { TryDeleteDir(root); }
        }

        private static bool CheckUsbReviewCases(string root, StringBuilder log)
        {
            string id;
            if (!TreeRegistryFacts.TryParseVidPidKeyName("vid_1abc&pid_0000&MI_01", out id) ||
                id != "VID_1ABC&PID_0000" ||
                !TreeRegistryFacts.TryParseVidPidKeyName("VID_0000&PID_ABCD&REV_1234", out id) ||
                TreeRegistryFacts.TryParseVidPidKeyName("VID_ABCG&PID_0001", out id) ||
                TreeRegistryFacts.TryParseVidPidKeyName("VID_123&PID_0001", out id) ||
                TreeRegistryFacts.TryParseVidPidKeyName("VID_1234&PID_00010", out id) ||
                TreeRegistryFacts.TryParseVidPidKeyName("VID_1234&PID_0001&X", out id))
                return LogFailCheck(log, "TreeUsbDevice_Format", "VID/PID validation");

            var sys = new SyntheticRegfBuilder();
            sys.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            var devices = sys.Root.EnsurePath(@"ControlSet001\Enum\USBSTOR");
            devices.EnsurePath(@"Disk&Ven_A\ONE&0");
            devices.EnsurePath(@"Disk&Ven_A\TWO&0");
            devices.EnsurePath(@"Disk&Ven_B\TWO&0");
            devices.EnsurePath(@"Disk&Ven_A\MANY&0");
            var sw = new SyntheticRegfBuilder();
            var wpd = sw.Root.EnsurePath(@"Microsoft\Windows Portable Devices\Devices");
            var mounts = sys.Root.EnsurePath("MountedDevices");
            foreach (string serial in new[] { "ONE", "TWO" })
            {
                string key = "_??_USBSTOR#Disk&Ven_Other#" + serial + "&0#";
                mounts.AddValue(SyntheticRegfValue.Binary(@"\DosDevices\" + (serial == "ONE" ? "Q:" : "R:"), Encoding.Unicode.GetBytes(key)));
                wpd.AddSubkey(key).AddValue(SyntheticRegfValue.Sz("FriendlyName", "Other"));
            }
            foreach (string pid in new[] { "0001", "0002" })
                sys.Root.EnsurePath(@"ControlSet001\Enum\USB\VID_1234&PID_" + pid + @"\ONE")
                    .AddValue(SyntheticRegfValue.Sz("Service", "USBSTOR"));
            for (int i = 0; i < 9; i++)
            {
                string key = "_??_USBSTOR#Disk&Ven_A#MANY&0#";
                mounts.AddValue(SyntheticRegfValue.Binary(@"\DosDevices\" + (char)('A' + i) + ":", Encoding.Unicode.GetBytes(key)));
                if (i < 6)
                    wpd.AddSubkey(key + i).AddValue(SyntheticRegfValue.Sz("FriendlyName", "Label" + Math.Max(1, i)));
            }
            var tree = new WindowsTree {
                SystemHivePath = sys.WriteTo(Path.Combine(root, "MATCH_SYSTEM")),
                SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM",
                SoftwareHivePath = sw.WriteTo(Path.Combine(root, "MATCH_SOFTWARE")),
                SoftwareHiveOriginalPath = "C/Windows/System32/config/SOFTWARE"
            };
            var data = new CaseData { WindowsTree = tree };
            var store = new FactStore();
            TreeRegistryFacts.Load(data, store);
            Fact many = store.Facts.FirstOrDefault(f => TaskEntity(f, "DeviceSerial") == "MANY");
            if (many == null || many.EntityRefs.Count(e => e.Type == "VolumeLabel") != 4 ||
                many.EntityRefs.Count(e => e.Type == "DriveLetter") != 8 ||
                !data.LoadWarnings.Any(w => w.Contains("keys not read 2")) ||
                store.Facts.Count(f => f.Action == "PortableDeviceRecorded") != 2 ||
                store.Facts.Count(f => f.Action == "DeviceRecorded") != 4 ||
                store.Facts.Any(f => f.Action == "DeviceRecorded" && f != many &&
                    (TaskEntity(f, "VidPid") != null || TaskEntity(f, "DriveLetter") != null || TaskEntity(f, "VolumeLabel") != null)))
                return LogFailCheck(log, "TreeUsbDevice_Match", "association or enrichment caps");

            store = new FactStore();
            TreeRegistryFacts.StopAfterUsbStorForTest = true;
            try { TreeRegistryFacts.Load(data, store); }
            finally { TreeRegistryFacts.StopAfterUsbStorForTest = false; }
            if (store.Facts.Count(f => f.Action == "DeviceRecorded" && f.ParserNote.Contains("may be incomplete")) != 4)
                return LogFailCheck(log, "TreeUsbDevice_Stop", "partial facts missing");

            var usb = sys.Root.EnsurePath(@"ControlSet001\Enum\USB");
            for (int k = 0; k < 4; k++)
            {
                var group = usb.AddSubkey("VID_5678&PID_000" + k);
                for (int n = 0; n < 1024; n++)
                    group.AddSubkey("OTHER" + n);
            }
            tree.SystemHivePath = sys.WriteTo(Path.Combine(root, "ENUM_SYSTEM"));
            store = new FactStore();
            TreeRegistryFacts.Load(data, store);
            // Two initial USBSTOR observations, 4096 unrelated instances and two attachment skips.
            if (!data.LoadWarnings.Any(w => w.Contains("keys not read 4 in 2 hives")))
                return LogFailCheck(log, "TreeUsbDevice_EnumCap", "unrelated instances must count");

            sw = new SyntheticRegfBuilder();
            sw.Root.EnsurePath(@"Microsoft\Windows\CurrentVersion\Run").AddValue(SyntheticRegfValue.Sz("Later", @"C:\Later.exe"));
            var emd = sw.Root.EnsurePath(@"Microsoft\Windows NT\CurrentVersion\EMDMgmt");
            for (int i = 0; i < 2010; i++)
                emd.AddSubkey("TEST__USB_" + i);
            tree.SoftwareHivePath = sw.WriteTo(Path.Combine(root, "LIMIT_SOFTWARE"));
            store = new FactStore();
            TreeRegistryFacts.Load(data, store);
            if (store.Facts.Count(f => f.Source == "EMDMgmt") != 1996 ||
                data.LoadWarnings.Count(w => w.Contains("USB fact budget")) != 1)
                return LogFailCheck(log, "TreeUsbDevice_Count", "combined fact budget");

            sys = new SyntheticRegfBuilder();
            sys.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            devices = sys.Root.EnsurePath(@"ControlSet001\Enum\USBSTOR\Disk");
            for (int i = 0; i < 900; i++)
                devices.AddSubkey("USB" + i).AddValue(SyntheticRegfValue.Sz("FriendlyName", new string('X', 1024)));
            tree.SystemHivePath = sys.WriteTo(Path.Combine(root, "LIMIT_SYSTEM"));
            store = new FactStore();
            TreeRegistryFacts.Load(data, store);
            // Device facts stop at their own text share; SOFTWARE records still get the reserved rest.
            if (!store.Facts.Any(f => f.Id.StartsWith("TreeAutorun_")) ||
                !store.Facts.Any(f => f.Source == "EMDMgmt") ||
                store.Facts.Count(f => f.Source == "UsbDevice") >= 900 ||
                !data.LoadWarnings.Any(w => w.Contains("USB fact budget")))
                return LogFailCheck(log, "TreeUsbDevice_Text", "USB text budget or later autorun");
            return CheckUsbRound3Cases(root, log, data, tree);
        }

        private static bool CheckUsbRound3Cases(string root, StringBuilder log, CaseData data, WindowsTree tree)
        {
            string cls, inst;
            if (TreeRegistryFacts.TryExtractUsbStorClassAndInstance("UNRELATED_USBSTOR#Disk&Ven_A#ONE&0#x", out cls, out inst) ||
                TreeRegistryFacts.TryExtractUsbStorClassAndInstance("USBSTOR#Disk&Ven_A#ONE&0#x", out cls, out inst) ||
                TreeRegistryFacts.TryExtractUsbStorClassAndInstance("UNRELATED_??_USBSTOR#Disk&Ven_A#ONE&0#x", out cls, out inst) ||
                TreeRegistryFacts.TryExtractUsbStorClassAndInstance("X#SWD#WPDBUSENUM#_??_USBSTOR#Disk&Ven_A#ONE&0#x", out cls, out inst) ||
                TreeRegistryFacts.TryExtractUsbStorClassAndInstance("WPDBUSENUMROOT#UMB#2&1&0&OTHER#VOLUME#_??_USBSTOR#Disk&Ven_A#ONE&0#x", out cls, out inst) ||
                !TreeRegistryFacts.TryExtractUsbStorClassAndInstance("WpdBusEnumRoot#UMB#2&37c186b&0&STORAGE#VOLUME#_??_USBSTOR#Disk&Ven_A#ONE&0#{x}", out cls, out inst) ||
                !TreeRegistryFacts.TryExtractUsbStorClassAndInstance("_??_USBSTOR#Disk&Ven_A#ONE&0#{x}", out cls, out inst) ||
                !TreeRegistryFacts.TryExtractUsbStorClassAndInstance(@"\??\USBSTOR#Disk&Ven_A#ONE&0#x", out cls, out inst) ||
                !TreeRegistryFacts.TryExtractUsbStorClassAndInstance("SWD#WPDBUSENUM#_??_USBSTOR#Disk&Ven_A#ONE&0#{x}", out cls, out inst) ||
                cls != "Disk&Ven_A" || inst != "ONE&0")
                return LogFailCheck(log, "TreeUsbDevice_PathPrefix", "device path prefix");

            // A bounded prefix that ends inside a surrogate pair drops the half pair instead of adding U+FFFD.
            var sys = new SyntheticRegfBuilder();
            sys.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            sys.Root.EnsurePath(@"ControlSet001\Enum\USBSTOR\Disk&Ven_S\SURR&0")
                .AddValue(SyntheticRegfValue.Sz("FriendlyName", new string('A', 1023) + "\U0001F600" + new string('B', 2000)));
            sys.Root.EnsurePath(@"ControlSet001\Enum\USBSTOR\Disk&Ven_S\SOLO&0");
            sys.Root.EnsurePath(@"ControlSet001\Enum\USB\VID_1234&PID_0003\SOLO")
                .AddValue(SyntheticRegfValue.Sz("Service", "USBSTOR"));
            tree.SystemHivePath = sys.WriteTo(Path.Combine(root, "R3_SYSTEM"));
            var store = new FactStore();
            TreeRegistryFacts.Load(data, store);
            Fact surr = store.Facts.FirstOrDefault(f => TaskEntity(f, "DeviceSerial") == "SURR");
            Fact solo = store.Facts.FirstOrDefault(f => TaskEntity(f, "DeviceSerial") == "SOLO");
            if (surr == null || TaskEntity(surr, "FriendlyName") != new string('A', 1023))
                return LogFailCheck(log, "TreeUsbDevice_Surrogate", "half surrogate pair kept");
            if (solo == null || TaskEntity(solo, "VidPid") != "VID_1234&PID_0003")
                return LogFailCheck(log, "TreeUsbDevice_VidPidComplete", "complete enumeration lost VID/PID");

            // When Enum\USB enumeration stops at its cap, a VID/PID seen before the stop is not trusted.
            for (int k = 0; k < 5; k++)
            {
                var group = sys.Root.EnsurePath(@"ControlSet001\Enum\USB\VID_5678&PID_000" + k);
                for (int n = 0; n < 1000; n++)
                    group.AddSubkey("OTHER" + n);
            }
            tree.SystemHivePath = sys.WriteTo(Path.Combine(root, "R3_ENUM_SYSTEM"));
            store = new FactStore();
            TreeRegistryFacts.Load(data, store);
            solo = store.Facts.FirstOrDefault(f => TaskEntity(f, "DeviceSerial") == "SOLO");
            if (solo == null || TaskEntity(solo, "VidPid") != null)
                return LogFailCheck(log, "TreeUsbDevice_VidPidIncomplete", "unverified VID/PID kept");

            // Device facts use at most 1,800 of the 2,000 USB facts; SOFTWARE EMDMgmt records get the rest.
            sys = new SyntheticRegfBuilder();
            sys.Root.EnsurePath("Select").AddValue(SyntheticRegfValue.Dword("Current", 1u));
            for (int c = 0; c < 2; c++)
            {
                var cKey = sys.Root.EnsurePath(@"ControlSet001\Enum\USBSTOR\D" + c);
                for (int i = 0; i < 512; i++)
                {
                    var props = cKey.AddSubkey("S" + i).EnsurePath(@"Properties\{83da6326-97a6-4088-9453-a1923f573b29}");
                    props.AddSubkey("0066").AddValue(MakeDevPropFileTime(new DateTime(2024, 1, 2, 3, 4, 5, DateTimeKind.Utc)));
                    props.AddSubkey("0067").AddValue(MakeDevPropFileTime(new DateTime(2024, 1, 2, 4, 4, 5, DateTimeKind.Utc)));
                }
            }
            tree.SystemHivePath = sys.WriteTo(Path.Combine(root, "R3_RESERVE_SYSTEM"));
            store = new FactStore();
            TreeRegistryFacts.Load(data, store);
            int deviceFacts = store.Facts.Count(f => f.Source == "UsbDevice");
            int emdFacts = store.Facts.Count(f => f.Source == "EMDMgmt");
            if (deviceFacts != 1800 || emdFacts != 200 || !data.LoadWarnings.Any(w => w.Contains("USB fact budget")) ||
                store.Facts.Any(f => f.Source == "UsbDevice" && !f.ParserNote.Contains(TreeRegistryFacts.UsbDeviceIncompleteNote)))
                return LogFailCheck(log, "TreeUsbDevice_Reserve", "device " + deviceFacts + ", EMDMgmt " + emdFacts);

            // An Enum\USB instance that cannot be read could hold a conflicting VID/PID.
            foreach (bool withBadChild in new[] { false, true })
            {
                string hivePath = WriteEnumUsbHive(root, withBadChild);
                var d = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree { SystemHivePath = hivePath, SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM" } };
                store = new FactStore();
                TreeRegistryFacts.Load(d, store);
                solo = store.Facts.FirstOrDefault(f => TaskEntity(f, "DeviceSerial") == "SOLO");
                string expected = withBadChild ? null : "VID_1234&PID_0003";
                if (solo == null || TaskEntity(solo, "VidPid") != expected)
                    return LogFailCheck(log, "TreeUsbDevice_UnreadableEnumChild", "bad child " + withBadChild);
            }

            // A corrupt USBSTOR subkey list hides devices without stopping the reader: the facts of the devices that
            // were read must say the list may be incomplete.
            foreach (bool corruptList in new[] { false, true })
            {
                string hivePath = WriteUsbStorListHive(root, corruptList);
                var d = new CaseData { ExtractPath = root, WindowsTree = new WindowsTree { SystemHivePath = hivePath, SystemHiveOriginalPath = "C/Windows/System32/config/SYSTEM" } };
                store = new FactStore();
                TreeRegistryFacts.Load(d, store);
                Fact qq = store.Facts.FirstOrDefault(f => TaskEntity(f, "DeviceSerial") == "QQ1");
                if (qq == null || qq.ParserNote.Contains(TreeRegistryFacts.UsbDeviceIncompleteNote) != corruptList)
                    return LogFailCheck(log, "TreeUsbDevice_CorruptList", "corrupt list " + corruptList);
            }
            return true;
        }

        private static string WriteUsbStorListHive(string root, bool corruptList)
        {
            const uint Nil = RegfBinary.NilOffset;
            var w = new RawRegfWriter();
            uint r = w.AllocNk(Nil, "ROOT", false, 2u, Nil, 0u, Nil);
            uint sel = w.AllocNk(r, "Select", false, 0u, Nil, 1u, w.AllocValueList(new[] { w.AllocDwordVk("Current", 1u) }));
            uint cs = w.AllocNk(r, "ControlSet001", false, 1u, Nil, 0u, Nil);
            uint en = w.AllocNk(cs, "Enum", false, 1u, Nil, 0u, Nil);
            uint stor = w.AllocNk(en, "USBSTOR", false, 2u, Nil, 0u, Nil);
            uint clsA = w.AllocNk(stor, "Disk&Ven_A", false, 1u, Nil, 0u, Nil);
            uint instA = w.AllocNk(clsA, "QQ1&0", false, 0u, Nil, 0u, Nil);
            uint clsB = w.AllocNk(stor, "Disk&Ven_B", false, 1u, Nil, 0u, Nil);
            uint instB = w.AllocNk(clsB, "QQ1&0", false, 0u, Nil, 0u, Nil);
            w.PatchInCurrentHbin(clsA, 4 + 0x1C, w.AllocLh(new[] { instA }, new[] { RegfBinary.ComputeLhHash("QQ1&0") }));
            // The corrupt variant points the second class's subkey list at a key cell instead of a list.
            w.PatchInCurrentHbin(clsB, 4 + 0x1C, corruptList ? sel : w.AllocLh(new[] { instB }, new[] { RegfBinary.ComputeLhHash("QQ1&0") }));
            w.PatchInCurrentHbin(stor, 4 + 0x1C, w.AllocLh(new[] { clsA, clsB }, new[] { RegfBinary.ComputeLhHash("Disk&Ven_A"), RegfBinary.ComputeLhHash("Disk&Ven_B") }));
            w.PatchInCurrentHbin(en, 4 + 0x1C, w.AllocLh(new[] { stor }, new[] { RegfBinary.ComputeLhHash("USBSTOR") }));
            w.PatchInCurrentHbin(cs, 4 + 0x1C, w.AllocLh(new[] { en }, new[] { RegfBinary.ComputeLhHash("Enum") }));
            w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { sel, cs }, new[] { RegfBinary.ComputeLhHash("Select"), RegfBinary.ComputeLhHash("ControlSet001") }));
            string p = Path.Combine(root, corruptList ? "R4_CORRUPTLIST_SYSTEM" : "R4_GOODLIST_SYSTEM");
            File.WriteAllBytes(p, w.Build(r));
            return p;
        }

        private static string WriteEnumUsbHive(string root, bool withBadChild)
        {
            const uint Nil = RegfBinary.NilOffset;
            var w = new RawRegfWriter();
            uint r = w.AllocNk(Nil, "ROOT", false, 2u, Nil, 0u, Nil);
            uint sel = w.AllocNk(r, "Select", false, 0u, Nil, 1u, w.AllocValueList(new[] { w.AllocDwordVk("Current", 1u) }));
            uint cs = w.AllocNk(r, "ControlSet001", false, 1u, Nil, 0u, Nil);
            uint en = w.AllocNk(cs, "Enum", false, 2u, Nil, 0u, Nil);
            uint usb = w.AllocNk(en, "USB", false, 1u, Nil, 0u, Nil);
            uint stor = w.AllocNk(en, "USBSTOR", false, 1u, Nil, 0u, Nil);
            uint cls = w.AllocNk(stor, "Disk&Ven_A", false, 1u, Nil, 0u, Nil);
            uint inst = w.AllocNk(cls, "SOLO&0", false, 0u, Nil, 0u, Nil);
            uint vid = w.AllocNk(usb, "VID_1234&PID_0003", false, withBadChild ? 2u : 1u, Nil, 0u, Nil);
            uint good = w.AllocNk(vid, "SOLO", false, 0u, Nil, 1u, w.AllocValueList(new[] { w.AllocSzVk("Service", "USBSTOR") }));
            var children = new List<uint> { good };
            var hashes = new List<uint> { RegfBinary.ComputeLhHash("SOLO") };
            if (withBadChild)
            {
                // Its parent offset points at ROOT, so the reader rejects it as corrupt.
                children.Add(w.AllocNk(r, "SOLO2", false, 0u, Nil, 1u, w.AllocValueList(new[] { w.AllocSzVk("Service", "USBSTOR") })));
                hashes.Add(RegfBinary.ComputeLhHash("SOLO2"));
            }
            w.PatchInCurrentHbin(vid, 4 + 0x1C, w.AllocLh(children.ToArray(), hashes.ToArray()));
            w.PatchInCurrentHbin(usb, 4 + 0x1C, w.AllocLh(new[] { vid }, new[] { RegfBinary.ComputeLhHash("VID_1234&PID_0003") }));
            w.PatchInCurrentHbin(cls, 4 + 0x1C, w.AllocLh(new[] { inst }, new[] { RegfBinary.ComputeLhHash("SOLO&0") }));
            w.PatchInCurrentHbin(stor, 4 + 0x1C, w.AllocLh(new[] { cls }, new[] { RegfBinary.ComputeLhHash("Disk&Ven_A") }));
            w.PatchInCurrentHbin(en, 4 + 0x1C, w.AllocLh(new[] { usb, stor }, new[] { RegfBinary.ComputeLhHash("USB"), RegfBinary.ComputeLhHash("USBSTOR") }));
            w.PatchInCurrentHbin(cs, 4 + 0x1C, w.AllocLh(new[] { en }, new[] { RegfBinary.ComputeLhHash("Enum") }));
            w.PatchInCurrentHbin(r, 4 + 0x1C, w.AllocLh(new[] { sel, cs }, new[] { RegfBinary.ComputeLhHash("Select"), RegfBinary.ComputeLhHash("ControlSet001") }));
            string p = Path.Combine(root, withBadChild ? "R3_BADCHILD_SYSTEM" : "R3_GOODCHILD_SYSTEM");
            File.WriteAllBytes(p, w.Build(r));
            return p;
        }

        private static SyntheticRegfValue MakeDevPropFileTime(DateTime utcTime)
        {
            var buf = new byte[8];
            SyntheticRegfBuilder.WriteInt64LE(buf, 0, utcTime.ToFileTimeUtc());
            return new SyntheticRegfValue
            {
                Name = "",
                Type = (RegfValueType)0xFFFF0010u,
                Data = buf
            };
        }
    }
}
#endif
