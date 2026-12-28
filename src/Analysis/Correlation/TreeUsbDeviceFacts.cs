using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using IR_Collect.Utils.Regf;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Analysis.Correlation
{
    internal sealed partial class TreeRegistryFacts
    {
        private const string UsbDeviceSourceName = "UsbDevice";
        private const string EmdMgmtSourceName = "EMDMgmt";

        private const string UsbStorRootSuffix = @"\Enum\USBSTOR";
        private const string UsbEnumRootSuffix = @"\Enum\USB";
        private const string MountedDevicesKeyPath = "MountedDevices";
        private const string EmdMgmtKeyPath = @"Microsoft\Windows NT\CurrentVersion\EMDMgmt";
        private const string WpdDevicesKeyPath = @"Microsoft\Windows Portable Devices\Devices";
        private const string DeviceInstallPropsGuid = "{83da6326-97a6-4088-9453-a1923f573b29}";

        private const int MaxUsbStorClasses = 1024;
        private const int MaxUsbStorInstancesPerClass = 1024;
        private const int MaxUsbDevices = 1024;
        private const int MaxUsbVidPidSubkeys = 4096;
        private const int MaxUsbVidPidInstancesPerKey = 1024;
        private const int MaxUsbVidPidEntries = 4096;
        private const int MaxMountedDevicesValues = 4096;
        private const int MaxMountedDevicesBytes = 4096;
        private const int MaxMountedValuesPerDevice = 8;
        private const int MaxEmdMgmtRecords = 4096;
        private const int MaxWpdDevices = 4096;

        internal const string UsbDeviceParserNote =
            @"USB storage device from SYSTEM Enum\USBSTOR; connection times are only recorded on Windows 8 and later.";
        internal const string EmdMgmtParserNote =
            "ReadyBoost (EMDMgmt) volume record; time is the record's last update.";
        // GH-USB-001 reads this note: when not every device was read, no device can be shown as unique.
        internal const string UsbDeviceIncompleteNote =
            "USB device list may be incomplete: not every device was read.";
        internal const string PortableDeviceParserNote =
            "Portable device volume label from SOFTWARE Windows Portable Devices; no connection timestamp.";

        private static readonly string[] UsbTimePropIds = { "0064", "0065", "0066", "0067" };
        private static readonly string[] UsbTimeActions =
        {
            "DeviceInstalled",
            "DeviceFirstInstalled",
            "DeviceLastConnected",
            "DeviceLastRemoved"
        };

        private int _usbFactsLeft = 2000;
        private long _usbTextLeft = 2L * 1024 * 1024;
        private bool _usbBudgetStopped;
        // SYSTEM device facts may use at most this many of the shared USB facts, so a crafted device list
        // cannot crowd out the later SOFTWARE EMDMgmt and Portable Devices records.
        private int _usbDeviceFactsLeft = 1800;
        private long _usbDeviceTextLeft = 1792L * 1024;
        private bool _usbDeviceBudgetStopped;
#if INCLUDE_TESTS
        internal static bool StopAfterUsbStorForTest;
#endif

        private bool CheckUsbBudget(string origPath, long cost)
        {
            if (!_usbBudgetStopped && _usbFactsLeft > 0 && cost <= _usbTextLeft)
                return true;
            _usbBudgetStopped = true;
            RecordKeysNotRead(origPath, 1);
            return false;
        }

        private bool CheckUsbText(string origPath, long cost)
        {
            if (cost <= _usbTextLeft)
                return true;
            _usbBudgetStopped = true;
            RecordKeysNotRead(origPath, 1);
            return false;
        }

        private bool TryEmitUsbFact(string origPath, Fact fact, FactStore store)
        {
            bool deviceFact = fact.Source == "UsbDevice";
            long cost = Normalizers.ScheduledTaskXmlReader.FactTextCost(fact);
            if (deviceFact && (_usbDeviceFactsLeft <= 0 || cost > _usbDeviceTextLeft))
            {
                _usbDeviceBudgetStopped = true;
                RecordKeysNotRead(origPath, 1);
                return false;
            }
            if (!CheckUsbBudget(origPath, cost) || !TryEmitFact(origPath, fact, store, false))
                return false;
            _usbFactsLeft--;
            if (deviceFact)
            {
                _usbDeviceFactsLeft--;
                _usbDeviceTextLeft -= cost;
            }
            _usbTextLeft -= cost;
            return true;
        }

        private sealed class UsbDeviceRecord
        {
            internal string RawClass = "";
            internal string Vendor = "";
            internal string Product = "";
            internal string Revision = "";
            internal string InstanceName = "";
            internal string Serial = "";
            internal bool SerialUnique = true;
            internal string FriendlyName = "";
            internal string ContainerId = "";
            internal string KeyPath = "";
            internal DateTime KeyLastWritten = DateTime.MinValue;
            internal readonly DateTime[] PropTimes = new DateTime[4];
            internal readonly HashSet<string> Labels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            internal readonly List<string> LabelDetails = new List<string>(4);
            internal string VidPid = "";
            internal readonly List<string> DriveLetters = new List<string>();
            internal readonly List<string> VolumeGuids = new List<string>();
            internal readonly List<Fact> EmittedFacts = new List<Fact>();
        }

        private void LoadUsbDevicesFromSystemHive(RegfHive hive, string controlSet, string origPath, FactStore store)
        {
            if (hive == null || hive.IsStopped || IsBudgetExhausted(false))
                return;

            var devices = new List<UsbDeviceRecord>();
            var byInstance = new Dictionary<string, List<UsbDeviceRecord>>(StringComparer.OrdinalIgnoreCase);
            var bySerial = new Dictionary<string, List<UsbDeviceRecord>>(StringComparer.OrdinalIgnoreCase);

            int corruptBefore = hive.CorruptEntriesSkipped;
            bool complete = ReadUsbStorDevices(hive, controlSet, origPath, devices, byInstance, bySerial);
            // A corrupt subkey list hides devices without stopping the reader; once diagnostics are truncated,
            // such losses are no longer counted at all.
            if (hive.CorruptEntriesSkipped != corruptBefore || hive.DiagnosticsTruncated)
                complete = false;
            if (devices.Count == 0)
                return;
#if INCLUDE_TESTS
            if (StopAfterUsbStorForTest)
                hive.Storage.TryConsumeBytes(RegfStorage.MaxBytesReadPerHive + 1);
#endif
            if (hive.IsStopped || !ReadUsbVidPidMap(hive, controlSet, origPath, bySerial))
            {
                // A serial seen later could carry a conflicting VID/PID: keep no unverified association.
                for (int i = 0; i < devices.Count; i++)
                    devices[i].VidPid = "";
            }
            if (!hive.IsStopped)
                ReadMountedDevices(hive, origPath, byInstance);

            bool stopped = hive.IsStopped;
            if (!EmitUsbDeviceFacts(origPath, devices, store, stopped) || !complete || stopped)
                MarkUsbDevicesIncomplete(devices);
        }

        private static void MarkUsbDevicesIncomplete(List<UsbDeviceRecord> devices)
        {
            for (int i = 0; i < devices.Count; i++)
            {
                foreach (Fact fact in devices[i].EmittedFacts)
                {
                    if (fact.ParserNote == null || fact.ParserNote.IndexOf(UsbDeviceIncompleteNote, StringComparison.Ordinal) < 0)
                        AppendParserNote(fact, UsbDeviceIncompleteNote);
                }
            }
        }

        private bool ReadUsbStorDevices(
            RegfHive hive,
            string controlSet,
            string origPath,
            List<UsbDeviceRecord> devices,
            Dictionary<string, List<UsbDeviceRecord>> byInstance,
            Dictionary<string, List<UsbDeviceRecord>> bySerial)
        {
            string usbStorPath = controlSet + UsbStorRootSuffix;
            RegfKey usbStorKey;
            if (!hive.TryOpenKey(usbStorPath, out usbStorKey))
                return true;

            int skippedClasses;
            uint[] classOffsets = usbStorKey.ReadSubkeyOffsets(MaxUsbStorClasses, out skippedClasses);
            bool complete = skippedClasses == 0;
            if (skippedClasses > 0)
                RecordKeysNotRead(origPath, skippedClasses);

            for (int i = 0; i < classOffsets.Length; i++)
            {
                if (hive.IsStopped)
                    return false;

                RegfKey classKey;
                if (!usbStorKey.TryOpenChildByOffset(classOffsets[i], out classKey))
                {
                    complete = false;
                    continue;
                }
                if (hive.IsStopped)
                    return false;

                string rawClass = classKey.Name ?? "";
                string vendor;
                string product;
                string revision;
                ParseUsbStorClass(rawClass, out vendor, out product, out revision);

                int skippedInst;
                uint[] instanceOffsets = classKey.ReadSubkeyOffsets(MaxUsbStorInstancesPerClass, out skippedInst);
                if (skippedInst > 0)
                {
                    complete = false;
                    RecordKeysNotRead(origPath, skippedInst);
                }

                for (int j = 0; j < instanceOffsets.Length; j++)
                {
                    if (hive.IsStopped)
                        return false;

                    if (devices.Count >= MaxUsbDevices)
                    {
                        long remaining = (long)(instanceOffsets.Length - j) + (long)(classOffsets.Length - i - 1);
                        RecordKeysNotRead(origPath, remaining);
                        return false;
                    }

                    RegfKey instKey;
                    if (!classKey.TryOpenChildByOffset(instanceOffsets[j], out instKey))
                    {
                        complete = false;
                        continue;
                    }
                    if (hive.IsStopped)
                        return false;

                    string instanceName = instKey.Name ?? "";
                    string serial;
                    bool serialUnique;
                    ParseUsbStorInstance(instanceName, out serial, out serialUnique);

                    var record = new UsbDeviceRecord
                    {
                        RawClass = rawClass,
                        Vendor = vendor,
                        Product = product,
                        Revision = revision,
                        InstanceName = instanceName,
                        Serial = serial,
                        SerialUnique = serialUnique,
                        FriendlyName = ReadUsbStringValue(instKey, "FriendlyName"),
                        KeyPath = usbStorPath + "\\" + rawClass + "\\" + instanceName,
                        KeyLastWritten = instKey.LastWritten
                    };
                    devices.Add(record);
                    if (hive.IsStopped) return false;
                    record.ContainerId = ReadUsbStringValue(instKey, "ContainerID");
                    if (hive.IsStopped) return false;

                    ReadUsbDevicePropertyTimes(hive, instKey, record.PropTimes);
                    if (hive.IsStopped) return false;

                    AddDeviceToIndex(byInstance, instanceName, record);
                    if (serialUnique && !string.IsNullOrEmpty(serial))
                        AddDeviceToIndex(bySerial, serial, record);
                }
            }
            return complete;
        }

        private static void ReadUsbDevicePropertyTimes(RegfHive hive, RegfKey instKey, DateTime[] propTimes)
        {
            RegfKey propsRoot;
            if (!instKey.TryOpenSubkey("Properties", out propsRoot) || hive.IsStopped)
                return;

            RegfKey guidKey;
            if (!propsRoot.TryOpenSubkey(DeviceInstallPropsGuid, out guidKey) || hive.IsStopped)
                return;

            for (int i = 0; i < UsbTimePropIds.Length; i++)
            {
                if (hive.IsStopped)
                    return;

                RegfKey idKey;
                if (!guidKey.TryOpenSubkey(UsbTimePropIds[i], out idKey) || hive.IsStopped)
                    continue;

                RegfValue val;
                if (!idKey.TryFindValue("", out val) || hive.IsStopped)
                    continue;

                // DEVPROP_TYPE_FILETIME is stored with type 0xFFFF0010, so validate raw length instead of RegfValueType.
                if (val.DataLength != 8)
                    continue;

                byte[] data;
                if (!val.TryReadBytes(out data) || hive.IsStopped || data == null || data.Length != 8)
                    continue;

                propTimes[i] = DecodeUsbFileTime(RegfBinary.ReadInt64LE(data, 0));
            }
        }

        private bool ReadUsbVidPidMap(
            RegfHive hive,
            string controlSet,
            string origPath,
            Dictionary<string, List<UsbDeviceRecord>> bySerial)
        {
            if (bySerial.Count == 0)
                return true;

            RegfKey usbRoot;
            if (!hive.TryOpenKey(controlSet + UsbEnumRootSuffix, out usbRoot))
                return true;

            int skippedSub;
            uint[] subOffsets = usbRoot.ReadSubkeyOffsets(MaxUsbVidPidSubkeys, out skippedSub);
            bool complete = skippedSub == 0;
            if (skippedSub > 0)
                RecordKeysNotRead(origPath, skippedSub);

            int visitedInstances = 0;
            for (int i = 0; i < subOffsets.Length; i++)
            {
                if (hive.IsStopped)
                    return false;

                RegfKey vidPidKey;
                if (!usbRoot.TryOpenChildByOffset(subOffsets[i], out vidPidKey))
                {
                    complete = false; // An unreadable key could hold a conflicting observation.
                    continue;
                }
                if (hive.IsStopped)
                    return false;

                string vidPid;
                if (!TryParseVidPidKeyName(vidPidKey.Name, out vidPid))
                    continue;

                int skippedInst;
                uint[] instOffsets = vidPidKey.ReadSubkeyOffsets(MaxUsbVidPidInstancesPerKey, out skippedInst);
                if (skippedInst > 0)
                {
                    complete = false;
                    RecordKeysNotRead(origPath, skippedInst);
                }

                for (int j = 0; j < instOffsets.Length; j++)
                {
                    if (hive.IsStopped)
                        return false;

                    if (visitedInstances++ >= MaxUsbVidPidEntries)
                    {
                        long remaining = (long)(instOffsets.Length - j) + (long)(subOffsets.Length - i - 1);
                        RecordKeysNotRead(origPath, remaining);
                        return false;
                    }

                    RegfKey instKey;
                    if (!vidPidKey.TryOpenChildByOffset(instOffsets[j], out instKey))
                    {
                        complete = false;
                        continue;
                    }
                    if (hive.IsStopped)
                        return false;

                    string service = ReadUsbStringValue(instKey, "Service");
                    if (hive.IsStopped)
                        return false;
                    if (!string.Equals(service, "USBSTOR", StringComparison.OrdinalIgnoreCase))
                        continue;

                    List<UsbDeviceRecord> matched;
                    if (!string.IsNullOrEmpty(instKey.Name) && bySerial.TryGetValue(instKey.Name, out matched))
                    {
                        for (int m = 0; m < matched.Count; m++)
                        {
                            // Null permanently marks conflicting observations for this serial.
                            if (matched[m].VidPid == "")
                                matched[m].VidPid = vidPid;
                            else if (matched[m].VidPid != vidPid)
                                matched[m].VidPid = null;
                        }
                    }
                }
            }
            return complete;
        }

        private void ReadMountedDevices(
            RegfHive hive,
            string origPath,
            Dictionary<string, List<UsbDeviceRecord>> byInstance)
        {
            if (byInstance.Count == 0)
                return;

            RegfKey mountedKey;
            if (!hive.TryOpenKey(MountedDevicesKeyPath, out mountedKey))
                return;

            long valuesSeen = 0L;
            foreach (RegfValue val in mountedKey.EnumerateValues())
            {
                if (hive.IsStopped)
                    return;

                if (valuesSeen >= MaxMountedDevicesValues)
                {
                    long remaining = Math.Max(1L, (long)mountedKey.ValueCount - valuesSeen);
                    RecordKeysNotRead(origPath, remaining);
                    return;
                }
                valuesSeen++;

                string driveLetter;
                string volumeGuid;
                if (!ParseMountedDeviceTarget(val.Name, out driveLetter, out volumeGuid))
                    continue;

                if (val.Type != RegfValueType.Binary ||
                    val.DataLength < 16 ||
                    val.DataLength > MaxMountedDevicesBytes ||
                    (val.DataLength & 1) != 0)
                    continue;

                byte[] data;
                if (!val.TryReadBytes(out data) || hive.IsStopped || data == null ||
                    data.Length < 16 || data.Length > MaxMountedDevicesBytes || (data.Length & 1) != 0)
                    continue;

                string text = Encoding.Unicode.GetString(data);
                string className;
                string instance;
                if (!TryExtractUsbStorClassAndInstance(text, out className, out instance))
                    continue;

                List<UsbDeviceRecord> matched = FindMatchingUsbDevices(byInstance, className, instance);
                if (matched == null)
                    continue;

                for (int m = 0; m < matched.Count; m++)
                {
                    if (driveLetter != null)
                        AddDistinctBounded(origPath, matched[m].DriveLetters, driveLetter, MaxMountedValuesPerDevice);
                    if (volumeGuid != null)
                        AddDistinctBounded(origPath, matched[m].VolumeGuids, volumeGuid, MaxMountedValuesPerDevice);
                }
            }
        }

        private bool EmitUsbDeviceFacts(string origPath, List<UsbDeviceRecord> devices, FactStore store, bool incomplete)
        {
            if (_usbDevicesByInstance == null)
                _usbDevicesByInstance = new Dictionary<string, List<UsbDeviceRecord>>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < devices.Count; i++)
            {
                UsbDeviceRecord dev = devices[i];
                bool hasAnyTime = false;
                for (int t = 0; t < UsbTimePropIds.Length; t++)
                {
                    if (dev.PropTimes[t] != DateTime.MinValue)
                    {
                        hasAnyTime = true;
                        break;
                    }
                }

                if (hasAnyTime)
                {
                    for (int t = 0; t < UsbTimePropIds.Length; t++)
                    {
                        if (dev.PropTimes[t] == DateTime.MinValue)
                            continue;
                        if (IsBudgetExhausted(false))
                        {
                            NoteBudgetStop(origPath, false);
                            RecordKeysNotRead(origPath, devices.Count - i);
                            return false;
                        }

                        string rawRef = ShellItemHelpers.BoundAndSanitize(
                            origPath + "#" + dev.KeyPath + @"\Properties\" + DeviceInstallPropsGuid + "\\" + UsbTimePropIds[t],
                            MaxRawRefChars);
                        Fact fact = BuildUsbDeviceFact(dev, UsbTimeActions[t], dev.PropTimes[t], true, origPath, rawRef, incomplete);
                        if (!TryEmitUsbFact(origPath, fact, store))
                        {
                            RecordKeysNotRead(origPath, devices.Count - i - 1);
                            return false;
                        }
                        _usbSeq++;
                        dev.EmittedFacts.Add(fact);
                    }
                }
                else
                {
                    if (IsBudgetExhausted(false))
                    {
                        NoteBudgetStop(origPath, false);
                        RecordKeysNotRead(origPath, devices.Count - i);
                        return false;
                    }

                    string rawRef = ShellItemHelpers.BoundAndSanitize(origPath + "#" + dev.KeyPath, MaxRawRefChars);
                    Fact fact = BuildUsbDeviceFact(dev, "DeviceRecorded", DateTime.MinValue, false, origPath, rawRef, incomplete);
                    if (!TryEmitUsbFact(origPath, fact, store))
                    {
                        RecordKeysNotRead(origPath, devices.Count - i - 1);
                        return false;
                    }
                    _usbSeq++;
                    dev.EmittedFacts.Add(fact);
                }

                if (dev.EmittedFacts.Count > 0 && !string.IsNullOrEmpty(dev.InstanceName))
                    AddDeviceToIndex(_usbDevicesByInstance, dev.InstanceName, dev);
            }
            return true;
        }

        private Fact BuildUsbDeviceFact(
            UsbDeviceRecord dev,
            string action,
            DateTime factTime,
            bool hasUsableTime,
            string origPath,
            string rawRef,
            bool incomplete)
        {
            string safeVendor = ShellItemHelpers.BoundAndSanitize(dev.Vendor, MaxEntityNameChars);
            string safeProduct = ShellItemHelpers.BoundAndSanitize(dev.Product, MaxEntityNameChars);
            string safeRevision = ShellItemHelpers.BoundAndSanitize(dev.Revision, MaxEntityNameChars);
            string safeSerial = ShellItemHelpers.BoundAndSanitize(dev.Serial, MaxEntityNameChars);
            string safeClass = ShellItemHelpers.BoundAndSanitize(dev.RawClass, MaxEntityNameChars);
            string safeFriendly = ShellItemHelpers.BoundAndSanitize(dev.FriendlyName, MaxEntityNameChars);
            string safeVidPid = ShellItemHelpers.BoundAndSanitize(dev.VidPid ?? "", MaxEntityNameChars);
            string safeContainer = ShellItemHelpers.BoundAndSanitize(dev.ContainerId, MaxEntityNameChars);
            string serialUniqueText = dev.SerialUnique ? "true" : "false";

            var fact = new Fact("TreeUsb_" + _usbSeq, factTime, UsbDeviceSourceName, action);
            FactTimeMetadata.Apply(
                fact,
                hasUsableTime ? FactTimeMetadata.MetadataTimeKind : FactTimeMetadata.UnknownTimeKind,
                hasUsableTime ? FactTimeMetadata.MediumConfidence : FactTimeMetadata.UnknownConfidence);
            fact.SourceFile = origPath;
            fact.RawRef = rawRef;
            fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
            fact.FallbackUsed = !hasUsableTime;
            AppendParserNote(fact, UsbDeviceParserNote);
            if (incomplete)
                AppendParserNote(fact, UsbDeviceIncompleteNote);

            var details = new List<string>(11);
            if (!string.IsNullOrEmpty(safeFriendly))
                details.Add("FriendlyName=" + SanitizeDetailValue(safeFriendly, MaxEntityNameChars));
            if (!string.IsNullOrEmpty(safeVendor))
                details.Add("Vendor=" + SanitizeDetailValue(safeVendor, MaxEntityNameChars));
            if (!string.IsNullOrEmpty(safeProduct))
                details.Add("Product=" + SanitizeDetailValue(safeProduct, MaxEntityNameChars));
            if (!string.IsNullOrEmpty(safeRevision))
                details.Add("Revision=" + SanitizeDetailValue(safeRevision, MaxEntityNameChars));
            if (!string.IsNullOrEmpty(safeSerial))
                details.Add("Serial=" + SanitizeDetailValue(safeSerial, MaxEntityNameChars));
            details.Add("SerialUnique=" + serialUniqueText);
            if (!string.IsNullOrEmpty(safeVidPid))
                details.Add("VidPid=" + SanitizeDetailValue(safeVidPid, MaxEntityNameChars));
            if (dev.DriveLetters.Count > 0)
                details.Add("DriveLetter=" + string.Join(",", dev.DriveLetters.ToArray()));
            if (dev.VolumeGuids.Count > 0)
                details.Add("VolumeGuid=" + string.Join(",", dev.VolumeGuids.ToArray()));
            if (!string.IsNullOrEmpty(safeContainer))
                details.Add("ContainerID=" + SanitizeDetailValue(safeContainer, MaxEntityNameChars));
            if (!hasUsableTime && FactTimeMetadata.HasUsableTime(dev.KeyLastWritten))
                details.Add("KeyLastWrite=" + FormatUtcIso(dev.KeyLastWritten));
            fact.Details = string.Join("; ", details.ToArray());

            fact.AddEntity("DeviceVendor", safeVendor);
            fact.AddEntity("DeviceProduct", safeProduct);
            fact.AddEntity("DeviceRevision", safeRevision);
            fact.AddEntity("DeviceSerial", safeSerial);
            fact.AddEntity("SerialUnique", serialUniqueText);
            fact.AddEntity("DeviceClass", safeClass);
            fact.AddEntity("FriendlyName", safeFriendly);
            fact.AddEntity("VidPid", safeVidPid);
            for (int i = 0; i < dev.DriveLetters.Count; i++)
                fact.AddEntity("DriveLetter", dev.DriveLetters[i]);
            for (int i = 0; i < dev.VolumeGuids.Count; i++)
                fact.AddEntity("VolumeGuid", dev.VolumeGuids[i]);

            return fact;
        }

        private void LoadUsbSoftwareFromHive(RegfHive hive, string origPath, FactStore store)
        {
            if (hive == null || hive.IsStopped || IsBudgetExhausted(false))
                return;

            LoadEmdMgmtFromHive(hive, origPath, store);
            if (!hive.IsStopped && !IsBudgetExhausted(false))
            {
                try { LoadWpdDevicesFromHive(hive, origPath, store); }
                finally
                {
                    if (_usbDevicesByInstance != null)
                    {
                        foreach (var group in _usbDevicesByInstance.Values)
                        foreach (var dev in group)
                        {
                            if (dev.LabelDetails.Count == 0) continue;
                            string suffix = string.Concat(dev.LabelDetails);
                            foreach (Fact fact in dev.EmittedFacts)
                                fact.Details += suffix;
                        }
                    }
                }
            }
        }

        private void LoadEmdMgmtFromHive(RegfHive hive, string origPath, FactStore store)
        {
            RegfKey emdRoot;
            if (!hive.TryOpenKey(EmdMgmtKeyPath, out emdRoot))
                return;

            int skipped;
            uint[] offsets = emdRoot.ReadSubkeyOffsets(MaxEmdMgmtRecords, out skipped);
            if (skipped > 0)
                RecordKeysNotRead(origPath, skipped);

            for (int i = 0; i < offsets.Length; i++)
            {
                if (hive.IsStopped)
                    return;
                if (IsBudgetExhausted(false))
                {
                    NoteBudgetStop(origPath, false);
                    RecordKeysNotRead(origPath, offsets.Length - i);
                    return;
                }

                RegfKey recKey;
                if (!emdRoot.TryOpenChildByOffset(offsets[i], out recKey))
                    continue;
                if (hive.IsStopped)
                    return;

                string volumeSerialHex;
                string volumeLabel;
                string deviceSerial;
                if (!TryParseEmdMgmtKeyName(recKey.Name, out volumeSerialHex, out volumeLabel, out deviceSerial))
                    continue;

                bool hasUsableTime = FactTimeMetadata.HasUsableTime(recKey.LastWritten);
                DateTime factTime = hasUsableTime ? recKey.LastWritten : DateTime.MinValue;
                string safeLabel = ShellItemHelpers.BoundAndSanitize(volumeLabel, MaxEntityNameChars);
                string safeDeviceSerial = ShellItemHelpers.BoundAndSanitize(deviceSerial, MaxEntityNameChars);

                var fact = new Fact("TreeEmd_" + _emdSeq, factTime, EmdMgmtSourceName, "VolumeObserved");
                FactTimeMetadata.Apply(
                    fact,
                    hasUsableTime ? FactTimeMetadata.MetadataTimeKind : FactTimeMetadata.UnknownTimeKind,
                    hasUsableTime ? FactTimeMetadata.MediumConfidence : FactTimeMetadata.UnknownConfidence);
                fact.SourceFile = origPath;
                fact.RawRef = ShellItemHelpers.BoundAndSanitize(origPath + "#" + EmdMgmtKeyPath + "\\" + recKey.Name, MaxRawRefChars);
                fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
                fact.FallbackUsed = !hasUsableTime;
                AppendParserNote(fact, EmdMgmtParserNote);

                var details = new List<string>(3);
                details.Add("VolumeSerial=" + volumeSerialHex);
                if (!string.IsNullOrEmpty(safeLabel))
                    details.Add("VolumeLabel=" + SanitizeDetailValue(safeLabel, MaxEntityNameChars));
                if (!string.IsNullOrEmpty(safeDeviceSerial))
                    details.Add("DeviceSerial=" + SanitizeDetailValue(safeDeviceSerial, MaxEntityNameChars));
                fact.Details = string.Join("; ", details.ToArray());

                fact.AddEntity("VolumeSerial", volumeSerialHex);
                fact.AddEntity("VolumeLabel", safeLabel);
                fact.AddEntity("DeviceSerial", safeDeviceSerial);

                if (!TryEmitUsbFact(origPath, fact, store))
                {
                    RecordKeysNotRead(origPath, offsets.Length - i - 1);
                    return;
                }
                _emdSeq++;
            }
        }

        private void LoadWpdDevicesFromHive(RegfHive hive, string origPath, FactStore store)
        {
            RegfKey wpdRoot;
            if (!hive.TryOpenKey(WpdDevicesKeyPath, out wpdRoot))
                return;

            int skipped;
            uint[] offsets = wpdRoot.ReadSubkeyOffsets(MaxWpdDevices, out skipped);
            if (skipped > 0)
                RecordKeysNotRead(origPath, skipped);

            for (int i = 0; i < offsets.Length; i++)
            {
                if (hive.IsStopped)
                    return;
                if (IsBudgetExhausted(false))
                {
                    NoteBudgetStop(origPath, false);
                    RecordKeysNotRead(origPath, offsets.Length - i);
                    return;
                }

                RegfKey wpdKey;
                if (!wpdRoot.TryOpenChildByOffset(offsets[i], out wpdKey))
                    continue;
                if (hive.IsStopped)
                    return;

                string className;
                string instance;
                if (!TryExtractUsbStorClassAndInstance(wpdKey.Name, out className, out instance))
                    continue;

                string rawLabel = ReadUsbStringValue(wpdKey, "FriendlyName");
                if (hive.IsStopped)
                    return;
                if (string.IsNullOrWhiteSpace(rawLabel))
                    continue;

                string safeLabel = ShellItemHelpers.BoundAndSanitize(rawLabel, MaxEntityNameChars);
                string safeDetailLabel = safeLabel.Replace(';', ',');

                List<UsbDeviceRecord> matched = FindMatchingUsbDevices(_usbDevicesByInstance, className, instance);
                if (matched != null)
                {
                    if (matched.Count > 8)
                        RecordKeysNotRead(origPath, matched.Count - 8);
                    for (int m = 0; m < matched.Count && m < 8; m++)
                    {
                        UsbDeviceRecord dev = matched[m];
                        if (dev.Labels.Contains(safeLabel)) continue;
                        if (dev.Labels.Count >= 4)
                        {
                            RecordKeysNotRead(origPath, 1);
                            continue;
                        }
                        if (!TryAttachVolumeLabel(dev, safeLabel, safeDetailLabel, origPath))
                        {
                            RecordKeysNotRead(origPath, offsets.Length - i - 1);
                            return;
                        }
                    }
                    continue;
                }

                string deviceSerial;
                bool ignoredUnique;
                ParseUsbStorInstance(instance, out deviceSerial, out ignoredUnique);
                string safeSerial = ShellItemHelpers.BoundAndSanitize(deviceSerial, MaxEntityNameChars);

                var fact = new Fact("TreeUsb_" + _usbSeq, DateTime.MinValue, UsbDeviceSourceName, "PortableDeviceRecorded");
                FactTimeMetadata.Apply(fact, FactTimeMetadata.UnknownTimeKind, FactTimeMetadata.UnknownConfidence);
                fact.SourceFile = origPath;
                fact.RawRef = ShellItemHelpers.BoundAndSanitize(origPath + "#" + WpdDevicesKeyPath + "\\" + wpdKey.Name, MaxRawRefChars);
                fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
                fact.FallbackUsed = true;
                AppendParserNote(fact, PortableDeviceParserNote);

                var details = new List<string>(2);
                if (!string.IsNullOrEmpty(safeSerial))
                    details.Add("DeviceSerial=" + SanitizeDetailValue(safeSerial, MaxEntityNameChars));
                details.Add("VolumeLabel=" + safeDetailLabel);
                fact.Details = string.Join("; ", details.ToArray());

                fact.AddEntity("DeviceSerial", safeSerial);
                fact.AddEntity("VolumeLabel", safeLabel);

                if (!TryEmitUsbFact(origPath, fact, store))
                {
                    RecordKeysNotRead(origPath, offsets.Length - i - 1);
                    return;
                }
                _usbSeq++;
            }
        }

        private bool TryAttachVolumeLabel(UsbDeviceRecord dev, string safeLabel, string safeDetailLabel, string origPath)
        {
            string detailPiece = "; VolumeLabel=" + safeDetailLabel;
            long addCost = 2L * ("VolumeLabel".Length + safeLabel.Length + detailPiece.Length) * dev.EmittedFacts.Count;
            // Enrichment adds no fact, so only the text budgets apply.
            if (!CheckUsbText(origPath, addCost))
                return false;
            if (addCost > _textLeft)
            {
                _caseTextBudgetExhausted = true;
                _textBudgetSkipped++;
                AddExample(origPath);
                return false;
            }

            _textLeft -= addCost;
            _usbTextLeft -= addCost;
            dev.Labels.Add(safeLabel);
            dev.LabelDetails.Add(detailPiece);
            foreach (Fact fact in dev.EmittedFacts)
                fact.AddEntity("VolumeLabel", safeLabel);
            return true;
        }

        private static string ReadUsbStringValue(RegfKey key, string valueName)
        {
            RegfValue val;
            if (key == null || !key.TryFindValue(valueName, out val))
                return "";
            if (val.Type != RegfValueType.Sz && val.Type != RegfValueType.ExpandSz)
                return "";
            string text;
            if (val.DataLength > MaxEntityNameChars * 2)
            {
                if (valueName == "Service") return ""; // Never match a truncated service.
                byte[] prefix = val.ReadRange(0, MaxEntityNameChars * 2);
                if (prefix == null) return "";
                int usable = prefix.Length & ~1;
                if (usable >= 2)
                {
                    int last = prefix[usable - 2] | (prefix[usable - 1] << 8);
                    if (last >= 0xD800 && last <= 0xDBFF)
                        usable -= 2; // Do not decode half of a pair cut by the prefix.
                }
                text = RegfBinary.DecodeUtf16LE(prefix, 0, usable);
                int nul = text.IndexOf('\0');
                if (nul >= 0) text = text.Substring(0, nul);
            }
            else if (!val.TryReadText(out text) || string.IsNullOrWhiteSpace(text))
                return "";
            return ShellItemHelpers.BoundAndSanitize(text.Trim(), MaxEntityNameChars);
        }

        internal static void ParseUsbStorClass(
            string className,
            out string vendor,
            out string product,
            out string revision)
        {
            vendor = "";
            product = "";
            revision = "";
            if (string.IsNullOrEmpty(className))
                return;

            string[] parts = className.Split('&');
            for (int i = 0; i < parts.Length; i++)
            {
                string part = parts[i];
                if (vendor.Length == 0 && part.StartsWith("Ven_", StringComparison.OrdinalIgnoreCase))
                    vendor = part.Substring(4);
                else if (product.Length == 0 && part.StartsWith("Prod_", StringComparison.OrdinalIgnoreCase))
                    product = part.Substring(5);
                else if (revision.Length == 0 && part.StartsWith("Rev_", StringComparison.OrdinalIgnoreCase))
                    revision = part.Substring(4);
            }
        }

        internal static void ParseUsbStorInstance(string instanceName, out string serial, out bool serialUnique)
        {
            serial = "";
            serialUnique = true;
            if (string.IsNullOrEmpty(instanceName))
                return;

            if (instanceName.Length >= 2 && instanceName[1] == '&')
                serialUnique = false;

            int lastAmp = instanceName.LastIndexOf('&');
            if (lastAmp < 0)
                serial = instanceName;
            else if (lastAmp > 0)
                serial = instanceName.Substring(0, lastAmp);
        }

        private static bool IsUsbHexField(string field, string prefix, int digits)
        {
            if (field.Length != prefix.Length + digits || !field.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return false;
            for (int i = prefix.Length; i < field.Length; i++)
                if (!Uri.IsHexDigit(field[i])) return false;
            return true;
        }

        internal static bool TryParseVidPidKeyName(string name, out string vidPid)
        {
            vidPid = null;
            if (string.IsNullOrEmpty(name))
                return false;

            string[] parts = name.Split('&');
            if (parts.Length < 2 || parts.Length > 3 ||
                !IsUsbHexField(parts[0], "VID_", 4) || !IsUsbHexField(parts[1], "PID_", 4))
                return false;
            if (parts.Length == 3 && !IsUsbHexField(parts[2], "MI_", 2) && !IsUsbHexField(parts[2], "REV_", 4))
                return false;

            vidPid = parts[0].ToUpperInvariant() + "&" + parts[1].ToUpperInvariant();
            return true;
        }

        internal static bool ParseMountedDeviceTarget(string valueName, out string driveLetter, out string volumeGuid)
        {
            driveLetter = null;
            volumeGuid = null;
            if (string.IsNullOrEmpty(valueName))
                return false;

            const string dosPrefix = @"\DosDevices\";
            if (valueName.StartsWith(dosPrefix, StringComparison.OrdinalIgnoreCase))
            {
                string rest = valueName.Substring(dosPrefix.Length);
                if (rest.Length == 2 && rest[1] == ':')
                {
                    char c = char.ToUpperInvariant(rest[0]);
                    if (c >= 'A' && c <= 'Z')
                    {
                        driveLetter = c.ToString() + ":";
                        return true;
                    }
                }
                return false;
            }

            const string volPrefix = @"\??\Volume";
            if (valueName.StartsWith(volPrefix, StringComparison.OrdinalIgnoreCase))
            {
                string rest = valueName.Substring(volPrefix.Length);
                if (IsBracedGuid(rest))
                {
                    volumeGuid = rest;
                    return true;
                }
            }
            return false;
        }

        // Accepted forms: "_??_USBSTOR#..." or "\??\USBSTOR#..." at the start (MountedDevices, EMDMgmt),
        // "SWD#WPDBUSENUM#_??_USBSTOR#..." (Windows 8+ Portable Devices) and
        // "WPDBUSENUMROOT#UMB#<id>&STORAGE#VOLUME#_??_USBSTOR#..." (Windows 7 Portable Devices).
        private static bool HasUsbStorPathPrefix(string text, int ntStart)
        {
            string nt = text.Substring(ntStart, 4);
            if (nt != "_??_" && nt != "\\??\\")
                return false;
            if (ntStart == 0)
                return true;
            const string swd = "SWD#WPDBUSENUM#";
            if (ntStart == swd.Length && text.StartsWith(swd, StringComparison.OrdinalIgnoreCase))
                return true;
            const string umb = "WPDBUSENUMROOT#UMB#";
            const string volume = "#VOLUME#";
            if (!text.StartsWith(umb, StringComparison.OrdinalIgnoreCase))
                return false;
            int idEnd = text.IndexOf('#', umb.Length);
            return idEnd > umb.Length &&
                idEnd + volume.Length == ntStart &&
                text.Substring(umb.Length, idEnd - umb.Length).EndsWith("&STORAGE", StringComparison.OrdinalIgnoreCase) &&
                string.Compare(text, idEnd, volume, 0, volume.Length, StringComparison.OrdinalIgnoreCase) == 0;
        }

        internal static bool TryExtractUsbStorClassAndInstance(string text, out string className, out string instance)
        {
            className = null;
            instance = null;
            if (string.IsNullOrEmpty(text))
                return false;

            const string marker = "USBSTOR#";
            int idx = text.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (idx < 4 || !HasUsbStorPathPrefix(text, idx - 4))
                return false;

            int classStart = idx + marker.Length;
            int classEnd = text.IndexOf('#', classStart);
            if (classEnd <= classStart)
                return false;

            int instStart = classEnd + 1;
            int instEnd = text.IndexOf('#', instStart);
            if (instEnd <= instStart)
                return false;

            className = text.Substring(classStart, classEnd - classStart);
            instance = text.Substring(instStart, instEnd - instStart);
            return true;
        }

        internal static bool TryParseEmdMgmtKeyName(
            string keyName,
            out string volumeSerialHex,
            out string volumeLabel,
            out string deviceSerial)
        {
            volumeSerialHex = null;
            volumeLabel = "";
            deviceSerial = "";
            if (string.IsNullOrEmpty(keyName))
                return false;

            int lastUnderscore = keyName.LastIndexOf('_');
            if (lastUnderscore < 0 || lastUnderscore >= keyName.Length - 1)
                return false;

            string serialText = keyName.Substring(lastUnderscore + 1);
            uint serialNum;
            if (!uint.TryParse(serialText, NumberStyles.None, CultureInfo.InvariantCulture, out serialNum))
                return false;

            string rest = keyName.Substring(0, lastUnderscore);
            int lastBrace = rest.LastIndexOf('}');
            if (lastBrace >= 0)
            {
                string afterBrace = rest.Substring(lastBrace + 1);
                if (afterBrace.StartsWith("_", StringComparison.Ordinal))
                    afterBrace = afterBrace.Substring(1);
                volumeLabel = afterBrace;

                string ignoredClass;
                string instance;
                if (TryExtractUsbStorClassAndInstance(rest.Substring(0, lastBrace + 1), out ignoredClass, out instance))
                {
                    bool ignoredUnique;
                    ParseUsbStorInstance(instance, out deviceSerial, out ignoredUnique);
                }
            }
            else if (rest.Length >= 6 && rest[4] == '_' && rest[5] == '_')
            {
                volumeLabel = rest.Substring(6);
            }
            else
            {
                volumeLabel = "";
            }

            volumeSerialHex = serialNum.ToString("X8", CultureInfo.InvariantCulture);
            return true;
        }

        private static DateTime DecodeUsbFileTime(long fileTime)
        {
            if (fileTime <= 0L)
                return DateTime.MinValue;
            DateTime dt = RegfBinary.FromFileTimeUtcOrMin(fileTime);
            if (dt == DateTime.MinValue || dt.Year < 1980 || dt.Year > 2100)
                return DateTime.MinValue;
            return dt;
        }

        private static void AddDeviceToIndex(
            Dictionary<string, List<UsbDeviceRecord>> index,
            string key,
            UsbDeviceRecord record)
        {
            if (string.IsNullOrEmpty(key) || record == null)
                return;
            List<UsbDeviceRecord> list;
            if (!index.TryGetValue(key, out list))
            {
                list = new List<UsbDeviceRecord>(1);
                index[key] = list;
            }
            list.Add(record);
        }

        private static List<UsbDeviceRecord> FindMatchingUsbDevices(
            Dictionary<string, List<UsbDeviceRecord>> byInstance,
            string className,
            string instance)
        {
            if (byInstance == null || string.IsNullOrEmpty(instance))
                return null;
            List<UsbDeviceRecord> candidates;
            if (!byInstance.TryGetValue(instance, out candidates) || candidates.Count == 0)
                return null;

            var exact = new List<UsbDeviceRecord>();
            for (int i = 0; i < candidates.Count; i++)
            {
                if (string.Equals(candidates[i].RawClass, className, StringComparison.OrdinalIgnoreCase))
                    exact.Add(candidates[i]);
            }
            return exact.Count > 0 ? exact : null;
        }

        private void AddDistinctBounded(string origPath, List<string> list, string value, int maxItems)
        {
            if (list == null || string.IsNullOrEmpty(value))
                return;
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(list[i], value, StringComparison.OrdinalIgnoreCase))
                    return;
            }
            if (list.Count >= maxItems)
                RecordKeysNotRead(origPath, 1);
            else
                list.Add(value);
        }
    }
}
