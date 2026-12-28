using System;
using System.Globalization;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Analysis.Correlation
{
    internal sealed partial class TreeRegistryFacts
    {
        private void LoadSystemHive(string filePath, string origPath, string drive, FactStore store)
        {
            RegfHive hive;
            if (!TryOpenHive(filePath, origPath, out hive))
                return;

            using (hive)
            {
                string controlSet = ResolveCurrentControlSet(hive, origPath);
                if (!hive.IsStopped && !IsBudgetExhausted(false))
                {
                    RegfKey servicesKey;
                    if (hive.TryOpenKey(controlSet + @"\Services", out servicesKey))
                    {
                        int skippedByLimit;
                        uint[] serviceOffsets = servicesKey.ReadSubkeyOffsets(MaxServiceSubkeys, out skippedByLimit);
                        if (skippedByLimit > 0)
                            RecordKeysNotRead(origPath, skippedByLimit);

                        for (int i = 0; i < serviceOffsets.Length; i++)
                        {
                            if (hive.IsStopped)
                                break;
                            if (IsBudgetExhausted(false))
                            {
                                NoteBudgetStop(origPath, false);
                                RecordKeysNotRead(origPath, serviceOffsets.Length - i);
                                break;
                            }
                            RegfKey svcKey;
                            if (!servicesKey.TryOpenChildByOffset(serviceOffsets[i], out svcKey))
                                continue;
                            ProcessServiceKey(hive, svcKey, controlSet, origPath, drive, store);
                        }
                    }
                }

                if (!hive.IsStopped && !IsBudgetExhausted(false))
                    LoadUsbDevicesFromSystemHive(hive, controlSet, origPath, store);

                RecordHiveDiagnostics(hive, origPath);
            }
        }

        private void ProcessServiceKey(
            RegfHive hive,
            RegfKey svcKey,
            string controlSet,
            string origPath,
            string drive,
            FactStore store)
        {
            if (svcKey == null || hive.IsStopped) return;

            RegfValue typeVal;
            uint svcType;
            if (!svcKey.TryFindValue("Type", out typeVal) || hive.IsStopped ||
                !typeVal.TryGetDword(out svcType) || hive.IsStopped || (svcType & 0x30u) == 0u)
                return; // Drivers and non-Win32 types are skipped silently.

            string imagePath = ReadTextField(svcKey, "ImagePath", origPath);
            if (hive.IsStopped) return;
            string displayName = ReadTextField(svcKey, "DisplayName", origPath);
            if (hive.IsStopped) return;
            string objectName = ReadTextField(svcKey, "ObjectName", origPath);
            if (hive.IsStopped) return;
            string startMode = ReadStartMode(svcKey);
            if (hive.IsStopped) return;
            string serviceDll = ReadServiceDll(hive, svcKey, origPath);
            if (hive.IsStopped) return;

            bool hasUsableTime = FactTimeMetadata.HasUsableTime(svcKey.LastWritten);
            DateTime factTime = hasUsableTime ? svcKey.LastWritten : DateTime.MinValue;
            string timeKind = hasUsableTime ? FactTimeMetadata.MetadataTimeKind : FactTimeMetadata.UnknownTimeKind;
            string timeConfidence = hasUsableTime ? FactTimeMetadata.MediumConfidence : FactTimeMetadata.UnknownConfidence;

            string serviceName = BoundString(svcKey.Name, MaxEntityNameChars);
            string rawRef = BoundString(origPath + "#" + controlSet + @"\Services\" + svcKey.Name, MaxRawRefChars);
            Fact fact = ServiceNormalizer.CreateFact(
                "TreeService_" + _serviceSeq,
                factTime,
                timeKind,
                timeConfidence,
                origPath,
                rawRef,
                serviceName,
                displayName,
                startMode,
                null,
                imagePath,
                serviceDll,
                objectName);
            if (fact == null)
                return;

            if (hasUsableTime)
                AppendParserNote(fact, KeyTimeParserNote);

            AddExpandedSystemRootPaths(fact, imagePath, drive);
            AddExpandedSystemRootPaths(fact, serviceDll, drive);

            if (TryEmitFact(origPath, fact, store, false))
            {
                _serviceSeq++;
                if (IsBudgetExhausted(false))
                    NoteBudgetStop(origPath, false);
            }
        }

        internal static string ControlSetName(uint number, out bool usedFallback)
        {
            usedFallback = number < 1 || number > 999;
            return usedFallback ? "ControlSet001" : "ControlSet" + number.ToString("000", CultureInfo.InvariantCulture);
        }

        internal static string ResolveCurrentControlSet(RegfHive hive, out bool usedFallback, bool requireRegDword = false)
        {
            usedFallback = false;
            if (hive != null && !hive.IsStopped)
            {
                RegfKey selectKey;
                if (hive.TryOpenKey("Select", out selectKey))
                {
                    RegfValue currentVal;
                    uint num;
                    if (selectKey.TryFindValue("Current", out currentVal) &&
                        (!requireRegDword || (currentVal.Type == RegfValueType.Dword && currentVal.DataLength == 4)) && currentVal.TryGetDword(out num))
                        return ControlSetName(num, out usedFallback);
                }
            }
            usedFallback = true;
            return "ControlSet001";
        }

        private string ResolveCurrentControlSet(RegfHive hive, string origPath)
        {
            bool usedFallback;
            string controlSet = ResolveCurrentControlSet(hive, out usedFallback);
            if (usedFallback && hive != null && !hive.IsStopped)
                RecordMissingControlSet(origPath);
            return controlSet;
        }

        private string ReadServiceDll(RegfHive hive, RegfKey svcKey, string origPath)
        {
            RegfKey paramsKey;
            if (svcKey.TryOpenSubkey("Parameters", out paramsKey))
            {
                if (hive.IsStopped) return "";
                string fromParams = ReadTextField(paramsKey, "ServiceDll", origPath);
                if (!string.IsNullOrWhiteSpace(fromParams))
                    return fromParams;
            }
            if (hive.IsStopped) return "";
            return ReadTextField(svcKey, "ServiceDll", origPath);
        }

        private string ReadTextField(RegfKey key, string name, string origPath)
        {
            RegfValue val;
            if (key == null || !key.TryFindValue(name, out val))
                return "";
            if (!val.IsTextType)
            {
                RecordNonTextValue(origPath);
                return "";
            }
            string text;
            return val.TryReadText(out text) ? text : "";
        }

        private static string ReadStartMode(RegfKey key)
        {
            RegfValue startVal;
            uint code;
            if (key == null || !key.TryFindValue("Start", out startVal) || !startVal.TryGetDword(out code))
                return "";
            switch (code)
            {
                case 0u: return "Boot";
                case 1u: return "System";
                case 2u: return "Auto";
                case 3u: return "Manual";
                case 4u: return "Disabled";
                default: return code.ToString(CultureInfo.InvariantCulture);
            }
        }

        private static void AddExpandedSystemRootPaths(Fact fact, string rawPath, string drive)
        {
            string expanded = TryExpandSystemRootPrefix(rawPath, drive);
            if (!string.IsNullOrWhiteSpace(expanded))
                ServiceNormalizer.AddDistinctPathEntities(fact, expanded);
        }

        internal static string TryExpandSystemRootPrefix(string value, string driveLetter)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            string trimmed = value.Trim();
            string drive = NormalizeDriveLetter(driveLetter);
            string winRoot = drive + @":\Windows\";

            string expanded = TryReplaceWindowsPrefix(trimmed, winRoot);
            if (expanded != null) return expanded;

            if (trimmed.StartsWith("\"", StringComparison.Ordinal))
            {
                string unquoted = ServiceNormalizer.TryExtractBinaryPath(trimmed);
                if (!string.IsNullOrWhiteSpace(unquoted))
                    return TryReplaceWindowsPrefix(unquoted, winRoot);
            }
            return null;
        }

        private static string TryReplaceWindowsPrefix(string text, string winRoot)
        {
            if (text.StartsWith(@"%SystemRoot%\", StringComparison.OrdinalIgnoreCase) ||
                text.StartsWith("%SystemRoot%/", StringComparison.OrdinalIgnoreCase))
                return winRoot + text.Substring(@"%SystemRoot%\".Length);
            if (string.Equals(text, "%SystemRoot%", StringComparison.OrdinalIgnoreCase))
                return winRoot.TrimEnd('\\');
            if (text.StartsWith(@"%windir%\", StringComparison.OrdinalIgnoreCase) ||
                text.StartsWith("%windir%/", StringComparison.OrdinalIgnoreCase))
                return winRoot + text.Substring(@"%windir%\".Length);
            if (string.Equals(text, "%windir%", StringComparison.OrdinalIgnoreCase))
                return winRoot.TrimEnd('\\');
            if (text.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
                return winRoot + text.Substring(@"\SystemRoot\".Length);
            if (text.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase))
                return winRoot + @"system32\" + text.Substring(@"system32\".Length);
            return null;
        }

        private static string NormalizeDriveLetter(string drive)
        {
            if (!string.IsNullOrEmpty(drive) && drive.Length == 1)
            {
                char c = char.ToUpperInvariant(drive[0]);
                if (c >= 'A' && c <= 'Z') return c.ToString();
            }
            return "C";
        }
    }
}
