using System;
using System.Collections.Generic;
using System.Globalization;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils.Regf;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Analysis.Correlation
{
    internal sealed partial class TreeRegistryFacts
    {
        private const string UserAssistSourceName = "UserAssist";
        private const string UserAssistRootPath = @"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";
        private const int MaxUserAssistScannedSubkeys = 256;
        private const int MaxUserAssistGuidSubkeys = 64;
        private const int MaxUserAssistFactsPerHive = 2048;

        internal const string UserAssistNoTimeParserNote = "UserAssist entry has no usable last run time.";

        private static readonly KeyValuePair<string, string>[] UserAssistKnownFolders =
        {
            new KeyValuePair<string, string>("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", @":\Windows\System32"),
            new KeyValuePair<string, string>("{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}", @":\Windows\SysWOW64"),
            new KeyValuePair<string, string>("{F38BF404-1D43-42F2-9305-67DE0B28FC23}", @":\Windows"),
            new KeyValuePair<string, string>("{6D809377-6AF0-444B-8957-A3773F02200E}", @":\Program Files"),
            new KeyValuePair<string, string>("{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}", @":\Program Files (x86)"),
            new KeyValuePair<string, string>("{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}", @":\ProgramData\Microsoft\Windows\Start Menu\Programs")
        };

        private const string UserAssistUserProgramsGuid = "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}";

        private void LoadUserAssistFromHive(
            RegfHive hive,
            string origPath,
            string userProfile,
            string drive,
            FactStore store)
        {
            if (hive == null || hive.IsStopped || IsBudgetExhausted(true))
                return;

            RegfKey uaRoot;
            if (!hive.TryOpenKey(UserAssistRootPath, out uaRoot))
                return;

            int skippedScanned;
            uint[] guidOffsets = uaRoot.ReadSubkeyOffsets(MaxUserAssistScannedSubkeys, out skippedScanned);
            if (skippedScanned > 0)
                RecordKeysNotRead(origPath, skippedScanned);

            string safeProfile = string.IsNullOrWhiteSpace(userProfile)
                ? ""
                : ShellItemHelpers.BoundAndSanitize(userProfile.Trim(), MaxEntityNameChars);

            int acceptedGuids = 0;
            int emittedInHive = 0;
            for (int i = 0; i < guidOffsets.Length; i++)
            {
                if (hive.IsStopped)
                    return;
                if (IsBudgetExhausted(true))
                {
                    NoteBudgetStop(origPath, true);
                    RecordKeysNotRead(origPath, guidOffsets.Length - i);
                    return;
                }

                RegfKey guidKey;
                if (!uaRoot.TryOpenChildByOffset(guidOffsets[i], out guidKey))
                    continue;
                if (hive.IsStopped)
                    return;

                if (!IsBracedGuid(guidKey.Name))
                    continue;

                if (acceptedGuids >= MaxUserAssistGuidSubkeys)
                {
                    RecordKeysNotRead(origPath, guidOffsets.Length - i);
                    return;
                }
                acceptedGuids++;

                RegfKey countKey;
                if (!guidKey.TryOpenSubkey("Count", out countKey))
                    continue;

                string countKeyPath = UserAssistRootPath + "\\" + guidKey.Name + @"\Count";
                string guidDisplay = ShellItemHelpers.BoundAndSanitize(guidKey.Name, MaxEntityNameChars).Replace(';', ',');
                string regKeyDisplay = ShellItemHelpers.BoundAndSanitize(@"HKEY_CURRENT_USER\" + countKeyPath, MaxEntityNameChars).Replace(';', ',');

                long valuesReadInKey = 0L;
                foreach (RegfValue val in countKey.EnumerateValues())
                {
                    if (hive.IsStopped)
                        return;
                    if (IsBudgetExhausted(true))
                    {
                        NoteBudgetStop(origPath, true);
                        if (guidOffsets.Length - i - 1 > 0)
                            RecordKeysNotRead(origPath, guidOffsets.Length - i - 1);
                        return;
                    }

                    if (string.IsNullOrEmpty(val.Name) ||
                        string.Equals(val.Name, "Version", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(val.Name, RegfValue.DefaultValueName, StringComparison.Ordinal))
                    {
                        valuesReadInKey++;
                        continue;
                    }

                    if (val.Type != RegfValueType.Binary)
                    {
                        valuesReadInKey++;
                        continue;
                    }

                    if (emittedInHive >= MaxUserAssistFactsPerHive)
                    {
                        long remainingInKey = Math.Max(1L, (long)countKey.ValueCount - valuesReadInKey);
                        RecordFactLimitSkipped(origPath, remainingInKey);
                        if (guidOffsets.Length - i - 1 > 0)
                            RecordKeysNotRead(origPath, guidOffsets.Length - i - 1);
                        return;
                    }

                    byte[] data;
                    if (!val.TryReadBytes(out data))
                    {
                        valuesReadInKey++;
                        if (hive.IsStopped) return;
                        continue;
                    }

                    valuesReadInKey++;
                    Fact fact = BuildUserAssistFact(
                        data ?? new byte[0],
                        val.Name,
                        origPath,
                        countKeyPath,
                        guidDisplay,
                        regKeyDisplay,
                        safeProfile,
                        drive);
                    if (fact == null)
                        continue;

                    if (TryEmitFact(origPath, fact, store, true))
                    {
                        _userAssistSeq++;
                        emittedInHive++;
                        if (IsBudgetExhausted(true))
                        {
                            NoteBudgetStop(origPath, true);
                            if (guidOffsets.Length - i - 1 > 0)
                                RecordKeysNotRead(origPath, guidOffsets.Length - i - 1);
                            return;
                        }
                    }
                    else
                    {
                        if (guidOffsets.Length - i - 1 > 0)
                            RecordKeysNotRead(origPath, guidOffsets.Length - i - 1);
                        return;
                    }
                }
            }
        }

        private Fact BuildUserAssistFact(
            byte[] data,
            string rawValueName,
            string origPath,
            string countKeyPath,
            string guidDisplay,
            string regKeyDisplay,
            string safeProfile,
            string drive)
        {
            string decodedName = DecodeRot13(rawValueName);
            if (string.IsNullOrWhiteSpace(decodedName))
                return null;

            bool nameCut = false;
            if (decodedName.Length > MaxTreeAutorunValueChars)
            {
                decodedName = ShellItemHelpers.BoundAndSanitize(decodedName, MaxTreeAutorunValueChars - 3) + "...";
                nameCut = true;
            }
            else
            {
                decodedName = ShellItemHelpers.BoundAndSanitize(decodedName, MaxTreeAutorunValueChars);
            }

            bool hasCounts = false;
            bool hasFocus = false;
            int runCount = 0;
            int focusCount = 0;
            uint focusTimeMs = 0u;
            DateTime factTime = DateTime.MinValue;
            string dataNote = null;

            if (data.Length >= 72)
            {
                hasCounts = true;
                hasFocus = true;
                runCount = RegfBinary.ReadInt32LE(data, 4);
                focusCount = RegfBinary.ReadInt32LE(data, 8);
                focusTimeMs = RegfBinary.ReadUInt32LE(data, 12);
                factTime = DecodeUserAssistFileTime(RegfBinary.ReadInt64LE(data, 60));
            }
            else if (data.Length == 16)
            {
                hasCounts = true;
                int rawCount = RegfBinary.ReadInt32LE(data, 4);
                runCount = rawCount >= 5 ? (rawCount - 5) : 0;
                factTime = DecodeUserAssistFileTime(RegfBinary.ReadInt64LE(data, 8));
            }
            else
            {
                dataNote = "UserAssist data of " + data.Length.ToString(CultureInfo.InvariantCulture) + " bytes not decoded.";
            }

            bool hasUsableTime = factTime != DateTime.MinValue;
            var fact = new Fact("TreeUserAssist_" + _userAssistSeq, factTime, UserAssistSourceName, "Run");
            FactTimeMetadata.Apply(
                fact,
                hasUsableTime ? FactTimeMetadata.MetadataTimeKind : FactTimeMetadata.UnknownTimeKind,
                hasUsableTime ? FactTimeMetadata.MediumConfidence : FactTimeMetadata.LowConfidence);
            fact.SourceFile = origPath;
            fact.RawRef = ShellItemHelpers.BoundAndSanitize(origPath + "#" + countKeyPath + "\\" + rawValueName, MaxRawRefChars);
            fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
            fact.FallbackUsed = !hasCounts || !hasUsableTime;

            if (dataNote != null)
                AppendParserNote(fact, dataNote);
            else if (!hasUsableTime)
                AppendParserNote(fact, UserAssistNoTimeParserNote);
            if (nameCut)
                AppendParserNote(fact, ValueTextCutParserNote);

            var details = new List<string>(5);
            if (hasCounts)
                details.Add("RunCount=" + runCount.ToString(CultureInfo.InvariantCulture));
            if (hasFocus)
            {
                details.Add("FocusCount=" + focusCount.ToString(CultureInfo.InvariantCulture));
                details.Add("FocusTimeMs=" + focusTimeMs.ToString(CultureInfo.InvariantCulture));
            }
            details.Add("UserAssistGuid=" + guidDisplay);
            details.Add("RegistryKey=" + regKeyDisplay);
            fact.Details = string.Join("; ", details.ToArray());

            fact.AddEntity("Path", decodedName);
            string expanded = TryExpandUserAssistKnownFolder(decodedName, drive, safeProfile);
            if (!string.IsNullOrEmpty(expanded))
            {
                string safeExpanded = expanded.Length > MaxTreeAutorunValueChars
                    ? (ShellItemHelpers.BoundAndSanitize(expanded, MaxTreeAutorunValueChars - 3) + "...")
                    : ShellItemHelpers.BoundAndSanitize(expanded, MaxTreeAutorunValueChars);
                ServiceNormalizer.AddDistinctPath(fact, safeExpanded);
            }
            if (!string.IsNullOrEmpty(safeProfile))
                fact.AddEntity("User", safeProfile);

            return fact;
        }

        internal static bool IsBracedGuid(string name)
        {
            if (string.IsNullOrEmpty(name) || name.Length != 38)
                return false;
            if (name[0] != '{' || name[37] != '}')
                return false;
            if (name[9] != '-' || name[14] != '-' || name[19] != '-' || name[24] != '-')
                return false;
            for (int i = 1; i < 37; i++)
            {
                if (i == 9 || i == 14 || i == 19 || i == 24)
                    continue;
                char c = name[i];
                bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!hex)
                    return false;
            }
            return true;
        }

        internal static string DecodeRot13(string input)
        {
            if (string.IsNullOrEmpty(input))
                return "";
            var chars = new char[input.Length];
            for (int i = 0; i < input.Length; i++)
            {
                char c = input[i];
                if (c >= 'a' && c <= 'z')
                    chars[i] = (char)('a' + ((c - 'a' + 13) % 26));
                else if (c >= 'A' && c <= 'Z')
                    chars[i] = (char)('A' + ((c - 'A' + 13) % 26));
                else
                    chars[i] = c;
            }
            return new string(chars);
        }

        private static DateTime DecodeUserAssistFileTime(long fileTime)
        {
            if (fileTime <= 0L)
                return DateTime.MinValue;
            DateTime dt = RegfBinary.FromFileTimeUtcOrMin(fileTime);
            if (dt == DateTime.MinValue || dt.Year < 1980 || dt.Year > 2100)
                return DateTime.MinValue;
            return dt;
        }

        internal static string TryExpandUserAssistKnownFolder(string decodedName, string driveLetter, string userProfile)
        {
            if (string.IsNullOrEmpty(decodedName) || decodedName[0] != '{')
                return null;

            string drive = NormalizeDriveLetter(driveLetter);
            for (int i = 0; i < UserAssistKnownFolders.Length; i++)
            {
                string guid = UserAssistKnownFolders[i].Key;
                string expanded = TryReplaceGuidPrefix(decodedName, guid, drive + UserAssistKnownFolders[i].Value);
                if (expanded != null)
                    return expanded;
            }

            if (!string.IsNullOrWhiteSpace(userProfile))
            {
                string cleanProfile = ShellItemHelpers.BoundAndSanitize(userProfile.Trim(), MaxEntityNameChars);
                // A profile name is a single folder name: "." / ".." or one with a separator gives no path.
                if (!string.IsNullOrEmpty(cleanProfile) && cleanProfile != "." && cleanProfile != ".." &&
                    cleanProfile.IndexOfAny(new[] { '\\', '/' }) < 0)
                {
                    string target = drive + @":\Users\" + cleanProfile + @"\AppData\Roaming\Microsoft\Windows\Start Menu\Programs";
                    return TryReplaceGuidPrefix(decodedName, UserAssistUserProgramsGuid, target);
                }
            }

            return null;
        }

        private static string TryReplaceGuidPrefix(string text, string guid, string replacement)
        {
            if (text.Length < guid.Length || !text.StartsWith(guid, StringComparison.OrdinalIgnoreCase))
                return null;
            if (text.Length == guid.Length)
                return replacement;
            char sep = text[guid.Length];
            if (sep == '\\')
                return replacement + text.Substring(guid.Length);
            if (sep == '/')
                return replacement + "\\" + text.Substring(guid.Length + 1);
            return null;
        }
    }
}
