using System;
using System.Collections.Generic;
using IR_Collect.Utils;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Analysis.Correlation
{
    /// <summary>
    /// Reads Windows host OS metadata directly from a tree's offline SOFTWARE and SYSTEM hives,
    /// reusing the shared hive-open (including in-memory dirty-log replay) and control-set helpers.
    /// Produces summary metadata only (never emits facts or modifies evidence).
    /// </summary>
    internal static class TreeWindowsHostInfo
    {
        private const string CurrentVersionKeyPath = @"Microsoft\Windows NT\CurrentVersion";

        internal static WindowsHostInfo Read(WindowsTree tree)
        {
            if (tree == null)
                return null;

            bool hasSoftware = !string.IsNullOrEmpty(tree.SoftwareHivePath);
            bool hasSystem = !string.IsNullOrEmpty(tree.SystemHivePath);
            if (!hasSoftware && !hasSystem)
                return null;

            var info = new WindowsHostInfo();
            var notes = new List<string>();

            if (hasSoftware)
                ReadSoftwareHiveSafe(tree.SoftwareHivePath, info, notes);

            if (hasSystem)
                ReadSystemHiveSafe(tree.SystemHivePath, info, notes);

            WindowsHostInfo.ApplyDerivedNotes(info, notes);

            if (!info.HasAnyField && notes.Count == 0)
                return null;

            info.Source = WindowsHostInfo.SourceTreeRegistry;
            info.Notes = notes.Count > 0 ? notes : null;
            return info;
        }

        private static void ReadSoftwareHiveSafe(string softwarePath, WindowsHostInfo info, List<string> notes)
        {
            try
            {
                RegfHive hive;
                RegfOpenStatus status;
                string error;
                if (!TreeRegistryFacts.TryOpenHive(softwarePath, out hive, out status, out error))
                {
                    WindowsHostInfo.AddNote(notes, "SOFTWARE hive could not be opened (" + FormatOpenStatus(status) + ").");
                    return;
                }

                using (hive)
                {
                    RegfKey cvKey;
                    if (hive.TryOpenKey(CurrentVersionKeyPath, out cvKey) && cvKey != null)
                    {
                        info.ProductName = ReadFreeTextValue(cvKey, "ProductName", notes);
                        info.DisplayVersion = ReadFirstFreeTextValue(cvKey, notes, "DisplayVersion", "ReleaseId", "CSDVersion");
                        info.EditionId = ReadTokenValue(cvKey, "EditionID", notes);
                        info.InstallationType = ReadTokenValue(cvKey, "InstallationType", notes);
                        info.CurrentBuild = ReadFirstCurrentBuildValue(cvKey, notes, "CurrentBuildNumber", "CurrentBuild");

                        uint ubrRaw;
                        if (TryReadDword(cvKey, "UBR", notes, out ubrRaw))
                            WindowsHostInfo.TryAssignUbr(info, ubrRaw, "UBR", notes);

                        info.InstallTimeUtc = ReadInstallTimeUtc(cvKey, notes);
                    }

                    if (hive.ReadErrorHit || hive.WorkLimitHit)
                        WindowsHostInfo.AddNote(notes, "SOFTWARE hive read stopped early.");
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("TreeWindowsHostInfo SOFTWARE read: " + (ex.Message ?? ex.GetType().Name));
                WindowsHostInfo.AddNote(notes, "SOFTWARE hive read failed.");
            }
        }

        private static void ReadSystemHiveSafe(string systemPath, WindowsHostInfo info, List<string> notes)
        {
            try
            {
                RegfHive hive;
                RegfOpenStatus status;
                string error;
                if (!TreeRegistryFacts.TryOpenHive(systemPath, out hive, out status, out error))
                {
                    WindowsHostInfo.AddNote(notes, "SYSTEM hive could not be opened (" + FormatOpenStatus(status) + ").");
                    return;
                }

                using (hive)
                {
                    bool usedFallback;
                    string ccs = TreeRegistryFacts.ResolveCurrentControlSet(hive, out usedFallback);
                    NoteMalformedSelectCurrent(hive, notes);
                    if (usedFallback)
                        WindowsHostInfo.AddNote(notes, @"Select\Current missing or out of range; ControlSet001 was read.");

                    if (!hive.IsStopped)
                    {
                        RegfKey compKey;
                        if (hive.TryOpenKey(ccs + @"\Control\ComputerName\ComputerName", out compKey) && compKey != null)
                            info.ComputerName = ReadComputerNameValue(compKey, "ComputerName", notes);
                    }

                    if (!hive.IsStopped)
                    {
                        RegfKey envKey;
                        if (hive.TryOpenKey(ccs + @"\Control\Session Manager\Environment", out envKey) && envKey != null)
                            info.Architecture = ReadTokenValue(envKey, "PROCESSOR_ARCHITECTURE", notes);
                    }

                    if (!hive.IsStopped)
                    {
                        RegfKey tzKey;
                        if (hive.TryOpenKey(ccs + @"\Control\TimeZoneInformation", out tzKey) && tzKey != null)
                        {
                            info.TimeZone = ReadFirstFreeTextValue(tzKey, notes, "TimeZoneKeyName", "StandardName");
                            uint biasRaw;
                            if (TryReadDword(tzKey, "ActiveTimeBias", notes, out biasRaw))
                                WindowsHostInfo.TryAssignActiveTimeBias(info, unchecked((int)biasRaw), "ActiveTimeBias", notes);
                        }
                    }

                    if (!hive.IsStopped)
                    {
                        RegfKey winKey;
                        if (hive.TryOpenKey(ccs + @"\Control\Windows", out winKey) && winKey != null)
                            info.LastShutdownUtc = ReadBinaryFileTimeUtc(winKey, "ShutdownTime", notes);
                    }

                    if (hive.ReadErrorHit || hive.WorkLimitHit)
                        WindowsHostInfo.AddNote(notes, "SYSTEM hive read stopped early.");
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("TreeWindowsHostInfo SYSTEM read: " + (ex.Message ?? ex.GetType().Name));
                WindowsHostInfo.AddNote(notes, "SYSTEM hive read failed.");
            }
        }

        private static string ReadFirstFreeTextValue(RegfKey key, List<string> notes, params string[] valueNames)
        {
            if (key == null || valueNames == null)
                return null;
            for (int i = 0; i < valueNames.Length; i++)
            {
                string val = ReadFreeTextValue(key, valueNames[i], notes);
                if (!string.IsNullOrEmpty(val))
                    return val;
            }
            return null;
        }

        private static string ReadFreeTextValue(RegfKey key, string valueName, List<string> notes)
        {
            string raw;
            if (!TryReadRawStringValue(key, valueName, notes, out raw))
                return null;
            string normalized;
            return WindowsHostInfo.TryNormalizeFreeText(raw, out normalized) ? normalized : null;
        }

        private static string ReadComputerNameValue(RegfKey key, string valueName, List<string> notes)
        {
            string raw;
            if (!TryReadRawStringValue(key, valueName, notes, out raw))
                return null;
            string normalized;
            return WindowsHostInfo.TryNormalizeComputerName(raw, out normalized) ? normalized : null;
        }

        private static string ReadTokenValue(RegfKey key, string valueName, List<string> notes)
        {
            string raw;
            if (!TryReadRawStringValue(key, valueName, notes, out raw))
                return null;
            string normalized;
            return WindowsHostInfo.TryNormalizeTokenField(raw, valueName, notes, out normalized) ? normalized : null;
        }

        private static string ReadFirstCurrentBuildValue(RegfKey key, List<string> notes, params string[] valueNames)
        {
            if (key == null || valueNames == null)
                return null;
            for (int i = 0; i < valueNames.Length; i++)
            {
                string raw;
                if (!TryReadRawStringValue(key, valueNames[i], notes, out raw))
                    continue;
                string normalized;
                if (WindowsHostInfo.TryNormalizeCurrentBuild(raw, valueNames[i], notes, out normalized))
                    return normalized;
            }
            return null;
        }

        private static bool TryReadRawStringValue(RegfKey key, string valueName, List<string> notes, out string raw)
        {
            raw = null;
            RegfValue val;
            if (key == null || !key.TryFindValue(valueName, out val))
                return false;

            if (val.Type != RegfValueType.Sz && val.Type != RegfValueType.ExpandSz)
            {
                WindowsHostInfo.AddNote(notes, valueName + ": unexpected value type (" + val.Type + ").");
                return false;
            }

            if (!val.TryReadText(out raw))
            {
                WindowsHostInfo.AddNote(notes, valueName + ": value could not be read.");
                return false;
            }

            return true;
        }

        // The control set stays the one the registry facts use (same resolver), but a Select\Current that is not a
        // 4-byte REG_DWORD gets a note, because the chosen set may then not be the host's current one.
        private static void NoteMalformedSelectCurrent(RegfHive hive, List<string> notes)
        {
            if (hive == null || hive.IsStopped)
                return;
            RegfKey selectKey;
            if (!hive.TryOpenKey("Select", out selectKey) || selectKey == null)
                return;
            uint ignored;
            var selectNotes = new List<string>();
            TryReadDword(selectKey, "Current", selectNotes, out ignored);
            for (int i = 0; i < selectNotes.Count; i++)
                WindowsHostInfo.AddNote(notes, @"Select\" + selectNotes[i]);
        }

        private static bool TryReadDword(RegfKey key, string valueName, List<string> notes, out uint result)
        {
            result = 0u;
            RegfValue val;
            if (key == null || !key.TryFindValue(valueName, out val))
                return false;

            if (val.Type != RegfValueType.Dword)
            {
                WindowsHostInfo.AddNote(notes, valueName + ": unexpected value type (" + val.Type + ").");
                return false;
            }

            if (val.DataLength != 4)
            {
                WindowsHostInfo.AddNote(notes, valueName + ": expected 4-byte REG_DWORD.");
                return false;
            }

            byte[] data;
            if (!val.TryReadBytes(out data) || data == null || data.Length != 4)
            {
                WindowsHostInfo.AddNote(notes, valueName + ": invalid DWORD data.");
                return false;
            }

            result = RegfBinary.ReadUInt32LE(data, 0);
            return true;
        }

        private static string ReadInstallTimeUtc(RegfKey cvKey, List<string> notes)
        {
            RegfValue installTimeVal;
            if (cvKey.TryFindValue("InstallTime", out installTimeVal))
            {
                if (installTimeVal.Type != RegfValueType.Qword)
                {
                    WindowsHostInfo.AddNote(notes, "InstallTime: unexpected value type (" + installTimeVal.Type + ").");
                }
                else if (installTimeVal.DataLength != 8)
                {
                    WindowsHostInfo.AddNote(notes, "InstallTime: expected 8-byte QWORD FILETIME.");
                }
                else
                {
                    byte[] data;
                    if (!installTimeVal.TryReadBytes(out data) || data == null || data.Length != 8)
                    {
                        WindowsHostInfo.AddNote(notes, "InstallTime: value could not be read.");
                    }
                    else
                    {
                        long ft = RegfBinary.ReadInt64LE(data, 0);
                        string isoUtc;
                        if (WindowsHostInfo.TryFormatFileTimeUtc(ft, out isoUtc))
                            return isoUtc;
                        WindowsHostInfo.AddNote(notes, "InstallTime: timestamp outside 1980-01-01..2100-12-31.");
                    }
                }
            }

            uint unixSecs;
            if (TryReadDword(cvKey, "InstallDate", notes, out unixSecs))
            {
                string isoUtc;
                if (WindowsHostInfo.TryFormatUnixSecondsUtc(unixSecs, out isoUtc))
                    return isoUtc;
                WindowsHostInfo.AddNote(notes, "InstallDate: timestamp outside 1980-01-01..2100-12-31.");
            }
            return null;
        }

        private static string ReadBinaryFileTimeUtc(RegfKey key, string valueName, List<string> notes)
        {
            RegfValue val;
            if (key == null || !key.TryFindValue(valueName, out val))
                return null;

            if (val.Type != RegfValueType.Binary)
            {
                WindowsHostInfo.AddNote(notes, valueName + ": unexpected value type (" + val.Type + ").");
                return null;
            }
            if (val.DataLength != 8)
            {
                WindowsHostInfo.AddNote(notes, valueName + ": expected 8-byte binary FILETIME.");
                return null;
            }

            byte[] data;
            if (!val.TryReadBytes(out data) || data == null || data.Length != 8)
            {
                WindowsHostInfo.AddNote(notes, valueName + ": value could not be read.");
                return null;
            }

            long ft = RegfBinary.ReadInt64LE(data, 0);
            string isoUtc;
            if (WindowsHostInfo.TryFormatFileTimeUtc(ft, out isoUtc))
                return isoUtc;
            WindowsHostInfo.AddNote(notes, valueName + ": timestamp outside 1980-01-01..2100-12-31.");
            return null;
        }

        private static string FormatOpenStatus(RegfOpenStatus status)
        {
            switch (status)
            {
                case RegfOpenStatus.TooLarge: return "too large";
                case RegfOpenStatus.Corrupt: return "corrupt";
                case RegfOpenStatus.WorkLimit: return "work limit";
                case RegfOpenStatus.ReadError: return "read error";
                case RegfOpenStatus.UnexpectedError: return "unexpected error";
                default: return "unreadable";
            }
        }
    }
}
