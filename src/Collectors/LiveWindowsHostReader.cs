using System;
using System.Collections.Generic;
using System.Globalization;
using Microsoft.Win32;
using IR_Collect.Analysis;
using IR_Collect.Utils;

namespace IR_Collect.Collectors
{
    /// <summary>
    /// Reads read-only host OS metadata from the local 64-bit HKLM registry during live collection
    /// and formats <c>system_info.txt</c>. Never reads RegisteredOwner, RegisteredOrganization, or user names.
    /// </summary>
    internal static class LiveWindowsHostReader
    {
        private const string CurrentVersionPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        private const string ComputerNamePath = @"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName";
        private const string EnvironmentPath = @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
        private const string TimeZonePath = @"SYSTEM\CurrentControlSet\Control\TimeZoneInformation";

        internal static string BuildSystemInfoText()
        {
            Dictionary<string, string> fields = ReadLiveRegistryFields();
            return WindowsHostInfo.FormatSystemInfoContent(
                Environment.MachineName,
                Environment.OSVersion != null ? Environment.OSVersion.ToString() : "",
                fields);
        }

        internal static Dictionary<string, string> ReadLiveRegistryFields()
        {
            var fields = new Dictionary<string, string>(StringComparer.Ordinal);
            try
            {
                RegistryView view = Environment.Is64BitOperatingSystem
                    ? RegistryView.Registry64
                    : RegistryView.Registry32;
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                {
                    ReadCurrentVersion(hklm, fields);
                    ReadComputerName(hklm, fields);
                    ReadEnvironment(hklm, fields);
                    ReadTimeZone(hklm, fields);
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("LiveWindowsHostReader HKLM open: " + (ex.Message ?? ex.GetType().Name));
            }
            return fields;
        }

        private static void ReadCurrentVersion(RegistryKey hklm, Dictionary<string, string> fields)
        {
            try
            {
                using (RegistryKey key = hklm.OpenSubKey(CurrentVersionPath, false))
                {
                    if (key == null) return;
                    SetIfNonEmpty(fields, "product_name", ReadString(key, "ProductName"));
                    SetIfNonEmpty(fields, "display_version", ReadFirstString(key, "DisplayVersion", "ReleaseId", "CSDVersion"));
                    SetIfNonEmpty(fields, "edition_id", ReadString(key, "EditionID"));
                    SetIfNonEmpty(fields, "installation_type", ReadString(key, "InstallationType"));
                    SetIfNonEmpty(fields, "current_build", ReadFirstValidBuild(key, "CurrentBuildNumber", "CurrentBuild"));

                    int? ubr = ReadNonNegativeDword(key, "UBR");
                    if (ubr.HasValue)
                        fields["ubr"] = ubr.Value.ToString(CultureInfo.InvariantCulture);

                    SetIfNonEmpty(fields, "install_time_utc", ReadInstallTimeUtc(key));
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("LiveWindowsHostReader CurrentVersion: " + (ex.Message ?? ex.GetType().Name));
            }
        }

        private static void ReadComputerName(RegistryKey hklm, Dictionary<string, string> fields)
        {
            try
            {
                using (RegistryKey key = hklm.OpenSubKey(ComputerNamePath, false))
                {
                    if (key == null) return;
                    SetIfNonEmpty(fields, "computer_name", ReadString(key, "ComputerName", WindowsHostInfo.MaxComputerNameChars));
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("LiveWindowsHostReader ComputerName: " + (ex.Message ?? ex.GetType().Name));
            }
        }

        private static void ReadEnvironment(RegistryKey hklm, Dictionary<string, string> fields)
        {
            try
            {
                using (RegistryKey key = hklm.OpenSubKey(EnvironmentPath, false))
                {
                    if (key == null) return;
                    SetIfNonEmpty(fields, "architecture", ReadString(key, "PROCESSOR_ARCHITECTURE"));
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("LiveWindowsHostReader Environment: " + (ex.Message ?? ex.GetType().Name));
            }
        }

        private static void ReadTimeZone(RegistryKey hklm, Dictionary<string, string> fields)
        {
            try
            {
                using (RegistryKey key = hklm.OpenSubKey(TimeZonePath, false))
                {
                    if (key == null) return;
                    SetIfNonEmpty(fields, "time_zone", ReadFirstString(key, "TimeZoneKeyName", "StandardName"));
                    int? bias = ReadSignedDword(key, "ActiveTimeBias");
                    if (bias.HasValue)
                        fields["active_time_bias_minutes"] = bias.Value.ToString(CultureInfo.InvariantCulture);
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("LiveWindowsHostReader TimeZone: " + (ex.Message ?? ex.GetType().Name));
            }
        }

        // Same rule as the tree reader: the first candidate that is a valid build number, so an invalid
        // CurrentBuildNumber does not hide a valid CurrentBuild.
        private static string ReadFirstValidBuild(RegistryKey key, params string[] names)
        {
            for (int i = 0; i < names.Length; i++)
            {
                string normalized;
                if (WindowsHostInfo.TryNormalizeCurrentBuild(ReadString(key, names[i]), names[i], null, out normalized))
                    return normalized;
            }
            return null;
        }

        private static string ReadFirstString(RegistryKey key, params string[] names)
        {
            for (int i = 0; i < names.Length; i++)
            {
                string val = ReadString(key, names[i]);
                if (!string.IsNullOrEmpty(val))
                    return val;
            }
            return null;
        }

        private static string ReadString(RegistryKey key, string name)
        {
            return ReadString(key, name, WindowsHostInfo.MaxTextChars);
        }

        private static string ReadString(RegistryKey key, string name, int maxChars)
        {
            try
            {
                object raw = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (raw == null) return null;
                RegistryValueKind kind = key.GetValueKind(name);
                if (kind != RegistryValueKind.String && kind != RegistryValueKind.ExpandString)
                    return null;
                return WindowsHostInfo.SanitizeRegistryString(raw as string, maxChars);
            }
            catch
            {
                return null;
            }
        }

        private static int? ReadNonNegativeDword(RegistryKey key, string name)
        {
            int? signed = ReadSignedDword(key, name);
            if (!signed.HasValue || signed.Value < 0)
                return null;
            return signed.Value;
        }

        private static int? ReadSignedDword(RegistryKey key, string name)
        {
            try
            {
                object raw = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (raw == null) return null;
                if (key.GetValueKind(name) != RegistryValueKind.DWord)
                    return null;
                if (raw is int) return (int)raw;
                if (raw is uint) return unchecked((int)(uint)raw);
                return null;
            }
            catch
            {
                return null;
            }
        }

        private static string ReadInstallTimeUtc(RegistryKey key)
        {
            try
            {
                object rawTime = key.GetValue("InstallTime", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (rawTime != null && key.GetValueKind("InstallTime") == RegistryValueKind.QWord)
                {
                    long ft;
                    bool ok = false;
                    if (rawTime is long) { ft = (long)rawTime; ok = true; }
                    else if (rawTime is ulong) { ft = unchecked((long)(ulong)rawTime); ok = true; }
                    else ft = 0L;

                    string iso;
                    if (ok && WindowsHostInfo.TryFormatFileTimeUtc(ft, out iso))
                        return iso;
                }
            }
            catch { }

            int? rawDate = ReadSignedDword(key, "InstallDate");
            if (rawDate.HasValue)
            {
                string iso;
                if (WindowsHostInfo.TryFormatUnixSecondsUtc(unchecked((uint)rawDate.Value), out iso))
                    return iso;
            }
            return null;
        }

        private static void SetIfNonEmpty(Dictionary<string, string> fields, string key, string value)
        {
            if (!string.IsNullOrEmpty(value))
                fields[key] = value;
        }
    }
}
