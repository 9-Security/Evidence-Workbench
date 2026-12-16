using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Analysis
{
    /// <summary>
    /// Severity by location for the Windows rules. A location alone is High only where installed software does
    /// not run from; per-user installations and Windows Defender use the other writable folders every day.
    /// </summary>
    public static partial class GuidedHuntPack
    {
        private static readonly string[] DropFolders =
        {
            "\\temp\\", "\\tmp\\", "\\downloads\\", "\\$recycle.bin\\", "\\users\\public\\", "\\perflogs\\"
        };

        private static readonly string[] ModuleExtensions = { ".dll", ".ocx", ".cpl", ".drv", ".sys", ".ax" };

        private static readonly HashSet<string> SystemModuleNames = new HashSet<string>(
            ("userenv version cryptsp cryptbase winmm wtsapi32 uxtheme dwmapi propsys profapi secur32 sspicli iphlpapi dnsapi netapi32 wininet winhttp urlmon msimg32 textshaping edputil ntmarta linkinfo ntshrui wbemcomn cscapi srvcli netutils wkscli samcli dpapi cldapi fltlib bcrypt ncrypt apphelp rstrtmgr mswsock rasapi32 rtutils hid devobj slc sppc").Split(' ').Select(n => n + ".dll"), StringComparer.OrdinalIgnoreCase);

        // Resolve dot segments before classifying the first folder on a volume.
        internal static string NormalizeWindowsPath(string path)
        {
            string text = (path ?? "").Trim().Trim('"').Replace('/', '\\');
            Match root = Regex.Match(text, @"^(?:[a-z]:\\|\\volume\{[^}]*\}\\|\\device\\harddiskvolume[0-9]+\\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            string prefix = root.Success ? root.Value : text.StartsWith("\\", StringComparison.Ordinal) ? "\\" : "";
            var parts = new List<string>();
            foreach (string part in text.Substring(prefix.Length).Split('\\'))
            {
                if (part == "." || part.Length == 0) continue;
                if (part == "..") { if (parts.Count > 0) parts.RemoveAt(parts.Count - 1); }
                else parts.Add(part);
            }
            return prefix + string.Join("\\", parts.ToArray());
        }

        private static string FirstVolumeFolder(string path)
        {
            Match match = Regex.Match(NormalizeWindowsPath(path), @"^(?:[a-z]:|\\volume\{[^}]*\}|\\device\\harddiskvolume[0-9]+)\\([^\\]+)\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            return match.Success ? match.Groups[1].Value : "";
        }

        // Module rule only: also accepts volume shadow copy device roots.
        internal static string FirstModuleVolumeFolder(string path)
        {
            Match match = Regex.Match(NormalizeWindowsPath(path), @"^(?:[a-z]:|\\volume\{[^}]*\}|\\device\\harddiskvolume(?:shadowcopy)?[0-9]+)\\([^\\]+)\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            return match.Success ? match.Groups[1].Value : "";
        }

        internal static bool IsProtectedRootPath(string path)
        {
            string folder = FirstVolumeFolder(path);
            return folder.Equals("Windows", StringComparison.OrdinalIgnoreCase) || folder.StartsWith("Program Files", StringComparison.OrdinalIgnoreCase);
        }

        internal static bool IsSystemModuleNameOutsideSystem(string path)
        {
            string text = NormalizeWindowsPath(path);
            return (!IsProtectedRootPath(text) || (FirstVolumeFolder(text).Equals("Windows", StringComparison.OrdinalIgnoreCase) && IsDropLocation(text))) && (IsUserWritableOrTempPath(text) || IsDropLocation(text)) &&
                !IsWindowsDefenderPath(text) && SystemModuleNames.Contains(text.Substring(text.LastIndexOf('\\') + 1));
        }

        internal static string BoundedWindowsEvidence(string text)
        {
            if (string.IsNullOrEmpty(text))
                return "";

            // Flatten CR/LF/TAB to spaces first so ordinary single-line spacing stays identical.
            string normalized = IR_Collect.Utils.EventLogDataHelper.SanitizeSingleLine(text);
            if (normalized.Length == 0)
                return "";

            string sanitized = UntrustedText.SanitizeUtf8String(normalized);
            var sb = new StringBuilder(sanitized.Length);
            for (int i = 0; i < sanitized.Length; i++)
            {
                char ch = sanitized[i];
                if (ch == '|')
                {
                    sb.Append('/');
                    continue;
                }
                if (char.IsHighSurrogate(ch))
                {
                    if (i + 1 < sanitized.Length && char.IsLowSurrogate(sanitized[i + 1]))
                    {
                        sb.Append(ch);
                        sb.Append(sanitized[i + 1]);
                        i++;
                    }
                    else
                    {
                        sb.Append('\uFFFD');
                    }
                    continue;
                }
                if (char.IsLowSurrogate(ch))
                {
                    sb.Append('\uFFFD');
                    continue;
                }
                if (IsUnsafeWindowsEvidenceChar(ch))
                {
                    sb.Append('\uFFFD');
                    continue;
                }
                sb.Append(ch);
            }

            string clean = sb.ToString().Trim();
            if (clean.Length <= 400)
                return clean;

            int cut = 397;
            if (cut > 0 && char.IsHighSurrogate(clean[cut - 1]))
                cut--;
            return clean.Substring(0, cut) + "...";
        }

        private static bool IsUnsafeWindowsEvidenceChar(char ch)
        {
            if (ch <= '\u001F' || (ch >= '\u007F' && ch <= '\u009F'))
                return true;
            if (ch == '\u061C' || ch == '\u200E' || ch == '\u200F' || ch == '\u2028' || ch == '\u2029')
                return true;
            if ((ch >= '\u202A' && ch <= '\u202E') || (ch >= '\u2066' && ch <= '\u2069'))
                return true;
            UnicodeCategory category = char.GetUnicodeCategory(ch);
            return category == UnicodeCategory.Control ||
                category == UnicodeCategory.Format ||
                category == UnicodeCategory.LineSeparator ||
                category == UnicodeCategory.ParagraphSeparator;
        }

        private static string PrefetchModules(Fact fact)
        {
            List<string> modules = GetEntityValues(fact, "ReferencedFile").Where(IsModulePath).ToList();
            var folders = new HashSet<string>(modules.Where(IsSystemModuleNameOutsideSystem)
                .Select(p => p.Substring(0, p.LastIndexOf('\\') + 1)), StringComparer.OrdinalIgnoreCase);
            modules = modules.OrderBy(p => IsSystemModuleNameOutsideSystem(p) ? 0 :
                folders.Contains(p.Substring(0, p.LastIndexOf('\\') + 1)) ? 1 : IsDropLocation(p) ? 2 : 3).ToList();
            return string.Join("; ", modules.Take(5).Select(BoundedWindowsEvidence).ToArray()) +
                (modules.Count > 5 ? " (+" + (modules.Count - 5) + " more)" : "");
        }

        internal static string NormalizeModulePath(string path)
        {
            string text = (path ?? "").Trim().Trim('"').Replace('/', '\\');
            if (text.StartsWith(@"\\?\", StringComparison.Ordinal) || text.StartsWith(@"\??\", StringComparison.Ordinal)) text = text.Substring(4);
            if (text.StartsWith(@"\\.\", StringComparison.Ordinal)) text = text.Substring(4);
            if (text.StartsWith(@"GLOBALROOT\", StringComparison.OrdinalIgnoreCase)) text = text.Substring(11);
            if (text.StartsWith(@"GLOBAL??\", StringComparison.OrdinalIgnoreCase)) text = text.Substring(9);
            if (text.StartsWith(@"Device\", StringComparison.OrdinalIgnoreCase)) text = @"\" + text;
            if (Regex.IsMatch(text, @"^HarddiskVolume(?:ShadowCopy)?[0-9]+\\", RegexOptions.IgnoreCase)) text = @"\Device\" + text;
            if (text.StartsWith(@"Volume{", StringComparison.OrdinalIgnoreCase)) text = @"\" + text;
            if (text.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase)) text = @"\\" + text.Substring(4);
            Match root = Regex.Match(text, @"^(?:\\\\[^\\]+\\[^\\]+\\?|[a-z]:\\|\\volume\{[^}]*\}\\|\\device\\harddiskvolume(?:shadowcopy)?[0-9]+\\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            string prefix = root.Success ? root.Value : text.StartsWith("\\", StringComparison.Ordinal) ? "\\" : "";
            var parts = new List<string>();
            foreach (string part in text.Substring(prefix.Length).Split('\\'))
            {
                if (part == "." || part.Length == 0) continue;
                if (part == "..") { if (parts.Count > 0) parts.RemoveAt(parts.Count - 1); }
                else parts.Add(part);
            }
            return prefix + string.Join("\\", parts.ToArray());
        }

        internal static readonly string[] WritableWindowsModuleFolders = {
            @"System32\com\dmp", @"System32\FxsTmp", @"System32\spool\PRINTERS", @"System32\spool\SERVERS",
            @"System32\Tasks_Migrated", @"Registration\CRMLog", @"SysWOW64\Tasks", @"SysWOW64\com\dmp",
            @"SysWOW64\FxsTmp", @"SysWOW64\spool\drivers\color",
            @"System32\spool\drivers\color", @"System32\Tasks", @"Tasks", @"Tracing", @"Temp",
            @"System32\Microsoft\Crypto\RSA\MachineKeys"
        };
        internal static bool IsWritableWindowsModulePath(string path, string windows = null)
        {
            string text = NormalizeModulePath(path);
            if (windows == null)
            {
                Match root = Regex.Match(text, @"^((?:[a-z]:|\\Device\\HarddiskVolume(?:ShadowCopy)?[0-9]+|\\Volume\{[^}]+\})\\Windows)\\", RegexOptions.IgnoreCase);
                if (!root.Success) return false;
                windows = root.Groups[1].Value;
            }
            string prefix = NormalizeModulePath(windows).TrimEnd('\\') + "\\";
            return WritableWindowsModuleFolders.Any(f => (text.StartsWith(prefix + f + "\\", StringComparison.OrdinalIgnoreCase) || text.StartsWith(prefix + f + ":", StringComparison.OrdinalIgnoreCase)));
        }

        internal static string EffectiveModuleName(string path)
        {
            string name = path.Substring(path.LastIndexOf('\\') + 1);
            if (name.EndsWith(":$DATA", StringComparison.OrdinalIgnoreCase)) name = name.Substring(0, name.Length - 6);
            name = name.TrimEnd(':');
            return name.Substring(name.LastIndexOf(':') + 1);
        }
        internal static bool HasModuleStream(string path)
        {
            string text = NormalizeModulePath(path);
            return text.IndexOf(':', text.Length > 1 && text[1] == ':' ? 2 : 0) >= 0;
        }
        internal static bool IsModuleWritableLocation(string path)
        {
            string text = NormalizeModulePath(path);
            return HasModuleStream(text) || IsWritableWindowsModulePath(text) || IsDropLocation(text) || IsUserWritableOrTempPath(text);
        }

        internal static bool IsDropLocation(string path)
        {
            string text = (path ?? "").Trim().Trim('"').ToLowerInvariant();
            if (text.Length == 0) return false;
            if (DropFolders.Any(f => text.IndexOf(f, StringComparison.Ordinal) >= 0)) return true;
            // A program directly in a data folder instead of a folder of its own.
            return IsDirectChild(text, "\\programdata\\") || IsDirectChild(text, "\\appdata\\roaming\\") || IsDirectChild(text, "\\appdata\\local\\");
        }

        private static bool IsDirectChild(string path, string folder)
        {
            int start = path.IndexOf(folder, StringComparison.Ordinal);
            return start >= 0 && path.IndexOf('\\', start + folder.Length) < 0;
        }

        // Only the real folder at the top of a drive, which ordinary users cannot write to.
        private static readonly Regex WindowsDefenderPath = new Regex(
            @"^""?([a-z]:|\\volume\{[^\\}]*\})\\programdata\\microsoft\\windows defender\\(?!(.*[\\/])?\.\.[\\/])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private static bool IsWindowsDefenderPath(string path)
        {
            return WindowsDefenderPath.IsMatch((path ?? "").Trim());
        }

        internal static bool IsModulePath(string path)
        {
            string text = (path ?? "").Trim();
            return ModuleExtensions.Any(e => text.EndsWith(e, StringComparison.OrdinalIgnoreCase)) && !IsWindowsDefenderPath(text);
        }

        // Amcache and ShimCache also list programs that were only present.
        private static bool IsExecutionAction(Fact fact)
        {
            return !string.Equals(fact.Source, "ShimCache", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(fact.Action, "FirstObserved", StringComparison.OrdinalIgnoreCase);
        }

        private static string GetExecutionSeverity(IEnumerable<Fact> matches)
        {
            List<Fact> executed = matches.Where(IsExecutionAction).ToList();
            if (executed.Any(f => GetEntityValues(f, "Path").Any(p => IsSuspiciousExecutablePath(p) && IsDropLocation(p)))) return "High";
            return executed.Count > 0 ? "Medium" : "Low";
        }

        // "cmd.exe /c echo x > \\.\pipe\x" is how common attack tools take over SYSTEM.
        private static bool IsPipeCommand(string value)
        {
            string text = (value ?? "").ToLowerInvariant();
            return text.IndexOf("\\\\.\\pipe\\", StringComparison.Ordinal) >= 0 &&
                (text.IndexOf("cmd", StringComparison.Ordinal) >= 0 || text.IndexOf("%comspec%", StringComparison.Ordinal) >= 0 || text.IndexOf("echo", StringComparison.Ordinal) >= 0);
        }

        private static bool IsSuspiciousServicePath(string value)
        {
            return (IsTaskOrServiceSuspiciousPath(value) && !IsWindowsDefenderPath(value)) || IsPipeCommand(value);
        }

        // The fact holds the full command and, from it, the program without quotes. Only the command shows
        // whether the path is quoted.
        private static bool HasUnquotedServicePath(Fact fact)
        {
            List<string> paths = GetEntityValues(fact, "Path").ToList();
            return !paths.Any(p => p.TrimStart().StartsWith("\"", StringComparison.Ordinal)) && paths.Any(IsPotentialUnquotedServicePath);
        }
    }
}
