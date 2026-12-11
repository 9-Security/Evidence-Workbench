using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using IR_Collect.Utils;

namespace IR_Collect.Analysis
{
    public static partial class UacPersistenceDeriver
    {
        private static List<AuthorizedKeyToken> TokenizeAuthorizedKeyLine(string line)
        {
            var tokens = new List<AuthorizedKeyToken>();
            string text = line ?? "";
            int index = 0;
            while (index < text.Length)
            {
                while (index < text.Length && char.IsWhiteSpace(text[index])) index++;
                if (index >= text.Length) break;
                int start = index;
                char quote = '\0';
                bool escaped = false;
                var value = new StringBuilder();
                while (index < text.Length)
                {
                    char c = text[index];
                    if (escaped)
                    {
                        value.Append(c);
                        escaped = false;
                        index++;
                        continue;
                    }
                    if (c == '\\')
                    {
                        escaped = true;
                        value.Append(c);
                        index++;
                        continue;
                    }
                    if (quote != '\0')
                    {
                        value.Append(c);
                        if (c == quote) quote = '\0';
                        index++;
                        continue;
                    }
                    if (c == '"' || c == '\'')
                    {
                        quote = c;
                        value.Append(c);
                        index++;
                        continue;
                    }
                    if (char.IsWhiteSpace(c)) break;
                    value.Append(c);
                    index++;
                }
                tokens.Add(new AuthorizedKeyToken
                {
                    Value = value.ToString(),
                    StartIndex = start,
                    EndIndex = index
                });
            }
            return tokens;
        }

        private static bool LooksLikeSshKeyType(string value)
        {
            string keyType = (value ?? "").ToLowerInvariant();
            return keyType == "ssh-rsa" ||
                keyType == "ssh-dss" ||
                keyType == "ssh-ed25519" ||
                keyType.StartsWith("ecdsa-sha2-", StringComparison.Ordinal) ||
                keyType.StartsWith("sk-ssh-", StringComparison.Ordinal) ||
                keyType.StartsWith("sk-ecdsa-", StringComparison.Ordinal) ||
                keyType.StartsWith("rsa-sha2-", StringComparison.Ordinal) ||
                keyType.EndsWith("-cert-v01@openssh.com", StringComparison.Ordinal);
        }

        private static void SplitSystemdCommand(string value, out string executable, out string arguments)
        {
            string command = (value ?? "").TrimStart();
            while (command.Length > 0 && "-@:+!".IndexOf(command[0]) >= 0)
                command = command.Substring(1).TrimStart();
            SplitCommand(command, out executable, out arguments);
        }

        private static void SplitCommand(string value, out string executable, out string arguments)
        {
            executable = "";
            arguments = "";
            string text = (value ?? "").Trim();
            if (text.Length == 0) return;
            int index = 0;
            char quote = '\0';
            if (text[0] == '"' || text[0] == '\'')
            {
                quote = text[0];
                index = 1;
                int end = text.IndexOf(quote, index);
                if (end < 0)
                {
                    executable = text.Substring(index);
                    return;
                }
                executable = text.Substring(index, end - index);
                arguments = text.Substring(end + 1).Trim();
                return;
            }
            while (index < text.Length && !char.IsWhiteSpace(text[index])) index++;
            executable = text.Substring(0, index);
            arguments = index < text.Length ? text.Substring(index).Trim() : "";
        }

        private static List<string> TakeFields(string line, int fixedFieldCount)
        {
            var result = new List<string>();
            string text = line ?? "";
            int index = 0;
            for (int i = 0; i < fixedFieldCount; i++)
            {
                while (index < text.Length && char.IsWhiteSpace(text[index])) index++;
                if (index >= text.Length) return result;
                int start = index;
                while (index < text.Length && !char.IsWhiteSpace(text[index])) index++;
                result.Add(text.Substring(start, index - start));
            }
            while (index < text.Length && char.IsWhiteSpace(text[index])) index++;
            if (index < text.Length) result.Add(text.Substring(index));
            return result;
        }

        private static bool LooksLikeEnvironmentAssignment(string line)
        {
            int equals = (line ?? "").IndexOf('=');
            if (equals <= 0) return false;
            string key = line.Substring(0, equals).Trim();
            return Regex.IsMatch(key, @"^[A-Za-z_][A-Za-z0-9_]*$");
        }

        private static string ComputeSshFingerprint(string keyMaterial)
        {
            try
            {
                byte[] key = Convert.FromBase64String(keyMaterial ?? "");
                using (SHA256 sha = SHA256.Create())
                    return "SHA256:" + Convert.ToBase64String(sha.ComputeHash(key)).TrimEnd('=');
            }
            catch { return ""; }
        }

        // Paths are relative to the supplied collection root, just as process-link intake is.
        // Never search for a second [root] or an etc directory inside collected host content.
        private static string PersistenceHostPath(string path)
        {
            string value = (path ?? "").Replace('\\', '/');
            if (!value.StartsWith("[root]/", StringComparison.Ordinal)) return "";
            string host = value.Substring(7);
            if (host.Split('/').Any(p => p == "." || p == ".." || p.Length == 0)) return "";
            return "/" + host;
        }

        private static bool ImmediateChild(string value, string directory)
        {
            return value.StartsWith(directory, StringComparison.Ordinal) && value.Length > directory.Length &&
                value.IndexOf('/', directory.Length) < 0;
        }

        private static bool IsSystemdPath(string path)
        {
            string value = PersistenceHostPath(path);
            var roots = new List<string>();
            foreach (string prefix in new[] { "/etc/", "/run/", "/usr/lib/", "/lib/", "/usr/local/lib/" })
                foreach (string kind in new[] { "system", "user" }) roots.Add(prefix + "systemd/" + kind + "/");
            roots.Add("/root/.config/systemd/user/");
            roots.Add("/root/.local/share/systemd/user/");
            if (value.StartsWith("/home/", StringComparison.Ordinal))
            {
                int end = value.IndexOf('/', 6);
                if (end > 6)
                {
                    roots.Add(value.Substring(0, end) + "/.config/systemd/user/");
                    roots.Add(value.Substring(0, end) + "/.local/share/systemd/user/");
                }
            }
            string relative = null;
            foreach (string root in roots)
                if (value.StartsWith(root, StringComparison.Ordinal)) relative = value.Substring(root.Length);
            if (relative == null) return false;
            string[] parts = relative.Split('/');
            if (parts.Length == 1) return relative.EndsWith(".service", StringComparison.Ordinal) || relative.EndsWith(".timer", StringComparison.Ordinal);
            if (parts.Length == 2 && (parts[0].EndsWith(".wants", StringComparison.Ordinal) ||
                parts[0].EndsWith(".requires", StringComparison.Ordinal)))
                return parts[1].EndsWith(".service", StringComparison.Ordinal) || parts[1].EndsWith(".timer", StringComparison.Ordinal);
            return parts.Length == 2 && (parts[0].EndsWith(".service.d", StringComparison.Ordinal) ||
                parts[0].EndsWith(".timer.d", StringComparison.Ordinal)) && parts[1].EndsWith(".conf", StringComparison.Ordinal);
        }

        private static bool IsLaunchdPath(string path)
        {
            // macOS volumes are case-insensitive by default, and the evidence index lowercases paths.
            string value = PersistenceHostPath(path).ToLowerInvariant();
            if (ImmediateChild(value, "/var/root/library/launchagents/") && value.EndsWith(".plist", StringComparison.Ordinal)) return true;
            if (!value.EndsWith(".plist", StringComparison.Ordinal)) return false;
            foreach (string directory in new[] { "/library/launchagents/", "/library/launchdaemons/",
                "/system/library/launchagents/", "/system/library/launchdaemons/" })
                if (ImmediateChild(value, directory)) return true;
            if (!value.StartsWith("/users/", StringComparison.Ordinal)) return false;
            int end = value.IndexOf('/', 7);
            return end > 7 && ImmediateChild(value, value.Substring(0, end) + "/library/launchagents/");
        }

        private static HashSet<string> ReadPasswdHomes(string root, List<string> warnings)
        {
            var homes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string file = Path.Combine(root, "[root]", "etc", "passwd");
            if (!IsInspectable(file)) return homes;
            try
            {
                using (var reader = new StreamReader(file, Encoding.UTF8, true))
                    for (int i = 0; i < 4096; i++)
                    {
                        string line = reader.ReadLine();
                        if (line == null) break;
                        string[] fields = line.Split(':');
                        if (fields.Length != 7) continue;
                        string home = fields[5];
                        if (home.Length == 0 || home[0] != '/' || home.IndexOf('\\') >= 0 ||
                            home.Split('/').Any(p => p == ".." || p == ".")) continue;
                        home = home.TrimEnd('/');
                        if (home.Length > 0 && home.Substring(1).Split('/').Any(p => p.Length == 0)) continue;
                        // A home of "/" stays valid (sshd StrictModes accepts a root-owned 755 directory).
                        // World-writable scratch areas are skipped: StrictModes rejects them and any local
                        // user can write files there.
                        if (IsSharedScratchHome(home)) continue;
                        homes.Add(home);
                    }
            }
            catch (Exception ex) { Warn(warnings, "passwd homes could not be read: " + ex.Message); }
            return homes;
        }

        private static bool IsSharedScratchHome(string home)
        {
            foreach (string scratch in new[] { "/tmp", "/var/tmp", "/dev/shm", "/run/shm", "/private/tmp", "/private/var/tmp" })
                if (string.Equals(home, scratch, StringComparison.OrdinalIgnoreCase) ||
                    home.StartsWith(scratch + "/", StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static bool IsPasswdAuthorizedKeysPath(string path, HashSet<string> homes)
        {
            string host = PersistenceHostPath(path);
            foreach (string suffix in new[] { "/.ssh/authorized_keys", "/.ssh/authorized_keys2" })
                if (host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) &&
                    homes.Contains(host.Substring(0, host.Length - suffix.Length))) return true;
            return false;
        }

        private static bool IsAuthorizedKeysPath(string path)
        {
            // The evidence index lowercases paths; macOS home directories are case-insensitive.
            string value = PersistenceHostPath(path).ToLowerInvariant();
            string directory = "";
            if (value.StartsWith("/root/", StringComparison.Ordinal)) directory = "/root/";
            else if (value.StartsWith("/var/root/", StringComparison.Ordinal)) directory = "/var/root/";
            else
                foreach (string prefix in new[] { "/home/", "/users/" })
                    if (value.StartsWith(prefix, StringComparison.Ordinal))
                    {
                        int end = value.IndexOf('/', prefix.Length);
                        if (end > prefix.Length) directory = value.Substring(0, end + 1);
                    }
            return directory.Length > 0 && (value == directory + ".ssh/authorized_keys" || value == directory + ".ssh/authorized_keys2");
        }

        private static bool IsCronPath(string path)
        {
            string value = PersistenceHostPath(path);
            return value == "/etc/crontab" || value == "/etc/anacrontab" || IsPeriodicCronScript(path) ||
                ImmediateChild(value, "/etc/cron.d/") || ImmediateChild(value, "/var/spool/cron/") ||
                ImmediateChild(value, "/var/spool/cron/crontabs/") || ImmediateChild(value, "/var/at/tabs/");
        }

        private static bool IsRcLocalPath(string path)
        {
            return PersistenceHostPath(path) == "/etc/rc.local";
        }

        private static bool IsLdPreloadPath(string path)
        {
            return PersistenceHostPath(path) == "/etc/ld.so.preload";
        }

        private static bool IsPeriodicCronScript(string path)
        {
            string value = PersistenceHostPath(path);
            return ImmediateChild(value, "/etc/cron.hourly/") || ImmediateChild(value, "/etc/cron.daily/") ||
                ImmediateChild(value, "/etc/cron.weekly/") || ImmediateChild(value, "/etc/cron.monthly/");
        }

        private static string InferPeriodicCronTrigger(string path)
        {
            string value = SourcePathLower(path);
            if (value.IndexOf("/cron.hourly/", StringComparison.Ordinal) >= 0) return "hourly";
            if (value.IndexOf("/cron.daily/", StringComparison.Ordinal) >= 0) return "daily";
            if (value.IndexOf("/cron.weekly/", StringComparison.Ordinal) >= 0) return "weekly";
            if (value.IndexOf("/cron.monthly/", StringComparison.Ordinal) >= 0) return "monthly";
            return "periodic";
        }

        private static bool IsSystemCron(string path)
        {
            string value = SourcePathLower(path);
            return value.EndsWith("/etc/crontab", StringComparison.Ordinal) ||
                value.IndexOf("/etc/cron.d/", StringComparison.Ordinal) >= 0;
        }

        private static string InferCronUser(string path)
        {
            string name = Path.GetFileName((path ?? "").Replace('/', Path.DirectorySeparatorChar)) ?? "";
            if (string.Equals(name, "root", StringComparison.OrdinalIgnoreCase)) return "root";
            return name;
        }

        private static string InferUser(string path)
        {
            string value = "/" + SourcePathLower(path).Trim('/') + "/";
            string user = SegmentAfter(value, "/home/");
            if (user.Length == 0) user = SegmentAfter(value, "/users/");
            if (user.Length == 0 && (value.IndexOf("/[root]/root/", StringComparison.Ordinal) >= 0 ||
                                    value.IndexOf("/root/root/", StringComparison.Ordinal) >= 0 ||
                                    value.IndexOf("/var/root/", StringComparison.Ordinal) >= 0))
                user = "root";
            return user;
        }

        private static string SegmentAfter(string path, string marker)
        {
            int index = path.IndexOf(marker, StringComparison.Ordinal);
            if (index < 0) return "";
            int start = index + marker.Length;
            int end = path.IndexOf('/', start);
            return end > start ? path.Substring(start, end - start) : "";
        }

        private static bool IsUserScopedSystemd(string path)
        {
            string value = SourcePathLower(path);
            return value.IndexOf("/systemd/user/", StringComparison.Ordinal) >= 0 ||
                value.IndexOf("/.config/systemd/", StringComparison.Ordinal) >= 0;
        }

        private static string InferSystemdUnitName(string path)
        {
            string value = (path ?? "").Replace('\\', '/');
            int dropIn = value.IndexOf(".service.d/", StringComparison.OrdinalIgnoreCase);
            if (dropIn < 0) dropIn = value.IndexOf(".timer.d/", StringComparison.OrdinalIgnoreCase);
            if (dropIn >= 0)
            {
                int start = value.LastIndexOf('/', dropIn);
                return value.Substring(start + 1, dropIn - start - 1) +
                    (value.IndexOf(".timer.d/", StringComparison.OrdinalIgnoreCase) >= 0 ? ".timer" : ".service");
            }
            return Path.GetFileName(value.Replace('/', Path.DirectorySeparatorChar)) ?? "";
        }

        private static string ExtractAnacronName(string trigger)
        {
            const string marker = "job=";
            int index = (trigger ?? "").IndexOf(marker, StringComparison.Ordinal);
            return index < 0 ? "anacrontab" : trigger.Substring(index + marker.Length);
        }

        private static string ToUnixCollectedPath(string source)
        {
            string value = (source ?? "").Replace('\\', '/');
            int index = value.IndexOf("[root]/", StringComparison.OrdinalIgnoreCase);
            if (index >= 0) return "/" + value.Substring(index + 7);
            return value;
        }

        private static bool IsInspectable(string path)
        {
            try
            {
                long size = new FileInfo(path).Length;
                return size > 0 && size <= MaxInspectableFileBytes;
            }
            catch { return false; }
        }

        private static IEnumerable<string> SafeEnumerate(string root)
        {
            try { return Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories); }
            catch { return new string[0]; }
        }

        private static string[] ReadLines(string file)
        {
            try { return File.ReadAllLines(file, Encoding.UTF8); }
            catch
            {
                try { return File.ReadAllLines(file, Encoding.Default); }
                catch { return new string[0]; }
            }
        }

        private static string RelativePath(string root, string file)
        {
            try
            {
                string rootFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, '/', '\\') + Path.DirectorySeparatorChar;
                string full = Path.GetFullPath(file);
                return (full.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase)
                    ? full.Substring(rootFull.Length)
                    : Path.GetFileName(full)).Replace('\\', '/');
            }
            catch { return Path.GetFileName(file) ?? ""; }
        }

        private static string SourcePathLower(string path)
        {
            return "/" + (path ?? "").Replace('\\', '/').Trim('/').ToLowerInvariant();
        }

        private static string FormatModifiedTime(string file)
        {
            try { return File.GetLastWriteTimeUtc(file).ToString("o", CultureInfo.InvariantCulture); }
            catch { return ""; }
        }

        private static string Detail(string name, string value)
        {
            return string.IsNullOrWhiteSpace(value) ? "" : name + "=" + UacAuthDetailEscape.EscapeValue(value.Trim());
        }

        private static string JoinDetails(params string[] values)
        {
            return string.Join("; ", (values ?? new string[0]).Where(x => !string.IsNullOrWhiteSpace(x)).ToArray());
        }

        private static string Limit(string value)
        {
            string text = value ?? "";
            return text.Length <= MaxFieldLength ? text : text.Substring(0, MaxFieldLength);
        }

        private static void Warn(List<string> warnings, string message)
        {
            if (warnings != null) warnings.Add("UAC derive: " + message);
        }

        private sealed class SystemdDirective
        {
            public string Section = "";
            public string Key = "";
            public string Value = "";
            public int LineNumber;
        }

        private sealed class LogicalLine
        {
            public string Text = "";
            public int LineNumber;
        }

        private sealed class AuthorizedKeyToken
        {
            public string Value = "";
            public int StartIndex;
            public int EndIndex;
        }

        private sealed class UacPersistenceRow
        {
            public string ModifiedTimeUtc = "";
            public string Platform = "";
            public string Mechanism = "";
            public string Scope = "";
            public string Name = "";
            public string User = "";
            public string Executable = "";
            public string Arguments = "";
            public string CommandLine = "";
            public string Trigger = "";
            public string EnabledState = "";
            public string KeyFingerprintSha256 = "";
            public string SourcePath = "";
            public int LineNumber;
            public string Details = "";
        }
    }
}
