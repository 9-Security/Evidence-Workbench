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
    /// <summary>
    /// Derives facts-only persistence configuration rows from UAC-collected Unix files.
    /// A row records configuration presence; it is not an execution or maliciousness verdict.
    /// </summary>
    public static partial class UacPersistenceDeriver
    {
        private const long MaxInspectableFileBytes = 20L * 1024 * 1024;
        private const int MaxRows = 100000;
        private const int MaxFieldLength = 65536;

        public static void DeriveInto(string folder, List<string> warnings)
        {
            DeriveInto(folder, folder, warnings);
        }

        public static void DeriveInto(string sourceRoot, string outputRoot, List<string> warnings)
        {
            if (string.IsNullOrWhiteSpace(sourceRoot) || !Directory.Exists(sourceRoot)) return;
            if (string.IsNullOrWhiteSpace(outputRoot)) return;
            Directory.CreateDirectory(outputRoot);
            string output = Path.Combine(outputRoot, ArtifactNames.UacPersistenceCsv);
            if (File.Exists(output)) return;

            var homes = ReadPasswdHomes(sourceRoot, warnings);
            var rows = new List<UacPersistenceRow>();
            foreach (string file in SafeEnumerate(sourceRoot)
                .Where(f => IsPeriodicCronScript(RelativePath(sourceRoot, f)) || IsInspectable(f))
                .OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            {
                string relativePath = RelativePath(sourceRoot, file);
                if (!IsSupportedSourceRelativePath(relativePath) && !IsPasswdAuthorizedKeysPath(relativePath, homes)) continue;
                try
                {
                    if (IsPeriodicCronScript(relativePath))
                        ParseCron(file, relativePath, rows, sourceRoot, warnings);
                    else if (!IsInspectable(file))
                        continue;
                    else if (IsSystemdPath(relativePath))
                        ParseSystemd(file, relativePath, rows);
                    else if (IsLaunchdPath(relativePath))
                        ParseLaunchd(file, relativePath, rows);
                    else if (IsAuthorizedKeysPath(relativePath) || IsPasswdAuthorizedKeysPath(relativePath, homes))
                        ParseAuthorizedKeys(file, relativePath, rows);
                    else if (IsLdPreloadPath(relativePath))
                        ParseLdPreload(file, relativePath, rows);
                    else if (IsRcLocalPath(relativePath))
                        ParseStartupScript(file, relativePath, rows);
                    else if (IsCronPath(relativePath))
                        ParseCron(file, relativePath, rows, sourceRoot, warnings);
                }
                catch (Exception ex)
                {
                    Warn(warnings, "persistence source could not be parsed: " + relativePath + ": " + (ex.Message ?? ""));
                }
                if (rows.Count >= MaxRows) break;
            }

            if (rows.Count == 0) return;
            AtomicFile.WriteText(output, new UTF8Encoding(false), delegate(StreamWriter sw)
            {
                sw.WriteLine("ModifiedTimeUtc,Platform,Mechanism,Scope,Name,User,Executable,Arguments,Trigger,EnabledState,KeyFingerprintSha256,SourcePath,LineNumber,Details,CommandLine");
                foreach (UacPersistenceRow row in rows
                    .Take(MaxRows)
                    .OrderBy(x => x.SourcePath, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(x => x.LineNumber)
                    .ThenBy(x => x.Mechanism, StringComparer.OrdinalIgnoreCase))
                {
                    sw.WriteLine(string.Join(",", new string[] {
                        CsvUtils.EscapeField(row.ModifiedTimeUtc),
                        CsvUtils.EscapeField(row.Platform),
                        CsvUtils.EscapeField(row.Mechanism),
                        CsvUtils.EscapeField(row.Scope),
                        CsvUtils.EscapeField(row.Name),
                        CsvUtils.EscapeField(row.User),
                        CsvUtils.EscapeField(Limit(row.Executable)),
                        CsvUtils.EscapeField(Limit(row.Arguments)),
                        CsvUtils.EscapeField(Limit(row.Trigger)),
                        CsvUtils.EscapeField(row.EnabledState),
                        CsvUtils.EscapeField(row.KeyFingerprintSha256),
                        CsvUtils.EscapeField(row.SourcePath),
                        row.LineNumber.ToString(CultureInfo.InvariantCulture),
                        CsvUtils.EscapeField(Limit(row.Details)),
                        CsvUtils.EscapeField(row.CommandLine)
                    }));
                }
            });

            if (rows.Count >= MaxRows)
                Warn(warnings, "persistence rows were capped at " + MaxRows.ToString(CultureInfo.InvariantCulture) + ".");
            Logger.Info("Derived " + ArtifactNames.UacPersistenceCsv + " (" +
                Math.Min(rows.Count, MaxRows).ToString(CultureInfo.InvariantCulture) + " rows).");
        }

        public static bool IsSupportedSourceRelativePath(string relativePath)
        {
            return IsSystemdPath(relativePath) ||
                IsLaunchdPath(relativePath) ||
                IsAuthorizedKeysPath(relativePath) ||
                IsCronPath(relativePath) ||
                IsRcLocalPath(relativePath) ||
                IsLdPreloadPath(relativePath);
        }

        private static void ParseSystemd(string file, string source, List<UacPersistenceRow> rows)
        {
            var directives = new List<SystemdDirective>();
            string section = "";
            List<LogicalLine> lines = ReadLogicalLines(file);
            for (int i = 0; i < lines.Count; i++)
            {
                LogicalLine logicalLine = lines[i];
                string line = (logicalLine.Text ?? "").Trim();
                if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal) ||
                    line.StartsWith(";", StringComparison.Ordinal)) continue;
                if (line.StartsWith("[", StringComparison.Ordinal) && line.EndsWith("]", StringComparison.Ordinal))
                {
                    section = line.Substring(1, line.Length - 2).Trim();
                    continue;
                }
                int equals = line.IndexOf('=');
                if (equals <= 0) continue;
                directives.Add(new SystemdDirective
                {
                    Section = section,
                    Key = line.Substring(0, equals).Trim(),
                    Value = line.Substring(equals + 1).Trim(),
                    LineNumber = logicalLine.LineNumber
                });
            }

            bool isTimer = SourcePathLower(source).IndexOf(".timer", StringComparison.Ordinal) >= 0;
            string name = InferSystemdUnitName(source);
            string scope = IsUserScopedSystemd(source) ? "User" : "System";
            string user = FirstDirective(directives, "Service", "User");
            if (string.IsNullOrEmpty(user) && scope == "User") user = InferUser(source);
            string description = FirstDirective(directives, "Unit", "Description");
            string enabled = "definition-present";
            string modified = FormatModifiedTime(file);

            if (isTimer)
            {
                string trigger = JoinDirectives(directives, "Timer", new string[] {
                    "OnCalendar", "OnActiveSec", "OnBootSec", "OnStartupSec",
                    "OnUnitActiveSec", "OnUnitInactiveSec", "Unit"
                });
                rows.Add(new UacPersistenceRow
                {
                    ModifiedTimeUtc = modified,
                    Platform = "Linux",
                    Mechanism = "systemd-timer",
                    Scope = scope,
                    Name = name,
                    User = user,
                    Trigger = trigger,
                    EnabledState = enabled,
                    SourcePath = source,
                    LineNumber = FirstDirectiveLine(directives, "Timer"),
                    Details = Detail("description", description)
                });
                return;
            }

            List<SystemdDirective> commands = directives
                .Where(x => string.Equals(x.Section, "Service", StringComparison.OrdinalIgnoreCase) &&
                    (string.Equals(x.Key, "ExecStart", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(x.Key, "ExecStartPre", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(x.Key, "ExecStartPost", StringComparison.OrdinalIgnoreCase)))
                .ToList();
            string installTrigger = JoinDirectives(directives, "Install", new string[] { "WantedBy", "RequiredBy", "Alias" });
            string workingDirectory = FirstDirective(directives, "Service", "WorkingDirectory");
            if (commands.Count == 0)
            {
                rows.Add(new UacPersistenceRow
                {
                    ModifiedTimeUtc = modified,
                    Platform = "Linux",
                    Mechanism = "systemd-service",
                    Scope = scope,
                    Name = name,
                    User = user,
                    Trigger = installTrigger,
                    EnabledState = enabled,
                    SourcePath = source,
                    Details = JoinDetails(Detail("description", description), Detail("working_directory", workingDirectory))
                });
                return;
            }

            foreach (SystemdDirective command in commands)
            {
                string executable;
                string arguments;
                SplitSystemdCommand(command.Value, out executable, out arguments);
                rows.Add(new UacPersistenceRow
                {
                    ModifiedTimeUtc = modified,
                    Platform = "Linux",
                    Mechanism = "systemd-service",
                    Scope = scope,
                    Name = name,
                    User = user,
                    Executable = executable,
                    Arguments = arguments,
                    Trigger = installTrigger,
                    EnabledState = enabled,
                    SourcePath = source,
                    LineNumber = command.LineNumber,
                    Details = JoinDetails(
                        Detail("directive", command.Key),
                        Detail("description", description),
                        Detail("working_directory", workingDirectory))
                });
                if (rows.Count >= MaxRows) return;
            }
        }

        private static void ParseLaunchd(string file, string source, List<UacPersistenceRow> rows)
        {
            Dictionary<string, object> values = LoadPlistDictionary(file);
            if (values == null) return;
            string label = PlistString(values, "Label");
            if (string.IsNullOrEmpty(label)) label = Path.GetFileNameWithoutExtension(source) ?? "";
            List<string> programArguments = PlistArray(values, "ProgramArguments");
            string executable = PlistString(values, "Program");
            if (string.IsNullOrEmpty(executable) && programArguments.Count > 0)
                executable = programArguments[0];
            string arguments = programArguments.Count > 1 ? string.Join(" ", programArguments.Skip(1).ToArray()) : "";
            string user = PlistString(values, "UserName");
            if (string.IsNullOrEmpty(user)) user = InferUser(source);
            bool daemon = SourcePathLower(source).IndexOf("/launchdaemons/", StringComparison.Ordinal) >= 0;
            string trigger = BuildLaunchdTrigger(values);
            string disabledText = PlistScalar(values, "Disabled");
            string enabled = string.Equals(disabledText, "true", StringComparison.OrdinalIgnoreCase)
                ? "disabled-in-definition"
                : "definition-present";
            string details = JoinDetails(
                Detail("working_directory", PlistString(values, "WorkingDirectory")),
                Detail("stdout", PlistString(values, "StandardOutPath")),
                Detail("stderr", PlistString(values, "StandardErrorPath")));

            rows.Add(new UacPersistenceRow
            {
                ModifiedTimeUtc = FormatModifiedTime(file),
                Platform = "macOS",
                Mechanism = daemon ? "launchd-daemon" : "launchd-agent",
                Scope = daemon ? "System" : "User",
                Name = label,
                User = user,
                Executable = executable,
                Arguments = arguments,
                Trigger = trigger,
                EnabledState = enabled,
                SourcePath = source,
                Details = details
            });
        }

        private static void ParseAuthorizedKeys(string file, string source, List<UacPersistenceRow> rows)
        {
            string[] lines = ReadLines(file);
            string user = InferUser(source);
            for (int i = 0; i < lines.Length && rows.Count < MaxRows; i++)
            {
                string line = (lines[i] ?? "").Trim();
                if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
                List<AuthorizedKeyToken> tokens = TokenizeAuthorizedKeyLine(line);
                int keyIndex = -1;
                for (int t = 0; t + 1 < tokens.Count; t++)
                {
                    if (LooksLikeSshKeyType(tokens[t].Value))
                    {
                        keyIndex = t;
                        break;
                    }
                }
                if (keyIndex < 0) continue;
                string keyType = tokens[keyIndex].Value;
                string keyMaterial = tokens[keyIndex + 1].Value;
                string comment = tokens[keyIndex + 1].EndIndex < line.Length
                    ? line.Substring(tokens[keyIndex + 1].EndIndex).Trim()
                    : "";
                string options = tokens[keyIndex].StartIndex > 0
                    ? line.Substring(0, tokens[keyIndex].StartIndex).Trim()
                    : "";
                string fingerprint = ComputeSshFingerprint(keyMaterial);
                if (string.IsNullOrEmpty(fingerprint)) continue;
                rows.Add(new UacPersistenceRow
                {
                    ModifiedTimeUtc = FormatModifiedTime(file),
                    Platform = "Unix",
                    Mechanism = "ssh-authorized-key",
                    Scope = "User",
                    Name = keyType,
                    User = user,
                    Trigger = "ssh-public-key-authentication",
                    EnabledState = "configured",
                    KeyFingerprintSha256 = fingerprint,
                    SourcePath = source,
                    LineNumber = i + 1,
                    Details = JoinDetails(
                        Detail("options", UntrustedText.SanitizeUtf8String(options)),
                        Detail("comment", UntrustedText.SanitizeUtf8String(comment)))
                });
            }
        }

        private static void ParseCron(string file, string source, List<UacPersistenceRow> rows, string evidenceRoot, List<string> warnings)
        {
            if (IsPeriodicCronScript(source))
            {
                int bodyLine;
                string bodyDetails;
                string body = ReadPeriodicBody(file, source, evidenceRoot, warnings, out bodyLine, out bodyDetails);
                rows.Add(new UacPersistenceRow
                {
                    ModifiedTimeUtc = FormatModifiedTime(file),
                    Platform = "Unix",
                    Mechanism = "cron-periodic-script",
                    Scope = "System",
                    Name = Path.GetFileName(source) ?? "",
                    Executable = ToUnixCollectedPath(source),
                    Trigger = InferPeriodicCronTrigger(source),
                    CommandLine = body,
                    Details = bodyDetails,
                    EnabledState = "definition-present",
                    SourcePath = source
                });
                return;
            }

            bool anacron = SourcePathLower(source).EndsWith("/etc/anacrontab", StringComparison.Ordinal);
            bool systemCron = IsSystemCron(source);
            string inferredUser = systemCron ? "" : InferCronUser(source);
            string[] lines = ReadLines(file);
            for (int i = 0; i < lines.Length && rows.Count < MaxRows; i++)
            {
                string line = (lines[i] ?? "").Trim();
                if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal) ||
                    LooksLikeEnvironmentAssignment(line)) continue;

                string trigger;
                string user = inferredUser;
                string command;
                if (anacron)
                {
                    List<string> fields = TakeFields(line, 3);
                    if (fields.Count < 4) continue;
                    trigger = "period_days=" + fields[0] + "; delay_minutes=" + fields[1] + "; job=" + fields[2];
                    command = fields[3];
                }
                else if (line.StartsWith("@", StringComparison.Ordinal))
                {
                    List<string> fields = TakeFields(line, systemCron ? 2 : 1);
                    if (fields.Count < (systemCron ? 3 : 2)) continue;
                    trigger = fields[0];
                    if (systemCron) user = fields[1];
                    command = fields[systemCron ? 2 : 1];
                }
                else
                {
                    List<string> fields = TakeFields(line, systemCron ? 6 : 5);
                    if (fields.Count < (systemCron ? 7 : 6)) continue;
                    trigger = string.Join(" ", fields.Take(5).ToArray());
                    if (systemCron) user = fields[5];
                    command = fields[systemCron ? 6 : 5];
                }

                string executable;
                string arguments;
                SplitCommand(command, out executable, out arguments);
                rows.Add(new UacPersistenceRow
                {
                    ModifiedTimeUtc = FormatModifiedTime(file),
                    Platform = "Unix",
                    Mechanism = anacron ? "anacron" : "cron",
                    Scope = systemCron || anacron ? "System" : "User",
                    Name = anacron ? ExtractAnacronName(trigger) : Path.GetFileName(source) ?? "crontab",
                    User = user,
                    Executable = executable,
                    Arguments = arguments,
                    Trigger = trigger,
                    EnabledState = "configured",
                    SourcePath = source,
                    LineNumber = i + 1
                });
            }
        }

        private static void ParseStartupScript(string file, string source, List<UacPersistenceRow> rows)
        {
            string[] lines = ReadLines(file);
            for (int i = 0; i < lines.Length && rows.Count < MaxRows; i++)
            {
                string line = (lines[i] ?? "").Trim();
                if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal) ||
                    string.Equals(line, "exit 0", StringComparison.Ordinal)) continue;
                string executable;
                string arguments;
                SplitCommand(line, out executable, out arguments);
                rows.Add(new UacPersistenceRow
                {
                    ModifiedTimeUtc = FormatModifiedTime(file),
                    Platform = "Linux",
                    Mechanism = "rc-local",
                    Scope = "System",
                    Name = "rc.local",
                    Executable = executable,
                    Arguments = arguments,
                    Trigger = "system-startup",
                    EnabledState = "definition-present",
                    SourcePath = source,
                    LineNumber = i + 1
                });
            }
        }

        private static void ParseLdPreload(string file, string source, List<UacPersistenceRow> rows)
        {
            string[] lines = ReadLines(file);
            for (int i = 0; i < lines.Length && rows.Count < MaxRows; i++)
            {
                string line = (lines[i] ?? "").Trim();
                if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
                foreach (string path in Regex.Split(line, @"\s+").Where(x => !string.IsNullOrWhiteSpace(x)))
                {
                    rows.Add(new UacPersistenceRow
                    {
                        ModifiedTimeUtc = FormatModifiedTime(file),
                        Platform = "Linux",
                        Mechanism = "ld-so-preload",
                        Scope = "System",
                        Name = "ld.so.preload",
                        Executable = path,
                        Trigger = "dynamic-loader",
                        EnabledState = "configured",
                        SourcePath = source,
                        LineNumber = i + 1,
                        Details = "Configured library path; presence does not establish library provenance or execution."
                    });
                    if (rows.Count >= MaxRows) return;
                }
            }
        }

        private static Dictionary<string, object> LoadPlistDictionary(string file)
        {
            if (BinaryPlistReader.HasSignature(file))
            {
                Dictionary<string, object> binaryValues;
                string error;
                return BinaryPlistReader.TryReadDictionary(file, out binaryValues, out error)
                    ? binaryValues
                    : null;
            }

            XmlDocument document = LoadPlistXml(file);
            if (document == null) return null;
            XmlNode dict = document.SelectSingleNode("/plist/dict");
            return dict == null ? null : ReadXmlPlistDictionary(dict);
        }

        private static XmlDocument LoadPlistXml(string file)
        {
            try
            {
                using (FileStream stream = File.OpenRead(file))
                {
                    var settings = new XmlReaderSettings
                    {
                        DtdProcessing = DtdProcessing.Ignore,
                        XmlResolver = null,
                        MaxCharactersInDocument = MaxInspectableFileBytes
                    };
                    using (XmlReader reader = XmlReader.Create(stream, settings))
                    {
                        var document = new XmlDocument();
                        document.XmlResolver = null;
                        document.Load(reader);
                        return document;
                    }
                }
            }
            catch { return null; }
        }

        private static Dictionary<string, object> ReadXmlPlistDictionary(XmlNode dict)
        {
            var values = new Dictionary<string, object>(StringComparer.Ordinal);
            if (dict == null) return values;
            string pendingKey = null;
            foreach (XmlNode child in dict.ChildNodes)
            {
                if (child.NodeType != XmlNodeType.Element) continue;
                if (string.Equals(child.LocalName, "key", StringComparison.Ordinal))
                {
                    pendingKey = child.InnerText ?? "";
                    continue;
                }
                if (!string.IsNullOrEmpty(pendingKey))
                {
                    values[pendingKey] = ReadXmlPlistValue(child);
                    pendingKey = null;
                }
            }
            return values;
        }

        private static object ReadXmlPlistValue(XmlNode node)
        {
            if (node == null) return null;
            if (string.Equals(node.LocalName, "true", StringComparison.Ordinal)) return true;
            if (string.Equals(node.LocalName, "false", StringComparison.Ordinal)) return false;
            if (string.Equals(node.LocalName, "dict", StringComparison.Ordinal))
                return ReadXmlPlistDictionary(node);
            if (string.Equals(node.LocalName, "array", StringComparison.Ordinal))
            {
                var list = new List<object>();
                foreach (XmlNode child in node.ChildNodes)
                {
                    if (child.NodeType == XmlNodeType.Element && list.Count < 100000)
                        list.Add(ReadXmlPlistValue(child));
                }
                return list;
            }
            return node.InnerText ?? "";
        }

        private static string PlistString(Dictionary<string, object> values, string key)
        {
            object value;
            if (values == null || !values.TryGetValue(key, out value) || value == null) return "";
            return FormatPlistValue(value, 0);
        }

        private static string PlistScalar(Dictionary<string, object> values, string key)
        {
            return PlistString(values, key);
        }

        private static List<string> PlistArray(Dictionary<string, object> values, string key)
        {
            var result = new List<string>();
            object value;
            if (values == null || !values.TryGetValue(key, out value) || value == null) return result;
            var list = value as List<object>;
            if (list == null) return result;
            foreach (object item in list)
            {
                if (result.Count >= 100) break;
                result.Add(FormatPlistValue(item, 0));
            }
            return result;
        }

        private static string BuildLaunchdTrigger(Dictionary<string, object> values)
        {
            var triggers = new List<string>();
            AddPlistTrigger(values, triggers, "RunAtLoad");
            AddPlistTrigger(values, triggers, "KeepAlive");
            AddPlistTrigger(values, triggers, "StartInterval");
            AddPlistTrigger(values, triggers, "StartCalendarInterval");
            AddPlistTrigger(values, triggers, "StartOnMount");
            AddPlistTrigger(values, triggers, "WatchPaths");
            AddPlistTrigger(values, triggers, "QueueDirectories");
            return string.Join("; ", triggers.ToArray());
        }

        private static void AddPlistTrigger(Dictionary<string, object> values, List<string> triggers, string key)
        {
            object value;
            if (!values.TryGetValue(key, out value) || value == null) return;
            triggers.Add(key + "=" + Limit(FormatPlistValue(value, 0)));
        }

        private static string FormatPlistValue(object value, int depth)
        {
            if (value == null) return "";
            if (depth > 8) return "(nested)";
            if (value is bool) return (bool)value ? "true" : "false";
            if (value is DateTime)
                return ((DateTime)value).ToUniversalTime().ToString("o", CultureInfo.InvariantCulture);
            byte[] data = value as byte[];
            if (data != null) return "(data:" + data.Length.ToString(CultureInfo.InvariantCulture) + " bytes)";
            var list = value as List<object>;
            if (list != null)
                return string.Join("|", list.Take(20).Select(x => FormatPlistValue(x, depth + 1)).ToArray());
            var dictionary = value as Dictionary<string, object>;
            if (dictionary != null)
                return string.Join(",", dictionary.Take(20)
                    .Select(x => x.Key + ":" + FormatPlistValue(x.Value, depth + 1))
                    .ToArray());
            return Convert.ToString(value, CultureInfo.InvariantCulture) ?? "";
        }

        private static string FirstDirective(List<SystemdDirective> directives, string section, string key)
        {
            SystemdDirective item = directives.FirstOrDefault(x =>
                string.Equals(x.Section, section, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(x.Key, key, StringComparison.OrdinalIgnoreCase));
            return item == null ? "" : item.Value;
        }

        private static int FirstDirectiveLine(List<SystemdDirective> directives, string section)
        {
            SystemdDirective item = directives.FirstOrDefault(x =>
                string.Equals(x.Section, section, StringComparison.OrdinalIgnoreCase));
            return item == null ? 0 : item.LineNumber;
        }

        private static string JoinDirectives(List<SystemdDirective> directives, string section, string[] keys)
        {
            var wanted = new HashSet<string>(keys ?? new string[0], StringComparer.OrdinalIgnoreCase);
            return string.Join("; ", directives
                .Where(x => string.Equals(x.Section, section, StringComparison.OrdinalIgnoreCase) && wanted.Contains(x.Key))
                .Select(x => x.Key + "=" + x.Value)
                .ToArray());
        }

        private static List<LogicalLine> ReadLogicalLines(string file)
        {
            string[] physical = ReadLines(file);
            var logical = new List<LogicalLine>();
            var current = new StringBuilder();
            int startLine = 0;
            for (int i = 0; i < physical.Length; i++)
            {
                string raw = physical[i];
                string line = raw ?? "";
                bool continued = line.TrimEnd().EndsWith("\\", StringComparison.Ordinal);
                string segment = continued ? line.TrimEnd().Substring(0, line.TrimEnd().Length - 1) : line;
                if (current.Length == 0) startLine = i + 1;
                if (current.Length > 0) current.Append(" ");
                current.Append(segment);
                if (!continued)
                {
                    logical.Add(new LogicalLine { Text = current.ToString(), LineNumber = startLine });
                    current.Length = 0;
                }
            }
            if (current.Length > 0)
                logical.Add(new LogicalLine { Text = current.ToString(), LineNumber = startLine });
            return logical;
        }

    }
}
