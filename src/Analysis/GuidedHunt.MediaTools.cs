using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        private static string HuntText(string value, int limit)
        {
            string clean = BoundedWindowsEvidence(value).Replace('"', '\'');
            return ClipHuntText(clean, limit);
        }

        private static string ClipHuntText(string clean, int limit)
        {
            if (clean.Length <= limit) return clean;
            return clean.Substring(0, char.IsHighSurrogate(clean[limit - 1]) ? limit - 1 : limit);
        }

        private static DateTime HuntUtc(DateTime time)
        {
            if (!FactTimeMetadata.HasUsableTime(time) || time.Kind == DateTimeKind.Unspecified)
                return DateTime.MinValue;
            return time.ToUniversalTime();
        }

        private sealed class HuntGroup
        {
            public string Name, Label = "";
            public int Count;
            public DateTime First = DateTime.MaxValue, Last = DateTime.MinValue;
            public readonly SortedSet<string> Seen = new SortedSet<string>();
            public readonly List<Fact> Recent = new List<Fact>();

            public void Record(Fact f, string source, int limit)
            {
                Count++;
                if (source != "" && Seen.Count < limit) Seen.Add(source);
                DateTime utc = HuntUtc(f.Time);
                if (FactTimeMetadata.HasUsableTime(utc))
                {
                    if (utc < First) First = utc;
                    if (utc > Last) Last = utc;
                }
                int i = Recent.FindIndex(x => HuntUtc(x.Time) < utc);
                if (i < 0) i = Recent.Count;
                if (i >= 8) return;
                if (Recent.Count == 8) Recent.RemoveAt(7);
                Recent.Insert(i, f);
            }

            public string Range()
            {
                return First > Last ? "time unavailable" :
                    First.ToString("o") + " to " + Last.ToString("o");
            }
        }

        private static void HuntEvidence(GuidedHuntRuleMatch match, IEnumerable<Fact> ordered, int total)
        {
            // PopulateEvidence normally couples IDs to displayed lines. Keep more provenance here.
            foreach (Fact f in ordered.Take(200))
            {
                match.FactIds.Add(f.Id ?? "");
                if (match.Evidence.Count < 8) match.Evidence.Add(ClipHuntText(BuildEvidenceLine(f, utc: true), 512));
            }
            if (total > 200) match.Explanation += " Fact IDs limited to 200.";
        }

        private static string MediaDrive(string path)
        {
            return path.Length >= 2 && path[1] == ':' && ((path[0] >= 'a' && path[0] <= 'z') ||
                (path[0] >= 'A' && path[0] <= 'Z')) ? path.Substring(0, 2).ToUpperInvariant() : "";
        }

        private static string MediaSerial(Fact f)
        {
            string serial = FirstEntity(f, "VolumeSerial");
            return serial.Length <= 32 ? serial.ToUpperInvariant() : "";
        }

        private static void AddMediaRule(GuidedHuntResult result, List<Fact> facts)
        {
            var inputs = facts.Where(f => f != null && (f.Source == "RecentFiles" || f.Source == "JumpList"));
            var system = new HashSet<string>();
            bool overflow = false;
            foreach (Fact f in inputs)
            {
                if (!FirstEntity(f, "DriveType").Equals("fixed", StringComparison.OrdinalIgnoreCase)) continue;
                if (MediaDrive(FirstEntity(f, "Path")) != "C:" && MediaDrive(FirstEntity(f, "LocalBasePath")) != "C:") continue;
                string serial = MediaSerial(f);
                if (serial == "") continue;
                if (system.Count == 256 && !system.Contains(serial)) { overflow = true; break; }
                system.Add(serial);
            }

            var groups = new Dictionary<string, HuntGroup>();
            var ids = new List<Fact>();
            int total = 0;
            bool limited = false;
            const string warning = "(fixed-volume inference disabled: system serial limit reached)";
            if (overflow) result.Notes.Add("GH-USB-001 " + warning);
            foreach (Fact f in inputs)
            {
                string type = FirstEntity(f, "DriveType").ToLowerInvariant();
                string serial = MediaSerial(f);
                string drive = MediaDrive(FirstEntity(f, "Path"));
                if (drive == "") drive = MediaDrive(FirstEntity(f, "LocalBasePath"));
                string kind;
                if (type == "removable") kind = "removable";
                else if (type == "cd-rom") kind = "optical";
                else if (type == "fixed" && !overflow && system.Count > 0 && serial != "" &&
                    drive != "" && drive != "C:")
                    kind = system.Contains(serial) ? "conflicting fixed volume" : "non-system fixed volume";
                else continue;

                string key = type + ":" + serial;
                HuntGroup group;
                if (!groups.TryGetValue(key, out group))
                {
                    if (groups.Count == 256) { limited = true; continue; }
                    groups[key] = group = new HuntGroup { Name = kind + " serial=" + HuntText(serial, 32) };
                }
                if (group.Label == "") group.Label = HuntText(FirstEntity(f, "VolumeLabel"), 32);
                group.Record(f, drive, 3);
                total++;
                if (ids.Count < 200) ids.Add(f);
            }
            if (total == 0) return;
            var match = CreateMatch("GH-USB-001", "Files opened from removable, optical or non-system volumes",
                "Medium", "Exfiltration", "T1052.001", "Exfiltration Over Physical Medium: Exfiltration over USB", "GH-HYP-USB");
            var volumes = groups.Values.OrderBy(g => g.First).ThenBy(g => g.Name, StringComparer.Ordinal).ToList();
            match.Summary = volumes.Count + " volumes, " + total + " file records: " +
                string.Join("; ", volumes.Take(5).Select(g => g.Name + " \"" + g.Label + "\" drives=" +
                    string.Join(",", g.Seen) + " records=" + g.Count + " " + g.Range())) +
                (volumes.Count > 5 ? " (+" + (volumes.Count - 5) + " more volumes)" : "") +
                (limited ? " (volume limit reached)" : "") + (overflow ? " " + warning : "");
            match.Explanation = "Shortcuts and Jump Lists show files or folders opened from these volumes. They do not show copy direction. A non-system fixed volume may also be a second internal disk. A conflicting fixed volume may reflect a subst drive, a changed drive letter or a cloned disk. Correlate with USN, ShellBags and device-connection logs.";
            var newest = volumes.OrderByDescending(g => g.Last).ToList();
            var examples = Enumerable.Range(0, 8).SelectMany(i => newest.Where(g => g.Recent.Count > i)
                .Select(g => g.Recent[i])).Take(8);
            HuntEvidence(match, examples.Concat(ids).Distinct(), total);
            AddHypothesis(result, "GH-HYP-USB", "Establish what moved over external media",
                "Which devices were connected when these files were opened, and were company files copied to or from them?",
                "Shortcuts and Jump Lists keep the volume serial, label and drive type of the media a file was opened from, even after the device is gone; they show access, not copy direction, so USN records, ShellBags and device logs are needed to decide whether data left the host.",
                new[] { match.Id }, new[] { "exfiltration", "removable-media", "usb" });
            result.RuleMatches.Add(match);
        }

        private const RegexOptions ToolOptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        private static readonly Regex InstallerName = new Regex(
            @"\A(?:(ccsetup)\d{3,4}(?:_[a-z]+)?|(eraser)[ _-]?\d+(?:\.\d+){1,3}(?:_setup)?|(bleachbit)-\d+(?:\.\d+){1,3}-setup|(privazer)_?(?:free_)?installer)\.exe\z", ToolOptions, TimeSpan.FromMilliseconds(100));

        private static string CatalogueTool(string path)
        {
            int start = Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/')) + 1;
            if (path.Length - start > 255) return null;
            string name = path.Substring(start).ToLowerInvariant();
            if (name.EndsWith(".exe", StringComparison.Ordinal) && IsSDelete(name.Substring(0, name.Length - 4))) return "SDelete (wiper)";
            switch (name)
            {
                case "eraser.exe": case "eraserl.exe": return "Eraser (wiper)";
                case "bleachbit.exe": case "bleachbit_console.exe": return "BleachBit (cleaner)";
                case "ccleaner.exe": case "ccleaner64.exe": return "CCleaner (cleaner)";
                case "privazer.exe": return "PrivaZer (cleaner)";
                case "setmace.exe": return "SetMACE (timestomp)";
                case "timestomp.exe": return "Timestomp (timestomp)";
            }
            Match m;
            try { m = InstallerName.Match(name); }
            catch (RegexMatchTimeoutException) { return null; }
            if (!m.Success) return null;
            return (m.Groups[1].Success ? "CCleaner" : m.Groups[2].Success ? "Eraser" :
                m.Groups[3].Success ? "BleachBit" : "PrivaZer") + " installer";
        }

        private static bool IsSDelete(string name)
        {
            return name == "sdelete" || name == "sdelete64" || name == "sdelete64a";
        }

        private static string CommandName(string token)
        {
            int start = Math.Max(token.LastIndexOf('\\'), token.LastIndexOf('/')) + 1;
            string name = token.Substring(start);
            return name.EndsWith(".exe", StringComparison.Ordinal) ? name.Substring(0, name.Length - 4) : name;
        }

        private static string CommandHit(string tool, string first, string second, bool wipe)
        {
            if (IsSDelete(tool)) return "SDelete (wiper)";
            if (tool == "cipher" && wipe) return "cipher /w (command)";
            if ((tool == "fsutil" && first == "usn" && second == "deletejournal") ||
                (tool == "vssadmin" && first == "delete" && second == "shadows") ||
                (tool == "wmic" && first == "shadowcopy" && second == "delete") ||
                (tool == "wbadmin" && first == "delete" && second == "catalog") ||
                (tool == "wevtutil" && (first == "cl" || first == "clear-log")) ||
                tool == "clear-eventlog") return tool + " (command)";
            return null;
        }

        private static bool CommandEnd(char c)
        {
            return c == '&' || c == '|' || c == ';' || c == '\r' || c == '\n';
        }

        private static IEnumerable<string> CommandTools(string line)
        {
            int end = Math.Min(line.Length, 32768), segments = 0, hits = 0;
            var buffer = new System.Text.StringBuilder();
            string tool = null, first = null, second = null;
            bool nested = false, wipe = false, skipValue = false, blocked = false;
            bool ps = false, doubled = false, payloadStart = false, call = false;
            int wrapperEnd = -1;
            for (int i = 0; i <= end; )
            {
                // A lone command-position & invokes the following PowerShell token.
                if (ps && tool == null && !call && i < end && line[i] == '&' &&
                    (i + 1 == end || line[i + 1] != '&') && (i == 0 || line[i - 1] != '&'))
                {
                    call = true;
                    payloadStart = false;
                    i++;
                    continue;
                }
                if (i == end || CommandEnd(line[i]))
                {
                    if (i == end && end < line.Length && (wrapperEnd >= i || doubled)) yield break;
                    string hit = CommandHit(tool, first, second, wipe);
                    if (hit != null) { yield return hit; if (++hits == 16) yield break; }
                    if (++segments == 64) yield break;
                    nested = i < wrapperEnd || doubled ||
                        (ps && wrapperEnd < 0 && i < end && line[i] != '\r' && line[i] != '\n');
                    payloadStart = call = false;
                    ps = ps && nested;
                    wipe = skipValue = blocked = false;
                    tool = first = second = null;
                    i++;
                    continue;
                }
                if (line[i] == ' ' || line[i] == '\t') { i++; continue; }

                // Positional PowerShell commands start at the first non-option.
                bool shell = !nested && !blocked && (tool == "powershell" || tool == "pwsh");
                if (shell && !skipValue && line[i] != '-')
                {
                    payloadStart = ps = nested = true;
                    tool = null;
                }
                bool opening = payloadStart;
                payloadStart = false;
                if (opening && line[i] == '"')
                {
                    if (!ps && i + 1 < end && line[i + 1] == '"')
                    {
                        doubled = true;
                        i++;
                    }
                    else
                    {
                        int close = line.IndexOf('"', i + 1, end - i - 1);
                        while (ps && close >= 0 && line[close - 1] == '\\')
                            close = line.IndexOf('"', close + 1, end - close - 1);
                        if (close >= 0 && PayloadEnd(line, close + 1, end))
                        {
                            wrapperEnd = close;
                            i++;
                            continue;
                        }
                    }
                }
                buffer.Clear();
                bool quoted = false, literal = false, printed = false;
                bool stringValue = ps && !call && line[i] == '\'';
                while (i < end)
                {
                    if (i == wrapperEnd) { ps = false; i++; break; }
                    char c = line[i];
                    if (!ps && !quoted && c == '^' && i + 1 < end)
                    {
                        buffer.Append(line[i + 1]);
                        i += 2;
                        continue;
                    }
                    // Preserve literal quotes and shield text between a printed pair.
                    if (ps && i < wrapperEnd && c == '\\' && i + 1 < wrapperEnd && line[i + 1] == '"')
                    {
                        buffer.Append('"');
                        if (!literal) printed = !printed;
                        i += 2;
                        continue;
                    }
                    if (printed) { buffer.Append(c); i++; continue; }
                    if (!quoted && !literal && (CommandEnd(c) || c == ' ' || c == '\t')) break;
                    i++;
                    if (ps && !quoted && c == '\'')
                    {
                        if (literal && i < end && line[i] == '\'') { buffer.Append(c); i++; }
                        else literal = !literal;
                    }
                    else if (!literal && c == '"')
                    {
                        if (doubled && !quoted && PayloadEnd(line, i, end)) doubled = false;
                        else quoted = !quoted;
                    }
                    else buffer.Append(c);
                }
                if (i == end && end < line.Length && (quoted || literal ||
                    (!CommandEnd(line[end]) && line[end] != ' ' && line[end] != '\t'))) yield break;
                string token = buffer.ToString().ToLowerInvariant();
                if (!nested && !blocked && (shell || tool == "cmd"))
                {
                    if (skipValue) { skipValue = false; continue; }
                    if (shell ? token == "-command" || token == "-c" : token == "/c" || token == "/k")
                    {
                        wrapperEnd = -1;
                        ps = shell;
                        payloadStart = nested = true;
                        tool = null;
                    }
                    else if (shell)
                    {
                        switch (token)
                        {
                            case "-file": case "-encodedcommand": case "-enc": case "-e":
                                blocked = true; break;
                            case "-executionpolicy": case "-ep": case "-windowstyle": case "-w":
                            case "-version": case "-inputformat": case "-outputformat": case "-configurationname":
                                skipValue = true; break;
                        }
                    }
                    else if (!token.StartsWith("/", StringComparison.Ordinal)) blocked = true;
                    continue;
                }
                if (tool == null) tool = stringValue ? "" : CommandName(token);
                else
                {
                    if (first == null) first = token;
                    else if (second == null) second = token;
                    if (token.StartsWith("/w:", StringComparison.Ordinal)) wipe = true;
                }
            }
        }

        private static bool PayloadEnd(string line, int i, int end)
        {
            while (i < end && (line[i] == ' ' || line[i] == '\t')) i++;
            return i == end || CommandEnd(line[i]);
        }

        private static bool CreationEvent(Fact f)
        {
            string id = FirstEntity(f, "EventId"), provider = FirstEntity(f, "Provider");
            return (id == "4688" && provider.Equals("Microsoft-Windows-Security-Auditing", StringComparison.OrdinalIgnoreCase)) ||
                (id == "1" && provider.Equals("Microsoft-Windows-Sysmon", StringComparison.OrdinalIgnoreCase));
        }

        private sealed class ToolGroup
        {
            public string Name;
            public int Strength;
            public readonly HuntGroup Runs = new HuntGroup();
            public readonly HuntGroup Presence = new HuntGroup();

            public string Summary()
            {
                bool ran = Runs.Count > 0;
                HuntGroup main = ran ? Runs : Presence;
                return Name + (ran ? " executed " : " present ") + main.Range() +
                    " (sources " + string.Join(",", main.Seen) +
                    (ran && Presence.Count > 0 ? "; also present in " + string.Join(",", Presence.Seen) : "") + ")";
            }
        }

        private static void AddAntiForRule(GuidedHuntResult result, List<Fact> facts)
        {
            var groups = new Dictionary<string, ToolGroup>();
            var execution = new List<Fact>();
            var presence = new List<Fact>();
            int total = 0;
            foreach (Fact f in facts)
            {
                if (f == null || f.Source == null) continue;
                string source = f.Source.StartsWith("EventLog:", StringComparison.OrdinalIgnoreCase) ? "EventLog" : f.Source;
                bool inventory = source == "Amcache" || source == "ShimCache";
                bool names = inventory || source == "Prefetch" || source == "BAM" || source == "DAM" ||
                    source == "Process" || source == "UserAssist" || source == "SRUMApp";
                if (!names && (source != "EventLog" || !CreationEvent(f))) continue;
                var hits = new Dictionary<string, int>();
                if (names)
                {
                    foreach (string field in new[] { "FileName", "Path" })
                    {
                        string name = CatalogueTool(FirstEntity(f, field));
                        if (name == null) continue;
                        bool cleaner = name.EndsWith("(cleaner)");
                        hits[name] = name.EndsWith(" installer", StringComparison.Ordinal) ? 1 : inventory ? (cleaner ? 1 : 2) : (cleaner ? 3 : 4);
                    }
                }
                if (source == "Process" || source == "EventLog")
                    foreach (string name in CommandTools(FirstEntity(f, "CommandLine"))) hits[name] = 4;
                if (hits.Count == 0) continue;
                foreach (var hit in hits)
                {
                    ToolGroup group;
                    if (!groups.TryGetValue(hit.Key, out group)) groups[hit.Key] = group = new ToolGroup { Name = hit.Key };
                    (inventory ? group.Presence : group.Runs).Record(f, source, 9);
                    group.Strength = Math.Max(group.Strength, hit.Value);
                }
                total++;
                var bucket = inventory ? presence : execution;
                if (bucket.Count < 200) bucket.Add(f);
            }
            if (total == 0) return;
            int strength = groups.Values.Max(g => g.Strength);
            var match = CreateMatch("GH-ANTIFOR-001", "Anti-forensic or secure-deletion tool use",
                strength == 4 ? "High" : strength >= 2 ? "Medium" : "Low", "Defense Evasion",
                "T1070.004", "Indicator Removal: File Deletion", "GH-HYP-ANTIFOR");
            match.Summary = groups.Count + " tool group(s) from " + total + " fact(s): " +
                string.Join("; ", groups.Values.OrderByDescending(g => g.Strength).ThenBy(g => g.Name)
                    .Take(6).Select(g => g.Summary())) +
                (groups.Count > 6 ? " (+" + (groups.Count - 6) + " more tools)" : "");
            match.Explanation = "Cleaners such as CCleaner are common legitimate software. Tool and command records cannot establish deletion. Correlate this lead with deletions in USN, log clears (GH-LOGCLEAR-001) and the case timeline.";
            HuntEvidence(match, execution.Concat(presence), total);
            AddHypothesis(result, "GH-HYP-ANTIFOR", "Determine what the cleanup tool removed",
                "When was the wiping or cleaning tool run, by whom, and which files, logs or histories disappeared around that time?",
                "Secure-deletion and cleaning tools are used to destroy evidence after data theft or an intrusion; their run times bound the period in which records went missing, but routine maintenance can produce the same records.",
                new[] { match.Id }, new[] { "anti-forensic", "defense-evasion", "file-deletion" });
            result.RuleMatches.Add(match);
        }
    }
}