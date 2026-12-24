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
            return new string(value.Where(c => !char.IsControl(c) && c != '\u2028' && c != '\u2029')
                .Take(limit).ToArray()).Replace('"', '\'');
        }

        private sealed class HuntGroup
        {
            public string Name, Label = "";
            public int Count, Strength;
            public DateTime First = DateTime.MaxValue, Last = DateTime.MinValue;
            public readonly SortedSet<string> Seen = new SortedSet<string>();
            public readonly List<Fact> Recent = new List<Fact>();

            public void Record(Fact f, string source, int limit)
            {
                Count++;
                if (source != "" && Seen.Count < limit) Seen.Add(source);
                if (FactTimeMetadata.HasUsableTime(f.Time))
                {
                    if (f.Time < First) First = f.Time;
                    if (f.Time > Last) Last = f.Time;
                }
                int i = Recent.FindIndex(x => x.Time < f.Time);
                if (i < 0) i = Recent.Count;
                if (i >= 8) return;
                if (Recent.Count == 8) Recent.RemoveAt(7);
                Recent.Insert(i, f);
            }

            public string Range()
            {
                return First > Last ? "time unavailable" :
                    First.ToUniversalTime().ToString("o") + " to " + Last.ToUniversalTime().ToString("o");
            }
        }

        private static void HuntEvidence(GuidedHuntRuleMatch match, IEnumerable<Fact> ordered, int total)
        {
            // PopulateEvidence normally couples IDs to displayed lines. Keep more provenance here.
            foreach (Fact f in ordered.Take(200))
            {
                match.FactIds.Add(f.Id ?? "");
                if (match.Evidence.Count < 8) match.Evidence.Add(HuntText(BuildEvidenceLine(f), 512));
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
            bool limited = overflow;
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
                    !system.Contains(serial) && drive != "" && drive != "C:") kind = "non-system fixed volume";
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
                (limited ? " (volume limit reached)" : "");
            match.Explanation = "Shortcuts and Jump Lists show files or folders opened from these volumes. They do not show copy direction. A non-system fixed volume may also be a second internal disk. Correlate with USN, ShellBags and device-connection logs.";
            var examples = Enumerable.Range(0, 8).SelectMany(i => volumes.Where(g => g.Recent.Count > i)
                .Select(g => g.Recent[i])).Take(8);
            HuntEvidence(match, examples.Concat(ids).Distinct(), total);
            AddHypothesis(result, "GH-HYP-USB", "Review volume access", "Which devices were connected at these times?",
                "Drive letters can be reassigned.", new[] { match.Id }, new[] { "media" });
            result.RuleMatches.Add(match);
        }

        private const RegexOptions ToolOptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        private static readonly Regex InstallerName = new Regex(
            @"\A(?:(ccsetup)\d.*|(eraser)[ _-]?\d+\.\d.*|(bleachbit)-?\d+\.\d[\d.]*-setup|(privazer)_?(?:free_)?installer)\.exe\z", ToolOptions);

        private static string CatalogueTool(string path)
        {
            int start = Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/')) + 1;
            if (path.Length - start > 255) return null;
            string name = path.Substring(start).ToLowerInvariant();
            switch (name)
            {
                case "eraser.exe": case "eraserl.exe": return "Eraser (wiper)";
                case "sdelete.exe": case "sdelete64.exe": case "sdelete64a.exe": return "SDelete (wiper)";
                case "bleachbit.exe": case "bleachbit_console.exe": return "BleachBit (cleaner)";
                case "ccleaner.exe": case "ccleaner64.exe": return "CCleaner (cleaner)";
                case "privazer.exe": return "PrivaZer (cleaner)";
                case "timestomp.exe": case "setmace.exe": return "Timestomp (timestomp)";
            }
            Match m = InstallerName.Match(name);
            if (!m.Success) return null;
            return (m.Groups[1].Success ? "CCleaner" : m.Groups[2].Success ? "Eraser" :
                m.Groups[3].Success ? "BleachBit" : "PrivaZer") + " (installer)";
        }

        // Restrict matches to command positions and complete executable tokens.
        private static readonly Regex ToolCommand = new Regex(
            @"(?:^|[&|;\r\n]|[ \t](?:/[ck]|-command)[ \t]+)[ \t]*[""']?(?:[^""'\s&|;]*?[\\/])?" +
            @"(cipher|sdelete(?:64)?|fsutil|vssadmin|wmic|wbadmin|wevtutil|Clear-EventLog)(?:\.exe)?[""']?(?=\s|$|[&|;])",
            ToolOptions, TimeSpan.FromMilliseconds(100));

        private static IEnumerable<string> CommandTools(string command)
        {
            if (command.Length > 32768) command = command.Substring(0, 32768);
            MatchCollection matches = ToolCommand.Matches(command);
            try { matches.GetEnumerator(); var ignored = matches.Count; }
            catch (RegexMatchTimeoutException) { yield break; }
            foreach (Match m in matches)
            {
                string tool = m.Groups[1].Value.ToLowerInvariant();
                if (tool.StartsWith("sdelete")) { yield return "SDelete (wiper)"; continue; }
                string args = command.Substring(m.Index + m.Length);
                string pattern;
                switch (tool)
                {
                    case "cipher": pattern = @"^[^&|;\r\n]*[ \t]/w:"; break;
                    case "fsutil": pattern = @"^\s+usn\s+deletejournal\b"; break;
                    case "vssadmin": pattern = @"^\s+delete\s+shadows\b"; break;
                    case "wmic": pattern = @"^\s+shadowcopy\s+delete\b"; break;
                    case "wbadmin": pattern = @"^\s+delete\s+catalog\b"; break;
                    case "wevtutil": pattern = @"^\s+(cl|clear-log)(?=\s|$|[&|;])"; break;
                    default: pattern = "^"; break;
                }
                if (Regex.IsMatch(args, pattern, ToolOptions)) yield return tool + " (command)";
            }
        }

        private static void AddAntiForRule(GuidedHuntResult result, List<Fact> facts)
        {
            var groups = new Dictionary<string, HuntGroup>();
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
                if (!names && source != "EventLog") continue;
                var hits = new Dictionary<string, int>();
                if (names)
                {
                    foreach (string field in new[] { "FileName", "Path" })
                    {
                        string name = CatalogueTool(FirstEntity(f, field));
                        if (name == null) continue;
                        bool cleaner = name.EndsWith("(cleaner)");
                        hits[name] = name.EndsWith("(installer)") ? 1 : inventory ? (cleaner ? 1 : 2) : (cleaner ? 3 : 4);
                    }
                }
                if (source == "Process" || source == "EventLog")
                    foreach (string name in CommandTools(FirstEntity(f, "CommandLine"))) hits[name] = 4;
                if (hits.Count == 0) continue;
                foreach (var hit in hits)
                {
                    HuntGroup group;
                    if (!groups.TryGetValue(hit.Key, out group)) groups[hit.Key] = group = new HuntGroup { Name = hit.Key };
                    group.Record(f, source, 9);
                    group.Strength = Math.Max(group.Strength, hit.Value);
                }
                total++;
                var bucket = hits.Values.Max() >= 3 ? execution : presence;
                if (bucket.Count < 200) bucket.Add(f);
            }
            if (total == 0) return;
            int strength = groups.Values.Max(g => g.Strength);
            var match = CreateMatch("GH-ANTIFOR-001", "Anti-forensic or secure-deletion tool use",
                strength == 4 ? "High" : strength >= 2 ? "Medium" : "Low", "Defense Evasion",
                "T1070.004", "Indicator Removal: File Deletion", "GH-HYP-ANTIFOR");
            match.Summary = string.Join("; ", groups.Values.OrderByDescending(g => g.Strength).ThenBy(g => g.Name)
                .Take(6).Select(g => g.Name + (g.Strength >= 3 ? " executed " : " present ") +
                    string.Join(",", g.Seen) + " " + g.Range()));
            match.Explanation = "Cleaners such as CCleaner are common legitimate software. Tool and command records cannot establish deletion. Correlate this lead with deletions in USN, log clears (GH-LOGCLEAR-001) and the case timeline.";
            HuntEvidence(match, execution.Concat(presence), total);
            AddHypothesis(result, "GH-HYP-ANTIFOR", "Review tool activity", "Does the timeline fit routine maintenance?",
                "Inventory alone cannot establish execution.", new[] { match.Id }, new[] { "anti-forensic" });
            result.RuleMatches.Add(match);
        }
    }
}