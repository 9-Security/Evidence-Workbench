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
            public string Name, Label = "", Serial = "";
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
                    groups[key] = group = new HuntGroup { Name = kind + " serial=" + HuntText(serial, 32), Serial = serial };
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
            var registry = LoadMediaRegistry(facts);
            var shown = new List<string>();
            foreach (HuntGroup g in volumes.Take(5))
                shown.Add(g.Name + " \"" + g.Label + "\" drives=" + string.Join(",", g.Seen) + " records=" + g.Count +
                    " " + g.Range() + MediaVolumeLinks(g, registry));
            match.Summary = volumes.Count + " volumes, " + total + " file records: " + string.Join("; ", shown) +
                (volumes.Count > 5 ? " (+" + (volumes.Count - 5) + " more volumes)" : "") +
                (limited ? " (volume limit reached)" : "") + MediaDeviceList(registry) + (overflow ? " " + warning : "");
            match.Explanation = "Shortcuts and Jump Lists show files or folders opened from these volumes. They do not show copy direction. A non-system fixed volume may also be a second internal disk. A conflicting fixed volume may reflect a subst drive, a changed drive letter or a cloned disk. Correlate with USN, ShellBags and device-connection logs." +
                (registry.Boosted ? " A ReadyBoost (EMDMgmt) record for the same volume serial indicates removable flash media, so a non-system fixed volume with such a record was most likely a USB stick reporting itself as fixed." : "") +
                (registry.Joined ? " A device= value comes from the device serial in that ReadyBoost record matching exactly one registry USB storage device." : "") +
                (registry.Devices.Count > 0 ? " Registry USB storage device records show that a device was connected at some time, not what was copied; the drive used to collect the evidence is listed too." : "") +
                (registry.SetupShown ? " A first= value is the earliest SetupAPI device install section (setupapi.dev.log) for the same device class and serial, a local time of the host converted to UTC; it normally marks the first connection of the device." +
                    (registry.SetupIncomplete ? " Some setupapi.dev.log files or sections were skipped, so an earlier install may be missing." : "") : "");
            var newest = volumes.OrderByDescending(g => g.Last).ToList();
            var examples = Enumerable.Range(0, 8).SelectMany(i => newest.Where(g => g.Recent.Count > i)
                .Select(g => g.Recent[i])).Take(8);
            HuntEvidence(match, examples.Concat(ids).Distinct(), total);
            MediaProvenance(match, registry.Used.Concat(registry.SetupUsed).ToList());
            AddHypothesis(result, "GH-HYP-USB", "Establish what moved over external media",
                "Which devices were connected when these files were opened, and were company files copied to or from them?",
                "Shortcuts and Jump Lists keep the volume serial, label and drive type of the media a file was opened from, even after the device is gone; ReadyBoost (EMDMgmt) records with the same volume serial and the USB storage device records in SYSTEM can tie that volume to a physical device. They show access and connection, not copy direction, so USN records, ShellBags and device logs are needed to decide whether data left the host.",
                new[] { match.Id }, new[] { "exfiltration", "removable-media", "usb" });
            result.RuleMatches.Add(match);
        }

        private sealed class MediaBoost
        {
            public DateTime First = DateTime.MaxValue;
            public Fact FirstFact;
            public readonly List<Fact> Facts = new List<Fact>();
            public readonly List<Fact> DeviceFacts = new List<Fact>();
            public readonly HashSet<string> Devices = new HashSet<string>(StringComparer.Ordinal);
        }

        private sealed class MediaDevice
        {
            public string Name = "", Serial = "", Display = "";
            public bool NotUnique, Friendly;
            public DateTime Connected = DateTime.MinValue, Latest = DateTime.MinValue;
            public Fact NameFact, ConnectedFact, LatestFact;
            public readonly List<Fact> Facts = new List<Fact>();
            // SetupAPI install sections for the same class and serial; they never create a device.
            public bool HasSetup;
            public DateTime SetupFirst = DateTime.MaxValue;
            public Fact SetupFirstFact;
            public readonly List<Fact> SetupFacts = new List<Fact>();

            public IEnumerable<Fact> SetupProvenance()
            {
                var first = new List<Fact>();
                if (SetupFirstFact != null) first.Add(SetupFirstFact);
                return first.Concat(SetupFacts);
            }

            // The facts behind the displayed name and time come first, then the other kept facts.
            public IEnumerable<Fact> Provenance()
            {
                var first = new List<Fact>();
                Fact shown = ConnectedFact ?? LatestFact;
                if (shown != null) first.Add(shown);
                if (NameFact != null) first.Add(NameFact);
                return first.Concat(Facts);
            }

            public DateTime Shown { get { return Connected != DateTime.MinValue ? Connected : Latest; } }
        }

        private sealed class MediaRegistry
        {
            public readonly Dictionary<string, MediaBoost> Boosts = new Dictionary<string, MediaBoost>(StringComparer.Ordinal);
            public readonly Dictionary<string, MediaDevice> Devices = new Dictionary<string, MediaDevice>(StringComparer.Ordinal);
            public readonly List<Fact> Used = new List<Fact>();
            public readonly List<Fact> SetupUsed = new List<Fact>();
            public bool DeviceLimit, Boosted, Joined, SetupShown, SetupIncomplete;
        }

        // Identity values longer than the entity limit are not compared by prefix: such records are skipped.
        private static string MediaKey(string value)
        {
            return value.Length <= 1024 ? value.ToUpperInvariant() : null;
        }

        private static string MediaTime(DateTime utc)
        {
            return utc == DateTime.MinValue || utc == DateTime.MaxValue ? "time unavailable" : utc.ToString("o");
        }

        // Registry USB records enrich GH-USB-001 only; they never create a match on their own.
        private static MediaRegistry LoadMediaRegistry(List<Fact> facts)
        {
            var registry = new MediaRegistry();
            foreach (Fact f in facts)
            {
                if (f.Source == "EMDMgmt") AddMediaBoost(registry, f);
                else if (f.Source == "UsbDevice" && f.Action != "PortableDeviceRecorded") AddMediaDevice(registry, f);
            }
            foreach (Fact f in facts)
                if (f.Source == TreeSetupApiFacts.SourceName && f.Action == TreeSetupApiFacts.ActionName) AddMediaSetup(registry, f);
            return registry;
        }

        private static bool NoteHas(Fact f, string note)
        {
            return f.ParserNote != null && f.ParserNote.IndexOf(note, StringComparison.Ordinal) >= 0;
        }

        // Only a device already listed from SYSTEM (same DeviceClass + DeviceSerial) takes an install section.
        // A shortened class or serial is never joined: two devices could share the prefix.
        private static void AddMediaSetup(MediaRegistry registry, Fact f)
        {
            // The reader skipped files or sections: a device's real first install may be missing.
            if (NoteHas(f, TreeSetupApiFacts.IncompleteNote)) registry.SetupIncomplete = true;
            if (NoteHas(f, TreeSetupApiFacts.IdentityTruncatedNote)) return;
            string classKey = MediaKey(FirstEntity(f, "DeviceClass")), serialKey = MediaKey(FirstEntity(f, "DeviceSerial"));
            MediaDevice device;
            if (classKey == null || serialKey == null || !registry.Devices.TryGetValue(classKey + "\n" + serialKey, out device)) return;
            device.HasSetup = true;
            DateTime utc = HuntUtc(f.Time);
            bool earliest = FactTimeMetadata.HasUsableTime(utc) && utc < device.SetupFirst;
            if (earliest) { device.SetupFirst = utc; device.SetupFirstFact = f; }
            if (device.SetupFacts.Count < 8) device.SetupFacts.Add(f);
        }

        private static void AddMediaBoost(MediaRegistry registry, Fact f)
        {
            string serial = MediaSerial(f);
            if (serial == "") return;
            MediaBoost boost;
            if (!registry.Boosts.TryGetValue(serial, out boost))
            {
                if (registry.Boosts.Count == 4096) return;
                registry.Boosts[serial] = boost = new MediaBoost();
            }
            DateTime utc = HuntUtc(f.Time);
            bool earliest = FactTimeMetadata.HasUsableTime(utc) && utc < boost.First;
            if (earliest) { boost.First = utc; boost.FirstFact = f; }
            string device = FirstEntity(f, "DeviceSerial");
            string deviceKey = device == "" ? null : MediaKey(device);
            if (device != "" && deviceKey == null) boost.Devices.Add("\0overlong"); // Unusable serial: no join.
            else if (deviceKey != null && boost.Devices.Count < 8 && boost.Devices.Add(deviceKey)) boost.DeviceFacts.Add(f);
            // Keep the record behind the displayed time when the per-volume list is full.
            if (boost.Facts.Count < 8) boost.Facts.Add(f);
            else if (earliest) boost.Facts[7] = f;
        }

        private static void AddMediaDevice(MediaRegistry registry, Fact f)
        {
            string serial = FirstEntity(f, "DeviceSerial");
            string classKey = MediaKey(FirstEntity(f, "DeviceClass")), serialKey = MediaKey(serial);
            if (classKey == null || serialKey == null) return;
            string key = classKey + "\n" + serialKey;
            MediaDevice device;
            if (!registry.Devices.TryGetValue(key, out device))
            {
                if (registry.Devices.Count == 1024) { registry.DeviceLimit = true; return; }
                string display = HuntText(serial, 32);
                registry.Devices[key] = device = new MediaDevice { Serial = serialKey, Display = display == "" ? "unknown" : display };
            }
            // FriendlyName wins over Vendor Product whichever fact carries it.
            string friendly = device.Friendly ? "" : HuntText(FirstEntity(f, "FriendlyName"), 64).Trim();
            if (friendly != "")
            {
                device.Name = friendly;
                device.Friendly = true;
                device.NameFact = f;
            }
            else if (device.Name == "")
            {
                device.Name = HuntText((FirstEntity(f, "DeviceVendor") + " " + FirstEntity(f, "DeviceProduct")).Trim(), 64).Trim();
                if (device.Name != "") device.NameFact = f;
            }
            if (FirstEntity(f, "SerialUnique").Equals("false", StringComparison.OrdinalIgnoreCase)) device.NotUnique = true;
            // The reader dropped devices (cap, budget or stop): a missing device could share any serial.
            if (f.ParserNote != null && f.ParserNote.IndexOf(TreeRegistryFacts.UsbDeviceIncompleteNote, StringComparison.Ordinal) >= 0)
                registry.DeviceLimit = true;
            DateTime utc = HuntUtc(f.Time);
            if (FactTimeMetadata.HasUsableTime(utc))
            {
                if (f.Action == "DeviceLastConnected" && utc > device.Connected) { device.Connected = utc; device.ConnectedFact = f; }
                if (utc > device.Latest) { device.Latest = utc; device.LatestFact = f; }
            }
            if (device.Facts.Count < 8) device.Facts.Add(f);
        }

        private static string MediaDeviceName(MediaDevice device)
        {
            return "\"" + (device.Name == "" ? "unknown device" : device.Name) + "\" serial=" + device.Display;
        }

        private static string MediaVolumeLinks(HuntGroup group, MediaRegistry registry)
        {
            MediaBoost boost;
            if (group.Serial == "" || !registry.Boosts.TryGetValue(group.Serial, out boost)) return "";
            registry.Boosted = true;
            if (boost.FirstFact != null) registry.Used.Add(boost.FirstFact);
            registry.Used.AddRange(boost.DeviceFacts);
            registry.Used.AddRange(boost.Facts);
            string text = " readyboost=" + MediaTime(boost.First);
            // Several device serials for one volume serial are ambiguous; letters are never used to join.
            // Past the device cap a dropped device could share the serial, so uniqueness is unknown.
            if (boost.Devices.Count != 1 || registry.DeviceLimit) return text;
            string serial = boost.Devices.First();
            var devices = registry.Devices.Values.Where(d => d.Serial == serial).Take(2).ToList();
            if (devices.Count != 1 || devices[0].NotUnique) return text;
            registry.Joined = true;
            registry.Used.AddRange(devices[0].Provenance());
            return text + " device=" + MediaDeviceName(devices[0]);
        }

        private static string MediaDeviceList(MediaRegistry registry)
        {
            int count = registry.Devices.Count;
            if (count == 0) return "";
            var shown = registry.Devices.Values.OrderByDescending(d => d.Shown)
                .ThenBy(d => d.Name, StringComparer.Ordinal).ThenBy(d => d.Display, StringComparer.Ordinal).Take(3).ToList();
            foreach (MediaDevice d in shown)
            {
                registry.Used.AddRange(d.Provenance());
                if (!d.HasSetup) continue;
                registry.SetupShown = true;
                registry.SetupUsed.AddRange(d.SetupProvenance());
            }
            return " USB storage devices recorded in SYSTEM: " + count + (registry.DeviceLimit ? "+" : "") + " (" +
                string.Join("; ", shown.Select(d => MediaDeviceName(d) + " last=" + MediaTime(d.Shown) +
                    (d.HasSetup ? " first=" + MediaTime(d.SetupFirst) +
                        (registry.SetupIncomplete ? " (setupapi list may be incomplete)" : "") : ""))) + ")" +
                (count > 3 ? " (+" + (count - 3) + " more)" : "");
        }

        private static void MediaProvenance(GuidedHuntRuleMatch match, List<Fact> used)
        {
            // Shortcut IDs keep priority; registry records fill the remaining room.
            foreach (Fact f in used.Distinct())
            {
                if (match.FactIds.Count >= 200)
                {
                    if (!match.Explanation.EndsWith(" Fact IDs limited to 200.", StringComparison.Ordinal))
                        match.Explanation += " Fact IDs limited to 200.";
                    return;
                }
                match.FactIds.Add(f.Id ?? "");
                if (match.Evidence.Count < 8) match.Evidence.Add(ClipHuntText(BuildEvidenceLine(f, utc: true), 512));
            }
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