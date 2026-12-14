using System;
using System.Collections.Generic;
using System.Linq;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        // Bounded token reader. A quoted empty token is the START window title.
        private static List<string> AutorunTokens(string command)
        {
            if (string.IsNullOrWhiteSpace(command) || command.Length > 8192) return null;
            var tokens = new List<string>();
            int i = 0;
            while (i < command.Length && tokens.Count < 128)
            {
                while (i < command.Length && char.IsWhiteSpace(command[i])) i++;
                if (i == command.Length) break;
                bool quote = false;
                var token = new System.Text.StringBuilder();
                while (i < command.Length && (quote || !char.IsWhiteSpace(command[i])))
                {
                    char c = command[i++];
                    if (c == '"') quote = !quote;
                    token.Append(c);
                }
                if (quote) return null;
                tokens.Add(token.ToString());
            }
            return i < command.Length ? null : tokens;
        }

        // The commands of one cmd line: split at & and |, cut at a redirection, with quotes and ^ respected.
        private static List<string> CmdCommands(string body)
        {
            var commands = new List<string>();
            var current = new System.Text.StringBuilder();
            bool quote = false, redirected = false;
            for (int i = 0; i < body.Length; i++)
            {
                char c = body[i];
                if (!quote && c == '^' && i + 1 < body.Length) { if (!redirected) current.Append(body[i + 1]); i++; continue; }
                if (c == '"') quote = !quote;
                if (!quote && (c == '&' || c == '|'))
                {
                    commands.Add(current.ToString());
                    current.Clear();
                    redirected = false;
                    continue;
                }
                if (!quote && (c == '>' || c == '<')) redirected = true;
                if (!redirected) current.Append(c);
            }
            commands.Add(current.ToString());
            return commands.Where(x => x.Trim().Length > 0).Take(16).ToList();
        }

        internal static int HiddenAutorunSignals(string registry, string command)
        {
            string key = (registry ?? "").ToLowerInvariant();
            int slash = key.LastIndexOf('\\');
            if (slash < 0) return 0;
            string name = key.Substring(slash + 1), parent = key.Substring(0, slash);
            parent = parent.Replace(@"\wow6432node", "");
            string runRoot = @"\software\microsoft\windows\currentversion\";
            int root = parent.IndexOf(runRoot, StringComparison.Ordinal);
            if (root < 0) return 0;
            string subkey = parent.Substring(root + runRoot.Length);
            if (subkey != "run" && subkey != "runonce" && subkey != "runonceex" &&
                !subkey.StartsWith(@"runonceex\", StringComparison.Ordinal) && subkey != @"policies\explorer\run") return 0;
            List<string> tokens = AutorunTokens(command);
            if (tokens == null || tokens.Count == 0) return 0;
            int index = 0;
            string first = tokens[0].Trim('"').Replace('/', '\\');
            string binary = first.Substring(first.LastIndexOf('\\') + 1);
            if (binary.Equals("cmd", StringComparison.OrdinalIgnoreCase) || binary.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase) || binary.Equals("%ComSpec%", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                while (index < tokens.Count && !(tokens[index].StartsWith("/c", StringComparison.OrdinalIgnoreCase) || tokens[index].StartsWith("/k", StringComparison.OrdinalIgnoreCase))) index++;
                if (index >= tokens.Count) return 0;
                string body = tokens[index].Substring(2) + " " + string.Join(" ", tokens.Skip(index + 1).ToArray());
                body = body.Trim();
                if (body.StartsWith("\"", StringComparison.Ordinal) && body.EndsWith("\"", StringComparison.Ordinal)) body = body.Substring(1, body.Length - 2);
                return CmdCommands(body).Aggregate(0, (found, x) => found | AutorunTargetSignals(AutorunTokens(x), name, true));
            }
            return AutorunTargetSignals(tokens, name, false);
        }

        private static int AutorunTargetSignals(List<string> tokens, string name, bool inCmd)
        {
            if (tokens == null || tokens.Count == 0) return 0;
            int index = 0, signals = 0;
            if (inCmd)
            {
                if (tokens[index].TrimStart('@').Equals("start", StringComparison.OrdinalIgnoreCase))
                {
                    signals |= 1;
                    index++;
                    bool title = false;
                    while (index < tokens.Count)
                    {
                        string token = tokens[index];
                        if (!title && token.StartsWith("\"", StringComparison.Ordinal)) { title = true; index++; continue; }
                        if (!token.StartsWith("/", StringComparison.Ordinal)) break;
                        index++;
                        if (token.Equals("/d", StringComparison.OrdinalIgnoreCase) || token.Equals("/node", StringComparison.OrdinalIgnoreCase) || token.Equals("/affinity", StringComparison.OrdinalIgnoreCase)) index++;
                    }
                }
            }
            if (index >= tokens.Count) return 0;
            string program = tokens[index].Trim('"').Replace('/', '\\');
            if (program.Length == 0 || program.IndexOf(':') > 1) return signals;
            int dot = program.LastIndexOf('.');
            string ext = dot >= 0 ? program.Substring(dot + 1).ToLowerInvariant() : "";
            if ((" html htm txt log dat tmp jpg jpeg png gif bmp ico pdf doc docx xls xlsx ppt pptx rtf csv xml json mp3 mp4 zip ").Contains(" " + ext + " ")) signals |= 2;
            if (name.EndsWith(".exe", StringComparison.Ordinal)) name = name.Substring(0, name.Length - 4);
            bool windows = IsWindowsAutorunTarget(program);
            string programName = program.Substring(program.LastIndexOf('\\') + 1);
            bool ownBareName = program.IndexOf('\\') < 0 && string.Equals(programName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? programName.Substring(0, programName.Length - 4) : programName, name, StringComparison.OrdinalIgnoreCase);
            if (!windows && !ownBareName && (" trustedinstaller svchost lsass csrss smss services wininit winlogon spoolsv taskhostw dwm conhost runtimebroker ").Contains(" " + name + " ")) signals |= 4;
            return signals;
        }

        private static bool IsWindowsAutorunTarget(string program)
        {
            string path = program.Replace('/', '\\');
            if (path.StartsWith(@"%windir%\", StringComparison.OrdinalIgnoreCase)) path = @"C:\Windows\" + path.Substring(9);
            if (path.StartsWith(@"%systemroot%\", StringComparison.OrdinalIgnoreCase)) path = @"C:\Windows\" + path.Substring(13);
            if (path.StartsWith(@"%systemdrive%\", StringComparison.OrdinalIgnoreCase)) path = @"C:\" + path.Substring(14);
            if (path.Length < 3 || path[1] != ':' || path[2] != '\\') return false;
            var parts = new List<string>();
            foreach (string part in path.Substring(3).Split('\\'))
            {
                if (part == "." || part.Length == 0) continue;
                if (part == "..") { if (parts.Count > 0) parts.RemoveAt(parts.Count - 1); }
                else parts.Add(part);
            }
            return !IsDropLocation(NormalizeWindowsPath(path)) && parts.Count > 1 && string.Equals(parts[0], "Windows", StringComparison.OrdinalIgnoreCase);
        }

        private static string AutorunCommand(Fact fact)
        {
            string command = FirstEntity(fact, "Path");
            return string.IsNullOrWhiteSpace(command) ? fact.Details : command;
        }

        private static void AddHiddenAutorunRule(GuidedHuntResult result, List<Fact> facts)
        {
            var matches = facts.Where(f => string.Equals(f.Source, "Autorun", StringComparison.OrdinalIgnoreCase))
                .Select(f => new { Fact = f, Signals = HiddenAutorunSignals(FirstEntity(f, "RegistryKey"), AutorunCommand(f)) }).Where(x => x.Signals != 0).ToList();
            if (matches.Count == 0) return;
            var match = CreateMatch("GH-AUTORUN-002", "Autorun entry hides what it starts",
                matches.Any(x => (x.Signals & 4) != 0 || (x.Signals & 3) == 3) ? "High" : matches.Any(x => (x.Signals & 2) != 0) ? "Medium" : "Low",
                "Persistence", "T1547.001", "Registry Run Keys / Startup Folder", "GH-HYP-AUTORUN-002");
            match.Summary = matches.Count + " autorun fact(s). Signals: " + string.Join("; ", new[] {
                "A (cmd start): " + matches.Count(x => (x.Signals & 1) != 0), "B (document/data target): " + matches.Count(x => (x.Signals & 2) != 0),
                "C (Windows component value name outside Windows): " + matches.Count(x => (x.Signals & 4) != 0) });
            match.Explanation = "The Run entry uses command indirection, a document/data target, or a Windows component value name. These are leads; verify the target content and owner.";
            PopulateEvidence(match, matches.Select(x => x.Fact).ToList(), 6,
                f => { int flags = HiddenAutorunSignals(FirstEntity(f, "RegistryKey"), AutorunCommand(f)); return (flags & 4) != 0 || (flags & 3) == 3 ? 0 : (flags & 2) != 0 ? 1 : 2; },
                f => (FactTimeMetadata.HasUsableTime(f.Time) ? f.Time.ToString("o") : "(time unavailable)") + " | Autorun/Persist | registry=" + BoundedWindowsEvidence(FirstEntity(f, "RegistryKey")) + " | command=" + BoundedWindowsEvidence(AutorunCommand(f)));
            AddHypothesis(result, "GH-HYP-AUTORUN-002", "Validate hidden autorun target", "What does this Run entry start?", "Compare the value name, command and target content.", new[] { match.Id }, new[] { "autorun", "persistence" });
            result.RuleMatches.Add(match);
        }
    }
}
