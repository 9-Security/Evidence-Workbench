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

        // The commands of one cmd line: split at & and |, without redirections, with quotes and ^ respected.
        private static List<string> CmdCommands(string body)
        {
            var commands = new List<string>();
            var current = new System.Text.StringBuilder();
            bool quote = false;
            for (int i = 0; i < body.Length; i++)
            {
                char c = body[i];
                if (!quote && c == '^' && i + 1 < body.Length) { current.Append(body[++i]); continue; }
                if (c == '"') quote = !quote;
                if (!quote && (c == '&' || c == '|'))
                {
                    commands.Add(current.ToString());
                    current.Clear();
                    continue;
                }
                if (!quote && (c == '>' || c == '<')) { i = SkipRedirection(body, i, current); continue; }
                current.Append(c);
            }
            commands.Add(current.ToString());
            return commands.Where(x => x.Trim().Length > 0).Take(16).ToList();
        }

        // Removes the stream number before ">" and skips the file or stream after it. Returns the last skipped index.
        private static int SkipRedirection(string body, int i, System.Text.StringBuilder current)
        {
            int last = current.Length - 1;
            if (last >= 0 && char.IsDigit(current[last]) && (last == 0 || char.IsWhiteSpace(current[last - 1]))) current.Length = last;
            current.Append(' ');
            while (i + 1 < body.Length && (body[i + 1] == '>' || body[i + 1] == '<')) i++;
            if (i + 1 < body.Length && body[i + 1] == '&') i++;
            while (i + 1 < body.Length && char.IsWhiteSpace(body[i + 1])) i++;
            bool quote = false;
            while (i + 1 < body.Length && (quote || (!char.IsWhiteSpace(body[i + 1]) && body[i + 1] != '&' && body[i + 1] != '|' && body[i + 1] != '>' && body[i + 1] != '<')))
                if (body[++i] == '"') quote = !quote;
            return i;
        }

        private sealed class AutorunTarget
        {
            internal string Program;
            internal bool ViaStart;
        }

        // The commands inside cmd.exe itself start no program.
        private static readonly HashSet<string> CmdBuiltins = new HashSet<string>(
            "assoc break cd chdir cls color copy date del dir echo endlocal erase exit ftype goto md mkdir mklink move path pause popd prompt pushd rd rem ren rename rmdir set setlocal shift time title type ver verify vol if for".Split(' '),
            StringComparer.OrdinalIgnoreCase);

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
            return AutorunTargets(command).Aggregate(0, (found, target) => found | AutorunTargetSignals(target, name));
        }

        /// <summary>The programs that an autorun command starts, also through cmd.</summary>
        private static List<AutorunTarget> AutorunTargets(string command)
        {
            var targets = new List<AutorunTarget>();
            List<string> tokens = AutorunTokens(command);
            if (tokens == null || tokens.Count == 0) return targets;
            string first = tokens[0].Trim('"').Replace('/', '\\');
            string binary = first.Substring(first.LastIndexOf('\\') + 1);
            if (!binary.Equals("cmd", StringComparison.OrdinalIgnoreCase) && !binary.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase) && !binary.Equals("%ComSpec%", StringComparison.OrdinalIgnoreCase))
            {
                targets.Add(new AutorunTarget { Program = first });
                return targets;
            }
            int index = 1;
            while (index < tokens.Count && !(tokens[index].StartsWith("/c", StringComparison.OrdinalIgnoreCase) || tokens[index].StartsWith("/k", StringComparison.OrdinalIgnoreCase))) index++;
            if (index >= tokens.Count) return targets;
            string body = (tokens[index].Substring(2) + " " + string.Join(" ", tokens.Skip(index + 1).ToArray())).Trim();
            if (body.Length > 1 && body.StartsWith("\"", StringComparison.Ordinal) && body.EndsWith("\"", StringComparison.Ordinal)) body = body.Substring(1, body.Length - 2);
            targets.AddRange(CmdCommands(body).Select(CmdTarget).Where(x => x != null));
            return targets;
        }

        private static AutorunTarget CmdTarget(string command)
        {
            List<string> tokens = AutorunTokens(command);
            if (tokens == null || tokens.Count == 0) return null;
            int index = 0;
            string word = tokens[0].TrimStart('@');
            if (word.Length == 0 || word.Equals("call", StringComparison.OrdinalIgnoreCase)) index++;
            if (index >= tokens.Count) return null;
            word = index == 0 ? word : tokens[index];
            if (CmdBuiltins.Contains(word)) return null;
            if (!word.Equals("start", StringComparison.OrdinalIgnoreCase))
                return new AutorunTarget { Program = word.Trim('"').Replace('/', '\\') };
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
            return index >= tokens.Count ? null : new AutorunTarget { Program = tokens[index].Trim('"').Replace('/', '\\'), ViaStart = true };
        }

        private static int AutorunTargetSignals(AutorunTarget target, string name)
        {
            string program = target.Program;
            int signals = target.ViaStart ? 1 : 0;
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

        /// <summary>True when the command starts this file. A file that is only an argument does not count.</summary>
        private static bool AutorunStarts(string command, string path)
        {
            string text = (command ?? "").Trim().TrimStart('"').Replace('/', '\\');
            string file = (path ?? "").Trim().Trim('"');
            if (file.Length == 0) return false;
            // Also an unquoted path with spaces.
            if (text.StartsWith(file, StringComparison.OrdinalIgnoreCase) &&
                (text.Length == file.Length || text[file.Length] == '"' || char.IsWhiteSpace(text[file.Length]))) return true;
            return AutorunTargets(command).Any(x => string.Equals(x.Program, file, StringComparison.OrdinalIgnoreCase));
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
