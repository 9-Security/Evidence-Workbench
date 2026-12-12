using System;
using System.Collections.Generic;
using System.Text;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        // Bounded lexical inspection only: no shell evaluation or execution.
        private sealed class UnixStage
        {
            internal List<string> Words = new List<string>();
            internal List<string> Nested = new List<string>();
            internal int Pipeline;
            internal int Clause;
        }

        private static List<UnixStage> UnixStages(string text)
        {
            text = text ?? "";
            if (text.Length > 4096) text = text.Substring(0, 4096);
            var stages = new List<UnixStage>();
            var stage = new UnixStage();
            var word = new StringBuilder();
            char quote = '\0';
            for (int i = 0; i <= text.Length; i++)
            {
                char c = i == text.Length ? '\0' : text[i];
                if (c == '\\' && quote != '\'' && i + 1 < text.Length)
                {
                    if (char.IsLetter(text[i + 1])) word.Append(c);
                    word.Append(text[++i]); continue;
                }
                if (quote != '\'' && (c == '`' || ((c == '$' || c == '<') && i + 1 < text.Length && text[i + 1] == '(')))
                {
                    int start = i, begin = i + (c == '`' ? 1 : 2), level = 1;
                    char innerQuote = '\0';
                    int j = begin;
                    for (; j < text.Length; j++)
                    {
                        char n = text[j];
                        if (n == '\\') { j++; continue; }
                        if (c == '`') { if (n == '`') break; continue; }
                        if (innerQuote != '\0') { if (n == innerQuote) innerQuote = '\0'; continue; }
                        if (n == '\'' || n == '"') { innerQuote = n; continue; }
                        if (n == '(') level++;
                        if (n == ')' && --level == 0) break;
                    }
                    string body = text.Substring(begin, Math.Max(0, Math.Min(j, text.Length) - begin));
                    stage.Nested.Add(body);
                    word.Append(text.Substring(start, Math.Min(j + 1, text.Length) - start));
                    i = Math.Min(j, text.Length - 1);
                    continue;
                }
                if (quote != '\0')
                {
                    if (c == quote) quote = '\0';
                    else if (c != '\0') word.Append(c);
                    if (c != '\0') continue;
                }
                if (c == '\'' || c == '"') { quote = c; continue; }
                if (c == '#' && word.Length == 0)
                {
                    while (i < text.Length && text[i] != '\n') i++;
                    c = i == text.Length ? '\0' : '\n';
                }
                bool separator = c == ';' || c == '&' || c == '|' || c == '\n' || c == '\0';
                if (separator || char.IsWhiteSpace(c))
                {
                    if (word.Length > 0) { stage.Words.Add(word.ToString()); word.Length = 0; }
                    if (!separator) continue;
                    stages.Add(stage);
                    bool pipe = c == '|' && (i + 1 >= text.Length || text[i + 1] != '|');
                    var next = new UnixStage { Pipeline = stage.Pipeline + (pipe ? 0 : 1), Clause = stage.Clause + (pipe ? 0 : 1) };
                    if ((c == '&' || c == '|') && i + 1 < text.Length && text[i + 1] == c) i++;
                    stage = next;
                }
                else word.Append(c);
            }
            return stages;
        }

        private static bool UnixAssignment(string word, Dictionary<string, string> variables)
        {
            int eq = word.IndexOf('=');
            if (eq <= 0) return false;
            for (int i = 0; i < eq; i++)
                if (!(word[i] == '_' || char.IsLetter(word[i]) || (i > 0 && char.IsDigit(word[i])))) return false;
            string name = word.Substring(0, eq), value = word.Substring(eq + 1);
            if (value.Length <= 256 && (variables.Count < 64 || variables.ContainsKey(name))) variables[name] = value;
            return true;
        }

        private static string UnixResolve(string word, Dictionary<string, string> variables)
        {
            string name = word.StartsWith("${", StringComparison.Ordinal) && word.EndsWith("}", StringComparison.Ordinal)
                ? word.Substring(2, word.Length - 3) : word.StartsWith("$", StringComparison.Ordinal) ? word.Substring(1) : "";
            string value;
            return variables.TryGetValue(name, out value) ? value : word;
        }

        private static int UnixCommand(List<string> words, Dictionary<string, string> variables)
        {
            // Only a bare assignment clause changes the enclosing shell state.
            var local = new Dictionary<string, string>();
            int assigned = 0;
            while (assigned < words.Count && UnixAssignment(words[assigned], local)) assigned++;
            if (assigned == words.Count)
            {
                foreach (var pair in local)
                    if (variables.Count < 64 || variables.ContainsKey(pair.Key)) variables[pair.Key] = pair.Value;
                return assigned;
            }
            int i = assigned;
            while (i < words.Count)
            {
                if (UnixAssignment(words[i], local)) { i++; continue; }
                string name = ExtractBasename(UnixResolve(words[i], variables));
                if (name != "sudo" && name != "env" && name != "nice" && name != "nohup" && name != "exec" &&
                    name != "command" && name != "time" && name != "stdbuf" && name != "timeout" && name != "setsid" && name != "busybox") return i;
                i++;
                while (i < words.Count && words[i].StartsWith("-", StringComparison.Ordinal))
                {
                    string option = words[i++];
                    if (option == "--") break;
                    if ((name == "command" && (option == "-v" || option == "-V")) ||
                        (name == "sudo" && (option == "--list" || option == "--validate" ||
                         (!option.StartsWith("--", StringComparison.Ordinal) && SudoShortInspection(option))))) return words.Count;
                    if (i < words.Count && UnixWrapperTakesNext(name, option)) i++;
                }
                if (name == "timeout" && i < words.Count) i++;
            }
            return i;
        }

        private static bool UnixWrapperTakesNext(string name, string option)
        {
            if (option.StartsWith("--", StringComparison.Ordinal))
            {
                string[] valued = name == "sudo" ? new[] { "--user", "--group", "--host", "--prompt", "--chdir", "--chroot", "--role", "--type", "--command-timeout", "--close-from", "--other-user" } :
                    name == "env" ? new[] { "--unset", "--chdir" } : name == "time" ? new[] { "--format", "--output" } :
                    name == "nice" ? new[] { "--adjustment" } : name == "timeout" ? new[] { "--kill-after", "--signal" } : new string[0];
                return Array.IndexOf(valued, option) >= 0;
            }
            return UnixClusterTakesNext(option, name == "sudo" ? "ughpCTrtDR" : name == "env" ? "uC" : name == "exec" ? "a" : name == "time" ? "fo" :
                name == "nice" ? "n" : name == "stdbuf" ? "ioe" : name == "timeout" ? "ks" : "");
        }

        // -u takes the next word, -nu does too, and -uroot has its value attached.
        private static bool UnixClusterTakesNext(string option, string valued)
        {
            for (int i = 1; i < option.Length; i++)
                if (valued.IndexOf(option[i]) >= 0) return i == option.Length - 1;
            return false;
        }

        private static bool IsUnixShellName(string name)
        {
            return name == "sh" || name == "bash" || name == "zsh" || name == "dash" || name == "ksh";
        }

        private static bool UnixInterpreter(string name)
        {
            return name == "sh" || name == "bash" || name == "zsh" || name == "dash" || name == "ksh" ||
                name == "perl" || name.StartsWith("python", StringComparison.Ordinal) || name == "ruby" || name == "php" || name == "node";
        }

        private static bool UnixReadsStdin(string name, List<string> words, int command)
        {
            if (!UnixInterpreter(name)) return false;
            bool stdin = false;
            for (int i = command + 1; i < words.Count; i++)
            {
                string arg = words[i];
                // Redirections (`> log`, `2>&1`, `>>log`, `&>x`) do not give the interpreter a program.
                int redirect = UnixRedirectionLength(arg);
                if (redirect > 0) { if (redirect == arg.Length) i++; continue; }
                if (arg == "--") return stdin || i + 1 == words.Count || words[i + 1] == "-" || words[i + 1] == "/dev/stdin";
                if (arg == "-" || arg == "/dev/stdin") return true;
                if (!arg.StartsWith("-", StringComparison.Ordinal)) return stdin;
                if (arg.StartsWith("--", StringComparison.Ordinal)) continue;
                // Shells take their program from -c only (-e is errexit, -x xtrace); other interpreters
                // also take it from -e/-E/-n/-p/-m/-r.
                char[] programFlags = IsUnixShellName(name) ? new[] { 'c' } : new[] { 'c', 'e', 'E', 'n', 'p', 'm', 'r' };
                if (arg.IndexOfAny(programFlags) >= 1) return false;
                if (arg.IndexOf('s') >= 1) stdin = true;
            }
            return true;
        }

        // Returns the length of a leading redirection operator (0 when the word is not a redirection).
        private static int UnixRedirectionLength(string word)
        {
            int i = 0;
            while (i < word.Length && word[i] >= '0' && word[i] <= '9') i++;
            if (i < word.Length && word[i] == '&' && i + 1 < word.Length && word[i + 1] == '>') i++;
            if (i >= word.Length || (word[i] != '>' && word[i] != '<')) return 0;
            int start = i;
            while (i < word.Length && (word[i] == '>' || word[i] == '<' || word[i] == '|')) i++;
            if (i < word.Length && word[i] == '&') i++;
            return i > start ? i : 0;
        }

        // A sudo short-option cluster is inspection-only when l or v appears before any option that takes
        // an attached value (for example -ublack runs as user "black"; its letters are a value, not flags).
        private static bool SudoShortInspection(string option)
        {
            for (int i = 1; i < option.Length; i++)
            {
                char c = option[i];
                if (c == 'l' || c == 'v') return true;
                if ("ughpCTrtDRU".IndexOf(c) >= 0) return false;
            }
            return false;
        }

        private static void RecordUnixOutputs(string name, List<string> words, int command, int clause, Dictionary<string, int> outputs)
        {
            string longOutput = name == "curl" ? "--output" : "--output-document";
            string takesValue = name == "curl" ? "dHAeuxXFTbcKmwro" : "eUtTPaoiBO";
            char outputFlag = name == "curl" ? 'o' : 'O';
            for (int i = command + 1; i < words.Count; i++)
            {
                string option = words[i], output = null;
                if (option == "--") break;
                if (option == longOutput) { if (i + 1 < words.Count) output = words[++i]; }
                else if (option.StartsWith(longOutput + "=", StringComparison.Ordinal)) output = option.Substring(longOutput.Length + 1);
                else if (option.StartsWith("--", StringComparison.Ordinal))
                {
                    bool takes = name == "curl" ? option.StartsWith("--data", StringComparison.Ordinal) || option == "--connect-timeout" : option == "--header";
                    if (takes && option.IndexOf('=') < 0 && i + 1 < words.Count) i++;
                }
                else if (option.StartsWith("-", StringComparison.Ordinal))
                    for (int j = 1; j < option.Length; j++)
                    {
                        if (takesValue.IndexOf(option[j]) < 0) continue;
                        string value = j + 1 < option.Length ? option.Substring(j + 1) : i + 1 < words.Count ? words[++i] : null;
                        if (option[j] == outputFlag) output = value;
                        break;
                    }
                if (!string.IsNullOrEmpty(output) && output != "-" && outputs.Count < 64) outputs[output] = clause;
            }
        }

        private static bool UnixLibraryToken(string text, string marker)
        {
            int start = 0;
            while (start < text.Length)
            {
                int found = text.IndexOf(marker, start, StringComparison.Ordinal);
                if (found < 0) return false;
                int end = found + marker.Length;
                if (marker.StartsWith("/", StringComparison.Ordinal) || marker.EndsWith("::", StringComparison.Ordinal) ||
                    ((found == 0 || !(char.IsLetterOrDigit(text[found - 1]) || text[found - 1] == '_')) &&
                     (end == text.Length || !(char.IsLetterOrDigit(text[end]) || text[end] == '_')))) return true;
                start = end;
            }
            return false;
        }

        private sealed class UnixScan
        {
            internal bool Fetch, Download, Reverse;
        }

        private static UnixScan ScanUnix(string text, Dictionary<string, string> variables, Dictionary<string, int> outputs, int depth)
        {
            var result = new UnixScan();
            int fetchPipeline = -1;
            foreach (UnixStage stage in UnixStages(text))
            {
                var words = stage.Words;
                int k = UnixCommand(words, variables);
                string command = k < words.Count ? UnixResolve(words[k], variables) : "";
                string name = ExtractBasename(command);
                bool fetch = name == "curl" || name == "wget" || name == "fetch";
                result.Fetch |= fetch || name == "nc" || name == "ncat" || name == "socat";
                foreach (string token in words)
                    foreach (string marker in new[] { "/dev/tcp/", "/dev/udp/", "urlopen", "urllib", "requests.get", "Net::HTTP", "LWP::", "IO::Socket" })
                        if (UnixLibraryToken(token, marker)) result.Fetch = true;
                // Conservative review pointers for syntax whose execution we do not expand.
                if (name == "alias" && words.Exists(w => w.EndsWith("=curl", StringComparison.Ordinal) || w.EndsWith("=wget", StringComparison.Ordinal)) ||
                    command.StartsWith("curl${IFS}", StringComparison.Ordinal) ||
                    (name.Contains("(){") && words.Contains("curl")) || command == @"c\url") result.Fetch = true;
                if (fetchPipeline == stage.Pipeline && UnixReadsStdin(name, words, k)) result.Download = true;
                if (fetch) fetchPipeline = stage.Pipeline;
                int earlier;
                string target = command.StartsWith("./", StringComparison.Ordinal) ? command.Substring(2) : command;
                if (outputs.TryGetValue(target, out earlier) && earlier < stage.Clause) result.Download = true;
                if ((UnixInterpreter(name) || name == "source" || name == ".") && k + 1 < words.Count &&
                    outputs.TryGetValue(words[k + 1], out earlier) && earlier < stage.Clause) result.Download = true;
                if (name == "chmod" && k + 2 < words.Count && words[k + 1] == "+x" &&
                    outputs.TryGetValue(words[k + 2], out earlier) && earlier < stage.Clause) result.Download = true;
                if (name == "curl" || name == "wget") RecordUnixOutputs(name, words, k, stage.Clause, outputs);
                if ((name == "nc" || name == "ncat") && (words.Contains("-e") || words.Contains("-c"))) result.Reverse = true;
                if (depth >= 2) continue;
                var nested = new List<string>(stage.Nested);
                bool dashC = false;
                if (name == "sh" || name == "bash" || name == "zsh" || name == "dash")
                    for (int j = k + 1; j + 1 < words.Count; j++)
                    {
                        string option = words[j];
                        // -o/+o/-O/+O and --rcfile/--init-file take a value: skip it and keep looking for -c.
                        if (option == "-o" || option == "+o" || option == "-O" || option == "+O" ||
                            option == "--rcfile" || option == "--init-file") { j++; continue; }
                        if (option.StartsWith("+", StringComparison.Ordinal)) continue;
                        if (option == "--" || !option.StartsWith("-", StringComparison.Ordinal)) break;
                        if (!option.StartsWith("--", StringComparison.Ordinal) && option.IndexOf('c') > 0)
                        { nested.Add(words[j + 1]); dashC = true; break; }
                    }
                foreach (string body in nested)
                {
                    var child = ScanUnix(body, new Dictionary<string, string>(variables), new Dictionary<string, int>(), depth + 1);
                    result.Fetch |= child.Fetch; result.Reverse |= child.Reverse; result.Download |= child.Download;
                    if (!dashC && child.Fetch && (UnixInterpreter(name) || name == "source" || name == "." || command.StartsWith("$(", StringComparison.Ordinal) || command.StartsWith("`", StringComparison.Ordinal))) result.Download = true;
                }
                if (name == "eval" && words.Exists(w => w.Contains("base64 -d"))) result.Download = true;
            }
            return result;
        }

        internal static bool HasUnixFetchToken(string text)
        {
            return ScanUnix(text, new Dictionary<string, string>(), new Dictionary<string, int>(), 0).Fetch;
        }
        internal static bool ScanPeriodicDownload(string text, Dictionary<string, string> variables, Dictionary<string, int> outputs)
        {
            var scan = ScanUnix(text, variables, outputs, 0);
            foreach (string key in new List<string>(outputs.Keys)) outputs[key] = -1;
            return scan.Download;
        }
        private static bool HasDownloadExecution(string text)
        {
            return ScanUnix(text, new Dictionary<string, string>(), new Dictionary<string, int>(), 0).Download;
        }
        private static bool HasUnixNcExecution(string text)
        {
            return ScanUnix(text, new Dictionary<string, string>(), new Dictionary<string, int>(), 0).Reverse;
        }
        internal static string ResolvePeriodicPipeVariables(string line, Dictionary<string, string> variables)
        {
            var result = new StringBuilder();
            int previousPipeline = -1;
            foreach (UnixStage stage in UnixStages(line))
            {
                if (result.Length > 0) result.Append(stage.Pipeline == previousPipeline ? " | " : "; ");
                int k = UnixCommand(stage.Words, variables);
                for (int i = 0; i < stage.Words.Count; i++)
                {
                    if (i > 0) result.Append(' ');
                    string value = i == k ? UnixResolve(stage.Words[i], variables) : stage.Words[i];
                    // Preserve arguments as single words for nested shell -c parsing.
                    if (value.IndexOfAny(new[] { ' ', ';', '|', '&' }) >= 0) result.Append("'").Append(value.Replace("'", "'\\''")).Append("'");
                    else result.Append(value);
                }
                previousPipeline = stage.Pipeline;
            }
            return result.ToString();
        }
    }
}
