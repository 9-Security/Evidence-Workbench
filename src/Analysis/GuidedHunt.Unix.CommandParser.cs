using System;
using System.Collections.Generic;
using System.Text;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        // Lexical inspection of recorded commands. Nothing is executed, expanded or resolved on this host.
        private const int MaxUnixNesting = 3;
        private const int MaxUnixCommandsPerText = 256;

        // How the arguments were written down.
        private enum UnixCommandForm
        {
            Shell,      // text typed into a shell or given to sh -c
            AuditArgv,  // arguments joined with spaces, with "..." around those that contain a space or a quote
            SudoLog,    // arguments joined with spaces, without quotes
            UnitExec    // a systemd Exec line: quotes are allowed, shell operators have no meaning
        }

        /// <summary>One program call, after wrappers such as sudo and env were removed.</summary>
        private sealed class UnixCall
        {
            internal string Program = "";
            internal string ProgramPath = "";
            internal List<string> Args = new List<string>();
            internal List<string> Reads = new List<string>();
            internal List<string> Writes = new List<string>();
            internal bool Background;
            // Calls inside a sh -c script or a substitution have a depth above 0.
            internal int Depth;
            // The working directory, when the evidence records it.
            internal string Directory = "";
        }

        private sealed class UnixHereDocument
        {
            internal string Delimiter = "";
            internal bool Quoted, StripTabs;
            internal UnixCall Call;
        }

        // Stands for a $ that was quoted or escaped, until the variables are resolved.
        private const char UnixLiteralDollar = '\uE000';

        private static List<UnixCall> ParseUnixCalls(string text, UnixCommandForm form)
        {
            bool truncated;
            return ParseUnixCalls(text, form, out truncated);
        }

        private static List<UnixCall> ParseUnixCalls(string text, UnixCommandForm form, out bool truncated)
        {
            var calls = new List<UnixCall>();
            truncated = false;
            if (string.IsNullOrEmpty(text)) return calls;
            truncated = text.Length > MaxUnixCommandInspectChars;
            if (truncated) text = text.Substring(0, MaxUnixCommandInspectChars);
            text = text.Replace(UnixLiteralDollar, '?');
            if (form == UnixCommandForm.Shell) ParseShellText(text, 0, new Dictionary<string, string>(), calls);
            else AddUnixCall(SplitUnixArguments(text, form), new UnixCall(), 0, new Dictionary<string, string>(), calls, form == UnixCommandForm.SudoLog);
            truncated |= calls.Count >= MaxUnixCommandsPerText;
            return calls;
        }

        private static List<UnixCall> ParseUnixWords(List<string> words)
        {
            var calls = new List<UnixCall>();
            AddUnixCall(words, new UnixCall(), 0, new Dictionary<string, string>(), calls, false);
            return calls;
        }

        private static List<string> SplitUnixArguments(string text, UnixCommandForm form)
        {
            var words = new List<string>();
            int i = 0;
            while (i < text.Length)
            {
                if (text[i] == ' ' || text[i] == '\t') { i++; continue; }
                char quote = text[i];
                bool quoted = form != UnixCommandForm.SudoLog && (quote == '"' || (form == UnixCommandForm.UnitExec && quote == '\''));
                var word = new StringBuilder();
                if (quoted) i++;
                while (i < text.Length)
                {
                    char c = text[i];
                    if (quoted && c == '\\' && i + 1 < text.Length && (text[i + 1] == '\\' || text[i + 1] == quote)) { word.Append(text[i + 1]); i += 2; continue; }
                    // The audit deriver writes line breaks inside an argument in this way.
                    if (quoted && form == UnixCommandForm.AuditArgv && c == '\\' && i + 1 < text.Length && (text[i + 1] == 'n' || text[i + 1] == 'r')) { word.Append(text[i + 1] == 'n' ? '\n' : '\r'); i += 2; continue; }
                    if (quoted ? c == quote : c == ' ' || c == '\t') { i++; break; }
                    word.Append(c);
                    i++;
                }
                words.Add(word.ToString());
            }
            return words;
        }

        private static void ParseShellText(string text, int depth, Dictionary<string, string> variables, List<UnixCall> calls)
        {
            var words = new List<string>();
            var call = new UnixCall();
            var nested = new List<string>();
            var hereDocuments = new Queue<UnixHereDocument>();
            var word = new StringBuilder();
            bool hasWord = false, quotedWord = false, stripTabs = false;
            string redirect = null;
            for (int i = 0; i <= text.Length; i++)
            {
                char c = i < text.Length ? text[i] : '\0';
                char next = i + 1 < text.Length ? text[i + 1] : '\0';
                bool end = i == text.Length;
                if (!end && c == '\\')
                {
                    if (i + 1 == text.Length) continue;
                    if (next != '\n') { word.Append(next == '$' ? UnixLiteralDollar : next); hasWord = true; quotedWord = true; }
                    i++;
                    continue;
                }
                if (c == '\'')
                {
                    int close = text.IndexOf('\'', i + 1);
                    if (close < 0) close = text.Length;
                    word.Append(text.Substring(i + 1, close - i - 1).Replace('$', UnixLiteralDollar));
                    hasWord = true;
                    quotedWord = true;
                    i = Math.Min(close, text.Length - 1);
                    continue;
                }
                if (c == '"')
                {
                    i++;
                    while (i < text.Length && text[i] != '"')
                    {
                        if (text[i] == '\\' && i + 1 < text.Length)
                        {
                            if ("\\\"$`\n".IndexOf(text[i + 1]) < 0) word.Append('\\');
                            word.Append(text[i + 1] == '$' ? UnixLiteralDollar : text[i + 1]);
                            i += 2;
                        }
                        else if (IsSubstitutionStart(text, i, false)) i = ReadSubstitution(text, i, word, nested);
                        else word.Append(text[i++]);
                    }
                    i = Math.Min(i, text.Length - 1);
                    hasWord = true;
                    quotedWord = true;
                    continue;
                }
                if (!end && IsSubstitutionStart(text, i, true))
                {
                    i = ReadSubstitution(text, i, word, nested) - 1;
                    hasWord = true;
                    continue;
                }
                if (c == '#' && !hasWord)
                {
                    while (i + 1 < text.Length && text[i + 1] != '\n') i++;
                    continue;
                }
                bool redirection = !end && (c == '<' || c == '>' || (c == '&' && next == '>'));
                if (redirection && word.Length > 0 && IsAllDigits(word)) { word.Length = 0; hasWord = false; }
                bool boundary = end || redirection || char.IsWhiteSpace(c) || c == ';' || c == '|' || c == '&' || c == '(' || c == ')';
                if (!boundary) { word.Append(c); hasWord = true; continue; }

                if (hasWord)
                {
                    string value = UnixResolve(word.ToString(), variables);
                    if (redirect == null) words.Add(value);
                    else if (redirect == "<<") hereDocuments.Enqueue(new UnixHereDocument { Delimiter = UnixLiteralText(value), Quoted = quotedWord, StripTabs = stripTabs, Call = call });
                    else if (redirect == "<") call.Reads.Add(value);
                    else if (redirect.StartsWith(">", StringComparison.Ordinal)) call.Writes.Add(value);
                    redirect = null;
                    word.Length = 0;
                    hasWord = false;
                }
                quotedWord = false;
                if (redirection)
                {
                    int start = i;
                    if (c == '&') i++;
                    while (i + 1 < text.Length && (text[i + 1] == '<' || text[i + 1] == '>')) i++;
                    string symbol = text.Substring(start, i - start + 1).TrimStart('&');
                    if (i + 1 < text.Length && text[i + 1] == '|') i++;
                    bool duplicate = i + 1 < text.Length && text[i + 1] == '&';
                    if (duplicate) i++;
                    stripTabs = symbol == "<<" && i + 1 < text.Length && text[i + 1] == '-';
                    if (stripTabs) i++;
                    // 2>&1 names a descriptor and <<< a string, not a file; >&file does name a file.
                    bool descriptor = duplicate && i + 1 < text.Length && (char.IsDigit(text[i + 1]) || text[i + 1] == '-');
                    redirect = symbol == "<<<" || descriptor ? "=" : symbol;
                    continue;
                }
                if (!end && c != '\n' && char.IsWhiteSpace(c)) continue;

                call.Background = c == '&' && next != '&';
                FinishShellCall(words, call, depth, variables, nested, calls);
                words = new List<string>();
                call = new UnixCall();
                nested = new List<string>();
                redirect = null;
                if (calls.Count >= MaxUnixCommandsPerText) return;
                if ((c == '&' || c == '|') && (next == c || (c == '|' && next == '&'))) i++;
                if (c == '\n')
                    while (hereDocuments.Count > 0) i = ReadHereDocument(text, i, hereDocuments.Dequeue(), depth, variables, calls);
            }
        }

        private static bool IsAllDigits(StringBuilder word)
        {
            for (int i = 0; i < word.Length; i++)
                if (word[i] < '0' || word[i] > '9') return false;
            return true;
        }

        private static bool IsSubstitutionStart(string text, int i, bool process)
        {
            if (text[i] == '`') return true;
            return i + 1 < text.Length && text[i + 1] == '(' && (text[i] == '$' || (process && (text[i] == '<' || text[i] == '>')));
        }

        // Returns the index after the substitution. Its text stays in the word and is also kept for nested inspection.
        private static int ReadSubstitution(string text, int i, StringBuilder word, List<string> nested)
        {
            bool backtick = text[i] == '`';
            int start = i, body = i + (backtick ? 1 : 2), level = 1;
            char quote = '\0';
            int j = body;
            for (; j < text.Length; j++)
            {
                char c = text[j];
                if (c == '\\' && quote != '\'') { j++; continue; }
                if (backtick) { if (c == '`') break; continue; }
                if (quote != '\0') { if (c == quote) quote = '\0'; continue; }
                if (c == '\'' || c == '"') quote = c;
                else if (c == '(') level++;
                else if (c == ')' && --level == 0) break;
            }
            j = Math.Min(j, text.Length);
            nested.Add(text.Substring(body, Math.Max(0, j - body)));
            int after = Math.Min(j + 1, text.Length);
            word.Append(text, start, after - start);
            return after;
        }

        // Returns the index of the line break before the first line after the document.
        private static int ReadHereDocument(string text, int lineBreak, UnixHereDocument document, int depth, Dictionary<string, string> variables, List<UnixCall> calls)
        {
            int start = Math.Min(lineBreak + 1, text.Length), bodyStart = start, bodyEnd = text.Length, after = text.Length - 1;
            while (start < text.Length)
            {
                int stop = text.IndexOf('\n', start);
                int lineEnd = stop < 0 ? text.Length : stop;
                string line = text.Substring(start, lineEnd - start).TrimEnd('\r');
                if ((document.StripTabs ? line.TrimStart('\t') : line) == document.Delimiter)
                {
                    bodyEnd = start;
                    after = stop < 0 ? text.Length - 1 : stop;
                    break;
                }
                if (stop < 0) break;
                start = stop + 1;
            }
            if (depth >= MaxUnixNesting || calls.Count >= MaxUnixCommandsPerText) return after;
            string body = text.Substring(bodyStart, bodyEnd - bodyStart);
            // A shell runs the text. For other programs only the substitutions in an unquoted document run.
            if (IsInteractiveShellCall(document.Call)) ParseShellText(body, depth + 1, new Dictionary<string, string>(variables), calls);
            else if (!document.Quoted)
            {
                var nested = new List<string>();
                var ignored = new StringBuilder();
                for (int i = 0; i < body.Length; i++)
                {
                    if (body[i] == '\\') { i++; continue; }
                    if (IsSubstitutionStart(body, i, false)) i = ReadSubstitution(body, i, ignored, nested) - 1;
                }
                ParseNestedShellText(nested, depth, variables, calls);
            }
            return after;
        }

        private static string UnixLiteralText(string word)
        {
            return word.Replace(UnixLiteralDollar, '$');
        }

        private static void FinishShellCall(List<string> words, UnixCall call, int depth, Dictionary<string, string> variables, List<string> nested, List<UnixCall> calls)
        {
            int first = 0;
            while (first < words.Count && IsShellKeyword(words[first])) first++;
            if (first > 0) words.RemoveRange(0, first);
            if (words.Count > 0 || call.Reads.Count > 0 || call.Writes.Count > 0) AddUnixCall(words, call, depth, variables, calls, false);
            ParseNestedShellText(nested, depth, variables, calls);
        }

        private static void ParseNestedShellText(List<string> nested, int depth, Dictionary<string, string> variables, List<UnixCall> calls)
        {
            if (depth >= MaxUnixNesting) return;
            foreach (string body in nested)
                if (calls.Count < MaxUnixCommandsPerText && body.Trim().Length > 0) ParseShellText(body, depth + 1, new Dictionary<string, string>(variables), calls);
        }

        private static bool IsShellKeyword(string word)
        {
            return word == "if" || word == "then" || word == "elif" || word == "else" || word == "while" || word == "until" ||
                word == "do" || word == "!" || word == "{" || word == "}" || word == "fi" || word == "done";
        }

        private static void AddUnixCall(List<string> words, UnixCall call, int depth, Dictionary<string, string> variables, List<UnixCall> calls, bool unquotedScript)
        {
            int k = UnixProgramIndex(words, variables);
            call.Depth = depth;
            call.Reads = call.Reads.ConvertAll(UnixLiteralText);
            call.Writes = call.Writes.ConvertAll(UnixLiteralText);
            if (k < words.Count)
            {
                call.ProgramPath = UnixLiteralText(words[k]);
                call.Program = ExtractBasename(call.ProgramPath);
                call.Args = words.GetRange(k + 1, words.Count - k - 1).ConvertAll(UnixLiteralText);
            }
            else if (call.Reads.Count == 0 && call.Writes.Count == 0) return;
            calls.Add(call);
            if (depth >= MaxUnixNesting || calls.Count >= MaxUnixCommandsPerText) return;
            string script = UnixInlineScript(call, unquotedScript);
            if (!string.IsNullOrEmpty(script)) ParseShellText(script, depth + 1, new Dictionary<string, string>(variables), calls);
        }

        // UnixCommand() knows the common wrappers; these take options with values of their own.
        private static int UnixProgramIndex(List<string> words, Dictionary<string, string> variables)
        {
            int k = 0;
            for (int round = 0; round < 8; round++)
            {
                k += UnixCommand(words.GetRange(k, words.Count - k), variables);
                if (k >= words.Count) return words.Count;
                string name = ExtractBasename(words[k]);
                string valued = name == "doas" ? "uC" : name == "xargs" ? "nPILdaEs" : name == "ionice" ? "cn" : null;
                if (valued == null) return k;
                k++;
                while (k < words.Count && words[k].Length > 1 && words[k][0] == '-')
                {
                    string option = words[k++];
                    if (option == "--") break;
                    if (UnixClusterTakesNext(option, valued)) k++;
                }
                if (k >= words.Count) return words.Count;
            }
            return k;
        }

        private static string UnixInlineScript(UnixCall call, bool unquoted)
        {
            bool su = call.Program == "su" || call.Program == "runuser";
            if (call.Program == "eval") return string.Join(" ", call.Args.ToArray());
            if (!su && !IsUnixLoginShellName(call.Program)) return null;
            for (int i = 0; i + 1 < call.Args.Count; i++)
            {
                string option = call.Args[i];
                if (!su && (option == "-o" || option == "+o" || option == "-O" || option == "+O" || option == "--rcfile" || option == "--init-file")) { i++; continue; }
                bool isOption = option.StartsWith("-", StringComparison.Ordinal) || option.StartsWith("+", StringComparison.Ordinal);
                if (!isOption) { if (su) continue; return null; }
                if (option == "--") return null;
                bool script = option == "--command" || (option[0] == '-' && option.Length > 1 && option[1] != '-' && option.IndexOf('c') > 0);
                if (!script) continue;
                // A log without quotes does not show where the script ends.
                return unquoted ? string.Join(" ", call.Args.GetRange(i + 1, call.Args.Count - i - 1).ToArray()) : call.Args[i + 1];
            }
            return null;
        }

        private static bool IsUnixLoginShellName(string name)
        {
            string shell = name.TrimStart('-');
            return IsUnixShellName(shell) || shell == "ash" || shell == "rbash" || shell == "mksh" || shell == "csh" || shell == "tcsh" || shell == "fish";
        }

        /// <summary>A shell that reads its commands from the terminal or standard input: no script, no -c.</summary>
        private static bool IsInteractiveShellCall(UnixCall call)
        {
            return IsUnixLoginShellName(call.Program) && UnixInlineScript(call, false) == null && !call.Args.Contains("--version") && !call.Args.Contains("--help") &&
                !call.Args.Exists(a => a == "--command" || (a.Length > 1 && a[0] == '-' && a[1] != '-' && a[1] != 'o' && a[1] != 'O' && a.IndexOf('c') > 0)) &&
                UnixOperands(call).TrueForAll(o => o == "-" || o.StartsWith("+", StringComparison.Ordinal));
        }

        // The short options that take a value, for the programs whose arguments the rules look at.
        private static string UnixValueOptions(string program)
        {
            switch (program)
            {
                case "grep": case "egrep": case "fgrep": return "efmABCdD";
                case "sed": return "efl";
                case "awk": case "gawk": case "mawk": return "Fvfei";
                case "cut": return "bcdf";
                case "head": return "nc";
                case "tail": return "ncs";
                case "cp": case "mv": case "ln": return "tS";
                case "install": return "tSmgo";
                case "od": return "AjNSt";
                case "xxd": return "clsog";
                case "hexdump": return "enfs";
                case "strings": return "ntesTU";
                case "base64": return "w";
                case "nl": return "bdfhilnsvw";
                case "more": return "n";
                case "less": return "bhjkopPtTxyz";
                case "tar": return "fCTXbHgKLNVI";
                case "rsync": return "efMBT";
                case "scp": return "cFiJloPSDX";
                case "vi": case "vim": case "view": return "cuUTsSwW";
                case "nano": return "rTQosXYC";
                case "shred": return "ns";
                case "systemctl": return "tpPHMnso";
                case "pkill": return "dgGPstuUFr";
                case "killall": return "suoyZn";
                case "restic": return "rpo";
                case "wget": return "eUtTPaoiBOQlDAIRXw";
                case "curl": return "dHAeuxXFTbcKmwroECDPQtUyYz";
                case "su": case "runuser": return "cgGsTwu";
                case "sudo": return "ughpCTrtDRU";
                case "perl": case "ruby": return "eEIMm";
                default: return IsUnixLoginShellName(program) ? "oO" : program.StartsWith("python", StringComparison.Ordinal) ? "cmWXQ" : "";
            }
        }

        private static readonly string[] UnixLongValueOptions = {
            "--target-directory", "--suffix", "--expression", "--file", "--regexp", "--lines", "--bytes", "--max-count", "--mode", "--owner", "--group",
            "--field-separator", "--assign", "--delimiter", "--fields", "--characters", "--exclude", "--exclude-from", "--files-from", "--directory", "--rsh",
            "--signal", "--host", "--machine", "--type", "--property", "--state", "--output", "--output-document", "--repo", "--iterations", "--size",
            "--rcfile", "--init-file", "--command", "--shell", "--target", "--directory-prefix", "--output-dir", "--job-mode", "--root", "--image", "--kill-who", "--kill-whom", "--message" };

        /// <summary>The arguments that are neither options nor values of options. The values and the options are added to the other lists.</summary>
        private static List<string> UnixOperands(UnixCall call, List<KeyValuePair<string, string>> values = null, List<string> options = null)
        {
            var result = new List<string>();
            string valued = UnixValueOptions(call.Program);
            bool kill = call.Program == "pkill" || call.Program == "killall";
            for (int i = 0; i < call.Args.Count; i++)
            {
                string arg = call.Args[i], next = i + 1 < call.Args.Count ? call.Args[i + 1] : null;
                if (arg == "--") { result.AddRange(call.Args.GetRange(i + 1, call.Args.Count - i - 1)); break; }
                // An empty argument can be a search pattern, so it keeps its place.
                if (arg.Length < 2 || arg[0] != '-') { result.Add(arg); continue; }
                if (options != null) options.Add(arg);
                string name = null, value = null;
                if (arg.StartsWith("--", StringComparison.Ordinal))
                {
                    int eq = arg.IndexOf('=');
                    name = eq > 0 ? arg.Substring(0, eq) : arg;
                    if (eq > 0) value = arg.Substring(eq + 1);
                    else if (next != null && (Array.IndexOf(UnixLongValueOptions, arg) >= 0 || (call.Program == "sudo" && UnixWrapperTakesNext("sudo", arg)))) { value = next; i++; }
                }
                else if (kill && IsSignalOption(arg)) { name = "--signal"; value = arg.Substring(1); }
                else
                {
                    int at = 1;
                    while (at < arg.Length && valued.IndexOf(arg[at]) < 0) at++;
                    if (at == arg.Length) continue;
                    name = "-" + arg[at];
                    if (at + 1 < arg.Length) value = arg.Substring(at + 1);
                    else if (next != null) { value = next; i++; }
                }
                if (values != null && value != null) values.Add(new KeyValuePair<string, string>(name, value));
            }
            return result;
        }

        // -9, -HUP or -SIGHUP
        private static bool IsSignalOption(string arg)
        {
            bool digits = true, upper = arg.Length > 3;
            for (int i = 1; i < arg.Length; i++)
            {
                bool digit = arg[i] >= '0' && arg[i] <= '9';
                digits &= digit;
                upper &= digit || (arg[i] >= 'A' && arg[i] <= 'Z');
            }
            return digits || upper;
        }

        private static string UnixOptionValue(List<KeyValuePair<string, string>> values, params string[] names)
        {
            foreach (var value in values)
                if (Array.IndexOf(names, value.Key) >= 0) return value.Value;
            return null;
        }

        /// <summary>The operands without the search pattern of grep or the program text of sed and awk.</summary>
        private static List<string> UnixFileOperands(UnixCall call, List<KeyValuePair<string, string>> values, List<string> options = null)
        {
            List<string> operands = UnixOperands(call, values, options);
            bool first = Array.IndexOf(new[] { "grep", "egrep", "fgrep", "sed", "awk", "gawk", "mawk" }, call.Program) >= 0;
            if (first && operands.Count > 0 && UnixOptionValue(values, "-e", "-f", "--regexp", "--file", "--expression") == null) operands.RemoveAt(0);
            operands.RemoveAll(o => o.Length == 0);
            return operands;
        }

        private static bool HasUnixFlag(UnixCall call, string shortFlags, params string[] longOptions)
        {
            foreach (string arg in call.Args)
            {
                if (arg == "--") return false;
                if (arg.StartsWith("--", StringComparison.Ordinal)) { if (Array.IndexOf(longOptions, arg) >= 0) return true; }
                else if (arg.Length > 1 && arg[0] == '-' && arg.IndexOfAny(shortFlags.ToCharArray()) > 0) return true;
            }
            return false;
        }

        /// <summary>The files a call writes, for the programs that name their target on the command line.</summary>
        private static List<string> UnixWriteTargets(UnixCall call)
        {
            var targets = new List<string>(call.Writes);
            var values = new List<KeyValuePair<string, string>>();
            var options = new List<string>();
            List<string> operands = UnixFileOperands(call, values, options);
            switch (call.Program)
            {
                case "tee":
                    targets.AddRange(operands);
                    break;
                case "sed":
                    if (options.Exists(a => a.StartsWith("--in-place", StringComparison.Ordinal) ||
                        (a.StartsWith("-", StringComparison.Ordinal) && !a.StartsWith("--", StringComparison.Ordinal) && IsSedInPlace(a)))) targets.AddRange(operands);
                    break;
                case "dd":
                    foreach (string arg in call.Args)
                        if (arg.StartsWith("of=", StringComparison.Ordinal)) targets.Add(arg.Substring(3));
                    break;
                case "wget":
                    string document = UnixOptionValue(values, "-O", "--output-document"), prefix = UnixOptionValue(values, "-P", "--directory-prefix");
                    if (document != null) targets.Add(document);
                    else if (prefix != null) foreach (string url in operands) targets.Add(prefix + "/" + ExtractBasename(url));
                    break;
                case "curl":
                    string folder = UnixOptionValue(values, "--output-dir");
                    foreach (var value in values)
                        if (value.Key == "-o" || value.Key == "--output") targets.Add(folder == null ? value.Value : folder + "/" + value.Value);
                    break;
                case "cp":
                case "mv":
                case "install":
                case "ln":
                    string directory = UnixOptionValue(values, "-t", "--target-directory", "--target");
                    if (directory == null)
                    {
                        if (operands.Count < 2) break;
                        directory = operands[operands.Count - 1];
                        operands.RemoveAt(operands.Count - 1);
                        targets.Add(directory);
                    }
                    // The destination may be a folder; the lexer cannot know.
                    bool parents = call.Program == "cp" && options.Contains("--parents");
                    foreach (string source in operands) targets.Add(directory.TrimEnd('/') + "/" + (parents ? source : ExtractBasename(source)));
                    break;
            }
            return targets;
        }

        // -i, -i.bak, -Ei or -ni, but not -e 's/i/x/' written as one word.
        private static bool IsSedInPlace(string option)
        {
            for (int i = 1; i < option.Length; i++)
            {
                if (option[i] == 'i') return true;
                if ("nErsuz".IndexOf(option[i]) < 0) return false;
            }
            return false;
        }

        /// <summary>Removes empty, . and .. parts. A relative path is completed when the working directory is known.</summary>
        private static string NormalizeUnixPath(string path, string directory)
        {
            string value = path ?? "";
            if (value.Length == 0) return value;
            if (value[0] != '/' && value[0] != '~' && value[0] != '$' && directory.StartsWith("/", StringComparison.Ordinal)) value = directory + "/" + value;
            bool absolute = value[0] == '/';
            var parts = new List<string>();
            foreach (string part in value.Split('/'))
            {
                if (part.Length == 0 || part == ".") continue;
                if (part == ".." && parts.Count > 0 && parts[parts.Count - 1] != "..") parts.RemoveAt(parts.Count - 1);
                else if (part != ".." || !absolute) parts.Add(part);
            }
            return (absolute ? "/" : "") + string.Join("/", parts.ToArray());
        }
    }
}
