using System;
using System.Collections.Generic;
using System.Text;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        private const int MaxUnixCommandInspectChars = 4096;

        private static readonly string[] UnixStagingPrefixes = new string[]
        {
            "/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/private/tmp/"
        };

        private static readonly string[] ShellPipeTargets = new string[]
        {
            "| sh", "|sh", "| bash", "|bash", "| /bin/sh", "|/bin/sh", "| /bin/bash", "|/bin/bash"
        };

        private static readonly char[] ShellTokenSeparators = new char[]
        {
            ' ', '\t', '\r', '\n', ';', '&', '|', '(', ')', '"', '\''
        };

        private static readonly string[] HistoryDeleteVerbs = new string[]
        {
            "rm", "shred", "truncate", "unlink", "srm"
        };

        internal static bool IsUnixAbsolutePath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            string p = path.Trim();
            return p.Length > 0 && p[0] == '/';
        }

        internal static bool IsUnixStagingPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            string p = path.Trim();
            if (p.Length == 0 || LooksLikeWindowsPath(p)) return false;

            for (int i = 0; i < UnixStagingPrefixes.Length; i++)
            {
                if (p.StartsWith(UnixStagingPrefixes[i], StringComparison.Ordinal))
                    return true;
            }

            string[] segments = p.Split('/');
            for (int i = 0; i < segments.Length; i++)
            {
                string seg = segments[i];
                if (seg.Length == 0 || seg == "." || seg == "..") continue;
                if (i > 0 && i + 1 < segments.Length &&
                    string.Equals(seg, ".well-known", StringComparison.Ordinal))
                    continue;
                if (IsAllowedXdgLocalSegment(segments, i)) continue;
                if (seg[0] == '.') return true;
            }
            return false;
        }

        internal static bool IsUnixStagingDirectory(string dirPath)
        {
            if (string.IsNullOrWhiteSpace(dirPath)) return false;
            string p = dirPath.Trim();
            if (p.Length == 0 || LooksLikeWindowsPath(p)) return false;
            if (p[p.Length - 1] != '/') p = p + "/";
            return IsUnixStagingPath(p);
        }

        internal static string MatchSuspiciousUnixCommand(string commandLine)
        {
            if (string.IsNullOrEmpty(commandLine)) return null;
            string cmd = commandLine.Length > MaxUnixCommandInspectChars
                ? commandLine.Substring(0, MaxUnixCommandInspectChars)
                : commandLine;
            cmd = cmd.Replace('\t', ' ');
            if (string.IsNullOrWhiteSpace(cmd)) return null;

            // 1. reverse-shell
            if (cmd.IndexOf("/dev/tcp/", StringComparison.Ordinal) >= 0 ||
                cmd.IndexOf("/dev/udp/", StringComparison.Ordinal) >= 0 ||
                HasUnixNcExecution(cmd) ||
                ContainsCommandToken(cmd, "bash -i >&", StringComparison.Ordinal) ||
                ContainsCommandToken(cmd, "sh -i >&", StringComparison.Ordinal) ||
                ContainsCommandToken(cmd, "socat exec:", StringComparison.OrdinalIgnoreCase) ||
                ContainsCommandToken(cmd, "socat tcp", StringComparison.OrdinalIgnoreCase) ||
                (ContainsCommandToken(cmd, "mkfifo", StringComparison.Ordinal) &&
                 ContainsCommandToken(cmd, "nc ", StringComparison.Ordinal)) ||
                ((ContainsCommandToken(cmd, "python -c", StringComparison.Ordinal) ||
                  ContainsCommandToken(cmd, "python3 -c", StringComparison.Ordinal) ||
                  ContainsCommandToken(cmd, "python2 -c", StringComparison.Ordinal)) &&
                 cmd.IndexOf("socket", StringComparison.Ordinal) >= 0) ||
                (ContainsCommandToken(cmd, "perl -e", StringComparison.Ordinal) &&
                 cmd.IndexOf("socket", StringComparison.Ordinal) >= 0) ||
                (ContainsCommandToken(cmd, "php -r", StringComparison.Ordinal) &&
                 cmd.IndexOf("fsockopen", StringComparison.Ordinal) >= 0))
            {
                return "reverse-shell";
            }

            // 2. download-exec
            if (HasDownloadExecution(cmd)) return "download-exec";
            if ((ContainsCommandToken(cmd, "base64 -d", StringComparison.Ordinal) &&
                 ContainsShellPipeTarget(cmd)) ||
                (ContainsCommandToken(cmd, "chmod +x", StringComparison.Ordinal) &&
                 ContainsUnixStagingPathToken(cmd)))
            {
                return "download-exec";
            }

            // 3. history-tamper (requires an explicit modifying action)
            if (HasHistoryTamperAction(cmd, 0))
                return "history-tamper";

            // 4. log-tamper (destructive operations on /var/log/)
            if ((ContainsCommandToken(cmd, "shred ", StringComparison.Ordinal) &&
                 cmd.IndexOf("/var/log/", StringComparison.Ordinal) >= 0) ||
                HasLogRedirection(cmd, 0) ||
                (ContainsCommandToken(cmd, "truncate ", StringComparison.Ordinal) &&
                 cmd.IndexOf("/var/log/", StringComparison.Ordinal) >= 0))
            {
                return "log-tamper";
            }

            // 5. journal-vacuum (lowered to Low in GH-UNIX-ANTIFOR-001 unless paired with tampering)
            if (ContainsCommandToken(cmd, "journalctl --vacuum", StringComparison.Ordinal) ||
                ContainsCommandToken(cmd, "journalctl --rotate", StringComparison.Ordinal))
            {
                return "journal-vacuum";
            }

            return null;
        }

        internal static bool HasHistControlIgnoreSpace(string commandLine)
        {
            if (string.IsNullOrEmpty(commandLine)) return false;
            string cmd = commandLine.Length > MaxUnixCommandInspectChars
                ? commandLine.Substring(0, MaxUnixCommandInspectChars)
                : commandLine;
            return HasHistControlIgnoreSpaceInner(cmd, 0);
        }

        private static bool HasHistControlIgnoreSpaceInner(string cmd, int depth)
        {
            List<string> clauses = SplitShellClauses(cmd);
            for (int i = 0; i < clauses.Count; i++)
            {
                ShellTokens tokens = TokenizeShellClause(clauses[i]);
                for (int t = 0; t < tokens.Count; t++)
                {
                    string key;
                    string val;
                    if (TryParseEnvAssignment(tokens[t], out key, out val) &&
                        string.Equals(key, "HISTCONTROL", StringComparison.Ordinal))
                    {
                        string[] parts = val.Split(':');
                        for (int p = 0; p < parts.Length; p++)
                        {
                            if (string.Equals(parts[p], "ignorespace", StringComparison.Ordinal))
                                return true;
                        }
                    }
                }
                if (depth < 2)
                {
                    string nested = TryExtractShellDashCScript(tokens);
                    if (!string.IsNullOrEmpty(nested) && HasHistControlIgnoreSpaceInner(nested, depth + 1))
                        return true;
                }
            }
            return false;
        }

        private static bool HasHistoryTamperAction(string cmd, int depth)
        {
            List<string> clauses = SplitShellClauses(cmd);
            for (int i = 0; i < clauses.Count; i++)
            {
                ShellTokens tokens = TokenizeShellClause(clauses[i]);
                if (tokens.Count == 0) continue;
                if (ClauseHasHistoryTamper(tokens)) return true;
                if (depth < 2)
                {
                    string nested = TryExtractShellDashCScript(tokens);
                    if (!string.IsNullOrEmpty(nested) && HasHistoryTamperAction(nested, depth + 1))
                        return true;
                }
            }
            return false;
        }

        private static bool ClauseHasHistoryTamper(ShellTokens tokens)
        {
            // 1. Redirection (>, >>, 1>, 1>>, &>, &>>) whose immediate target is a history file.
            for (int i = 0; i + 1 < tokens.Count; i++)
            {
                if (tokens.Operators.Contains(i) && IsOutputRedirectionOperator(tokens[i]) && IsHistoryFileTarget(tokens[i + 1]))
                    return true;
            }

            // 2. Leading env assignments (HISTFILE=/dev/null, HISTSIZE=0, HISTFILESIZE=0).
            int idx = 0;
            while (idx < tokens.Count)
            {
                string key;
                string val;
                if (!TryParseEnvAssignment(tokens[idx], out key, out val)) break;
                if (IsHistoryTamperEnvAssignment(key, val)) return true;
                idx++;
            }

            // 3. Unwrap leading wrappers (sudo, command, builtin, exec, nohup, nice, env).
            bool wrapperHadTamperEnv = false;
            idx = SkipShellCommandWrappers(tokens, idx, ref wrapperHadTamperEnv);
            if (wrapperHadTamperEnv) return true;
            if (idx >= tokens.Count) return false;

            string verb = ExtractBasename(tokens[idx]);

            // 4. export / declare / typeset / local env assignments.
            if (verb == "export" || verb == "declare" || verb == "typeset" || verb == "local")
            {
                for (int i = idx + 1; i < tokens.Count; i++)
                {
                    string key;
                    string val;
                    if (TryParseEnvAssignment(tokens[i], out key, out val) &&
                        IsHistoryTamperEnvAssignment(key, val))
                        return true;
                }
                return false;
            }

            // 5. unset HISTFILE.
            if (verb == "unset")
            {
                for (int i = idx + 1; i < tokens.Count; i++)
                {
                    if (string.Equals(tokens[i], "HISTFILE", StringComparison.Ordinal))
                        return true;
                }
                return false;
            }

            // 6. rm / shred / truncate / unlink / srm targeting a history file.
            if (IsInArrayOrdinal(HistoryDeleteVerbs, verb))
            {
                bool afterDoubleDash = false;
                for (int i = idx + 1; i < tokens.Count; i++)
                {
                    string tok = tokens[i];
                    if (tokens.Operators.Contains(i) && IsOutputRedirectionOperator(tok)) { i++; continue; }
                    if (!afterDoubleDash && tok == "--") { afterDoubleDash = true; continue; }
                    if (!afterDoubleDash && tok.Length > 1 && tok[0] == '-') continue;
                    if (IsHistoryFileTarget(tok)) return true;
                }
                return false;
            }

            // 7. ln -s* /dev/null <history> or cp /dev/null <history>.
            if (verb == "ln" || verb == "cp")
            {
                bool symbolic = (verb == "cp");
                bool hasDevNull = false;
                bool hasHistory = false;
                bool afterDoubleDash = false;
                for (int i = idx + 1; i < tokens.Count; i++)
                {
                    string tok = tokens[i];
                    if (tokens.Operators.Contains(i) && IsOutputRedirectionOperator(tok)) { i++; continue; }
                    if (!afterDoubleDash && tok == "--") { afterDoubleDash = true; continue; }
                    if (!afterDoubleDash && tok.Length > 1 && tok[0] == '-')
                    {
                        if (verb == "ln" && (tok == "--symbolic" || (tok[1] != '-' && tok.IndexOf('s') > 0)))
                            symbolic = true;
                        continue;
                    }
                    if (string.Equals(tok, "/dev/null", StringComparison.Ordinal)) hasDevNull = true;
                    else if (IsHistoryFileTarget(tok)) hasHistory = true;
                }
                return symbolic && hasDevNull && hasHistory;
            }

            // 8. history -c or history -w /dev/null.
            if (verb == "history")
            {
                bool hasW = false;
                bool hasDevNull = false;
                for (int i = idx + 1; i < tokens.Count; i++)
                {
                    string tok = tokens[i];
                    if (tok.Length > 1 && tok[0] == '-' && tok[1] != '-')
                    {
                        if (tok.IndexOf('c') > 0) return true;
                        if (tok.IndexOf('w') > 0) hasW = true;
                    }
                    else if (string.Equals(tok, "/dev/null", StringComparison.Ordinal))
                    {
                        hasDevNull = true;
                    }
                }
                return hasW && hasDevNull;
            }

            // 9. set +o history.
            if (verb == "set")
            {
                for (int i = idx + 1; i + 1 < tokens.Count; i++)
                {
                    if (tokens[i] == "+o" && tokens[i + 1] == "history")
                        return true;
                }
            }
            return false;
        }

        private static bool IsHistoryTamperEnvAssignment(string key, string val)
        {
            if (key == "HISTFILE") return val == "/dev/null";
            if (key == "HISTSIZE" || key == "HISTFILESIZE") return val == "0";
            return false;
        }

        private static bool IsHistoryFileTarget(string token)
        {
            if (string.IsNullOrWhiteSpace(token)) return false;
            string t = token.Trim();
            return t.IndexOf("_history", StringComparison.OrdinalIgnoreCase) >= 0 ||
                t.IndexOf("$HISTFILE", StringComparison.Ordinal) >= 0 ||
                t.IndexOf("${HISTFILE}", StringComparison.Ordinal) >= 0 ||
                string.Equals(t, ".history", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(t, "~/.history", StringComparison.OrdinalIgnoreCase) ||
                t.EndsWith("/.history", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsOutputRedirectionOperator(string token)
        {
            return token == ">" || token == ">>" || token == "1>" ||
                token == "1>>" || token == "&>" || token == "&>>";
        }

        private static int SkipShellCommandWrappers(List<string> tokens, int idx, ref bool sawTamperEnv)
        {
            while (idx < tokens.Count)
            {
                string verb = ExtractBasename(tokens[idx]);
                if (verb == "sudo")
                {
                    idx++;
                    while (idx < tokens.Count && tokens[idx].Length > 1 && tokens[idx][0] == '-')
                    {
                        string flag = tokens[idx++];
                        if ((flag == "-u" || flag == "-g" || flag == "-C" || flag == "-h" || flag == "-p") &&
                            idx < tokens.Count)
                            idx++;
                    }
                    continue;
                }
                if (verb == "command" || verb == "builtin" || verb == "exec" || verb == "nohup")
                {
                    idx++;
                    while (idx < tokens.Count && tokens[idx].Length > 1 && tokens[idx][0] == '-') idx++;
                    continue;
                }
                if (verb == "nice")
                {
                    idx++;
                    if (idx < tokens.Count && tokens[idx] == "-n") idx += 2;
                    continue;
                }
                if (verb == "env")
                {
                    idx++;
                    while (idx < tokens.Count)
                    {
                        string k;
                        string v;
                        if (tokens[idx].Length > 1 && tokens[idx][0] == '-') { idx++; continue; }
                        if (TryParseEnvAssignment(tokens[idx], out k, out v))
                        {
                            if (IsHistoryTamperEnvAssignment(k, v)) sawTamperEnv = true;
                            idx++;
                            continue;
                        }
                        break;
                    }
                    continue;
                }
                break;
            }
            return idx;
        }

        private static string TryExtractShellDashCScript(List<string> tokens)
        {
            int idx = 0;
            while (idx < tokens.Count)
            {
                string k;
                string v;
                if (!TryParseEnvAssignment(tokens[idx], out k, out v)) break;
                idx++;
            }
            bool ignoredEnv = false;
            idx = SkipShellCommandWrappers(tokens, idx, ref ignoredEnv);
            if (idx >= tokens.Count) return null;

            string verb = ExtractBasename(tokens[idx]);
            if (verb != "sh" && verb != "bash" && verb != "zsh" &&
                verb != "dash" && verb != "ksh" && verb != "ash")
                return null;

            for (int i = idx + 1; i + 1 < tokens.Count; i++)
            {
                string tok = tokens[i];
                if (tok.Length > 1 && tok[0] == '-' && tok[1] != '-' && tok.IndexOf('c') > 0)
                    return tokens[i + 1];
            }
            return null;
        }

        private static List<string> SplitShellClauses(string cmd)
        {
            var clauses = new List<string>();
            if (string.IsNullOrEmpty(cmd)) return clauses;

            var current = new StringBuilder();
            bool inSingle = false;
            bool inDouble = false;
            bool escaped = false;

            for (int i = 0; i < cmd.Length; i++)
            {
                char ch = cmd[i];
                if (escaped) { current.Append(ch); escaped = false; continue; }
                if (ch == '\\' && !inSingle) { current.Append(ch); escaped = true; continue; }
                if (ch == '\'' && !inDouble) { inSingle = !inSingle; current.Append(ch); continue; }
                if (ch == '"' && !inSingle) { inDouble = !inDouble; current.Append(ch); continue; }
                if (!inSingle && !inDouble)
                {
                    if (ch == ';' || ch == '\n' || ch == '\r') { FlushClause(clauses, current); continue; }
                    if (ch == '|')
                    {
                        if (i + 1 < cmd.Length && cmd[i + 1] == '|') i++;
                        FlushClause(clauses, current);
                        continue;
                    }
                    if (ch == '&')
                    {
                        if (i + 1 < cmd.Length && cmd[i + 1] == '&') { i++; FlushClause(clauses, current); continue; }
                        bool partOfRedir = (i > 0 && (cmd[i - 1] == '>' || cmd[i - 1] == '<')) ||
                            (i + 1 < cmd.Length && cmd[i + 1] == '>');
                        if (!partOfRedir) { FlushClause(clauses, current); continue; }
                    }
                }
                current.Append(ch);
            }
            FlushClause(clauses, current);
            return clauses;
        }

        private static void FlushClause(List<string> clauses, StringBuilder current)
        {
            string value = current.ToString().Trim();
            if (value.Length > 0) clauses.Add(value);
            current.Length = 0;
        }

        private sealed class ShellTokens : List<string>
        {
            public readonly HashSet<int> Operators = new HashSet<int>();
        }

        private static ShellTokens TokenizeShellClause(string clause)
        {
            var tokens = new ShellTokens();
            if (string.IsNullOrEmpty(clause)) return tokens;

            var current = new StringBuilder();
            bool inSingle = false;
            bool inDouble = false;
            bool escaped = false;
            bool hasToken = false;

            for (int i = 0; i < clause.Length; i++)
            {
                char ch = clause[i];
                if (escaped) { current.Append(ch); hasToken = true; escaped = false; continue; }
                if (ch == '\\' && !inSingle) { escaped = true; continue; }
                if (ch == '\'' && !inDouble) { inSingle = !inSingle; hasToken = true; continue; }
                if (ch == '"' && !inSingle) { inDouble = !inDouble; hasToken = true; continue; }
                if (!inSingle && !inDouble)
                {
                    if (ch == ' ' || ch == '\t')
                    {
                        if (hasToken) { tokens.Add(current.ToString()); current.Length = 0; hasToken = false; }
                        continue;
                    }
                    if (ch == '>')
                    {
                        string prefix = current.ToString();
                        if (prefix == "1" || prefix == "2" || prefix == "&")
                        {
                            current.Length = 0;
                            hasToken = false;
                        }
                        else
                        {
                            if (hasToken) { tokens.Add(prefix); current.Length = 0; hasToken = false; }
                            prefix = "";
                        }
                        tokens.Operators.Add(tokens.Count);
                        if (i + 1 < clause.Length && clause[i + 1] == '>') { tokens.Add(prefix + ">>"); i++; }
                        else tokens.Add(prefix + ">");
                        continue;
                    }
                }
                current.Append(ch);
                hasToken = true;
            }
            if (hasToken) tokens.Add(current.ToString());
            return tokens;
        }

        private static bool TryParseEnvAssignment(string token, out string key, out string val)
        {
            key = "";
            val = "";
            if (string.IsNullOrEmpty(token)) return false;
            int eq = token.IndexOf('=');
            if (eq <= 0) return false;
            for (int i = 0; i < eq; i++)
            {
                char c = token[i];
                bool valid = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' ||
                    (i > 0 && c >= '0' && c <= '9');
                if (!valid) return false;
            }
            key = token.Substring(0, eq);
            val = token.Substring(eq + 1);
            return true;
        }

        private static bool IsAllowedXdgLocalSegment(string[] segments, int index)
        {
            if (segments == null || index < 0 || index >= segments.Length) return false;
            if (!string.Equals(segments[index], ".local", StringComparison.Ordinal)) return false;
            if (!IsHomePrefixBefore(segments, index)) return false;

            if (index + 2 < segments.Length &&
                string.Equals(segments[index + 1], "bin", StringComparison.Ordinal))
                return true;

            return index + 3 < segments.Length &&
                string.Equals(segments[index + 1], "share", StringComparison.Ordinal) &&
                string.Equals(segments[index + 2], "flatpak", StringComparison.Ordinal);
        }

        private static bool IsHomePrefixBefore(string[] segments, int localIndex)
        {
            if (localIndex == 1 && segments[0] == "~") return true;
            if (localIndex == 2 && segments[0].Length == 0 && segments[1] == "root") return true;
            if (localIndex == 3 && segments[0].Length == 0)
            {
                if ((segments[1] == "home" || segments[1] == "Users") &&
                    segments[2].Length > 0 && segments[2][0] != '.')
                    return true;
                if (segments[1] == "var" && segments[2] == "root")
                    return true;
            }
            return false;
        }

        private static bool IsWebShellRequestTarget(string requestTarget)
        {
            if (string.IsNullOrWhiteSpace(requestTarget)) return false;
            string target = requestTarget.Trim();
            int hashIdx = target.IndexOf('#');
            if (hashIdx >= 0) target = target.Substring(0, hashIdx);

            int qIdx = target.IndexOf('?');
            string pathPart = qIdx >= 0 ? target.Substring(0, qIdx) : target;
            string queryPart = qIdx >= 0 ? target.Substring(qIdx + 1) : "";

            if (queryPart.Length > 0)
            {
                string[] pairs = queryPart.Split('&');
                for (int i = 0; i < pairs.Length; i++)
                {
                    string pair = pairs[i];
                    if (pair.StartsWith("cmd=", StringComparison.OrdinalIgnoreCase) ||
                        pair.StartsWith("exec=", StringComparison.OrdinalIgnoreCase) ||
                        pair.StartsWith("command=", StringComparison.OrdinalIgnoreCase) ||
                        pair.StartsWith("c=", StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }

            if (target.IndexOf("passthru", StringComparison.OrdinalIgnoreCase) >= 0 ||
                target.IndexOf("shell_exec", StringComparison.OrdinalIgnoreCase) >= 0 ||
                target.IndexOf("system(", StringComparison.OrdinalIgnoreCase) >= 0 ||
                target.IndexOf("system%28", StringComparison.OrdinalIgnoreCase) >= 0 ||
                target.IndexOf("eval(", StringComparison.OrdinalIgnoreCase) >= 0 ||
                target.IndexOf("eval%28", StringComparison.OrdinalIgnoreCase) >= 0 ||
                target.IndexOf("base64_decode", StringComparison.OrdinalIgnoreCase) >= 0)
                return true;

            bool hasScriptExtension =
                pathPart.EndsWith(".php", StringComparison.OrdinalIgnoreCase) ||
                pathPart.EndsWith(".jsp", StringComparison.OrdinalIgnoreCase) ||
                pathPart.EndsWith(".aspx", StringComparison.OrdinalIgnoreCase) ||
                pathPart.EndsWith(".cgi", StringComparison.OrdinalIgnoreCase);

            return hasScriptExtension &&
                (pathPart.IndexOf("/uploads/", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 pathPart.IndexOf("/upload/", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 pathPart.IndexOf("/images/", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 pathPart.IndexOf("/tmp/", StringComparison.OrdinalIgnoreCase) >= 0 ||
                 pathPart.IndexOf("/wp-content/uploads/", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private static string ExtractBasename(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return "";
            string p = path.Trim().TrimEnd('/', '\\');
            if (p.Length == 0) return "";
            int slash = p.LastIndexOf('/');
            int bslash = p.LastIndexOf('\\');
            int idx = slash > bslash ? slash : bslash;
            return idx >= 0 ? p.Substring(idx + 1) : p;
        }

        private static bool IsInArrayOrdinal(string[] items, string value)
        {
            for (int i = 0; i < items.Length; i++)
            {
                if (string.Equals(items[i], value, StringComparison.Ordinal)) return true;
            }
            return false;
        }

        private static bool LooksLikeWindowsPath(string path)
        {
            if (path.StartsWith("\\\\", StringComparison.Ordinal)) return true;
            return path.Length >= 3 &&
                ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) &&
                path[1] == ':' && (path[2] == '\\' || path[2] == '/');
        }

        private static bool ContainsCommandToken(string text, string token, StringComparison comparison)
        {
            if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(token)) return false;
            int searchFrom = 0;
            while (searchFrom <= text.Length - token.Length)
            {
                int idx = text.IndexOf(token, searchFrom, comparison);
                if (idx < 0) return false;
                if (idx == 0 || !IsWordChar(text[idx - 1])) return true;
                searchFrom = idx + 1;
            }
            return false;
        }

        private static bool ContainsShellPipeTarget(string text)
        {
            text = System.Text.RegularExpressions.Regex.Replace(text, @"\|\s*", "| ");
            // Recognize a bounded, literal shell assignment used as the pipe command (no evaluation).
            var assignment = System.Text.RegularExpressions.Regex.Match(text,
                @"^\s*(?<name>[A-Za-z_][A-Za-z0-9_]*)=(?<shell>sh|bash|dash|zsh);\s*");
            if (assignment.Success && System.Text.RegularExpressions.Regex.IsMatch(text.Substring(assignment.Length),
                @"\|\s*\$" + assignment.Groups["name"].Value + @"(?:\s|$)")) return true;
            for (int i = 0; i < ShellPipeTargets.Length; i++)
            {
                string target = ShellPipeTargets[i];
                int searchFrom = 0;
                while (searchFrom <= text.Length - target.Length)
                {
                    int idx = text.IndexOf(target, searchFrom, StringComparison.Ordinal);
                    if (idx < 0) break;
                    int after = idx + target.Length;
                    if (after >= text.Length || !IsWordChar(text[after])) return true;
                    searchFrom = idx + 1;
                }
            }
            return false;
        }

        private static bool ContainsUnixStagingPathToken(string cmd)
        {
            string[] tokens = cmd.Split(ShellTokenSeparators, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < tokens.Length; i++)
            {
                if (IsUnixStagingPath(tokens[i])) return true;
            }
            return false;
        }

        private static bool IsWordChar(char ch)
        {
            return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                (ch >= '0' && ch <= '9') || ch == '_';
        }

        private static bool IsTruthyDetailFlag(string value)
        {
            return string.Equals(value, "1", StringComparison.Ordinal) ||
                string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
        }

        private static string GetSemicolonDetailValue(string details, string targetKey, bool quoteAware, bool unescapePercent)
        {
            string value;
            return TryGetSemicolonDetailValue(details, targetKey, quoteAware, unescapePercent, out value) ? value : "";
        }

        private static bool TryGetSemicolonDetailValue(string details, string targetKey, bool quoteAware, bool unescapePercent, out string value)
        {
            value = "";
            if (string.IsNullOrEmpty(details) || string.IsNullOrEmpty(targetKey)) return false;

            List<string> segments = SplitSemicolonSegments(details, quoteAware);
            for (int i = 0; i < segments.Count; i++)
            {
                string segment = segments[i].Trim();
                if (segment.Length == 0) continue;
                int eq = segment.IndexOf('=');
                if (eq <= 0) continue;
                string key = segment.Substring(0, eq).Trim();
                string val = segment.Substring(eq + 1).Trim();
                if (unescapePercent)
                {
                    key = UnescapePercent(key);
                    val = UnescapePercent(val);
                }
                if (string.Equals(key, targetKey, StringComparison.OrdinalIgnoreCase))
                {
                    value = val;
                    return true;
                }
            }
            return false;
        }

        private static List<string> SplitSemicolonSegments(string text, bool quoteAware)
        {
            var result = new List<string>();
            if (!quoteAware)
            {
                string[] parts = text.Split(';');
                for (int i = 0; i < parts.Length; i++) result.Add(parts[i]);
                return result;
            }

            var current = new StringBuilder();
            bool inQuotes = false;
            bool escaped = false;
            for (int i = 0; i < text.Length; i++)
            {
                char ch = text[i];
                if (escaped) { current.Append(ch); escaped = false; continue; }
                if (ch == '\\' && inQuotes) { current.Append(ch); escaped = true; continue; }
                if (ch == '"') { inQuotes = !inQuotes; current.Append(ch); continue; }
                if (ch == ';' && !inQuotes) { result.Add(current.ToString()); current.Length = 0; continue; }
                current.Append(ch);
            }
            result.Add(current.ToString());
            return result;
        }

        private static string UnescapePercent(string value)
        {
            if (string.IsNullOrEmpty(value) || value.IndexOf('%') < 0) return value ?? "";
            var sb = new StringBuilder(value.Length);
            for (int i = 0; i < value.Length; i++)
            {
                if (value[i] == '%' && i + 2 < value.Length)
                {
                    int hi = HexValue(value[i + 1]);
                    int lo = HexValue(value[i + 2]);
                    if (hi >= 0 && lo >= 0) { sb.Append((char)((hi << 4) | lo)); i += 2; continue; }
                }
                sb.Append(value[i]);
            }
            return sb.ToString();
        }

        private static int HexValue(char ch)
        {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
            return -1;
        }
    }
}
