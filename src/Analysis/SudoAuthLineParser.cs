using System;

namespace IR_Collect.Analysis
{
    internal static class SudoAuthLineParser
    {
        private const string Sep = " ; ";
        private const string CmdMarker = " ; COMMAND=";

        internal sealed class SudoParseResult
        {
            public string Actor = "";
            public string Tty = "";
            public string Pwd = "";
            public string Target = "";
            public string Command = "";
            public string RawFieldsHead = "";
            public bool FieldsAmbiguous;
            public bool Truncated;
        }

        public static bool TryParseTextMessage(string message, out SudoParseResult result)
        {
            result = null;
            if (string.IsNullOrEmpty(message))
                return false;
            string body;
            if (!TryExtractSudoSyslogProgramBody(StripLineTerminator(message), out body))
                return false;
            return TryParseJournalBody(body, out result);
        }

        public static bool TryParseJournalBody(string message, out SudoParseResult result)
        {
            return TryParseBody(message == null ? "" : message.TrimStart(), out result);
        }

        internal static string StripLineTerminator(string value)
        {
            if (string.IsNullOrEmpty(value))
                return "";
            int end = value.Length;
            while (end > 0 && (value[end - 1] == '\r' || value[end - 1] == '\n'))
                end--;
            return end == value.Length ? value : value.Substring(0, end);
        }

        private static bool TryExtractSudoSyslogProgramBody(string message, out string sudoBody)
        {
            sudoBody = null;
            if (string.IsNullOrEmpty(message))
                return false;
            int cursor = 0;
            while (cursor < message.Length && message[cursor] != ':' && message[cursor] != '[')
                cursor++;
            if (cursor <= 0)
                return false;
            string program = message.Substring(0, cursor);
            if (!string.Equals(program, "sudo", StringComparison.OrdinalIgnoreCase))
                return false;
            if (cursor < message.Length && message[cursor] == '[')
            {
                int close = message.IndexOf(']', cursor);
                if (close < 0)
                    return false;
                cursor = close + 1;
            }
            if (cursor >= message.Length || message[cursor] != ':')
                return false;
            cursor++;
            if (cursor < message.Length && message[cursor] == ' ')
                cursor++;
            if (cursor >= message.Length)
                return false;
            sudoBody = message.Substring(cursor);
            return sudoBody.Length > 0;
        }

        private static bool TryParseBody(string body, out SudoParseResult result)
        {
            result = null;
            if (body.Length == 0)
                return false;

            int colonIdx = body.IndexOf(" : ", StringComparison.Ordinal);
            if (colonIdx < 0)
                return false;
            string actor = body.Substring(0, colonIdx);
            if (!IsPortableUsernameToken(actor))
                return false;

            string fieldsRegion = body.Substring(colonIdx + 3);
            if (!fieldsRegion.StartsWith("TTY=", StringComparison.OrdinalIgnoreCase))
                return false;

            int cmdIdx = fieldsRegion.IndexOf(CmdMarker, StringComparison.Ordinal);
            if (cmdIdx < 0)
            {
                // sudo's do_syslog splits lines longer than about 960 bytes; later pieces read
                // "<user> : (command continued) ...". A valid TTY= head without COMMAND is such a
                // truncated first piece (a long PWD can force it): keep it, never as verified.
                string[] truncParts = SplitSemicolonSegments(fieldsRegion);
                string truncTty;
                string truncPwd;
                CollectKeyValuesBestEffort(truncParts, out truncTty, out truncPwd);
                result = new SudoParseResult();
                result.Actor = actor;
                result.Tty = truncTty ?? "";
                result.Pwd = truncPwd ?? "";
                result.Target = "";
                result.Command = "";
                result.RawFieldsHead = fieldsRegion;
                result.FieldsAmbiguous = true;
                result.Truncated = true;
                return true;
            }
            string head = fieldsRegion.Substring(0, cmdIdx);
            string cmd = fieldsRegion.Substring(cmdIdx + CmdMarker.Length);

            string[] parts = SplitSemicolonSegments(head);
            bool markerAmbiguous = FieldsRegionHasAmbiguousMarkers(fieldsRegion, cmd);
            string tty;
            string pwd;
            string user;
            if (!markerAmbiguous && parts.Length >= 3 && TryCollectKeyValues(parts, out tty, out pwd, out user))
            {
                result = new SudoParseResult();
                result.Actor = actor;
                result.Tty = tty;
                result.Pwd = pwd;
                result.Target = user;
                result.Command = cmd;
                result.FieldsAmbiguous = false;
                return true;
            }

            CollectKeyValuesBestEffort(parts, out tty, out pwd);
            result = new SudoParseResult();
            result.Actor = actor;
            result.Tty = tty ?? "";
            result.Pwd = pwd ?? "";
            result.Target = "";
            result.Command = cmd;
            result.RawFieldsHead = head;
            result.FieldsAmbiguous = true;
            return true;
        }

        private static bool FieldsRegionHasAmbiguousMarkers(string fieldsRegion, string command)
        {
            if (FieldsRegionHasDuplicateFieldMarkers(fieldsRegion))
                return true;
            return CommandRegionHasForgedFieldMarkers(command);
        }

        private static bool FieldsRegionHasDuplicateFieldMarkers(string fieldsRegion)
        {
            if (string.IsNullOrEmpty(fieldsRegion))
                return false;
            return CountFieldMarkers(fieldsRegion, "USER") > 1 ||
                CountFieldMarkers(fieldsRegion, "PWD") > 1 ||
                CountFieldMarkers(fieldsRegion, "TTY") > 1 ||
                CountFieldMarkers(fieldsRegion, "COMMAND") > 1;
        }

        private static bool CommandRegionHasForgedFieldMarkers(string command)
        {
            if (string.IsNullOrEmpty(command))
                return false;
            return CountMarker(command, " ; TTY=") > 0 ||
                CountMarker(command, " ; PWD=") > 0 ||
                CountMarker(command, " ; USER=") > 0 ||
                CountMarker(command, " ; COMMAND=") > 0;
        }

        private static int CountFieldMarkers(string fieldsRegion, string key)
        {
            int count = 0;
            if (fieldsRegion.StartsWith(key + "=", StringComparison.OrdinalIgnoreCase))
                count++;
            count += CountMarker(fieldsRegion, " ; " + key + "=");
            return count;
        }

        private static void CollectKeyValuesBestEffort(string[] parts, out string tty, out string pwd)
        {
            tty = "";
            pwd = "";
            bool haveTty = false;
            bool havePwd = false;
            if (parts == null)
                return;
            for (int i = 0; i < parts.Length; i++)
            {
                string segment = parts[i];
                if (segment == null)
                    continue;
                int eq = segment.IndexOf('=');
                if (eq <= 0)
                    continue;
                string key = segment.Substring(0, eq);
                string value = segment.Substring(eq + 1);
                if (string.Equals(key, "TTY", StringComparison.OrdinalIgnoreCase))
                {
                    if (haveTty)
                        continue;
                    haveTty = true;
                    tty = value;
                }
                else if (string.Equals(key, "PWD", StringComparison.OrdinalIgnoreCase))
                {
                    if (havePwd)
                        continue;
                    havePwd = true;
                    pwd = value;
                }
            }
        }

        private static int CountMarker(string text, string marker)
        {
            int count = 0;
            int idx = 0;
            while (true)
            {
                idx = text.IndexOf(marker, idx, StringComparison.OrdinalIgnoreCase);
                if (idx < 0)
                    break;
                count++;
                idx += marker.Length;
            }
            return count;
        }

        private static bool IsPortableUsernameToken(string token)
        {
            if (string.IsNullOrEmpty(token))
                return false;
            for (int i = 0; i < token.Length; i++)
            {
                char ch = token[i];
                if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                    (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '@' || ch == '$' || ch == '-')
                    continue;
                return false;
            }
            return true;
        }

        private static bool TryCollectKeyValues(string[] parts, out string tty, out string pwd, out string user)
        {
            tty = "";
            pwd = "";
            user = "";
            bool haveTty = false;
            bool havePwd = false;
            bool haveUser = false;
            var optionalSeen = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < parts.Length; i++)
            {
                string segment = parts[i];
                int eq = segment.IndexOf('=');
                if (eq <= 0)
                    return false;
                string key = segment.Substring(0, eq);
                string value = segment.Substring(eq + 1);
                if (string.Equals(key, "TTY", StringComparison.OrdinalIgnoreCase))
                {
                    if (haveTty)
                        return false;
                    haveTty = true;
                    tty = value;
                }
                else if (string.Equals(key, "PWD", StringComparison.OrdinalIgnoreCase))
                {
                    if (havePwd)
                        return false;
                    havePwd = true;
                    pwd = value;
                }
                else if (string.Equals(key, "USER", StringComparison.OrdinalIgnoreCase))
                {
                    if (haveUser)
                        return false;
                    haveUser = true;
                    user = value;
                }
                else if (string.Equals(key, "ENV", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(key, "GROUP", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(key, "TSID", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(key, "CHROOT", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(key, "CWD", StringComparison.OrdinalIgnoreCase))
                {
                    if (!optionalSeen.Add(key))
                        return false;
                }
                else
                    return false;
            }

            return haveTty && havePwd && haveUser;
        }

        private static string[] SplitSemicolonSegments(string body)
        {
            var list = new System.Collections.Generic.List<string>();
            int start = 0;
            for (int i = 0; i + Sep.Length <= body.Length; i++)
            {
                if (body.Substring(i, Sep.Length) != Sep)
                    continue;
                list.Add(body.Substring(start, i - start));
                start = i + Sep.Length;
                i += Sep.Length - 1;
            }
            list.Add(body.Substring(start));
            return list.ToArray();
        }
    }
}