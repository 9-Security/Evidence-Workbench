using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;

namespace IR_Collect.Analysis
{
    internal static class SshAuthLineParser
    {
        private const string FromToken = " from ";
        private const string PortToken = " port ";

        internal sealed class SshAuthParseResult
        {
            public string Action = "";
            public string Method = "";
            public string UserRaw = "";
            public string RemoteIp = "";
            public string RemoteName = "";
            public string Port = "";
            public bool UserSuspicious;
            public bool RemoteAmbiguous;
            public readonly List<string> RemoteCandidateIps = new List<string>();
        }

        public static bool TryParseJournalBody(string message, out SshAuthParseResult result)
        {
            result = null;
            if (string.IsNullOrEmpty(message))
                return false;
            return TryParseBody(message.TrimStart(), false, out result);
        }

        public static bool TryParseTextAuthMessage(string message, out SshAuthParseResult result)
        {
            result = null;
            if (string.IsNullOrEmpty(message))
                return false;
            string sshBody;
            if (!TryExtractSshdSyslogProgramBody(message.Trim(), out sshBody))
                return false;
            return TryParseBody(sshBody, true, out result);
        }

        private static bool TryExtractSshdSyslogProgramBody(string message, out string sshBody)
        {
            sshBody = null;
            if (string.IsNullOrEmpty(message))
                return false;
            int cursor = 0;
            while (cursor < message.Length && message[cursor] != ':' && message[cursor] != '[')
                cursor++;
            if (cursor <= 0)
                return false;
            string program = message.Substring(0, cursor);
            if (!string.Equals(program, "sshd", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(program, "sshd-session", StringComparison.OrdinalIgnoreCase))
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
            sshBody = message.Substring(cursor);
            return sshBody.Length > 0;
        }

        private static bool TryParseBody(string body, bool textLine, out SshAuthParseResult result)
        {
            result = null;
            string remainder;
            string action;
            string method;
            bool invalidUserPrefix;
            if (!TryMatchPrefix(body, out action, out method, out invalidUserPrefix, out remainder))
                return false;

            var parsed = new SshAuthParseResult();
            parsed.Action = action;
            parsed.Method = method;

            List<Candidate> candidates = FindRemoteCandidates(remainder);
            if (candidates.Count == 0)
                return false;

            if (candidates.Count == 1)
            {
                Candidate c = candidates[0];
                string userRaw = remainder.Substring(0, c.FromIndex);
                parsed.UserSuspicious = UserRawSuspicious(userRaw);
                parsed.UserRaw = userRaw.Trim();
                AssignRemote(parsed, c.HostToken);
                parsed.Port = c.PortDigits;
            }
            else
            {
                parsed.RemoteAmbiguous = true;
                string userRaw = remainder.Substring(0, candidates[0].FromIndex);
                parsed.UserSuspicious = UserRawSuspicious(userRaw);
                parsed.UserRaw = userRaw.Trim();
                for (int i = 0; i < candidates.Count && parsed.RemoteCandidateIps.Count < 5; i++)
                    parsed.RemoteCandidateIps.Add(candidates[i].HostToken);
            }

            if (parsed.RemoteAmbiguous)
                parsed.UserSuspicious = true;

            result = parsed;
            return true;
        }

        private static bool TryMatchPrefix(string body, out string action, out string method, out bool invalidUserPrefix,
            out string remainder)
        {
            action = "";
            method = "";
            invalidUserPrefix = false;
            remainder = "";

            if (body.StartsWith("Invalid user ", StringComparison.OrdinalIgnoreCase))
            {
                action = "SshInvalidUser";
                method = "";
                remainder = body.Substring("Invalid user ".Length);
                return remainder.Length > 0;
            }

            string kind;
            if (body.StartsWith("Accepted ", StringComparison.OrdinalIgnoreCase))
                kind = "Accepted";
            else if (body.StartsWith("Failed ", StringComparison.OrdinalIgnoreCase))
                kind = "Failed";
            else
                return false;

            int cursor = kind.Length + 1;
            int spaceFor = body.IndexOf(" for ", cursor, StringComparison.Ordinal);
            if (spaceFor < 0)
                return false;
            method = body.Substring(cursor, spaceFor - cursor);
            if (method.Length == 0 || method.IndexOf(' ') >= 0)
                return false;

            remainder = body.Substring(spaceFor + " for ".Length);
            if (remainder.Length == 0)
                return false;

            if (remainder.StartsWith("invalid user ", StringComparison.OrdinalIgnoreCase))
            {
                invalidUserPrefix = true;
                remainder = remainder.Substring("invalid user ".Length);
                if (remainder.Length == 0)
                    return false;
            }

            action = string.Equals(kind, "Accepted", StringComparison.OrdinalIgnoreCase)
                ? "SshLoginAccepted"
                : "SshLoginFailed";
            return true;
        }

        private struct Candidate
        {
            public int FromIndex;
            public string HostToken;
            public string PortDigits;
        }

        private static List<Candidate> FindRemoteCandidates(string remainder)
        {
            var list = new List<Candidate>();
            int search = 0;
            while (search < remainder.Length)
            {
                int fromIdx = remainder.IndexOf(FromToken, search, StringComparison.Ordinal);
                if (fromIdx < 0)
                    break;
                int hostStart = fromIdx + FromToken.Length;
                if (hostStart >= remainder.Length)
                    break;
                int hostEnd = hostStart;
                while (hostEnd < remainder.Length && remainder[hostEnd] != ' ')
                    hostEnd++;
                if (hostEnd <= hostStart)
                {
                    search = fromIdx + 1;
                    continue;
                }
                string hostToken = remainder.Substring(hostStart, hostEnd - hostStart);
                if (!IsValidRemoteHostToken(hostToken))
                {
                    search = fromIdx + 1;
                    continue;
                }
                int portIdx = hostEnd;
                if (portIdx + PortToken.Length > remainder.Length ||
                    !remainder.Substring(portIdx, PortToken.Length).Equals(PortToken, StringComparison.Ordinal))
                {
                    search = fromIdx + 1;
                    continue;
                }
                int digitStart = portIdx + PortToken.Length;
                int digitEnd = digitStart;
                while (digitEnd < remainder.Length && remainder[digitEnd] >= '0' && remainder[digitEnd] <= '9')
                    digitEnd++;
                int digitLen = digitEnd - digitStart;
                if (digitLen < 1 || digitLen > 5)
                {
                    search = fromIdx + 1;
                    continue;
                }
                string portDigits = remainder.Substring(digitStart, digitLen);
                if (!ValidPortSuffix(remainder, digitEnd))
                {
                    search = fromIdx + 1;
                    continue;
                }
                list.Add(new Candidate
                {
                    FromIndex = fromIdx,
                    HostToken = hostToken,
                    PortDigits = portDigits
                });
                search = fromIdx + 1;
            }
            return list;
        }

        private static bool ValidPortSuffix(string remainder, int afterDigits)
        {
            if (afterDigits >= remainder.Length)
                return true;
            if (remainder.Substring(afterDigits).StartsWith(" ssh2", StringComparison.Ordinal))
                return true;
            if (afterDigits + 1 < remainder.Length && remainder[afterDigits] == ':' && remainder[afterDigits + 1] == ' ')
                return true;
            if (remainder.Substring(afterDigits).StartsWith(" [preauth]", StringComparison.OrdinalIgnoreCase))
                return true;
            return false;
        }

        private static bool IsValidRemoteHostToken(string token)
        {
            if (string.IsNullOrEmpty(token) || token.Length > 253)
                return false;
            IPAddress address;
            if (IPAddress.TryParse(token, out address))
                return true;
            for (int i = 0; i < token.Length; i++)
            {
                char ch = token[i];
                if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                    (ch >= '0' && ch <= '9') || ch == '.' || ch == '-')
                    continue;
                return false;
            }
            return true;
        }

        private static void AssignRemote(SshAuthParseResult parsed, string hostToken)
        {
            IPAddress address;
            if (IPAddress.TryParse(hostToken, out address))
                parsed.RemoteIp = hostToken;
            else
                parsed.RemoteName = hostToken;
        }

        internal static bool UserRawSuspicious(string userRaw)
        {
            if (string.IsNullOrEmpty(userRaw))
                return false;
            for (int i = 0; i < userRaw.Length; i++)
            {
                char ch = userRaw[i];
                if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                    (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '@' || ch == '$' || ch == '-')
                    continue;
                return true;
            }
            if (userRaw.IndexOf(FromToken, StringComparison.OrdinalIgnoreCase) >= 0)
                return true;
            if (userRaw.IndexOf(PortToken, StringComparison.OrdinalIgnoreCase) >= 0)
                return true;
            return false;
        }

        internal static void ApplySshAuthRow(UacArtifactCsvDeriver.UacAuthEventRow row, SshAuthParseResult parsed, string note)
        {
            row.Action = parsed.Action;
            row.RemoteIp = parsed.RemoteIp ?? "";
            row.RemoteName = parsed.RemoteName ?? "";
            row.Details = BuildSshDetails(parsed, note);
            if (parsed.UserSuspicious)
                row.TargetUser = "";
            else
                row.TargetUser = UacJournalAuthMessageParser.CleanToken(parsed.UserRaw);
        }

        internal static string BuildSshDetails(SshAuthParseResult parsed, string note)
        {
            string details = "";
            if (!string.IsNullOrEmpty(note))
                details = UacJournalAuthMessageParser.EscapeDetailPair("note", note);
            if (!string.IsNullOrEmpty(parsed.Port))
            {
                if (details.Length > 0) details += " | ";
                details += UacJournalAuthMessageParser.EscapeDetailPair("port", parsed.Port);
            }
            if (parsed.UserSuspicious)
            {
                if (details.Length > 0) details += " | ";
                details += UacJournalAuthMessageParser.EscapeDetailPair("raw_user", parsed.UserRaw ?? "");
                details += " | ";
                details += UacJournalAuthMessageParser.EscapeDetailPair("user_suspicious", "1");
            }
            if (parsed.RemoteAmbiguous)
            {
                if (details.Length > 0) details += " | ";
                details += UacJournalAuthMessageParser.EscapeDetailPair("remote_ambiguous", "1");
                if (parsed.RemoteCandidateIps.Count > 0)
                {
                    details += " | ";
                    details += UacJournalAuthMessageParser.EscapeDetailPair("remote_candidates",
                        string.Join(",", parsed.RemoteCandidateIps.ToArray()));
                }
            }
            return details;
        }

    }
}