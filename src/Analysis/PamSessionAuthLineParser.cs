using System;

namespace IR_Collect.Analysis
{
    internal static class PamSessionAuthLineParser
    {
        internal sealed class PamSessionParseResult
        {
            public string Service = "";
            public string State = "";
            public string User = "";
            public string Actor = "";
        }

        public static bool TryParse(string message, out PamSessionParseResult result)
        {
            result = null;
            if (string.IsNullOrEmpty(message))
                return false;
            string msg = message.TrimStart();
            const string open = "pam_unix(";
            if (!msg.StartsWith(open, StringComparison.OrdinalIgnoreCase))
                return false;
            int serviceStart = open.Length;
            int colonSession = msg.IndexOf(":session):", serviceStart, StringComparison.OrdinalIgnoreCase);
            if (colonSession < 0)
                return false;
            string service = msg.Substring(serviceStart, colonSession - serviceStart).Trim();
            if (service.Length == 0)
                return false;

            int sessionIdx = colonSession + ":session):".Length;
            while (sessionIdx < msg.Length && msg[sessionIdx] == ' ')
                sessionIdx++;
            const string sessionToken = "session ";
            if (sessionIdx + sessionToken.Length > msg.Length ||
                !msg.Substring(sessionIdx, sessionToken.Length).Equals(sessionToken, StringComparison.OrdinalIgnoreCase))
                return false;
            sessionIdx += sessionToken.Length;
            while (sessionIdx < msg.Length && msg[sessionIdx] == ' ')
                sessionIdx++;

            int stateEnd = sessionIdx;
            while (stateEnd < msg.Length && msg[stateEnd] != ' ')
                stateEnd++;
            if (stateEnd <= sessionIdx)
                return false;
            string state = msg.Substring(sessionIdx, stateEnd - sessionIdx);
            if (!string.Equals(state, "opened", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(state, "closed", StringComparison.OrdinalIgnoreCase))
                return false;

            const string forUser = " for user ";
            int forIdx = msg.IndexOf(forUser, stateEnd, StringComparison.OrdinalIgnoreCase);
            if (forIdx < 0)
                return false;
            int userStart = forIdx + forUser.Length;
            int userEnd = userStart;
            while (userEnd < msg.Length && msg[userEnd] != ' ')
                userEnd++;
            if (userEnd <= userStart)
                return false;
            string user = msg.Substring(userStart, userEnd - userStart);
            int userParen = user.IndexOf('(');
            if (userParen > 0)
                user = user.Substring(0, userParen);

            int scanFrom = userEnd;
            if (userEnd < msg.Length && msg[userEnd] == '(')
            {
                int closeParen = msg.IndexOf(')', userEnd);
                if (closeParen > userEnd)
                    scanFrom = closeParen + 1;
            }

            const string byToken = " by ";
            int byIdx = msg.IndexOf(byToken, scanFrom, StringComparison.OrdinalIgnoreCase);
            string actor = "";
            if (byIdx >= 0)
                actor = msg.Substring(byIdx + byToken.Length).Trim();

            result = new PamSessionParseResult();
            result.Service = service;
            result.State = state;
            result.User = user;
            result.Actor = actor;
            return true;
        }
    }
}