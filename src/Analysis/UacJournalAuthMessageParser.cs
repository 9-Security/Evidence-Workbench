using System;
using System.Globalization;

namespace IR_Collect.Analysis
{
    internal static class UacJournalAuthMessageParser
    {
        private const int MaxAuthParseChars = 1024;

        public static bool TryParse(DateTime parsedTime, string identifier, string message, out UacArtifactCsvDeriver.UacAuthEventRow row)
        {
            row = null;
            if (string.IsNullOrWhiteSpace(message))
                return false;
            if (message.Length > MaxAuthParseChars)
                return false;
            string id = (identifier ?? "").Trim();
            string msg = message.TrimStart();

            if (IsSshFamily(id))
                return TryParseSsh(parsedTime, id, msg, out row);
            if (string.Equals(id, "sudo", StringComparison.Ordinal))
                return TryParseSudo(parsedTime, msg, out row) || TryParsePamSession(parsedTime, "sudo", "sudo", msg, out row);
            if (string.Equals(id, "su", StringComparison.Ordinal))
                return TryParsePamSession(parsedTime, "su", "su", msg, out row);
            if (string.Equals(id, "login", StringComparison.Ordinal))
                return TryParsePamSession(parsedTime, "login", "login", msg, out row);
            return false;
        }

        private static bool IsSshFamily(string id)
        {
            return string.Equals(id, "sshd", StringComparison.Ordinal) ||
                string.Equals(id, "sshd-session", StringComparison.Ordinal);
        }

        private static bool TryParseSsh(DateTime parsedTime, string source, string msg, out UacArtifactCsvDeriver.UacAuthEventRow row)
        {
            row = null;
            SshAuthLineParser.SshAuthParseResult ssh;
            if (!SshAuthLineParser.TryParseJournalBody(msg, out ssh))
            {
                string pamService = string.Equals(source, "sshd-session", StringComparison.Ordinal) ? "sshd" : source;
                return TryParsePamSession(parsedTime, source, pamService, msg, out row);
            }

            row = new UacArtifactCsvDeriver.UacAuthEventRow();
            row.TimeText = parsedTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            row.Source = source;
            string note = string.Equals(ssh.Action, "SshInvalidUser", StringComparison.Ordinal) ? "invalid-user" : null;
            SshAuthLineParser.ApplySshAuthRow(row, ssh, note);
            return true;
        }

        private static bool TryParsePamSession(DateTime parsedTime, string source, string pamService, string msg,
            out UacArtifactCsvDeriver.UacAuthEventRow row)
        {
            row = null;
            PamSessionAuthLineParser.PamSessionParseResult pam;
            if (!PamSessionAuthLineParser.TryParse(msg, out pam))
                return false;
            if (!PamServiceMatches(pamService, CleanToken(pam.Service)))
                return false;
            row = new UacArtifactCsvDeriver.UacAuthEventRow();
            row.TimeText = parsedTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            row.Source = source;
            row.Action = string.Equals(pam.State, "opened", StringComparison.OrdinalIgnoreCase)
                ? "SessionOpened"
                : "SessionClosed";
            row.User = CleanToken(pam.User);
            row.Details = EscapeDetailPair("by", CleanToken(pam.Actor));
            return true;
        }

        private static bool PamServiceMatches(string expected, string actual)
        {
            if (string.Equals(expected, actual, StringComparison.Ordinal))
                return true;
            if (actual.StartsWith(expected + "-", StringComparison.Ordinal))
                return true;
            if (string.Equals(expected, "sshd", StringComparison.Ordinal) &&
                string.Equals(actual, "sshd-session", StringComparison.Ordinal))
                return true;
            return false;
        }

        private static bool TryParseSudo(DateTime parsedTime, string msg, out UacArtifactCsvDeriver.UacAuthEventRow row)
        {
            row = null;
            SudoAuthLineParser.SudoParseResult sudo;
            if (!SudoAuthLineParser.TryParseJournalBody(msg, out sudo))
                return false;
            row = new UacArtifactCsvDeriver.UacAuthEventRow();
            row.TimeText = parsedTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            ApplySudoParseResult(row, sudo);
            return true;
        }

        internal static void ApplySudoParseResult(UacArtifactCsvDeriver.UacAuthEventRow row, SudoAuthLineParser.SudoParseResult sudo)
        {
            if (row == null || sudo == null)
                return;
            row.Source = "sudo";
            row.Action = "SudoCommand";
            row.User = CleanToken(sudo.Actor);
            row.TargetUser = sudo.FieldsAmbiguous ? "" : CleanToken(sudo.Target);
            row.Terminal = CleanToken(sudo.Tty);
            row.CommandLine = SudoAuthLineParser.StripLineTerminator(sudo.Command ?? "");
            row.Details = EscapeDetailPair("pwd", CleanToken(sudo.Pwd));
            if (sudo.FieldsAmbiguous)
            {
                row.Details += " | " + EscapeDetailPair("fields_ambiguous", "1");
                if (sudo.Truncated)
                    row.Details += " | " + EscapeDetailPair("truncated", "1");
                if (!string.IsNullOrEmpty(sudo.RawFieldsHead))
                    row.Details += " | " + EscapeDetailPair("raw_fields", sudo.RawFieldsHead);
                row.Origin = "unverified";
            }
        }

        internal static bool IsUserSuspicious(string user)
        {
            return SshAuthLineParser.UserRawSuspicious(user ?? "");
        }

        internal static string EscapeDetailPair(string key, string value)
        {
            return UacAuthDetailEscape.EscapeKey(key) + "=" + UacAuthDetailEscape.EscapeValue(value ?? "");
        }

        internal static string CleanToken(string value)
        {
            return (value ?? "").Trim();
        }
    }
}