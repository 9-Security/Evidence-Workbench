namespace IR_Collect.Analysis
{
    internal static class UacJournalAuthOrigin
    {
        public static void ApplyJournalColumns(JournalParsedEntry entry, string identifier, string sourcePath,
            UacArtifactCsvDeriver.UacAuthEventRow row)
        {
            if (row == null || entry == null)
                return;

            string uid;
            entry.Fields.TryGetValue("_UID", out uid);
            string comm;
            entry.Fields.TryGetValue("_COMM", out comm);
            string exe;
            entry.Fields.TryGetValue("_EXE", out exe);
            string transport;
            entry.Fields.TryGetValue("_TRANSPORT", out transport);

            bool verified = IsVerified(identifier, uid, comm, exe, transport);
            if (entry.InvalidUtf8FieldNames.Count > 0)
            {
                // Text was decoded with U+FFFD replacements: keep the row, but never as verified.
                verified = false;
                row.Details = string.IsNullOrEmpty(row.Details)
                    ? "invalid_utf8=1"
                    : row.Details + " | invalid_utf8=1";
            }
            if (RowMarksUserSuspicious(row) || UacJournalAuthMessageParser.IsUserSuspicious(row.TargetUser))
                verified = false;
            row.Origin = verified ? "verified" : "unverified";
            row.JournalUid = uid ?? "";
            row.JournalComm = comm ?? "";
            row.JournalExe = exe ?? "";
            row.JournalTransport = transport ?? "";
            row.JournalPath = sourcePath ?? "";
            row.JournalEntryIndex = entry.EntryIndex.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        // Process provenance only; message validity is evaluated separately.
        internal static bool IsTrustedSudoProcess(JournalParsedEntry entry, bool allowMissingExe)
        {
            string comm, exe, transport;
            entry.Fields.TryGetValue("_COMM", out comm);
            entry.Fields.TryGetValue("_EXE", out exe);
            entry.Fields.TryGetValue("_TRANSPORT", out transport);
            if (transport != "syslog" && transport != "journal") return false;
            if ((comm ?? "").Trim() != "sudo") return false;
            if (allowMissingExe && string.IsNullOrWhiteSpace(exe)) return true;
            return IsVerified("sudo", null, comm, exe, transport);
        }

        private static bool RowMarksUserSuspicious(UacArtifactCsvDeriver.UacAuthEventRow row)
        {
            if (row == null)
                return false;
            string details = row.Details ?? "";
            if (details.IndexOf("user_suspicious=1", System.StringComparison.OrdinalIgnoreCase) >= 0)
                return true;
            if (details.IndexOf("remote_ambiguous=1", System.StringComparison.OrdinalIgnoreCase) >= 0)
                return true;
            if (details.IndexOf("fields_ambiguous=1", System.StringComparison.OrdinalIgnoreCase) >= 0)
                return true;
            return UacJournalAuthMessageParser.IsUserSuspicious(row.TargetUser);
        }

        private static readonly string[] TrustedExeDirs = new string[]
        {
            "/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/libexec/", "/usr/libexec/openssh/",
            "/usr/lib/openssh/", "/usr/local/sbin/", "/usr/local/bin/"
        };

        private static bool IsVerified(string identifier, string uid, string comm, string exe, string transport)
        {
            string id = (identifier ?? "").Trim();
            string commValue = (comm ?? "").Trim();
            string transportValue = (transport ?? "").Trim();
            if (!string.Equals(transportValue, "syslog", System.StringComparison.Ordinal) &&
                !string.Equals(transportValue, "journal", System.StringComparison.Ordinal))
                return false;

            if (string.Equals(id, "sshd", System.StringComparison.Ordinal) ||
                string.Equals(id, "sshd-session", System.StringComparison.Ordinal))
            {
                if (!string.Equals((uid ?? "").Trim(), "0", System.StringComparison.Ordinal))
                    return false;
                if (!CommMatchesIdentifierFamily(id, commValue))
                    return false;
                string exeValue = (exe ?? "").Trim();
                if (exeValue.Length > 0)
                    return ExeIsTrustedForFamily(id, exeValue);
                return true;
            }

            if (string.Equals(id, "sudo", System.StringComparison.Ordinal) ||
                string.Equals(id, "su", System.StringComparison.Ordinal))
            {
                string exeValue = (exe ?? "").Trim();
                if (exeValue.Length == 0)
                    return false;
                return CommMatchesIdentifierFamily(id, commValue) && ExeIsTrustedForFamily(id, exeValue);
            }

            if (string.Equals(id, "login", System.StringComparison.Ordinal))
                return string.Equals((uid ?? "").Trim(), "0", System.StringComparison.Ordinal) &&
                    string.Equals(commValue, "login", System.StringComparison.Ordinal);

            return false;
        }

        private static bool ExeIsTrustedForFamily(string identifier, string exe)
        {
            int slash = exe.LastIndexOf('/');
            if (slash < 0)
                return false;
            string dir = exe.Substring(0, slash + 1);
            string name = exe.Substring(slash + 1);
            bool dirOk = false;
            foreach (string d in TrustedExeDirs)
            {
                if (string.Equals(dir, d, System.StringComparison.Ordinal))
                {
                    dirOk = true;
                    break;
                }
            }
            return dirOk && CommMatchesIdentifierFamily(identifier, name);
        }

        private static bool CommMatchesIdentifierFamily(string identifier, string comm)
        {
            string id = (identifier ?? "").Trim();
            if (id.Length == 0)
                return false;
            if (string.Equals(id, "sshd", System.StringComparison.Ordinal) ||
                string.Equals(id, "sshd-session", System.StringComparison.Ordinal))
                return string.Equals(comm, "sshd", System.StringComparison.Ordinal) ||
                    string.Equals(comm, "sshd-session", System.StringComparison.Ordinal);
            if (string.Equals(id, "sudo", System.StringComparison.Ordinal))
                return string.Equals(comm, "sudo", System.StringComparison.Ordinal);
            if (string.Equals(id, "su", System.StringComparison.Ordinal))
                return string.Equals(comm, "su", System.StringComparison.Ordinal);
            if (string.Equals(id, "login", System.StringComparison.Ordinal))
                return string.Equals(comm, "login", System.StringComparison.Ordinal);
            return string.Equals(comm, id, System.StringComparison.Ordinal);
        }
    }
}