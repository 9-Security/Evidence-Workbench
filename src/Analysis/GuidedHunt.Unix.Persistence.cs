using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        private static readonly string[] StandardLaunchdExecutablePrefixes = new string[]
        {
            "/System/",
            "/usr/",
            "/bin/",
            "/sbin/",
            "/Library/Apple/",
            "/Applications/"
        };

        private static void AddUnixUidZeroAccountRule(GuidedHuntResult result, List<Fact> facts)
        {
            List<Fact> matches = facts.Where(f =>
                string.Equals(f.Source, "UacAccount", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(f.Action, "UserAccountObserved", StringComparison.OrdinalIgnoreCase) &&
                GetEntityValues(f, "UserId").Any(id => string.Equals(id, "0", StringComparison.Ordinal)) &&
                !IsRootAccountOnly(f)).ToList();
            if (matches.Count == 0)
                return;

            var match = CreateMatch(
                "GH-UNIX-ACCT-001",
                "Non-root account with UID 0 observed",
                "High",
                "Privilege Escalation / Persistence",
                "T1078.003, T1136.001",
                "Valid Accounts: Local Accounts; Create Account: Local Account",
                "GH-HYP-UNIX-ACCT-001");
            match.Summary = matches.Count.ToString(CultureInfo.InvariantCulture) +
                " non-root user account fact(s) had UID 0, which may indicate a root-equivalent backdoor account and should be reviewed.";
            match.Explanation = "The rule matched UacAccount UserAccountObserved facts where UserId is 0 and User is not root. Multiple UID 0 accounts are rarely legitimate on Linux or macOS systems and merit immediate review of /etc/passwd, account creation logs, and login history.";
            PopulateEvidence(match, matches, 5);
            AddHypothesis(result,
                "GH-HYP-UNIX-ACCT-001",
                "Validate non-root UID 0 account",
                "Was this non-root UID 0 account intentionally provisioned by administrators, or does it represent unauthorized privilege escalation or backdoor persistence?",
                "Any account sharing UID 0 receives root privileges on Unix-like systems and is a high-signal persistence indicator.",
                new[] { "GH-UNIX-ACCT-001" },
                new[] { "unix", "account", "uid0", "persistence", "privilege-escalation" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixEmptyPasswordAccountRule(GuidedHuntResult result, List<Fact> facts)
        {
            List<Fact> matches = facts.Where(f =>
                string.Equals(f.Source, "UacAccount", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(f.Action, "UserAccountObserved", StringComparison.OrdinalIgnoreCase) &&
                IsEmptyPasswordInteractiveAccount(f)).ToList();
            if (matches.Count == 0)
                return;

            var match = CreateMatch(
                "GH-UNIX-ACCT-002",
                "Interactive Unix account with empty password state observed",
                "Medium",
                "Initial Access",
                "T1078",
                "Valid Accounts",
                "GH-HYP-UNIX-ACCT-002");
            match.Summary = matches.Count.ToString(CultureInfo.InvariantCulture) +
                " user account fact(s) showed password_state=empty with an interactive login shell, which may permit passwordless access and should be reviewed.";
            match.Explanation = "The rule matched UacAccount UserAccountObserved facts whose Details reported password_state=empty and whose LoginShell does not end in nologin or false. Review /etc/shadow state, PAM configuration, and SSH settings to verify whether the account can authenticate without a password.";
            PopulateEvidence(match, matches, 5);
            AddHypothesis(result,
                "GH-HYP-UNIX-ACCT-002",
                "Review empty-password Unix account",
                "Is the empty password state expected for this account (for example key-only or console-restricted), or does it expose an unintended passwordless login surface?",
                "An interactive account with an empty password field in passwd or shadow can allow unauthorized local or remote access depending on PAM and SSH configuration.",
                new[] { "GH-UNIX-ACCT-002" },
                new[] { "unix", "account", "empty-password", "initial-access" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixAccountCreationRule(GuidedHuntResult result, List<Fact> facts)
        {
            List<Fact> matches = facts.Where(f => IsUnixAccountCreationFact(f)).ToList();
            if (matches.Count == 0)
                return;

            bool verified = matches.Any(IsVerifiedAccountChange);
            var unverified = matches.Where(f => !IsVerifiedAccountChange(f)).ToList();
            if (verified) matches = matches.Where(IsVerifiedAccountChange).ToList();
            var match = CreateMatch(
                "GH-UNIX-ACCT-003",
                "Unix account or group creation/modification event observed",
                verified ? "Medium" : "Low",
                "Persistence",
                "T1136.001",
                "Create Account: Local Account",
                "GH-HYP-UNIX-ACCT-003");
            match.Summary = matches.Count.ToString(CultureInfo.InvariantCulture) +
                " audit or journal fact(s) recorded local account/group creation or modification (AccountCreated, GroupCreated, useradd, groupadd, or usermod) and should be reviewed.";
            match.Explanation = "The rule matched UacAudit AccountCreated/GroupCreated facts and UacJournalEvent JournalAccountChange facts whose identifier is useradd, groupadd, or usermod. Local account changes may be routine provisioning or unauthorized persistence; correlate with actor identity, change tickets, and subsequent logins.";
            if (!verified) match.Summary += " unverified journal identifier; trusted journal origin metadata was not established.";
            PopulateEvidence(match, matches, 5);
            AddHypothesis(result,
                "GH-HYP-UNIX-ACCT-003",
                "Validate local account or group change",
                "Who created or modified the local Unix account or group, and was the change part of authorized administration or persistence staging?",
                "Adversaries frequently create local accounts or add users to privileged groups via useradd, groupadd, or usermod to maintain access.",
                new[] { "GH-UNIX-ACCT-003" },
                new[] { "unix", "account-creation", "persistence" });
            result.RuleMatches.Add(match);
            if (verified && unverified.Count > 0) AddUnixAccountCreationRule(result, unverified);
        }

        private static void AddUnixSshAuthorizedKeyRule(GuidedHuntResult result, List<Fact> facts)
        {
            List<Fact> matches = facts.Where(f => IsSuspiciousSshAuthorizedKeyFact(f)).ToList();
            if (matches.Count == 0)
                return;

            var match = CreateMatch(
                "GH-UNIX-SSHKEY-001",
                "Root SSH authorized key or forced-command key option observed",
                "Medium",
                "Persistence",
                "T1098.004",
                "Account Manipulation: SSH Authorized Keys",
                "GH-HYP-UNIX-SSHKEY-001");
            match.Summary = matches.Count.ToString(CultureInfo.InvariantCulture) +
                " ssh-authorized-key fact(s) targeted root or specified a forced command= option, which may indicate SSH key persistence and should be reviewed.";
            match.Explanation = "The rule matched UacPersistence ssh-authorized-key facts where the User entity is root or the first escaped Details options field decodes to contain command=. Review key fingerprints, comments, forced commands, and file modification times against approved operator keys.";
            PopulateEvidence(match, matches, 5);
            AddHypothesis(result,
                "GH-HYP-UNIX-SSHKEY-001",
                "Validate SSH authorized key entry",
                "Does the observed root SSH key or forced-command option belong to an authorized administrator or automation workflow, or was it planted for persistence?",
                "Adding keys to root's authorized_keys or attaching a forced command= option is a common low-noise persistence technique on Linux and macOS hosts.",
                new[] { "GH-UNIX-SSHKEY-001" },
                new[] { "unix", "ssh-key", "persistence" });
            result.RuleMatches.Add(match);
        }

        private static HashSet<Fact> AddUnixPersistenceRule(GuidedHuntResult result, List<Fact> facts)
        {
            var matchedFacts = new List<Fact>();
            var matchedSet = new HashSet<Fact>();
            var mechanisms = new List<string>();
            var seenMechanisms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string firstMechanism = "";

            for (int i = 0; i < facts.Count; i++)
            {
                Fact fact = facts[i];
                if (fact == null || !string.Equals(fact.Source, "UacPersistence", StringComparison.OrdinalIgnoreCase))
                    continue;

                string mechanism = GetPersistenceMechanism(fact);
                if (string.Equals(mechanism, "ssh-authorized-key", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(mechanism, "ld-so-preload", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (string.Equals(mechanism, "cron-periodic-script", StringComparison.OrdinalIgnoreCase))
                {
                    string scriptName = GetCronPeriodicScriptName(fact);
                    if (scriptName.StartsWith(".", StringComparison.Ordinal))
                        continue;
                }

                string executable = GetPersistenceExecutable(fact);
                bool stagingExec = !string.IsNullOrEmpty(executable) && IsUnixStagingPath(executable);
                bool suspiciousCmd = GetEntityValues(fact, "CommandLine").Any(cmd =>
                {
                    string pat = MatchSuspiciousUnixCommand(cmd);
                    return string.Equals(pat, "reverse-shell", StringComparison.Ordinal) ||
                        string.Equals(pat, "download-exec", StringComparison.Ordinal);
                });

                // The selected original line may depend on an earlier fetch or assignment.
                if (mechanism == "cron-periodic-script")
                {
                    string category = GetSemicolonDetailValue(fact.Details, "body_category", false, true);
                    suspiciousCmd |= category == "download-exec" || category == "reverse-shell";
                }
                if (!stagingExec && !suspiciousCmd)
                    continue;

                matchedFacts.Add(fact);
                matchedSet.Add(fact);
                string mechLabel = string.IsNullOrEmpty(mechanism) ? "unknown" : mechanism;
                if (firstMechanism.Length == 0)
                    firstMechanism = mechLabel;
                if (seenMechanisms.Add(mechLabel))
                    mechanisms.Add(mechLabel);
            }

            if (matchedFacts.Count == 0)
                return matchedSet;

            string techniqueId;
            string techniqueName;
            MapPersistenceMechanismToAttack(firstMechanism, out techniqueId, out techniqueName);

            var match = CreateMatch(
                "GH-UNIX-PERSIST-001",
                "Unix persistence entry references staging path or suspicious command",
                "High",
                "Persistence",
                techniqueId,
                techniqueName,
                "GH-HYP-UNIX-PERSIST-001");
            match.Summary = matchedFacts.Count.ToString(CultureInfo.InvariantCulture) +
                " Unix persistence fact(s) across mechanism(s) [" + BoundedUnixLabels(mechanisms) +
                "] referenced a staging/hidden executable path or a reverse-shell/download-exec command pattern and should be reviewed.";
            if (matchedFacts.Any(f => GetSemicolonDetailValue(f.Details, "run_parts_debian_skips", false, true) == "1"))
                match.Summary += " Some names are skipped by Debian run-parts; other implementations may execute them.";
            match.Explanation = "The rule matched UacPersistence facts (excluding ssh-authorized-key, ld-so-preload, and dot-file periodic cron entries such as .placeholder) whose executable path is in a Unix staging or hidden location or whose command line matched reverse-shell or download-exec patterns. Configuration presence does not prove execution; review the referenced script/binary, owner, and modification time.";
            PopulateEvidence(match, matchedFacts, 5);
            AddHypothesis(result,
                "GH-HYP-UNIX-PERSIST-001",
                "Investigate suspicious Unix persistence configuration",
                "Is the persistence entry referencing a staging path or inline network command part of approved maintenance, or does it establish unauthorized persistence?",
                "Legitimate cron jobs, systemd units, rc.local entries, and launchd items rarely execute binaries from /tmp, /dev/shm, hidden directories, or inline reverse-shell/download pipelines.",
                new[] { "GH-UNIX-PERSIST-001" },
                new[] { "unix", "persistence", "staging" });
            result.RuleMatches.Add(match);

            return matchedSet;
        }

        private static void AddUnixPeriodicFetchRule(GuidedHuntResult result, List<Fact> facts, HashSet<Fact> matched)
        {
            var fetched = facts.Where(f => f.Source == "UacPersistence" &&
                GetPersistenceMechanism(f) == "cron-periodic-script" && !matched.Contains(f) &&
                !GetCronPeriodicScriptName(f).StartsWith(".", StringComparison.Ordinal) &&
                GetSemicolonDetailValue(f.Details, "body_fetch_line", false, true).Length > 0).ToList();
            if (fetched.Count == 0) return;
            var match = CreateMatch("GH-UNIX-PERSIST-003", "Network fetch in a periodic cron script", "Low",
                "Persistence", "T1053.003", "Scheduled Task/Job: Cron", "GH-HYP-UNIX-PERSIST-003");
            match.Summary = fetched.Count + " periodic cron script(s) contain network fetch tokens without a PERSIST-001 match. Review body_fetch_line in the original script.";
            match.Explanation = "A non-comment body line contains a network fetch token. This is a review lead, not proof of execution or maliciousness.";
            PopulateEvidence(match, fetched, 5);
            AddHypothesis(result, "GH-HYP-UNIX-PERSIST-003", "Review periodic cron network fetch",
                "Is the network fetch part of approved maintenance?", match.Explanation,
                new[] { match.Id }, new[] { "unix", "cron", "network", "persistence" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixIncompletePeriodicRule(GuidedHuntResult result, List<Fact> facts, HashSet<Fact> matched)
        {
            var incomplete = facts.Where(f => f.Source == "UacPersistence" &&
                GetPersistenceMechanism(f) == "cron-periodic-script" && !matched.Contains(f) &&
                !GetCronPeriodicScriptName(f).StartsWith(".", StringComparison.Ordinal) &&
                GetSemicolonDetailValue(f.Details, "body_scan_incomplete", false, true) == "1").ToList();
            if (incomplete.Count == 0) return;
            var match = CreateMatch("GH-UNIX-PERSIST-002", "Periodic cron script could not be fully scanned", "Medium",
                "Persistence", "T1053.003", "Scheduled Task/Job: Cron", "GH-HYP-UNIX-PERSIST-002");
            match.Summary = incomplete.Count + " periodic cron script(s) could not be fully scanned under the limits: " +
                "1 MiB file bytes, 16384 physical-line bytes, 4096 command characters, or 8 continuation lines. Review the original scripts.";
            match.Explanation = "A bounded body scan was incomplete and found no persistence-category match. This is a coverage lead, not proof of maliciousness or execution.";
            PopulateEvidence(match, incomplete, 5);
            AddHypothesis(result, "GH-HYP-UNIX-PERSIST-002", "Review incompletely scanned cron scripts",
                "Does inspection of the complete original script reveal unapproved persistence?", match.Explanation,
                new[] { match.Id }, new[] { "unix", "cron", "coverage", "persistence" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixLaunchAgentRule(GuidedHuntResult result, List<Fact> facts, HashSet<Fact> persistMatched)
        {
            var matches = new List<Fact>();
            for (int i = 0; i < facts.Count; i++)
            {
                Fact fact = facts[i];
                if (fact == null || !string.Equals(fact.Source, "UacPersistence", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (persistMatched != null && persistMatched.Contains(fact))
                    continue;

                string mechanism = GetPersistenceMechanism(fact);
                if (!string.Equals(mechanism, "launchd-agent", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(mechanism, "launchd-daemon", StringComparison.OrdinalIgnoreCase))
                    continue;

                string executable = GetPersistenceExecutable(fact);
                if (string.IsNullOrWhiteSpace(executable))
                    continue;
                if (IsStandardLaunchdExecutablePath(executable))
                    continue;

                matches.Add(fact);
            }

            if (matches.Count == 0)
                return;

            var match = CreateMatch(
                "GH-UNIX-LAUNCHAGENT-001",
                "macOS launchd item points outside standard system or application paths",
                "Medium",
                "Persistence",
                "T1543.001",
                "Create or Modify System Process: Launch Agent",
                "GH-HYP-UNIX-LAUNCHAGENT-001");
            match.Summary = matches.Count.ToString(CultureInfo.InvariantCulture) +
                " launchd-agent or launchd-daemon fact(s) referenced an executable outside /System/, /usr/, /bin/, /sbin/, /Library/Apple/, and /Applications/ and should be reviewed.";
            match.Explanation = "The rule matched macOS launchd persistence facts not already flagged by GH-UNIX-PERSIST-001 whose executable path lies outside standard OS and Applications directories. Third-party software may legitimately install launchd items in /Library/ or user directories, so review code signature, bundle provenance, and trigger settings.";
            PopulateEvidence(match, matches, 5);
            AddHypothesis(result,
                "GH-HYP-UNIX-LAUNCHAGENT-001",
                "Review non-standard macOS launchd executable",
                "Does this launchd agent or daemon belong to approved third-party software, or does it represent unauthorized macOS persistence?",
                "macOS persistence commonly uses LaunchAgents and LaunchDaemons launching payloads from non-standard directories such as user homes or /Library/Application Support/.",
                new[] { "GH-UNIX-LAUNCHAGENT-001" },
                new[] { "unix", "macos", "launchd", "persistence" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixLdSoPreloadRule(GuidedHuntResult result, List<Fact> facts)
        {
            List<Fact> matches = facts.Where(f =>
                string.Equals(f.Source, "UacPersistence", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(GetPersistenceMechanism(f), "ld-so-preload", StringComparison.OrdinalIgnoreCase)).ToList();
            if (matches.Count == 0)
                return;

            var match = CreateMatch(
                "GH-UNIX-PRELOAD-001",
                "Dynamic linker preload entry (/etc/ld.so.preload) observed",
                "High",
                "Persistence / Defense Evasion",
                "T1574.006",
                "Hijack Execution Flow: Dynamic Linker Hijacking",
                "GH-HYP-UNIX-PRELOAD-001");
            match.Summary = matches.Count.ToString(CultureInfo.InvariantCulture) +
                " ld-so-preload fact(s) were observed; /etc/ld.so.preload entries may indicate dynamic linker hijacking or userland rootkit persistence and should be reviewed.";
            match.Explanation = "The rule matched UacPersistence facts with mechanism ld-so-preload. Preloading shared objects globally via /etc/ld.so.preload is uncommon on standard Linux hosts and can be used to inject code into every dynamically linked process. Verify the configured library path, package ownership, and file hash.";
            PopulateEvidence(match, matches, 5);
            AddHypothesis(result,
                "GH-HYP-UNIX-PRELOAD-001",
                "Verify /etc/ld.so.preload shared library",
                "Is the shared library listed in /etc/ld.so.preload part of an approved monitoring or security agent, or is it an unauthorized userland preload hijack?",
                "Global dynamic linker preloading executes inside nearly all user-space processes and is a classic Linux persistence and defense-evasion mechanism.",
                new[] { "GH-UNIX-PRELOAD-001" },
                new[] { "unix", "ld-preload", "persistence", "defense-evasion" });
            result.RuleMatches.Add(match);
        }

        private static bool IsRootAccountOnly(Fact fact)
        {
            List<string> users = GetEntityValues(fact, "User").ToList();
            if (users.Count == 0)
                return true;
            for (int i = 0; i < users.Count; i++)
            {
                if (!string.Equals(users[i], "root", StringComparison.Ordinal))
                    return false;
            }
            return true;
        }

        private static bool IsEmptyPasswordInteractiveAccount(Fact fact)
        {
            string passwordState = GetSemicolonDetailValue(fact.Details, "password_state", true, false);
            if (!string.Equals(passwordState, "empty", StringComparison.OrdinalIgnoreCase))
                return false;

            string shell = FirstEntity(fact, "LoginShell");
            if (string.IsNullOrWhiteSpace(shell))
                shell = GetSemicolonDetailValue(fact.Details, "shell", true, false);
            shell = (shell ?? "").Trim();

            if (shell.EndsWith("nologin", StringComparison.OrdinalIgnoreCase) ||
                shell.EndsWith("false", StringComparison.OrdinalIgnoreCase))
                return false;

            return true;
        }

        private static bool IsUnixAccountCreationFact(Fact fact)
        {
            if (fact == null)
                return false;

            if (string.Equals(fact.Source, "UacAudit", StringComparison.OrdinalIgnoreCase))
            {
                return string.Equals(fact.Action, "AccountCreated", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(fact.Action, "GroupCreated", StringComparison.OrdinalIgnoreCase);
            }

            if (string.Equals(fact.Source, "UacJournalEvent", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.Action, "JournalAccountChange", StringComparison.OrdinalIgnoreCase))
            {
                string identifier = GetSemicolonDetailValue(fact.Details, "identifier", false, true);
                return string.Equals(identifier, "adduser", StringComparison.Ordinal) ||
                    string.Equals(identifier, "addgroup", StringComparison.Ordinal) ||
                    string.Equals(identifier, "useradd", StringComparison.Ordinal) ||
                    string.Equals(identifier, "groupadd", StringComparison.Ordinal) ||
                    string.Equals(identifier, "usermod", StringComparison.Ordinal);
            }

            return false;
        }

        private static bool IsVerifiedAccountChange(Fact fact)
        {
            if (fact.Source == "UacAudit") return true;
            string id = GetSemicolonDetailValue(fact.Details, "identifier", false, true);
            string exe = FirstEntity(fact, "JournalExe");
            string comm = FirstEntity(fact, "JournalComm");
            string transport = FirstEntity(fact, "Transport");
            if (transport != "syslog" && transport != "journal") return false;
            if ((exe == "/usr/sbin/" + id || exe == "/sbin/" + id) &&
                GetEntityValues(fact, "User").Any(u => u == "uid:0")) return true;
            // _UID is journald-supplied metadata: uid 0 with _COMM equal to the identifier is trusted
            // (this also covers Debian adduser/addgroup, which run as perl with _EXE=/usr/bin/perl).
            if (string.IsNullOrEmpty(id) || comm != id || !GetEntityValues(fact, "User").Any(u => u == "uid:0"))
                return false;
            // A contradicting _EXE (for example comm=useradd but exe=/usr/sbin/groupadd) is not trusted.
            if (string.IsNullOrEmpty(exe)) return true;
            // _EXE must be the identifier's own binary in a system directory, or (only for the Debian
            // perl wrappers adduser/addgroup) the system perl interpreter.
            string[] systemDirs = { "/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/" };
            foreach (string dir in systemDirs)
            {
                if (exe == dir + id) return true;
                if ((id == "adduser" || id == "addgroup") && exe.StartsWith(dir + "perl", StringComparison.Ordinal) &&
                    IsPerlInterpreterName(exe.Substring(dir.Length)))
                    return true;
            }
            return false;
        }

        private static bool IsPerlInterpreterName(string name)
        {
            // perl, perl5, perl5.36.0 ...
            if (name == "perl") return true;
            if (!name.StartsWith("perl", StringComparison.Ordinal) || name.Length == 4) return false;
            // Each dot-separated version component must be non-empty digits: perl5, perl5.36.0.
            foreach (string part in name.Substring(4).Split('.'))
            {
                if (part.Length == 0) return false;
                foreach (char c in part)
                    if (c < '0' || c > '9') return false;
            }
            return true;
        }

        private static bool IsSuspiciousSshAuthorizedKeyFact(Fact fact)
        {
            if (fact == null || !string.Equals(fact.Source, "UacPersistence", StringComparison.OrdinalIgnoreCase))
                return false;

            string mechanism = GetPersistenceMechanism(fact);
            if (!string.Equals(mechanism, "ssh-authorized-key", StringComparison.OrdinalIgnoreCase))
                return false;

            if (GetEntityValues(fact, "User").Any(u => string.Equals(u, "root", StringComparison.Ordinal)))
                return true;

            string options;
            if (!TryGetSemicolonDetailValue(fact.Details, "options", false, true, out options))
                return false;
            return !string.IsNullOrEmpty(options) &&
                options.IndexOf("command=", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static string GetPersistenceMechanism(Fact fact)
        {
            string mechanism = FirstEntity(fact, "PersistenceMechanism");
            if (!string.IsNullOrWhiteSpace(mechanism))
                return mechanism.Trim();
            return GetSemicolonDetailValue(fact != null ? fact.Details : null, "mechanism", false, true);
        }

        private static string GetCronPeriodicScriptName(Fact fact)
        {
            if (fact == null)
                return "";

            string executable = GetPersistenceExecutable(fact);
            if (!string.IsNullOrWhiteSpace(executable))
                return ExtractBasename(executable);

            string path = FirstEntity(fact, "Path");
            if (!string.IsNullOrWhiteSpace(path))
                return ExtractBasename(path);

            string source = GetSemicolonDetailValue(fact.Details, "source", false, true);
            if (!string.IsNullOrWhiteSpace(source))
                return ExtractBasename(source);

            string name = FirstEntity(fact, "PersistenceName");
            if (string.IsNullOrWhiteSpace(name))
                name = FirstEntity(fact, "TaskName");
            if (string.IsNullOrWhiteSpace(name))
                name = GetSemicolonDetailValue(fact.Details, "name", false, true);
            return ExtractBasename(name);
        }

        internal static bool IsRunPartsExecutableName(string name)
        {
            if (string.IsNullOrEmpty(name))
                return false;
            for (int i = 0; i < name.Length; i++)
            {
                char c = name[i];
                bool ok = (c >= 'a' && c <= 'z') ||
                    (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') ||
                    c == '_' || c == '-';
                if (!ok)
                    return false;
            }
            return true;
        }

        private static string GetPersistenceExecutable(Fact fact)
        {
            if (fact == null || fact.EntityRefs == null)
                return "";

            string explicitExecutable = FirstEntity(fact, "PersistenceExecutable");
            if (!string.IsNullOrEmpty(explicitExecutable)) return explicitExecutable;
            string sourcePath = FirstEntity(fact, "PersistenceSource");
            var paths = new List<string>();
            for (int i = 0; i < fact.EntityRefs.Count; i++)
            {
                EntityRef entity = fact.EntityRefs[i];
                if (entity == null || !string.Equals(entity.Type, "Path", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (string.IsNullOrWhiteSpace(entity.Value))
                    continue;
                paths.Add(entity.Value.Trim());
            }

            if (paths.Count == 0)
                return "";

            for (int i = 0; i < paths.Count; i++)
            {
                if (string.IsNullOrEmpty(sourcePath) ||
                    !string.Equals(paths[i], sourcePath, StringComparison.OrdinalIgnoreCase))
                    return paths[i];
            }

            // All Path entities equalled sourcePath: only treat it as Executable if CommandLine starts with it.
            foreach (string cmd in GetEntityValues(fact, "CommandLine"))
            {
                if (string.Equals(cmd, sourcePath, StringComparison.Ordinal) ||
                    cmd.StartsWith(sourcePath + " ", StringComparison.Ordinal))
                    return sourcePath;
            }

            return "";
        }

        private static bool IsStandardLaunchdExecutablePath(string executable)
        {
            string p = (executable ?? "").Trim();
            if (p.Length == 0)
                return false;
            for (int i = 0; i < StandardLaunchdExecutablePrefixes.Length; i++)
            {
                if (p.StartsWith(StandardLaunchdExecutablePrefixes[i], StringComparison.Ordinal))
                    return true;
            }
            return false;
        }

        private static void MapPersistenceMechanismToAttack(string mechanism, out string techniqueId, out string techniqueName)
        {
            string m = (mechanism ?? "").Trim().ToLowerInvariant();
            if (m == "cron" || m == "anacron" || m == "cron-periodic-script")
            {
                techniqueId = "T1053.003";
                techniqueName = "Scheduled Task/Job: Cron";
                return;
            }
            if (m == "systemd-service" || m == "systemd-timer")
            {
                techniqueId = "T1543.002";
                techniqueName = "Create or Modify System Process: Systemd Service";
                return;
            }
            if (m == "rc-local")
            {
                techniqueId = "T1037.004";
                techniqueName = "Boot or Logon Initialization Scripts: RC Scripts";
                return;
            }
            if (m == "launchd-agent")
            {
                techniqueId = "T1543.001";
                techniqueName = "Create or Modify System Process: Launch Agent";
                return;
            }
            if (m == "launchd-daemon")
            {
                techniqueId = "T1543.004";
                techniqueName = "Create or Modify System Process: Launch Daemon";
                return;
            }
            techniqueId = "T1543";
            techniqueName = "Create or Modify System Process";
        }
    }
}
