using System.Collections.Generic;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        // Unix Guided Hunt rule inventory (facts-only, evidence limit 5 per rule):
        //   Auth (GuidedHunt.Unix.Auth.cs):
        //     - GH-UNIX-SSHBRUTE-001   (High/Medium)  SSH failures strictly before accepted login from same IP
        //     - GH-UNIX-SSHBRUTE-002   (Low)          High-volume auth failures without observed SSH success
        //   Persistence & Accounts (GuidedHunt.Unix.Persistence.cs):
        //     - GH-UNIX-ACCT-001       (High)         Non-root account with UID 0
        //     - GH-UNIX-ACCT-002       (Medium)       Interactive Unix account with empty password state
        //     - GH-UNIX-ACCT-003       (Medium)       Unix account or group creation/modification event
        //     - GH-UNIX-SSHKEY-001     (Medium)       Root SSH authorized key or forced-command key option
        //     - GH-UNIX-PERSIST-003    (Low)          Network fetch in a periodic cron script
        //     - GH-UNIX-PERSIST-002    (Medium)       Periodic cron body scan incomplete without persistence match
        //     - GH-UNIX-PERSIST-001    (High)         Unix persistence referencing staging path or suspicious command
        //     - GH-UNIX-LAUNCHAGENT-001 (Medium)      macOS launchd item outside standard OS/App paths
        //     - GH-UNIX-PRELOAD-001    (High)         Dynamic linker preload entry (/etc/ld.so.preload)
        //   Activity, Processes, Rootkit & Web (GuidedHunt.Unix.Activity.cs):
        //     - GH-UNIX-SHELL-001      (High)         Reverse-shell or download-exec command pattern
        //     - GH-UNIX-ANTIFOR-001    (High/Low)     History/log tampering (journalctl rotate/vacuum alone = Low)
        //     - GH-UNIX-PROC-001       (Medium)       Unix process running from staging or hidden path
        //     - GH-UNIX-PROC-002       (High/Low)     Process with deleted /proc/<pid>/exe target
        //     - GH-UNIX-PROC-003       (High/Medium)  Process with /proc/<pid>/cwd in staging or hidden directory
        //     - GH-UNIX-ROOTKIT-001    (High)         Hidden PID present in /proc with exe link, absent from ps
        //     - GH-UNIX-WEBSHELL-001   (High)         HTTP 200 web-shell request pattern
        //   Recorded commands (GuidedHunt.Unix.Commands.cs, parser in GuidedHunt.Unix.CommandParser.cs):
        //     - GH-UNIX-CRED-001       (Medium)       Command read or copied /etc/shadow or /etc/gshadow
        //     - GH-UNIX-RECON-001      (Medium)       Enumeration tool such as linpeas or pspy executed
        //     - GH-UNIX-PRIVESC-001    (Medium)       Root shell after sudo of a program with a shell escape
        //     - GH-UNIX-PRELOAD-001    (High)         Command wrote /etc/ld.so.preload (second match of the rule above)
        //     - GH-UNIX-SSHKEY-002     (Medium)       Command wrote an authorized_keys file
        //     - GH-UNIX-PERSIST-004    (Medium)       systemd Exec line starts a background program through a shell
        //     - GH-UNIX-EXEC-001       (Medium/Low)   Dynamic loader executed a program outside the system folders
        //     - GH-UNIX-IMPACT-001     (High/Medium/Low) Backup folder or snapshots deleted
        //     - GH-UNIX-IMPACT-002     (Medium)       Logging or security service stopped
        //     - GH-UNIX-ACCT-004       (Low)          Account or group deleted
        private static void EvaluateUnixRules(GuidedHuntResult result, List<Fact> facts)
        {
            AddUnixSshBruteRules(result, facts);
            AddUnixUidZeroAccountRule(result, facts);
            AddUnixEmptyPasswordAccountRule(result, facts);
            AddUnixAccountCreationRule(result, facts);
            AddUnixSshAuthorizedKeyRule(result, facts);
            HashSet<Fact> persistMatched = AddUnixPersistenceRule(result, facts);
            AddUnixIncompletePeriodicRule(result, facts, persistMatched);
            AddUnixPeriodicFetchRule(result, facts, persistMatched);
            AddUnixLaunchAgentRule(result, facts, persistMatched);
            AddUnixLdSoPreloadRule(result, facts);
            AddUnixShellExecutionRule(result, facts);
            AddUnixAntiForensicRule(result, facts);
            AddUnixCommandRules(result, facts, persistMatched);
            AddUnixStagingProcessRule(result, facts);
            facts = FilterConflictingProcessLinks(result, facts);
            var uncontested = facts.FindAll(f => !IsProcLinkFact(f) || GetSemicolonDetailValue(f.Details,
                f.Action == "ProcessCwdLink" ? "cwd_conflict" : "exe_conflict", false, true) != "1");
            AddUnixDeletedProcessExeRule(result, uncontested);
            Dictionary<string, ExeLinkEntry> exeIndex = BuildExeLinkIndex(facts);
            AddUnixStagingProcessCwdRule(result, uncontested, BuildExeLinkIndex(uncontested));
            AddUnixHiddenProcessRootkitRule(result, facts, exeIndex);
            AddUnixWebShellRule(result, facts);
        }
    }
}
