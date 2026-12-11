using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        private sealed class ExeLinkEntry
        {
            public readonly Fact Fact;
            public readonly string Pid;
            public readonly string TargetPath;
            public readonly bool Deleted;

            public ExeLinkEntry(Fact fact, string pid, string targetPath, bool deleted)
            {
                Fact = fact;
                Pid = pid;
                TargetPath = targetPath;
                Deleted = deleted;
            }
        }

        private sealed class HiddenProcessMatch
        {
            public readonly Fact Fact;
            public readonly string Pid;
            public readonly string ExeTarget;
            public readonly bool ExeDeleted;

            public HiddenProcessMatch(Fact fact, string pid, string exeTarget, bool exeDeleted)
            {
                Fact = fact;
                Pid = pid;
                ExeTarget = exeTarget;
                ExeDeleted = exeDeleted;
            }
        }

        private static void AddUnixShellExecutionRule(GuidedHuntResult result, List<Fact> facts)
        {
            var matches = new List<Fact>();
            var patterns = new List<string>();
            var seenPatterns = new HashSet<string>(StringComparer.Ordinal);

            for (int i = 0; i < facts.Count; i++)
            {
                Fact fact = facts[i];
                if (fact == null)
                    continue;

                bool eligible =
                    string.Equals(fact.Source, "UacShellHistory", StringComparison.OrdinalIgnoreCase) ||
                    (string.Equals(fact.Source, "UacAudit", StringComparison.OrdinalIgnoreCase) &&
                     string.Equals(fact.Action, "ProcessExecutionObserved", StringComparison.OrdinalIgnoreCase));
                if (!eligible)
                    continue;

                bool matched = false;
                foreach (string cmd in GetEntityValues(fact, "CommandLine"))
                {
                    string pat = MatchSuspiciousUnixCommand(cmd);
                    if (string.Equals(pat, "reverse-shell", StringComparison.Ordinal) ||
                        string.Equals(pat, "download-exec", StringComparison.Ordinal))
                    {
                        matched = true;
                        if (seenPatterns.Add(pat))
                            patterns.Add(pat);
                    }
                }

                if (matched)
                    matches.Add(fact);
            }

            if (matches.Count == 0)
                return;

            var match = CreateMatch(
                "GH-UNIX-SHELL-001",
                "Suspicious Unix shell command pattern observed (reverse shell or download-exec)",
                "High",
                "Execution / C2",
                "T1059.004, T1105",
                "Command and Scripting Interpreter: Unix Shell; Ingress Tool Transfer",
                "GH-HYP-UNIX-SHELL-001");
            match.Summary = matches.Count.ToString(CultureInfo.InvariantCulture) +
                " shell history or audit execution fact(s) matched pattern(s) [" + string.Join(", ", patterns.ToArray()) +
                "], which may indicate interactive reverse-shell or download-and-execute activity and should be reviewed.";
            match.Explanation = "The rule matched UacShellHistory or UacAudit ProcessExecutionObserved facts whose CommandLine matched reverse-shell or download-exec patterns. Shell history entries record typed commands without independently proving successful execution; corroborate with audit logs, process snapshots, and network connections.";
            PopulateEvidence(match, matches, 5);
            AddHypothesis(result,
                "GH-HYP-UNIX-SHELL-001",
                "Review suspicious Unix shell command",
                "Was the reverse-shell or download-and-execute command an authorized administrative action or installer, or does it indicate payload staging or C2 activity?",
                "Commands piping remote downloads into a shell, making staged files executable, or opening interactive network sockets are high-signal execution and C2 leads.",
                new[] { "GH-UNIX-SHELL-001" },
                new[] { "unix", "shell", "execution", "c2" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixAntiForensicRule(GuidedHuntResult result, List<Fact> facts)
        {
            var highMatches = new List<Fact>();
            var journalMatches = new List<Fact>();
            var histControlMatches = new List<Fact>();
            var patterns = new List<string>();
            var seenPatterns = new HashSet<string>(StringComparer.Ordinal);
            bool sawAnyHistControl = false;

            for (int i = 0; i < facts.Count; i++)
            {
                Fact fact = facts[i];
                if (fact == null)
                    continue;

                bool eligible =
                    string.Equals(fact.Source, "UacShellHistory", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(fact.Source, "UacAudit", StringComparison.OrdinalIgnoreCase);
                if (!eligible)
                    continue;

                bool hasHigh = false;
                bool hasJournal = false;
                bool hasHistControl = false;

                foreach (string cmd in GetEntityValues(fact, "CommandLine"))
                {
                    string pat = MatchSuspiciousUnixCommand(cmd);
                    if (string.Equals(pat, "history-tamper", StringComparison.Ordinal) ||
                        string.Equals(pat, "log-tamper", StringComparison.Ordinal))
                    {
                        hasHigh = true;
                        if (seenPatterns.Add(pat))
                            patterns.Add(pat);
                    }
                    else if (string.Equals(pat, "journal-vacuum", StringComparison.Ordinal))
                    {
                        hasJournal = true;
                        if (seenPatterns.Add(pat))
                            patterns.Add(pat);
                    }

                    if (HasHistControlIgnoreSpace(cmd))
                        hasHistControl = true;
                }

                if (hasHistControl)
                    sawAnyHistControl = true;

                if (hasHigh)
                    highMatches.Add(fact);
                else if (hasJournal)
                    journalMatches.Add(fact);
                else if (hasHistControl)
                    histControlMatches.Add(fact);
            }

            if (highMatches.Count == 0 && journalMatches.Count == 0)
                return;

            bool isHigh = highMatches.Count > 0 || (journalMatches.Count > 0 && sawAnyHistControl);
            if (isHigh && sawAnyHistControl && seenPatterns.Add("history-tamper"))
                patterns.Add("history-tamper");

            int totalCount = highMatches.Count + journalMatches.Count + (isHigh ? histControlMatches.Count : 0);
            string severity = isHigh ? "High" : "Low";

            var match = CreateMatch(
                "GH-UNIX-ANTIFOR-001",
                "Possible Unix history or log tampering command observed",
                severity,
                "Defense Evasion",
                "T1070.003, T1070.002",
                "Indicator Removal: Clear Command History; Clear Linux or Mac System Logs",
                "GH-HYP-UNIX-ANTIFOR-001");

            if (isHigh)
            {
                match.Summary = totalCount.ToString(CultureInfo.InvariantCulture) +
                    " shell history or audit command fact(s) matched pattern(s) [" + string.Join(", ", patterns.ToArray()) +
                    "], which may indicate anti-forensic history or log tampering and should be reviewed.";
                match.Explanation = "The rule matched UacShellHistory or UacAudit facts with modifying history-tamper or /var/log/ log-tamper actions (such as deleting/truncating history files, linking history to /dev/null, unsetting HISTFILE, disabling history, or truncating /var/log files). Review surrounding timestamps, log gaps, and the acting user.";
            }
            else
            {
                match.Summary = totalCount.ToString(CultureInfo.InvariantCulture) +
                    " shell history or audit command fact(s) matched routine journalctl maintenance pattern(s) [" +
                    string.Join(", ", patterns.ToArray()) +
                    "] without other tampering indicators; review for routine log rotation vs. intentional log clearing.";
                match.Explanation = "Only journalctl --rotate or --vacuum-* commands were observed without corroborating history-tampering or /var/log/ destruction. Because journal rotation and vacuuming are commonly part of routine administration, severity is lowered to Low unless paired with other anti-forensic activity.";
            }

            int remaining = 5;
            if (highMatches.Count > 0)
            {
                int takeHigh = Math.Min(remaining, highMatches.Count);
                PopulateEvidence(match, highMatches, takeHigh);
                remaining -= takeHigh;
            }
            if (remaining > 0 && journalMatches.Count > 0)
            {
                int takeJournal = Math.Min(remaining, journalMatches.Count);
                PopulateEvidence(match, journalMatches, takeJournal);
                remaining -= takeJournal;
            }
            if (remaining > 0 && isHigh && histControlMatches.Count > 0)
            {
                PopulateEvidence(match, histControlMatches, Math.Min(remaining, histControlMatches.Count));
            }

            AddHypothesis(result,
                "GH-HYP-UNIX-ANTIFOR-001",
                "Investigate possible history or log tampering",
                "Who ran the history-clearing or log-truncation command, was it part of routine log maintenance, and what activity may be missing around that time window?",
                "Disabling shell history or truncating /var/log and journal logs can destroy investigative telemetry and should be reviewed against routine maintenance windows.",
                new[] { "GH-UNIX-ANTIFOR-001" },
                new[] { "unix", "anti-forensic", "defense-evasion", "log-tamper" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixStagingProcessRule(GuidedHuntResult result, List<Fact> facts)
        {
            List<Fact> matches = facts.Where(f =>
                string.Equals(f.Source, "Process", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(f.Action, "Executed", StringComparison.OrdinalIgnoreCase) &&
                GetEntityValues(f, "Path").Any(p => IsUnixAbsolutePath(p) && IsUnixStagingPath(p))).ToList();
            if (matches.Count == 0)
                return;

            var match = CreateMatch(
                "GH-UNIX-PROC-001",
                "Unix process observed running from a staging or hidden path",
                "Medium",
                "Execution",
                "T1059.004",
                "Command and Scripting Interpreter: Unix Shell",
                "GH-HYP-UNIX-PROC-001");
            match.Summary = matches.Count.ToString(CultureInfo.InvariantCulture) +
                " Unix process fact(s) executed from a staging directory (/tmp, /var/tmp, /dev/shm, /run/shm, /private/tmp) or a hidden path segment and should be reviewed.";
            match.Explanation = "The rule matched Process Executed facts whose Path is an absolute Unix path inside a common staging directory or hidden directory/file segment (excluding .well-known and standard XDG ~/.local/bin/ and ~/.local/share/flatpak/ prefixes). Review the full command line, running user, binary hash, and parent/network context to distinguish benign temporary helpers from dropped payloads.";
            PopulateEvidence(match, matches, 5);
            AddHypothesis(result,
                "GH-HYP-UNIX-PROC-001",
                "Triage Unix process running from staging path",
                "Is the process running from a temporary or hidden Unix directory an expected tool or installer, or a dropped payload?",
                "Processes executing directly from world-writable temporary directories or hidden folders are unusual for packaged Unix software and warrant review.",
                new[] { "GH-UNIX-PROC-001" },
                new[] { "unix", "process", "execution", "staging" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixDeletedProcessExeRule(GuidedHuntResult result, List<Fact> facts)
        {
            var stagingDeleted = new List<ExeLinkEntry>();
            var otherDeleted = new List<ExeLinkEntry>();

            for (int i = 0; i < facts.Count; i++)
            {
                Fact fact = facts[i];
                if (fact == null ||
                    !string.Equals(fact.Source, "UacProcessLink", StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(fact.Action, "ProcessExeLink", StringComparison.OrdinalIgnoreCase))
                    continue;

                string targetPath;
                bool deleted;
                if (!TryReadProcessLinkInfo(fact, out targetPath, out deleted) || !deleted)
                    continue;

                string pid = GetProcessLinkPid(fact);
                var entry = new ExeLinkEntry(fact, pid, targetPath, true);
                if (IsUnixStagingPath(targetPath))
                    stagingDeleted.Add(entry);
                else
                    otherDeleted.Add(entry);
            }

            if (stagingDeleted.Count == 0 && otherDeleted.Count == 0)
                return;

            bool hasStaging = stagingDeleted.Count > 0;
            string severity = hasStaging ? "High" : "Low";
            int totalCount = stagingDeleted.Count + otherDeleted.Count;

            List<ExeLinkEntry> summaryEntries = hasStaging
                ? stagingDeleted.Concat(otherDeleted).Take(5).ToList()
                : otherDeleted.Take(5).ToList();
            string sampleList = string.Join(", ", summaryEntries.Select(e =>
                (string.IsNullOrEmpty(e.Pid) ? "?" : e.Pid) + " -> " + QuoteUnixEvidence(e.TargetPath) + " (deleted)").Select(LimitUnixLabel).ToArray());
            if (totalCount > summaryEntries.Count) sampleList += " (+" + (totalCount - summaryEntries.Count) + " more groups)";

            var match = CreateMatch(
                "GH-UNIX-PROC-002",
                "Unix process running from a deleted executable",
                severity,
                "Defense Evasion",
                "T1070.004",
                "Indicator Removal: File Deletion",
                "GH-HYP-UNIX-PROC-002");

            if (hasStaging)
            {
                match.Summary = totalCount.ToString(CultureInfo.InvariantCulture) +
                    " process exe link(s) pointed to a deleted binary (" +
                    stagingDeleted.Count.ToString(CultureInfo.InvariantCulture) +
                    " under a staging or hidden path): " + sampleList +
                    ". Running a deleted executable from a staging or hidden directory may indicate self-deleting malware or fileless staging and should be reviewed.";
                match.Explanation = "The rule matched UacProcessLink ProcessExeLink facts marked as deleted whose target lies inside a Unix staging or hidden path (IsUnixStagingPath). Adversaries often unlink binaries after launch from /tmp, /dev/shm, or hidden folders to impede collection. Review /proc/<pid> metadata, open network sockets, and hidden-PID findings.";
            }
            else
            {
                match.Summary = totalCount.ToString(CultureInfo.InvariantCulture) +
                    " process exe link(s) pointed to a deleted binary outside staging/hidden paths: " +
                    sampleList + ". Package upgrades commonly leave running daemons pointing to deleted executables; check for recent package upgrades before escalating.";
                match.Explanation = "The rule matched UacProcessLink ProcessExeLink facts marked as deleted outside staging and hidden paths. Routine OS or package updates replace binaries on disk while existing daemons keep running the unlinked inode, so check for recent package upgrades and correlate with UacPackage/system logs.";
            }

            int remaining = 5;
            if (stagingDeleted.Count > 0)
            {
                int take = Math.Min(remaining, stagingDeleted.Count);
                PopulateEvidence(match, stagingDeleted.Select(e => e.Fact).ToList(), take);
                remaining -= take;
            }
            if (remaining > 0 && otherDeleted.Count > 0)
            {
                PopulateEvidence(match, otherDeleted.Select(e => e.Fact).ToList(),
                    Math.Min(remaining, otherDeleted.Count));
            }

            AddHypothesis(result,
                "GH-HYP-UNIX-PROC-002",
                "Investigate running process with deleted executable",
                "Is the deleted executable caused by a recent package upgrade of a legitimate daemon, or does it represent a payload unlinked from disk after launch?",
                "Deleted executables under /tmp, /dev/shm, or hidden directories are strong defense-evasion leads, whereas deleted binaries under /usr or /sbin often reflect pending daemon restarts after package updates.",
                new[] { "GH-UNIX-PROC-002" },
                new[] { "unix", "process", "deleted-exe", "defense-evasion" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixStagingProcessCwdRule(GuidedHuntResult result, List<Fact> facts, Dictionary<string, ExeLinkEntry> exeByPid)
        {
            var highCwdFacts = new List<Fact>();
            var mediumCwdFacts = new List<Fact>();
            var pairedExeFacts = new List<Fact>();
            var seenPairedExe = new HashSet<Fact>();
            var summarySamples = new List<string>();

            for (int i = 0; i < facts.Count; i++)
            {
                Fact fact = facts[i];
                if (fact == null ||
                    !string.Equals(fact.Source, "UacProcessLink", StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(fact.Action, "ProcessCwdLink", StringComparison.OrdinalIgnoreCase))
                    continue;

                string cwdPath;
                bool cwdDeleted;
                if (!TryReadProcessLinkInfo(fact, out cwdPath, out cwdDeleted))
                    continue;
                if (!IsUnixStagingDirectory(cwdPath))
                    continue;

                string pid = GetProcessLinkPid(fact);
                ExeLinkEntry riskyExe = FindRiskyExeForPid(exeByPid, ProcessLinkScopeKey(fact));
                if (riskyExe != null)
                {
                    highCwdFacts.Add(fact);
                    if (seenPairedExe.Add(riskyExe.Fact))
                        pairedExeFacts.Add(riskyExe.Fact);
                    if (summarySamples.Count < 5)
                    {
                        summarySamples.Add((string.IsNullOrEmpty(pid) ? "?" : pid) +
                            " (cwd=" + QuoteUnixEvidence(cwdPath) + ", exe=" + QuoteUnixEvidence(riskyExe.TargetPath) +
                            (riskyExe.Deleted ? " (deleted)" : "") + ")");
                    }
                }
                else
                {
                    mediumCwdFacts.Add(fact);
                }
            }

            if (highCwdFacts.Count == 0 && mediumCwdFacts.Count == 0)
                return;

            if (summarySamples.Count < 5)
            {
                for (int i = 0; i < mediumCwdFacts.Count && summarySamples.Count < 5; i++)
                {
                    string pid = GetProcessLinkPid(mediumCwdFacts[i]);
                    string cwdPath;
                    bool cwdDeleted;
                    TryReadProcessLinkInfo(mediumCwdFacts[i], out cwdPath, out cwdDeleted);
                    summarySamples.Add((string.IsNullOrEmpty(pid) ? "?" : pid) + " (cwd=" + QuoteUnixEvidence(cwdPath) + ")");
                }
            }

            bool isHigh = highCwdFacts.Count > 0;
            string severity = isHigh ? "High" : "Medium";
            int totalCount = highCwdFacts.Count + mediumCwdFacts.Count;

            var match = CreateMatch(
                "GH-UNIX-PROC-003",
                "Unix process working directory is inside a staging or hidden directory",
                severity,
                "Execution",
                "T1059.004",
                "Command and Scripting Interpreter: Unix Shell",
                "GH-HYP-UNIX-PROC-003");
            match.Summary = totalCount.ToString(CultureInfo.InvariantCulture) +
                " process cwd link(s) pointed to a staging (/tmp, /var/tmp, /dev/shm) or hidden directory" +
                (isHigh
                    ? (" (" + highCwdFacts.Count.ToString(CultureInfo.InvariantCulture) +
                       " also had a staging or deleted exe)")
                    : "") +
                ": " + BoundedUnixLabels(summarySamples) + (totalCount > summarySamples.Count ? " (+" + (totalCount - summarySamples.Count) + " more groups)" : "") +
                ". Review whether these processes are benign temporary jobs or staged payloads.";
            match.Explanation = isHigh
                ? "The rule matched UacProcessLink ProcessCwdLink facts whose working directory is under a Unix staging or hidden directory (excluding standard XDG ~/.local/bin/ and ~/.local/share/flatpak/) and found that at least one matching PID also had a staging or deleted /proc/<pid>/exe link. Review the binary, command line, user, and network connections."
                : "The rule matched UacProcessLink ProcessCwdLink facts whose working directory is under a Unix staging or hidden directory (excluding standard XDG ~/.local/bin/ and ~/.local/share/flatpak/). Interactive shells or build tools can sometimes run from /tmp, so correlate with the process executable and command line.";

            int remaining = 5;
            if (highCwdFacts.Count > 0)
            {
                int reserveExe = pairedExeFacts.Count > 0 ? 1 : 0;
                int takeHigh = Math.Min(remaining - reserveExe, highCwdFacts.Count);
                if (takeHigh > 0)
                {
                    PopulateEvidence(match, highCwdFacts, takeHigh);
                    remaining -= takeHigh;
                }
                if (remaining > 0 && pairedExeFacts.Count > 0)
                {
                    int takeExe = Math.Min(remaining, pairedExeFacts.Count);
                    PopulateEvidence(match, pairedExeFacts, takeExe);
                    remaining -= takeExe;
                }
            }
            if (remaining > 0 && mediumCwdFacts.Count > 0)
            {
                PopulateEvidence(match, mediumCwdFacts, Math.Min(remaining, mediumCwdFacts.Count));
            }

            AddHypothesis(result,
                "GH-HYP-UNIX-PROC-003",
                "Triage Unix process with staging working directory",
                "Why is the process running with its working directory inside a temporary or hidden path, and does its executable match an expected system package?",
                "Processes operating out of /tmp, /var/tmp, /dev/shm, or hidden directories - especially when paired with a staging or deleted executable - are common indicators of dropped toolkits or miners.",
                new[] { "GH-UNIX-PROC-003" },
                new[] { "unix", "process", "cwd", "staging", "execution" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixHiddenProcessRootkitRule(GuidedHuntResult result, List<Fact> facts, Dictionary<string, ExeLinkEntry> exeByPid)
        {
            var confirmed = new List<HiddenProcessMatch>();
            var seenConfirmedPids = new HashSet<string>(StringComparer.Ordinal);
            var seenRacePids = new HashSet<string>(StringComparer.Ordinal);

            for (int i = 0; i < facts.Count; i++)
            {
                Fact fact = facts[i];
                if (fact == null ||
                    !string.Equals(fact.Source, "UacHiddenProcess", StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(fact.Action, "HiddenProcessObserved", StringComparison.OrdinalIgnoreCase))
                    continue;

                string pid = GetProcessLinkPid(fact);
                if (string.IsNullOrEmpty(pid))
                    continue;

                string exeTarget;
                bool exeDeleted;
                bool hasExe = TryResolveHiddenProcessExe(fact, pid, exeByPid, out exeTarget, out exeDeleted);
                if (hasExe && !string.IsNullOrEmpty(exeTarget))
                {
                    if (seenConfirmedPids.Add(ProcessLinkScopeKey(fact)))
                        confirmed.Add(new HiddenProcessMatch(fact, pid, exeTarget, exeDeleted));
                }
                else
                {
                    seenRacePids.Add(ProcessLinkScopeKey(fact));
                }
            }

            if (confirmed.Count == 0)
                return;

            // Remove any PID from race count if it was also confirmed elsewhere.
            seenRacePids.ExceptWith(seenConfirmedPids);
            int raceCount = seenRacePids.Count;

            List<HiddenProcessMatch> ordered = confirmed
                .OrderByDescending(m => (m.ExeDeleted || IsUnixStagingPath(m.ExeTarget)) ? 1 : 0)
                .ThenBy(m => ParsePidSortKey(m.Pid))
                .ThenBy(m => m.Pid, StringComparer.Ordinal)
                .ToList();

            string pidSummary = string.Join(", ", ordered.Take(5).Select(m =>
                m.Pid + " -> " + QuoteUnixEvidence(m.ExeTarget) + (m.ExeDeleted ? " (deleted)" : "")).Select(LimitUnixLabel).ToArray());
            if (ordered.Count > 5)
            {
                pidSummary += " (+" + (ordered.Count - 5).ToString(CultureInfo.InvariantCulture) + " more)";
            }

            var match = CreateMatch(
                "GH-UNIX-ROOTKIT-001",
                "Hidden process PID(s) present in /proc with exe link but absent from ps",
                "High",
                "Defense Evasion",
                "T1014, T1564",
                "Rootkit; Hide Artifacts",
                "GH-HYP-UNIX-ROOTKIT-001");
            match.Summary = ordered.Count.ToString(CultureInfo.InvariantCulture) +
                " hidden PID(s) observed in /proc with a /proc/<pid>/exe link but missing from ps: " +
                pidSummary + "; ignored " + raceCount.ToString(CultureInfo.InvariantCulture) +
                " PID(s) without an exe link as likely collection races. This may indicate process hiding via a userland or kernel rootkit and should be reviewed.";
            match.Explanation = "The rule matched UacHiddenProcess facts that also had a corresponding /proc/<pid>/exe target (either enriched during intake or matched in UacProcessLink). Short-lived collector or system PIDs without an exe link were ignored as likely collection races. Review /etc/ld.so.preload, loaded kernel modules, binary paths, and active network connections.";

            var candidates = facts.Where(f => f.Source == "UacProcessLink" && f.Action == "ProcessExeLink" && seenConfirmedPids.Contains(ProcessLinkScopeKey(f))).ToList();
            if (candidates.Count > 0) match.Summary += " Exe candidates: " + SummarizeProcessCandidates(candidates, facts.Where(f => f.Source == "UacProcessLink")) + ".";
            if (ordered.Any(m => GetSemicolonDetailValue(m.Fact.Details, "link_conflict", false, true) == "1"))
                match.Summary += " exe link conflicting: candidates may include forged lines.";
            if (candidates.Count > 0)
                foreach (Fact candidate in OrderProcessCandidates(candidates, facts.Where(f => f.Source == "UacProcessLink")).Distinct().Take(5))
                    PopulateEvidence(match, new List<Fact> { candidate }, 1);
            else PopulateEvidence(match, ordered.Select(m => m.Fact).ToList(), 5);

            AddHypothesis(result,
                "GH-HYP-UNIX-ROOTKIT-001",
                "Investigate processes hidden from ps",
                "Why were long-lived PIDs visible in /proc/<pid>/exe missing from ps output - is a userland LD_PRELOAD hook, bind-mount, or kernel rootkit hiding them?",
                "A PID that lived long enough to appear in both hidden_pids_for_ps_command.txt and /proc/<pid>/exe is unlikely to be a benign collection race and is a high-signal indicator of process hiding.",
                new[] { "GH-UNIX-ROOTKIT-001" },
                new[] { "unix", "rootkit", "hidden-process", "defense-evasion" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixWebShellRule(GuidedHuntResult result, List<Fact> facts)
        {
            List<Fact> matches = facts.Where(f =>
                string.Equals(f.Source, "UacWebServer", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(f.Action, "HttpRequestObserved", StringComparison.OrdinalIgnoreCase) &&
                GetEntityValues(f, "HttpStatus").Any(s => string.Equals(s, "200", StringComparison.Ordinal)) &&
                GetEntityValues(f, "RequestTarget").Any(t => IsWebShellRequestTarget(t))).ToList();
            if (matches.Count == 0)
                return;

            var remotes = new List<string>();
            var seenRemotes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < matches.Count; i++)
            {
                bool addedIp = false;
                foreach (string ip in GetEntityValues(matches[i], "RemoteIP"))
                {
                    addedIp = true;
                    if (seenRemotes.Add(ip))
                        remotes.Add(ip);
                }
                if (!addedIp)
                {
                    foreach (string name in GetEntityValues(matches[i], "RemoteName"))
                    {
                        if (seenRemotes.Add(name))
                            remotes.Add(name);
                    }
                }
            }
            remotes.Sort(StringComparer.OrdinalIgnoreCase);

            string remoteSummary = remotes.Count == 0 ? "(none recorded)" : BoundedUnixLabels(remotes);

            var match = CreateMatch(
                "GH-UNIX-WEBSHELL-001",
                "Possible web-shell HTTP 200 request pattern observed",
                "High",
                "Persistence",
                "T1505.003",
                "Server Software Component: Web Shell",
                "GH-HYP-UNIX-WEBSHELL-001");
            match.Summary = matches.Count.ToString(CultureInfo.InvariantCulture) +
                " HTTP 200 web request fact(s) matched web-shell query/function or upload-directory script patterns across " +
                remotes.Count.ToString(CultureInfo.InvariantCulture) + " distinct remote(s): " + remoteSummary +
                ". Review the target files on disk and web server logs.";
            match.Explanation = "The rule matched UacWebServer HttpRequestObserved facts with HTTP status 200 whose RequestTarget contained suspicious command query keys, code-execution function names, or script extensions under common upload/image/tmp directories. HTTP status 200 and remote address/name headers may be affected by application routing or proxies, so review the corresponding web-root file and process activity.";
            PopulateEvidence(match, matches, 5);
            AddHypothesis(result,
                "GH-HYP-UNIX-WEBSHELL-001",
                "Investigate suspected web-shell HTTP requests",
                "Do the HTTP 200 requests correspond to legitimate application endpoints, or do they indicate interaction with a deployed web shell?",
                "Successful HTTP 200 requests carrying command parameters or invoking scripts inside upload/image/tmp paths are strong leads for web-shell persistence or exploitation.",
                new[] { "GH-UNIX-WEBSHELL-001" },
                new[] { "unix", "web-shell", "persistence", "web-server" });
            result.RuleMatches.Add(match);
        }

        private static Dictionary<string, ExeLinkEntry> BuildExeLinkIndex(List<Fact> facts)
        {
            var index = new Dictionary<string, ExeLinkEntry>(StringComparer.Ordinal);
            for (int i = 0; i < facts.Count; i++)
            {
                Fact fact = facts[i];
                if (fact == null ||
                    !string.Equals(fact.Source, "UacProcessLink", StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(fact.Action, "ProcessExeLink", StringComparison.OrdinalIgnoreCase))
                    continue;

                string pid = GetProcessLinkPid(fact);
                string targetPath;
                bool deleted;
                if (string.IsNullOrEmpty(pid) || !TryReadProcessLinkInfo(fact, out targetPath, out deleted))
                    continue;

                string key = ProcessLinkScopeKey(fact);
                ExeLinkEntry prior;
                if (!index.TryGetValue(key, out prior) ||
                    (!(prior.Deleted || IsUnixStagingPath(prior.TargetPath)) && (deleted || IsUnixStagingPath(targetPath))))
                    index[key] = new ExeLinkEntry(fact, pid, targetPath, deleted);
            }
            return index;
        }

        private static ExeLinkEntry FindRiskyExeForPid(Dictionary<string, ExeLinkEntry> exeByPid, string key)
        {
            ExeLinkEntry entry;
            return exeByPid.TryGetValue(key, out entry) &&
                (entry.Deleted || IsUnixStagingPath(entry.TargetPath)) ? entry : null;
        }

        private static bool TryResolveHiddenProcessExe(
            Fact fact,
            string pid,
            Dictionary<string, ExeLinkEntry> exeByPid,
            out string exeTarget,
            out bool exeDeleted)
        {
            exeTarget = "";
            exeDeleted = false;

            string targetDetail;
            bool hasTargetDetail = TryGetSemicolonDetailValue(fact.Details, "exe_target", false, true, out targetDetail);
            string hasExeDetail;
            bool hasExeFlag = TryGetSemicolonDetailValue(fact.Details, "has_exe", false, true, out hasExeDetail) &&
                IsTruthyDetailFlag(hasExeDetail);
            string exeDeletedDetail;
            bool deletedFlag = TryGetSemicolonDetailValue(fact.Details, "exe_deleted", false, true, out exeDeletedDetail) &&
                IsTruthyDetailFlag(exeDeletedDetail);

            if (hasTargetDetail && !string.IsNullOrWhiteSpace(targetDetail))
            {
                exeTarget = StripDeletedSuffix(targetDetail, ref deletedFlag);
                exeDeleted = deletedFlag;
                return !string.IsNullOrWhiteSpace(exeTarget);
            }

            if (hasExeFlag)
            {
                string pathEntity = FirstEntity(fact, "Path");
                if (!string.IsNullOrWhiteSpace(pathEntity))
                {
                    exeTarget = StripDeletedSuffix(pathEntity, ref deletedFlag);
                    exeDeleted = deletedFlag;
                    return !string.IsNullOrWhiteSpace(exeTarget);
                }
            }

            ExeLinkEntry chosen;
            if (exeByPid.TryGetValue(ProcessLinkScopeKey(fact), out chosen))
            {
                exeTarget = chosen.TargetPath;
                exeDeleted = chosen.Deleted;
                return !string.IsNullOrWhiteSpace(exeTarget);
            }

            return false;
        }

        private static string GetProcessLinkPid(Fact fact)
        {
            if (fact == null)
                return "";
            string pid = FirstEntity(fact, "ProcessId");
            if (!string.IsNullOrWhiteSpace(pid))
                return pid.Trim();
            string detailPid;
            if (TryGetSemicolonDetailValue(fact.Details, "pid", false, true, out detailPid))
                return detailPid.Trim();
            return "";
        }

        private static bool TryReadProcessLinkInfo(Fact fact, out string targetPath, out bool deleted)
        {
            targetPath = "";
            deleted = false;
            if (fact == null)
                return false;

            string deletedDetail;
            if (TryGetSemicolonDetailValue(fact.Details, "deleted", false, true, out deletedDetail) &&
                IsTruthyDetailFlag(deletedDetail))
                deleted = true;

            string rawTarget;
            if (!TryGetSemicolonDetailValue(fact.Details, "target", false, true, out rawTarget) ||
                string.IsNullOrWhiteSpace(rawTarget))
                rawTarget = FirstEntity(fact, "Path");

            if (string.IsNullOrWhiteSpace(rawTarget))
                return false;

            targetPath = StripDeletedSuffix(rawTarget.Trim(), ref deleted);
            return !string.IsNullOrWhiteSpace(targetPath);
        }

        private static string StripDeletedSuffix(string path, ref bool deleted)
        {
            const string suffix = " (deleted)";
            string value = path ?? "";
            if (value.EndsWith(suffix, StringComparison.Ordinal))
            {
                deleted = true;
                return value.Substring(0, value.Length - suffix.Length);
            }
            return value;
        }

        private static long ParsePidSortKey(string pid)
        {
            long value;
            if (long.TryParse(pid ?? "", NumberStyles.None, CultureInfo.InvariantCulture, out value))
                return value;
            return long.MaxValue;
        }
    }
}
