using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        internal sealed class UacAuthTrustInfo
        {
            public string Origin;
            public bool HasOrigin;
            public bool UserSuspicious;
            public bool RemoteAmbiguous;

            public UacAuthTrustInfo()
            {
                Origin = "";
            }

            public bool IsFlagged
            {
                get { return UserSuspicious || RemoteAmbiguous; }
            }

            public bool IsTrusted
            {
                get { return HasOrigin && string.Equals(Origin, "verified", StringComparison.Ordinal) && !IsFlagged; }
            }

            public bool IsTextSourced
            {
                get { return !HasOrigin && !IsFlagged; }
            }
        }

        private sealed class SshAcceptedEntry
        {
            public readonly Fact Fact;
            public readonly bool IsTrusted;

            public SshAcceptedEntry(Fact fact, bool isTrusted)
            {
                Fact = fact;
                IsTrusted = isTrusted;
            }
        }

        private sealed class TimedFailure
        {
            public readonly long UtcTicks;
            public readonly Fact Fact;

            public TimedFailure(long utcTicks, Fact fact)
            {
                UtcTicks = utcTicks;
                Fact = fact;
            }
        }

        private sealed class SshBruteSuccessMatch
        {
            public readonly string Ip;
            public readonly SshAcceptedEntry Accepted;
            public readonly long AcceptedUtcTicks;
            public readonly int PriorFailureCount;
            public readonly List<Fact> SampleFailures;

            public SshBruteSuccessMatch(
                string ip,
                SshAcceptedEntry accepted,
                long acceptedUtcTicks,
                int priorFailureCount,
                List<Fact> sampleFailures)
            {
                Ip = ip;
                Accepted = accepted;
                AcceptedUtcTicks = acceptedUtcTicks;
                PriorFailureCount = priorFailureCount;
                SampleFailures = sampleFailures;
            }
        }

        private sealed class IpFailureGroup
        {
            public readonly string Ip;
            public readonly List<Fact> Failures;

            public IpFailureGroup(string ip, List<Fact> failures)
            {
                Ip = ip;
                Failures = failures;
            }
        }

        internal static UacAuthTrustInfo ParseUacAuthDetails(string details)
        {
            var info = new UacAuthTrustInfo();
            if (string.IsNullOrEmpty(details))
                return info;

            string[] parts = details.Split(new string[] { " | " }, StringSplitOptions.None);
            for (int i = 0; i < parts.Length; i++)
            {
                string part = parts[i];
                if (string.IsNullOrWhiteSpace(part))
                    continue;
                int eq = part.IndexOf('=');
                if (eq <= 0)
                    continue;

                string key = UnescapePercent(part.Substring(0, eq).Trim());
                string val = UnescapePercent(part.Substring(eq + 1).Trim());

                if (string.Equals(key, "origin", StringComparison.OrdinalIgnoreCase))
                {
                    if (info.HasOrigin)
                    {
                        info.Origin = "unverified";
                    }
                    else
                    {
                        info.HasOrigin = true;
                        info.Origin = val;
                    }
                }
                else if (string.Equals(key, "user_suspicious", StringComparison.OrdinalIgnoreCase))
                {
                    if (IsTruthyDetailFlag(val))
                        info.UserSuspicious = true;
                }
                else if (string.Equals(key, "remote_ambiguous", StringComparison.OrdinalIgnoreCase))
                {
                    if (IsTruthyDetailFlag(val))
                        info.RemoteAmbiguous = true;
                }
            }

            return info;
        }

        private static void AddUnixSshBruteRules(GuidedHuntResult result, List<Fact> facts)
        {
            var failuresByIp = new Dictionary<string, List<Fact>>(StringComparer.OrdinalIgnoreCase);
            var validAcceptedByIp = new Dictionary<string, List<SshAcceptedEntry>>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < facts.Count; i++)
            {
                Fact fact = facts[i];
                if (fact == null)
                    continue;

                if (IsUnixAuthFailureFact(fact))
                {
                    foreach (string ip in GetEntityValues(fact, "RemoteIP"))
                    {
                        List<Fact> list;
                        if (!failuresByIp.TryGetValue(ip, out list))
                        {
                            list = new List<Fact>();
                            failuresByIp[ip] = list;
                        }
                        list.Add(fact);
                    }
                }
                else if (string.Equals(fact.Source, "UacAuth", StringComparison.OrdinalIgnoreCase) &&
                         string.Equals(fact.Action, "SshLoginAccepted", StringComparison.OrdinalIgnoreCase))
                {
                    UacAuthTrustInfo trust = ParseUacAuthDetails(fact.Details);
                    if (!trust.IsTrusted && !trust.IsTextSourced)
                        continue;

                    foreach (string ip in GetEntityValues(fact, "RemoteIP"))
                    {
                        List<SshAcceptedEntry> list;
                        if (!validAcceptedByIp.TryGetValue(ip, out list))
                        {
                            list = new List<SshAcceptedEntry>();
                            validAcceptedByIp[ip] = list;
                        }
                        list.Add(new SshAcceptedEntry(fact, trust.IsTrusted));
                    }
                }
            }

            AddUnixSshBruteSuccessRule(result, failuresByIp, validAcceptedByIp);
            AddUnixSshBruteVolumeRule(result, failuresByIp, validAcceptedByIp);
        }

        private static void AddUnixSshBruteSuccessRule(
            GuidedHuntResult result,
            Dictionary<string, List<Fact>> failuresByIp,
            Dictionary<string, List<SshAcceptedEntry>> validAcceptedByIp)
        {
            var matchedPerIp = new List<SshBruteSuccessMatch>();

            foreach (KeyValuePair<string, List<SshAcceptedEntry>> kvp in validAcceptedByIp)
            {
                string ip = kvp.Key;
                List<Fact> ipFailures;
                if (!failuresByIp.TryGetValue(ip, out ipFailures) || ipFailures == null || ipFailures.Count < 10)
                    continue;

                // Only failures with usable timestamps can establish strictly-earlier chronology.
                var timedFailures = new List<TimedFailure>(ipFailures.Count);
                for (int j = 0; j < ipFailures.Count; j++)
                {
                    Fact fail = ipFailures[j];
                    if (fail == null || !FactTimeMetadata.HasUsableTime(fail.Time))
                        continue;
                    timedFailures.Add(new TimedFailure(FactStore.ToComparableUtc(fail.Time).Ticks, fail));
                }
                if (timedFailures.Count < 10)
                    continue;

                timedFailures.Sort(CompareTimedFailures);

                SshAcceptedEntry bestEntry = null;
                long bestAccUtcTicks = 0;
                int bestPriorCount = 0;

                List<SshAcceptedEntry> acceptedList = kvp.Value;
                for (int i = 0; i < acceptedList.Count; i++)
                {
                    SshAcceptedEntry entry = acceptedList[i];
                    if (entry == null || entry.Fact == null || !FactTimeMetadata.HasUsableTime(entry.Fact.Time))
                        continue;

                    long accUtcTicks = FactStore.ToComparableUtc(entry.Fact.Time).Ticks;
                    int priorCount = CountStrictlyEarlier(timedFailures, accUtcTicks);
                    if (priorCount < 10)
                        continue;

                    if (IsBetterSshBruteCandidate(entry, accUtcTicks, priorCount,
                        bestEntry, bestAccUtcTicks, bestPriorCount))
                    {
                        bestEntry = entry;
                        bestAccUtcTicks = accUtcTicks;
                        bestPriorCount = priorCount;
                    }
                }

                if (bestEntry != null)
                {
                    var sampleFailures = new List<Fact>(4);
                    int start = Math.Max(0, bestPriorCount - 4);
                    for (int k = bestPriorCount - 1; k >= start; k--)
                        sampleFailures.Add(timedFailures[k].Fact);

                    matchedPerIp.Add(new SshBruteSuccessMatch(
                        ip, bestEntry, bestAccUtcTicks, bestPriorCount, sampleFailures));
                }
            }

            if (matchedPerIp.Count == 0)
                return;

            List<SshBruteSuccessMatch> ordered = matchedPerIp
                .OrderByDescending(m => m.Accepted.IsTrusted ? 1 : 0)
                .ThenByDescending(m => m.PriorFailureCount)
                .ThenByDescending(m => m.AcceptedUtcTicks)
                .ThenBy(m => m.Ip, StringComparer.OrdinalIgnoreCase)
                .ToList();

            bool hasTrusted = ordered.Any(m => m.Accepted.IsTrusted);
            string severity = hasTrusted ? "High" : "Medium";
            SshBruteSuccessMatch decisive = ordered[0];

            string ipSummary = BoundedUnixLabels(ordered.Select(m =>
                m.Ip + " (" + m.PriorFailureCount.ToString(CultureInfo.InvariantCulture) + " failures, " +
                (m.Accepted.IsTrusted ? "verified" : "text-sourced") + ")"));

            var match = CreateMatch(
                "GH-UNIX-SSHBRUTE-001",
                "SSH authentication failures followed by accepted login from the same IP",
                severity,
                "Credential Access -> Initial Access",
                "T1110, T1078",
                "Brute Force; Valid Accounts",
                "GH-HYP-UNIX-SSHBRUTE-001");
            match.Summary = ordered.Count.ToString(CultureInfo.InvariantCulture) +
                " remote IP(s) had at least 10 authentication failures strictly before an SshLoginAccepted: " +
                ipSummary + ". This may indicate brute-force or credential-stuffing access and should be reviewed.";
            match.Explanation = hasTrusted
                ? "The rule matched at least 10 strictly earlier timed authentication failures (from UacAuth, UacLoginEvent, or UacAudit) followed by a journal-verified SshLoginAccepted from the same RemoteIP. Untimed, equal-timestamp, unverified, and flagged auth rows were excluded from success chronology. Review the target account, authentication method, and follow-on session activity."
                : "The rule matched at least 10 strictly earlier timed authentication failures followed by a text-sourced SshLoginAccepted from the same RemoteIP without a verified journal origin. Text log lines can be forged by local users (for example via logger), so review and corroborate this lead against journal, wtmp, audit, or network evidence.";

            PopulateEvidence(match, new List<Fact> { decisive.Accepted.Fact }, 1);
            PopulateEvidence(match, decisive.SampleFailures, 4);

            AddHypothesis(result,
                "GH-HYP-UNIX-SSHBRUTE-001",
                "Validate SSH login after repeated failures",
                "Was the SSH login following repeated failures an authorized user mistyping credentials, or does it indicate successful brute-force or credential-stuffing access?",
                "Repeated authentication failures followed by a login from the same source IP are a high-priority initial-access lead that should be correlated with account legitimacy and post-login commands.",
                new[] { "GH-UNIX-SSHBRUTE-001" },
                new[] { "unix", "ssh", "brute-force", "initial-access" });
            result.RuleMatches.Add(match);
        }

        private static void AddUnixSshBruteVolumeRule(
            GuidedHuntResult result,
            Dictionary<string, List<Fact>> failuresByIp,
            Dictionary<string, List<SshAcceptedEntry>> validAcceptedByIp)
        {
            var heavy = new List<IpFailureGroup>();
            foreach (KeyValuePair<string, List<Fact>> kvp in failuresByIp)
            {
                if (kvp.Value == null || kvp.Value.Count < 50)
                    continue;
                if (validAcceptedByIp.ContainsKey(kvp.Key))
                    continue;
                heavy.Add(new IpFailureGroup(kvp.Key, kvp.Value));
            }

            if (heavy.Count == 0)
                return;

            List<IpFailureGroup> ordered = heavy
                .OrderByDescending(g => g.Failures.Count)
                .ThenBy(g => g.Ip, StringComparer.OrdinalIgnoreCase)
                .ToList();

            List<IpFailureGroup> top5 = ordered.Take(5).ToList();
            string topSummary = BoundedUnixLabels(ordered.Select(g =>
                g.Ip + " (" + g.Failures.Count.ToString(CultureInfo.InvariantCulture) + ")"));

            var evidencePool = new List<Fact>();
            for (int i = 0; i < top5.Count; i++)
                AppendTopRecentFacts(evidencePool, top5[i].Failures, 5);

            var match = CreateMatch(
                "GH-UNIX-SSHBRUTE-002",
                "High-volume authentication failures from remote IP without observed SSH success",
                "Low",
                "Credential Access",
                "T1110",
                "Brute Force",
                "GH-HYP-UNIX-SSHBRUTE-002");
            match.Summary = ordered.Count.ToString(CultureInfo.InvariantCulture) +
                " remote IP(s) generated at least 50 authentication failures with no observed valid SSH login success; top IP(s): " +
                topSummary + ". Review for brute-force scanning or password spraying.";
            match.Explanation = "The rule aggregated authentication failure facts across UacAuth, UacLoginEvent, and UacAudit per RemoteIP (including untimed failure rows) and found at least 50 failures with no trusted or text-sourced SshLoginAccepted from the same IP. High failure counts may reflect internet scanning or targeted credential attacks and should be reviewed alongside other hosts or services.";

            PopulateEvidence(match, evidencePool, 5);

            AddHypothesis(result,
                "GH-HYP-UNIX-SSHBRUTE-002",
                "Review high-volume SSH authentication failures",
                "Are these high-volume authentication failures routine internet noise against an exposed SSH port, or part of a targeted password-spraying attempt that succeeded on another host or service?",
                "High failure volumes without an observed success on this host can still reveal attacker infrastructure worth checking across sibling hosts and alternate entry points.",
                new[] { "GH-UNIX-SSHBRUTE-002" },
                new[] { "unix", "ssh", "brute-force", "credential-access" });
            result.RuleMatches.Add(match);
        }

        private static bool IsUnixAuthFailureFact(Fact fact)
        {
            if (fact == null)
                return false;
            if (string.Equals(fact.Source, "UacAuth", StringComparison.OrdinalIgnoreCase))
            {
                return string.Equals(fact.Action, "SshLoginFailed", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(fact.Action, "SshInvalidUser", StringComparison.OrdinalIgnoreCase);
            }
            if (string.Equals(fact.Source, "UacLoginEvent", StringComparison.OrdinalIgnoreCase))
            {
                return string.Equals(fact.Action, "LoginFailureObserved", StringComparison.OrdinalIgnoreCase);
            }
            if (string.Equals(fact.Source, "UacAudit", StringComparison.OrdinalIgnoreCase))
            {
                return string.Equals(fact.Action, "AuthenticationFailed", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(fact.Action, "LoginFailed", StringComparison.OrdinalIgnoreCase);
            }
            return false;
        }

        private static int CompareTimedFailures(TimedFailure a, TimedFailure b)
        {
            int cmp = a.UtcTicks.CompareTo(b.UtcTicks);
            if (cmp != 0)
                return cmp;
            // Reverse Id order so taking items from the tail preserves PopulateEvidence's Id ASC tie-break.
            return string.Compare(b.Fact.Id ?? "", a.Fact.Id ?? "", StringComparison.Ordinal);
        }

        private static int CountStrictlyEarlier(List<TimedFailure> sortedFailures, long accUtcTicks)
        {
            int lo = 0;
            int hi = sortedFailures.Count;
            while (lo < hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                if (sortedFailures[mid].UtcTicks < accUtcTicks)
                    lo = mid + 1;
                else
                    hi = mid;
            }
            return lo;
        }

        private static bool IsBetterSshBruteCandidate(
            SshAcceptedEntry candEntry, long candUtcTicks, int candPriorCount,
            SshAcceptedEntry currEntry, long currUtcTicks, int currPriorCount)
        {
            if (currEntry == null)
                return true;
            if (candEntry.IsTrusted != currEntry.IsTrusted)
                return candEntry.IsTrusted;
            if (candUtcTicks != currUtcTicks)
                return candUtcTicks > currUtcTicks;
            if (candPriorCount != currPriorCount)
                return candPriorCount > currPriorCount;
            return string.Compare(candEntry.Fact.Id ?? "", currEntry.Fact.Id ?? "", StringComparison.Ordinal) < 0;
        }

        private static void AppendTopRecentFacts(List<Fact> destination, List<Fact> source, int maxTake)
        {
            if (source == null || source.Count == 0 || maxTake <= 0)
                return;

            var top = new List<Fact>(maxTake + 1);
            for (int i = 0; i < source.Count; i++)
            {
                Fact f = source[i];
                if (f == null)
                    continue;
                int insertAt = top.Count;
                while (insertAt > 0 && IsMoreRecentFact(f, top[insertAt - 1]))
                    insertAt--;
                if (insertAt < maxTake)
                {
                    top.Insert(insertAt, f);
                    if (top.Count > maxTake)
                        top.RemoveAt(top.Count - 1);
                }
            }
            for (int i = 0; i < top.Count; i++)
                destination.Add(top[i]);
        }

        private static bool IsMoreRecentFact(Fact candidate, Fact existing)
        {
            DateTime candTime = FactStore.ToComparableUtc(candidate.Time);
            DateTime existTime = FactStore.ToComparableUtc(existing.Time);
            if (candTime != existTime)
                return candTime > existTime;
            return string.Compare(candidate.Id ?? "", existing.Id ?? "", StringComparison.Ordinal) < 0;
        }
    }
}
