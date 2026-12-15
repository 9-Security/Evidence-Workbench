using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        // Known registered service ports (1024..49151) excluded from GH-NET-PRIVPORT-001.
        // Ports <1024 are well-known services and 49152..65535 is the dynamic RPC range, so both are excluded by range.
        // Common C2/implant ports such as 8888, 4444, 1337, and 31337 are intentionally NOT excluded.
        private static readonly HashSet<int> KnownPrivateServicePorts = new HashSet<int>
        {
            1433,  // Microsoft SQL Server
            1434,  // Microsoft SQL Server Browser / Monitor
            1521,  // Oracle Database
            1688,  // Windows KMS
            1723,  // PPTP VPN
            2049,  // NFS
            3268,  // Active Directory Global Catalog
            3269,  // Active Directory Global Catalog over SSL
            3306,  // MySQL / MariaDB
            3389,  // Remote Desktop Protocol (RDP)
            5060,  // SIP
            5061,  // SIPS
            5222,  // XMPP client
            5223,  // XMPP over TLS
            5432,  // PostgreSQL
            5671,  // AMQP over TLS
            5672,  // AMQP
            5900,  // VNC
            5985,  // WinRM HTTP
            5986,  // WinRM HTTPS
            6379,  // Redis
            8080,  // HTTP alternate / proxy
            8443,  // HTTPS alternate
            8530,  // WSUS HTTP
            8531,  // WSUS HTTPS
            9100,  // Network printers (JetDirect)
            9389,  // Active Directory Web Services (ADWS)
            27017  // MongoDB
        };

        private sealed class PrivatePortCandidate
        {
            internal Fact ConnectionFact;
            internal Fact ProcessFact;
            internal bool HasProcessRow;
            internal bool IsAmbiguousProcess;
            internal int AmbiguousProcessCount;
            internal string ProcessPath;
            internal string ProcessName;
            internal ProcessSignerInfo SignerInfo;
            internal int Pid;
            internal string RemoteIp;
            internal int RemotePort;
            internal bool RemoteIsIpv6;
            internal string EndpointKey;
            internal string ProgramKey;
            internal string State;
            internal SideLoadMatchKind SideLoadMatch;
            internal List<Fact> SideLoadPrefetchFacts;
            internal int LineNumber;
            internal int OrderIndex;
        }

        private static void AddPrivatePortRule(CaseData caseData, GuidedHuntResult result, List<Fact> facts)
        {
            var candidates = new List<PrivatePortCandidate>();
            for (int i = 0; i < facts.Count; i++)
            {
                Fact fact = facts[i];
                if (fact == null || !string.Equals(fact.Source, NetworkConnectionNormalizer.SourceName, StringComparison.OrdinalIgnoreCase))
                    continue;

                string protocol = FirstEntity(fact, "Protocol");
                if (!string.Equals(protocol, "TCP", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(protocol, "TCPv6", StringComparison.OrdinalIgnoreCase))
                    continue;

                // Only normalized English TCP states qualify; unknown/localized states (normalized as "Unknown") do not qualify.
                string state = FirstEntity(fact, "State");
                string canonicalState;
                if (string.Equals(state, "ESTABLISHED", StringComparison.OrdinalIgnoreCase))
                    canonicalState = "ESTABLISHED";
                else if (string.Equals(state, "SYN_SENT", StringComparison.OrdinalIgnoreCase))
                    canonicalState = "SYN_SENT";
                else
                    continue;

                int pid;
                if (!NetworkConnectionNormalizer.TryParseFactPid(fact.Id, out pid) || pid <= 4)
                    continue;

                int remotePort;
                if (!TryParseAsciiDigitsInt(FirstEntity(fact, "RemotePort"), out remotePort) ||
                    !IsUncommonRegisteredPort(remotePort))
                    continue;

                string remoteIpText = FirstEntity(fact, "RemoteIP");
                IPAddress remoteAddr;
                if (!TryParseIpWithoutScope(remoteIpText, out remoteAddr) || !IsPrivateRemoteAddress(remoteAddr))
                    continue;

                string localIpText = FirstEntity(fact, "LocalIP");
                IPAddress localAddr;
                if (!string.IsNullOrWhiteSpace(localIpText) &&
                    TryParseIpWithoutScope(localIpText, out localAddr) &&
                    SameIpAddress(remoteAddr, localAddr))
                    continue;

                candidates.Add(new PrivatePortCandidate
                {
                    ConnectionFact = fact,
                    Pid = pid,
                    RemoteIp = StripOptionalBrackets(remoteIpText),
                    RemotePort = remotePort,
                    RemoteIsIpv6 = remoteAddr.AddressFamily == AddressFamily.InterNetworkV6,
                    EndpointKey = NormalizeEndpointKey(remoteAddr, remotePort),
                    State = canonicalState,
                    LineNumber = ParseRawRefLineNumber(fact),
                    OrderIndex = candidates.Count
                });
            }

            if (candidates.Count == 0)
                return;

            var targetPids = new HashSet<int>();
            for (int i = 0; i < candidates.Count; i++)
                targetPids.Add(candidates[i].Pid);

            Dictionary<int, ProcessCsvPidGroup> processByPid = LoadProcessRowsForPids(caseData, targetPids);
            Dictionary<string, Fact> processFactByRawRef = BuildProcessFactMapByRawRef(facts);
            List<StrongPrefetchSideLoadEntry> strongPrefetchEntries = BuildStrongPrefetchSideLoadEntries(facts);

            var programs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var endpoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var byFact = new Dictionary<Fact, PrivatePortCandidate>();
            int highPathCount = 0;
            int highNameCount = 0;

            for (int i = 0; i < candidates.Count; i++)
            {
                PrivatePortCandidate c = candidates[i];
                ProcessCsvPidGroup group;
                if (processByPid.TryGetValue(c.Pid, out group))
                {
                    c.HasProcessRow = true;
                    if (group.IsPathAmbiguous)
                    {
                        c.IsAmbiguousProcess = true;
                        c.AmbiguousProcessCount = group.RowCount;
                        c.ProcessFact = null;
                        c.SideLoadMatch = SideLoadMatchKind.None;
                        c.ProgramKey = "pid:" + c.Pid.ToString(CultureInfo.InvariantCulture);
                    }
                    else
                    {
                        c.ProcessPath = group.ChosenPath;
                        c.ProcessName = group.ChosenName;
                        c.SignerInfo = group.BuildSignerInfo();

                        if (group.ChosenLineNumber > 0)
                        {
                            string expectedRawRef = ArtifactNames.ProcessListCsv + ":" +
                                group.ChosenLineNumber.ToString(CultureInfo.InvariantCulture);
                            Fact supportingProc;
                            if (processFactByRawRef.TryGetValue(expectedRawRef, out supportingProc))
                                c.ProcessFact = supportingProc;
                        }

                        List<Fact> matchedPf;
                        c.SideLoadMatch = MatchStrongPrefetchSideLoad(c.ProcessPath, c.ProcessName, strongPrefetchEntries, out matchedPf);
                        c.SideLoadPrefetchFacts = matchedPf;

                        c.ProgramKey = !string.IsNullOrWhiteSpace(c.ProcessPath)
                            ? c.ProcessPath.Trim().Replace('/', '\\')
                            : ("pid:" + c.Pid.ToString(CultureInfo.InvariantCulture));
                    }
                }
                else
                {
                    c.ProgramKey = "pid:" + c.Pid.ToString(CultureInfo.InvariantCulture);
                }

                if (c.SideLoadMatch == SideLoadMatchKind.Path)
                    highPathCount++;
                else if (c.SideLoadMatch == SideLoadMatchKind.Name)
                    highNameCount++;

                programs.Add(c.ProgramKey);
                endpoints.Add(c.EndpointKey);
                if (!byFact.ContainsKey(c.ConnectionFact))
                    byFact[c.ConnectionFact] = c;
            }

            int highCount = highPathCount + highNameCount;
            var match = CreateMatch(
                "GH-NET-PRIVPORT-001",
                "Program connected to a private address on an uncommon port",
                highCount > 0 ? "High" : "Medium",
                "Command and Control",
                "T1571",
                "Non-Standard Port",
                "GH-HYP-NET-PRIVPORT");

            string sideLoadClause;
            if (highCount == 0)
            {
                sideLoadClause = ".";
            }
            else
            {
                string matchTarget = highPathCount > 0 && highNameCount > 0
                    ? "executable path or name"
                    : (highPathCount > 0 ? "executable path" : "executable name");
                sideLoadClause = "; " + highCount.ToString(CultureInfo.InvariantCulture) +
                    " connection(s) come from a program whose " + matchTarget +
                    " has strong Prefetch side-load evidence.";
            }

            match.Summary = candidates.Count.ToString(CultureInfo.InvariantCulture) + " TCP connection(s) across " +
                programs.Count.ToString(CultureInfo.InvariantCulture) + " program(s) to " +
                endpoints.Count.ToString(CultureInfo.InvariantCulture) + " private remote endpoint(s) on uncommon registered ports" +
                sideLoadClause;

            match.Explanation = "Internal services and admin tools also use uncommon registered ports on private networks, so this is a lead rather than a verdict. The connecting process is matched by PID across two separate snapshots (process list and netstat), so the owner is correlated, not proven (PIDs can be reused between snapshots). High severity indicates strong Prefetch side-load evidence matched by full drive-letter executable path when both sides have one, or by executable file name otherwise (marked sideload=path or sideload=name). However, a trusted, signed program talking to a private address on an uncommon port can mean side-loaded or injected code is using it as cover. Check the remote host, the program's loaded modules, and the DLL side-load rule (GH-PF-SIDELOAD-001).";

            const int maxEvidenceLines = 6;
            List<PrivatePortCandidate> orderedReps = SelectEvidenceRepresentatives(candidates);
            var rankByFact = new Dictionary<Fact, int>();
            var representativeFacts = new List<Fact>();
            for (int i = 0; i < orderedReps.Count; i++)
            {
                Fact f = orderedReps[i].ConnectionFact;
                if (rankByFact.ContainsKey(f))
                    continue;
                rankByFact[f] = i;
                representativeFacts.Add(f);
            }

            PopulateEvidence(match, representativeFacts, maxEvidenceLines,
                f => rankByFact[f],
                f => BuildPrivatePortEvidenceLine(byFact[f]));

            var evidencedReps = new List<PrivatePortCandidate>();
            int evidencedCount = representativeFacts.Count < maxEvidenceLines ? representativeFacts.Count : maxEvidenceLines;
            for (int i = 0; i < evidencedCount; i++)
            {
                PrivatePortCandidate rep;
                if (byFact.TryGetValue(representativeFacts[i], out rep))
                    evidencedReps.Add(rep);
            }

            AppendSupportingFactIds(match, evidencedReps);

            AddHypothesis(result,
                "GH-HYP-NET-PRIVPORT",
                "Validate private-network connection on uncommon port",
                "Is this connection to a private address on an uncommon port expected for the program, or could side-loaded or injected code be communicating through it?",
                "Uncommon registered ports on private networks can belong to legitimate internal tools or to lateral/C2 traffic hosted inside a signed process. Check the remote host, the program's loaded modules, and any matching GH-PF-SIDELOAD-001 lead.",
                new[] { match.Id },
                new[] { "command-and-control", "network", "non-standard-port" });
            result.RuleMatches.Add(match);
        }

        private static void AppendSupportingFactIds(GuidedHuntRuleMatch match, List<PrivatePortCandidate> evidencedReps)
        {
            if (match == null || evidencedReps == null || evidencedReps.Count == 0)
                return;

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < match.FactIds.Count; i++)
            {
                if (!string.IsNullOrEmpty(match.FactIds[i]))
                    seen.Add(match.FactIds[i]);
            }

            for (int i = 0; i < evidencedReps.Count; i++)
            {
                Fact procFact = evidencedReps[i].ProcessFact;
                if (procFact != null && !string.IsNullOrWhiteSpace(procFact.Id) && seen.Add(procFact.Id))
                    match.FactIds.Add(procFact.Id);
            }

            const int maxTotalPrefetchIds = 4;
            const int maxPrefetchIdsPerCandidate = 2;
            int totalPrefetchAdded = 0;
            for (int i = 0; i < evidencedReps.Count && totalPrefetchAdded < maxTotalPrefetchIds; i++)
            {
                PrivatePortCandidate rep = evidencedReps[i];
                if (rep.SideLoadMatch == SideLoadMatchKind.None || rep.SideLoadPrefetchFacts == null)
                    continue;
                int addedForRep = 0;
                for (int j = 0; j < rep.SideLoadPrefetchFacts.Count &&
                    addedForRep < maxPrefetchIdsPerCandidate &&
                    totalPrefetchAdded < maxTotalPrefetchIds; j++)
                {
                    Fact pfFact = rep.SideLoadPrefetchFacts[j];
                    if (pfFact != null && !string.IsNullOrWhiteSpace(pfFact.Id) && seen.Add(pfFact.Id))
                    {
                        match.FactIds.Add(pfFact.Id);
                        addedForRep++;
                        totalPrefetchAdded++;
                    }
                }
            }
        }

        private static List<PrivatePortCandidate> SelectEvidenceRepresentatives(List<PrivatePortCandidate> candidates)
        {
            var bestByPair = new Dictionary<string, PrivatePortCandidate>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < candidates.Count; i++)
            {
                PrivatePortCandidate c = candidates[i];
                string pairKey = (c.ProgramKey ?? "") + "\0" + (c.EndpointKey ?? "");
                PrivatePortCandidate existing;
                if (!bestByPair.TryGetValue(pairKey, out existing) || ComparePrivatePortCandidates(c, existing) < 0)
                    bestByPair[pairKey] = c;
            }

            var reps = new List<PrivatePortCandidate>(bestByPair.Values);
            reps.Sort(ComparePrivatePortCandidates);
            return reps;
        }

        private static int ComparePrivatePortCandidates(PrivatePortCandidate a, PrivatePortCandidate b)
        {
            int rankA = GetSideLoadRank(a.SideLoadMatch);
            int rankB = GetSideLoadRank(b.SideLoadMatch);
            if (rankA != rankB)
                return rankA.CompareTo(rankB);

            if (a.LineNumber != b.LineNumber)
                return a.LineNumber.CompareTo(b.LineNumber);

            string idA = a.ConnectionFact != null ? (a.ConnectionFact.Id ?? "") : "";
            string idB = b.ConnectionFact != null ? (b.ConnectionFact.Id ?? "") : "";
            int idCmp = string.CompareOrdinal(idA, idB);
            if (idCmp != 0)
                return idCmp;

            return a.OrderIndex.CompareTo(b.OrderIndex);
        }

        private static int GetSideLoadRank(SideLoadMatchKind kind)
        {
            return kind == SideLoadMatchKind.None ? 1 : 0;
        }

        private static string BuildPrivatePortEvidenceLine(PrivatePortCandidate c)
        {
            string pidText = c.Pid.ToString(CultureInfo.InvariantCulture);
            string procDisplay;
            if (c.IsAmbiguousProcess)
            {
                procDisplay = "(ambiguous: " + c.AmbiguousProcessCount.ToString(CultureInfo.InvariantCulture) + " processes for PID " + pidText + ")";
            }
            else if (!c.HasProcessRow)
            {
                procDisplay = "(no process for PID " + pidText + ")";
            }
            else if (!string.IsNullOrWhiteSpace(c.ProcessPath))
            {
                procDisplay = BoundedWindowsEvidence(c.ProcessPath);
            }
            else
            {
                procDisplay = "(no path for PID " + pidText + ")";
            }

            string signerDisplay = c.IsAmbiguousProcess ? "(unknown)" : FormatProcessSigner(c.SignerInfo);
            string remoteDisplay = BoundedWindowsEvidence(FormatRemoteEndpoint(c.RemoteIp, c.RemotePort, c.RemoteIsIpv6));
            string stateDisplay = BoundedWindowsEvidence(c.State);
            string pidDisplay = BoundedWindowsEvidence(pidText);

            string line = ProductTime(c.ConnectionFact) +
                " | Network/Connect | process=" + procDisplay +
                " | signer=" + signerDisplay +
                " | remote=" + remoteDisplay +
                " | state=" + stateDisplay +
                " | pid=" + pidDisplay;

            if (c.SideLoadMatch == SideLoadMatchKind.Path)
                line += " | sideload=path";
            else if (c.SideLoadMatch == SideLoadMatchKind.Name)
                line += " | sideload=name";

            return line;
        }

        private static bool TryParseAsciiDigitsInt(string value, out int number)
        {
            number = 0;
            if (string.IsNullOrEmpty(value))
                return false;
            for (int i = 0; i < value.Length; i++)
            {
                char ch = value[i];
                if (ch < '0' || ch > '9')
                    return false;
            }
            return int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out number);
        }

        private static int ParseRawRefLineNumber(Fact fact)
        {
            if (fact == null || string.IsNullOrEmpty(fact.RawRef))
                return int.MaxValue;
            int colon = fact.RawRef.LastIndexOf(':');
            if (colon < 0 || colon >= fact.RawRef.Length - 1)
                return int.MaxValue;
            int line;
            return TryParseAsciiDigitsInt(fact.RawRef.Substring(colon + 1).Trim(), out line) ? line : int.MaxValue;
        }

        private static bool IsUncommonRegisteredPort(int port)
        {
            return port >= 1024 && port <= 49151 && !KnownPrivateServicePorts.Contains(port);
        }

        internal static bool IsPrivateRemoteAddress(IPAddress addr)
        {
            if (addr == null)
                return false;
            if (addr.AddressFamily == AddressFamily.InterNetworkV6 && addr.IsIPv4MappedToIPv6)
                addr = addr.MapToIPv4();
            if (IPAddress.IsLoopback(addr))
                return false;

            if (addr.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = addr.GetAddressBytes();
                if (b == null || b.Length != 4)
                    return false;
                if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0)
                    return false;
                if (b[0] == 169 && b[1] == 254)
                    return false;
                if ((b[0] & 0xf0) == 224)
                    return false;

                if (b[0] == 10)
                    return true;
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                    return true;
                if (b[0] == 192 && b[1] == 168)
                    return true;
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                    return true;
                return false;
            }

            if (addr.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (addr.IsIPv6LinkLocal || addr.IsIPv6Multicast || addr.Equals(IPAddress.IPv6None))
                    return false;
                byte[] b = addr.GetAddressBytes();
                if (b == null || b.Length != 16)
                    return false;
                // fc00::/7 (Unique Local Addresses: fc00::/8 and fd00::/8)
                return (b[0] & 0xfe) == 0xfc;
            }

            return false;
        }

        private static bool TryParseIpWithoutScope(string text, out IPAddress address)
        {
            address = null;
            if (string.IsNullOrWhiteSpace(text))
                return false;

            string trimmed = StripOptionalBrackets(text);
            int pct = trimmed.IndexOf('%');
            if (pct >= 0)
                trimmed = trimmed.Substring(0, pct);
            if (trimmed.Length == 0)
                return false;

            // Reject non-dotted integer IPv4 shortcuts accepted by IPAddress.TryParse (e.g., "12345" or "10.1").
            if (trimmed.IndexOf(':') < 0 && trimmed.Split('.').Length != 4)
                return false;

            IPAddress parsed;
            if (!IPAddress.TryParse(trimmed, out parsed))
                return false;
            if (parsed.AddressFamily != AddressFamily.InterNetwork && parsed.AddressFamily != AddressFamily.InterNetworkV6)
                return false;
            address = parsed;
            return true;
        }

        private static bool SameIpAddress(IPAddress a, IPAddress b)
        {
            if (a == null || b == null)
                return false;
            if (a.AddressFamily == AddressFamily.InterNetworkV6 && a.IsIPv4MappedToIPv6)
                a = a.MapToIPv4();
            if (b.AddressFamily == AddressFamily.InterNetworkV6 && b.IsIPv4MappedToIPv6)
                b = b.MapToIPv4();
            if (a.AddressFamily != b.AddressFamily)
                return false;
            byte[] ba = a.GetAddressBytes();
            byte[] bb = b.GetAddressBytes();
            if (ba == null || bb == null || ba.Length != bb.Length)
                return false;
            for (int i = 0; i < ba.Length; i++)
            {
                if (ba[i] != bb[i])
                    return false;
            }
            return true;
        }

        private static string NormalizeEndpointKey(IPAddress remoteAddr, int remotePort)
        {
            IPAddress canonical = remoteAddr;
            if (canonical != null && canonical.AddressFamily == AddressFamily.InterNetworkV6 && canonical.IsIPv4MappedToIPv6)
                canonical = canonical.MapToIPv4();
            string ipText = canonical != null ? canonical.ToString() : "";
            bool isIpv6 = canonical != null && canonical.AddressFamily == AddressFamily.InterNetworkV6;
            return FormatRemoteEndpoint(ipText, remotePort, isIpv6);
        }

        private static string StripOptionalBrackets(string text)
        {
            string trimmed = (text ?? "").Trim();
            if (trimmed.Length >= 2 && trimmed[0] == '[' && trimmed[trimmed.Length - 1] == ']')
                return trimmed.Substring(1, trimmed.Length - 2);
            return trimmed;
        }

        private static string FormatRemoteEndpoint(string remoteIp, int remotePort, bool isIpv6)
        {
            string portText = remotePort.ToString(CultureInfo.InvariantCulture);
            return isIpv6 ? ("[" + remoteIp + "]:" + portText) : (remoteIp + ":" + portText);
        }
    }
}
