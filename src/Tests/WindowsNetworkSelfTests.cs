#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool WindowsNetwork_normalizer_parses_english_localized_and_bounds()
        {
            string dir = CreateTempDir("IRCollectNetConn_");
            try
            {
                // 1. English netstat -ano with TCP, TCPv6 + IPv6 brackets/scope IDs, UDP *:*, and malformed rows.
                string enPath = Path.Combine(dir, "en_netstat.txt");
                string enContent =
                    "\r\n" +
                    "Active Connections\r\n" +
                    "\r\n" +
                    "  Proto  Local Address          Foreign Address        State           PID\r\n" +
                    "  TCP    10.0.0.5:51234         192.168.10.20:8888     SYN_SENT        4512\r\n" +
                    "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1120\r\n" +
                    "  TCPv6  [fe80::1%12]:49670     [fd00::50]:8888        ESTABLISHED     4512\r\n" +
                    "  TCP    [::1]:49671            [::1]:49672            TIME_WAIT       0\r\n" +
                    "  UDP    0.0.0.0:5353           *:*                                    2048\r\n" +
                    "  UDPv6  [fe80::1%12]:1900      *:*                                    3012\r\n" +
                    "  TCP    10.0.0.5:80            192.168.10.20:80       ESTABLISHED     notapid\r\n" +
                    "  TCP    10.0.0.5:80            192.168.10.20:80       ESTABLISHED     -5\r\n" +
                    "  TCP    10.0.0.5:80            192.168.10.20:99999    ESTABLISHED     100\r\n" +
                    "  TCP    12345:80               192.168.10.20:80       ESTABLISHED     100\r\n" +
                    "  TCP    10.0.0.5:80            192.168.10.20:80                       100\r\n" +
                    "  UDP    0.0.0.0:53             *:*                    ESTABLISHED     2048\r\n" +
                    "  ICMP   10.0.0.5:0             10.0.0.6:0             ESTABLISHED     100\r\n" +
                    "  TCP    [not-an-ip]:80         [fd00::50]:80          ESTABLISHED     100\r\n" +
                    "  TCP    [fe80::1%]:80          [fd00::50]:80          ESTABLISHED     100\r\n" +
                    "  malformed garbage line without structure\r\n";
                File.WriteAllText(enPath, enContent, new UTF8Encoding(false));

                List<Fact> enFacts = NetworkConnectionNormalizer.ToFacts(enPath);
                if (enFacts.Count != 6) return false;

                FactProvenanceHelper.ApplyCaseMetadata(new CaseData(), enFacts);

                Fact tcpSyn = enFacts[0];
                if (!string.Equals(tcpSyn.Id, "NetworkConnection_5_pid4512", StringComparison.Ordinal)) return false;
                if (!string.Equals(tcpSyn.Source, NetworkConnectionNormalizer.SourceName, StringComparison.Ordinal)) return false;
                if (!string.Equals(tcpSyn.Action, NetworkConnectionNormalizer.ActionObserved, StringComparison.Ordinal)) return false;
                if (!string.Equals(tcpSyn.SourceFile, ArtifactNames.NetworkConnectionsTxt, StringComparison.Ordinal)) return false;
                if (!string.Equals(tcpSyn.RawRef, ArtifactNames.NetworkConnectionsTxt + ":5", StringComparison.Ordinal)) return false;
                if (!string.Equals(tcpSyn.CollectionStep, "Network", StringComparison.Ordinal)) return false;
                if (!string.Equals(tcpSyn.ParseLevel, FactProvenanceMetadata.RawArtifactDerivedParseLevel, StringComparison.Ordinal)) return false;
                if (tcpSyn.Time != DateTime.MinValue || !tcpSyn.FallbackUsed) return false;
                if (!string.Equals(tcpSyn.TimeKind, FactTimeMetadata.UnknownTimeKind, StringComparison.Ordinal)) return false;
                if (!string.Equals(tcpSyn.TimeConfidence, FactTimeMetadata.LowConfidence, StringComparison.Ordinal)) return false;
                if (string.IsNullOrWhiteSpace(tcpSyn.ParserNote)) return false;
                if ((tcpSyn.Details ?? "").IndexOf("pid=4512", StringComparison.Ordinal) < 0) return false;
                if (!HasEntity(tcpSyn, "Protocol", "TCP") ||
                    !HasEntity(tcpSyn, "LocalIP", "10.0.0.5") ||
                    !HasEntity(tcpSyn, "LocalPort", "51234") ||
                    !HasEntity(tcpSyn, "RemoteIP", "192.168.10.20") ||
                    !HasEntity(tcpSyn, "RemotePort", "8888") ||
                    !HasEntity(tcpSyn, "State", "SYN_SENT"))
                    return false;

                // NetworkConnection facts must NEVER emit a PID entity (PID keys are host-unscoped in cross-host pivots).
                if (enFacts.Any(f => f.EntityRefs.Any(e => string.Equals(e.Type, "PID", StringComparison.OrdinalIgnoreCase))))
                    return false;

                Fact tcpV6 = enFacts[2];
                if (!string.Equals(tcpV6.Id, "NetworkConnection_7_pid4512", StringComparison.Ordinal)) return false;
                if ((tcpV6.Details ?? "").IndexOf("pid=4512", StringComparison.Ordinal) < 0) return false;
                if (!HasEntity(tcpV6, "Protocol", "TCPv6") ||
                    !HasEntity(tcpV6, "LocalIP", "fe80::1%12") ||
                    !HasEntity(tcpV6, "LocalPort", "49670") ||
                    !HasEntity(tcpV6, "RemoteIP", "fd00::50") ||
                    !HasEntity(tcpV6, "RemotePort", "8888") ||
                    !HasEntity(tcpV6, "State", "ESTABLISHED"))
                    return false;

                Fact timeWait = enFacts[3];
                if (!string.Equals(timeWait.Id, "NetworkConnection_8_pid0", StringComparison.Ordinal)) return false;
                if (!HasEntity(timeWait, "State", "TIME_WAIT") || (timeWait.Details ?? "").IndexOf("pid=0", StringComparison.Ordinal) < 0)
                    return false;

                Fact udpV4 = enFacts[4];
                if (!string.Equals(udpV4.Id, "NetworkConnection_9_pid2048", StringComparison.Ordinal)) return false;
                if (!HasEntity(udpV4, "Protocol", "UDP") ||
                    !HasEntity(udpV4, "LocalIP", "0.0.0.0") ||
                    !HasEntity(udpV4, "LocalPort", "5353") ||
                    (udpV4.Details ?? "").IndexOf("pid=2048", StringComparison.Ordinal) < 0)
                    return false;
                if (udpV4.EntityRefs.Any(e => string.Equals(e.Type, "State", StringComparison.OrdinalIgnoreCase) ||
                                              string.Equals(e.Type, "RemoteIP", StringComparison.OrdinalIgnoreCase) ||
                                              string.Equals(e.Type, "RemotePort", StringComparison.OrdinalIgnoreCase)))
                    return false;
                if ((udpV4.Details ?? "").IndexOf("remote=*:*", StringComparison.Ordinal) < 0)
                    return false;

                Fact udpV6 = enFacts[5];
                if (!string.Equals(udpV6.Id, "NetworkConnection_10_pid3012", StringComparison.Ordinal)) return false;
                if (!HasEntity(udpV6, "Protocol", "UDPv6") ||
                    !HasEntity(udpV6, "LocalIP", "fe80::1%12") ||
                    !HasEntity(udpV6, "LocalPort", "1900") ||
                    (udpV6.Details ?? "").IndexOf("pid=3012", StringComparison.Ordinal) < 0)
                    return false;

                // Strict anchored NetworkConnection_<line>_pid<PID> parser accepts valid IDs and rejects malformed ones.
                int parsedFactPid;
                if (!NetworkConnectionNormalizer.TryParseFactPid("NetworkConnection_5_pid4512", out parsedFactPid) || parsedFactPid != 4512) return false;
                if (!NetworkConnectionNormalizer.TryParseFactPid("NetworkConnection_1_pid0", out parsedFactPid) || parsedFactPid != 0) return false;
                string[] badFactIds = new string[]
                {
                    null, "", "NetworkConnection_0", "NetworkConnection_0_pid4512",
                    "NetworkConnection__pid4512", "NetworkConnection_5_pid",
                    "NetworkConnection_5_pid4512_extra", "xNetworkConnection_5_pid4512",
                    "networkconnection_5_pid4512", "NetworkConnection_5_pid-5",
                    "NetworkConnection_5_pid 4512", "NetworkConnection_5_pid4512\n",
                    "NetworkConnection_5_pid\u0664\u0665", "NetworkConnection_5_pid4512_pid9",
                    "NetworkConnection_5_pid99999999999999"
                };
                for (int i = 0; i < badFactIds.Length; i++)
                {
                    if (NetworkConnectionNormalizer.TryParseFactPid(badFactIds[i], out parsedFactPid))
                        return false;
                }

                // 2. German localized headers and TCP states -> normalized State=Unknown, raw_state in Details.
                string dePath = Path.Combine(dir, "de_netstat.txt");
                string deContent =
                    "\r\n" +
                    "Aktive Verbindungen\r\n" +
                    "\r\n" +
                    "  Proto  Lokale Adresse         Remoteadresse          Status           PID\r\n" +
                    "  TCP    0.0.0.0:135            0.0.0.0:0              ABH\u00D6REN          1120\r\n" +
                    "  TCP    10.0.0.5:51235         192.168.10.20:8888     HERGESTELLT      4512\r\n";
                File.WriteAllText(dePath, deContent, new UTF8Encoding(false));

                List<Fact> deFacts = NetworkConnectionNormalizer.ToFacts(dePath);
                if (deFacts.Count != 2) return false;
                if (!HasEntity(deFacts[0], "State", "Unknown") ||
                    (deFacts[0].Details ?? "").IndexOf("raw_state=ABH\u00D6REN", StringComparison.Ordinal) < 0)
                    return false;
                if (!HasEntity(deFacts[1], "State", "Unknown") ||
                    (deFacts[1].Details ?? "").IndexOf("raw_state=HERGESTELLT", StringComparison.Ordinal) < 0)
                    return false;

                // 3. Oversized file (> 5 MiB) is bounded, records a truncation parser note, and ignores lines past the cap.
                string bigPath = Path.Combine(dir, "oversized_netstat.txt");
                using (var sw = new StreamWriter(bigPath, false, new UTF8Encoding(false)))
                {
                    sw.WriteLine("  TCP    10.0.0.5:51234         192.168.10.20:8888     SYN_SENT        4512");
                    string padLine = new string(' ', 1000);
                    for (int i = 0; i < 5300; i++)
                        sw.WriteLine(padLine);
                    sw.WriteLine("  TCP    10.0.0.5:51235         10.99.99.99:9999       ESTABLISHED     4512");
                }
                List<Fact> bigFacts = NetworkConnectionNormalizer.ToFacts(bigPath);
                if (bigFacts.Count != 1) return false;
                if (!HasEntity(bigFacts[0], "RemoteIP", "192.168.10.20")) return false;
                if (!bigFacts[0].FallbackUsed) return false;
                if ((bigFacts[0].ParserNote ?? "").IndexOf("5 MiB", StringComparison.OrdinalIgnoreCase) < 0 ||
                    (bigFacts[0].ParserNote ?? "").IndexOf("truncated", StringComparison.OrdinalIgnoreCase) < 0)
                    return false;

                // 4. Mid-line truncation discards the torn trailing line instead of emitting a corrupt port/PID.
                string tornPath = Path.Combine(dir, "torn_netstat.txt");
                string line1 = "  TCP    10.0.0.5:51234         192.168.10.20:8888     SYN_SENT        4512\r\n";
                string line2 = "  TCP    10.0.0.5:51235         192.168.10.21:4444     ESTABLISHED     4512\r\n";
                File.WriteAllText(tornPath, line1 + line2, new UTF8Encoding(false));
                List<Fact> tornFacts = NetworkConnectionNormalizer.ToFacts(tornPath, Encoding.UTF8.GetByteCount(line1) + line2.Length - 4);
                if (tornFacts.Count != 1) return false;
                if (!HasEntity(tornFacts[0], "RemoteIP", "192.168.10.20")) return false;
                if ((tornFacts[0].ParserNote ?? "").IndexOf("truncated", StringComparison.OrdinalIgnoreCase) < 0)
                    return false;

                // 5. UTF-16 BOM files (LE and BE) are skipped with a diagnostic instead of mis-detecting truncation.
                string utf16LePath = Path.Combine(dir, "utf16le_netstat.txt");
                File.WriteAllText(utf16LePath, line1, Encoding.Unicode);
                CorrelationCsvHelper.ResetDiagnostics();
                List<Fact> utf16LeFacts = NetworkConnectionNormalizer.ToFacts(utf16LePath);
                List<string> utf16LeDiag = CorrelationCsvHelper.ConsumeDiagnostics();
                if (utf16LeFacts.Count != 0) return false;
                if (!utf16LeDiag.Any(d => d.IndexOf("UTF-16 BOM", StringComparison.OrdinalIgnoreCase) >= 0) ||
                    utf16LeDiag.Any(d => d.IndexOf("truncated", StringComparison.OrdinalIgnoreCase) >= 0))
                    return false;

                string utf16BePath = Path.Combine(dir, "utf16be_netstat.txt");
                File.WriteAllText(utf16BePath, line1, Encoding.BigEndianUnicode);
                CorrelationCsvHelper.ResetDiagnostics();
                List<Fact> utf16BeFacts = NetworkConnectionNormalizer.ToFacts(utf16BePath);
                List<string> utf16BeDiag = CorrelationCsvHelper.ConsumeDiagnostics();
                if (utf16BeFacts.Count != 0) return false;
                if (!utf16BeDiag.Any(d => d.IndexOf("UTF-16 BOM", StringComparison.OrdinalIgnoreCase) >= 0))
                    return false;

                // 6. UTF-8 with BOM still parses line 1 cleanly without emitting a PID entity.
                string utf8BomPath = Path.Combine(dir, "utf8bom_netstat.txt");
                File.WriteAllText(utf8BomPath, "TCP 10.0.0.5:51234 192.168.10.20:8888 SYN_SENT 4512\r\n", new UTF8Encoding(true));
                List<Fact> utf8BomFacts = NetworkConnectionNormalizer.ToFacts(utf8BomPath);
                return utf8BomFacts.Count == 1 &&
                    string.Equals(utf8BomFacts[0].Id, "NetworkConnection_1_pid4512", StringComparison.Ordinal) &&
                    (utf8BomFacts[0].Details ?? "").IndexOf("pid=4512", StringComparison.Ordinal) >= 0 &&
                    !utf8BomFacts[0].EntityRefs.Any(e => string.Equals(e.Type, "PID", StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool WindowsNetwork_normalizer_row_limit_boundary()
        {
            string dir = CreateTempDir("IRCollectNetConnRows_");
            try
            {
                const int limit = NetworkConnectionNormalizer.MaxConnections;
                const string shortRow = "UDP 0.0.0.0:1 *:* 9";

                // 1. Exactly 50,000 valid short rows (under 5 MiB): keep all rows without a truncation note or diagnostic.
                string exactPath = Path.Combine(dir, "exact_50k.txt");
                using (var sw = new StreamWriter(exactPath, false, new UTF8Encoding(false)))
                {
                    for (int i = 0; i < limit; i++)
                        sw.WriteLine(shortRow);
                }
                if (new FileInfo(exactPath).Length >= NetworkConnectionNormalizer.MaxFileBytes)
                    return false;

                CorrelationCsvHelper.ResetDiagnostics();
                List<Fact> exactFacts = NetworkConnectionNormalizer.ToFacts(exactPath);
                List<string> exactDiag = CorrelationCsvHelper.ConsumeDiagnostics();
                if (exactFacts.Count != limit) return false;
                if (!string.Equals(exactFacts[0].Id, "NetworkConnection_1_pid9", StringComparison.Ordinal)) return false;
                if (!string.Equals(exactFacts[limit - 1].Id, "NetworkConnection_" + limit.ToString(CultureInfo.InvariantCulture) + "_pid9", StringComparison.Ordinal))
                    return false;
                if (exactFacts.Any(f => (f.ParserNote ?? "").IndexOf("truncated", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                        (f.ParserNote ?? "").IndexOf("50000-row", StringComparison.OrdinalIgnoreCase) >= 0))
                    return false;
                if (exactDiag.Count != 0) return false;

                // 2. 50,001 valid short rows (still under 5 MiB): keep 50,000 and record the row-limit truncation note and diagnostic.
                string overPath = Path.Combine(dir, "over_50k.txt");
                using (var sw = new StreamWriter(overPath, false, new UTF8Encoding(false)))
                {
                    for (int i = 0; i < limit + 1; i++)
                        sw.WriteLine(shortRow);
                }
                if (new FileInfo(overPath).Length >= NetworkConnectionNormalizer.MaxFileBytes)
                    return false;

                CorrelationCsvHelper.ResetDiagnostics();
                List<Fact> overFacts = NetworkConnectionNormalizer.ToFacts(overPath);
                List<string> overDiag = CorrelationCsvHelper.ConsumeDiagnostics();
                if (overFacts.Count != limit) return false;
                if (!string.Equals(overFacts[0].Id, "NetworkConnection_1_pid9", StringComparison.Ordinal)) return false;
                if (!string.Equals(overFacts[limit - 1].Id, "NetworkConnection_" + limit.ToString(CultureInfo.InvariantCulture) + "_pid9", StringComparison.Ordinal))
                    return false;
                string firstNote = overFacts[0].ParserNote ?? "";
                string lastNote = overFacts[limit - 1].ParserNote ?? "";
                if (!overFacts[0].FallbackUsed || !overFacts[limit - 1].FallbackUsed) return false;
                if (firstNote.IndexOf("50000-row limit", StringComparison.OrdinalIgnoreCase) < 0 ||
                    firstNote.IndexOf("truncated", StringComparison.OrdinalIgnoreCase) < 0 ||
                    firstNote.IndexOf("5 MiB", StringComparison.OrdinalIgnoreCase) >= 0)
                    return false;
                if (lastNote.IndexOf("50000-row limit", StringComparison.OrdinalIgnoreCase) < 0 ||
                    lastNote.IndexOf("truncated", StringComparison.OrdinalIgnoreCase) < 0 ||
                    lastNote.IndexOf("5 MiB", StringComparison.OrdinalIgnoreCase) >= 0)
                    return false;
                if (!overDiag.Any(d => d.IndexOf("50000 rows", StringComparison.OrdinalIgnoreCase) >= 0 &&
                                       d.IndexOf("truncated", StringComparison.OrdinalIgnoreCase) >= 0))
                    return false;
                return !overDiag.Any(d => d.IndexOf("5 MiB", StringComparison.OrdinalIgnoreCase) >= 0);
            }
            finally
            {
                CorrelationCsvHelper.ConsumeDiagnostics();
                TryDeleteDir(dir);
            }
        }

        private static bool WindowsNetwork_private_port_rule_negatives()
        {
            string dir = CreateTempDir("IRCollectPrivPortNeg_");
            try
            {
                string negPath = Path.Combine(dir, ArtifactNames.NetworkConnectionsTxt);
                string negContent =
                    "Active Connections\r\n\r\n" +
                    "  Proto  Local Address          Foreign Address        State           PID\r\n" +
                    // Well-known port (<1024)
                    "  TCP    10.0.0.5:51001         192.168.10.20:443      ESTABLISHED     4512\r\n" +
                    // Known registered service ports (excluded)
                    "  TCP    10.0.0.5:51002         192.168.10.20:3389     ESTABLISHED     4512\r\n" +
                    "  TCP    10.0.0.5:51003         10.0.0.20:8080         SYN_SENT        4512\r\n" +
                    // Dynamic / ephemeral port range (49152..65535)
                    "  TCP    10.0.0.5:51004         192.168.10.20:50000    ESTABLISHED     4512\r\n" +
                    // Public IPv4 and non-private boundary addresses
                    "  TCP    10.0.0.5:51005         198.51.100.10:8888     ESTABLISHED     4512\r\n" +
                    "  TCP    10.0.0.5:51006         172.32.0.1:8888        ESTABLISHED     4512\r\n" +
                    "  TCP    10.0.0.5:51007         100.128.0.1:8888       ESTABLISHED     4512\r\n" +
                    // Public / link-local IPv6
                    "  TCPv6  [fd00::1]:51008        [2001:db8::50]:8888    ESTABLISHED     4512\r\n" +
                    "  TCPv6  [fe80::1%12]:51009     [fe80::2%12]:8888      ESTABLISHED     4512\r\n" +
                    // Loopback IPv4 & IPv6
                    "  TCP    127.0.0.1:51010        127.0.0.1:8888         ESTABLISHED     4512\r\n" +
                    "  TCP    10.0.0.5:51011         127.0.0.2:8888         ESTABLISHED     4512\r\n" +
                    "  TCPv6  [fd00::1]:51012        [::1]:8888             ESTABLISHED     4512\r\n" +
                    // IPv4-mapped IPv6 negatives: loopback, public, link-local, unspecified, multicast, and self-connections
                    "  TCPv6  [::ffff:10.0.0.5]:51101 [::ffff:127.0.0.1]:8888 ESTABLISHED   4512\r\n" +
                    "  TCPv6  [::ffff:10.0.0.5]:51102 [::ffff:198.51.100.10]:8888 ESTABLISHED 4512\r\n" +
                    "  TCPv6  [::ffff:10.0.0.5]:51103 [::ffff:169.254.1.10]:8888 ESTABLISHED 4512\r\n" +
                    "  TCPv6  [::ffff:10.0.0.5]:51104 [::ffff:0.0.0.0]:8888  ESTABLISHED    4512\r\n" +
                    "  TCPv6  [::ffff:10.0.0.5]:51105 [::ffff:224.0.0.1]:8888 ESTABLISHED   4512\r\n" +
                    "  TCPv6  [::ffff:10.0.0.5]:51106 [::ffff:10.0.0.5]:8888 ESTABLISHED    4512\r\n" +
                    "  TCPv6  10.0.0.5:51107         [::ffff:10.0.0.5]:8888  ESTABLISHED    4512\r\n" +
                    // Non-qualifying states and System/Idle PIDs
                    "  TCP    10.0.0.5:8888          192.168.10.20:8888     LISTENING       4512\r\n" +
                    "  TCP    10.0.0.5:51013         192.168.10.20:8888     TIME_WAIT       0\r\n" +
                    "  TCP    10.0.0.5:51014         192.168.10.20:8888     ESTABLISHED     4\r\n" +
                    // Remote equal to local (IPv4 and IPv6 with scope/leading-zero normalization)
                    "  TCP    10.0.0.5:51015         10.0.0.5:8888          ESTABLISHED     4512\r\n" +
                    "  TCPv6  [fd00::1%12]:51016     [fd00::0001]:8888      ESTABLISHED     4512\r\n" +
                    // Unknown / localized state does not qualify
                    "  TCP    10.0.0.5:51017         192.168.10.20:8888     HERGESTELLT     4512\r\n" +
                    // UDP does not qualify
                    "  UDP    10.0.0.5:5353          192.168.10.20:8888                     4512\r\n";
                File.WriteAllText(negPath, negContent, new UTF8Encoding(false));

                List<Fact> negFacts = NetworkConnectionNormalizer.ToFacts(negPath);
                if (negFacts.Count != 26) return false;
                var store = new FactStore();
                store.AppendFacts(negFacts);
                if (GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true).RuleMatches
                    .Any(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal)))
                    return false;

                // Verify the remaining private ranges (10/8, 172.16/12, fc00::/7, and IPv4-mapped IPv6 private) each qualify on their own.
                string[] posLines = new string[]
                {
                    "  TCP    10.0.0.5:51020         10.1.2.3:8888          ESTABLISHED     4512",
                    "  TCP    10.0.0.5:51021         172.16.5.5:4444        SYN_SENT        4512",
                    "  TCPv6  [fd00::1]:51022        [fc00::5]:31337        ESTABLISHED     4512",
                    "  TCPv6  [::ffff:10.0.0.5]:51023 [::ffff:10.0.0.9]:8888 SYN_SENT       4512",
                    "  TCPv6  [fe80::1%12]:51024     [::ffff:192.168.10.20]:4444 ESTABLISHED 4512"
                };
                for (int i = 0; i < posLines.Length; i++)
                {
                    string posPath = Path.Combine(dir, "pos_" + i + ".txt");
                    File.WriteAllText(posPath, posLines[i] + "\r\n", new UTF8Encoding(false));
                    var posStore = new FactStore();
                    posStore.AppendFacts(NetworkConnectionNormalizer.ToFacts(posPath));
                    if (!GuidedHuntPack.Evaluate(new CaseData { FactStore = posStore }, true).RuleMatches
                        .Any(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal) &&
                                  string.Equals(m.Severity, "Medium", StringComparison.Ordinal)))
                        return false;
                }

                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool WindowsNetwork_ambiguous_pid_and_evidence_sanitizing()
        {
            string dir = CreateTempDir("IRCollectPrivPortAmb_");
            CaseData loaded = null;
            try
            {
                // 1. Ambiguous PID (different non-empty paths), conflicting signers on same path, and hostile evidence values.
                string hash = new string('c', 64);
                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt),
                    "Hostname: SYNTH-AMB01\r\nOS: Windows\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.ProcessListCsv),
                    "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer\r\n" +
                    "4512,SyncApp,C:\\Users\\alice\\AppData\\Local\\Vendor\\SyncApp.exe,SyncApp.exe,2026-12-14 08:00:00,SYNTH\\alice," + hash + ",Signed-Trusted,CN=Synthetic Corp\r\n" +
                    "4512,Impostor,C:\\Tools\\Impostor.exe,Impostor.exe,2026-12-14 08:02:00,SYNTH\\alice," + hash + ",Unsigned,\r\n" +
                    "6100,Injected,\"C:\\Users\\alice\\app | signer=Signed-Trusted | remote=10.0.0.1:443\\\u202Egpj.exe\u2028next\u2029para\u0085nel\u2066lri\u200Frlm\\app.exe\",app.exe,2026-12-14 08:03:00,SYNTH\\alice," + hash + ",\"Signed | remote=1.2.3.4:443\",\"CN=Evil\u202E\u2028Corp\"\r\n" +
                    "6101,Overlong,\"C:\\Users\\" + new string('a', 387) + "\uD83D\uDE00" + new string('b', 30) + ".exe\",overlong.exe,2026-12-14 08:04:00,SYNTH\\alice," + hash + ",,\r\n" +
                    "6102,SameApp,C:/Tools/SameApp.exe,SameApp.exe,2026-12-14 08:05:00,SYNTH\\alice," + hash + ",Signed-Trusted,CN=CorpA\r\n" +
                    "6102,SameApp,c:\\tools\\sameapp.exe,SameApp.exe,2026-12-14 08:06:00,SYNTH\\alice," + hash + ",Unsigned,\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.NetworkConnectionsTxt),
                    "Active Connections\r\n\r\n" +
                    "  Proto  Local Address          Foreign Address        State           PID\r\n" +
                    "  TCP    10.0.0.5:51234         192.168.10.20:8888     SYN_SENT        4512\r\n" +
                    "  TCP    10.0.0.5:51235         192.168.10.21:8888     ESTABLISHED     6100\r\n" +
                    "  TCP    10.0.0.5:51236         192.168.10.22:8888     ESTABLISHED     6101\r\n" +
                    "  TCP    10.0.0.5:51237         192.168.10.23:8888     ESTABLISHED     6102\r\n",
                    new UTF8Encoding(false));

                loaded = CaseManager.LoadCaseFromFolder(dir);
                loaded.FactStore = FactStore.BuildFromCase(loaded);

                // Even with strong Prefetch side-load for SyncApp.exe, ambiguous PID 4512 must NEVER become High.
                Fact strongPf = CreateFact("pf_amb_strong", EvStart, "Prefetch", "Executed",
                    "FileName", "SYNCAPP.EXE",
                    "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL");
                var evalStore = new FactStore();
                evalStore.AppendFacts(loaded.FactStore.Facts);
                evalStore.AppendFacts(new[] { strongPf });
                var evalCase = new CaseData { ExtractPath = loaded.ExtractPath, FactStore = evalStore };

                GuidedHuntRuleMatch match = GuidedHuntPack.Evaluate(evalCase, true).RuleMatches
                    .FirstOrDefault(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                if (match == null) return false;
                if (!string.Equals(match.Severity, "Medium", StringComparison.Ordinal)) return false;
                if (match.Evidence == null || match.Evidence.Count != 4) return false;
                if (match.FactIds.Contains("Process_4512") || match.FactIds.Contains("pf_amb_strong")) return false;
                if (!match.FactIds.Contains("Process_6102")) return false;

                string ambLine = match.Evidence[0];
                if (ambLine.IndexOf("process=(ambiguous: 2 processes for PID 4512)", StringComparison.Ordinal) < 0) return false;
                if (ambLine.IndexOf("signer=(unknown)", StringComparison.Ordinal) < 0) return false;
                if (ambLine.IndexOf("Signed-Trusted", StringComparison.Ordinal) >= 0 ||
                    ambLine.IndexOf("Synthetic Corp", StringComparison.Ordinal) >= 0)
                    return false;

                // Same path (case-insensitive, slash-normalized) with conflicting signers -> not path-ambiguous, signer=(unknown).
                string conflictSignerLine = match.Evidence[3];
                if (conflictSignerLine.IndexOf("process=C:/Tools/SameApp.exe", StringComparison.Ordinal) < 0 ||
                    conflictSignerLine.IndexOf("signer=(unknown)", StringComparison.Ordinal) < 0 ||
                    conflictSignerLine.IndexOf("CorpA", StringComparison.Ordinal) >= 0)
                    return false;

                // 2. Hostile evidence values (|, U+202E, U+2028, U+2029, U+0085, U+2066, U+200F, over-long + surrogate boundary).
                for (int i = 0; i < match.Evidence.Count; i++)
                {
                    string line = match.Evidence[i];
                    string[] segments = line.Split(new string[] { " | " }, StringSplitOptions.None);
                    if (segments.Length != 7) return false;
                    if (line.Count(ch => ch == '|') != 6) return false;
                    if (HasUnsafeEvidenceControl(line)) return false;
                    if (HasUnpairedSurrogate(line)) return false;
                }

                string injLine = match.Evidence[1];
                if (injLine.IndexOf(" | signer=Signed-Trusted", StringComparison.Ordinal) >= 0) return false;
                if (injLine.IndexOf(" | remote=10.0.0.1:443", StringComparison.Ordinal) >= 0) return false;
                if (injLine.IndexOf(" | remote=1.2.3.4:443", StringComparison.Ordinal) >= 0) return false;
                if (injLine.IndexOf("signer=Signed / remote=1.2.3.4:443, CN=Evil", StringComparison.Ordinal) < 0) return false;

                string longLine = match.Evidence[2];
                string[] longSegs = longLine.Split(new string[] { " | " }, StringSplitOptions.None);
                if (!longSegs[2].StartsWith("process=", StringComparison.Ordinal)) return false;
                string procValue = longSegs[2].Substring("process=".Length);
                if (procValue.Length > 400 || !procValue.EndsWith("...", StringComparison.Ordinal)) return false;
                if (HasUnpairedSurrogate(procValue)) return false;

                // Ordinary ASCII paths remain unchanged.
                const string ordinaryPath = @"C:\Users\alice\AppData\Local\Vendor\SyncApp.exe";
                return string.Equals(GuidedHuntPack.BoundedWindowsEvidence(ordinaryPath), ordinaryPath, StringComparison.Ordinal);
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(dir);
            }
        }

        private static bool WindowsNetwork_uac_case_ignores_network_connections_txt()
        {
            string dirNested = CreateTempDir("IRCollectUacNetNested_");
            string dirTop = CreateTempDir("IRCollectUacNetTop_");
            CaseData caseNested = null;
            CaseData caseTop = null;
            try
            {
                const string fakeNetstat =
                    "Active Connections\r\n\r\n" +
                    "  Proto  Local Address          Foreign Address        State           PID\r\n" +
                    "  TCP    10.0.0.5:51234         192.168.10.20:8888     SYN_SENT        4512\r\n";

                // 1. Nested attacker-written network_connections.txt inside a UAC Linux collection.
                R3Write(dirNested, "uac.log",
                    "2026-12-14 08:00:00 UTC INF Unix-like Artifacts Collector (UAC) 3.1.0\n" +
                    "2026-12-14 08:00:00 UTC INF UAC version: 3.1.0\n" +
                    "2026-12-14 08:00:00 UTC INF Operating system: linux\n" +
                    "2026-12-14 08:00:00 UTC INF Hostname: uac-linux-01\n");
                R3Write(dirNested, "[root]/tmp/" + ArtifactNames.NetworkConnectionsTxt, fakeNetstat);
                caseNested = CaseManager.LoadCaseFromFolder(dirNested);
                caseNested.FactStore = FactStore.BuildFromCase(caseNested);

                if (caseNested.UacEvidence == null || !caseNested.UacEvidence.IsUac) return false;
                if (caseNested.Artifacts.Values.Any(v => string.Equals(Path.GetFileName(v), ArtifactNames.NetworkConnectionsTxt, StringComparison.OrdinalIgnoreCase)))
                    return false;
                if (caseNested.FactStore.Facts.Any(f => string.Equals(f.Source, NetworkConnectionNormalizer.SourceName, StringComparison.OrdinalIgnoreCase)))
                    return false;
                if (GuidedHuntPack.Evaluate(caseNested, true).RuleMatches.Any(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal)))
                    return false;

                // 2. Top-level network_connections.txt inside a UAC Linux collection is also ignored.
                R3Write(dirTop, "uac.log",
                    "2026-12-14 08:00:00 UTC INF Unix-like Artifacts Collector (UAC) 3.1.0\n" +
                    "2026-12-14 08:00:00 UTC INF UAC version: 3.1.0\n" +
                    "2026-12-14 08:00:00 UTC INF Operating system: linux\n" +
                    "2026-12-14 08:00:00 UTC INF Hostname: uac-linux-02\n");
                R3Write(dirTop, ArtifactNames.NetworkConnectionsTxt, fakeNetstat);
                caseTop = CaseManager.LoadCaseFromFolder(dirTop);
                caseTop.FactStore = FactStore.BuildFromCase(caseTop);

                if (caseTop.UacEvidence == null || !caseTop.UacEvidence.IsUac) return false;
                if (caseTop.FactStore.Facts.Any(f => string.Equals(f.Source, NetworkConnectionNormalizer.SourceName, StringComparison.OrdinalIgnoreCase)))
                    return false;
                return !GuidedHuntPack.Evaluate(caseTop, true).RuleMatches.Any(m => string.Equals(m.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
            }
            finally
            {
                if (caseNested != null) CaseManager.RemoveCase(caseNested);
                if (caseTop != null) CaseManager.RemoveCase(caseTop);
                TryDeleteDir(dirNested);
                TryDeleteDir(dirTop);
            }
        }

        private static bool WindowsNetwork_drive_path_classification_boundaries()
        {
            string dir = CreateTempDir("IRCollectPrivPortPathBnd_");
            CaseData loaded = null;
            try
            {
                string hash = new string('b', 64);
                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt),
                    "Hostname: SYNTH-PATHBND01\r\nOS: Windows\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.ProcessListCsv),
                    "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer\r\n" +
                    "4512,SyncApp,C:\\Users\\alice\\AppData\\Local\\Vendor\\SyncApp.exe,SyncApp.exe,2026-12-14 08:00:00,SYNTH\\alice," + hash + ",Signed-Trusted,CN=Vendor Corp\r\n" +
                    "4515,SyncApp,C:\\a\\..\\..\\SyncApp.exe,SyncApp.exe,2026-12-14 08:01:00,SYNTH\\alice," + hash + ",,\r\n" +
                    "4516,SyncApp,C:\\Tools\\,SyncApp.exe,2026-12-14 08:02:00,SYNTH\\alice," + hash + ",,\r\n" +
                    "4517,SyncApp,C:\\Tools\\.,SyncApp.exe,2026-12-14 08:03:00,SYNTH\\alice," + hash + ",,\r\n" +
                    "4518,SyncApp,C:\\Tools\\..,SyncApp.exe,2026-12-14 08:04:00,SYNTH\\alice," + hash + ",,\r\n" +
                    "4519,SyncApp,\\\\?\\UNC\\server\\share\\SyncApp.exe,SyncApp.exe,2026-12-14 08:05:00,SYNTH\\alice," + hash + ",,\r\n" +
                    "4520,SyncApp,C:\\SyncApp.exe,SyncApp.exe,2026-12-14 08:06:00,SYNTH\\alice," + hash + ",,\r\n",
                    new UTF8Encoding(false));

                loaded = CaseManager.LoadCaseFromFolder(dir);
                loaded.FactStore = FactStore.BuildFromCase(loaded);
                List<Fact> procFacts = new List<Fact>(loaded.FactStore.Facts);

                Func<int, string, string, GuidedHuntRuleMatch> evalCase = delegate(int pid, string pfId, string pfPath)
                {
                    Fact conn = CreateFact("NetworkConnection_4_pid" + pid.ToString(CultureInfo.InvariantCulture), DateTime.MinValue,
                        NetworkConnectionNormalizer.SourceName, NetworkConnectionNormalizer.ActionObserved,
                        "Protocol", "TCP", "LocalIP", "10.0.0.5", "LocalPort", "51234",
                        "RemoteIP", "192.168.10.20", "RemotePort", "8888", "State", "ESTABLISHED");
                    conn.RawRef = ArtifactNames.NetworkConnectionsTxt + ":4";
                    Fact pf = CreateFact(pfId, EvStart, "Prefetch", "Executed",
                        "FileName", "SYNCAPP.EXE", "Path", pfPath,
                        "ReferencedFile", @"\VOLUME{1}\USERS\ALICE\APPDATA\LOCAL\VENDOR\USERENV.DLL");
                    var store = new FactStore();
                    store.AppendFacts(procFacts);
                    store.AppendFacts(new[] { conn, pf });
                    return GuidedHuntPack.Evaluate(new CaseData { ExtractPath = loaded.ExtractPath, FactStore = store }, true).RuleMatches
                        .FirstOrDefault(r => string.Equals(r.Id, "GH-NET-PRIVPORT-001", StringComparison.Ordinal));
                };

                Func<GuidedHuntRuleMatch, int, string, string, bool> checkHigh = delegate(GuidedHuntRuleMatch m, int pid, string pfId, string suffix)
                {
                    return m != null && string.Equals(m.Severity, "High", StringComparison.Ordinal) &&
                        m.Evidence != null && m.Evidence.Count == 1 &&
                        m.Evidence[0].EndsWith(suffix, StringComparison.Ordinal) &&
                        m.FactIds.Contains("Process_" + pid.ToString(CultureInfo.InvariantCulture)) &&
                        m.FactIds.Contains(pfId);
                };

                // 1. Control boundary: ".." that reaches the drive root without going above it IS a full drive path.
                const string atRootPath = @"C:\a\..\SyncApp.exe";
                if (!checkHigh(evalCase(4520, "pf_at_root_same", atRootPath), 4520, "pf_at_root_same", " | sideload=path"))
                    return false;
                GuidedHuntRuleMatch atRootDiff = evalCase(4512, "pf_at_root_diff", atRootPath);
                if (atRootDiff == null || !string.Equals(atRootDiff.Severity, "Medium", StringComparison.Ordinal) ||
                    atRootDiff.Evidence == null || atRootDiff.Evidence.Count != 1 ||
                    atRootDiff.Evidence[0].IndexOf("sideload=", StringComparison.Ordinal) >= 0 ||
                    atRootDiff.FactIds.Contains("pf_at_root_diff"))
                    return false;

                // 2. Prefetch side: excess .. above drive root, trailing separator, final . or .., and \\?\UNC\... are NOT full drive paths (name fallback).
                string[] nonFullDrivePaths = new string[]
                {
                    @"C:\a\..\..\SyncApp.exe",
                    @"C:\..\SyncApp.exe",
                    @"C:\a\..\..\Users\alice\AppData\Local\Vendor\SyncApp.exe",
                    @"C:\Users\alice\AppData\Local\Vendor\SyncApp.exe\",
                    "C:/Users/alice/AppData/Local/Vendor/SyncApp.exe/",
                    @"C:\Users\alice\AppData\Local\Vendor\.",
                    @"C:\Users\alice\AppData\Local\Vendor\..",
                    @"\\?\UNC\server\share\SyncApp.exe",
                    "//?/UNC/server/share/SyncApp.exe",
                    @"\\?/UNC\server\share\SyncApp.exe"
                };
                for (int i = 0; i < nonFullDrivePaths.Length; i++)
                {
                    string pfKey = "pf_nonfull_" + i.ToString(CultureInfo.InvariantCulture);
                    if (!checkHigh(evalCase(4512, pfKey, nonFullDrivePaths[i]), 4512, pfKey, " | sideload=name"))
                        return false;
                }

                // 3. Process side: the same non-full boundaries (PIDs 4515..4519) against a full drive Prefetch on D: also fall back to name.
                const string dOtherPath = @"D:\Other\SyncApp.exe";
                for (int procPid = 4515; procPid <= 4519; procPid++)
                {
                    string pfKey = "pf_proc_nonfull_" + procPid.ToString(CultureInfo.InvariantCulture);
                    if (!checkHigh(evalCase(procPid, pfKey, dOtherPath), procPid, pfKey, " | sideload=name"))
                        return false;
                }

                return true;
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(dir);
            }
        }

        private static bool HasUnsafeEvidenceControl(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            for (int i = 0; i < text.Length; i++)
            {
                char ch = text[i];
                if (ch <= '\u001F' || (ch >= '\u007F' && ch <= '\u009F')) return true;
                if (ch == '\u061C' || ch == '\u200E' || ch == '\u200F' || ch == '\u2028' || ch == '\u2029') return true;
                if ((ch >= '\u202A' && ch <= '\u202E') || (ch >= '\u2066' && ch <= '\u2069')) return true;
            }
            return false;
        }

        private static bool HasUnpairedSurrogate(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            for (int i = 0; i < text.Length; i++)
            {
                if (char.IsHighSurrogate(text[i]))
                {
                    if (i + 1 >= text.Length || !char.IsLowSurrogate(text[i + 1]))
                        return true;
                    i++;
                }
                else if (char.IsLowSurrogate(text[i]))
                {
                    return true;
                }
            }
            return false;
        }
    }
}
#endif
