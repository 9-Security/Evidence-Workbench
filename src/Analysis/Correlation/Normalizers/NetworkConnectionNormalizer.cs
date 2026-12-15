using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using IR_Collect;
using IR_Collect.Analysis;
using IR_Collect.Utils;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    public static class NetworkConnectionNormalizer
    {
        public const string SourceName = "NetworkConnection";
        public const string ActionObserved = "NetworkConnectionObserved";

        /// <summary>Matches MainFormVisualization.MaxTxtFileBytes (5 MiB) to bound text artifact normalization.</summary>
        internal const long MaxFileBytes = 5L * 1024 * 1024;
        internal const int MaxConnections = 50000;
        private const int MaxLineLength = 1024;
        private const int MaxRawStateLength = 64;
        private const string NoTimestampNote = "netstat -ano output does not include connection timestamps.";

        private static readonly char[] WhitespaceSeparators = new char[] { ' ', '\t' };

        private static readonly Dictionary<string, string> KnownTcpStates = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "LISTENING", "LISTENING" },
            { "ESTABLISHED", "ESTABLISHED" },
            { "SYN_SENT", "SYN_SENT" },
            { "SYN_RECEIVED", "SYN_RECEIVED" },
            { "CLOSE_WAIT", "CLOSE_WAIT" },
            { "TIME_WAIT", "TIME_WAIT" },
            { "FIN_WAIT_1", "FIN_WAIT_1" },
            { "FIN_WAIT_2", "FIN_WAIT_2" },
            { "LAST_ACK", "LAST_ACK" },
            { "CLOSING", "CLOSING" },
            { "CLOSED", "CLOSED" },
            { "DELETE_TCB", "DELETE_TCB" }
        };

        public static List<Fact> ToFacts(string textPath)
        {
            return ToFacts(textPath, MaxFileBytes);
        }

        internal static List<Fact> ToFacts(string textPath, long maxFileBytes)
        {
            var list = new List<Fact>();
            if (string.IsNullOrWhiteSpace(textPath) || !File.Exists(textPath))
                return list;

            long effectiveMaxBytes = maxFileBytes > 0 ? maxFileBytes : MaxFileBytes;
            long fileLen;
            try
            {
                fileLen = new FileInfo(textPath).Length;
            }
            catch (Exception ex)
            {
                CorrelationCsvHelper.ReportDiagnostic("Network connections normalization skipped because file size could not be read: " + textPath + " (" + ex.Message + ")");
                return list;
            }

            bool truncatedBySize = false;
            bool truncatedByRows = false;
            try
            {
                using (var fs = new FileStream(textPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    byte[] header = new byte[4];
                    int headerRead = fs.Read(header, 0, header.Length);
                    if (headerRead >= 2 &&
                        ((header[0] == 0xFF && header[1] == 0xFE) ||
                         (header[0] == 0xFE && header[1] == 0xFF)))
                    {
                        CorrelationCsvHelper.ReportDiagnostic(
                            "Network connections normalization skipped because file starts with a UTF-16 BOM (expected UTF-8): " + textPath);
                        return list;
                    }
                    fs.Seek(0, SeekOrigin.Begin);

                    using (var bounded = new BoundedReadStream(fs, effectiveMaxBytes))
                    using (var sr = new StreamReader(bounded, new UTF8Encoding(false), false))
                    {
                        string current = sr.ReadLine();
                        int lineNumber = 1;
                        while (current != null)
                        {
                            if (lineNumber == 1 && current.Length > 0 && current[0] == '\uFEFF')
                                current = current.Substring(1);

                            string next = sr.ReadLine();
                            bool isLastLine = next == null;
                            // Discard a partial trailing line when the byte cap cuts mid-line so ports/PIDs are never torn.
                            if (isLastLine && bounded.HitLimit && !bounded.EndedOnNewline)
                                break;

                            Fact parsed = TryParseLine(current, lineNumber);
                            if (parsed != null)
                            {
                                if (list.Count >= MaxConnections)
                                {
                                    truncatedByRows = true;
                                    break;
                                }
                                list.Add(parsed);
                            }

                            current = next;
                            lineNumber++;
                        }
                        truncatedBySize = bounded.HitLimit || fileLen > effectiveMaxBytes;
                    }
                }
            }
            catch (Exception ex)
            {
                CorrelationCsvHelper.ReportDiagnostic("Network connections normalization stopped before end-of-file: " + textPath + " (" + ex.Message + ")");
            }

            string extraNote = "";
            if (truncatedBySize)
            {
                string limitLabel = FormatByteLimit(effectiveMaxBytes);
                extraNote = "Input file exceeded the " + limitLabel + " limit and was truncated.";
                CorrelationCsvHelper.ReportDiagnostic("Network connections normalization truncated at " + limitLabel +
                    " (" + fileLen.ToString(CultureInfo.InvariantCulture) + " bytes total): " + textPath);
            }
            else if (truncatedByRows)
            {
                extraNote = "Connection normalization reached the " + MaxConnections.ToString(CultureInfo.InvariantCulture) + "-row limit and was truncated.";
                CorrelationCsvHelper.ReportDiagnostic("Network connections normalization truncated at " +
                    MaxConnections.ToString(CultureInfo.InvariantCulture) + " rows: " + textPath);
            }

            if (extraNote.Length > 0)
            {
                for (int i = 0; i < list.Count; i++)
                {
                    Fact f = list[i];
                    f.ParserNote = string.IsNullOrEmpty(f.ParserNote) ? extraNote : (f.ParserNote + " " + extraNote);
                    f.FallbackUsed = true;
                }
            }

            return list;
        }

        private static Fact TryParseLine(string line, int lineNumber)
        {
            if (lineNumber < 1 || string.IsNullOrWhiteSpace(line) || line.Length > MaxLineLength)
                return null;

            string[] tokens = line.Split(WhitespaceSeparators, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 4 || tokens.Length > 5)
                return null;

            string protocol;
            bool isTcp;
            if (!TryNormalizeProtocol(tokens[0], out protocol, out isTcp))
                return null;

            if (isTcp && tokens.Length != 5)
                return null;
            if (!isTcp && tokens.Length != 4)
                return null;

            string pidToken = tokens[tokens.Length - 1];
            int pid;
            if (!TryParseAsciiDigitsInt(pidToken, out pid))
                return null;

            string localIp;
            int localPort;
            bool localWildcard;
            bool localIsIpv6;
            if (!TryParseEndpoint(tokens[1], false, out localIp, out localPort, out localWildcard, out localIsIpv6))
                return null;

            string remoteIp;
            int remotePort;
            bool remoteWildcard;
            bool remoteIsIpv6;
            if (!TryParseEndpoint(tokens[2], !isTcp, out remoteIp, out remotePort, out remoteWildcard, out remoteIsIpv6))
                return null;

            string rawState = "";
            string normalizedState = "";
            if (isTcp)
            {
                rawState = SanitizeStateToken(tokens[3]);
                if (rawState.Length == 0)
                    return null;
                string mapped;
                normalizedState = KnownTcpStates.TryGetValue(rawState, out mapped) ? mapped : "Unknown";
            }

            string lineText = lineNumber.ToString(CultureInfo.InvariantCulture);
            string pidText = pid.ToString(CultureInfo.InvariantCulture);
            var fact = new Fact(SourceName + "_" + lineText + "_pid" + pidText, DateTime.MinValue, SourceName, ActionObserved);
            FactTimeMetadata.Apply(fact, FactTimeMetadata.UnknownTimeKind, FactTimeMetadata.LowConfidence);
            fact.SourceFile = ArtifactNames.NetworkConnectionsTxt;
            fact.RawRef = ArtifactNames.NetworkConnectionsTxt + ":" + lineText;
            fact.ParseLevel = FactProvenanceMetadata.RawArtifactDerivedParseLevel;
            fact.ParserNote = NoTimestampNote;
            fact.FallbackUsed = true;
            fact.Details = BuildDetails(protocol, localIp, localPort, localWildcard, localIsIpv6,
                remoteIp, remotePort, remoteWildcard, remoteIsIpv6, normalizedState, rawState, pidText);

            fact.AddEntity("Protocol", protocol);
            if (!localWildcard)
            {
                fact.AddEntity("LocalIP", localIp);
                fact.AddEntity("LocalPort", localPort.ToString(CultureInfo.InvariantCulture));
            }
            if (!remoteWildcard)
            {
                fact.AddEntity("RemoteIP", remoteIp);
                fact.AddEntity("RemotePort", remotePort.ToString(CultureInfo.InvariantCulture));
            }
            if (isTcp && normalizedState.Length > 0)
                fact.AddEntity("State", normalizedState);

            return fact;
        }

        // Strict anchored parser for NetworkConnection_<lineNumber>_pid<PID> (ASCII digits only; lineNumber >= 1).
        internal static bool TryParseFactPid(string factId, out int pid)
        {
            pid = 0;
            if (string.IsNullOrEmpty(factId))
                return false;

            const string prefix = SourceName + "_";
            const string marker = "_pid";
            if (!factId.StartsWith(prefix, StringComparison.Ordinal))
                return false;

            int markerIndex = factId.IndexOf(marker, prefix.Length, StringComparison.Ordinal);
            if (markerIndex <= prefix.Length)
                return false;

            string linePart = factId.Substring(prefix.Length, markerIndex - prefix.Length);
            string pidPart = factId.Substring(markerIndex + marker.Length);
            int lineNumber;
            if (!TryParseAsciiDigitsInt(linePart, out lineNumber) || lineNumber < 1)
                return false;

            return TryParseAsciiDigitsInt(pidPart, out pid);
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

        private static bool TryNormalizeProtocol(string token, out string protocol, out bool isTcp)
        {
            protocol = "";
            isTcp = false;
            if (string.IsNullOrEmpty(token))
                return false;

            if (string.Equals(token, "TCP", StringComparison.OrdinalIgnoreCase))
            {
                protocol = "TCP";
                isTcp = true;
                return true;
            }
            if (string.Equals(token, "TCPv6", StringComparison.OrdinalIgnoreCase))
            {
                protocol = "TCPv6";
                isTcp = true;
                return true;
            }
            if (string.Equals(token, "UDP", StringComparison.OrdinalIgnoreCase))
            {
                protocol = "UDP";
                isTcp = false;
                return true;
            }
            if (string.Equals(token, "UDPv6", StringComparison.OrdinalIgnoreCase))
            {
                protocol = "UDPv6";
                isTcp = false;
                return true;
            }
            return false;
        }

        internal static bool TryParseEndpoint(string token, bool allowWildcard, out string ip, out int port, out bool isWildcard, out bool isIpv6)
        {
            ip = "";
            port = -1;
            isWildcard = false;
            isIpv6 = false;
            if (string.IsNullOrWhiteSpace(token))
                return false;

            string trimmed = token.Trim();
            if (string.Equals(trimmed, "*:*", StringComparison.Ordinal))
            {
                if (!allowWildcard)
                    return false;
                ip = "*";
                port = -1;
                isWildcard = true;
                return true;
            }

            if (trimmed[0] == '[')
            {
                int closeBracket = trimmed.IndexOf(']');
                if (closeBracket <= 1)
                    return false;

                int colon = trimmed.LastIndexOf(':');
                if (colon != closeBracket + 1 || colon >= trimmed.Length - 1)
                    return false;

                string addrPart = trimmed.Substring(1, closeBracket - 1);
                string portPart = trimmed.Substring(colon + 1);
                if (!TryParsePort(portPart, out port))
                    return false;
                if (!IsValidIpv6WithOptionalScope(addrPart))
                    return false;

                ip = addrPart;
                isIpv6 = true;
                return true;
            }

            if (trimmed.IndexOf('[') >= 0 || trimmed.IndexOf(']') >= 0)
                return false;

            int v4Colon = trimmed.LastIndexOf(':');
            if (v4Colon <= 0 || v4Colon >= trimmed.Length - 1)
                return false;
            if (trimmed.IndexOf(':') != v4Colon)
                return false;

            string ipv4Part = trimmed.Substring(0, v4Colon);
            string ipv4PortPart = trimmed.Substring(v4Colon + 1);
            if (!TryParsePort(ipv4PortPart, out port))
                return false;
            if (!IsStrictDottedIpv4(ipv4Part))
                return false;

            IPAddress parsedV4;
            if (!IPAddress.TryParse(ipv4Part, out parsedV4) || parsedV4.AddressFamily != AddressFamily.InterNetwork)
                return false;

            ip = ipv4Part;
            isIpv6 = false;
            return true;
        }

        private static bool TryParsePort(string portPart, out int port)
        {
            port = -1;
            int parsed;
            if (!TryParseAsciiDigitsInt(portPart, out parsed))
                return false;
            if (parsed < 0 || parsed > 65535)
                return false;
            port = parsed;
            return true;
        }

        private static bool IsValidIpv6WithOptionalScope(string addrPart)
        {
            if (string.IsNullOrEmpty(addrPart) || addrPart.EndsWith("%", StringComparison.Ordinal))
                return false;

            IPAddress parsed;
            if (IPAddress.TryParse(addrPart, out parsed) && parsed.AddressFamily == AddressFamily.InterNetworkV6)
                return true;

            int pct = addrPart.IndexOf('%');
            if (pct <= 0 || pct != addrPart.LastIndexOf('%') || pct >= addrPart.Length - 1)
                return false;

            string baseAddr = addrPart.Substring(0, pct);
            string scope = addrPart.Substring(pct + 1);
            if (scope.Length == 0 || scope.Length > 32)
                return false;
            for (int i = 0; i < scope.Length; i++)
            {
                char ch = scope[i];
                bool ok = (ch >= '0' && ch <= '9') ||
                    (ch >= 'a' && ch <= 'z') ||
                    (ch >= 'A' && ch <= 'Z') ||
                    ch == '-' || ch == '_' || ch == '.';
                if (!ok)
                    return false;
            }
            return IPAddress.TryParse(baseAddr, out parsed) && parsed.AddressFamily == AddressFamily.InterNetworkV6;
        }

        private static bool IsStrictDottedIpv4(string value)
        {
            if (string.IsNullOrEmpty(value))
                return false;
            string[] parts = value.Split('.');
            if (parts.Length != 4)
                return false;
            for (int i = 0; i < 4; i++)
            {
                string octet = parts[i];
                if (octet.Length == 0 || octet.Length > 3)
                    return false;
                for (int j = 0; j < octet.Length; j++)
                {
                    if (octet[j] < '0' || octet[j] > '9')
                        return false;
                }
                int n;
                if (!int.TryParse(octet, NumberStyles.None, CultureInfo.InvariantCulture, out n) || n < 0 || n > 255)
                    return false;
            }
            return true;
        }

        private static string SanitizeStateToken(string raw)
        {
            string clean = EventLogDataHelper.SanitizeSingleLine(UntrustedText.SanitizeUtf8String(raw ?? ""));
            if (clean.Length > MaxRawStateLength)
            {
                int cut = MaxRawStateLength;
                if (cut > 0 && char.IsHighSurrogate(clean[cut - 1]))
                    cut--;
                clean = clean.Substring(0, cut);
            }
            return clean;
        }

        private static string BuildDetails(string protocol,
            string localIp, int localPort, bool localWildcard, bool localIsIpv6,
            string remoteIp, int remotePort, bool remoteWildcard, bool remoteIsIpv6,
            string normalizedState, string rawState, string pidText)
        {
            var parts = new List<string>();
            parts.Add("proto=" + protocol);
            parts.Add("local=" + FormatEndpoint(localIp, localPort, localWildcard, localIsIpv6));
            parts.Add("remote=" + FormatEndpoint(remoteIp, remotePort, remoteWildcard, remoteIsIpv6));
            if (!string.IsNullOrEmpty(normalizedState))
            {
                parts.Add("state=" + normalizedState);
                if (!string.IsNullOrEmpty(rawState) && !string.Equals(rawState, normalizedState, StringComparison.OrdinalIgnoreCase))
                    parts.Add("raw_state=" + rawState);
            }
            parts.Add("pid=" + pidText);
            return string.Join("; ", parts.ToArray());
        }

        private static string FormatEndpoint(string ip, int port, bool isWildcard, bool isIpv6)
        {
            if (isWildcard)
                return "*:*";
            string portText = port.ToString(CultureInfo.InvariantCulture);
            return isIpv6 ? ("[" + ip + "]:" + portText) : (ip + ":" + portText);
        }

        private static string FormatByteLimit(long bytes)
        {
            const long oneMiB = 1024L * 1024L;
            if (bytes >= oneMiB && bytes % oneMiB == 0)
                return (bytes / oneMiB).ToString(CultureInfo.InvariantCulture) + " MiB";
            return bytes.ToString(CultureInfo.InvariantCulture) + " bytes";
        }

        private sealed class BoundedReadStream : Stream
        {
            private readonly Stream _inner;
            private readonly long _maxBytes;
            private long _bytesRead;
            private byte _lastByte;
            private bool _hasBytes;

            public bool HitLimit { get; private set; }

            public bool EndedOnNewline
            {
                get { return _hasBytes && (_lastByte == (byte)'\n' || _lastByte == (byte)'\r'); }
            }

            public BoundedReadStream(Stream inner, long maxBytes)
            {
                _inner = inner;
                _maxBytes = maxBytes;
            }

            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return false; } }
            public override long Length { get { throw new NotSupportedException(); } }
            public override long Position
            {
                get { return _bytesRead; }
                set { throw new NotSupportedException(); }
            }

            public override void Flush() { }

            public override int Read(byte[] buffer, int offset, int count)
            {
                if (_bytesRead >= _maxBytes)
                {
                    if (!HitLimit && _inner.ReadByte() >= 0)
                        HitLimit = true;
                    return 0;
                }

                long remaining = _maxBytes - _bytesRead;
                int toRead = count < remaining ? count : (int)remaining;
                int read = _inner.Read(buffer, offset, toRead);
                if (read > 0)
                {
                    _bytesRead += read;
                    _lastByte = buffer[offset + read - 1];
                    _hasBytes = true;
                }
                return read;
            }

            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
        }
    }
}
