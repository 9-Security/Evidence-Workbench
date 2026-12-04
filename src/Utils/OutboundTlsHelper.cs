using System;
using System.Collections.Generic;
using System.Net;

namespace IR_Collect.Utils
{
    /// <summary>Forces TLS 1.2 for outbound HTTP(S) and excludes legacy SSL3/Tls/Tls11.</summary>
    public static class OutboundTlsHelper
    {
        private static bool _configured;
        private static readonly object _gate = new object();

        public static void EnsureModernTlsForOutboundRequests()
        {
            lock (_gate)
            {
                if (_configured) return;
                if (!TryApplyProtocolFlags())
                {
                    throw new InvalidOperationException(
                        "Could not configure TLS 1.2 (or newer) for outbound HTTP(S). Refusing to send over legacy SSL/TLS.");
                }
                _configured = true;
            }
        }

        /// <summary>TLS 1.2 only. TLS 1.3 is not requested: .NET accepts the flag on Windows builds whose
        /// SChannel has no TLS 1.3 (Windows 7/8.1, Server 2016/2019, early Windows 10), and the failure then
        /// surfaces as a handshake error rather than an exception from the setter, so no fallback could
        /// catch it and every AI/Upload request would fail on those hosts.</summary>
        internal static SecurityProtocolType ComputePreferredProtocols()
        {
            return SecurityProtocolType.Tls12;
        }

        /// <summary>True when the flag set includes modern TLS and excludes SSL3/Tls/Tls11.</summary>
        internal static bool ProtocolSelectionIsAcceptable(SecurityProtocolType sp)
        {
            if ((sp & SecurityProtocolType.Tls12) == 0 && (sp & (SecurityProtocolType)12288) == 0)
                return false;
            if ((sp & SecurityProtocolType.Ssl3) != 0) return false;
            if ((sp & SecurityProtocolType.Tls) != 0) return false;
            if ((sp & (SecurityProtocolType)768) != 0) return false;
            return true;
        }

        private static bool TryApplyProtocolFlags()
        {
            try
            {
                ServicePointManager.SecurityProtocol = ComputePreferredProtocols();
            }
            catch
            {
                return false;
            }
            return ProtocolSelectionIsAcceptable(ServicePointManager.SecurityProtocol);
        }

        /// <summary>Test hook: returns enabled protocol flag names (uppercase) after configuration.</summary>
        internal static IList<string> GetEnabledProtocolNamesForTest()
        {
            EnsureModernTlsForOutboundRequests();
            var names = new List<string>();
            SecurityProtocolType sp = ServicePointManager.SecurityProtocol;
            if ((sp & SecurityProtocolType.Ssl3) != 0) names.Add("Ssl3");
            if ((sp & SecurityProtocolType.Tls) != 0) names.Add("Tls");
            if ((sp & (SecurityProtocolType)768) != 0) names.Add("Tls11");
            if ((sp & SecurityProtocolType.Tls12) != 0) names.Add("Tls12");
            if ((sp & (SecurityProtocolType)12288) != 0) names.Add("Tls13");
            return names;
        }
    }
}
