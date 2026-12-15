using System;
using System.Collections.Generic;

namespace IR_Collect.Utils
{
    /// <summary>
    /// An event id means something only together with its source: 1102 is "audit log cleared" in Security,
    /// but also a routine event of the Remote Desktop client.
    /// </summary>
    internal static class EventLogSource
    {
        private static readonly Dictionary<string, string[]> Providers = BuildProviders();

        // Rare events that keep a place when a log has more events than the limit.
        internal static readonly HashSet<string> KeyEventIds = new HashSet<string>(StringComparer.Ordinal)
        {
            "104", "1102", "1116", "1117", "1149", "4697", "4698", "4702", "4719", "4720", "4722", "4724",
            "4726", "4728", "4732", "4756", "5001", "7045"
        };

        private static Dictionary<string, string[]> BuildProviders()
        {
            var map = new Dictionary<string, string[]>(StringComparer.Ordinal);
            Add(map, new[] { "Microsoft-Windows-Security-Auditing", "Security" },
                "4624", "4625", "4634", "4647", "4648", "4672", "4688", "4697", "4698", "4702", "4719", "4720", "4722",
                "4724", "4726", "4728", "4729", "4732", "4733", "4756", "4768", "4769", "4776", "4778", "4779",
                "5140", "5142", "5143", "5144", "5145");
            Add(map, new[] { "Microsoft-Windows-Eventlog", "Eventlog" }, "104", "1102");
            Add(map, new[] { "Service Control Manager", "Microsoft-Windows-Service Control Manager" }, "7045");
            Add(map, new[] { "Microsoft-Windows-PowerShell", "PowerShellCore" }, "4103", "4104");
            Add(map, new[] { "Microsoft-Windows-Windows Defender", "Microsoft Antimalware" },
                "1116", "1117", "1118", "5001", "5007");
            Add(map, new[] { "Microsoft-Windows-TerminalServices-RemoteConnectionManager" }, "1149");
            Add(map, new[] { "Microsoft-Windows-TerminalServices-LocalSessionManager" }, "21", "24", "25");
            return map;
        }

        private static void Add(Dictionary<string, string[]> map, string[] providers, params string[] ids)
        {
            foreach (string id in ids) map[id] = providers;
        }

        /// <summary>
        /// False when the id has a known meaning but the event comes from another source. A row without a
        /// provider (older or hand-made CSV) and a row of the Security log are accepted for Security ids.
        /// </summary>
        public static bool IsExpected(string eventId, string provider, string logLabel)
        {
            string id = (eventId ?? "").Trim();
            string[] expected;
            if (!Providers.TryGetValue(id, out expected)) return true;
            string name = (provider ?? "").Trim();
            if (name.Length == 0) return true;
            foreach (string candidate in expected)
                if (string.Equals(name, candidate, StringComparison.OrdinalIgnoreCase)) return true;
            bool isSecurityId = id == "1102" || string.Equals(expected[0], "Microsoft-Windows-Security-Auditing", StringComparison.Ordinal);
            return isSecurityId && string.Equals((logLabel ?? "").Trim(), "Security", StringComparison.OrdinalIgnoreCase);
        }

        public static bool IsLogCleared(string eventId, string provider, string logLabel)
        {
            string id = (eventId ?? "").Trim();
            if (id != "1102" && id != "104") return false;
            if (string.IsNullOrWhiteSpace(provider))
                return id == "1102" && string.Equals((logLabel ?? "").Trim(), "Security", StringComparison.OrdinalIgnoreCase);
            return IsExpected(id, provider, logLabel);
        }

        public static bool IsKeyEvent(int eventId, string provider, string logLabel)
        {
            string id = eventId.ToString(System.Globalization.CultureInfo.InvariantCulture);
            return KeyEventIds.Contains(id) && !string.IsNullOrWhiteSpace(provider) && IsExpected(id, provider, logLabel);
        }
    }
}
