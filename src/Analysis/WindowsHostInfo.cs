using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.Serialization;
using System.Text;

namespace IR_Collect.Analysis
{
    /// <summary>
    /// Host OS claims collected from offline tree hives (SOFTWARE / SYSTEM) or the live host's registry.
    /// Summary metadata only: not Fact Store facts and not rule input.
    /// </summary>
    [DataContract]
    public sealed class WindowsHostInfo
    {
        public const string SourceTreeRegistry = "tree_registry";
        public const string SourceLiveRegistry = "live_registry";
        public const string Windows11ProductNameNote =
            "Build 22000 or later is Windows 11; ProductName still says Windows 10 on Windows 11.";

        internal const int MaxTextChars = 256;
        internal const int MaxComputerNameChars = 63;
        internal const int MaxTokenFieldChars = 64;
        private const int MinBuildDigits = 1;
        private const int MaxBuildDigits = 6;
        internal const int MinUbr = 0;
        internal const int MaxUbr = 1000000;
        internal const int MinActiveTimeBiasMinutes = -1440;
        internal const int MaxActiveTimeBiasMinutes = 1440;
        private const int MinValidYear = 1980;
        private const int MaxValidYear = 2100;
        private const long MaxValidFileTime = 2650467743999999999L;
        private static readonly DateTime UnixEpochUtc = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        internal static readonly string[] LiveFieldOrder =
        {
            "computer_name",
            "product_name",
            "display_version",
            "edition_id",
            "installation_type",
            "current_build",
            "ubr",
            "install_time_utc",
            "architecture",
            "time_zone",
            "active_time_bias_minutes"
        };

        private static readonly string[] IsoUtcFormats =
        {
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'"
        };

        [DataMember(Name = "source", EmitDefaultValue = false)]
        public string Source { get; set; }

        [DataMember(Name = "computer_name", EmitDefaultValue = false)]
        public string ComputerName { get; set; }

        [DataMember(Name = "product_name", EmitDefaultValue = false)]
        public string ProductName { get; set; }

        [DataMember(Name = "display_version", EmitDefaultValue = false)]
        public string DisplayVersion { get; set; }

        [DataMember(Name = "edition_id", EmitDefaultValue = false)]
        public string EditionId { get; set; }

        [DataMember(Name = "installation_type", EmitDefaultValue = false)]
        public string InstallationType { get; set; }

        [DataMember(Name = "current_build", EmitDefaultValue = false)]
        public string CurrentBuild { get; set; }

        [DataMember(Name = "ubr", EmitDefaultValue = false)]
        public int? Ubr { get; set; }

        [DataMember(Name = "install_time_utc", EmitDefaultValue = false)]
        public string InstallTimeUtc { get; set; }

        [DataMember(Name = "architecture", EmitDefaultValue = false)]
        public string Architecture { get; set; }

        [DataMember(Name = "time_zone", EmitDefaultValue = false)]
        public string TimeZone { get; set; }

        [DataMember(Name = "active_time_bias_minutes", EmitDefaultValue = false)]
        public int? ActiveTimeBiasMinutes { get; set; }

        [DataMember(Name = "last_shutdown_utc", EmitDefaultValue = false)]
        public string LastShutdownUtc { get; set; }

        [DataMember(Name = "notes", EmitDefaultValue = false)]
        public List<string> Notes { get; set; }

        internal bool HasAnyField
        {
            get
            {
                return !string.IsNullOrEmpty(ComputerName) ||
                    !string.IsNullOrEmpty(ProductName) ||
                    !string.IsNullOrEmpty(DisplayVersion) ||
                    !string.IsNullOrEmpty(EditionId) ||
                    !string.IsNullOrEmpty(InstallationType) ||
                    !string.IsNullOrEmpty(CurrentBuild) ||
                    Ubr.HasValue ||
                    !string.IsNullOrEmpty(InstallTimeUtc) ||
                    !string.IsNullOrEmpty(Architecture) ||
                    !string.IsNullOrEmpty(TimeZone) ||
                    ActiveTimeBiasMinutes.HasValue ||
                    !string.IsNullOrEmpty(LastShutdownUtc);
            }
        }

        /// <summary>
        /// Removes control/format/line-separator characters and lone surrogates, trims whitespace,
        /// and cuts values longer than 256 characters with "...". Returns null when empty.
        /// </summary>
        public static string SanitizeText(string raw)
        {
            return SanitizeText(raw, MaxTextChars);
        }

        /// <summary>
        /// Removes control/format/line-separator characters and lone surrogates, trims whitespace,
        /// and cuts values longer than <paramref name="maxChars"/> with "...". Returns null when empty.
        /// </summary>
        public static string SanitizeText(string raw, int maxChars)
        {
            if (string.IsNullOrEmpty(raw) || maxChars <= 0)
                return null;

            var sb = new StringBuilder(raw.Length);
            for (int i = 0; i < raw.Length; i++)
            {
                char ch = raw[i];
                if (char.IsHighSurrogate(ch))
                {
                    if (i + 1 < raw.Length && char.IsLowSurrogate(raw[i + 1]))
                    {
                        UnicodeCategory pairCat = CharUnicodeInfo.GetUnicodeCategory(raw, i);
                        if (!IsRemovedCategory(pairCat))
                        {
                            sb.Append(ch);
                            sb.Append(raw[i + 1]);
                        }
                        i++;
                    }
                    continue;
                }
                if (char.IsLowSurrogate(ch))
                    continue;
                if (char.IsControl(ch) || IsRemovedCategory(char.GetUnicodeCategory(ch)))
                    continue;
                sb.Append(ch);
            }

            string trimmed = sb.ToString().Trim();
            if (trimmed.Length == 0)
                return null;
            if (trimmed.Length <= maxChars)
                return trimmed;

            if (maxChars <= 3)
            {
                int directCut = maxChars;
                if (directCut > 0 && char.IsHighSurrogate(trimmed[directCut - 1]))
                    directCut--;
                return directCut > 0 ? trimmed.Substring(0, directCut) : null;
            }

            int cut = maxChars - 3;
            if (cut > 0 && char.IsHighSurrogate(trimmed[cut - 1]))
                cut--;
            return trimmed.Substring(0, cut) + "...";
        }

        /// <summary>
        /// Cuts a registry string at its first NUL (matching the offline REGF reader) before sanitizing.
        /// </summary>
        public static string SanitizeRegistryString(string raw)
        {
            return SanitizeRegistryString(raw, MaxTextChars);
        }

        public static string SanitizeRegistryString(string raw, int maxChars)
        {
            if (string.IsNullOrEmpty(raw))
                return null;
            int nul = raw.IndexOf('\0');
            string beforeNul = nul >= 0 ? raw.Substring(0, nul) : raw;
            return SanitizeText(beforeNul, maxChars);
        }

        internal static bool TryNormalizeFreeText(string raw, out string normalized)
        {
            normalized = SanitizeText(raw, MaxTextChars);
            return !string.IsNullOrEmpty(normalized);
        }

        internal static bool TryNormalizeComputerName(string raw, out string normalized)
        {
            normalized = SanitizeText(raw, MaxComputerNameChars);
            return !string.IsNullOrEmpty(normalized);
        }

        internal static bool TryNormalizeCurrentBuild(string raw, string fieldLabel, List<string> notes, out string normalized)
        {
            normalized = null;
            string clean = SanitizeText(raw, MaxTextChars);
            if (string.IsNullOrEmpty(clean))
                return false;

            if (clean.Length < MinBuildDigits || clean.Length > MaxBuildDigits)
            {
                AddNote(notes, fieldLabel + ": invalid build number (expected 1-6 digits).");
                return false;
            }
            for (int i = 0; i < clean.Length; i++)
            {
                char ch = clean[i];
                if (ch < '0' || ch > '9')
                {
                    AddNote(notes, fieldLabel + ": invalid build number (expected 1-6 digits).");
                    return false;
                }
            }
            normalized = clean;
            return true;
        }

        internal static bool TryNormalizeTokenField(string raw, string fieldLabel, List<string> notes, out string normalized)
        {
            normalized = null;
            string clean = SanitizeText(raw, MaxTextChars);
            if (string.IsNullOrEmpty(clean))
                return false;

            if (clean.Length > MaxTokenFieldChars)
            {
                AddNote(notes, fieldLabel + ": value exceeds " + MaxTokenFieldChars.ToString(CultureInfo.InvariantCulture) + " characters.");
                return false;
            }
            for (int i = 0; i < clean.Length; i++)
            {
                if (!IsAllowedTokenChar(clean[i]))
                {
                    AddNote(notes, fieldLabel + ": value contains disallowed characters.");
                    return false;
                }
            }
            normalized = clean;
            return true;
        }

        private static bool IsAllowedTokenChar(char ch)
        {
            return (ch >= 'A' && ch <= 'Z') ||
                (ch >= 'a' && ch <= 'z') ||
                (ch >= '0' && ch <= '9') ||
                ch == '_' || ch == ' ' || ch == '-';
        }

        internal static bool TryAssignUbr(WindowsHostInfo info, uint rawValue, string fieldLabel, List<string> notes)
        {
            if (info == null)
                return false;
            if (rawValue > (uint)MaxUbr)
            {
                AddNote(notes, fieldLabel + ": value outside 0..1000000.");
                return false;
            }
            info.Ubr = (int)rawValue;
            return true;
        }

        internal static bool TryAssignUbrText(WindowsHostInfo info, string rawValue, string fieldLabel, List<string> notes)
        {
            string clean = SanitizeText(rawValue, MaxTextChars);
            if (string.IsNullOrEmpty(clean))
                return false;
            uint parsed;
            if (!uint.TryParse(clean, NumberStyles.None, CultureInfo.InvariantCulture, out parsed))
            {
                AddNote(notes, fieldLabel + ": invalid integer value.");
                return false;
            }
            return TryAssignUbr(info, parsed, fieldLabel, notes);
        }

        internal static bool TryAssignActiveTimeBias(WindowsHostInfo info, int rawValue, string fieldLabel, List<string> notes)
        {
            if (info == null)
                return false;
            if (rawValue < MinActiveTimeBiasMinutes || rawValue > MaxActiveTimeBiasMinutes)
            {
                AddNote(notes, fieldLabel + ": value outside -1440..1440.");
                return false;
            }
            info.ActiveTimeBiasMinutes = rawValue;
            return true;
        }

        internal static bool TryAssignActiveTimeBiasText(WindowsHostInfo info, string rawValue, string fieldLabel, List<string> notes)
        {
            string clean = SanitizeText(rawValue, MaxTextChars);
            if (string.IsNullOrEmpty(clean))
                return false;
            int parsed;
            if (!int.TryParse(clean, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out parsed))
            {
                AddNote(notes, fieldLabel + ": invalid integer value.");
                return false;
            }
            return TryAssignActiveTimeBias(info, parsed, fieldLabel, notes);
        }

        private static bool IsRemovedCategory(UnicodeCategory category)
        {
            return category == UnicodeCategory.Control ||
                category == UnicodeCategory.Format ||
                category == UnicodeCategory.LineSeparator ||
                category == UnicodeCategory.ParagraphSeparator;
        }

        internal static bool TryFormatFileTimeUtc(long fileTime, out string isoUtc)
        {
            isoUtc = null;
            if (fileTime <= 0L || fileTime > MaxValidFileTime)
                return false;
            try
            {
                DateTime utc = DateTime.FromFileTimeUtc(fileTime);
                if (!IsInValidYearRange(utc))
                    return false;
                isoUtc = FormatUtcIso(utc);
                return true;
            }
            catch (ArgumentOutOfRangeException)
            {
                return false;
            }
        }

        internal static bool TryFormatUnixSecondsUtc(uint unixSeconds, out string isoUtc)
        {
            isoUtc = null;
            DateTime utc = UnixEpochUtc.AddSeconds((double)unixSeconds);
            if (!IsInValidYearRange(utc))
                return false;
            isoUtc = FormatUtcIso(utc);
            return true;
        }

        internal static bool TryParseIsoUtcInRange(string value, out string normalizedIsoUtc)
        {
            normalizedIsoUtc = null;
            if (string.IsNullOrEmpty(value))
                return false;
            DateTime parsed;
            if (!DateTime.TryParseExact(
                    value,
                    IsoUtcFormats,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal,
                    out parsed))
                return false;
            DateTime utc = DateTime.SpecifyKind(parsed, DateTimeKind.Utc);
            if (!IsInValidYearRange(utc))
                return false;
            normalizedIsoUtc = FormatUtcIso(utc);
            return true;
        }

        internal static bool IsInValidYearRange(DateTime utc)
        {
            return utc.Year >= MinValidYear && utc.Year <= MaxValidYear;
        }

        internal static string FormatUtcIso(DateTime utc)
        {
            DateTime normalized = utc.Kind == DateTimeKind.Utc ? utc : utc.ToUniversalTime();
            return normalized.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        }

        internal static void AddNote(List<string> notes, string note)
        {
            if (notes == null || string.IsNullOrWhiteSpace(note))
                return;
            string clean = SanitizeText(note);
            if (string.IsNullOrEmpty(clean))
                return;
            for (int i = 0; i < notes.Count; i++)
            {
                if (string.Equals(notes[i], clean, StringComparison.Ordinal))
                    return;
            }
            notes.Add(clean);
        }

        internal static void ApplyDerivedNotes(WindowsHostInfo info, List<string> notes)
        {
            if (info == null || notes == null)
                return;
            if (string.IsNullOrEmpty(info.CurrentBuild) || string.IsNullOrEmpty(info.ProductName))
                return;
            if (IsWindows11BuildNamedWindows10(info.ProductName, info.CurrentBuild))
                AddNote(notes, Windows11ProductNameNote);
        }

        // Windows 11 keeps "Windows 10" in ProductName; build 22000 or later tells them apart.
        internal static bool IsWindows11BuildNamedWindows10(string productName, string currentBuild)
        {
            int buildNumber;
            return !string.IsNullOrEmpty(productName) && !string.IsNullOrEmpty(currentBuild) &&
                int.TryParse(currentBuild, NumberStyles.None, CultureInfo.InvariantCulture, out buildNumber) &&
                buildNumber >= 22000 &&
                productName.StartsWith("Windows 10", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Formats the collector's human-readable OS summary line from sanitized registry fields,
        /// falling back to <paramref name="fallbackOs"/> only when none of the OS version fields exist.
        /// </summary>
        public static string FormatOsSummaryLine(IDictionary<string, string> fields, string fallbackOs)
        {
            string product = GetFieldSanitized(fields, "product_name");
            string displayVer = GetFieldSanitized(fields, "display_version");
            string build = GetFieldSanitized(fields, "current_build");
            string ubr = GetFieldSanitized(fields, "ubr");

            var parts = new List<string>(3);
            if (!string.IsNullOrEmpty(product))
                parts.Add(product);
            if (!string.IsNullOrEmpty(displayVer))
                parts.Add(displayVer);
            if (!string.IsNullOrEmpty(build))
            {
                string buildText = !string.IsNullOrEmpty(ubr) ? (build + "." + ubr) : build;
                // The OS line is for people: say Windows 11 here, while product_name keeps the raw value.
                if (IsWindows11BuildNamedWindows10(product, build))
                    buildText += ", Windows 11";
                parts.Add("(build " + buildText + ")");
            }

            if (parts.Count > 0)
                return string.Join(" ", parts.ToArray());
            return SanitizeText(fallbackOs) ?? "";
        }

        /// <summary>
        /// Formats sanitized one-line <c>key: value</c> lines for the allowed live Windows host fields.
        /// </summary>
        public static List<string> FormatFieldLines(IDictionary<string, string> fields)
        {
            var lines = new List<string>();
            if (fields == null || fields.Count == 0)
                return lines;

            for (int i = 0; i < LiveFieldOrder.Length; i++)
            {
                string key = LiveFieldOrder[i];
                int maxChars = string.Equals(key, "computer_name", StringComparison.Ordinal)
                    ? MaxComputerNameChars
                    : MaxTextChars;
                string sanitized = GetFieldSanitized(fields, key, maxChars);
                if (!string.IsNullOrEmpty(sanitized))
                    lines.Add(key + ": " + sanitized);
            }
            return lines;
        }

        /// <summary>
        /// Builds the full <c>system_info.txt</c> text for live collection.
        /// </summary>
        public static string FormatSystemInfoContent(
            string hostname,
            string fallbackOs,
            IDictionary<string, string> fields)
        {
            var lines = new List<string>();
            lines.Add("Hostname: " + (SanitizeText(hostname, MaxComputerNameChars) ?? ""));
            lines.Add("OS: " + FormatOsSummaryLine(fields, fallbackOs));
            lines.AddRange(FormatFieldLines(fields));
            return string.Join("\r\n", lines.ToArray());
        }

        /// <summary>
        /// Parses live registry <c>key: value</c> lines from <c>system_info.txt</c>.
        /// Returns null unless at least one recognized field parsed cleanly (e.g. legacy two-line or malformed files).
        /// Unknown keys are ignored; duplicate keys keep their first occurrence.
        /// </summary>
        public static WindowsHostInfo TryParseSystemInfoLines(IEnumerable<string> lines)
        {
            if (lines == null)
                return null;

            var info = new WindowsHostInfo();
            var notes = new List<string>();
            var seen = new HashSet<string>(StringComparer.Ordinal);

            foreach (string rawLine in lines)
            {
                if (string.IsNullOrEmpty(rawLine))
                    continue;
                string line = rawLine[0] == '\uFEFF' ? rawLine.Substring(1) : rawLine;
                int colon = line.IndexOf(':');
                if (colon <= 0)
                    continue;

                string key = line.Substring(0, colon).Trim();
                if (!IsRecognizedLiveKey(key))
                    continue;
                if (!seen.Add(key))
                    continue;

                ApplyLiveKeyValue(info, key, line.Substring(colon + 1), notes);
            }

            if (seen.Count == 0 || !info.HasAnyField)
                return null;

            ApplyDerivedNotes(info, notes);
            info.Source = SourceLiveRegistry;
            info.Notes = notes.Count > 0 ? notes : null;
            return info;
        }

        private static bool IsRecognizedLiveKey(string key)
        {
            if (string.IsNullOrEmpty(key))
                return false;
            for (int i = 0; i < LiveFieldOrder.Length; i++)
            {
                if (string.Equals(key, LiveFieldOrder[i], StringComparison.Ordinal))
                    return true;
            }
            return false;
        }

        private static void ApplyLiveKeyValue(WindowsHostInfo info, string key, string rawValue, List<string> notes)
        {
            string normalized;
            switch (key)
            {
                case "computer_name":
                    if (TryNormalizeComputerName(rawValue, out normalized))
                        info.ComputerName = normalized;
                    break;
                case "product_name":
                    if (TryNormalizeFreeText(rawValue, out normalized))
                        info.ProductName = normalized;
                    break;
                case "display_version":
                    if (TryNormalizeFreeText(rawValue, out normalized))
                        info.DisplayVersion = normalized;
                    break;
                case "edition_id":
                    if (TryNormalizeTokenField(rawValue, key, notes, out normalized))
                        info.EditionId = normalized;
                    break;
                case "installation_type":
                    if (TryNormalizeTokenField(rawValue, key, notes, out normalized))
                        info.InstallationType = normalized;
                    break;
                case "current_build":
                    if (TryNormalizeCurrentBuild(rawValue, key, notes, out normalized))
                        info.CurrentBuild = normalized;
                    break;
                case "ubr":
                    TryAssignUbrText(info, rawValue, key, notes);
                    break;
                case "install_time_utc":
                    string cleanIso = SanitizeText(rawValue, MaxTextChars);
                    if (!string.IsNullOrEmpty(cleanIso))
                    {
                        string normalizedUtc;
                        if (TryParseIsoUtcInRange(cleanIso, out normalizedUtc))
                            info.InstallTimeUtc = normalizedUtc;
                        else
                            AddNote(notes, "install_time_utc: invalid or out-of-range timestamp.");
                    }
                    break;
                case "architecture":
                    if (TryNormalizeTokenField(rawValue, key, notes, out normalized))
                        info.Architecture = normalized;
                    break;
                case "time_zone":
                    if (TryNormalizeFreeText(rawValue, out normalized))
                        info.TimeZone = normalized;
                    break;
                case "active_time_bias_minutes":
                    TryAssignActiveTimeBiasText(info, rawValue, key, notes);
                    break;
            }
        }

        private static string GetFieldSanitized(IDictionary<string, string> fields, string key)
        {
            return GetFieldSanitized(fields, key, MaxTextChars);
        }

        private static string GetFieldSanitized(IDictionary<string, string> fields, string key, int maxChars)
        {
            if (fields == null || string.IsNullOrEmpty(key))
                return null;
            string raw;
            if (!fields.TryGetValue(key, out raw))
                return null;
            return SanitizeText(raw, maxChars);
        }
    }
}
