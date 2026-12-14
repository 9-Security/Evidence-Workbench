using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils;

namespace IR_Collect.Analysis
{
    /// <summary>
    /// The time zone of the examined host. Collected files hold many local times without a zone. Reading them in
    /// the zone of the analysis machine shifted them whenever the two machines were in different zones.
    /// </summary>
    internal sealed class HostTimeZone
    {
        private const string OffsetOnlyPrefix = "offset-only UTC";
        private const int MaxHeadChars = 64 * 1024;
        private const int MaxZoneFileBytes = 64 * 1024;
        private static readonly Regex OffsetRegex = new Regex(@"\(UTC(?<offset>[+-]\d{2}:\d{2})?\)", RegexOptions.CultureInvariant);
        private static readonly Regex TimedatectlRegex = new Regex(@"Time zone:\s*(?<name>\S+)\s*\([^,)]*,\s*(?<offset>[+-]\d{4})\)", RegexOptions.CultureInvariant);

        // IANA names for zones that Windows knows under another name. The zone file of the host is preferred.
        private static readonly Dictionary<string, string> WindowsNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "Asia/Taipei", "Taipei Standard Time" }, { "Asia/Tokyo", "Tokyo Standard Time" }, { "Asia/Seoul", "Korea Standard Time" },
            { "Asia/Shanghai", "China Standard Time" }, { "Asia/Hong_Kong", "China Standard Time" }, { "Asia/Singapore", "Singapore Standard Time" },
            { "Asia/Kolkata", "India Standard Time" }, { "Asia/Dubai", "Arabian Standard Time" }, { "Asia/Bangkok", "SE Asia Standard Time" },
            { "Australia/Sydney", "AUS Eastern Standard Time" }, { "Europe/London", "GMT Standard Time" }, { "Europe/Paris", "Romance Standard Time" },
            { "Europe/Berlin", "W. Europe Standard Time" }, { "Europe/Vienna", "W. Europe Standard Time" }, { "Europe/Zurich", "W. Europe Standard Time" },
            { "Europe/Amsterdam", "W. Europe Standard Time" }, { "Europe/Rome", "W. Europe Standard Time" }, { "Europe/Madrid", "Romance Standard Time" },
            { "Europe/Warsaw", "Central European Standard Time" }, { "Europe/Kiev", "FLE Standard Time" }, { "Europe/Helsinki", "FLE Standard Time" },
            { "Europe/Istanbul", "Turkey Standard Time" }, { "America/New_York", "Eastern Standard Time" }, { "America/Chicago", "Central Standard Time" },
            { "America/Denver", "Mountain Standard Time" }, { "America/Phoenix", "US Mountain Standard Time" },
            { "America/Los_Angeles", "Pacific Standard Time" }, { "America/Sao_Paulo", "E. South America Standard Time" }
        };

        public TimeZoneInfo Zone { get; private set; }
        /// <summary>What is uncertain about the zone, for a load warning; empty when the evidence names it.</summary>
        public string Doubt { get; private set; }

        private HostTimeZone(TimeZoneInfo zone, string doubt)
        {
            Zone = zone;
            Doubt = doubt;
        }

        /// <summary>Gives every time without a zone the zone of the host, and converts it to UTC.</summary>
        public static void Apply(CaseData c, IEnumerable<Fact> facts)
        {
            HostTimeZone host = null;
            int converted = 0;
            foreach (Fact fact in facts ?? Enumerable.Empty<Fact>())
            {
                if (fact == null || fact.Time.Kind != DateTimeKind.Unspecified || fact.Time.Year < 1980) continue;
                if (host == null) host = Resolve(c);
                fact.Time = ToUtc(fact.Time, host.Zone);
                converted++;
            }
            if (host == null || host.Doubt.Length == 0 || c == null || c.LoadWarnings == null) return;
            string warning = host.Doubt + " It was used for " + converted + " time(s) without a zone.";
            lock (c.LoadWarnings)
            {
                c.LoadWarnings.RemoveAll(w => w != null && w.StartsWith("The time zone of the host", StringComparison.Ordinal));
                c.LoadWarnings.Add(warning);
            }
        }

        public static HostTimeZone Resolve(CaseData c)
        {
            bool isUnix = c != null && c.UacEvidence != null && c.UacEvidence.IsUac;
            TimeZoneInfo zone = null;
            try { zone = isUnix ? ReadUnixZone(c) : ReadWindowsZone(c); }
            catch (Exception ex) { Logger.Warning("HostTimeZone: " + ex.Message); }
            if (zone != null && zone.Id.StartsWith(OffsetOnlyPrefix, StringComparison.Ordinal))
                return new HostTimeZone(zone, "The time zone of the host is known only as an offset, " + zone.DisplayName +
                    ". Times during daylight saving time can be one hour off.");
            if (zone != null) return new HostTimeZone(zone, "");
            // Most servers run in UTC. A Windows case is usually read in the zone it comes from.
            return isUnix
                ? new HostTimeZone(TimeZoneInfo.Utc, "The time zone of the host is not in the evidence. UTC was assumed, so times can be shifted.")
                : new HostTimeZone(TimeZoneInfo.Local, "The time zone of the host is not in the evidence. The zone of this analysis machine (" +
                    TimeZoneInfo.Local.Id + ") was assumed, so times can be shifted.");
        }

        /// <summary>UTC of a time from this host; a time with a zone keeps its instant.</summary>
        public DateTime ToUtc(DateTime time)
        {
            return time.Kind == DateTimeKind.Unspecified ? ToUtc(time, Zone) : time.ToUniversalTime();
        }

        internal static DateTime ToUtc(DateTime local, TimeZoneInfo zone)
        {
            DateTime time = DateTime.SpecifyKind(local, DateTimeKind.Unspecified);
            // The evidence can hold any text as a time.
            if (time.Year < 2 || time.Year > 9998) return DateTime.SpecifyKind(time, DateTimeKind.Utc);
            // The hour that a clock change skips does not exist; take the time after the change.
            if (zone.IsInvalidTime(time)) time = time.AddHours(1);
            return DateTime.SpecifyKind(time - zone.GetUtcOffset(time), DateTimeKind.Utc);
        }

        private static TimeZoneInfo ReadWindowsZone(CaseData c)
        {
            if (c == null) return null;
            if (c.CollectionCoverage != null)
            {
                TimeZoneInfo recorded = Find(c.CollectionCoverage.TimeZoneId);
                if (recorded != null) return recorded;
            }
            // Cases of older collectors: systeminfo prints the display name of the zone in the language of the host.
            string path = CaseManager.ResolveArtifactPath(c, ArtifactNames.SystemInfoFullTxt);
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return null;
            foreach (string line in ReadHead(path).Split('\n'))
            {
                Match match = OffsetRegex.Match(line);
                if (!match.Success) continue;
                string name = line.Substring(match.Index).Trim();
                TimeZoneInfo exact = TimeZoneInfo.GetSystemTimeZones().FirstOrDefault(z => string.Equals(z.DisplayName, name, StringComparison.OrdinalIgnoreCase));
                return exact ?? FromOffset(match.Groups["offset"].Value);
            }
            return null;
        }

        private static TimeZoneInfo ReadUnixZone(CaseData c)
        {
            string root = c.EvidencePath ?? "";
            string etc = new[] { "[root]", "root" }.Select(r => Path.Combine(Path.Combine(root, r), "etc")).FirstOrDefault(Directory.Exists) ?? "";
            string namePath = Path.Combine(etc, "timezone");
            TimeZoneInfo named = etc.Length > 0 && File.Exists(namePath) ? Find(ReadHead(namePath).Trim()) : null;
            TimeZoneInfo fromFile = etc.Length > 0 ? ReadZoneFile(Path.Combine(etc, "localtime")) : null;
            // The zone file decides, but only with its rule for current times. A named zone that agrees with it
            // also knows older rules.
            if (fromFile != null) return named != null && HasSameRules(named, fromFile) ? named : fromFile;
            if (named != null) return named;

            string system = Path.Combine(Path.Combine(root, "live_response"), "system");
            if (!Directory.Exists(system)) return null;
            foreach (string path in Directory.GetFiles(system, "timedatectl*.txt").OrderBy(p => p, StringComparer.Ordinal).Take(4))
            {
                Match match = TimedatectlRegex.Match(ReadHead(path));
                if (match.Success) return Find(match.Groups["name"].Value) ?? FromOffset(match.Groups["offset"].Value);
            }
            return null;
        }

        private static TimeZoneInfo Find(string name)
        {
            if (string.IsNullOrWhiteSpace(name) || name.Length > 100) return null;
            name = name.Trim();
            if (name == "UTC" || name == "Etc/UTC" || name == "Etc/GMT" || name == "GMT" || name == "Universal" || name == "Zulu") return TimeZoneInfo.Utc;
            string windowsName;
            if (!WindowsNames.TryGetValue(name, out windowsName)) windowsName = name;
            return TimeZoneInfo.GetSystemTimeZones().FirstOrDefault(z => string.Equals(z.Id, windowsName, StringComparison.OrdinalIgnoreCase));
        }

        private static bool HasSameRules(TimeZoneInfo a, TimeZoneInfo b)
        {
            // Every day, because zones can have the same offsets but change them on other dates.
            DateTime start = new DateTime(DateTime.UtcNow.Year, 1, 1, 12, 0, 0);
            return Enumerable.Range(0, 365).Select(d => start.AddDays(d)).All(t => a.GetUtcOffset(t) == b.GetUtcOffset(t));
        }

        private static TimeZoneInfo FromOffset(string offset)
        {
            if (string.IsNullOrEmpty(offset)) return TimeZoneInfo.Utc;
            string digits = offset.Substring(1).Replace(":", "");
            int hours, minutes;
            if (digits.Length != 4 || !int.TryParse(digits.Substring(0, 2), NumberStyles.None, CultureInfo.InvariantCulture, out hours) ||
                !int.TryParse(digits.Substring(2), NumberStyles.None, CultureInfo.InvariantCulture, out minutes)) return null;
            return Fixed(new TimeSpan(hours, minutes, 0), offset[0] == '-');
        }

        private static TimeZoneInfo Fixed(TimeSpan size, bool isWest)
        {
            if (size > TimeSpan.FromHours(14)) return null;
            string name = OffsetOnlyPrefix + (isWest ? "-" : "+") + size.ToString(@"hh\:mm", CultureInfo.InvariantCulture);
            return TimeZoneInfo.CreateCustomTimeZone(name, isWest ? size.Negate() : size, name.Substring("offset-only ".Length), name);
        }

        // /etc/localtime ends with the rule for current times, such as "CET-1CEST,M3.5.0,M10.5.0/3".
        private static TimeZoneInfo ReadZoneFile(string path)
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length < 44 || info.Length > MaxZoneFileBytes) return null;
            byte[] data = File.ReadAllBytes(path);
            if (data[0] != 'T' || data[1] != 'Z' || data[2] != 'i' || data[3] != 'f' || data[data.Length - 1] != '\n') return null;
            int start = data.Length - 2;
            while (start >= 0 && data[start] != '\n') start--;
            return start < 0 ? null : PosixTimeZone.Parse(Encoding.ASCII.GetString(data, start + 1, data.Length - start - 2));
        }

        private static string ReadHead(string path)
        {
            using (var reader = new StreamReader(path, Encoding.UTF8, true))
            {
                var buffer = new char[MaxHeadChars];
                int read = reader.ReadBlock(buffer, 0, buffer.Length);
                return new string(buffer, 0, read);
            }
        }
    }

    /// <summary>Reads a POSIX TZ rule: a fixed offset, or daylight time with two "month.week.day" changes.</summary>
    internal static class PosixTimeZone
    {
        private const string Offset = @"(?<{0}>[+-]?\d{{1,2}}(:\d{{2}})?)";
        private const string Change = @"M(?<{0}m>\d{{1,2}})\.(?<{0}w>[1-5])\.(?<{0}d>[0-6])(/(?<{0}t>[+-]?\d{{1,3}}(:\d{{2}})?))?";
        private static readonly Regex Rule = new Regex("^(<[^>]+>|[A-Za-z]{3,})" + string.Format(Offset, "std") +
            "((<[^>]+>|[A-Za-z]{3,})" + string.Format(Offset, "dst") + "?," + string.Format(Change, "a") + "," + string.Format(Change, "b") + ")?$",
            RegexOptions.CultureInvariant);

        public static TimeZoneInfo Parse(string text)
        {
            Match match = text == null || text.Length > 100 ? Match.Empty : Rule.Match(text);
            if (!match.Success) return null;
            // POSIX counts west of Greenwich as positive.
            TimeSpan standard = ReadTime(match.Groups["std"].Value).Negate();
            if (standard.Duration() > TimeSpan.FromHours(14)) return null;
            if (!match.Groups["am"].Success)
                return standard == TimeSpan.Zero ? TimeZoneInfo.Utc : TimeZoneInfo.CreateCustomTimeZone(text, standard, text, text);

            TimeSpan daylight = match.Groups["dst"].Success ? ReadTime(match.Groups["dst"].Value).Negate() : standard.Add(TimeSpan.FromHours(1));
            TimeSpan delta = daylight - standard;
            TimeZoneInfo.TransitionTime? start = ReadChange(match, "a"), end = ReadChange(match, "b");
            if (!start.HasValue || !end.HasValue || delta.Duration() > TimeSpan.FromHours(2) || delta == TimeSpan.Zero) return null;
            var rule = TimeZoneInfo.AdjustmentRule.CreateAdjustmentRule(DateTime.MinValue.Date, DateTime.MaxValue.Date, delta, start.Value, end.Value);
            return TimeZoneInfo.CreateCustomTimeZone(text, standard, text, text, text, new[] { rule });
        }

        private static TimeZoneInfo.TransitionTime? ReadChange(Match match, string name)
        {
            int month = int.Parse(match.Groups[name + "m"].Value, CultureInfo.InvariantCulture);
            TimeSpan time = match.Groups[name + "t"].Success ? ReadTime(match.Groups[name + "t"].Value) : TimeSpan.FromHours(2);
            // Windows can only express a change within the named day.
            if (month < 1 || month > 12 || time < TimeSpan.Zero || time >= TimeSpan.FromHours(24)) return null;
            return TimeZoneInfo.TransitionTime.CreateFloatingDateRule(new DateTime(1, 1, 1).Add(time), month,
                int.Parse(match.Groups[name + "w"].Value, CultureInfo.InvariantCulture), (DayOfWeek)int.Parse(match.Groups[name + "d"].Value, CultureInfo.InvariantCulture));
        }

        private static TimeSpan ReadTime(string text)
        {
            bool isNegative = text.StartsWith("-", StringComparison.Ordinal);
            string[] parts = text.TrimStart('+', '-').Split(':');
            var time = new TimeSpan(int.Parse(parts[0], CultureInfo.InvariantCulture), parts.Length > 1 ? int.Parse(parts[1], CultureInfo.InvariantCulture) : 0, 0);
            return isNegative ? time.Negate() : time;
        }
    }
}
