using System;
using System.Globalization;
using IR_Collect.Utils;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Analysis.Correlation
{
    /// <summary>
    /// The time zone rules of an examined Windows host, read from its offline SYSTEM hive
    /// (<c>&lt;CurrentControlSet&gt;\Control\TimeZoneInformation</c>), to turn local wall-clock times of that host
    /// into UTC without the time zone database of the analysis machine. Only the current rule is applied:
    /// Dynamic DST per-year tables and historical rule changes are ignored.
    /// </summary>
    internal sealed class TreeTimeZoneRules
    {
        private const string TimeZoneKeySuffix = @"\Control\TimeZoneInformation";
        internal const int MinBiasMinutes = -14 * 60;
        internal const int MaxBiasMinutes = 12 * 60;

        internal const string ActiveControlSetUnknown = "the active control set could not be determined";

        internal const string TransitionNote =
            "The local time falls in the hour skipped or repeated at a daylight saving change; standard time was used.";

        /// <summary>One TIME_FIELDS transition rule (Year 0: day-of-week occurrence in the month, 5 meaning last).</summary>
        internal sealed class Transition
        {
            internal int Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds;

            /// <summary>The local wall-clock time of the change in <paramref name="year"/>; null when the rule does not cover it.</summary>
            internal DateTime? At(int year)
            {
                if (year < 1 || year > 9999)
                    return null;
                DateTime date;
                if (Year != 0)
                {
                    if (Year != year)
                        return null;
                    date = new DateTime(Year, Month, Day);
                }
                else
                {
                    var first = new DateTime(year, Month, 1);
                    int shift = (DayOfWeek - (int)first.DayOfWeek + 7) % 7;
                    date = first.AddDays(shift + 7 * (Day - 1));
                    while (date.Month != Month)
                        date = date.AddDays(-7);
                }
                return date.AddHours(Hour).AddMinutes(Minute).AddSeconds(Second).AddMilliseconds(Milliseconds);
            }
        }

        internal int Bias { get; private set; }
        internal int StandardBias { get; private set; }
        internal int DaylightBias { get; private set; }
        internal bool HasDaylight { get; private set; }
        /// <summary>The zone has a daylight saving rule, but DynamicDaylightTimeDisabled turned it off.</summary>
        internal bool DaylightDisabled { get; private set; }
        internal Transition StandardStart { get; private set; }
        internal Transition DaylightStart { get; private set; }

        private TreeTimeZoneRules() { }

        /// <summary>Null with a reason when the rules cannot be used. The reason never names analysis-host state.</summary>
        internal static TreeTimeZoneRules Create(int bias, int? standardBias, int? daylightBias, byte[] standardStart,
            byte[] daylightStart, bool dynamicDaylightDisabled, out string problem)
        {
            problem = null;
            if (!InOffsetRange(bias, 0))
            {
                problem = "Bias out of range";
                return null;
            }
            Transition stdStart, dstStart;
            bool stdNone, dstNone;
            if (!TryParseTimeFields(standardStart, out stdStart, out stdNone) || !TryParseTimeFields(daylightStart, out dstStart, out dstNone))
            {
                problem = "StandardStart or DaylightStart missing or invalid";
                return null;
            }
            if (stdNone != dstNone)
            {
                problem = "only one of StandardStart and DaylightStart is set";
                return null;
            }
            // Without transition dates Windows uses Bias alone and ignores StandardBias.
            if (stdNone)
                return new TreeTimeZoneRules { Bias = bias, StandardBias = 0, DaylightBias = 0 };
            int std = standardBias.HasValue ? standardBias.Value : 0;
            if (!InOffsetRange(bias, std))
            {
                problem = "Bias plus StandardBias out of range";
                return null;
            }
            var rules = new TreeTimeZoneRules { Bias = bias, StandardBias = std, DaylightBias = std };
            if (dynamicDaylightDisabled)
            {
                rules.DaylightDisabled = true;
                return rules;
            }
            if (!daylightBias.HasValue)
            {
                problem = "DaylightBias missing";
                return null;
            }
            if (!InOffsetRange(bias, daylightBias.Value))
            {
                problem = "Bias plus DaylightBias out of range";
                return null;
            }
            if ((stdStart.Year != 0 || dstStart.Year != 0) && stdStart.Year != dstStart.Year)
            {
                problem = "StandardStart and DaylightStart name different years";
                return null;
            }
            rules.DaylightBias = daylightBias.Value;
            rules.HasDaylight = daylightBias.Value != std;
            rules.StandardStart = stdStart;
            rules.DaylightStart = dstStart;
            return rules;
        }

        // Bias is UTC minus local, so UTC+14:00 is -840 and UTC-12:00 is 720. Long arithmetic: no int overflow.
        private static bool InOffsetRange(int bias, int extra)
        {
            long total = (long)bias + extra;
            return total >= MinBiasMinutes && total <= MaxBiasMinutes;
        }

        /// <summary>
        /// Converts a local wall-clock time of the host to UTC. <paramref name="offsetMinutes"/> is local minus UTC.
        /// A time in the hour skipped or repeated at a change uses standard time and sets <paramref name="note"/>.
        /// </summary>
        internal bool TryToUtc(DateTime local, out DateTime utc, out int offsetMinutes, out string note, out string problem)
        {
            utc = DateTime.MinValue;
            offsetMinutes = 0;
            note = null;
            problem = null;
            DateTime wall = DateTime.SpecifyKind(local, DateTimeKind.Unspecified);
            int standardOffset = -(Bias + StandardBias);
            bool daylight = false;
            if (HasDaylight)
            {
                DateTime? ds = DaylightStart.At(wall.Year);
                DateTime? se = StandardStart.At(wall.Year);
                if (!ds.HasValue || !se.HasValue)
                {
                    problem = "the daylight saving rule names only the year " +
                        DaylightStart.Year.ToString(CultureInfo.InvariantCulture);
                    return false;
                }
                if (ds.Value == se.Value)
                {
                    problem = "DaylightStart and StandardStart fall at the same time";
                    return false;
                }
                // The wall clock moves by delta minutes at DaylightStart and back by delta at StandardStart.
                int delta = StandardBias - DaylightBias;
                if (InChangeWindow(wall, ds.Value, delta) || InChangeWindow(wall, se.Value, -delta))
                    note = TransitionNote;
                else
                    daylight = ds.Value < se.Value
                        ? wall >= ds.Value && wall < se.Value
                        : wall >= ds.Value || wall < se.Value;
            }
            offsetMinutes = daylight ? -(Bias + DaylightBias) : standardOffset;
            try
            {
                utc = DateTime.SpecifyKind(wall.AddMinutes(-offsetMinutes), DateTimeKind.Utc);
            }
            catch (ArgumentOutOfRangeException)
            {
                problem = "the converted time is out of range";
                return false;
            }
            return true;
        }

        // The wall-clock hour that a change skips (shift > 0) or repeats (shift < 0) next to the change at `change`.
        private static bool InChangeWindow(DateTime wall, DateTime change, int shift)
        {
            if (shift == 0) return false;
            DateTime other = change.AddMinutes(shift);
            DateTime from = shift > 0 ? change : other;
            DateTime to = shift > 0 ? other : change;
            return wall >= from && wall < to;
        }

        /// <summary>
        /// Parses a 16-byte <c>StandardStart</c> / <c>DaylightStart</c> value. Under <c>Control\TimeZoneInformation</c>
        /// these are TIME_FIELDS (Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday), not the SYSTEMTIME
        /// layout of the <c>TZI</c> value under <c>Time Zones\&lt;name&gt;</c>.
        /// </summary>
        internal static bool TryParseTimeFields(byte[] data, out Transition transition, out bool none)
        {
            transition = null;
            none = false;
            if (data == null || data.Length != 16)
                return false;
            var t = new Transition
            {
                Year = RegfBinary.ReadUInt16LE(data, 0),
                Month = RegfBinary.ReadUInt16LE(data, 2),
                Day = RegfBinary.ReadUInt16LE(data, 4),
                Hour = RegfBinary.ReadUInt16LE(data, 6),
                Minute = RegfBinary.ReadUInt16LE(data, 8),
                Second = RegfBinary.ReadUInt16LE(data, 10),
                Milliseconds = RegfBinary.ReadUInt16LE(data, 12),
                DayOfWeek = RegfBinary.ReadUInt16LE(data, 14)
            };
            if (t.Month == 0)
            {
                none = true;
                return true;
            }
            if (t.Month > 12 || t.Hour > 23 || t.Minute > 59 || t.Second > 59 || t.Milliseconds > 999)
                return false;
            if (t.Year == 0)
            {
                if (t.DayOfWeek > 6 || t.Day < 1 || t.Day > 5)
                    return false;
            }
            else if (t.Year < 1601 || t.Year > 9998 || t.Day < 1 || t.Day > DateTime.DaysInMonth(t.Year, t.Month))
                return false;
            transition = t;
            return true;
        }

        /// <summary>
        /// Reads the rules from an offline SYSTEM hive; null with a reason when they are missing or invalid.
        /// <paramref name="readFailed"/> is true when the hive could not be read at all (I/O or access error,
        /// for example a sharing violation), as opposed to evidence that is missing, corrupt or invalid: the caller
        /// must then not treat the result as complete.
        /// </summary>
        internal static TreeTimeZoneRules Read(string systemHivePath, out string problem, out bool readFailed)
        {
            problem = null;
            readFailed = false;
            if (string.IsNullOrEmpty(systemHivePath))
            {
                problem = "no SYSTEM hive was collected";
                return null;
            }
            try
            {
                RegfHive hive;
                RegfOpenStatus status;
                string error;
                if (!TreeRegistryFacts.TryOpenHive(systemHivePath, out hive, out status, out error))
                {
                    readFailed = IsReadFailure(status);
                    problem = readFailed ? "the SYSTEM hive could not be read" : "the SYSTEM hive could not be opened";
                    return null;
                }
                using (hive)
                {
                    bool usedFallback;
                    string ccs = TreeRegistryFacts.ResolveCurrentControlSet(hive, out usedFallback, true);
                    // Without a valid Select\Current another control set's time zone could be applied: keep local times.
                    if (usedFallback && !hive.IsStopped)
                    {
                        problem = ActiveControlSetUnknown;
                        return null;
                    }
                    RegfKey key;
                    if (hive.IsStopped || !hive.TryOpenKey(ccs + TimeZoneKeySuffix, out key) || key == null)
                    {
                        problem = "TimeZoneInformation is missing from the SYSTEM hive";
                        return null;
                    }
                    int? bias = ReadInt32(key, "Bias");
                    if (!bias.HasValue)
                    {
                        problem = "Bias is missing or invalid";
                        return null;
                    }
                    int? disabled = ReadInt32(key, "DynamicDaylightTimeDisabled");
                    return Create(bias.Value, ReadInt32(key, "StandardBias"), ReadInt32(key, "DaylightBias"),
                        ReadBinary(key, "StandardStart"), ReadBinary(key, "DaylightStart"),
                        disabled.HasValue && disabled.Value != 0, out problem);
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("TreeTimeZoneRules SYSTEM read: " + (ex.Message ?? ex.GetType().Name));
                problem = "the SYSTEM hive could not be read";
                readFailed = true;
                return null;
            }
        }

        // Open failures caused by I/O, access or unexpected errors may go away on a later run; a hive that is too
        // large, corrupt or over the work limit is a property of the evidence.
        internal static bool IsReadFailure(RegfOpenStatus status)
        {
            return status == RegfOpenStatus.Unreadable || status == RegfOpenStatus.ReadError || status == RegfOpenStatus.UnexpectedError;
        }

        private static int? ReadInt32(RegfKey key, string name)
        {
            RegfValue val;
            byte[] data;
            if (!key.TryFindValue(name, out val) || val.Type != RegfValueType.Dword || val.DataLength != 4 ||
                !val.TryReadBytes(out data) || data == null || data.Length != 4)
                return null;
            return RegfBinary.ReadInt32LE(data, 0);
        }

        private static byte[] ReadBinary(RegfKey key, string name)
        {
            RegfValue val;
            byte[] data;
            if (!key.TryFindValue(name, out val) || val.Type != RegfValueType.Binary || val.DataLength != 16 ||
                !val.TryReadBytes(out data) || data == null || data.Length != 16)
                return null;
            return data;
        }
    }
}
