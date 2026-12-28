using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Analysis.Correlation
{
    /// <summary>
    /// Emits <c>SetupApi</c> <c>DeviceInstallStarted</c> facts for USB storage devices from a tree's
    /// <c>Windows\INF\setupapi.dev.log</c> and rotated copies (Vista and later). Section start times are local
    /// times of the host; they are converted to UTC with the time zone rules of the tree's own SYSTEM hive.
    /// </summary>
    internal static class TreeSetupApiFacts
    {
        internal const string SourceName = "SetupApi";
        internal const string ActionName = "DeviceInstallStarted";
        internal const string WarningPrefix = "SetupAPI device log: ";
        internal const int MaxFacts = 4096;
        internal const int MaxLineBytes = 64 * 1024;
        internal const long MaxTextBytes = 4L * 1024 * 1024;
        private const int MaxValueChars = 1024;
        private const int MaxStatusChars = 256;
        // A kept section holds at most this much text, so 4,096 sections stay small even with hostile lines.
        internal const int MaxInstanceIdChars = 2 * MaxValueChars + 64;
        private const int MaxRawRefChars = 1024;
        private const int MaxExamples = 5;
        // Earliest timed section kept per device past the caps; matches the GH-USB-001 device limit.
        internal const int MaxEarliestDevices = 1024;
        internal const string EarliestKeptNote = " (the earliest section of each device was kept)";
        internal const string EarliestPartlyKeptNote = " (the earliest section was kept for up to 1,024 devices, not for every device)";

        internal const string ParserNoteBase =
            "USB storage device install section from setupapi.dev.log; Windows writes one when it installs the device (normally its first connection), not on every connection.";
        internal const string ConvertedNote =
            "Time is the local section start converted to UTC with the time zone rules of the host's SYSTEM hive; Dynamic DST tables and historical rule changes are not applied.";
        internal const string DaylightDisabledNote =
            "Automatic daylight saving adjustment was turned off on the host, so standard time was used.";
        internal const string NoStartNote = "The section has no readable Section start time.";
        internal const string IncompleteNote =
            "Some setupapi.dev.log files or install sections were skipped (limits or read errors), so the earliest install of a device may be missing.";
        internal const string IdentityTruncatedNote =
            "The device class or serial is longer than 1,024 characters and was shortened, so it is not compared with other device records.";

#if INCLUDE_TESTS
        internal static int? MaxFactsForTest;
        internal static long? MaxTextBytesForTest;
        internal static int? MaxEarliestDevicesForTest;
#endif

        internal sealed class Section
        {
            internal string OriginalPath = "";
            internal long HeaderLine, Order;
            internal string InstanceId = "";
            internal DateTime? LocalStart;
            internal string ExitStatus;
            // Set when the section is finished: LocalStart converts to UTC with the host's rules.
            internal bool Convertible;
            internal DateTime Utc;

            // The ID is USBSTOR\<class>\<instance>; the parts are not stored twice.
            internal string RawClass { get { return Part(1); } }
            internal string RawInstance { get { return Part(2); } }

            private string Part(int index)
            {
                string[] parts = InstanceId.Split('\\');
                return parts.Length == 3 ? parts[index] : "";
            }
        }

        /// <summary>
        /// Install sections kept across all files: the first ones up to the fact limit, plus the earliest timed
        /// section of each device (class and serial), so the limit never drops a device's first install.
        /// </summary>
        internal sealed class Collector
        {
            internal readonly List<Section> Kept = new List<Section>();
            internal readonly Dictionary<string, Section> Earliest = new Dictionary<string, Section>(StringComparer.OrdinalIgnoreCase);
            internal long Seen;
            internal bool Dropped;

            // The time zone rules are read once, at the first section with a start time, so the earliest section
            // of a device is chosen by UTC time and a section that converts always wins over one that does not.
            internal string SystemHivePath;
            internal bool RulesRead, RulesReadFailed;
            internal TreeTimeZoneRules Rules;
            internal string RulesProblem;
            // More distinct devices (with a timed section) were seen than the earliest sections can be kept for.
            internal bool DeviceLimitExceeded;

            internal void Convert(Section section)
            {
                if (!section.LocalStart.HasValue) return;
                if (!RulesRead)
                {
                    RulesRead = true;
                    Rules = TreeTimeZoneRules.Read(SystemHivePath, out RulesProblem, out RulesReadFailed);
                }
                DateTime utc = DateTime.MinValue;
                int offset;
                string note, problem;
                section.Convertible = Rules != null &&
                    Rules.TryToUtc(section.LocalStart.Value, out utc, out offset, out note, out problem) &&
                    FactTimeMetadata.HasUsableTime(utc);
                if (section.Convertible) section.Utc = utc;
            }
        }

        internal sealed class Stats
        {
            internal int TooLargeFiles, UnreadableFiles, UnexpectedErrors;
            internal long OverlongLines, OverlongIds, HeadersWithoutStart, SectionsOverLimit, TextBudgetSkipped, UnconvertedTimes;
            internal string TimeProblem;
            internal bool IntakeSkipped, DeviceLimitExceeded;

            /// <summary>A cap, skip or read error may have removed install sections.</summary>
            internal bool MayMissSections
            {
                get
                {
                    return IntakeSkipped || TooLargeFiles > 0 || UnreadableFiles > 0 || UnexpectedErrors > 0 || OverlongLines > 0 ||
                        OverlongIds > 0 || HeadersWithoutStart > 0 || SectionsOverLimit > 0 || TextBudgetSkipped > 0;
                }
            }
            internal readonly List<string> Examples = new List<string>();

            internal void AddExample(string originalPath)
            {
                string shown = TreeRegistryFacts.FormatWarningPath(originalPath);
                if (Examples.Count < MaxExamples && shown.Length > 0 && !Examples.Contains(shown)) Examples.Add(shown);
            }
        }

        internal static bool IsLoaderWarning(string warning)
        {
            return !string.IsNullOrEmpty(warning) && warning.StartsWith(WarningPrefix, StringComparison.OrdinalIgnoreCase);
        }

        internal static void Load(CaseData data, FactStore store)
        {
            if (data == null || data.WindowsTree == null || store == null)
                return;
            ClearPreviousWarnings(data);
            List<TreeTaskFile> files = data.WindowsTree.SetupApiLogFiles;
            if (files == null || files.Count == 0)
                return;

            var stats = new Stats { IntakeSkipped = data.WindowsTree.SetupApiLogsIncomplete };
            var collector = new Collector { SystemHivePath = data.WindowsTree.SystemHivePath };
            foreach (TreeTaskFile file in files)
            {
                if (file == null || string.IsNullOrEmpty(file.FilePath)) continue;
                ReadFileSafe(file, collector, stats, store);
            }

            // A SYSTEM hive that could not be read leaves times unconverted that a later run may convert.
            if (collector.RulesReadFailed) store.NormalizationIncomplete = true;
            List<Section> sections = Select(collector, stats);
            stats.DeviceLimitExceeded = collector.DeviceLimitExceeded;
            if (sections.Count > 0)
                Emit(sections, collector.Rules, collector.RulesProblem, store, stats);
            AddSummaryWarning(data, stats);
        }

        private static void ReadFileSafe(TreeTaskFile file, Collector collector, Stats stats, FactStore store)
        {
            string orig = file.OriginalPath ?? "";
            try
            {
                using (var stream = new FileStream(file.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    if (stream.Length > WindowsTreeIntake.MaxSetupApiLogBytes)
                    {
                        stats.TooLargeFiles++;
                        stats.AddExample(orig);
                        return;
                    }
                    Parse(stream, orig, collector, stats);
                }
            }
            catch (IOException) { stats.UnreadableFiles++; stats.AddExample(orig); store.NormalizationIncomplete = true; }
            catch (UnauthorizedAccessException) { stats.UnreadableFiles++; stats.AddExample(orig); store.NormalizationIncomplete = true; }
            catch (Exception ex)
            {
                Logger.Warning("TreeSetupApiFacts read: " + (ex.Message ?? ex.GetType().Name));
                stats.UnexpectedErrors++;
                stats.AddExample(orig);
                store.NormalizationIncomplete = true;
            }
        }

        /// <summary>Adds the USBSTOR device install sections of one log to <paramref name="collector"/>.</summary>
        internal static void Parse(Stream stream, string originalPath, Collector collector, Stats stats)
        {
            var reader = new TreeSetupApiLineReader(stream, MaxLineBytes);
            Section current = null, header = null;
            string line;
            TreeSetupApiLineReader.Kind kind;
            while ((kind = reader.Next(out line)) != TreeSetupApiLineReader.Kind.Eof)
            {
                // A USBSTOR header is a section only when the very next line is its Section start line.
                if (header != null)
                {
                    string start = kind == TreeSetupApiLineReader.Kind.Line ? MarkerRest(line, ">>>") : null;
                    if (start != null && start.StartsWith(SectionStartToken, StringComparison.Ordinal))
                    {
                        header.LocalStart = ParseStartTime(start.Substring(SectionStartToken.Length));
                        current = header;
                        header = null;
                        continue;
                    }
                    if (stats.HeadersWithoutStart++ == 0) stats.AddExample(originalPath);
                    header = null;
                }
                if (kind == TreeSetupApiLineReader.Kind.Overlong)
                {
                    if (stats.OverlongLines++ == 0) stats.AddExample(originalPath);
                    // An unreadable header line may start the next section: later lines must not attach to this one.
                    if (MarkerRest(line, ">>>") != null)
                    {
                        Finish(current, collector, stats);
                        current = null;
                    }
                    continue;
                }
                if (kind != TreeSetupApiLineReader.Kind.Line) continue;
                string rest = MarkerRest(line, ">>>");
                if (rest != null)
                {
                    if (rest.StartsWith("[", StringComparison.Ordinal))
                    {
                        Finish(current, collector, stats);
                        current = null;
                        header = TryStartSection(rest, originalPath, reader.LineNumber);
                        if (header != null && header.InstanceId.Length > MaxInstanceIdChars)
                        {
                            if (stats.OverlongIds++ == 0) stats.AddExample(originalPath);
                            header = null;
                        }
                    }
                }
                else if (current != null && current.ExitStatus == null)
                {
                    string exit = MarkerRest(line, "<<<");
                    if (exit != null) current.ExitStatus = ParseExitStatus(exit);
                }
            }
            if (header != null && stats.HeadersWithoutStart++ == 0) stats.AddExample(originalPath);
            Finish(current, collector, stats);
        }

        // The text after a three-character marker and its blanks, or null when the line does not start with it.
        private static string MarkerRest(string line, string marker)
        {
            if (line == null || !line.StartsWith(marker, StringComparison.Ordinal)) return null;
            return line.Substring(marker.Length).TrimStart(' ', '\t');
        }

        // "Section start" followed by a space and the timestamp; "Section starter" is not a start line.
        private const string SectionStartToken = "Section start ";

        private static void Finish(Section section, Collector collector, Stats stats)
        {
            if (section == null) return;
            section.Order = collector.Seen++;
            if (section.LocalStart.HasValue)
            {
                collector.Convert(section);
                string key = DeviceKey(section);
                Section previous;
                if (collector.Earliest.TryGetValue(key, out previous))
                {
                    if (IsEarlier(section, previous)) collector.Earliest[key] = section;
                }
                else if (collector.Earliest.Count < EarliestDeviceLimit) collector.Earliest[key] = section;
                else collector.DeviceLimitExceeded = true;
            }
            if (collector.Kept.Count < EffectiveMaxFacts)
                collector.Kept.Add(section);
            else if (!collector.Dropped)
            {
                collector.Dropped = true;
                stats.AddExample(section.OriginalPath);
            }
        }

        // A section that converts to UTC beats one that does not; then the earlier time wins (UTC, else local).
        private static bool IsEarlier(Section candidate, Section current)
        {
            if (candidate.Convertible != current.Convertible) return candidate.Convertible;
            return candidate.Convertible ? candidate.Utc < current.Utc : candidate.LocalStart.Value < current.LocalStart.Value;
        }

        private static string DeviceKey(Section section)
        {
            string vendor, product, revision, serial;
            bool unique;
            TreeRegistryFacts.ParseUsbStorClass(section.RawClass, out vendor, out product, out revision);
            TreeRegistryFacts.ParseUsbStorInstance(section.RawInstance, out serial, out unique);
            return section.RawClass + "\n" + serial;
        }

        /// <summary>
        /// The sections to emit, at most the fact limit: each device's earliest timed section first (in file
        /// order), then the other kept sections in file order. Counts the sections left out.
        /// </summary>
        internal static List<Section> Select(Collector collector, Stats stats)
        {
            var priority = new HashSet<Section>(collector.Earliest.Values);
            var result = priority.OrderBy(x => x.Order).ToList();
            int limit = EffectiveMaxFacts;
            foreach (Section section in collector.Kept)
            {
                if (result.Count >= limit) break;
                if (!priority.Contains(section)) result.Add(section);
            }
            stats.SectionsOverLimit = collector.Seen - result.Count;
            return result;
        }

        // Devices whose earliest section is kept: never more than the fact limit, so all of them fit.
        private static int EarliestDeviceLimit
        {
            get
            {
                int devices = MaxEarliestDevices;
#if INCLUDE_TESTS
                if (MaxEarliestDevicesForTest.HasValue) devices = MaxEarliestDevicesForTest.Value;
#endif
                return Math.Min(devices, EffectiveMaxFacts);
            }
        }

        private static int EffectiveMaxFacts
        {
            get
            {
#if INCLUDE_TESTS
                if (MaxFactsForTest.HasValue) return MaxFactsForTest.Value;
#endif
                return MaxFacts;
            }
        }

        /// <summary>A section for a header of the form <c>[Device Install ... - USBSTOR\&lt;class&gt;\&lt;instance&gt;]</c>, else null.</summary>
        internal static Section TryStartSection(string header, string originalPath, long lineNumber)
        {
            string text = header.TrimEnd(' ', '\t');
            if (text.Length < 2 || text[0] != '[' || text[text.Length - 1] != ']') return null;
            string inner = text.Substring(1, text.Length - 2);
            // "Device Install" is a whole token: a space follows (" (Hardware initiated) -" or " -").
            const string token = "Device Install";
            if (inner.Length <= token.Length || !inner.StartsWith(token, StringComparison.OrdinalIgnoreCase) || inner[token.Length] != ' ')
                return null;
            int dash = inner.IndexOf(" - ", StringComparison.Ordinal);
            if (dash < 0) return null;
            string id = inner.Substring(dash + 3).Trim(' ', '\t');
            if (!id.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase)) return null;
            string[] parts = id.Split('\\');
            if (parts.Length != 3 || parts[1].Length == 0 || parts[2].Length == 0) return null;
            return new Section
            {
                OriginalPath = originalPath ?? "",
                HeaderLine = lineNumber,
                InstanceId = id
            };
        }

        internal static DateTime? ParseStartTime(string text)
        {
            string value = (text ?? "").Trim(' ', '\t');
            if (value.Length == 0 || value.Length > 32) return null;
            DateTime parsed;
            if (!DateTime.TryParseExact(value, new[] { "yyyy/MM/dd HH:mm:ss.fff", "yyyy/MM/dd HH:mm:ss" },
                CultureInfo.InvariantCulture, DateTimeStyles.None, out parsed))
                return null;
            if (parsed.Year <= 1980 || parsed.Year > 2100) return null;
            return DateTime.SpecifyKind(parsed, DateTimeKind.Unspecified);
        }

        internal static string ParseExitStatus(string text)
        {
            const string prefix = "[Exit status:";
            string value = (text ?? "").TrimEnd(' ', '\t');
            if (!value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || !value.EndsWith("]", StringComparison.Ordinal))
                return null;
            string status = value.Substring(prefix.Length, value.Length - prefix.Length - 1).Trim(' ', '\t');
            if (status.Length > MaxStatusChars + 1)
                status = status.Substring(0, MaxStatusChars + 1);
            return status.Length == 0 ? null : status;
        }

        private static void Emit(List<Section> sections, TreeTimeZoneRules rules, string problem, FactStore store, Stats stats)
        {
            long budget = MaxTextBytes;
#if INCLUDE_TESTS
            if (MaxTextBytesForTest.HasValue) budget = MaxTextBytesForTest.Value;
#endif
            // The text budget may skip facts too, and then every kept fact carries the incomplete note.
            long total = 0;
            string unconverted;
            for (int i = 0; i < sections.Count && total <= budget; i++)
                total += ScheduledTaskXmlReader.FactTextCost(BuildFact(sections[i], rules, problem, "TreeSetupApi_" + i, true, out unconverted));
            bool overBudget = total > budget;

            long textLeft = budget;
            bool incomplete = overBudget || stats.MayMissSections;
            int seq = 0;
            foreach (Section section in sections)
            {
                Fact fact = BuildFact(section, rules, problem, "TreeSetupApi_" + seq, incomplete, out unconverted);
                long cost = ScheduledTaskXmlReader.FactTextCost(fact);
                if (cost > textLeft)
                {
                    if (stats.TextBudgetSkipped++ == 0) stats.AddExample(section.OriginalPath);
                    continue;
                }
                textLeft -= cost;
                store.Facts.Add(fact);
                seq++;
                // Only facts that were added count as unconverted times.
                if (unconverted != null)
                {
                    stats.UnconvertedTimes++;
                    if (stats.TimeProblem == null) stats.TimeProblem = unconverted;
                }
            }
        }

        /// <summary>The fact for a section; <paramref name="unconverted"/> is the reason a start time stayed local, else null.</summary>
        internal static Fact BuildFact(Section section, TreeTimeZoneRules rules, string problem, string id, bool incomplete, out string unconverted)
        {
            DateTime utc = DateTime.MinValue;
            int offset = 0;
            string note = null, timeProblem = null;
            bool timed = section.LocalStart.HasValue && rules != null &&
                rules.TryToUtc(section.LocalStart.Value, out utc, out offset, out note, out timeProblem) &&
                FactTimeMetadata.HasUsableTime(utc);
            unconverted = section.LocalStart.HasValue && !timed
                ? (rules == null ? (problem ?? "rules unavailable") : (timeProblem ?? "conversion failed"))
                : null;

            var fact = new Fact(id, timed ? utc : DateTime.MinValue, SourceName, ActionName);
            FactTimeMetadata.Apply(fact,
                timed ? FactTimeMetadata.EventTimeKind : FactTimeMetadata.UnknownTimeKind,
                timed ? FactTimeMetadata.MediumConfidence : FactTimeMetadata.UnknownConfidence);
            fact.SourceFile = ShellItemHelpers.BoundAndSanitize(section.OriginalPath, MaxRawRefChars);
            // The line suffix is kept whole; only the path is shortened.
            string suffix = ":" + section.HeaderLine.ToString(CultureInfo.InvariantCulture);
            fact.RawRef = ShellItemHelpers.BoundAndSanitize(section.OriginalPath, Math.Max(0, MaxRawRefChars - suffix.Length)) + suffix;
            fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
            fact.FallbackUsed = !timed;
            fact.ParserNote = BuildNote(section, rules, problem, timeProblem, timed, note);
            bool truncated = AddDeviceValues(fact, section, timed, offset);
            if (truncated) fact.ParserNote += " " + IdentityTruncatedNote;
            if (incomplete) fact.ParserNote += " " + IncompleteNote;
            return fact;
        }

        private static string BuildNote(Section section, TreeTimeZoneRules rules, string problem, string timeProblem, bool timed, string transitionNote)
        {
            string note = ParserNoteBase;
            if (!section.LocalStart.HasValue)
                return note + " " + NoStartNote;
            if (!timed)
                return note + " Time not converted to UTC (" +
                    (rules == null ? (problem ?? "time zone rules unavailable") : (timeProblem ?? "conversion failed")) +
                    "); LocalTime in Details is the host's local time.";
            note += " " + ConvertedNote;
            if (rules.DaylightDisabled) note += " " + DaylightDisabledNote;
            if (transitionNote != null) note += " " + transitionNote;
            return note;
        }

        // True when the class or serial is longer than the value limit, so the bounded values are prefixes.
        private static bool AddDeviceValues(Fact fact, Section section, bool timed, int offset)
        {
            string vendor, product, revision, serial;
            bool serialUnique;
            string rawClass = section.RawClass;
            TreeRegistryFacts.ParseUsbStorClass(rawClass, out vendor, out product, out revision);
            TreeRegistryFacts.ParseUsbStorInstance(section.RawInstance, out serial, out serialUnique);
            bool truncated = rawClass.Length > MaxValueChars || (serial ?? "").Length > MaxValueChars;
            string safeClass = ShellItemHelpers.BoundAndSanitize(rawClass, MaxValueChars);
            string safeVendor = ShellItemHelpers.BoundAndSanitize(vendor, MaxValueChars);
            string safeProduct = ShellItemHelpers.BoundAndSanitize(product, MaxValueChars);
            string safeRevision = ShellItemHelpers.BoundAndSanitize(revision, MaxValueChars);
            string safeSerial = ShellItemHelpers.BoundAndSanitize(serial, MaxValueChars);
            string safeStatus = ShellItemHelpers.BoundAndSanitize(section.ExitStatus, MaxStatusChars);
            string uniqueText = serialUnique ? "true" : "false";

            var details = new List<string>(9);
            if (section.LocalStart.HasValue)
                details.Add("LocalTime=" + section.LocalStart.Value.ToString("yyyy-MM-ddTHH:mm:ss.fff", CultureInfo.InvariantCulture));
            if (timed)
                details.Add("UtcOffsetMinutes=" + offset.ToString(CultureInfo.InvariantCulture));
            if (safeStatus.Length > 0) details.Add("InstallStatus=" + DetailValue(safeStatus));
            if (safeVendor.Length > 0) details.Add("Vendor=" + DetailValue(safeVendor));
            if (safeProduct.Length > 0) details.Add("Product=" + DetailValue(safeProduct));
            if (safeRevision.Length > 0) details.Add("Revision=" + DetailValue(safeRevision));
            if (safeSerial.Length > 0) details.Add("Serial=" + DetailValue(safeSerial));
            details.Add("SerialUnique=" + uniqueText);
            if (truncated) details.Add("IdentityTruncated=true");
            details.Add("DeviceInstanceId=" + DetailValue(ShellItemHelpers.BoundAndSanitize(section.InstanceId, MaxValueChars)));
            fact.Details = string.Join("; ", details.ToArray());

            fact.AddEntity("DeviceClass", safeClass);
            fact.AddEntity("DeviceVendor", safeVendor);
            fact.AddEntity("DeviceProduct", safeProduct);
            fact.AddEntity("DeviceRevision", safeRevision);
            fact.AddEntity("DeviceSerial", safeSerial);
            fact.AddEntity("SerialUnique", uniqueText);
            fact.AddEntity("InstallStatus", safeStatus);
            return truncated;
        }

        private static string DetailValue(string sanitized)
        {
            return sanitized.Replace(';', ',');
        }

        private static void AddSummaryWarning(CaseData data, Stats stats)
        {
            var parts = new List<string>();
            if (stats.TooLargeFiles > 0) parts.Add("files over 64 MiB " + stats.TooLargeFiles);
            if (stats.UnreadableFiles > 0) parts.Add("unreadable files " + stats.UnreadableFiles);
            if (stats.UnexpectedErrors > 0) parts.Add("unexpected errors " + stats.UnexpectedErrors);
            if (stats.OverlongLines > 0) parts.Add("lines over 64 KiB " + stats.OverlongLines);
            if (stats.OverlongIds > 0) parts.Add("device instance IDs over " + MaxInstanceIdChars + " characters " + stats.OverlongIds);
            if (stats.HeadersWithoutStart > 0) parts.Add("install headers not followed by a Section start line " + stats.HeadersWithoutStart);
            if (stats.SectionsOverLimit > 0) parts.Add("install sections beyond the 4,096-fact limit " + stats.SectionsOverLimit +
                (stats.DeviceLimitExceeded || stats.TextBudgetSkipped > 0 ? EarliestPartlyKeptNote : EarliestKeptNote));
            if (stats.TextBudgetSkipped > 0) parts.Add("text budget " + stats.TextBudgetSkipped);
            if (stats.UnconvertedTimes > 0)
                parts.Add(stats.UnconvertedTimes + " install time(s) kept as local time only, because " + stats.TimeProblem);
            if (parts.Count == 0 || data.LoadWarnings == null) return;
            string warning = WarningPrefix + "skips and issues: " + string.Join("; ", parts.ToArray()) +
                (stats.Examples.Count > 0 ? " (examples: " + string.Join(", ", stats.Examples.ToArray()) + ")" : "") + ".";
            lock (data.LoadWarnings)
                data.LoadWarnings.Add(warning);
        }

        private static void ClearPreviousWarnings(CaseData data)
        {
            if (data.LoadWarnings == null) return;
            lock (data.LoadWarnings)
                data.LoadWarnings.RemoveAll(IsLoaderWarning);
        }
    }
}
