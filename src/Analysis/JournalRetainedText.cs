namespace IR_Collect.Analysis
{
    internal static class JournalRetainedText
    {
        public static int CountAuthRowStrings(UacArtifactCsvDeriver.UacAuthEventRow row)
        {
            if (row == null)
                return 0;
            return StringLen(row.TimeText) + StringLen(row.TimeUtc) + StringLen(row.TimeParseStatus) +
                StringLen(row.Source) + StringLen(row.Action) + StringLen(row.User) + StringLen(row.TargetUser) +
                StringLen(row.RemoteIp) + StringLen(row.RemoteName) + StringLen(row.Terminal) +
                StringLen(row.CommandLine) + StringLen(row.Details) + StringLen(row.Origin) +
                StringLen(row.JournalUid) + StringLen(row.JournalComm) + StringLen(row.JournalExe) +
                StringLen(row.JournalTransport) + StringLen(row.JournalEntryIndex) + StringLen(row.JournalPath);
        }

        public static int CountEventRowStrings(UacJournalEventDeriver.JournalEventRow row)
        {
            if (row == null)
                return 0;
            return StringLen(row.TimeUtc) + StringLen(row.TimeParseStatus) + StringLen(row.Host) +
                StringLen(row.Identifier) + StringLen(row.ProcessId) + StringLen(row.Uid) + StringLen(row.Unit) +
                StringLen(row.Priority) + StringLen(row.Transport) + StringLen(row.Executable) +
                StringLen(row.JournalExe) + StringLen(row.JournalComm) +
                StringLen(row.CommandLine) + StringLen(row.Message) + StringLen(row.BootId) +
                StringLen(row.Seqnum) + StringLen(row.SourcePath) + StringLen(row.Details);
        }

        private static int StringLen(string value)
        {
            return value == null ? 0 : value.Length;
        }
    }
}