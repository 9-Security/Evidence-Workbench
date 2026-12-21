using System;
using System.Collections.Generic;
using System.Xml.Linq;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    internal sealed class TreeTaskParseOptions
    {
        internal string SourceFile;
        internal DateTime Time;
        internal bool TimeFromMft;
        internal string PathBelowTasks;
        internal int MaxActions;
    }

    internal sealed class TreeTaskParseResult
    {
        internal readonly List<Fact> Facts = new List<Fact>();
        internal int TotalActions;
        internal int NonExecActions;
        internal int EmptyCommandExecActions;
        internal int SkippedActions;
        internal bool HasDuplicateElements;
    }

    internal static class TreeTaskParser
    {
        private sealed class TreeTaskMeta
        {
            internal bool UriMissing;
            internal bool UriMismatch;
            internal string TaskName;
            internal string User;
            internal string Author;
            internal string Registered;
            internal bool IsHidden;
            internal bool IsDisabled;
            internal string SourceFile;
            internal string RawRefPrefix;
        }

        internal static TreeTaskParseResult ParseTreeTaskElement(XElement task, TreeTaskParseOptions options)
        {
            var result = new TreeTaskParseResult();
            if (task == null || options == null) return result;

            var duplicateNames = new List<string>();
            TreeTaskMeta meta = BuildTreeTaskMeta(task, options, duplicateNames);

            bool dupActions;
            XElement actions = ScheduledTaskXmlReader.Child(task, "Actions", out dupActions);
            if (dupActions) AddUnique(duplicateNames, "Actions");
            if (actions == null)
            {
                result.HasDuplicateElements = duplicateNames.Count > 0;
                return result;
            }

            int actionIndex = 0;
            var nonExecKinds = new List<string>();
            foreach (XElement act in actions.Elements())
            {
                result.TotalActions++;
                if (actionIndex >= options.MaxActions)
                {
                    result.SkippedActions++;
                    actionIndex++;
                    continue;
                }
                if (act.Name.LocalName != "Exec")
                {
                    result.NonExecActions++;
                    if (nonExecKinds.Count < 5 && !nonExecKinds.Contains(act.Name.LocalName))
                        nonExecKinds.Add(act.Name.LocalName);
                    actionIndex++;
                    continue;
                }

                bool dupCommand;
                XElement cmdNode = ScheduledTaskXmlReader.Child(act, "Command", out dupCommand);
                if (dupCommand) AddUnique(duplicateNames, "Exec/Command");
                string cmd = ScheduledTaskXmlReader.ElementValue(cmdNode);
                if (string.IsNullOrWhiteSpace(cmd))
                {
                    result.EmptyCommandExecActions++;
                    actionIndex++;
                    continue;
                }
                string args = ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.Child(act, "Arguments"));
                string workDir = ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.Child(act, "WorkingDirectory")).Trim();
                Fact fact = ScheduledTaskXmlReader.CreateBaseTaskFact("", options.Time, meta.SourceFile, cmd, CapTreeArguments(args));
                PopulateTreeFields(fact, meta, workDir, actionIndex);
                result.Facts.Add(fact);
                actionIndex++;
            }

            result.HasDuplicateElements = duplicateNames.Count > 0;
            ApplySharedTreeParserNote(result, options, meta, nonExecKinds, duplicateNames);
            return result;
        }

        private static TreeTaskMeta BuildTreeTaskMeta(XElement task, TreeTaskParseOptions options, List<string> duplicateNames)
        {
            bool dupReg, dupPrincipals, dupSettings;
            XElement regInfo = ScheduledTaskXmlReader.Child(task, "RegistrationInfo", out dupReg);
            XElement principals = ScheduledTaskXmlReader.Child(task, "Principals", out dupPrincipals);
            XElement settings = ScheduledTaskXmlReader.Child(task, "Settings", out dupSettings);
            if (dupReg) AddUnique(duplicateNames, "RegistrationInfo");
            if (dupPrincipals) AddUnique(duplicateNames, "Principals");
            if (dupSettings) AddUnique(duplicateNames, "Settings");

            XElement principal = ScheduledTaskXmlReader.Child(principals, "Principal");
            string runAs = "";
            if (principal != null)
            {
                string uid = ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.Child(principal, "UserId"));
                string gid = ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.Child(principal, "GroupId"));
                runAs = !string.IsNullOrWhiteSpace(uid) ? uid : gid;
            }

            string rawUri = ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.Child(regInfo, "URI"));
            bool uriMissing = string.IsNullOrWhiteSpace(rawUri);
            string taskName = uriMissing ? TreeTaskPath.BuildFallbackTaskName(options.PathBelowTasks) : rawUri.Trim();
            string hidden = ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.Child(settings, "Hidden")).Trim();
            string enabled = ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.Child(settings, "Enabled")).Trim();
            string sourceFile = options.SourceFile ?? "";

            return new TreeTaskMeta
            {
                UriMissing = uriMissing,
                UriMismatch = !uriMissing && TreeTaskPath.IsUriMismatch(taskName, options.PathBelowTasks),
                TaskName = string.IsNullOrWhiteSpace(taskName) ? null : taskName,
                User = string.IsNullOrWhiteSpace(runAs) ? null : runAs.Trim(),
                Author = TrimOrNull(ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.Child(regInfo, "Author"))),
                Registered = TrimOrNull(ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.Child(regInfo, "Date"))),
                IsHidden = string.Equals(hidden, "true", StringComparison.OrdinalIgnoreCase) || hidden == "1",
                IsDisabled = string.Equals(enabled, "false", StringComparison.OrdinalIgnoreCase) || enabled == "0",
                SourceFile = sourceFile,
                RawRefPrefix = sourceFile + "#action="
            };
        }

        private static void PopulateTreeFields(Fact fact, TreeTaskMeta meta, string workDir, int actionIndex)
        {
            fact.TimeKind = FactTimeMetadata.MetadataTimeKind;
            fact.TimeConfidence = FactTimeMetadata.UnknownConfidence;
            fact.RawRef = meta.RawRefPrefix + actionIndex;
            fact.FallbackUsed = meta.UriMissing;

            if (meta.TaskName != null) fact.AddEntity("TaskName", meta.TaskName);
            if (meta.User != null) fact.AddEntity("User", meta.User);
            if (meta.Author != null) fact.AddEntity("TaskAuthor", meta.Author);
            if (meta.Registered != null) fact.AddEntity("TaskRegistered", meta.Registered);
            if (meta.IsHidden) fact.AddEntity("TaskHidden", "true");
            if (meta.IsDisabled) fact.AddEntity("TaskEnabled", "false");
            if (!string.IsNullOrWhiteSpace(workDir)) fact.AddEntity("WorkingDirectory", workDir);
            if (!string.IsNullOrWhiteSpace(meta.SourceFile)) fact.AddEntity("TaskFile", meta.SourceFile);
            if (meta.UriMismatch) fact.AddEntity("TaskUriMismatch", "true");
        }

        private static void ApplySharedTreeParserNote(TreeTaskParseResult result, TreeTaskParseOptions options,
            TreeTaskMeta meta, List<string> nonExecKinds, List<string> duplicateNames)
        {
            if (result.Facts.Count == 0) return;
            string note = "Time is the modification time of the task file (" +
                (options.TimeFromMft ? "$MFT" : "tree filesystem") +
                "), not RegistrationInfo/Date; a task definition shows configured persistence and does not prove that the task ran.";
            if (meta.UriMissing)
                note += " TaskName comes from the file path because RegistrationInfo/URI was missing.";
            if (result.NonExecActions > 0)
                note += " Task also contains " + result.NonExecActions + " non-Exec action(s) (" +
                    string.Join(", ", nonExecKinds.ToArray()) + ") that emit no facts.";
            if (result.SkippedActions > 0)
                note += " Skipped " + result.SkippedActions + " action(s) beyond the " + options.MaxActions + "-action limit.";
            if (duplicateNames.Count > 0)
                note += " Task XML contains duplicate elements (" +
                    string.Join(", ", duplicateNames.ToArray()) + "); only the first of each was parsed.";

            foreach (Fact fact in result.Facts)
                fact.ParserNote = note;
        }

        private static void AddUnique(List<string> items, string value)
        {
            if (!items.Contains(value)) items.Add(value);
        }

        private static string TrimOrNull(string text)
        {
            string trimmed = (text ?? "").Trim();
            return trimmed.Length == 0 ? null : trimmed;
        }

        private static string CapTreeArguments(string args)
        {
            if (string.IsNullOrEmpty(args) || args.Length <= 300) return args ?? "";
            int cut = 297;
            if (char.IsHighSurrogate(args[cut - 1])) cut--;
            return args.Substring(0, cut) + "...";
        }
    }
}
