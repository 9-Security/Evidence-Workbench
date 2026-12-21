using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using IR_Collect;
using IR_Collect.Utils;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    public static class ScheduledTaskNormalizer
    {
        public const string SourceName = "ScheduledTask";
        private const int MaxLiveFileBytes = 64 * 1024 * 1024;
        private const long MaxLiveXmlChars = 64L * 1024 * 1024;
        private const long MaxLiveTextBytes = 16L * 1024 * 1024;
        private const int MaxLiveFacts = 20000;
        private const string MissingUriLiveNote =
            "Scheduled task URI was unavailable; this fact is linked by command path and any available user only.";

        private sealed class LiveTaskEmitState
        {
            internal int NextId;
            internal long TextLeft = MaxLiveTextBytes;
            internal bool TextBudgetReached;
            internal long SkippedByBudget;
            internal long SkippedByCap;
        }

        public static List<Correlation.Fact> ToFacts(string scheduledTasksXmlPath)
        {
            return ToFacts(scheduledTasksXmlPath, null);
        }

        public static List<Correlation.Fact> ToFacts(string scheduledTasksXmlPath, List<string> warnings)
        {
            var list = new List<Correlation.Fact>();
            if (string.IsNullOrEmpty(scheduledTasksXmlPath) || !File.Exists(scheduledTasksXmlPath)) return list;
            try
            {
                byte[] bytes;
                bool oversized;
                if (!TryReadLiveFileBytes(scheduledTasksXmlPath, MaxLiveFileBytes, out bytes, out oversized))
                {
                    if (oversized)
                        RecordLiveWarning(warnings, "skipped because file exceeds the 64 MiB safety limit.");
                    return list;
                }
                if (bytes.Length == 0) return list;
                string content = PrepareLiveXml(DecodeLiveXmlBytes(bytes));
                if (content.Length > MaxLiveXmlChars)
                {
                    RecordLiveWarning(warnings, "skipped because XML exceeds the character safety limit.");
                    return list;
                }
                XDocument doc = ScheduledTaskXmlReader.ParseSafeXml(content, MaxLiveXmlChars);
                var state = new LiveTaskEmitState();
                foreach (XElement task in doc.Descendants().Where(el => el.Name.LocalName == "Task"))
                    ExtractLiveTaskFacts(task, list, state);
                if (state.SkippedByBudget > 0)
                {
                    string message = ArtifactNames.ScheduledTasksXml + ": text budget reached; " +
                        state.SkippedByBudget + " live task facts not created.";
                    Logger.Warning("ScheduledTaskNormalizer: " + message);
                    if (warnings != null) warnings.Add(message);
                }
                else if (state.SkippedByCap > 0)
                {
                    RecordLiveWarning(warnings, "reached the " + MaxLiveFacts + "-fact safety limit; skipped " + state.SkippedByCap + " additional action(s).");
                }
            }
            catch (XmlDepthExceededException)
            {
                list.Clear();
                RecordLiveWarning(warnings, "skipped because XML nesting depth exceeds the " + ScheduledTaskXmlReader.MaxXmlDepth + "-level safety limit.");
            }
            catch (XmlException ex)
            {
                list.Clear();
                Logger.Warning("ScheduledTaskNormalizer: " + ex.Message);
                if (warnings != null)
                    warnings.Add("Scheduled task XML (" + ArtifactNames.ScheduledTasksXml + ") skipped: malformed or prohibited XML.");
            }
            catch (Exception ex)
            {
                list.Clear();
                Logger.Warning("ScheduledTaskNormalizer: " + ex.Message);
                if (warnings != null)
                    warnings.Add(ArtifactNames.ScheduledTasksXml + " could not be read; no live scheduled task facts.");
            }
            return list;
        }

        private static void ExtractLiveTaskFacts(XElement task, List<Fact> output, LiveTaskEmitState state)
        {
            XElement actions = ScheduledTaskXmlReader.FirstDescendant(task, "Actions");
            if (actions == null) return;

            bool metaLoaded = false;
            string rawUri = null;
            bool uriMissing = false;
            string trimmedUri = null;
            string trimmedRunAs = null;
            string rawRef = null;

            foreach (XElement act in actions.Elements())
            {
                if (act.Name.LocalName != "Exec") continue;
                XElement cmdNode = ScheduledTaskXmlReader.Child(act, "Command");
                if (state.TextBudgetReached)
                {
                    if (ScheduledTaskXmlReader.HasNonWhitespaceValue(cmdNode))
                        state.SkippedByBudget++;
                    continue;
                }
                if (output.Count >= MaxLiveFacts)
                {
                    if (ScheduledTaskXmlReader.HasNonWhitespaceValue(cmdNode))
                        state.SkippedByCap++;
                    continue;
                }

                string cmd = ScheduledTaskXmlReader.ElementValue(cmdNode);
                int trimmedCmdLen = TrimmedLength(cmd);
                if (trimmedCmdLen == 0) continue;

                long minCmdCost = 2L * (4L + trimmedCmdLen);
                if (minCmdCost > state.TextLeft)
                {
                    state.TextBudgetReached = true;
                    state.SkippedByBudget++;
                    continue;
                }

                if (!metaLoaded)
                {
                    XElement uriNode = ScheduledTaskXmlReader.FirstDescendant(task, "URI");
                    rawUri = ScheduledTaskXmlReader.ElementValue(uriNode);
                    long rawRefAndSourceCost = 2L * ((long)ArtifactNames.ScheduledTasksXml.Length +
                        ArtifactNames.ScheduledTasksXml.Length + 2L + rawUri.Length);
                    if (rawRefAndSourceCost + minCmdCost > state.TextLeft)
                    {
                        state.TextBudgetReached = true;
                        state.SkippedByBudget++;
                        continue;
                    }

                    int trimmedUriLen = TrimmedLength(rawUri);
                    uriMissing = trimmedUriLen == 0;
                    long uriEntityOrNoteCost = 2L * (uriMissing ? (long)MissingUriLiveNote.Length : (8L + trimmedUriLen));
                    if (rawRefAndSourceCost + uriEntityOrNoteCost + minCmdCost > state.TextLeft)
                    {
                        state.TextBudgetReached = true;
                        state.SkippedByBudget++;
                        continue;
                    }

                    XElement principal = ScheduledTaskXmlReader.FirstDescendant(task, "Principal");
                    string runAs = "";
                    if (principal != null)
                    {
                        XElement uid = ScheduledTaskXmlReader.Child(principal, "UserId");
                        XElement gid = ScheduledTaskXmlReader.Child(principal, "GroupId");
                        runAs = uid != null ? ScheduledTaskXmlReader.ElementValue(uid) : ScheduledTaskXmlReader.ElementValue(gid);
                    }
                    int trimmedRunAsLen = TrimmedLength(runAs);
                    long userCost = trimmedRunAsLen > 0 ? 2L * (4L + trimmedRunAsLen) : 0L;
                    if (rawRefAndSourceCost + uriEntityOrNoteCost + userCost + minCmdCost > state.TextLeft)
                    {
                        state.TextBudgetReached = true;
                        state.SkippedByBudget++;
                        continue;
                    }

                    trimmedUri = uriMissing ? null : rawUri.Trim();
                    trimmedRunAs = trimmedRunAsLen == 0 ? null : runAs.Trim();
                    rawRef = ArtifactNames.ScheduledTasksXml + ": " + rawUri;
                    metaLoaded = true;
                }

                string args = ScheduledTaskXmlReader.ElementValue(ScheduledTaskXmlReader.Child(act, "Arguments"));
                string details = args.Length > 300 ? args.Substring(0, 297) + "..." : args;
                Fact fact = ScheduledTaskXmlReader.CreateBaseTaskFact(
                    "ScheduledTask_" + state.NextId, DateTime.MinValue, ArtifactNames.ScheduledTasksXml, cmd, details);
                FactTimeMetadata.Apply(fact,
                    FactTimeMetadata.InferTimeKind(SourceName, fact.Time),
                    FactTimeMetadata.InferTimeConfidence(SourceName, fact.Time));
                fact.RawRef = rawRef;
                if (uriMissing)
                {
                    fact.ParserNote = MissingUriLiveNote;
                    fact.FallbackUsed = true;
                }
                else
                {
                    fact.AddEntity("TaskName", trimmedUri);
                }
                if (trimmedRunAs != null)
                    fact.AddEntity("User", trimmedRunAs);

                long cost = ScheduledTaskXmlReader.FactTextCost(fact);
                if (cost > state.TextLeft)
                {
                    state.TextBudgetReached = true;
                    state.SkippedByBudget++;
                    continue;
                }
                state.TextLeft -= cost;
                state.NextId++;
                output.Add(fact);
            }
        }

        private static int TrimmedLength(string value)
        {
            if (string.IsNullOrEmpty(value)) return 0;
            int start = 0;
            int end = value.Length - 1;
            while (start <= end && char.IsWhiteSpace(value[start])) start++;
            while (end >= start && char.IsWhiteSpace(value[end])) end--;
            return end - start + 1;
        }

        private static void RecordLiveWarning(List<string> warnings, string reason)
        {
            string message = "Scheduled task XML (" + ArtifactNames.ScheduledTasksXml + ") " + reason;
            Logger.Warning("ScheduledTaskNormalizer: " + message);
            if (warnings != null) warnings.Add(message);
        }

        private static bool TryReadLiveFileBytes(string path, int maxBytes, out byte[] bytes, out bool oversized)
        {
            bytes = null;
            oversized = false;
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (stream.Length > maxBytes)
                {
                    oversized = true;
                    return false;
                }
                int len = (int)stream.Length;
                var buffer = new byte[len + 1];
                int total = 0;
                while (total < buffer.Length)
                {
                    int read = stream.Read(buffer, total, buffer.Length - total);
                    if (read == 0) break;
                    total += read;
                }
                if (total > maxBytes)
                {
                    oversized = true;
                    return false;
                }
                Array.Resize(ref buffer, total);
                bytes = buffer;
                return true;
            }
        }

        private static string DecodeLiveXmlBytes(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0) return "";
            using (var ms = new MemoryStream(bytes, false))
            using (var sr = new StreamReader(ms, Encoding.UTF8, true))
                return sr.ReadToEnd();
        }

        private static string PrepareLiveXml(string decoded)
        {
            string content = (decoded ?? "").Trim();
            content = StripLiveXmlDeclarations(content);
            if (!content.StartsWith("<Tasks>", StringComparison.OrdinalIgnoreCase))
                content = "<Tasks>" + content + "</Tasks>";
            return content;
        }

        private static string StripLiveXmlDeclarations(string text)
        {
            if (string.IsNullOrEmpty(text) || text.IndexOf("<?xml", StringComparison.OrdinalIgnoreCase) < 0)
                return text ?? "";

            var sb = new StringBuilder(text.Length);
            int pos = 0;
            int nextClose = -1;
            while (pos < text.Length)
            {
                int start = text.IndexOf("<?xml", pos, StringComparison.OrdinalIgnoreCase);
                if (start < 0)
                {
                    sb.Append(text, pos, text.Length - pos);
                    break;
                }
                int searchFrom = start + 5;
                if (searchFrom >= text.Length)
                {
                    sb.Append(text, pos, text.Length - pos);
                    break;
                }
                if (nextClose < searchFrom)
                {
                    nextClose = text.IndexOf("?>", searchFrom, StringComparison.Ordinal);
                    if (nextClose < 0)
                    {
                        sb.Append(text, pos, text.Length - pos);
                        break;
                    }
                }
                int nl = text.IndexOf('\n', searchFrom, nextClose - searchFrom);
                if (nl >= 0)
                {
                    sb.Append(text, pos, (nl + 1) - pos);
                    pos = nl + 1;
                    continue;
                }
                sb.Append(text, pos, start - pos);
                pos = nextClose + 2;
            }
            return sb.ToString();
        }
    }
}
