using System;
using System.Collections.Generic;
using System.Globalization;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils.Regf;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Analysis.Correlation
{
    internal sealed partial class TreeRegistryFacts
    {
        private const string UsrClassBagMruRoot = @"Local Settings\Software\Microsoft\Windows\Shell\BagMRU";
        private const string NtUserShellBagMruRoot = @"Software\Microsoft\Windows\Shell\BagMRU";
        private const string NtUserShellNoRoamBagMruRoot = @"Software\Microsoft\Windows\ShellNoRoam\BagMRU";

        private const int MaxBagDepth = 64;
        private const int MaxBagValuesExaminedPerHive = 16384;
        private const int MaxShellBagFactsPerHive = 4096;
        private const int MaxBagSubkeysPerKey = 16384;

        internal const string ShellBagMruZeroTimeParserNote =
            "Time is the BagMRU key last write time; this folder was the most recent one opened in its parent then.";
        internal const string ShellBagKeyTimeParserNote =
            "Time is the BagMRU key last write time of its parent folder, not necessarily when this folder was opened.";
        internal const string ShellBagNoTimeParserNote =
            "BagMRU key has no usable last write time.";
        internal const string ShellBagUnknownAncestorParserNote =
            "Shell path contains an undecoded segment.";

        private sealed class BagWalkState
        {
            internal readonly SortedSet<uint> VisitedKeyOffsets = new SortedSet<uint>();
            internal int ValuesExamined;
            internal int FactsEmitted;
            internal bool Stopped;
        }

        // Also used by TreeLnkIdList, so LNK shell item lists build their paths exactly like ShellBags.
        internal sealed class BagFrame
        {
            internal RegfKey Key;
            internal string KeyPath;
            internal string BagPath;
            internal string DisplayPath;
            internal string FsPath;
            internal bool CanStartFsPath;
            internal bool PathTainted;
            internal bool HasUnknownSegment;
            internal bool InsideZip;
            internal int Depth;
        }

        private void LoadUsrClassShellBagsFromHive(RegfHive hive, string origPath, string userProfile, FactStore store)
        {
            if (hive == null || hive.IsStopped || IsBudgetExhausted(true))
                return;
            var state = new BagWalkState();
            WalkBagMruRoot(hive, origPath, UsrClassBagMruRoot, @"HKEY_CURRENT_USER\Software\Classes", "UsrClass.dat", userProfile, state, store);
        }

        private void LoadNtUserShellBagsFromHive(RegfHive hive, string origPath, string userProfile, FactStore store)
        {
            if (hive == null || hive.IsStopped || IsBudgetExhausted(true))
                return;
            var state = new BagWalkState();
            WalkBagMruRoot(hive, origPath, NtUserShellBagMruRoot, "HKEY_CURRENT_USER", "NTUSER.DAT", userProfile, state, store);
            if (!state.Stopped && !hive.IsStopped && !IsBudgetExhausted(true))
                WalkBagMruRoot(hive, origPath, NtUserShellNoRoamBagMruRoot, "HKEY_CURRENT_USER", "NTUSER.DAT", userProfile, state, store);
        }

        private void WalkBagMruRoot(
            RegfHive hive, string origPath, string rootKeyPath, string registryPrefix,
            string hiveLabel, string userProfile, BagWalkState state, FactStore store)
        {
            RegfKey rootKey;
            if (!hive.TryOpenKey(rootKeyPath, out rootKey))
                return;

            if (!state.VisitedKeyOffsets.Add(rootKey.CellOffset))
            {
                hive.RecordCorruptEntry();
                return;
            }

            string safeProfile = string.IsNullOrWhiteSpace(userProfile)
                ? ""
                : ShellItemHelpers.BoundAndSanitize(userProfile.Trim(), MaxEntityNameChars);

            var stack = new Stack<BagFrame>();
            stack.Push(new BagFrame
            {
                Key = rootKey,
                KeyPath = rootKeyPath,
                BagPath = "",
                DisplayPath = "",
                FsPath = null,
                CanStartFsPath = true,
                PathTainted = false,
                HasUnknownSegment = false,
                InsideZip = false,
                Depth = 0
            });

            while (stack.Count > 0 && !state.Stopped)
            {
                if (hive.IsStopped) { state.Stopped = true; break; }
                if (IsBudgetExhausted(true))
                {
                    NoteBudgetStop(origPath, true);
                    RecordKeysNotRead(origPath, stack.Count);
                    state.Stopped = true;
                    break;
                }

                BagFrame frame = stack.Pop();
                BagSubkeyLookup subkeyLookup = null;
                bool subkeysLoaded = false;
                SortedDictionary<uint, int> mruPositions = ReadMruListEx(hive, frame.Key);
                if (hive.IsStopped) { state.Stopped = true; break; }

                var childFrames = new List<BagFrame>();
                string regKeyDisplay = SanitizeDetailValue(registryPrefix + "\\" + frame.KeyPath, MaxEntityNameChars);
                long valuesReadInKey = 0L;

                foreach (RegfValue val in frame.Key.EnumerateValues())
                {
                    if (hive.IsStopped) { state.Stopped = true; break; }
                    if (IsBudgetExhausted(true))
                    {
                        NoteBudgetStop(origPath, true);
                        RecordKeysNotRead(origPath, stack.Count + childFrames.Count);
                        state.Stopped = true;
                        break;
                    }
                    if (state.ValuesExamined >= MaxBagValuesExaminedPerHive)
                    {
                        long remainingInKey = Math.Max(1L, (long)frame.Key.ValueCount - valuesReadInKey);
                        RecordFactLimitSkipped(origPath, remainingInKey);
                        RecordKeysNotRead(origPath, stack.Count + childFrames.Count);
                        state.Stopped = true;
                        break;
                    }
                    state.ValuesExamined++;

                    if (!IsNumericBagName(val.Name) || val.Type != RegfValueType.Binary)
                    {
                        valuesReadInKey++;
                        continue;
                    }

                    if (state.FactsEmitted >= MaxShellBagFactsPerHive)
                    {
                        long remainingInKey = Math.Max(1L, (long)frame.Key.ValueCount - valuesReadInKey);
                        RecordFactLimitSkipped(origPath, remainingInKey);
                        RecordKeysNotRead(origPath, stack.Count + childFrames.Count);
                        state.Stopped = true;
                        break;
                    }

                    byte[] data;
                    if (!val.TryReadBytes(out data))
                    {
                        valuesReadInKey++;
                        if (hive.IsStopped) { state.Stopped = true; break; }
                        continue;
                    }
                    valuesReadInKey++;

                    if (!subkeysLoaded)
                    {
                        subkeysLoaded = true;
                        subkeyLookup = BagSubkeyLookup.Build(hive, frame.Key, this, origPath);
                        if (hive.IsStopped) { state.Stopped = true; break; }
                    }

                    RegfKey childKey = null;
                    if (subkeyLookup != null)
                    {
                        RegfKey candidate;
                        if (subkeyLookup.TryFindNumericChild(hive, val.Name, out candidate))
                        {
                            if (hive.IsStopped) { state.Stopped = true; break; }
                            if (state.VisitedKeyOffsets.Add(candidate.CellOffset))
                                childKey = candidate;
                            else
                                hive.RecordCorruptEntry();
                        }
                        else if (hive.IsStopped)
                        {
                            state.Stopped = true;
                            break;
                        }
                    }

                    ShellItemDecodeResult dec = ShellItemDecoder.Decode(data, safeProfile, frame.InsideZip);
                    string safeSegment = !string.IsNullOrEmpty(dec.Segment)
                        ? ShellItemHelpers.BoundAndSanitize(dec.Segment, ShellItemHelpers.MaxSegmentChars)
                        : null;
                    string displaySegment = safeSegment ?? "<unknown>";
                    bool hasUnknown = frame.HasUnknownSegment || (safeSegment == null);

                    string rawDisplayPath = JoinShellPath(frame.DisplayPath, displaySegment);
                    string displayPath = BoundAndSanitizeWithEllipsis(rawDisplayPath, MaxTreeAutorunValueChars);

                    string fsPath;
                    bool childPathTainted;
                    bool childCanStartFs;
                    bool childInsideZip;
                    ResolveShellBagPathState(
                        frame, dec, safeSegment,
                        out fsPath, out childPathTainted, out childCanStartFs, out childInsideZip);
                    if (fsPath != null && fsPath.Length > MaxTreeAutorunValueChars)
                    {
                        fsPath = null;
                        childPathTainted = true;
                    }

                    string itemBagPath = string.IsNullOrEmpty(frame.BagPath) ? val.Name : (frame.BagPath + "\\" + val.Name);
                    int mruPos;
                    bool hasMruPos = TryGetMruPosition(mruPositions, val.Name, out mruPos);
                    bool hasChildTime = childKey != null && FactTimeMetadata.HasUsableTime(childKey.LastWritten);
                    DateTime childTimeUtc = hasChildTime ? childKey.LastWritten : DateTime.MinValue;

                    Fact fact = BuildShellBagFact(
                        frame.Key.LastWritten, origPath, frame.KeyPath, val.Name, itemBagPath,
                        displayPath, fsPath, regKeyDisplay, hiveLabel, safeProfile,
                        dec, frame.HasUnknownSegment, hasMruPos, mruPos, hasChildTime, childTimeUtc);

                    if (TryEmitFact(origPath, fact, store, true))
                    {
                        _shellBagSeq++;
                        state.FactsEmitted++;
                        if (IsBudgetExhausted(true))
                        {
                            NoteBudgetStop(origPath, true);
                            RecordKeysNotRead(origPath, stack.Count + childFrames.Count + (childKey != null ? 1 : 0));
                            state.Stopped = true;
                            break;
                        }
                    }
                    else
                    {
                        RecordKeysNotRead(origPath, stack.Count + childFrames.Count + (childKey != null ? 1 : 0));
                        state.Stopped = true;
                        break;
                    }

                    if (childKey != null)
                    {
                        if (frame.Depth + 1 >= MaxBagDepth)
                            RecordKeysNotRead(origPath, 1);
                        else
                        {
                            childFrames.Add(new BagFrame
                            {
                                Key = childKey,
                                KeyPath = frame.KeyPath + "\\" + val.Name,
                                BagPath = itemBagPath,
                                DisplayPath = displayPath,
                                FsPath = fsPath,
                                CanStartFsPath = childCanStartFs,
                                PathTainted = childPathTainted,
                                HasUnknownSegment = hasUnknown,
                                InsideZip = childInsideZip,
                                Depth = frame.Depth + 1
                            });
                        }
                    }
                }

                if (!state.Stopped && childFrames.Count > 0)
                {
                    for (int i = childFrames.Count - 1; i >= 0; i--)
                        stack.Push(childFrames[i]);
                }
            }
        }

        private Fact BuildShellBagFact(
            DateTime rawTime, string origPath, string keyPath, string valueName, string bagPath,
            string displayPath, string fsPath, string regKeyDisplay, string hiveLabel,
            string safeProfile, ShellItemDecodeResult dec, bool hadUnknownAncestor,
            bool hasMruPos, int mruPos, bool hasChildTime, DateTime childTimeUtc)
        {
            bool hasUsableTime = FactTimeMetadata.HasUsableTime(rawTime);
            DateTime factTime = hasUsableTime ? rawTime : DateTime.MinValue;

            var fact = new Fact("TreeShellBag_" + _shellBagSeq, factTime, ShellBagsNormalizer.SourceName, "FolderBrowsed");
            FactTimeMetadata.Apply(fact, FactTimeMetadata.ObservedTimeKind, FactTimeMetadata.LowConfidence);
            fact.SourceFile = origPath;
            fact.RawRef = ShellItemHelpers.BoundAndSanitize(origPath + "#" + keyPath + "\\" + valueName, MaxRawRefChars);
            fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
            fact.FallbackUsed = !hasUsableTime;

            string timeNote = hasUsableTime
                ? (hasMruPos && mruPos == 0 ? ShellBagMruZeroTimeParserNote : ShellBagKeyTimeParserNote)
                : ShellBagNoTimeParserNote;
            AppendParserNote(fact, timeNote);

            if (dec.Segment == null && !string.IsNullOrEmpty(dec.Note))
                AppendParserNote(fact, EnsureSentencePeriod(dec.Note));
            else if (hadUnknownAncestor)
                AppendParserNote(fact, ShellBagUnknownAncestorParserNote);
            else if (!string.IsNullOrEmpty(dec.Note))
                AppendParserNote(fact, EnsureSentencePeriod(dec.Note));

            var details = new List<string>(9);
            details.Add("BagPath=" + SanitizeDetailValue(bagPath, MaxEntityNameChars));
            details.Add("ShellPath=" + displayPath.Replace(';', ','));
            details.Add("RegistryKey=" + regKeyDisplay);
            details.Add("ValueName=" + SanitizeDetailValue(valueName, MaxEntityNameChars));
            details.Add("Hive=" + hiveLabel);
            if (hasMruPos)
                details.Add("MruPosition=" + mruPos.ToString(CultureInfo.InvariantCulture));
            if (hasChildTime)
                details.Add("ChildKeyWritten=" + FormatUtcIso(childTimeUtc));
            if (dec.HasCreatedTime)
                details.Add("ItemCreated=" + FormatLocalWallClock(dec.CreatedLocal));
            if (dec.HasAccessedTime)
                details.Add("ItemAccessed=" + FormatLocalWallClock(dec.AccessedLocal));
            fact.Details = string.Join("; ", details.ToArray());

            if (!string.IsNullOrWhiteSpace(fsPath))
                fact.AddEntity("Path", fsPath);
            if (!string.IsNullOrEmpty(safeProfile))
                fact.AddEntity("User", safeProfile);
            return fact;
        }

        private static bool IsNumericBagName(string name)
        {
            if (string.IsNullOrEmpty(name) || name.Length > 10) return false;
            for (int i = 0; i < name.Length; i++)
                if (name[i] < '0' || name[i] > '9') return false;
            return true;
        }

        internal static string JoinShellPath(string parent, string segment)
        {
            if (string.IsNullOrEmpty(parent)) return segment ?? "";
            if (string.IsNullOrEmpty(segment)) return parent;
            return parent.EndsWith("\\", StringComparison.Ordinal) ? (parent + segment) : (parent + "\\" + segment);
        }

        private static string FormatUtcIso(DateTime utcTime)
        {
            DateTime utc = utcTime.Kind == DateTimeKind.Utc ? utcTime : utcTime.ToUniversalTime();
            return utc.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        }

        private static string FormatLocalWallClock(DateTime localTime)
        {
            return localTime.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture) + " (local)";
        }

        private static string EnsureSentencePeriod(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            return text.EndsWith(".", StringComparison.Ordinal) ? text : (text + ".");
        }
    }
}
