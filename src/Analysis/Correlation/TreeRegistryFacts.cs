using System;
using System.Collections.Generic;
using System.IO;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Analysis.Correlation
{
    internal sealed partial class TreeRegistryFacts
    {
        private const int MaxFactsPerCase = 20000;
        private const int MaxUserFactsPerCase = MaxFactsPerCase / 2;
        private const long MaxTextBytes = 16L * 1024 * 1024;
        private const long MaxUserTextBytes = MaxTextBytes / 2;
        private const int MaxServiceSubkeys = 8192;
        private const int MaxRawRefChars = 1024;
        private const int MaxEntityNameChars = 1024;
        private const int MaxTreeAutorunValueChars = 8192;

        internal const string KeyTimeParserNote = "Time is the last write time of the registry key, not of the value.";
        internal const string ValueTextCutParserNote = "Value text was cut to 8192 characters.";
        internal const string SkipsWarningPrefix = "Registry hive load skips and issues: ";
        internal const string LogsAppliedWarningPrefix = "Transaction logs were applied in memory to ";
        internal const string DirtyHiveWarningMarker =
            " registry hive(s) were not cleanly closed and could not be fully completed from their transaction logs (";

#if INCLUDE_TESTS
        internal static Action<string> OnBeforeLoadHiveForTest;
#endif

        private static readonly string[] SoftwareAutorunKeys =
        {
            @"Microsoft\Windows\CurrentVersion\Run",
            @"Microsoft\Windows\CurrentVersion\RunOnce",
            @"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            @"Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
            @"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Microsoft\Windows NT\CurrentVersion\Winlogon"
        };

        private static readonly string[] UserAutorunKeys =
        {
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
        };

        private int _factsLeft = MaxFactsPerCase;
        private int _userFactsLeft = MaxUserFactsPerCase;
        private long _textLeft = MaxTextBytes;
        private long _userTextLeft = MaxUserTextBytes;
        private bool _caseTextBudgetExhausted;
        private bool _userTextBudgetExhausted;
        private int _autorunSeq;
        private int _serviceSeq;
        private int _userAssistSeq;
        private int _shellBagSeq;
        private int _usbSeq;
        private int _emdSeq;
        private Dictionary<string, List<UsbDeviceRecord>> _usbDevicesByInstance;

        internal static void Load(CaseData data, FactStore store)
        {
            if (data == null || data.WindowsTree == null || store == null)
                return;

            ClearPreviousWarnings(data);

            var loader = new TreeRegistryFacts();
            try
            {
                WindowsTree tree = data.WindowsTree;
                bool hasSystem = !string.IsNullOrEmpty(tree.SystemHivePath);
                bool hasSoftware = !string.IsNullOrEmpty(tree.SoftwareHivePath);
                bool hasUsers = tree.UserHives != null && tree.UserHives.Count > 0;
                bool hasUserClasses = tree.UserClassHives != null && tree.UserClassHives.Count > 0;
                if (string.IsNullOrEmpty(tree.SamHivePath) && !hasSystem && !hasSoftware && !hasUsers && !hasUserClasses)
                    return;

                string drive = NormalizeDriveLetter(tree.DriveLetter);

                // Load SYSTEM first, then SOFTWARE, SAM, then NTUSER.DAT hives, then UsrClass.dat hives.
                if (hasSystem)
                {
                    string orig = ResolveOriginalPath(data, tree.SystemHiveOriginalPath, tree.SystemHivePath);
                    loader.RunHiveIsolated(orig, false, delegate { loader.LoadSystemHive(tree.SystemHivePath, orig, drive, store); });
                }

                if (hasSoftware)
                {
                    string orig = ResolveOriginalPath(data, tree.SoftwareHiveOriginalPath, tree.SoftwareHivePath);
                    loader.RunHiveIsolated(orig, false, delegate
                    {
                        loader.LoadSoftwareHive(tree.SoftwareHivePath, orig, store);
                    });
                }

                if (!string.IsNullOrEmpty(tree.SamHivePath))
                {
                    string orig = ResolveOriginalPath(data, tree.SamHiveOriginalPath, tree.SamHivePath);
                    loader.RunHiveIsolated(orig, false, delegate { loader.LoadSam(tree.SamHivePath, orig, store); });
                }

                if (hasUsers)
                {
                    for (int i = 0; i < tree.UserHives.Count; i++)
                    {
                        TreeUserHive userHive = tree.UserHives[i];
                        if (userHive == null || string.IsNullOrEmpty(userHive.FilePath)) continue;
                        string orig = ResolveOriginalPath(data, userHive.OriginalPath, userHive.FilePath);
                        loader.RunHiveIsolated(orig, true, delegate
                        {
                            loader.LoadUserHive(userHive.FilePath, orig, userHive.ProfileName, drive, store);
                        });
                    }
                }

                if (hasUserClasses)
                {
                    for (int i = 0; i < tree.UserClassHives.Count; i++)
                    {
                        TreeUserHive userClassHive = tree.UserClassHives[i];
                        if (userClassHive == null || string.IsNullOrEmpty(userClassHive.FilePath)) continue;
                        string orig = ResolveOriginalPath(data, userClassHive.OriginalPath, userClassHive.FilePath);
                        loader.RunHiveIsolated(orig, true, delegate
                        {
                            loader.LoadUserClassHive(userClassHive.FilePath, orig, userClassHive.ProfileName, store);
                        });
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Warning("TreeRegistryFacts.Load unexpected error: " + (ex.Message ?? ex.GetType().Name));
                loader._unexpectedErrorHives++;
            }

            loader.EmitLoadWarnings(data);
            if (loader._samIncomplete || loader.HasIncompleteNormalization)
                store.NormalizationIncomplete = true;
        }

        private void RunHiveIsolated(string origPath, bool isUser, Action action)
        {
            BeginHiveDiagnostics(origPath);
            try
            {
                if (IsBudgetExhausted(isUser))
                {
                    NoteBudgetStop(origPath, isUser);
                    _hivesNotRead++;
                    return;
                }

#if INCLUDE_TESTS
                if (OnBeforeLoadHiveForTest != null)
                    OnBeforeLoadHiveForTest(origPath);
#endif
                action();
            }
            catch (Exception ex)
            {
                Logger.Warning("TreeRegistryFacts hive error (" + (origPath ?? "") + "): " + (ex.Message ?? ex.GetType().Name));
                _unexpectedErrorHives++;
                AddExample(origPath);
            }
            finally
            {
                EndHiveDiagnostics();
            }
        }

        private void LoadSoftwareHive(string filePath, string origPath, FactStore store)
        {
            RegfHive hive;
            if (!TryOpenHive(filePath, origPath, out hive))
                return;

            using (hive)
            {
                ReadAutorunKeys(hive, origPath, SoftwareAutorunKeys, @"HKEY_LOCAL_MACHINE\Software", null, false, store);
                if (!hive.IsStopped && !IsBudgetExhausted(false))
                    LoadUsbSoftwareFromHive(hive, origPath, store);
                RecordHiveDiagnostics(hive, origPath);
            }
        }

        private void LoadUserHive(string filePath, string origPath, string userProfile, string drive, FactStore store)
        {
            RegfHive hive;
            if (!TryOpenHive(filePath, origPath, out hive))
                return;

            using (hive)
            {
                ReadAutorunKeys(hive, origPath, UserAutorunKeys, "HKEY_CURRENT_USER", userProfile, true, store);
                if (!hive.IsStopped && !IsBudgetExhausted(true))
                    LoadUserAssistFromHive(hive, origPath, userProfile, drive, store);
                if (!hive.IsStopped && !IsBudgetExhausted(true))
                    LoadNtUserShellBagsFromHive(hive, origPath, userProfile, store);
                RecordHiveDiagnostics(hive, origPath);
            }
        }

        private void LoadUserClassHive(string filePath, string origPath, string userProfile, FactStore store)
        {
            RegfHive hive;
            if (!TryOpenHive(filePath, origPath, out hive))
                return;

            using (hive)
            {
                LoadUsrClassShellBagsFromHive(hive, origPath, userProfile, store);
                RecordHiveDiagnostics(hive, origPath);
            }
        }

        private void ReadAutorunKeys(
            RegfHive hive,
            string origPath,
            string[] keyPaths,
            string registryPrefix,
            string userProfile,
            bool isUser,
            FactStore store)
        {
            for (int k = 0; k < keyPaths.Length; k++)
            {
                if (hive.IsStopped || IsBudgetExhausted(isUser))
                    break;

                string keyPath = keyPaths[k];
                RegfKey key;
                if (!hive.TryOpenKey(keyPath, out key))
                    continue;

                bool hasUsableTime = FactTimeMetadata.HasUsableTime(key.LastWritten);
                DateTime factTime = hasUsableTime ? key.LastWritten : DateTime.MinValue;
                string timeKind = hasUsableTime ? FactTimeMetadata.MetadataTimeKind : FactTimeMetadata.UnknownTimeKind;
                string timeConfidence = hasUsableTime ? FactTimeMetadata.MediumConfidence : FactTimeMetadata.UnknownConfidence;

                foreach (RegfValue val in key.EnumerateValues())
                {
                    if (hive.IsStopped || IsBudgetExhausted(isUser))
                        break;

                    if (!val.IsTextType)
                    {
                        RecordNonTextValue(origPath);
                        continue;
                    }

                    string text;
                    if (!val.TryReadText(out text))
                    {
                        if (hive.IsStopped) break;
                        continue;
                    }
                    if (string.IsNullOrWhiteSpace(text))
                        continue;

                    bool valueCut = false;
                    if (text.Length > MaxTreeAutorunValueChars)
                    {
                        text = BoundWithEllipsis(text, MaxTreeAutorunValueChars);
                        valueCut = true;
                    }

                    string registryKeyEntity = BoundString(registryPrefix + "\\" + keyPath + "\\" + val.Name, MaxEntityNameChars);
                    string rawRef = BoundString(origPath + "#" + keyPath + "\\" + val.Name, MaxRawRefChars);
                    Fact fact = AutorunNormalizer.CreateFact(
                        "TreeAutorun_" + _autorunSeq,
                        factTime,
                        timeKind,
                        timeConfidence,
                        origPath,
                        rawRef,
                        registryKeyEntity,
                        text);
                    if (fact == null)
                        continue;

                    if (hasUsableTime)
                        AppendParserNote(fact, KeyTimeParserNote);
                    if (valueCut)
                        AppendParserNote(fact, ValueTextCutParserNote);
                    if (!string.IsNullOrWhiteSpace(userProfile))
                        fact.AddEntity("User", userProfile.Trim());

                    if (TryEmitFact(origPath, fact, store, isUser))
                    {
                        _autorunSeq++;
                        if (IsBudgetExhausted(isUser))
                        {
                            NoteBudgetStop(origPath, isUser);
                            break;
                        }
                    }
                    else
                    {
                        break;
                    }
                }
            }
        }

        internal static bool TryOpenHive(
            string filePath,
            out RegfHive hive,
            out RegfOpenStatus status,
            out string error)
        {
            hive = null;
            status = RegfOpenStatus.Unreadable;
            error = null;
            if (string.IsNullOrWhiteSpace(filePath))
            {
                error = "Hive path is empty.";
                return false;
            }
            return RegfHive.TryOpen(filePath, out hive, out status, out error);
        }

        private bool TryOpenHive(string filePath, string origPath, out RegfHive hive)
        {
            hive = null;
            RegfOpenStatus status;
            string error;
            if (!TryOpenHive(filePath, out hive, out status, out error))
            {
                if (status == RegfOpenStatus.TooLarge) _tooLargeHives++;
                else if (status == RegfOpenStatus.Corrupt) _corruptHives++;
                else if (status == RegfOpenStatus.WorkLimit) _workLimitHives++;
                else if (status == RegfOpenStatus.ReadError) _readErrorHives++;
                else if (status == RegfOpenStatus.UnexpectedError) _unexpectedErrorHives++;
                else _unreadableHives++;
                AddExample(origPath);
                return false;
            }

            if (hive.LogsApplied && !hive.LogsPartiallyApplied)
            {
                _logsAppliedCount++;
                AddLogsAppliedPath(origPath);
            }
            else if (hive.IsDirty)
            {
                _dirtyCount++;
                if (hive.LogsPartiallyApplied)
                    _partlyCompletedCount++;
                AddDirtyEntry(hive.DirtyReason, origPath);
            }
            if (hive.ChecksumMismatch)
            {
                _checksumMismatchHives++;
                AddExample(origPath);
            }
            return true;
        }

        private bool IsBudgetExhausted(bool isUser)
        {
            if (_factsLeft <= 0 || _textLeft <= 0L || _caseTextBudgetExhausted)
                return true;
            if (isUser && (_userFactsLeft <= 0 || _userTextLeft <= 0L || _userTextBudgetExhausted))
                return true;
            return false;
        }

        private void NoteBudgetStop(string origPath, bool isUser)
        {
            if (_factsLeft <= 0 || (isUser && _userFactsLeft <= 0))
                _factLimitHit = true;
            else if (_textLeft <= 0L || _caseTextBudgetExhausted ||
                (isUser && (_userTextLeft <= 0L || _userTextBudgetExhausted)))
                _textBudgetHit = true;
            AddExample(origPath);
        }

        private bool TryEmitFact(string origPath, Fact fact, FactStore store, bool isUser)
        {
            if (_factsLeft <= 0 || (isUser && _userFactsLeft <= 0))
            {
                _factLimitHit = true;
                _factLimitSkipped++;
                AddExample(origPath);
                return false;
            }

            long cost = ScheduledTaskXmlReader.FactTextCost(fact);
            if (cost > _textLeft)
            {
                _caseTextBudgetExhausted = true;
                _textBudgetSkipped++;
                AddExample(origPath);
                return false;
            }
            if (isUser && cost > _userTextLeft)
            {
                _userTextBudgetExhausted = true;
                _textBudgetSkipped++;
                AddExample(origPath);
                return false;
            }

            _textLeft -= cost;
            _factsLeft--;
            if (isUser)
            {
                _userTextLeft -= cost;
                _userFactsLeft--;
            }
            store.Facts.Add(fact);
            return true;
        }

        private static void AppendParserNote(Fact fact, string note)
        {
            if (fact == null || string.IsNullOrWhiteSpace(note)) return;
            if (string.IsNullOrWhiteSpace(fact.ParserNote))
                fact.ParserNote = note;
            else
                fact.ParserNote = fact.ParserNote + " " + note;
        }

        private static string ResolveOriginalPath(CaseData data, string originalPath, string filePath)
        {
            if (!string.IsNullOrEmpty(originalPath))
                return originalPath;
            if (string.IsNullOrEmpty(filePath))
                return "";
            string root = data != null ? (!string.IsNullOrEmpty(data.EvidencePath) ? data.EvidencePath : data.ExtractPath) : "";
            if (!string.IsNullOrEmpty(root))
            {
                try
                {
                    string rootFull = Path.GetFullPath(root).TrimEnd('\\', '/') + Path.DirectorySeparatorChar;
                    string fileFull = Path.GetFullPath(filePath);
                    if (fileFull.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase))
                        return fileFull.Substring(rootFull.Length).Replace('\\', '/');
                }
                catch { }
            }
            return filePath.Replace('\\', '/');
        }

        private static string BoundString(string value, int maxChars)
        {
            if (string.IsNullOrEmpty(value) || value.Length <= maxChars) return value ?? "";
            int cut = maxChars;
            if (cut > 0 && char.IsHighSurrogate(value[cut - 1])) cut--;
            return value.Substring(0, cut);
        }

        private static string BoundWithEllipsis(string value, int maxChars)
        {
            if (string.IsNullOrEmpty(value) || value.Length <= maxChars) return value ?? "";
            int cut = Math.Max(0, maxChars - 3);
            if (cut > 0 && char.IsHighSurrogate(value[cut - 1])) cut--;
            return value.Substring(0, cut) + "...";
        }
    }
}
