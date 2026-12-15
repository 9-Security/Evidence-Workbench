using System;
using System.Collections.Generic;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        private sealed class ProcessSignerInfo
        {
            internal string SignatureStatus;
            internal string Signer;
            internal bool Conflict;
        }

        private sealed class ProcessCsvPidGroup
        {
            internal int RowCount;
            internal bool IsPathAmbiguous;
            internal string ChosenPath;
            internal string ChosenName;
            internal int ChosenLineNumber;
            internal string SignatureStatus;
            internal string Signer;
            internal bool SignerConflict;
            private bool _hasSignerSample;
            private readonly HashSet<string> _distinctNonEmptyPaths;
            private readonly HashSet<string> _distinctNonEmptyNames;

            internal ProcessCsvPidGroup()
            {
                ChosenPath = "";
                ChosenName = "";
                SignatureStatus = "";
                Signer = "";
                _distinctNonEmptyPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                _distinctNonEmptyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            }

            internal void Add(string pathRaw, string nameRaw, string sigStatus, string signer, int csvLineNumber)
            {
                RowCount++;

                string trimmedPath = (pathRaw ?? "").Trim();
                string trimmedName = (nameRaw ?? "").Trim();
                string normPath = trimmedPath.Length > 0 ? trimmedPath.Replace('/', '\\') : "";

                if (trimmedName.Length > 0)
                    _distinctNonEmptyNames.Add(trimmedName);

                if (normPath.Length > 0)
                {
                    _distinctNonEmptyPaths.Add(normPath);
                    if (_distinctNonEmptyPaths.Count > 1)
                    {
                        IsPathAmbiguous = true;
                        ChosenPath = "";
                        ChosenName = "";
                        ChosenLineNumber = 0;
                    }
                    else if (ChosenPath.Length == 0)
                    {
                        ChosenPath = trimmedPath;
                        ChosenName = trimmedName;
                        ChosenLineNumber = csvLineNumber;
                    }
                }
                else if (!IsPathAmbiguous && ChosenPath.Length == 0)
                {
                    if (_distinctNonEmptyNames.Count > 1)
                        ChosenName = "";
                    else if (ChosenName.Length == 0 && trimmedName.Length > 0)
                        ChosenName = trimmedName;
                    if (ChosenLineNumber == 0)
                        ChosenLineNumber = csvLineNumber;
                }

                string cleanStatus = (sigStatus ?? "").Trim();
                string cleanSigner = (signer ?? "").Trim();
                if (!_hasSignerSample)
                {
                    _hasSignerSample = true;
                    SignatureStatus = cleanStatus;
                    Signer = cleanSigner;
                }
                else if (!SignerConflict &&
                         (!string.Equals(SignatureStatus, cleanStatus, StringComparison.OrdinalIgnoreCase) ||
                          !string.Equals(Signer, cleanSigner, StringComparison.OrdinalIgnoreCase)))
                {
                    SignerConflict = true;
                    SignatureStatus = "";
                    Signer = "";
                }
            }

            internal ProcessSignerInfo BuildSignerInfo()
            {
                if (IsPathAmbiguous || SignerConflict || !_hasSignerSample)
                    return null;
                return new ProcessSignerInfo
                {
                    SignatureStatus = SignatureStatus,
                    Signer = Signer,
                    Conflict = false
                };
            }
        }

        private static string FormatProcessSigner(ProcessSignerInfo info)
        {
            if (info == null || info.Conflict)
                return "(unknown)";

            string cleanStatus = BoundedWindowsEvidence(info.SignatureStatus);
            string cleanSigner = BoundedWindowsEvidence(info.Signer);
            if (cleanStatus.Length > 0 && cleanSigner.Length > 0)
                return BoundedWindowsEvidence(cleanStatus + ", " + cleanSigner);
            if (cleanStatus.Length > 0)
                return cleanStatus;
            if (cleanSigner.Length > 0)
                return cleanSigner;
            return "(unknown)";
        }

        private static Dictionary<int, ProcessCsvPidGroup> LoadProcessRowsForPids(CaseData caseData, HashSet<int> targetPids)
        {
            var result = new Dictionary<int, ProcessCsvPidGroup>();
            if (caseData == null || targetPids == null || targetPids.Count == 0)
                return result;

            string processCsvPath = FactStore.ResolvePath(caseData, ArtifactNames.ProcessListCsv);
            if (string.IsNullOrEmpty(processCsvPath))
                return result;

            List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(processCsvPath);
            for (int i = 0; i < rows.Count; i++)
            {
                Dictionary<string, string> row = rows[i];
                int pid;
                if (!TryParseAsciiDigitsInt(CorrelationCsvHelper.Get(row, "PID").Trim(), out pid) || !targetPids.Contains(pid))
                    continue;

                ProcessCsvPidGroup group;
                if (!result.TryGetValue(pid, out group))
                {
                    group = new ProcessCsvPidGroup();
                    result[pid] = group;
                }

                string path = CorrelationCsvHelper.Get(row, "Path");
                string name = CorrelationCsvHelper.Get(row, "Name");
                string sigStatus = CorrelationCsvHelper.Get(row, "SignatureStatus");
                string signer = CorrelationCsvHelper.Get(row, "Signer");
                // Row index + 2 matches ProcessNormalizer RawRef line numbering (1-based header + 1-based data row).
                group.Add(path, name, sigStatus, signer, i + 2);
            }
            return result;
        }

        private static Dictionary<string, Fact> BuildProcessFactMapByRawRef(List<Fact> facts)
        {
            var map = new Dictionary<string, Fact>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < facts.Count; i++)
            {
                Fact fact = facts[i];
                if (fact == null ||
                    !string.Equals(fact.Source, ProcessNormalizer.SourceName, StringComparison.OrdinalIgnoreCase) ||
                    string.IsNullOrWhiteSpace(fact.RawRef))
                    continue;

                string key = fact.RawRef.Trim();
                if (!map.ContainsKey(key))
                    map[key] = fact;
            }
            return map;
        }
    }
}
