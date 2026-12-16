using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using IR_Collect.Analysis.Correlation;
namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        private static void AddLoadedModuleRule(CaseData c, GuidedHuntResult result, List<Fact> facts)
        {
            foreach (string warning in c.LoadWarnings ?? new List<string>())
            {
                var rejected = System.Text.RegularExpressions.Regex.Match(warning, @"^loaded_modules.csv: malformed rows=(\d+);");
                if (rejected.Success) result.Notes.Add("GH-MODULE-SIDELOAD-001: " + rejected.Groups[1].Value + " loaded-module rows were rejected as malformed; they were not evaluated.");
            }
            var signed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var row in CorrelationCsvHelper.ReadCsv(FactStore.ResolvePath(c, ArtifactNames.ProcessListCsv)))
            {
                string status = CorrelationCsvHelper.Get(row, "SignatureStatus");
                if (ModuleSigned(status)) signed.Add(NormalizeModulePath(CorrelationCsvHelper.Get(row, "Path")));
            }
            var matches = new List<Fact>();
            var low = new HashSet<string>();
            var high = new HashSet<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Fact fact in facts.Where(f => f.Source == "LoadedModule"))
            {
                string module = NormalizeModulePath(FirstEntity(fact, "File")), process = NormalizeModulePath(FirstEntity(fact, "Path"));
                if (string.Equals(module, process, StringComparison.OrdinalIgnoreCase)) continue;
                bool notRead = ModuleDetail(fact.Details, "signature") == "Remote-NotRead" || ModuleDetail(fact.Details, "signature") == "Redirected-NotRead";
                bool remote = IsRemoteModulePath(module, ModuleDetail(fact.Details, "signature"));
                if (!remote && FirstModuleVolumeFolder(module).Equals("Windows", StringComparison.OrdinalIgnoreCase) && !IsModuleWritableLocation(module)) continue;
                if (!remote && !IsModuleWritableLocation(module)) continue;
                bool unhashed = notRead || remote || !IR_Collect.Collectors.SystemCollector.ValidModuleHash(FirstEntity(fact, "Hash"));
                if (unhashed)
                {
                    if (!result.Notes.Contains("GH-MODULE-SIDELOAD-001: module hash coverage gap (budget, size, or collection " +
                        "failure); unhashed candidates are not verified.")) result.Notes.Add("GH-MODULE-SIDELOAD-001: module hash coverage gap (budget, size, or collection " +
                        "failure); unhashed candidates are not verified.");
                }
                string status = ModuleDetail(fact.Details, "signature");
                if ((!unhashed && ModuleSigned(status)) || !signed.Contains(NormalizeModulePath(process))) continue;
                string folder = FirstModuleVolumeFolder(module);
                if (!remote && !HasModuleStream(module) && (folder.Equals("Program Files", StringComparison.OrdinalIgnoreCase) || folder.Equals("Program Files (x86)",
                    StringComparison.OrdinalIgnoreCase))) continue;
                if (!seen.Add(NormalizeModulePath(process) + "\n" + NormalizeModulePath(module))) continue;
                matches.Add(fact);
                if (remote) low.Add(fact.Id);
                else if ((IsModuleWritableLocation(module) && SystemModuleNames.Contains(EffectiveModuleName(module)))) high.Add(fact.Id);
            }
            if (matches.Count == 0) return;
            var match = CreateMatch("GH-MODULE-SIDELOAD-001", "Signed program loaded an unsigned module",
                high.Count > 0 ? "High" : matches.Count == low.Count ? "Low" : "Medium", "Defense Evasion", "T1574.002", "Hijack Execution Flow: DLL Side-Loading",
                    "GH-HYP-MODULE-SIDELOAD");
            match.Summary = matches.Count + " distinct program/module pairs; " + high.Count + " use system DLL names.";
            match.Explanation = "A signed program loaded a module without a trusted signature from a user-writable or drop location " +
                "(Program Files is out of scope). High: the module has a system DLL name; Medium: any other name. " +
                "Modules that could not be hashed or read keep their tier and are marked not verified; only modules on a remote path are Low. " +
                "This is a lead, not a verdict: portable software and plugins can legitimately use these paths. Confirm the module signature " +
                "and whether the vendor ships it, then inspect the program's module search path.";
            PopulateEvidence(match, matches.OrderBy(f => FirstEntity(f, "Path"),
                StringComparer.OrdinalIgnoreCase).ThenBy(f => FirstEntity(f, "File"), StringComparer.OrdinalIgnoreCase).ToList(), 6,
                    f => high.Contains(f.Id) ? 0 : 1,
            f => LoadedModuleEvidence(f, low.Contains(f.Id)));
            AddHypothesis(result, "GH-HYP-MODULE-SIDELOAD", "Confirm loaded module provenance",
                "Does the vendor ship this module at the observed path?",
                "Verify the module hash and signature, compare a known-good installation, and inspect the module search path.",
                new[] { "GH-MODULE-SIDELOAD-001" }, new[] { "execution", "dll-side-loading", "defense-evasion" });
            result.RuleMatches.Add(match);
        }
        internal static bool IsRemoteModulePath(string path, string status)
        {
            string text = NormalizeModulePath(path);
            return System.Text.RegularExpressions.Regex.IsMatch(text,
                @"^(?:\\\\(?!(?:localhost|127\.[0-9.]+|\[?::1\]?)\\)[^.?!\\][^\\]*\\[^\\]+|\\Device\\(?:Mup\\|LanmanRedirector\\|WebDav))",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase)
                || (status == "Remote-NotRead" && System.Text.RegularExpressions.Regex.IsMatch(text, @"^[a-z]:\\", System.Text.RegularExpressions.RegexOptions.IgnoreCase));
        }
        internal static string LoadedModuleEvidence(Fact f, bool low)
        {
            return "module=" + ModuleEvidenceValue(FirstEntity(f, "File"), 100)
                + " | signature=" + ModuleEvidenceValue(ModuleDetail(f.Details, "signature"), 32)
                + " | signer=" + ModuleEvidenceValue((ModuleDetail(f.Details, "signature") == "Signed-Trusted" || ModuleDetail(f.Details, "signer").Length == 0 ? "" : "unverified: ") + ModuleDetail(f.Details, "signer"), 50)
                + " | SHA256=" + ModuleEvidenceValue(FirstEntity(f, "Hash"), 64)
                + " | program=" + ModuleEvidenceValue(FirstEntity(f, "Path"), 50)
                + (low ? " | Low: not verified: " + ModuleLowReason(ModuleDetail(f.Details, "signature")) : !IR_Collect.Collectors.SystemCollector.ValidModuleHash(FirstEntity(f, "Hash")) ? " | not verified: " + ModuleLowReason(ModuleDetail(f.Details, "signature")) : "");
        }
        private static string ModuleLowReason(string status)
        {
            return status == "Unreadable" || status == "Missing" || status == "Redirected-NotRead" || status == "Remote-NotRead" || status == "no hash (size limit)" || status == "no hash (budget)" ? status : "no hash/signature";
        }
        private static string ModuleEvidenceValue(string value, int budget)
        {
            string text = BoundedWindowsEvidence(value);
            var result = new System.Text.StringBuilder();
            bool truncated = false;
            for (int i = 0; i < text.Length; i++)
            {
                string part = text[i] == '"' ? @"\u0022" : text[i] == '\\' && i == text.Length - 1 ? @"\u005c" : text[i].ToString();
                if (char.IsHighSurrogate(text[i]) && i + 1 < text.Length) part += text[++i];
                if (result.Length + part.Length > (text.Length <= budget && text.IndexOf('"') < 0 && !text.EndsWith(@"\", StringComparison.Ordinal) ? budget : budget - 3)) { truncated = true; break; }
                result.Append(part);
            }
            if (truncated) result.Append("...");
            return "\"" + result + "\"";
        }
        internal static bool IsRecordedSystemModule(string path)
        {
            string normalized = NormalizeModulePath(path);
            if (HasModuleStream(normalized) || IsWritableWindowsModulePath(normalized)) return false;
            return System.Text.RegularExpressions.Regex.IsMatch(normalized,
            @"^[a-z]:\\Windows\\(System32|SysWOW64|WinSxS)\\",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        }
        internal static string ModuleDetail(string details, string key)
        {
            foreach (string part in (details ?? "").Split(new[] { " | " }, StringSplitOptions.None))
            {
                if (part.StartsWith(key + "=", StringComparison.Ordinal)) return part.Substring(key.Length + 1);
            }
            return "";
        }
        private static bool ModuleSigned(string status)
        {
            return string.Equals(status, "Signed-Trusted", StringComparison.OrdinalIgnoreCase) || string.Equals(status, "Signed",
                StringComparison.OrdinalIgnoreCase) || string.Equals(status, "Valid", StringComparison.OrdinalIgnoreCase);
        }
    }
}
