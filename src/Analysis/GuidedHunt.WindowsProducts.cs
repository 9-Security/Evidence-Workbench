using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Analysis
{
    public static partial class GuidedHuntPack
    {
        internal const string SecurityProductEntity = "SecurityProductMismatch";
        private const string UnsignedText = "no signature in the file";
        private const string ChangedFileError = "0x80096010";
        private static readonly Regex SignerName = new Regex(@"(?:^|,\s*)(?:CN|O)=(""[^""]*""|[^,]*)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private sealed class SecurityProduct
        {
            internal string Name;
            internal string[] Prefixes, ExactNames, Signers;
        }

        private static SecurityProduct Product(string name, string prefixes, string exactNames, string signers)
        {
            return new SecurityProduct
            {
                Name = name,
                Prefixes = prefixes.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries),
                ExactNames = exactNames.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries),
                Signers = signers.Split('|')
            };
        }

        // Third-party products only: many Microsoft files are signed in a catalog, which the collector reports as
        // Unsigned. A short or common word is an exact name, because "avg" and "eset" also start or end other words.
        // Signers include the companies that took a product over.
        private static readonly SecurityProduct[] SecurityProducts =
        {
            Product("Sophos", "sophos", "savservice hmpalert", "sophos|surfright"),
            Product("CrowdStrike", "crowdstrike csfalcon", "", "crowdstrike"),
            Product("SentinelOne", "sentinelone", "sentinelagent sentinelservicehost sentinelstaticengine", "sentinelone|sentinel labs"),
            Product("ESET", "", "ekrn egui eguiproxy eset", "eset"),
            Product("Kaspersky", "kaspersky", "avp avpui", "kaspersky"),
            Product("Bitdefender", "bitdefender", "bdagent bdservicehost vsserv", "bitdefender"),
            Product("Malwarebytes", "malwarebytes", "mbam mbamservice mbamtray", "malwarebytes"),
            Product("McAfee / Trellix", "mcafee trellix", "mcshield masvc macmnsvc", "mcafee|trellix|musarubra|fireeye"),
            Product("Symantec", "symantec", "ccsvchst", "symantec|broadcom|nortonlifelock|gen digital"),
            Product("Trend Micro", "trendmicro", "ntrtscan tmlisten tmccsf coreserviceshell", "trend micro"),
            Product("Avast / AVG", "avast", "avg avgui avgsvc", "avast|avg|gen digital|nortonlifelock"),
            Product("Fortinet", "forticlient fortiedr", "fortitray", "fortinet|ensilo"),
            Product("Carbon Black", "carbonblack", "cbdefense repmgr", "carbon black|bit9|vmware|broadcom"),
            Product("Cylance", "cylance", "", "cylance|blackberry|arctic wolf"),
            Product("Cybereason", "cybereason", "", "cybereason"),
            Product("Palo Alto Cortex XDR", "cortexxdr", "cyserver cytray", "palo alto networks"),
            Product("Webroot", "webroot", "", "webroot|open text|opentext")
        };

        /// <summary>
        /// Text for a file that has the name of a security product but not the signature of its vendor; empty when it
        /// matches or cannot be judged. An unreadable file is also recorded as Unsigned, but without a hash.
        /// </summary>
        internal static string SecurityProductMismatch(string path, string hash, string status, string signer)
        {
            string file = (path ?? "").Trim().Trim('"').Replace('/', '\\');
            file = file.Substring(file.LastIndexOf('\\') + 1);
            if (!file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return "";
            string name = file.Substring(0, file.Length - 4).Replace(" ", "");
            SecurityProduct product = SecurityProducts.FirstOrDefault(p =>
                p.Prefixes.Any(x => name.StartsWith(x, StringComparison.OrdinalIgnoreCase)) ||
                p.ExactNames.Any(x => name.Equals(x, StringComparison.OrdinalIgnoreCase)));
            if (product == null) return "";

            status = (status ?? "").Trim();
            if (status.Equals("Remote-NotRead", StringComparison.OrdinalIgnoreCase) ||
                status.Equals("Redirected-NotRead", StringComparison.OrdinalIgnoreCase))
                return product.Name + ": image on a network or redirected path, not verified";
            if ((hash ?? "").Trim().Length != 64) return "";
            signer = signer ?? "";
            if (status.Equals("Unsigned", StringComparison.OrdinalIgnoreCase)) return product.Name + ": " + UnsignedText;
            if (!status.StartsWith("Signed", StringComparison.OrdinalIgnoreCase)) return "";
            // Only the common name and the organization say who signed; other parts can hold any text.
            List<string> names = SignerName.Matches(signer).Cast<Match>().Select(m => m.Groups[1].Value.Trim('"')).ToList();
            if (!names.Any(n => product.Signers.Any(x => Regex.IsMatch(n, @"\b" + Regex.Escape(x) + @"\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))))
                return product.Name + ": signed by another name, " + BoundedWindowsEvidence(signer);
            // Other trust errors also occur on a healthy PC, for example when an offline host lacks a root certificate.
            return status.IndexOf(ChangedFileError, StringComparison.OrdinalIgnoreCase) >= 0 ? product.Name + ": the file was changed after it was signed" : "";
        }

        private static void AddSecurityProductRule(GuidedHuntResult result, List<Fact> facts)
        {
            List<Fact> processes = facts.Where(f => string.Equals(f.Source, "Process", StringComparison.OrdinalIgnoreCase) &&
                GetEntityValues(f, SecurityProductEntity).Any()).ToList();
            if (processes.Count == 0) return;
            List<string> paths = processes.Select(f => FirstEntity(f, "Path")).Where(p => !string.IsNullOrWhiteSpace(p))
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            List<Fact> autoruns = facts.Where(f => string.Equals(f.Source, "Autorun", StringComparison.OrdinalIgnoreCase) &&
                paths.Any(p => AutorunStarts(AutorunCommand(f), p))).ToList();
            bool unsigned = processes.Any(IsUnsignedProduct);

            var match = CreateMatch("GH-SECPRODUCT-001", "Program has the name of a security product but not its signature",
                unsigned ? "High" : "Medium", "Defense Evasion", "T1036.005", "Masquerading: Match Legitimate Name or Location", "GH-HYP-SECPRODUCT");
            match.Summary = paths.Count + " running program(s) have the name of a third-party security product without a valid signature of its vendor" +
                (autoruns.Count > 0 ? "; " + autoruns.Count + " autorun fact(s) start such a program." : ".");
            match.Explanation = "Security vendors sign their programs. A file with the name of such a product that has no signature, or another signer, can be malware that hides behind a trusted name. It can also be an own script or tool, or a product that was sold to another company. Check whether the product is installed, and compare the hash with the vendor.";
            PopulateEvidence(match, processes.Concat(autoruns).ToList(), 6, f => IsUnsignedProduct(f) ? 0 : GetEntityValues(f, SecurityProductEntity).Any() ? 1 : 2,
                f => GetEntityValues(f, SecurityProductEntity).Any()
                    ? ProductTime(f) + " | Process/Executed | path=" + BoundedWindowsEvidence(FirstEntity(f, "Path")) +
                        " | product=" + BoundedWindowsEvidence(FirstEntity(f, SecurityProductEntity)) + " | sha256=" + BoundedWindowsEvidence(FirstEntity(f, "Hash"))
                    : ProductTime(f) + " | Autorun/Persist | registry=" + BoundedWindowsEvidence(FirstEntity(f, "RegistryKey")) +
                        " | command=" + BoundedWindowsEvidence(AutorunCommand(f)));
            AddHypothesis(result, "GH-HYP-SECPRODUCT", "Validate the security product", "Is this program really the security product that its name claims?",
                "Compare the file with the installed software, its signature and the hash that the vendor publishes.", new[] { match.Id }, new[] { "masquerading", "signature" });
            result.RuleMatches.Add(match);
        }

        private static bool IsUnsignedProduct(Fact fact)
        {
            return GetEntityValues(fact, SecurityProductEntity).Any(v => v.EndsWith(": " + UnsignedText, StringComparison.Ordinal));
        }

        private static string ProductTime(Fact fact)
        {
            return FactTimeMetadata.HasUsableTime(fact.Time) ? fact.Time.ToString("o") : "(time unavailable)";
        }
    }
}
