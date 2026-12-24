#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils.Regf;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static byte[] SamFixture(bool dirty, bool corrupt, bool untimed = false, bool redirect = false, bool invalidSid = false, string fault = "")
        {
            var b = new SyntheticRegfBuilder { PrimarySequence = 11u, SecondarySequence = dirty ? 10u : 11u };
            var time = new DateTime(2025, 1, 2, 3, 4, 5, DateTimeKind.Utc);
            const string account = @"SAM\Domains\Account";
            const string marker = "NEVER_EXPORT";
            b.Root.EnsurePath(account, time).AddValue(SyntheticRegfValue.Sz("F", marker));
            var domain = new byte[40];
            domain[16] = 1;
            domain[17] = (byte)(invalidSid ? 3 : 4);
            domain[23] = 5;
            domain[24] = 21;
            b.Root.EnsurePath(account, time).AddValue(SyntheticRegfValue.Binary("V", domain));
            for (int i = 0; i < 2; i++)
            {
                string user = i == 0 ? (dirty ? "carol" : "alice") : "guest";
                if (fault == "identity") user = "a;b";
                if (fault == "space") user = i == 0 ? " alice " : "alice";
                byte[] f = new byte[80], v = new byte[300];
                foreach (int p in new int[] { 8, 24, 32, 40 })
                    if (!untimed && (i == 0 || p != 8)) BitConverter.GetBytes(time.AddDays(p).ToFileTimeUtc()).CopyTo(f, p);
                BitConverter.GetBytes(1000 + i).CopyTo(f, 48);
                f[56] = (byte)(20 + i);
                f[57] = 6;
                f[64] = 3;
                f[66] = 9;
                v[4] = 12; // Security descriptor length
                int pos = 12, entry = 12;
                foreach (string text in new[] { user, "Full Name", "memo" })
                {
                    v[entry] = (byte)pos;
                    v[entry + 4] = (byte)(text.Length * 2);
                    Encoding.Unicode.GetBytes(text).CopyTo(v, 204 + pos);
                    pos = (pos + text.Length * 2 + 3) & ~3;
                    entry += 12;
                }
                Encoding.Unicode.GetBytes(marker).CopyTo(v, 260);
                v[0x9C] = v[0xA8] = 260 - 204;
                v[0xA0] = v[0xAC] = (byte)(marker.Length * 2);
                for (; entry <= 0x90; entry += 12) v[entry] = (byte)pos;
                if (fault == "forged") { v[40] = 36; v[48] = 80; }
                if (fault == "full") v[228] = 1;
                if (fault == "comment") v[248] = 1;
                if (fault == "overrun") v[40] = 40;
                if (fault == "nul") v[216] = 0;
                if (fault == "control") v[216] = 1;
                if (fault == "surrogate") v[217] = 0xd8;
                if (redirect) v[12] = 56;
                if (corrupt && i == 0) v[36] = 250;
                var key = b.Root.EnsurePath(account + @"\Users\" + (1000 + i).ToString("X8"), time);
                foreach (string other in new[] { "ResetData", "UserPasswordHint", "SupplementalCredentials" })
                    key.AddValue(SyntheticRegfValue.Sz(other, marker));
                key.AddValue(SyntheticRegfValue.Binary("F", ((corrupt && i == 1) || (fault == "badFirst" && i == 0)) ? new byte[32] : f))
                   .AddValue(SyntheticRegfValue.Binary("V", v));
                if ((fault == "duplicate" || fault == "badFirst" || fault == "badLast") && i == 0)
                    b.Root.EnsurePath(account + @"\Users").AddSubkey("000003e8")
                        .AddValue(SyntheticRegfValue.Binary("F", fault == "badLast" ? new byte[32] : f)).AddValue(SyntheticRegfValue.Binary("V", v));
                if (fault == "first" || fault == "last")
                {
                    var names = b.Root.EnsurePath(account + @"\Users\Names");
                    foreach (bool match in new[] { fault == "first", fault != "first" })
                        names.AddSubkey(match ? user : user.ToUpperInvariant(), lastWritten: time)
                            .AddValue(new SyntheticRegfValue { Name = "", Type = (RegfValueType)(match ? 1000 + i : 42), Data = new byte[0] });
                    continue;
                }
                if (!untimed && fault != "missing") b.Root.EnsurePath(account + @"\Users\Names\" + user.Replace(';', ','), time)
                    .AddValue(new SyntheticRegfValue { Name = fault == "literal" ? "(Default)" : "", Type = (RegfValueType)(fault == "rid" ? 42 : 1000 + i), Data = new byte[0] });
            }
            if (fault == "noAliases") return b.Build();
            var rootAliases = b.Root.EnsurePath(@"SAM\Domains\Builtin\Aliases");
            if (fault == "emptyAliases") return b.Build();
            var c = new byte[108];
            c[20] = c[40] = c[44] = 28;
            if (fault == "overlap") c[20] = 30;
            c[48] = 1;
            Encoding.Unicode.GetBytes("Administrators").CopyTo(c, 52);
            c[80] = 1;
            c[81] = c[87] = 5;
            c[88] = 21;
            BitConverter.GetBytes(1000).CopyTo(c, 104);
            b.Root.EnsurePath(@"SAM\Domains\Builtin\Aliases\0000022b", time).AddValue(SyntheticRegfValue.Binary("C", c));
            if (fault == "duplicate" || fault == "badHex")
                rootAliases.AddSubkey(fault == "duplicate" ? "0000022B" : "000002ZZ", lastWritten: time)
                    .AddValue(SyntheticRegfValue.Binary("C", c));
            if (fault == "extra" || fault == "cap")
            {
                var aliases = b.Root.EnsurePath(@"SAM\Domains\Builtin\Aliases");
                aliases.AddSubkey("Members");
                aliases.AddSubkey("Names");
                aliases.AddSubkey("Other");
                if (fault == "cap")
                    for (int j = 4; j < 10000; j++) aliases.AddSubkey("skip" + j);
                aliases.AddSubkey("0000023D", lastWritten: time).AddValue(SyntheticRegfValue.Binary("C", c));
            }
            return b.Build();
        }

        private static bool TreeSam_Accounts()
        {
            string root = CreateTempDir("TreeSam_");
            try
            {
                var files = new List<EvidenceFile>();
                foreach (string rel in new[] { "C/$MFT", "C/Windows/System32/config/RegBack/SAM", "C/Windows/System32/config/SAM" })
                    files.Add(new EvidenceFile { RelPath = rel });
                var tree = WindowsTreeIntake.Inspect(root, files, new List<string>());
                if (tree == null || tree.SamHiveOriginalPath != files[2].RelPath) throw new Exception("SAM intake");
                string file = tree.SamHivePath = Path.Combine(root, "SAM");
                byte[] before = SamFixture(true, false), after = SamFixture(false, false);
                File.WriteAllBytes(file, before);
                File.WriteAllBytes(file + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(
                    10u, 10u, 4096, SyntheticRegfLogBuilder.DiffHivesToEntry(10u, before, after)));
                File.WriteAllBytes(file + ".LOG", new byte[512]);
                File.WriteAllBytes(file + ".LOG2", new byte[4096]);
                var data = new CaseData { WindowsTree = tree, ExtractPath = root };
                var paths = CaseManager.EnumerateFactStoreSourcePaths(data, null, null).ToList();
                if (!paths.Contains(file + ".LOG") || !paths.Contains(file + ".LOG2") || !paths.Contains(file) || !paths.Contains(file + ".LOG1")) throw new Exception("SAM paths");
                var manifest = FactStoreBuildCoordinator.BuildInputManifest(data);
                foreach (string suffix in new[] { "", ".LOG", ".LOG1", ".LOG2" })
                    if (!manifest.Any(m => m.FullPath == file + suffix)) throw new Exception("SAM cache " + suffix);
                if (FactStoreBuildCoordinator.BuildConfigFingerprint(data, 15) ==
                    FactStoreBuildCoordinator.BuildConfigFingerprint(data)) throw new Exception("SAM cache revision");
                var limited = new FactStore();
                bool wholeRead = false;
                RegfValue.WholeValueRead = () => wholeRead = true;
                var touched = new List<string>();
                TreeRegistryFacts.SamLookup = (path, name) => touched.Add(name);
                TreeRegistryFacts.LoadSamWithBudgetForTest(file, limited, 2);
                if (limited.Facts.Count != 2 || !touched.SequenceEqual(new[] { "V", "F", "V" }))
                    throw new Exception("SAM budget");
                var ranges = new List<string>();
                RegfValue.RangeRead = (name, start, count) => ranges.Add(name + start + "/" + count);
                var reads = new List<string>();
                TreeRegistryFacts.SamLookup = (path, name) => reads.Add(path + ":" + name);
                var store = new FactStore();
                TreeRegistryFacts.Load(data, store);
                const string accountReads = ",F0/80,V0/8,V12/8,V24/8,V36/8,V48/8,V60/8,V72/8,V84/8,V96/8,V108/8,V120/8,V132/8,V144/8,V216/10,V228/18,V248/8";
                if (string.Join(",", ranges) != "V16/24" + accountReads + accountReads + ",C40/12,C16/8,C52/28,C80/8,C88/20")
                    throw new Exception(string.Join(",", ranges));
                if (reads.Count != 6 || reads.Any(r => !System.Text.RegularExpressions.Regex.IsMatch(r,
                    @"^SAM\\Domains\\(Account:V|Account\\Users\\000003E[89]:[FV]|Builtin\\Aliases\\0000022B:C)$")))
                    throw new Exception("SAM allowlist " + reads.Count);
                if (store.Facts.Count != 10 || store.NormalizationIncomplete ||
                    !store.Facts.Any(f => f.Action == "GroupMembership" && f.Details.Contains("S-1-5-21-0-0-0-1000")) ||
                    !store.Facts.Any(f => f.Details.Contains("ACCOUNTDISABLE")) ||
                    store.Facts.Any(f => (f.Details + f.RawRef + f.ParserNote).Contains("NEVER_EXPORT")) ||
                    data.LoadWarnings.Any(w => w.Contains("NEVER_EXPORT")))
                    throw new Exception("SAM facts " + store.Facts.Count + " " + string.Join(" ", data.LoadWarnings));
                var expected = new DateTime(2025, 1, 2, 3, 4, 5, DateTimeKind.Utc);
                var actions = new[] { "AccountCreated", "LastLogon", "PasswordLastSet", "AccountExpires", "LastFailedLogon" };
                int[] days = { 0, 8, 24, 32, 40 };
                for (int i = 0; i < days.Length; i++)
                    if (!store.Facts.Any(f => f.Action == actions[i] && f.Time == expected.AddDays(days[i]) &&
                        f.Details.Contains("User=alice"))) throw new Exception("SAM timestamp " + actions[i]);
                var logon = store.Facts.Single(f => f.Action == "LastLogon");
                foreach (string field in new[] { "alice", "Full Name", "memo", "SID=S-1-5-21-0-0-0-1000", "LogonCount=9", "FailedLogonCount=3", "NORMAL", "AUTOLOCK" })
                    if (!logon.Details.Contains(field)) throw new Exception("SAM missing " + field);
                if (logon.Details.Contains("Administrators"))
                    throw new Exception("RID collision");
                var member = store.Facts.Single(f => f.Action == "GroupMembership");
                const string sid = "S-1-5-21-0-0-0-1000";
                if (!member.Details.Contains("not when this member was added") ||
                    !member.EntityRefs.Any(e => e.Type == "User" && e.Value == "alice") ||
                    !logon.EntityRefs.Any(e => e.Type == "UserSid" && e.Value == sid))
                    throw new Exception("SAM account link");
                var observed = CreateFact("Observed", expected, "EventLog:Security", "Logon", "User", @"DOMAIN\other", "UserSid", sid);
                var cases = new[] { CreateSyntheticCase("Host", logon, member, observed) };
                var options = new SharedEntityPivotOptions { MaxResults = 10 };
                var first = InvestigationGraphBuilder.Build(cases, "User", @"DOMAIN\other", options);
                var bridge = first.Single(e => e.RelatedType == "UserSid" && e.DisplayValue == sid);
                if (!InvestigationGraphBuilder.Build(cases, bridge.RelatedType, bridge.DisplayValue, options)
                    .Any(e => e.RelatedType == "GroupName" && e.DisplayValue == "Administrators") ||
                    !InvestigationGraphBuilder.Build(cases, "User", "alice", options).Any(e => e.RelatedType == "RegistryKey"))
                    throw new Exception("SAM graph");
                var json = new StringWriter();
                if (ParserCli.Run("sam", file, json) != 0 || !json.ToString().Contains("alice") ||
                    json.ToString().Contains("NEVER_EXPORT")) throw new Exception("SAM CLI " + json);
                foreach (string fault in new[] { "space", "full", "comment", "duplicate", "badFirst", "badLast" })
                {
                    File.WriteAllBytes(file, SamFixture(false, false, fault: fault));
                    store = new FactStore();
                    TreeRegistryFacts.Load(data, store);
                    if (!store.NormalizationIncomplete) throw new Exception("SAM incomplete " + fault);
                    if (fault == "space")
                    {
                        if (store.Facts.Count != 9 || !store.Facts.Any(f => f.Details.Contains("User= alice ;")) ||
                            store.Facts.Any(f => !f.Details.Contains("RID=1001") && f.EntityRefs.Any(e => e.Type == "User")))
                            throw new Exception("SAM whitespace");
                        continue;
                    }
                    if ((fault == "full" || fault == "comment") &&
                        !store.Facts.Any(f => f.Details.Contains(fault == "full" ? "FullName=; Comment=memo" : "FullName=Full Name; Comment=;") &&
                            f.EntityRefs.Any(e => e.Type == "User" && e.Value == "alice"))) throw new Exception("SAM " + fault);
                    if (store.Facts.Count != 10 ||
                        store.Facts.Count(f => f.Action == "LastLogon") != 1) throw new Exception("SAM duplicate RID");
                }
                foreach (string scenario in new[] { "overlap", "noAliases", "emptyAliases", "duplicate", "badHex" })
                {
                    File.WriteAllBytes(file, SamFixture(false, false, fault: scenario));
                    store = new FactStore();
                    ranges.Clear();
                    reads.Clear();
                    data.LoadWarnings.Clear();
                    TreeRegistryFacts.Load(data, store);
                    bool incomplete = scenario != "emptyAliases";
                    if (store.NormalizationIncomplete != incomplete ||
                        data.LoadWarnings.Any(w => w.StartsWith("SAM:")) != incomplete ||
                        store.Facts.Count(f => f.Action == "GroupMembership") !=
                            (scenario == "duplicate" || scenario == "badHex" ? 1 : 0) ||
                        ranges.Contains("C52/30") || reads.Any(r => r.Contains("000002ZZ")))
                        throw new Exception("SAM alias " + scenario);
                }
                foreach (string scenario in new[] { "extra", "cap" })
                {
                    File.WriteAllBytes(file, SamFixture(false, false, fault: scenario));
                    store = new FactStore();
                    TreeRegistryFacts.Load(data, store);
                    if (store.NormalizationIncomplete != (scenario == "cap") ||
                        store.Facts.Count(f => f.Action == "GroupMembership" && f.Details.Contains("GroupRID=573;")) !=
                            (scenario == "cap" ? 0 : 1)) throw new Exception("SAM alias " + scenario);
                }
                foreach (string fault in new[] { "missing", "literal", "forged", "overrun", "identity", "nul", "control", "surrogate", "rid", "first", "last" })
                {
                    File.WriteAllBytes(file, SamFixture(false, false, fault: fault));
                    ranges.Clear();
                    store = new FactStore();
                    TreeRegistryFacts.Load(data, store);
                    if ((fault == "first" || fault == "last") &&
                        store.Facts.Any(f => !f.EntityRefs.Any(e => e.Type == "UserSid")))
                        throw new Exception("SAM ambiguous SID");
                    string headers = ",F0/80,V0/8,V12/8,V24/8,V36/8,V48/8" + (fault == "forged" ? ",V60/8" : "");
                    if ((fault == "overrun" || fault == "forged") && string.Join(",", ranges) !=
                        "V16/24" + headers + headers + ",C40/12,C16/8,C52/28,C80/8,C88/20")
                        throw new Exception("SAM comment bounds");
                    if (!store.NormalizationIncomplete || store.Facts.Count != 8 || store.Facts.Any(f => f.Action == "AccountCreated") ||
                        (fault != "missing" && fault != "literal" && (
                            store.Facts.Any(f => f.EntityRefs.Any(e => e.Type == "User")))))
                        throw new Exception("SAM " + fault);
                    json = new StringWriter();
                    if (ParserCli.Run("sam", file, json) != 1 || json.ToString().Contains("NEVER_EXPORT") ||
                        data.LoadWarnings.Any(w => w.Contains("NEVER_EXPORT"))) throw new Exception("SAM output " + fault);
                }
                File.WriteAllBytes(file, SamFixture(false, false, invalidSid: true));
                store = new FactStore();
                TreeRegistryFacts.Load(data, store);
                if (!store.NormalizationIncomplete || data.LoadWarnings.Count(w => w.StartsWith("SAM:")) != 1 ||
                    store.Facts.Count != 10 || store.Facts.Any(f => f.EntityRefs.Any(e =>
                        e.Type == (f.Action == "GroupMembership" ? "User" : "UserSid"))))
                    throw new Exception("SAM invalid domain");
                File.WriteAllBytes(file, SamFixture(false, false, true));
                store = new FactStore();
                TreeRegistryFacts.Load(data, store);
                if (!store.NormalizationIncomplete || store.Facts.Count(f => f.Action == "Account" && f.FallbackUsed &&
                    f.Time == DateTime.MinValue) != 2) throw new Exception("SAM untimed");
                File.WriteAllBytes(file, SamFixture(false, false, false, true));
                ranges.Clear();
                data.LoadWarnings.Clear();
                store = new FactStore();
                TreeRegistryFacts.Load(data, store);
                if (!store.NormalizationIncomplete || data.LoadWarnings.Count(w => w.StartsWith("SAM:")) != 1 ||
                    ranges.Any(r => r.StartsWith("V") && r != "V16/24" && r != "V0/8" && r != "V12/8") ||
                    store.Facts.Any(f => f.Details.Contains("NEVER"))) throw new Exception("SAM redirect");
                foreach (string suffix in new[] { "", ".LOG", ".LOG1", ".LOG2" })
                {
                    var target = new CaseData();
                    FactStoreBuildCoordinator.ApplyNormalizationWarnings(target, data.LoadWarnings,
                        manifest.Where(m => m.FullPath == file + suffix));
                    if (target.LoadWarnings.Any(w => w.StartsWith("SAM:"))) throw new Exception("SAM stale warning " + suffix);
                }
                File.WriteAllBytes(file, SamFixture(false, true));
                store = new FactStore();
                TreeRegistryFacts.Load(data, store);
                if (wholeRead) throw new Exception("SAM whole value read");
                var big = new SyntheticRegfBuilder { MinorVersion = 5 };
                byte[] bytes = new byte[18000];
                bytes[16343] = 7;
                bytes[16344] = 8;
                big.Root.EnsurePath("Example").AddValue(SyntheticRegfValue.Binary("Range", bytes));
                RegfHive hive;
                string error;
                RegfOpenStatus status;
                if (!RegfHive.TryOpen(big.WriteTo(Path.Combine(root, "Ranges")), out hive, out status, out error)) return false;
                using (hive)
                {
                    RegfKey key;
                    RegfValue value;
                    if (!hive.TryOpenKey("Example", out key) || !key.TryFindValue("Range", out value) ||
                        !value.ReadRange(16343, 2).SequenceEqual(new byte[] { 7, 8 }) ||
                        value.ReadRange(17999, 2) != null) return false;
                }
                return store.NormalizationIncomplete && data.LoadWarnings.Any(w => w.StartsWith("SAM:")) &&
                    store.Facts.Count == 5 && !store.Facts.Any(f => f.Details.Contains("memo") || f.Details.Contains("guest"));
            }
            finally { RegfValue.WholeValueRead = null; RegfValue.RangeRead = null; TreeRegistryFacts.SamLookup = null; TryDeleteDir(root); }
        }
    }
}
#endif
