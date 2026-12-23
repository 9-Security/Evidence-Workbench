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
        private static byte[] SamFixture(bool dirty, bool corrupt)
        {
            var b = new SyntheticRegfBuilder { PrimarySequence = 11u, SecondarySequence = dirty ? 10u : 11u };
            var time = new DateTime(2025, 1, 2, 3, 4, 5, DateTimeKind.Utc);
            const string account = @"SAM\Domains\Account";
            const string marker = "NEVER_EXPORT";
            b.Root.EnsurePath(account, time).AddValue(SyntheticRegfValue.Sz("F", marker));
            for (int i = 0; i < 2; i++)
            {
                string user = i == 0 ? (dirty ? "carol" : "alice") : "guest";
                byte[] f = new byte[80], v = new byte[300];
                foreach (int p in new int[] { 8, 24, 32, 40 })
                    if (i == 0 || p != 8) BitConverter.GetBytes(time.AddDays(p).ToFileTimeUtc()).CopyTo(f, p);
                BitConverter.GetBytes(1000 + i).CopyTo(f, 48);
                f[56] = (byte)(20 + i);
                f[57] = 6;
                f[64] = 3;
                f[66] = 9;
                int pos = 0, entry = 12;
                foreach (string text in new[] { user, "Full Name", "memo" })
                {
                    v[entry] = (byte)pos;
                    v[entry + 4] = (byte)(text.Length * 2);
                    Encoding.Unicode.GetBytes(text).CopyTo(v, 204 + pos);
                    pos += text.Length * 2;
                    entry += 12;
                }
                Encoding.Unicode.GetBytes(marker).CopyTo(v, 260);
                if (corrupt && i == 0) v[36] = 250;
                var key = b.Root.EnsurePath(account + @"\Users\" + (1000 + i).ToString("X8"), time);
                foreach (string other in new[] { "ResetData", "UserPasswordHint", "SupplementalCredentials" })
                    key.AddValue(SyntheticRegfValue.Sz(other, marker));
                key.AddValue(SyntheticRegfValue.Binary("F", corrupt && i == 1 ? new byte[32] : f))
                   .AddValue(SyntheticRegfValue.Binary("V", v));
                b.Root.EnsurePath(account + @"\Users\Names\" + user, time);
            }
            var c = new byte[108];
            c[20] = c[40] = c[44] = 28;
            c[48] = 1;
            Encoding.Unicode.GetBytes("Administrators").CopyTo(c, 52);
            c[80] = 1;
            c[81] = c[87] = 5;
            c[88] = 21;
            BitConverter.GetBytes(1000).CopyTo(c, 104);
            b.Root.EnsurePath(@"SAM\Domains\Builtin\Aliases\00000220", time).AddValue(SyntheticRegfValue.Binary("C", c));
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
                var reads = new List<string>();
                TreeRegistryFacts.SamLookup = (path, name) => reads.Add(path + ":" + name);
                var store = new FactStore();
                TreeRegistryFacts.Load(data, store);
                if (reads.Count != 5 || reads.Any(r => !System.Text.RegularExpressions.Regex.IsMatch(r,
                    @"^SAM\\Domains\\(Account\\Users\\000003E[89]:[FV]|Builtin\\Aliases\\00000220:C)$")))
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
                foreach (string field in new[] { "alice", "Full Name", "memo", "...-1000", "Administrators", "LogonCount=9", "FailedLogonCount=3", "NORMAL", "AUTOLOCK" })
                    if (!logon.Details.Contains(field)) throw new Exception("SAM missing " + field);
                File.WriteAllBytes(file, SamFixture(false, true));
                store = new FactStore();
                TreeRegistryFacts.Load(data, store);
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
                    store.Facts.Count == 6 && !store.Facts.Any(f => f.Details.Contains("memo") || f.Details.Contains("guest"));
            }
            finally { TreeRegistryFacts.SamLookup = null; TryDeleteDir(root); }
        }
    }
}
#endif
