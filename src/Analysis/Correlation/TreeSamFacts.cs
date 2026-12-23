using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils.Regf;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Analysis.Correlation
{
    internal sealed partial class TreeRegistryFacts
    {
        private const string SamWarning = "SAM: invalid or incomplete records encountered; facts may be incomplete.";
        private const string UsersPath = @"SAM\Domains\Account\Users";
        private const string AliasesPath = @"SAM\Domains\Builtin\Aliases";
        private bool _samIncomplete;
        private int _samSeq;
#if INCLUDE_TESTS
        internal static Action<string, string> SamLookup;
#endif
        private RegfValue SamValue(RegfKey key, string path, string name)
        {
#if INCLUDE_TESTS
            if (SamLookup != null) SamLookup(path, name);
#endif
            RegfValue value;
            uint rid;
            if (key != null && key.Name.Length == 8 &&
                uint.TryParse(key.Name, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out rid) &&
                ((path == UsersPath + "\\" + key.Name && (name == "F" || name == "V")) ||
                 (path == AliasesPath + "\\" + key.Name && name == "C")) &&
                key.TryFindValue(name, out value))
                return value;
            _samIncomplete = true;
            return null;
        }

        private string SamString(RegfValue value, int entry, int origin)
        {
            if (value == null) return "";
            byte[] pair = value.ReadRange(entry, 8);
            if (pair != null)
            {
                int offset = BitConverter.ToInt32(pair, 0);
                int length = BitConverter.ToInt32(pair, 4);
                if (value.DataLength >= origin && offset >= 0 && length >= 0 && ((offset | length) & 1) == 0 &&
                    offset <= value.DataLength - origin - length)
                {
                    if (length == 0) return "";
                    byte[] text = value.ReadRange(origin + offset, Math.Min(length, 512));
                    if (text != null)
                        return ShellItemHelpers.BoundAndSanitize(Encoding.Unicode.GetString(text), 256).Replace(';', ',');
                }
            }
            _samIncomplete = true;
            return "";
        }

        private void SamFact(FactStore store, string file, string path, DateTime time,
            string action, string details, string user, bool approximate)
        {
            if (time <= DateTime.FromFileTimeUtc(0) || time == DateTime.MaxValue) return;
            var fact = new Fact("TreeSAM_" + (++_samSeq), time, "SAM", action);
            FactTimeMetadata.Apply(fact, FactTimeMetadata.MetadataTimeKind,
                approximate ? FactTimeMetadata.LowConfidence : FactTimeMetadata.MediumConfidence);
            fact.SourceFile = file;
            fact.RawRef = ShellItemHelpers.BoundAndSanitize(file + "#" + path, MaxRawRefChars);
            fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
            if (approximate) AppendParserNote(fact, "Approximate time from registry key LastWritten.");
            if (!string.IsNullOrEmpty(user)) fact.AddEntity("User", user);
            fact.Details = details;
            if (!TryEmitFact(file, fact, store, false)) _samIncomplete = true;
        }

        private sealed class SamMember
        {
            internal string Domain, Rid, Group;
        }

        private void ReadAlias(RegfKey key, string path, uint alias, List<SamMember> members,
            FactStore store, string file)
        {
            var c = SamValue(key, path, "C");
            byte[] table = c == null ? null : c.ReadRange(0x28, 12);
            if (table == null) { _samIncomplete = true; return; }
            int start = BitConverter.ToInt32(table, 0);
            int size = BitConverter.ToInt32(table, 4);
            int count = BitConverter.ToInt32(table, 8);
            if (c.DataLength < 0x34 || start < 0 || size < 0 || start > c.DataLength - 0x34 - size ||
                count < 0 || count > size / 8)
            { _samIncomplete = true; return; }
            string group = SamString(c, 0x10, 0x34);
            if (group.Length == 0) group = "Alias-" + alias;
            int pos = start + 0x34;
            for (int i = 0; i < count; i++)
            {
                if (members.Count >= 10000 || size < 8 || IsBudgetExhausted(false))
                { _samIncomplete = true; return; }
                byte[] head = c.ReadRange(pos, 8);
                if (head == null || head[0] != 1 || head[1] > 15 || size < 8 + head[1] * 4)
                { _samIncomplete = true; return; }
                long authority = 0;
                for (int j = 2; j < 8; j++) authority = authority * 256 + head[j];
                string sid = "S-1-" + authority;
                int n = head[1] * 4;
                byte[] subs = c.ReadRange(pos + 8, n);
                if (subs == null) { _samIncomplete = true; return; }
                for (int j = 0; j < n; j += 4) sid += "-" + BitConverter.ToUInt32(subs, j);
                pos += 8 + n;
                size -= 8 + n;
                int split = sid.LastIndexOf('-');
                members.Add(new SamMember {
                    Domain = n == 20 && sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) ? sid.Substring(0, split) : null,
                    Rid = sid.Substring(split + 1), Group = group });
                if (alias == 0x220 || alias == 0x22b)
                    SamFact(store, file, path, key.LastWritten, "GroupMembership",
                        "Group=" + group + "; GroupRID=" + alias + "; MemberSID=" + sid, null, true);
            }
            if (size != 0) _samIncomplete = true;
        }

        private Dictionary<string, List<string>> SamGroups(RegfHive hive, FactStore store, string file)
        {
            var members = new List<SamMember>();
            foreach (uint alias in new uint[] { 0x220, 0x22b, 0x227, 0x221 })
            {
                string path = AliasesPath + "\\" + alias.ToString("X8");
                RegfKey key;
                if (hive.TryOpenKey(path, out key)) ReadAlias(key, path, alias, members, store, file);
            }
            var counts = new Dictionary<string, int>();
            foreach (var m in members)
            {
                if (m.Domain == null) continue;
                int count;
                counts.TryGetValue(m.Domain, out count);
                counts[m.Domain] = count + 1;
            }
            int best = 0;
            string domain = null;
            foreach (var pair in counts)
            {
                if (pair.Value == best) domain = null;
                if (pair.Value > best) { domain = pair.Key; best = pair.Value; }
            }
            var groups = new Dictionary<string, List<string>>();
            foreach (var m in members)
            {
                if (domain == null || domain != m.Domain) continue;
                List<string> names;
                if (!groups.TryGetValue(m.Rid, out names)) groups[m.Rid] = names = new List<string>();
                if (!names.Contains(m.Group)) names.Add(m.Group);
            }
            return groups;
        }

        [Flags]
        private enum SamFlags : ushort
        {
            ACCOUNTDISABLE = 1, PWNOTREQ = 4, NORMAL = 16, DONT_EXPIRE_PASSWORD = 512, AUTOLOCK = 1024
        }

        private void LoadSam(string file, string original, FactStore store)
        {
            RegfHive hive;
            if (!TryOpenHive(file, original, out hive)) { _samIncomplete = true; return; }
            using (hive)
            {
                var groups = SamGroups(hive, store, original);
                RegfKey users;
                if (hive.TryOpenKey(UsersPath, out users))
                    ReadUsers(users, groups, original, store);
                else _samIncomplete = true;
                if (hive.IsStopped || hive.DiagnosticsTruncated || hive.CorruptEntriesSkipped != 0 || hive.OversizedValuesSkipped != 0 ||
                    hive.SubkeyLimitKeys != 0 || hive.ValueLimitKeys != 0 || hive.ValueDataLimitKeys != 0)
                    _samIncomplete = true;
                RecordHiveDiagnostics(hive, original);
            }
        }

        private void ReadUsers(RegfKey users, Dictionary<string, List<string>> groups, string file, FactStore store)
        {
            RegfKey names;
            users.TryOpenSubkey("Names", out names);
            int count = 0;
            foreach (string hex in users.GetSubkeyNames())
            {
                if (string.Equals(hex, "Names", StringComparison.OrdinalIgnoreCase)) continue;
                if (++count > 10000 || IsBudgetExhausted(false)) { _samIncomplete = true; break; }
                uint rid;
                RegfKey key;
                if (hex.Length != 8 || !uint.TryParse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out rid) ||
                    !users.TryOpenSubkey(hex, out key)) { _samIncomplete = true; continue; }
                string path = UsersPath + "\\" + hex;
                var fixedValue = SamValue(key, path, "F");
                byte[] f = fixedValue == null ? null : fixedValue.ReadRange(0, 0x50);
                if (f == null || BitConverter.ToUInt32(f, 0x30) != rid) { _samIncomplete = true; continue; }
                var v = SamValue(key, path, "V");
                string user = SamString(v, 0x0c, 0xcc);
                ushort flags = BitConverter.ToUInt16(f, 56);
                List<string> membership;
                string details = "User=" + user + "; FullName=" + SamString(v, 0x18, 0xcc) +
                    "; Comment=" + SamString(v, 0x24, 0xcc) + "; RID=" + rid + "; SID=...-" + rid +
                    "; ACB=0x" + flags.ToString("X4") + " " + (SamFlags)(flags & 0x615) +
                    "; LogonCount=" + BitConverter.ToUInt16(f, 66) + "; FailedLogonCount=" + BitConverter.ToUInt16(f, 64) +
                    "; Groups(inferred)=" + (groups.TryGetValue(rid.ToString(), out membership) ? string.Join(", ", membership) : "");
                RegfKey name;
                if (names != null && user.Length != 0 && names.TryOpenSubkey(user, out name))
                    SamFact(store, file, UsersPath + "\\Names\\" + user, name.LastWritten, "AccountCreated", details, user, true);
                string[] actions = { "LastLogon", "PasswordLastSet", "AccountExpires", "LastFailedLogon" };
                int index = 0;
                foreach (int offset in new int[] { 8, 24, 32, 40 })
                {
                    long ticks = BitConverter.ToInt64(f, offset);
                    string action = actions[index++];
                    if (ticks > 0 && ticks < DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc).ToFileTimeUtc())
                        SamFact(store, file, path + "\\F", DateTime.FromFileTimeUtc(ticks), action, details, user, false);
                }
            }
        }
    }
}
