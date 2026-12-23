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

        internal static void LoadSamWithBudgetForTest(string file, FactStore store, int limit)
        {
            var loader = new TreeRegistryFacts { _factsLeft = limit };
            loader.LoadSam(file, file, store);
        }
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

        private bool SamStrings(RegfValue value, bool account, out string[] fields)
        {
            int origin = account ? 0xcc : 0x34;
            fields = account ? new[] { "", "", "" } : new[] { "" };
            if (value == null || value.DataLength < origin) return false;
            int[] offsets = new int[fields.Length], lengths = new int[fields.Length];
            int end = 0;
            if (account)
            {
                // V starts with a security descriptor. Only read its table entry.
                byte[] sd = value.ReadRange(0, 8);
                if (sd == null || BitConverter.ToInt32(sd, 0) != 0) return false;
                end = BitConverter.ToInt32(sd, 4);
                if (end < 0 || (end & 1) != 0 || end > value.DataLength - origin) return false;
            }
            // Validate the entire descriptor chain before touching any string bytes.
            for (int i = 0; i < fields.Length; i++)
            {
                byte[] pair = value.ReadRange(account ? 12 + 12 * i : 16, 8);
                if (pair == null) return false;
                int start = offsets[i] = BitConverter.ToInt32(pair, 0);
                int len = lengths[i] = BitConverter.ToInt32(pair, 4);
                if (start < 0 || len < 0 || ((start | len) & 1) != 0 ||
                    start > value.DataLength - origin - len ||
                    (account && start != ((end + 3) & ~3))) return false;
                end = start + len;
            }
            for (int i = 0; i < fields.Length; i++)
            {
                if (lengths[i] == 0) continue;
                byte[] text = value.ReadRange(origin + offsets[i], Math.Min(lengths[i], 512));
                if (text == null) return false;
                fields[i] = ShellItemHelpers.BoundAndSanitize(Encoding.Unicode.GetString(text), 256).Replace(';', ',');
            }
            return true;
        }

        private bool SamStop(string file)
        {
            if (!IsBudgetExhausted(false)) return false;
            NoteBudgetStop(file, false);
            _samIncomplete = true;
            return true;
        }

        private void SamFact(FactStore store, string file, string path, DateTime time,
            string action, string details, string user, bool approximate, string group = null, string sid = null)
        {
            bool untimed = !FactTimeMetadata.HasUsableTime(time);
            if (untimed && action != "Account" && sid == null) return;
            if (untimed) { time = DateTime.MinValue; _samIncomplete = true; }
            var fact = new Fact("TreeSAM_" + (++_samSeq), time, "SAM", action);
            FactTimeMetadata.Apply(fact, FactTimeMetadata.MetadataTimeKind,
                approximate ? FactTimeMetadata.LowConfidence : FactTimeMetadata.MediumConfidence);
            fact.SourceFile = file;
            fact.RawRef = ShellItemHelpers.BoundAndSanitize(file + "#" + path, MaxRawRefChars);
            fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
            if (untimed)
            {
                fact.FallbackUsed = true;
                FactTimeMetadata.Apply(fact, FactTimeMetadata.UnknownTimeKind, FactTimeMetadata.UnknownConfidence);
                AppendParserNote(fact, "No usable timestamp.");
            }
            else if (approximate) AppendParserNote(fact, "Approximate time from registry key LastWritten.");
            if (!string.IsNullOrEmpty(user)) fact.AddEntity("User", user);
            if (sid != null) fact.AddEntity("UserSid", sid);
            if (!string.IsNullOrEmpty(group)) fact.AddEntity("GroupName", group);
            fact.AddEntity("RegistryKey", path);
            fact.Details = details;
            if (!TryEmitFact(file, fact, store, false)) _samIncomplete = true;
        }

        private void ReadAlias(RegfKey key, string path, uint alias, ref int members,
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
            string[] fields;
            if (!SamStrings(c, false, out fields) || fields[0].Length == 0) _samIncomplete = true;
            string group = fields[0];
            int pos = start + 0x34;
            for (int i = 0; i < count; i++)
            {
                if (members >= 10000 || size < 8 || IsBudgetExhausted(false))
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
                members++;
                SamFact(store, file, path, key.LastWritten, "GroupMembership",
                    "Group=" + group + "; GroupRID=" + alias + "; MemberSID=" + sid, null, true, group, sid);
                if (SamStop(file)) return;
            }
            if (size != 0) _samIncomplete = true;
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
                int members = 0;
                RegfKey key;
                foreach (uint alias in new uint[] { 0x220, 0x22b, 0x227, 0x221 })
                {
                    if (SamStop(original)) break;
                    string path = AliasesPath + "\\" + alias.ToString("X8");
                    if (hive.TryOpenKey(path, out key)) ReadAlias(key, path, alias, ref members, store, original);
                }
                if (!SamStop(original))
                {
                    if (hive.TryOpenKey(UsersPath, out key)) ReadUsers(key, original, store);
                    else _samIncomplete = true;
                }
                if (hive.IsStopped || hive.DiagnosticsTruncated || hive.CorruptEntriesSkipped != 0 || hive.OversizedValuesSkipped != 0 ||
                    hive.SubkeyLimitKeys != 0 || hive.ValueLimitKeys != 0 || hive.ValueDataLimitKeys != 0)
                    _samIncomplete = true;
                RecordHiveDiagnostics(hive, original);
            }
        }

        private IEnumerable<RegfKey> SamChildren(RegfKey parent, int limit, string file)
        {
            int skipped;
            uint[] offsets = parent.ReadSubkeyOffsets(limit, out skipped);
            if (skipped != 0) _samIncomplete = true;
            foreach (uint offset in offsets)
            {
                if (SamStop(file)) yield break;
                RegfKey child;
                if (parent.TryOpenChildByOffset(offset, out child)) yield return child;
                else _samIncomplete = true;
            }
        }

        private void ReadUsers(RegfKey users, string file, FactStore store)
        {
            RegfKey names;
            var times = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
            if (users.TryOpenSubkey("Names", out names))
                foreach (var name in SamChildren(names, 10000, file)) times[name.Name] = name.LastWritten;
            int count = 0;
            foreach (var key in SamChildren(users, 10001, file))
            {
                string hex = key.Name;
                if (string.Equals(hex, "Names", StringComparison.OrdinalIgnoreCase)) continue;
                if (++count > 10000) { _samIncomplete = true; break; }
                uint rid;
                if (hex.Length != 8 || !uint.TryParse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out rid))
                { _samIncomplete = true; continue; }
                string path = UsersPath + "\\" + hex;
                var fixedValue = SamValue(key, path, "F");
                byte[] f = fixedValue == null ? null : fixedValue.ReadRange(0, 0x50);
                if (f == null || BitConverter.ToUInt32(f, 0x30) != rid) { _samIncomplete = true; continue; }
                var v = SamValue(key, path, "V");
                string[] fields;
                if (!SamStrings(v, true, out fields))
                {
                    fields = new[] { "", "", "" };
                    _samIncomplete = true;
                }
                string user = fields[0];
                ushort flags = BitConverter.ToUInt16(f, 56);
                string details = "User=" + user + "; FullName=" + fields[1] +
                    "; Comment=" + fields[2] + "; RID=" + rid + "; SID=...-" + rid +
                    "; ACB=0x" + flags.ToString("X4") + " " + (SamFlags)(flags & 0x615) +
                    "; LogonCount=" + BitConverter.ToUInt16(f, 66) + "; FailedLogonCount=" + BitConverter.ToUInt16(f, 64);
                int before = _samSeq;
                DateTime created;
                if (user.Length != 0 && times.TryGetValue(user, out created))
                {
                    SamFact(store, file, UsersPath + "\\Names\\" + user, created, "AccountCreated", details, user, true);
                    if (SamStop(file)) return;
                }
                string[] actions = { "LastLogon", "PasswordLastSet", "AccountExpires", "LastFailedLogon" };
                int index = 0;
                foreach (int offset in new int[] { 8, 24, 32, 40 })
                {
                    long ticks = BitConverter.ToInt64(f, offset);
                    string action = actions[index++];
                    if (ticks > 0 && ticks < DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc).ToFileTimeUtc())
                    {
                        SamFact(store, file, path + "\\F", DateTime.FromFileTimeUtc(ticks), action, details, user, false);
                        if (SamStop(file)) return;
                    }
                }
                if (_samSeq == before)
                {
                    SamFact(store, file, path, DateTime.MinValue, "Account", details, user, false);
                    if (SamStop(file)) return;
                }
            }
        }
    }
}
