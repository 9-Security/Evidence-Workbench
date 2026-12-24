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
        private const string AccountPath = @"SAM\Domains\Account";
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
            if (path == AccountPath && name == "V" && key.TryFindValue(name, out value)) return value;
            if (key != null && key.Name.Length == 8 &&
                uint.TryParse(key.Name, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out rid) &&
                ((path == UsersPath + "\\" + key.Name && (name == "F" || name == "V")) ||
                 (string.Equals(path, AliasesPath + "\\" + key.Name, StringComparison.OrdinalIgnoreCase) && name == "C")) &&
                key.TryFindValue(name, out value))
                return value;
            _samIncomplete = true;
            return null;
        }

        private static readonly Encoding SamUnicode = new UnicodeEncoding(false, false, true);

        private static string SamDisplay(string text)
        {
            return ShellItemHelpers.BoundAndSanitize(text, 256).Replace(';', ',');
        }

        private bool SamStrings(RegfValue value, bool account, out string[] fields, int memberStart = int.MaxValue)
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
                if (start < 0 || len < 0 || len > (account && i == 0 ? 40 : 512) || ((start | len) & 1) != 0 ||
                    start > value.DataLength - origin - len ||
                    (account && start != ((end + 3) & ~3))) return false;
                end = start + len;
                if (!account && end > memberStart) return false;
            }
            if (account)
            {
                // Validate successor metadata only. Stop before the credential descriptors.
                for (int entry = 0x30; entry <= 0x90; entry += 12)
                {
                    byte[] pair = value.ReadRange(entry, 8);
                    if (pair == null) return false;
                    int start = BitConverter.ToInt32(pair, 0);
                    int len = BitConverter.ToInt32(pair, 4);
                    // Logon hours may use a 168-bit weekly bitmap.
                    if (entry == 0x84 && len != 0 && len != 21) return false;
                    if (start != ((end + 3) & ~3) || len < 0 ||
                        (entry != 0x84 && (len & 1) != 0) || start > value.DataLength - origin - len) return false;
                    end = start + len;
                }
            }
            for (int i = 0; i < fields.Length; i++)
            {
                if (lengths[i] == 0) continue;
                byte[] text = value.ReadRange(origin + offsets[i], lengths[i]);
                if (text == null) return false;
                string decoded;
                try { decoded = SamUnicode.GetString(text); }
                catch (DecoderFallbackException) { return false; }
                if (Array.Exists(decoded.ToCharArray(), char.IsControl))
                {
                    if (!account || i == 0) return false;
                    _samIncomplete = true;
                    continue;
                }
                fields[i] = decoded;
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
            if (untimed && action != "Account" && action != "GroupMembership") return;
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

        private void ReadAlias(RegfKey key, string path, uint alias, HashSet<uint> accepted, ref int members,
            FactStore store, string file, Dictionary<string, string> accounts)
        {
            if (accepted.Contains(alias)) { _samIncomplete = true; return; }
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
            if (!SamStrings(c, false, out fields, start) || fields[0].Length == 0)
            { _samIncomplete = true; return; }
            accepted.Add(alias);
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
                string member;
                accounts.TryGetValue(sid, out member);
                SamFact(store, file, path, key.LastWritten, "GroupMembership",
                    "Group=" + SamDisplay(group) + "; GroupRID=" + alias + "; MemberSID=" + sid +
                    "; Time reflects the alias key's last write, not when this member was added.", member, true, group, sid);
                if (SamStop(file)) return;
            }
            if (size != 0) _samIncomplete = true;
        }

        [Flags]
        private enum SamFlags : ushort
        {
            ACCOUNTDISABLE = 1, PWNOTREQ = 4, NORMAL = 16, DONT_EXPIRE_PASSWORD = 512, AUTOLOCK = 1024
        }

        private string ReadAccountSid(RegfHive hive)
        {
            RegfKey key;
            if (!hive.TryOpenKey(AccountPath, out key)) return null;
            var v = SamValue(key, AccountPath, "V");
            if (v == null || v.DataLength < 24) return null;
            // Only accept a terminal S-1-5-21-a-b-c. Never scan for candidate prefixes.
            byte[] tail = v.ReadRange(v.DataLength - 24, 24);
            if (tail == null || tail[0] != 1 || tail[1] != 4 ||
                BitConverter.ToUInt32(tail, 2) != 0 || tail[6] != 0 || tail[7] != 5 ||
                BitConverter.ToUInt32(tail, 8) != 21) return null;
            return "S-1-5-21-" + BitConverter.ToUInt32(tail, 12) + "-" +
                BitConverter.ToUInt32(tail, 16) + "-" + BitConverter.ToUInt32(tail, 20);
        }

        private void LoadSam(string file, string original, FactStore store)
        {
            RegfHive hive;
            if (!TryOpenHive(file, original, out hive)) { _samIncomplete = true; return; }
            using (hive)
            {
                int members = 0;
                RegfKey key;
                var accounts = new Dictionary<string, string>(StringComparer.Ordinal);
                string domain = ReadAccountSid(hive);
                if (domain == null) _samIncomplete = true;
                if (!SamStop(original))
                {
                    if (hive.TryOpenKey(UsersPath, out key)) ReadUsers(key, original, store, domain, accounts);
                    else _samIncomplete = true;
                }
                if (SamStop(original) || !hive.TryOpenKey(AliasesPath, out key)) _samIncomplete = true;
                else
                {
                    var accepted = new HashSet<uint>();
                    foreach (var child in SamChildren(key, 10000, original))
                    {
                        uint alias;
                        if (child.Name.Length != 8) continue;
                        if (!uint.TryParse(child.Name, NumberStyles.AllowHexSpecifier,
                            CultureInfo.InvariantCulture, out alias) ||
                            !string.Equals(child.Name, alias.ToString("X8"), StringComparison.OrdinalIgnoreCase))
                        { _samIncomplete = true; continue; }
                        string path = AliasesPath + "\\" + alias.ToString("X8");
                        ReadAlias(child, path, alias, accepted, ref members, store, original, accounts);
                    }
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

        private void ReadUsers(RegfKey users, string file, FactStore store,
            string domain, Dictionary<string, string> accounts)
        {
            RegfKey names;
            var accepted = new HashSet<uint>();
            var seen = new HashSet<uint>();
            var byName = new Dictionary<string, RegfKey>(StringComparer.OrdinalIgnoreCase);
            var ambiguous = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (users.TryOpenSubkey("Names", out names))
                foreach (var name in SamChildren(names, 10000, file))
                {
                    if (byName.ContainsKey(name.Name))
                    {
                        ambiguous.Add(name.Name);
                        _samIncomplete = true;
                    }
                    else byName.Add(name.Name, name);
                }
            else _samIncomplete = true;
            int count = 0;
            foreach (var key in SamChildren(users, 10001, file))
            {
                string hex = key.Name;
                if (string.Equals(hex, "Names", StringComparison.OrdinalIgnoreCase)) continue;
                if (++count > 10000) { _samIncomplete = true; break; }
                uint rid;
                if (hex.Length != 8 || !uint.TryParse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out rid))
                { _samIncomplete = true; continue; }
                if (!seen.Add(rid)) _samIncomplete = true;
                if (accepted.Contains(rid)) continue;
                string path = UsersPath + "\\" + hex;
                var fixedValue = SamValue(key, path, "F");
                byte[] f = fixedValue == null ? null : fixedValue.ReadRange(0, 0x50);
                if (f == null || BitConverter.ToUInt32(f, 0x30) != rid) { _samIncomplete = true; continue; }
                accepted.Add(rid);
                var v = SamValue(key, path, "V");
                string[] fields;
                if (!SamStrings(v, true, out fields))
                {
                    fields = new[] { "", "", "" };
                    _samIncomplete = true;
                }
                string user = fields[0];
                if (user.Length == 0 || user != user.Trim() || user.IndexOfAny("\"/\\[]:;|=,+*?<>".ToCharArray()) >= 0)
                { user = ""; _samIncomplete = true; }
                string sid = domain == null ? null : domain + "-" + rid;

                ushort flags = BitConverter.ToUInt16(f, 56);
                string details = "User=" + SamDisplay(fields[0]) + "; FullName=" + SamDisplay(fields[1]) +
                    "; Comment=" + SamDisplay(fields[2]) + "; RID=" + rid + "; SID=" + (sid ?? "...-" + rid) +
                    "; ACB=0x" + flags.ToString("X4") + " " + (SamFlags)(flags & 0x615) +
                    "; LogonCount=" + BitConverter.ToUInt16(f, 66) + "; FailedLogonCount=" + BitConverter.ToUInt16(f, 64);
                int before = _samSeq;
                if (ambiguous.Contains(user)) user = "";
                RegfKey named;
                RegfValue mapping;
                if (user.Length == 0 || !byName.TryGetValue(user, out named) ||
                     !named.TryFindValue("", out mapping))
                    _samIncomplete = true;
                else if ((uint)mapping.Type != rid)
                {
                    _samIncomplete = true;
                    user = "";
                }
                else
                {
                    SamFact(store, file, UsersPath + "\\Names\\" + user, named.LastWritten, "AccountCreated", details, user, true, sid: sid);
                    if (SamStop(file)) return;
                }
                if (sid != null && user.Length != 0) accounts[sid] = user;
                string[] actions = { "LastLogon", "PasswordLastSet", "AccountExpires", "LastFailedLogon" };
                int index = 0;
                foreach (int offset in new int[] { 8, 24, 32, 40 })
                {
                    long ticks = BitConverter.ToInt64(f, offset);
                    string action = actions[index++];
                    if (ticks > 0 && ticks < DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc).ToFileTimeUtc())
                    {
                        SamFact(store, file, path + "\\F", DateTime.FromFileTimeUtc(ticks), action, details, user, false, sid: sid);
                        if (SamStop(file)) return;
                    }
                }
                if (_samSeq == before)
                {
                    SamFact(store, file, path, DateTime.MinValue, "Account", details, user, false, sid: sid);
                    if (SamStop(file)) return;
                }
            }
        }
    }
}
