using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using IR_Collect.Collectors;

namespace IR_Collect.Analysis
{
    internal sealed class TreeJumpDestination
    {
        internal readonly Dictionary<string, string> Fields = new Dictionary<string, string>();
        internal DateTime? Access;
        internal string Note = "";
        internal string Reference;
        internal bool PathFromIdList;
    }

    internal sealed class TreeJumpListParser
    {
        private const int Limit = 4096;
        private static readonly byte[] Header = { 76,0,0,0,1,20,2,0,0,0,0,0,192,0,0,0,0,0,0,70 };
        internal readonly List<TreeJumpDestination> Entries = new List<TreeJumpDestination>();
        internal readonly Dictionary<string,long> Issues = new Dictionary<string,long>();
        internal bool Fallback;
        internal int TextPositions;
        internal string Note = "";
        private readonly Dictionary<uint,byte[]> links = new Dictionary<uint,byte[]>();

        internal static TreeJumpListParser Parse(byte[] data, bool automatic, bool recover = true)
        {
            var result = new TreeJumpListParser();
            try
            {
                if (data == null || data.Length > 16 * 1024 * 1024)
                    result.Report(data == null ? "malformed" : "oversized");
                else if (!automatic) result.Custom(data);
                else
                {
                    result.Automatic(data);
                    if (result.Entries.Count == 0 && result.Issues.Count != 0)
                    {
                        if (recover) result.Recover(data);
                        else result.Report("case fallback limit");
                    }
                }
            }
            catch (Exception) { result.Report("malformed"); }
            return result;
        }

        private void Report(string reason, long count = 1)
        {
            if (count <= 0) return;
            if (!Issues.ContainsKey(reason))
            {
                Issues.Add(reason, 0);
                Note += "; " + reason;
            }
            Issues[reason] += count;
        }

        private void Recover(byte[] data)
        {
            var recovery = JumpListsCollector.ExtractJumpListPathsWithDiagnostics(data);
            Fallback = true;
            TextPositions = recovery.TextPositions;
            foreach (string warning in recovery.Warnings) Note += "; " + warning;
            if (recovery.LimitReached) Report("fallback path limit");
            foreach (string path in recovery.Paths)
            {
                var entry = new TreeJumpDestination { Reference = "fallback " + (Entries.Count + 1) };
                entry.Fields["Path"] = Cap(path, entry);
                Entries.Add(entry);
            }
        }

        private void Automatic(byte[] data)
        {
            var compound = OleCompoundFileReader.Read(data);
            if (!compound.IsComplete)
            {
                Report("malformed container", Math.Max(1, compound.WarningCount));
                foreach (string warning in compound.Warnings) Note += "; " + warning;
            }
            byte[] dest = null;
            foreach (var stream in compound.Streams)
            {
                if (string.Equals(stream.Name, "DestListPropertyStore", StringComparison.OrdinalIgnoreCase)) continue;
                uint number;
                if (string.Equals(stream.Name, "DestList", StringComparison.OrdinalIgnoreCase))
                {
                    if (dest != null) Report("duplicate DestList");
                    else dest = stream.Data;
                }
                else if (!uint.TryParse(stream.Name, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out number))
                    Report("invalid stream name");
                else if (links.ContainsKey(number)) Report("duplicate stream number");
                else links.Add(number, stream.Data);
            }
            if (dest == null)
            {
                if (Issues.Count == 0 && links.Count == 0) return;
                Report("missing DestList");
            }
            else if (links.Count == 0 && (dest.Length == 0 ||
                (dest.Length == 32 && BitConverter.ToUInt32(dest, 4) == 0))) return;
            else if (dest.Length < 32) Report("truncated DestList");
            else
            {
                uint version = BitConverter.ToUInt32(dest, 0);
                if (version < 1 || version > 6)
                {
                    Report("unknown version");
                    Note += " " + version;
                    return;
                }
                ReadRecords(dest, version);
            }
            foreach (var link in links)
            {
                if (Entries.Count >= Limit) { Report("LNK streams beyond entry limit"); continue; }
                var entry = Numbered(link.Key);
                entry.Note = "; LNK stream without DestList entry";
                if (Attach(entry, link.Value)) Entries.Add(entry);
            }
        }

        private static TreeJumpDestination Numbered(uint number)
        {
            var entry = new TreeJumpDestination { Reference = "entry " + number.ToString("X") };
            entry.Fields["EntryNumber"] = number.ToString(CultureInfo.InvariantCulture);
            return entry;
        }

        private void ReadRecords(byte[] data, uint version)
        {
            uint count = BitConverter.ToUInt32(data, 4);
            uint pinned = BitConverter.ToUInt32(data, 8);
            if (pinned > count) Report("invalid pinned count");
            int offset = 32, fixedSize = version == 1 ? 114 : 130;
            var seen = new HashSet<uint>();
            for (int index = 0; index < count; index++)
            {
                if (index == Limit) { Report("entry limit", count - index); break; }
                int start = offset;
                if (data.Length - start < fixedSize) { Report("truncated entries", count - index); break; }
                int chars = BitConverter.ToUInt16(data, start + fixedSize - 2);
                offset += fixedSize + chars * 2 + (version == 1 ? 0 : 4);
                if (offset > data.Length) { Report("truncated entries", count - index); break; }
                // An entry whose fixed fields and name are whole is kept even when its property store is unreadable;
                // the entries after it cannot be located and stop there.
                bool storeLost = version > 1 && !SkipPropertyStore(data, ref offset);
                if (storeLost) Report("unreadable property store");
                uint number = BitConverter.ToUInt32(data, start + 88);
                if (!seen.Add(number))
                {
                    Report("duplicate entry number");
                    if (storeLost) { Report("truncated entries", count - index - 1); break; }
                    continue;
                }
                var entry = Numbered(number);
                ReadMetadata(data, start, version, entry);
                string path = Cap(Encoding.Unicode.GetString(data, start + fixedSize, chars * 2).TrimEnd('\0'), entry);
                byte[] link;
                if (!links.TryGetValue(number, out link)) entry.Note += "; missing LNK stream";
                else
                {
                    links.Remove(number);
                    if (!Attach(entry, link)) entry.Note += "; invalid LNK stream";
                }
                string target;
                if (!entry.Fields.TryGetValue("Path", out target) || string.IsNullOrWhiteSpace(target))
                    entry.Fields["Path"] = path;
                else if (entry.PathFromIdList && !string.IsNullOrWhiteSpace(path))
                {
                    // The DestList name stays the Path as before; the decoded item list is kept in IdListPath.
                    entry.Fields["Path"] = path;
                    entry.PathFromIdList = false;
                    entry.Note = entry.Note.Replace("; " + TreeLnkParser.IdListPathNote, "");
                }
                else if (!string.Equals(path, target, StringComparison.OrdinalIgnoreCase) && path.Length > 0)
                    entry.Fields["DestListPath"] = path;
                if (storeLost) entry.Note += "; property store unreadable";
                Entries.Add(entry);
                if (storeLost) { Report("truncated entries", count - index - 1); break; }
            }
        }

        // Windows 10/11 DestList entries end with a 4-byte size; when it is not zero, a serialized property store
        // ("1SPS" after its first 4-byte storage size) of that many bytes follows and is skipped. Without that
        // signature the field is taken as older layouts use it and the next entry follows directly, as before.
        // False when a property store's size is under 8 or runs past the stream, so no later entry is misread.
        private static bool SkipPropertyStore(byte[] data, ref int offset)
        {
            uint size = BitConverter.ToUInt32(data, offset - 4);
            if (size == 0) return true;
            bool signed = data.Length - offset >= 8 && data[offset + 4] == 0x31 && data[offset + 5] == 0x53 &&
                data[offset + 6] == 0x50 && data[offset + 7] == 0x53;
            if (!signed) return true;
            if (size < 8 || size > (uint)(data.Length - offset)) return false;
            offset += (int)size;
            return true;
        }

        private static void ReadMetadata(byte[] data, int start, uint version, TreeJumpDestination entry)
        {
            string host = Encoding.ASCII.GetString(data, start + 72, 16).Split('\0')[0];
            if (host.Length > 0) entry.Fields["DestListHost"] = host;
            entry.Fields["Pinned"] = BitConverter.ToInt32(data, start + 108) == -1 ? "false" : "true";
            if (version >= 2)
                entry.Fields["AccessCount"] = BitConverter.ToUInt32(data, start + 116).ToString(CultureInfo.InvariantCulture);
            long stamp = BitConverter.ToInt64(data, start + 100);
            if (stamp == 0) return;
            try { entry.Access = DateTime.FromFileTimeUtc(stamp); }
            catch (ArgumentOutOfRangeException) { entry.Note += "; invalid DestList FILETIME"; }
        }

        private static string Cap(string path, TreeJumpDestination entry)
        {
            if (path.Length <= 4096) return path;
            entry.Note += "; path truncated";
            return path.Substring(0, char.IsHighSurrogate(path[4095]) ? 4095 : 4096);
        }

        private bool Attach(TreeJumpDestination entry, byte[] bytes)
        {
            var parsed = TreeLnkParser.Parse(bytes);
            var fields = parsed.Fields;
            if (fields.Count == 0)
            {
                Report(bytes.Length > 1048576 ? "oversized LNK" : "malformed LNK");
                return false;
            }
            foreach (var field in fields)
                if (field.Key == "ParserNote") entry.Note += "; " + field.Value;
                else if (!string.IsNullOrWhiteSpace(field.Value)) entry.Fields[field.Key] = field.Value;
            entry.PathFromIdList = parsed.PathFromIdList;
            return true;
        }

        private void Custom(byte[] data)
        {
            // Version 2 header and final footer; without them, embedded links are only carved bytes.
            bool container = data.Length >= 12 && BitConverter.ToUInt32(data, 0) == 2 &&
                BitConverter.ToUInt32(data, data.Length - 4) == 0xBABFFBAB;
            int previous = -1, index = 0;
            for (int offset = 0; offset <= data.Length - Header.Length; offset++)
            {
                if (data[offset] != Header[0]) continue;
                int matched = 1;
                while (matched < Header.Length && data[offset + matched] == Header[matched]) matched++;
                if (matched != Header.Length) continue;
                if (previous >= 0) Slice(data, previous, offset, ++index);
                previous = offset;
            }
            if (previous >= 0)
            {
                Slice(data, previous, container ? data.Length - 4 : data.Length, ++index);
                if (container) return;
                Fallback = true;
                Report("damaged custom container");
                long blank = Entries.RemoveAll(entry => !HasDestination(entry));
                Report("LNK without destination", blank);
            }
            else if (!EmptyCustom(data)) Report("malformed custom file");
        }

        // Built-in Frequent and Recent categories have no embedded destinations.
        private static bool EmptyCustom(byte[] data)
        {
            if (data.Length < 12 || BitConverter.ToUInt32(data, 0) != 2) return false;
            uint categories = BitConverter.ToUInt32(data, 4);
            if (categories == 0)
                return data.Length == 12 || (data.Length == 16 && BitConverter.ToUInt32(data, 12) == 0xBABFFBAB);
            if (data.Length != 12L + 12L * categories) return false;
            for (int offset = 12; offset < data.Length; offset += 12)
            {
                uint kind = BitConverter.ToUInt32(data, offset + 4);
                if (BitConverter.ToUInt32(data, offset) != 1 || (kind != 1 && kind != 2 && kind != uint.MaxValue) ||
                    BitConverter.ToUInt32(data, offset + 8) != 0xBABFFBAB) return false;
            }
            return true;
        }

        // Sizes, times and volume data alone do not tell what the link opens.
        private static bool HasDestination(TreeJumpDestination entry)
        {
            foreach (string key in new[] { "Path", "NetworkShare", "RelativePath", "WorkingDirectory", "Arguments", "Description" })
                if (entry.Fields.ContainsKey(key)) return true;
            return false;
        }

        private void Slice(byte[] data, int start, int end, int index)
        {
            if (index > Limit) { Report("entry limit"); return; }
            if (end - start > 1048576) { Report("oversized LNK"); return; }
            var bytes = new byte[end - start];
            Buffer.BlockCopy(data, start, bytes, 0, bytes.Length);
            var entry = new TreeJumpDestination { Reference = "offset " + start };
            if (!Attach(entry, bytes)) return;
            // Links whose target is only in an item list the decoder cannot read still have no destination.
            if (!HasDestination(entry)) entry.Note += "; target not readable";
            Entries.Add(entry);
        }
    }
}
