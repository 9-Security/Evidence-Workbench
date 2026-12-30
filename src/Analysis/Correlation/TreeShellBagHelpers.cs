using System;
using System.Collections.Generic;
using System.Globalization;
using IR_Collect.Utils;
using IR_Collect.Utils.Regf;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Analysis.Correlation
{
    internal sealed partial class TreeRegistryFacts
    {
        private sealed class BagSubkeyLookup
        {
            private struct IndexedEntry
            {
                internal uint Hint;
                internal uint Offset;
                internal int Order;
            }

            private readonly RegfKey _parent;
            private readonly IndexedEntry[] _lhEntries;
            private readonly IndexedEntry[] _lfEntries;
            private readonly uint[] _liOffsets;
            private readonly SortedDictionary<string, RegfKey> _resolvedCache;
            private bool _liLoaded;
            private SortedDictionary<string, RegfKey> _liMap;
            private readonly Dictionary<uint, SortedDictionary<string, RegfKey>> _lhBuckets =
                new Dictionary<uint, SortedDictionary<string, RegfKey>>();
            private readonly Dictionary<uint, SortedDictionary<string, RegfKey>> _lfBuckets =
                new Dictionary<uint, SortedDictionary<string, RegfKey>>();

            private BagSubkeyLookup(
                RegfKey parent, IndexedEntry[] lhEntries, IndexedEntry[] lfEntries, uint[] liOffsets)
            {
                _parent = parent;
                _lhEntries = lhEntries;
                _lfEntries = lfEntries;
                _liOffsets = liOffsets;
                _resolvedCache = new SortedDictionary<string, RegfKey>(StringComparer.Ordinal);
            }

            internal static BagSubkeyLookup Build(
                RegfHive hive, RegfKey parent, TreeRegistryFacts owner, string origPath)
            {
                int skipped;
                RegfKey.RegfSubkeyEntry[] entries = parent.ReadSubkeyEntriesWithHints(MaxBagSubkeysPerKey, out skipped);
                if (skipped > 0)
                    owner.RecordKeysNotRead(origPath, skipped);
                if (entries.Length == 0 || hive.IsStopped)
                    return null;

                var lhList = new List<IndexedEntry>();
                var lfList = new List<IndexedEntry>();
                var liList = new List<uint>();

                for (int i = 0; i < entries.Length; i++)
                {
                    RegfKey.RegfSubkeyEntry e = entries[i];
                    if (e.Kind == RegfKey.SubkeyKindLh)
                        lhList.Add(new IndexedEntry { Hint = e.Hint, Offset = e.Offset, Order = i });
                    else if (e.Kind == RegfKey.SubkeyKindLf)
                    {
                        // An lf hint of 0 says nothing about the name: open those once into the name map, like li.
                        if (e.Hint == 0u)
                            liList.Add(e.Offset);
                        else if (LfHintMayBeNumeric(e.Hint))
                            lfList.Add(new IndexedEntry { Hint = e.Hint, Offset = e.Offset, Order = i });
                    }
                    else
                        liList.Add(e.Offset);
                }

                if (lhList.Count == 0 && lfList.Count == 0 && liList.Count == 0)
                    return null;

                IndexedEntry[] lhArr = lhList.ToArray();
                IndexedEntry[] lfArr = lfList.ToArray();
                if (lhArr.Length > 1) Array.Sort(lhArr, CompareIndexedEntry);
                if (lfArr.Length > 1) Array.Sort(lfArr, CompareIndexedEntry);
                return new BagSubkeyLookup(parent, lhArr, lfArr, liList.ToArray());
            }

            internal bool TryFindNumericChild(RegfHive hive, string numericName, out RegfKey childKey)
            {
                childKey = null;
                if (string.IsNullOrEmpty(numericName) || hive.IsStopped) return false;

                RegfKey cached;
                if (_resolvedCache.TryGetValue(numericName, out cached))
                {
                    childKey = cached;
                    return cached != null;
                }

                if (_lhEntries.Length > 0 &&
                    TryFindInHintArray(hive, _lhEntries, RegfBinary.ComputeLhHash(numericName), numericName, out childKey))
                {
                    _resolvedCache[numericName] = childKey;
                    return true;
                }
                if (hive.IsStopped) return false;

                if (_lfEntries.Length > 0)
                {
                    uint targetLf = RegfBinary.ComputeLfHint(numericName);
                    if (TryFindInHintArray(hive, _lfEntries, targetLf, numericName, out childKey))
                    {
                        _resolvedCache[numericName] = childKey;
                        return true;
                    }
                    if (hive.IsStopped) return false;
                }

                if (_liOffsets.Length > 0)
                {
                    EnsureLiMapLoaded(hive);
                    if (hive.IsStopped) return false;
                    if (_liMap != null && _liMap.TryGetValue(numericName, out childKey))
                    {
                        _resolvedCache[numericName] = childKey;
                        return true;
                    }
                }

                if (!hive.IsStopped) _resolvedCache[numericName] = null;
                return false;
            }

            // Each hint bucket is opened once and its numeric names kept, so many names sharing one hint cost one
            // pass over that bucket instead of one pass per lookup.
            private bool TryFindInHintArray(
                RegfHive hive, IndexedEntry[] arr, uint targetHint, string targetName, out RegfKey matched)
            {
                matched = null;
                Dictionary<uint, SortedDictionary<string, RegfKey>> buckets =
                    ReferenceEquals(arr, _lhEntries) ? _lhBuckets : _lfBuckets;
                SortedDictionary<string, RegfKey> bucket;
                if (!buckets.TryGetValue(targetHint, out bucket))
                {
                    bucket = new SortedDictionary<string, RegfKey>(StringComparer.Ordinal);
                    int idx = LowerBound(arr, targetHint);
                    for (int i = idx; i < arr.Length && arr[i].Hint == targetHint; i++)
                    {
                        if (hive.IsStopped) return false;
                        RegfKey candidate;
                        if (!_parent.TryOpenChildByOffset(arr[i].Offset, out candidate)) continue;
                        if (IsNumericBagName(candidate.Name) && !bucket.ContainsKey(candidate.Name))
                            bucket.Add(candidate.Name, candidate);
                    }
                    buckets[targetHint] = bucket;
                }
                return bucket.TryGetValue(targetName, out matched);
            }

            private void EnsureLiMapLoaded(RegfHive hive)
            {
                if (_liLoaded) return;
                _liLoaded = true;
                _liMap = new SortedDictionary<string, RegfKey>(StringComparer.Ordinal);
                for (int i = 0; i < _liOffsets.Length; i++)
                {
                    if (hive.IsStopped) break;
                    RegfKey child;
                    if (!_parent.TryOpenChildByOffset(_liOffsets[i], out child)) continue;
                    if (IsNumericBagName(child.Name) && !_liMap.ContainsKey(child.Name))
                        _liMap.Add(child.Name, child);
                }
            }

            private static int CompareIndexedEntry(IndexedEntry a, IndexedEntry b)
            {
                int cmp = a.Hint.CompareTo(b.Hint);
                return cmp != 0 ? cmp : a.Order.CompareTo(b.Order);
            }

            private static int LowerBound(IndexedEntry[] arr, uint targetHint)
            {
                int lo = 0, hi = arr.Length;
                while (lo < hi)
                {
                    int mid = lo + ((hi - lo) >> 1);
                    if (arr[mid].Hint < targetHint) lo = mid + 1;
                    else hi = mid;
                }
                return lo;
            }

            private static bool LfHintMayBeNumeric(uint hint)
            {
                bool seenNul = false;
                for (int i = 0; i < 4; i++)
                {
                    byte b = (byte)((hint >> (i * 8)) & 0xFFu);
                    if (i == 0) { if (b < (byte)'0' || b > (byte)'9') return false; }
                    else if (b == 0) seenNul = true;
                    else if (seenNul || b < (byte)'0' || b > (byte)'9') return false;
                }
                return true;
            }
        }

        private static SortedDictionary<uint, int> ReadMruListEx(RegfHive hive, RegfKey key)
        {
            if (hive == null || key == null || hive.IsStopped) return null;

            RegfValue mruVal;
            if (!key.TryFindValue("MRUListEx", out mruVal) || hive.IsStopped || mruVal.Type != RegfValueType.Binary)
                return null;

            long maxEntries = Math.Min((long)key.ValueCount, (long)MaxBagValuesExaminedPerHive);
            if (maxEntries <= 0L) return null;
            long maxBytes = maxEntries * 4L;
            if (mruVal.DataLength < 4 || (mruVal.DataLength & 3) != 0 || (long)mruVal.DataLength > maxBytes)
                return null;

            byte[] bytes;
            if (!mruVal.TryReadBytes(out bytes) || hive.IsStopped) return null;
            if (bytes == null || bytes.Length < 4 || (bytes.Length & 3) != 0 || (long)bytes.Length > maxBytes)
                return null;

            int count = bytes.Length >> 2;
            var positions = new SortedDictionary<uint, int>();
            bool foundTerminator = false;
            for (int i = 0; i < count; i++)
            {
                uint slot = RegfBinary.ReadUInt32LE(bytes, i * 4);
                if (slot == 0xFFFFFFFFu) { foundTerminator = true; break; }
                if (positions.ContainsKey(slot)) return null;
                positions.Add(slot, i);
            }
            return foundTerminator ? positions : null;
        }

        private static bool TryGetMruPosition(SortedDictionary<uint, int> mruPositions, string valueName, out int position)
        {
            position = -1;
            if (mruPositions == null || string.IsNullOrEmpty(valueName)) return false;
            uint slot;
            if (!uint.TryParse(valueName, NumberStyles.None, CultureInfo.InvariantCulture, out slot)) return false;
            if (!string.Equals(slot.ToString(CultureInfo.InvariantCulture), valueName, StringComparison.Ordinal)) return false;
            return mruPositions.TryGetValue(slot, out position);
        }

        internal static void ResolveShellBagPathState(
            BagFrame frame, ShellItemDecodeResult dec, string safeSegment,
            out string fsPath, out bool childPathTainted, out bool childCanStartFs, out bool childInsideZip)
        {
            fsPath = null;
            childPathTainted = frame.PathTainted;
            childCanStartFs = false;
            childInsideZip = frame.InsideZip;

            if (string.IsNullOrEmpty(dec.Segment) || string.IsNullOrEmpty(safeSegment))
            {
                childPathTainted = true;
                return;
            }

            bool isZipContainer = dec.Kind == ShellItemKind.ZipContents ||
                ((dec.Kind == ShellItemKind.FileEntry || dec.Kind == ShellItemKind.Delegate) &&
                 !dec.Truncated &&
                 safeSegment.EndsWith(".zip", StringComparison.OrdinalIgnoreCase));
            if (isZipContainer) childInsideZip = true;

            if (frame.PathTainted || frame.InsideZip) return;

            if (frame.FsPath != null)
            {
                // The name joins a file system Path, so it must be a valid Windows name: no ':' (alternate data
                // stream look), wildcard, reserved device name or trailing dot or space.
                if (!dec.FileSystemEligible || dec.Truncated ||
                    dec.Kind == ShellItemKind.Volume || dec.Kind == ShellItemKind.NetworkLocation ||
                    !IsStrictFsSegment(dec.Segment, dec.HasControlChar))
                {
                    childPathTainted = true;
                    return;
                }
                string joined = JoinShellPath(frame.FsPath, safeSegment);
                if (joined.Length > MaxTreeAutorunValueChars)
                {
                    childPathTainted = true;
                    return;
                }
                fsPath = joined;
                return;
            }

            if (!frame.CanStartFsPath)
            {
                if (!dec.FileSystemEligible || dec.Truncated || !IsCleanPathSegment(dec.Segment, dec.HasControlChar))
                    childPathTainted = true;
                return;
            }

            if (dec.Kind == ShellItemKind.Volume)
            {
                if (dec.FileSystemEligible && !dec.Truncated && IsCleanDriveRoot(dec.Segment, dec.HasControlChar))
                    fsPath = safeSegment;
                else
                    childPathTainted = true;
                return;
            }

            if (dec.Kind == ShellItemKind.NetworkLocation)
            {
                string cleanUnc;
                if (!dec.FileSystemEligible || dec.Truncated)
                    childPathTainted = true;
                else if (TryNormalizeCleanUncRoot(dec.Segment, dec.HasControlChar, out cleanUnc))
                {
                    if (cleanUnc.Length > MaxTreeAutorunValueChars)
                        childPathTainted = true;
                    else
                        fsPath = cleanUnc;
                }
                else if (IsCleanNetworkContainer(dec.Segment, dec.HasControlChar))
                    childCanStartFs = true;
                else
                    childPathTainted = true;
                return;
            }

            if (dec.Kind == ShellItemKind.RootFolder)
            {
                if (!dec.Truncated && !dec.HasControlChar && !ShellItemHelpers.ContainsUnsafeChar(dec.Segment))
                    childCanStartFs = true;
                else
                    childPathTainted = true;
                return;
            }

            if (dec.Kind == ShellItemKind.PropertyView)
            {
                if (dec.FileSystemEligible && !dec.Truncated && IsCleanPathSegment(dec.Segment, dec.HasControlChar))
                    childCanStartFs = true;
                else
                    childPathTainted = true;
                return;
            }

            if (!dec.FileSystemEligible || dec.Truncated || !IsCleanPathSegment(dec.Segment, dec.HasControlChar))
                childPathTainted = true;
        }

        private static bool IsCleanDriveRoot(string segment, bool hasControlChar)
        {
            if (hasControlChar || string.IsNullOrEmpty(segment) || segment.Length != 3) return false;
            char c = segment[0];
            bool isLetter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
            return isLetter && segment[1] == ':' && segment[2] == '\\' && !ShellItemHelpers.ContainsUnsafeChar(segment);
        }

        private static bool TryNormalizeCleanUncRoot(string segment, bool hasControlChar, out string cleanUnc)
        {
            cleanUnc = null;
            if (hasControlChar || string.IsNullOrEmpty(segment) || segment.Length < 5) return false;
            if (segment[0] != '\\' || segment[1] != '\\' || ShellItemHelpers.ContainsUnsafeChar(segment)) return false;

            string body = segment.Substring(2);
            if (body.EndsWith("\\", StringComparison.Ordinal)) body = body.Substring(0, body.Length - 1);

            int sep = body.IndexOf('\\');
            if (sep <= 0 || sep >= body.Length - 1 || body.IndexOf('\\', sep + 1) >= 0) return false;

            // The server must be a host name or canonical IPv4 address, so device and long-path prefixes ("\\?\C:",
            // "\\.\pipe") and "server:port" never become a UNC root; the share follows the strict name rules.
            string server = body.Substring(0, sep);
            string share = body.Substring(sep + 1);
            if (!PathNameRules.IsHostName(server) || !PathNameRules.IsStrictSegment(share)) return false;

            cleanUnc = @"\\" + server + "\\" + share;
            return true;
        }

        // A network location without a share lets a later item start a path. "\\server" must name a host (as in a UNC
        // root); a bare name such as a workgroup or "Microsoft Windows Network" only has to be a strict name (no ':' or
        // '?', so "evil:80" or "?" never pass), because a ShellBags Path never contains it: only a later UNC root, checked
        // on its own, gives one. LNK's TreeLnkIdList.ServerRootOf shows a bare container as "\\name" and checks that
        // name with PathNameRules.IsHostName itself.
        private static bool IsCleanNetworkContainer(string segment, bool hasControlChar)
        {
            if (hasControlChar || string.IsNullOrEmpty(segment) || ShellItemHelpers.ContainsUnsafeChar(segment))
                return false;
            if (segment.StartsWith(@"\\", StringComparison.Ordinal))
                return PathNameRules.IsHostName(segment.Substring(2));
            return PathNameRules.IsStrictSegment(segment);
        }

        private static bool IsStrictFsSegment(string segment, bool hasControlChar)
        {
            return !hasControlChar && PathNameRules.IsStrictSegment(segment);
        }

        private static bool IsCleanPathSegment(string segment, bool hasControlChar)
        {
            if (hasControlChar || string.IsNullOrEmpty(segment)) return false;
            if (string.Equals(segment, ".", StringComparison.Ordinal) ||
                string.Equals(segment, "..", StringComparison.Ordinal)) return false;
            if (segment.IndexOf('\\') >= 0 || segment.IndexOf('/') >= 0) return false;
            return !ShellItemHelpers.ContainsUnsafeChar(segment);
        }

        private static string SanitizeDetailValue(string value, int maxChars)
        {
            return ShellItemHelpers.BoundAndSanitize(value, maxChars).Replace(';', ',');
        }

        internal static string BoundAndSanitizeWithEllipsis(string value, int maxChars)
        {
            if (string.IsNullOrEmpty(value)) return "";
            if (value.Length > maxChars)
                return ShellItemHelpers.BoundAndSanitize(value, Math.Max(0, maxChars - 3)) + "...";
            return ShellItemHelpers.BoundAndSanitize(value, maxChars);
        }
    }
}
