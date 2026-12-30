using System;
using System.Collections.Generic;
using System.Globalization;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils;
using IR_Collect.Utils.ShellItems;

namespace IR_Collect.Analysis
{
    /// <summary>Path decoded from the LinkTargetIDList (shell item list) of a shortcut.</summary>
    internal sealed class TreeLnkIdListResult
    {
        /// <summary>Shell path of all decoded items, built like the ShellBags ShellPath (for example "My Computer\C:\dir\file").</summary>
        internal string DisplayPath;
        /// <summary>File system path (drive or UNC root plus clean names) when every item allows one; otherwise null.</summary>
        internal string FileSystemPath;
        /// <summary>
        /// The URI of the last item when that item is a clean URI item with a scheme (for example http: or ms-settings:):
        /// terminated, not truncated, no control characters, and every item before it clean and accepted.
        /// </summary>
        internal string UriTarget;
        /// <summary>"\\server" when the last item is a clean server-only network location (a ShellBags clean network container).</summary>
        internal string ServerRoot;
        /// <summary>
        /// The value a shortcut without a LinkInfo path may use as Path: FileSystemPath, else UriTarget, else ServerRoot,
        /// else DisplayPath when the shell path is safe to show as a path, and only if that value passes
        /// <see cref="TreeLnkIdListValidator"/>; null when the list does not name its target safely.
        /// </summary>
        internal string PathCandidate;
        /// <summary>True when the ShellBags path rules rejected a segment (the list gives no file system path).</summary>
        internal bool Tainted;
        /// <summary>True when the list was read in full with every item named but its shell path is not safe to use as Path.</summary>
        internal bool PathRejected;
        /// <summary>True when an item gave no name and is shown as &lt;unknown&gt;.</summary>
        internal bool HasUnknownSegment;
        /// <summary>Item kinds in list order, separated by ';' (for example "RootFolder;Volume;FileEntry").</summary>
        internal string Kinds;
        /// <summary>Why the list could not be read in full or used as Path; null when there is nothing to note.</summary>
        internal string Note;
        /// <summary>True when the list ended with its terminator inside its size and no item was skipped.</summary>
        internal bool Complete;
        /// <summary>Items read from the list, decoded or not.</summary>
        internal int Items;
        /// <summary>Items that gave a name; 0 means nothing in the list could be decoded (the result then carries only a note).</summary>
        internal int DecodedSegments;
    }

    /// <summary>
    /// Bounded reader for the LinkTargetIDList of a shell link (MS-SHLLINK 2.2). Every item is decoded with the
    /// ShellBags decoder and joined with the ShellBags path rules. All bytes are attacker-controlled: the reader
    /// checks every size, stops at the first structurally invalid item, caps items and path length, does not
    /// recurse and never throws.
    /// </summary>
    internal static class TreeLnkIdList
    {
        internal const int MaxItems = 64;
        internal const int MaxPathChars = 4096;
        internal const string UnknownSegment = "<unknown>";
        internal const string UndecodableNote = "Shell item list could not be decoded";
        internal const string NotUsedAsPathNote = "Shell item list path is not a clean path and was not used as Path";

#if INCLUDE_TESTS
        /// <summary>Exceptions swallowed by Decode; self-tests require this to stay unchanged on hostile input.</summary>
        internal static int CaughtExceptionsForTest;
#endif

        private sealed class ListState
        {
            internal readonly List<string> Kinds = new List<string>();
            internal string LastFsPath;
            internal string LastUri;
            internal string LastServer;
            internal bool LastServerRejected;
            internal int Segments;
            internal bool Truncated;
            internal bool Trailing;
            internal bool DisplaySafe = true;
            internal bool AllowlistedKindsOnly = true;
            internal bool SawZip;
            internal string Stop;
        }

        /// <summary>Decodes the items in data[start, end): start is the first item, end the end of the IDList.</summary>
        internal static TreeLnkIdListResult Decode(byte[] data, int start, int end)
        {
            try
            {
                return DecodeCore(data, start, end);
            }
            catch (Exception)
            {
#if INCLUDE_TESTS
                System.Threading.Interlocked.Increment(ref CaughtExceptionsForTest);
#endif
                // The decoder is written not to throw; a bad list must never cost the rest of the shortcut.
                return new TreeLnkIdListResult { Note = UndecodableNote };
            }
        }

        /// <summary>The decoder without the exception guard (Decode is the only production caller; self-tests call this).</summary>
        internal static TreeLnkIdListResult DecodeCore(byte[] data, int start, int end)
        {
            if (data == null || start < 0 || end > data.Length || start > end) return null;
            var frame = new TreeRegistryFacts.BagFrame
            {
                DisplayPath = "",
                FsPath = null,
                CanStartFsPath = true,
                PathTainted = false,
                HasUnknownSegment = false,
                InsideZip = false
            };
            var state = new ListState();
            ReadItems(data, start, end, frame, state);
            if (state.Kinds.Count == 0)
            {
                if (state.Stop == null && !state.Trailing) return null;
                // A damaged list with no readable item still leaves a trace in ParserNote.
                return new TreeLnkIdListResult { Note = BuildNotes(state, frame) };
            }

            var result = new TreeLnkIdListResult
            {
                DisplayPath = frame.DisplayPath,
                Kinds = string.Join(";", state.Kinds.ToArray()),
                Items = state.Kinds.Count,
                DecodedSegments = state.Segments,
                Complete = state.Stop == null,
                Tainted = frame.PathTainted,
                HasUnknownSegment = frame.HasUnknownSegment
            };
            if (result.Complete && !string.IsNullOrEmpty(state.LastUri))
                result.UriTarget = state.LastUri;
            if (result.Complete && !string.IsNullOrEmpty(state.LastServer))
                result.ServerRoot = state.LastServer;
            if (result.Complete && !frame.PathTainted && !string.IsNullOrEmpty(state.LastFsPath) && state.LastFsPath.Length <= MaxPathChars)
                result.FileSystemPath = state.LastFsPath;
            if (result.Complete && !result.HasUnknownSegment && result.DecodedSegments > 0)
            {
                // A server root refused by ServerRootOf leaves no candidate, as when the final validator refuses one.
                bool displayUsable = state.DisplaySafe && (!result.Tainted || state.AllowlistedKindsOnly) && !state.LastServerRejected;
                result.PathCandidate = ChooseCandidate(result, displayUsable);
                result.PathRejected = result.PathCandidate == null;
            }
            result.Note = BuildNotes(state, frame);
            return result;
        }

        // The first route that gives a value is the candidate; it must also pass the final validator, else no Path.
        private static string ChooseCandidate(TreeLnkIdListResult result, bool displayUsable)
        {
            string candidate;
            TreeLnkIdListValidator.Route route;
            if (result.FileSystemPath != null) { candidate = result.FileSystemPath; route = TreeLnkIdListValidator.Route.FileSystem; }
            else if (result.UriTarget != null) { candidate = result.UriTarget; route = TreeLnkIdListValidator.Route.Uri; }
            else if (result.ServerRoot != null) { candidate = result.ServerRoot; route = TreeLnkIdListValidator.Route.ServerRoot; }
            else if (displayUsable) { candidate = result.DisplayPath; route = TreeLnkIdListValidator.Route.Display; }
            else return null;
            return TreeLnkIdListValidator.IsValid(candidate, route) ? candidate : null;
        }

        private static void ReadItems(byte[] data, int start, int end, TreeRegistryFacts.BagFrame frame, ListState state)
        {
            int pos = start;
            while (true)
            {
                if (end - pos < 2) { state.Stop = "has no terminator"; return; }
                int size = ShellItemHelpers.ReadUInt16LE(data, pos);
                if (size == 0)
                {
                    // Bytes after the terminator do not change the items read; they are only noted.
                    state.Trailing = end - pos != 2;
                    return;
                }
                if (state.Kinds.Count >= MaxItems) { state.Stop = "has more than " + MaxItems.ToString(CultureInfo.InvariantCulture) + " items"; return; }
                if (size < 3) { state.Stop = "has an item of size " + size.ToString(CultureInfo.InvariantCulture); return; }
                if (size > end - pos) { state.Stop = "has an item past its end"; return; }

                var item = new byte[size];
                Buffer.BlockCopy(data, pos, item, 0, size);
                pos += size;
                ShellItemDecodeResult dec = ShellItemDecoder.Decode(item, null, frame.InsideZip);
                state.Kinds.Add(dec.Kind.ToString());
                string safeSegment = !string.IsNullOrEmpty(dec.Segment)
                    ? ShellItemHelpers.BoundAndSanitize(dec.Segment, ShellItemHelpers.MaxSegmentChars)
                    : null;
                if (string.IsNullOrEmpty(safeSegment)) safeSegment = null;
                if (safeSegment != null) state.Segments++;
                // Everything before this item must be clean and accepted, and outside any ZIP, for a URI or server root
                // to stand for the list.
                bool cleanBefore = state.DisplaySafe && !frame.PathTainted && !frame.InsideZip && !state.SawZip;
                state.LastUri = dec.Kind == ShellItemKind.Uri && cleanBefore && IsCleanUri(dec, safeSegment) ? safeSegment : null;
                state.DisplaySafe = state.DisplaySafe && IsDisplaySafeSegment(dec, safeSegment);
                state.AllowlistedKindsOnly = state.AllowlistedKindsOnly && IsAllowlistedKind(dec.Kind);
                state.LastFsPath = Append(frame, dec, safeSegment, ref state.Truncated);
                state.SawZip = state.SawZip || frame.InsideZip || dec.Kind == ShellItemKind.ZipContents;
                bool serverRejected = false;
                state.LastServer = dec.Kind == ShellItemKind.NetworkLocation && cleanBefore ? ServerRootOf(frame, dec, safeSegment, out serverRejected) : null;
                state.LastServerRejected = serverRejected;
                if (state.Truncated) { state.Stop = "path is longer than " + MaxPathChars.ToString(CultureInfo.InvariantCulture) + " characters"; return; }
            }
        }

        private static string BuildNotes(ListState state, TreeRegistryFacts.BagFrame frame)
        {
            var notes = new List<string>();
            if (state.Stop != null)
                notes.Add("Shell item list " + state.Stop + (state.Kinds.Count == 0 ? "" : "; the decoded path is partial"));
            if (state.Trailing) notes.Add("Shell item list has bytes after its terminator");
            if (frame.HasUnknownSegment) notes.Add("Shell item list contains an undecoded item");
            return notes.Count == 0 ? null : string.Join("; ", notes.ToArray());
        }

        // A shell path segment may be shown as part of Path only when its name is complete and cannot look like another
        // path, share or URL: not truncated, no control characters (U+FFFD after sanitizing), not "." or "..", and no
        // '\', '/' or ':' (a clean drive root such as "C:\" from a volume item is the one exception). This applies to
        // every kind, including the allowlisted ones and ZIP contents, which the ShellBags rules do not check.
        private static bool IsDisplaySafeSegment(ShellItemDecodeResult dec, string segment)
        {
            if (segment == null || dec.Truncated || dec.HasControlChar || segment.IndexOf('\uFFFD') >= 0) return false;
            if (dec.Kind == ShellItemKind.Volume && IsDriveRoot(segment)) return true;
            if (segment == "." || segment == "..") return false;
            return segment.IndexOf('\\') < 0 && segment.IndexOf('/') < 0 && segment.IndexOf(':') < 0;
        }

        private static bool IsCleanUri(ShellItemDecodeResult dec, string segment)
        {
            return segment != null && !dec.Truncated && !dec.HasControlChar && !dec.Unterminated && !dec.Lossy &&
                segment.IndexOf('\uFFFD') < 0 && HasUriScheme(segment);
        }

        // ShellBags treats a network location without a share ("\\server" or a bare name) as a clean network container:
        // it has no file system path yet, but a clean start for one. ResolveShellBagPathState decides that; a bare name
        // there need only be a valid name, so this route checks the server itself before returning it as "\\server":
        // it must be a host name or canonical IPv4 address (PathNameRules.IsHostName), else rejected is set and the list
        // gets no Path. Called after Append, so frame holds the state after this item.
        private static string ServerRootOf(TreeRegistryFacts.BagFrame frame, ShellItemDecodeResult dec, string segment, out bool rejected)
        {
            rejected = false;
            if (segment == null || frame.PathTainted || frame.FsPath != null || !frame.CanStartFsPath ||
                !dec.FileSystemEligible || dec.Truncated || dec.HasControlChar) return null;
            string server = segment.StartsWith("\\\\", StringComparison.Ordinal) ? segment.Substring(2) : segment;
            if (!PathNameRules.IsHostName(server))
            {
                rejected = true;
                return null;
            }
            return "\\\\" + server;
        }

        private static bool IsDriveRoot(string segment)
        {
            if (segment.Length != 2 && segment.Length != 3) return false;
            char c = segment[0];
            bool letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
            return letter && segment[1] == ':' && (segment.Length == 2 || segment[2] == '\\');
        }

        // Kinds whose names come from fixed tables or GUIDs (root and known folders, control panel) or are display names
        // (property views, such as app IDs); a list made only of these may show its shell path although it has no
        // file system path.
        private static bool IsAllowlistedKind(ShellItemKind kind)
        {
            return kind == ShellItemKind.RootFolder || kind == ShellItemKind.ControlPanel || kind == ShellItemKind.PropertyView;
        }

        private static bool HasUriScheme(string uri)
        {
            int colon = uri.IndexOf(':');
            if (colon < 2 || colon > 32) return false;
            char first = uri[0];
            if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z'))) return false;
            for (int i = 1; i < colon; i++)
            {
                char c = uri[i];
                bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.';
                if (!ok) return false;
            }
            return true;
        }

        // One item: the same segment, display path and file system path rules as a ShellBags BagMRU value.
        private static string Append(TreeRegistryFacts.BagFrame frame, ShellItemDecodeResult dec, string safeSegment, ref bool truncated)
        {
            string raw = TreeRegistryFacts.JoinShellPath(frame.DisplayPath, safeSegment ?? UnknownSegment);
            if (raw.Length > MaxPathChars)
            {
                truncated = true;
                raw = TreeRegistryFacts.BoundAndSanitizeWithEllipsis(raw, MaxPathChars);
            }

            string fsPath;
            bool childTainted, childCanStart, childInsideZip;
            TreeRegistryFacts.ResolveShellBagPathState(frame, dec, safeSegment,
                out fsPath, out childTainted, out childCanStart, out childInsideZip);
            frame.DisplayPath = raw;
            frame.FsPath = fsPath;
            frame.PathTainted = childTainted || (fsPath != null && fsPath.Length > MaxPathChars);
            frame.CanStartFsPath = childCanStart;
            frame.InsideZip = childInsideZip;
            frame.HasUnknownSegment = frame.HasUnknownSegment || safeSegment == null;
            return frame.PathTainted ? null : fsPath;
        }
    }
}
