using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using IR_Collect.Analysis.Correlation.Normalizers;
using MftEntry = IR_Collect.MFT.MftParser.MftEntry;

namespace IR_Collect.Analysis.Correlation
{
    /// <summary>
    /// Jump List facts from AutomaticDestinations / CustomDestinations bytes. Folder/ZIP ("tree") cases load their files
    /// here; live collections reuse the same loader (<see cref="LiveJumpListFacts"/>), so both get the same fields,
    /// caps, text budget and notes.
    /// </summary>
    internal sealed class TreeJumpListFacts
    {
        internal const string SkipsWarningPrefix = "Jump List load skips and issues: ";
        internal const int MaxFileBytes = 16 * 1024 * 1024;
        private long bytesLeft = 256L * 1024 * 1024;
        private long textLeft = 64L * 1024 * 1024;
        private int positionsLeft = 1024 * 1024;
        private int emitted;
        private readonly Dictionary<string,long> counts = new Dictionary<string,long>();
        private readonly List<string> examples = new List<string>();

        /// <summary>One Jump List file to turn into facts.</summary>
        internal sealed class Source
        {
            internal string Profile = "";
            /// <summary>Shown as SourceFile and the start of RawRef.</summary>
            internal string OriginalPath = "";
            /// <summary>Null or empty: no AppId entity.</summary>
            internal string AppId;
            internal bool Automatic;
            /// <summary>Time of a destination without a DestList time; DateTime.MinValue when unknown.</summary>
            internal DateTime Modified;
            /// <summary>Where <see cref="Modified"/> came from, in the parser note.</summary>
            internal string TimeSource = "";
            internal string IdPrefix = "TreeJumpList_";
            /// <summary>
            /// Time policy for a destination without a DestList time. False (tree): the file time is used as metadata time
            /// even when it is DateTime.MinValue, as tree cases always did. True (live): a missing file time makes the
            /// fact's time unknown (low confidence) and the note says so.
            /// </summary>
            internal bool UnknownWhenNoFileTime;
        }

        /// <summary>What <see cref="Emit"/> added for one file.</summary>
        internal sealed class EmitResult
        {
            internal readonly List<Fact> Facts = new List<Fact>();
            /// <summary>
            /// True only when the parser reported no issue at all (no damage, truncation, fallback, limit or failure) and
            /// no fact, text or text-position limit cut the file: then its facts are all the destinations it has.
            /// </summary>
            internal bool Complete = true;
        }

#if INCLUDE_TESTS
        /// <summary>Case byte limit of new loaders (tests only).</summary>
        internal static long? CaseBytesForTest;
#endif

        internal TreeJumpListFacts()
        {
#if INCLUDE_TESTS
            if (CaseBytesForTest.HasValue) bytesLeft = CaseBytesForTest.Value;
#endif
        }

        internal static void Load(CaseData data, FactStore store, Func<string,MftEntry> lookup)
        {
            var loader = new TreeJumpListFacts();
            foreach (var file in data.WindowsTree.JumpListFiles)
            {
                try { loader.Read(file, store, lookup(file.RelativePath)); }
                catch (Exception) { loader.Warn(file.OriginalPath, "unreadable"); }
            }
            loader.Report(data, SkipsWarningPrefix);
        }

        /// <summary>Adds the counted skips and issues as one load warning with <paramref name="prefix"/>.</summary>
        internal void Report(CaseData data, string prefix)
        {
            if (counts.Count > 0 && data != null && data.LoadWarnings != null)
                lock (data.LoadWarnings)
                    data.LoadWarnings.Add(prefix +
                        string.Join(", ", counts.Select(pair => pair.Key + ": " + pair.Value)) +
                        ". Examples: " + string.Join(", ", examples));
        }

        internal void Warn(string example, string reason, long count = 1)
        {
            if (!counts.ContainsKey(reason)) counts.Add(reason, 0);
            counts[reason] += count;
            if (examples.Count < 5 && !examples.Contains(example)) examples.Add(example);
        }

        /// <summary>False (with a warning) when the fact limit is reached, the file is oversized or the case byte limit is spent.</summary>
        internal bool Admit(long length, string example)
        {
            if (emitted >= 50000) { Warn(example, "files beyond fact limit"); return false; }
            if (length > MaxFileBytes) { Warn(example, "oversized"); return false; }
            if (length > bytesLeft) { Warn(example, "case byte limit"); return false; }
            bytesLeft -= length;
            return true;
        }

        /// <summary>Gives back the case byte budget an admitted file did not use (it was not read).</summary>
        internal void Refund(long length)
        {
            if (length > 0) bytesLeft += length;
        }

        private void Read(TreeLnkFile file, FactStore store, MftEntry match)
        {
            if (emitted >= 50000) { Warn(file.OriginalPath, "files beyond fact limit"); return; }
            byte[] bytes;
            using (var stream = new FileStream(file.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                long length = stream.Length;
                if (!Admit(length, file.OriginalPath)) return;
                bytes = new byte[(int)length];
                int offset = 0;
                while (offset < length)
                {
                    int read = stream.Read(bytes, offset, bytes.Length - offset);
                    if (read == 0) throw new EndOfStreamException();
                    offset += read;
                }
            }
            if (match != null && match.StdModified == DateTime.MinValue) match = null;
            string name = file.OriginalPath.Substring(file.OriginalPath.LastIndexOf('/') + 1);
            var source = new Source
            {
                Profile = file.Profile,
                OriginalPath = file.OriginalPath,
                AppId = name.LastIndexOf('.') > 0 ? name.Substring(0, name.LastIndexOf('.')) : null,
                Automatic = file.OriginalPath.EndsWith(".automaticDestinations-ms", StringComparison.OrdinalIgnoreCase),
                Modified = match == null ? File.GetLastWriteTimeUtc(file.FilePath) : match.StdModified,
                TimeSource = match != null ? "$MFT" : "tree filesystem"
            };
            Emit(bytes, source, store, file.OriginalPath);
        }

        /// <summary>
        /// Parses one file's bytes and adds its destination facts. The facts are built first and added together, so a
        /// failure while building adds none of them (and is reported as an incomplete file).
        /// </summary>
        internal EmitResult Emit(byte[] bytes, Source source, FactStore store, string example)
        {
            var result = new EmitResult();
            var parsed = TreeJumpListParser.Parse(bytes, source.Automatic, positionsLeft > 0);
            positionsLeft -= parsed.TextPositions;
            foreach (var issue in parsed.Issues) Warn(example, issue.Key, issue.Value);
            if (parsed.Issues.Count != 0 || parsed.Fallback) result.Complete = false;
            long text = textLeft;
            int count = emitted;
            try
            {
                foreach (var entry in parsed.Entries)
                {
                    if (count >= 50000) { Warn(example, "fact limit"); result.Complete = false; continue; }
                    var fact = MakeFact(source, entry, parsed, store.Facts.Count + result.Facts.Count);
                    long cost = fact.EntityRefs.Sum(entity => 2L * (entity.Type.Length + entity.Value.Length))
                        + 2L * fact.ParserNote.Length;
                    if (cost > text) { Warn(example, "text budget"); result.Complete = false; continue; }
                    text -= cost;
                    result.Facts.Add(fact);
                    count++;
                }
            }
            catch (Exception)
            {
                Warn(example, "unreadable");
                result.Facts.Clear();
                result.Complete = false;
                return result;
            }
            store.Facts.AddRange(result.Facts);
            textLeft = text;
            emitted = count;
            return result;
        }

        private static Fact MakeFact(Source source, TreeJumpDestination entry, TreeJumpListParser parsed, int index)
        {
            bool known = entry.Access.HasValue || !source.UnknownWhenNoFileTime || source.Modified != DateTime.MinValue;
            var fact = new Fact(source.IdPrefix + index, entry.Access ?? source.Modified, JumpListNormalizer.SourceName,
                JumpListNormalizer.ActionJumpListDestinationObserved);
            fact.SourceFile = source.OriginalPath;
            fact.RawRef = source.OriginalPath + "#" + entry.Reference;
            fact.FallbackUsed = parsed.Fallback;
            fact.ParseLevel = parsed.Fallback ? FactProvenanceMetadata.RawArtifactDerivedParseLevel :
                FactProvenanceMetadata.StructuredParseLevel;
            fact.TimeKind = entry.Access.HasValue ? "EventTime" : known ? "MetadataTime" : FactTimeMetadata.UnknownTimeKind;
            fact.TimeConfidence = entry.Access.HasValue ? "Medium" : known ? "Unknown" : FactTimeMetadata.LowConfidence;
            fact.ParserNote = parsed.Fallback ?
                "The path was recovered by scanning the bytes of a damaged file. It is not verified that the application listed it." :
                "The application listed the item. This does not prove that it was executed.";
            if (!entry.Access.HasValue)
                fact.ParserNote += known
                    ? " Time is the modification time of the file, not of the destination (" + source.TimeSource + ")."
                    : " Time is unknown: the destination has no DestList time and the file time is " + source.TimeSource + ".";
            fact.ParserNote += entry.Note + parsed.Note;
            fact.AddEntity("User", source.Profile);
            if (!string.IsNullOrEmpty(source.AppId)) fact.AddEntity("AppId", source.AppId);
            fact.AddEntity("JumpListType", source.Automatic ? "Automatic" : "Custom");
            foreach (var field in entry.Fields)
            {
                if (string.IsNullOrWhiteSpace(field.Value)) continue;
                fact.AddEntity(field.Key, field.Value);
                if (field.Key == "Path") UncNetworkEntityHelper.AddFromUncOrUrl(fact, field.Value);
            }
            return fact;
        }
    }
}
