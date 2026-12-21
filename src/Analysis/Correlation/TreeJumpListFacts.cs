using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using IR_Collect.Analysis.Correlation.Normalizers;
using MftEntry = IR_Collect.MFT.MftParser.MftEntry;

namespace IR_Collect.Analysis.Correlation
{
    internal sealed class TreeJumpListFacts
    {
        internal const string SkipsWarningPrefix = "Jump List load skips and issues: ";
        private long bytesLeft = 256L * 1024 * 1024;
        private long textLeft = 64L * 1024 * 1024;
        private int positionsLeft = 1024 * 1024;
        private int emitted;
        private readonly Dictionary<string,long> counts = new Dictionary<string,long>();
        private readonly List<string> examples = new List<string>();

        internal static void Load(CaseData data, FactStore store, Func<string,MftEntry> lookup)
        {
            var loader = new TreeJumpListFacts();
            foreach (var file in data.WindowsTree.JumpListFiles)
            {
                try { loader.Read(file, store, lookup(file.RelativePath)); }
                catch (Exception) { loader.Warn(file, "unreadable"); }
            }
            if (loader.counts.Count > 0)
                data.LoadWarnings.Add(SkipsWarningPrefix +
                    string.Join(", ", loader.counts.Select(pair => pair.Key + ": " + pair.Value)) +
                    ". Examples: " + string.Join(", ", loader.examples));
        }

        private void Warn(TreeLnkFile file, string reason, long count = 1)
        {
            if (!counts.ContainsKey(reason)) counts.Add(reason, 0);
            counts[reason] += count;
            if (examples.Count < 5 && !examples.Contains(file.OriginalPath)) examples.Add(file.OriginalPath);
        }

        private void Read(TreeLnkFile file, FactStore store, MftEntry match)
        {
            if (emitted >= 50000) { Warn(file, "files beyond fact limit"); return; }
            byte[] bytes;
            using (var stream = new FileStream(file.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                long length = stream.Length;
                if (length > 16 * 1024 * 1024) { Warn(file, "oversized"); return; }
                if (length > bytesLeft) { Warn(file, "case byte limit"); return; }
                bytesLeft -= length;
                bytes = new byte[(int)length];
                int offset = 0;
                while (offset < length)
                {
                    int read = stream.Read(bytes, offset, bytes.Length - offset);
                    if (read == 0) throw new EndOfStreamException();
                    offset += read;
                }
            }
            bool automatic = file.OriginalPath.EndsWith(".automaticDestinations-ms", StringComparison.OrdinalIgnoreCase);
            var parsed = TreeJumpListParser.Parse(bytes, automatic, positionsLeft > 0);
            positionsLeft -= parsed.TextPositions;
            foreach (var issue in parsed.Issues) Warn(file, issue.Key, issue.Value);
            if (match != null && match.StdModified == DateTime.MinValue) match = null;
            DateTime modified = match == null ? File.GetLastWriteTimeUtc(file.FilePath) : match.StdModified;
            foreach (var entry in parsed.Entries)
            {
                if (emitted >= 50000) { Warn(file, "fact limit"); continue; }
                var fact = MakeFact(file, entry, parsed, automatic, modified, match != null, store.Facts.Count);
                long cost = fact.EntityRefs.Sum(entity => 2L * (entity.Type.Length + entity.Value.Length))
                    + 2L * fact.ParserNote.Length;
                if (cost > textLeft) { Warn(file, "text budget"); continue; }
                textLeft -= cost;
                store.Facts.Add(fact);
                emitted++;
            }
        }

        private static Fact MakeFact(TreeLnkFile file, TreeJumpDestination entry, TreeJumpListParser parsed,
            bool automatic, DateTime modified, bool fromMft, int index)
        {
            var fact = new Fact("TreeJumpList_" + index, entry.Access ?? modified, JumpListNormalizer.SourceName,
                JumpListNormalizer.ActionJumpListDestinationObserved);
            fact.SourceFile = file.OriginalPath;
            fact.RawRef = file.OriginalPath + "#" + entry.Reference;
            fact.FallbackUsed = parsed.Fallback;
            fact.ParseLevel = parsed.Fallback ? FactProvenanceMetadata.RawArtifactDerivedParseLevel :
                FactProvenanceMetadata.StructuredParseLevel;
            fact.TimeKind = entry.Access.HasValue ? "EventTime" : "MetadataTime";
            fact.TimeConfidence = entry.Access.HasValue ? "Medium" : "Unknown";
            fact.ParserNote = parsed.Fallback ?
                "The path was recovered by scanning the bytes of a damaged file. It is not verified that the application listed it." :
                "The application listed the item. This does not prove that it was executed.";
            if (!entry.Access.HasValue)
                fact.ParserNote += " Time is the modification time of the file, not of the destination (" +
                    (fromMft ? "$MFT" : "tree filesystem") + ").";
            fact.ParserNote += entry.Note + parsed.Note;
            fact.AddEntity("User", file.Profile);
            string name = file.OriginalPath.Substring(file.OriginalPath.LastIndexOf('/') + 1);
            if (name.LastIndexOf('.') > 0) fact.AddEntity("AppId", name.Substring(0, name.LastIndexOf('.')));
            fact.AddEntity("JumpListType", automatic ? "Automatic" : "Custom");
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
