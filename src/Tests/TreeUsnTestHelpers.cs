#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Utils;

namespace IR_Collect.Analysis.Correlation.Normalizers
{
    // Verbatim copy of pre-change UsnNormalizer.ToFacts (test-only compatibility reference).
    internal static class FrozenMainUsnNormalizer
    {
        public const string SourceName = "USN";

        private sealed class UsnData
        {
            public List<string> Headers = new List<string>();
            public List<string[]> Rows = new List<string[]>();
            public int HeaderLineNumber;
        }

        public static List<Fact> ToFacts(string usnJournalCsvPath, int limit)
        {
            var list = new List<Fact>();
            if (string.IsNullOrEmpty(usnJournalCsvPath) || !File.Exists(usnJournalCsvPath)) return list;

            UsnData data;
            if (!TryReadUsnData(usnJournalCsvPath, out data) || data == null || data.Rows == null || data.Rows.Count == 0)
                return list;

            int cappedLimit = limit <= 0 ? 50000 : Math.Min(limit, 200000);
            int timeIndex = FindHeaderIndex(data.Headers, "Time stamp", "Timestamp", "Time");
            int reasonIndex = FindHeaderIndex(data.Headers, "Reason");
            int fileNameIndex = FindHeaderIndex(data.Headers, "File name", "Filename", "Name");
            int pathIndex = FindHeaderIndex(data.Headers, "Path", "Full path", "FullPath");
            int attributesIndex = FindHeaderIndex(data.Headers, "File attributes", "Attributes");
            int fileRefIndex = FindHeaderIndex(data.Headers, "File reference number", "File reference", "FRN");
            int parentFileRefIndex = FindHeaderIndex(data.Headers, "Parent file reference number", "Parent file reference", "Parent FRN");

            for (int i = 0; i < data.Rows.Count && list.Count < cappedLimit; i++)
            {
                string[] row = data.Rows[i];
                if (row == null || row.Length == 0) continue;

                string timeText = GetCell(row, timeIndex);
                DateTime time = ParseUsnTime(timeText);
                string reason = CollapseSingleLine(GetCell(row, reasonIndex));
                string fileName = CollapseSingleLine(GetCell(row, fileNameIndex));
                string fullPath = CollapseSingleLine(GetCell(row, pathIndex));
                string attributes = CollapseSingleLine(GetCell(row, attributesIndex));
                string fileRef = CollapseSingleLine(GetCell(row, fileRefIndex));
                string parentFileRef = CollapseSingleLine(GetCell(row, parentFileRefIndex));

                string id = "USN_" + i;
                var fact = new Fact(id, time, SourceName, MapReasonToAction(reason));
                FactTimeMetadata.Apply(
                    fact,
                    FactTimeMetadata.HasUsableTime(time) ? FactTimeMetadata.EventTimeKind : FactTimeMetadata.UnknownTimeKind,
                    FactTimeMetadata.HasUsableTime(time) ? FactTimeMetadata.HighConfidence : FactTimeMetadata.LowConfidence);
                fact.SourceFile = ArtifactNames.UsnJournalCsv;
                fact.RawRef = ArtifactNames.UsnJournalCsv + ":" + (data.HeaderLineNumber + i + 2);
                fact.ParseLevel = FactProvenanceMetadata.MetadataDerivedParseLevel;
                fact.Details = BuildDetails(fullPath, fileName, reason, attributes, fileRef, parentFileRef);
                if (string.IsNullOrWhiteSpace(fullPath) && !string.IsNullOrWhiteSpace(fileName))
                {
                    fact.ParserNote = "USN row did not include a full path; this fact is linked at FileName level.";
                    fact.FallbackUsed = true;
                }

                if (!string.IsNullOrWhiteSpace(fullPath))
                    fact.AddEntity("Path", fullPath.Trim());
                if (!string.IsNullOrWhiteSpace(fileName))
                    fact.AddEntity("FileName", fileName.Trim());
                if (!string.IsNullOrWhiteSpace(reason))
                    fact.AddEntity("UsnReason", reason.Trim());
                if (!string.IsNullOrWhiteSpace(fileRef))
                    fact.AddEntity("FileReference", fileRef.Trim());

                list.Add(fact);
            }

            return list;
        }

        private static bool TryReadUsnData(string csvPath, out UsnData data)
        {
            data = null;
            try
            {
                string[] lines;
                try { lines = File.ReadAllLines(csvPath, Encoding.UTF8); }
                catch { lines = File.ReadAllLines(csvPath, Encoding.Default); }

                var validLines = lines.Where(l => !string.IsNullOrWhiteSpace((l ?? "").Trim())).ToList();
                if (validLines.Count == 0) return false;

                int headerIndex = -1;
                for (int i = 0; i < validLines.Count; i++)
                {
                    string line = validLines[i];
                    if (line.IndexOf("Usn", StringComparison.OrdinalIgnoreCase) >= 0 &&
                        line.IndexOf("File name", StringComparison.OrdinalIgnoreCase) >= 0 &&
                        line.IndexOf("Reason", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        headerIndex = i;
                        break;
                    }
                }
                if (headerIndex < 0) return false;

                var result = new UsnData();
                result.HeaderLineNumber = headerIndex + 1;
                result.Headers.AddRange(CsvUtils.SplitLine(validLines[headerIndex]).Select(h => (h ?? "").Trim()));
                int colCount = result.Headers.Count;
                if (colCount == 0) return false;

                for (int i = headerIndex + 1; i < validLines.Count; i++)
                {
                    string[] parts = CsvUtils.SplitLine(validLines[i]);
                    if (parts.Length == 0) continue;
                    if (parts.Length != colCount)
                    {
                        var padded = new string[colCount];
                        for (int j = 0; j < colCount; j++) padded[j] = j < parts.Length ? (parts[j] ?? "") : "";
                        result.Rows.Add(padded);
                    }
                    else
                    {
                        result.Rows.Add(parts);
                    }
                }

                data = result;
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static int FindHeaderIndex(List<string> headers, params string[] candidates)
        {
            if (headers == null || headers.Count == 0 || candidates == null) return -1;
            for (int i = 0; i < headers.Count; i++)
            {
                string header = headers[i] ?? "";
                foreach (string candidate in candidates)
                {
                    if (string.Equals(header.Trim(), candidate, StringComparison.OrdinalIgnoreCase))
                        return i;
                }
            }
            return -1;
        }

        private static string GetCell(string[] row, int index)
        {
            if (row == null || index < 0 || index >= row.Length) return "";
            return row[index] ?? "";
        }

        private static DateTime ParseUsnTime(string timeText)
        {
            if (string.IsNullOrWhiteSpace(timeText)) return DateTime.MinValue;
            DateTime parsed;
            if (DateTime.TryParse(timeText.Trim(), out parsed))
                return parsed;
            string normalized = timeText.Replace("UTC", "").Trim();
            return DateTime.TryParse(normalized, out parsed) ? DateTime.SpecifyKind(parsed, DateTimeKind.Utc) : DateTime.MinValue;
        }

        private static string MapReasonToAction(string reason)
        {
            string normalized = (reason ?? "").ToUpperInvariant();
            if (normalized.IndexOf("FILE_CREATE", StringComparison.Ordinal) >= 0) return "Created";
            if (normalized.IndexOf("FILE_DELETE", StringComparison.Ordinal) >= 0) return "Deleted";
            if (normalized.IndexOf("RENAME_", StringComparison.Ordinal) >= 0) return "Renamed";
            if (normalized.IndexOf("DATA_", StringComparison.Ordinal) >= 0 ||
                normalized.IndexOf("BASIC_INFO_CHANGE", StringComparison.Ordinal) >= 0 ||
                normalized.IndexOf("SECURITY_CHANGE", StringComparison.Ordinal) >= 0 ||
                normalized.IndexOf("COMPRESSION_CHANGE", StringComparison.Ordinal) >= 0 ||
                normalized.IndexOf("ENCRYPTION_CHANGE", StringComparison.Ordinal) >= 0 ||
                normalized.IndexOf("OBJECT_ID_CHANGE", StringComparison.Ordinal) >= 0 ||
                normalized.IndexOf("REPARSE_POINT_CHANGE", StringComparison.Ordinal) >= 0 ||
                normalized.IndexOf("STREAM_CHANGE", StringComparison.Ordinal) >= 0)
                return "Modified";
            if (normalized.IndexOf("CLOSE", StringComparison.Ordinal) >= 0) return "Closed";
            return "Changed";
        }

        private static string BuildDetails(string fullPath, string fileName, string reason, string attributes, string fileRef, string parentFileRef)
        {
            var parts = new List<string>();
            string displayPath = !string.IsNullOrWhiteSpace(fullPath) ? fullPath : fileName;
            if (!string.IsNullOrWhiteSpace(displayPath))
                parts.Add("Target=" + displayPath);
            if (!string.IsNullOrWhiteSpace(reason))
                parts.Add("Reason=" + reason);
            if (!string.IsNullOrWhiteSpace(attributes))
                parts.Add("Attributes=" + attributes);
            if (!string.IsNullOrWhiteSpace(fileRef))
                parts.Add("FileRef=" + fileRef);
            if (!string.IsNullOrWhiteSpace(parentFileRef))
                parts.Add("ParentRef=" + parentFileRef);

            string details = string.Join(" | ", parts.ToArray());
            if (details.Length > 500) details = details.Substring(0, 497) + "...";
            return details;
        }

        private static string CollapseSingleLine(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return "";
            string s = value.Replace("\r", " ").Replace("\n", " ").Trim();
            while (s.Contains("  ")) s = s.Replace("  ", " ");
            return s;
        }
    }
}

namespace IR_Collect.Tests
{
    internal static class TreeUsnTestHelpers
    {
        internal static ulong MakeFrn(ulong recordNumber, ushort sequence)
        {
            return ((ulong)sequence << 48) | (recordNumber & 0x0000FFFFFFFFFFFFUL);
        }

        internal static byte[] BuildV2Record(
            ulong frn,
            ulong parentFrn,
            long usn,
            long fileTime,
            uint reason,
            uint attributes,
            string fileName)
        {
            byte[] nameBytes = Encoding.Unicode.GetBytes(fileName ?? "");
            int totalLen = Align8(60 + nameBytes.Length);
            var rec = new byte[totalLen];
            WriteU32(rec, 0x00, (uint)totalLen);
            WriteU16(rec, 0x04, 2);
            WriteU16(rec, 0x06, 0);
            WriteU64(rec, 0x08, frn);
            WriteU64(rec, 0x10, parentFrn);
            WriteI64(rec, 0x18, usn);
            WriteI64(rec, 0x20, fileTime);
            WriteU32(rec, 0x28, reason);
            WriteU32(rec, 0x2C, 0u);
            WriteU32(rec, 0x30, 0u);
            WriteU32(rec, 0x34, attributes);
            WriteU16(rec, 0x38, (ushort)nameBytes.Length);
            WriteU16(rec, 0x3A, 60);
            if (nameBytes.Length > 0)
                Buffer.BlockCopy(nameBytes, 0, rec, 60, nameBytes.Length);
            return rec;
        }

        internal static byte[] BuildV3Record(
            ulong frn,
            ulong parentFrn,
            long usn,
            long fileTime,
            uint reason,
            uint attributes,
            string fileName)
        {
            byte[] nameBytes = Encoding.Unicode.GetBytes(fileName ?? "");
            int totalLen = Align8(76 + nameBytes.Length);
            var rec = new byte[totalLen];
            WriteU32(rec, 0x00, (uint)totalLen);
            WriteU16(rec, 0x04, 3);
            WriteU16(rec, 0x06, 0);
            WriteU64(rec, 0x08, frn);
            WriteU64(rec, 0x18, parentFrn);
            WriteI64(rec, 0x28, usn);
            WriteI64(rec, 0x30, fileTime);
            WriteU32(rec, 0x38, reason);
            WriteU32(rec, 0x3C, 0u);
            WriteU32(rec, 0x40, 0u);
            WriteU32(rec, 0x44, attributes);
            WriteU16(rec, 0x48, (ushort)nameBytes.Length);
            WriteU16(rec, 0x4A, 76);
            if (nameBytes.Length > 0)
                Buffer.BlockCopy(nameBytes, 0, rec, 76, nameBytes.Length);
            return rec;
        }

        internal static byte[] BuildV4RangeRecord(ulong frn, ulong parentFrn, long usn, uint reason, int extentCount)
        {
            int count = Math.Max(0, extentCount);
            int totalLen = 64 + count * 16;
            var rec = new byte[totalLen];
            WriteU32(rec, 0x00, (uint)totalLen);
            WriteU16(rec, 0x04, 4);
            WriteU16(rec, 0x06, 0);
            WriteU64(rec, 0x08, frn);
            WriteU64(rec, 0x18, parentFrn);
            WriteI64(rec, 0x28, usn);
            WriteU32(rec, 0x30, reason);
            WriteU16(rec, 0x3C, (ushort)count);
            WriteU16(rec, 0x3E, 16);
            return rec;
        }

        internal static long WritePageAligned(MemoryStream ms, byte[] record)
        {
            int inPage = (int)(ms.Position % 4096L);
            if (inPage > 0 && inPage + record.Length > 4096)
                PadToPageBoundary(ms);
            long offset = ms.Position;
            ms.Write(record, 0, record.Length);
            return offset;
        }

        internal static void PadToPageBoundary(MemoryStream ms)
        {
            int rem = (int)(ms.Position % 4096L);
            if (rem != 0)
            {
                var pad = new byte[4096 - rem];
                ms.Write(pad, 0, pad.Length);
            }
        }

        internal static void WriteZeroPages(MemoryStream ms, int pages)
        {
            var zeros = new byte[4096];
            for (int i = 0; i < pages; i++)
                ms.Write(zeros, 0, zeros.Length);
        }

        internal static byte[] BuildMftFileNameAttr(ulong parentFrn, string name, byte ns)
        {
            byte[] nameBytes = Encoding.Unicode.GetBytes(name ?? "");
            int contentLen = 0x42 + nameBytes.Length;
            int attrLen = Align8(0x18 + contentLen);
            var attr = new byte[attrLen];
            WriteU32(attr, 0x00, 0x30u);
            WriteU32(attr, 0x04, (uint)attrLen);
            attr[0x08] = 0;
            WriteU32(attr, 0x10, (uint)contentLen);
            WriteU16(attr, 0x14, 0x18);
            WriteU64(attr, 0x18, parentFrn);
            attr[0x18 + 0x40] = (byte)(name != null ? name.Length : 0);
            attr[0x18 + 0x41] = ns;
            if (nameBytes.Length > 0)
                Buffer.BlockCopy(nameBytes, 0, attr, 0x18 + 0x42, nameBytes.Length);
            return attr;
        }

        internal static byte[] BuildMftPaddingAttr(int attrLen)
        {
            int len = Align8(Math.Max(24, attrLen));
            var attr = new byte[len];
            WriteU32(attr, 0x00, 0x60u); // $VOLUME_NAME placeholder
            WriteU32(attr, 0x04, (uint)len);
            attr[0x08] = 0;
            WriteU32(attr, 0x10, 0u);
            WriteU16(attr, 0x14, 0x18);
            return attr;
        }

        internal static byte[] BuildMftAttributeListAttr(ulong extensionRecordRef)
        {
            const int contentLen = 0x20;
            const int attrLen = 0x38;
            var attr = new byte[attrLen];
            WriteU32(attr, 0x00, 0x20u); // $ATTRIBUTE_LIST
            WriteU32(attr, 0x04, (uint)attrLen);
            attr[0x08] = 0; // resident
            WriteU32(attr, 0x10, (uint)contentLen);
            WriteU16(attr, 0x14, 0x18);
            WriteU32(attr, 0x18, 0x30u); // listed type = $FILE_NAME
            WriteU16(attr, 0x18 + 4, (ushort)contentLen);
            WriteU64(attr, 0x18 + 0x10, extensionRecordRef);
            return attr;
        }

        internal static void WriteMftRecord(
            byte[] image,
            int recordIndex,
            int recordSize,
            ushort sequence,
            ushort flags,
            byte[][] attrs,
            bool applyUsaFixup,
            ushort usaSignature = 0x5A3C,
            ulong baseRecordRef = 0UL)
        {
            var rec = new byte[recordSize];
            rec[0] = 0x46; rec[1] = 0x49; rec[2] = 0x4C; rec[3] = 0x45; // "FILE"
            int sectors = recordSize / 512;
            ushort usaOffset = 0x30;
            ushort usaCount = (ushort)(sectors + 1);
            int firstAttr = Align8(usaOffset + usaCount * 2);

            if (applyUsaFixup)
            {
                WriteU16(rec, 0x04, usaOffset);
                WriteU16(rec, 0x06, usaCount);
            }
            WriteU16(rec, 0x10, sequence);
            WriteU16(rec, 0x14, (ushort)firstAttr);
            WriteU16(rec, 0x16, flags);
            WriteU32(rec, 0x1C, (uint)recordSize);
            WriteU64(rec, 0x20, baseRecordRef);
            WriteU32(rec, 0x2C, (uint)recordIndex);

            int pos = firstAttr;
            if (attrs != null)
            {
                for (int i = 0; i < attrs.Length; i++)
                {
                    Buffer.BlockCopy(attrs[i], 0, rec, pos, attrs[i].Length);
                    pos += attrs[i].Length;
                }
            }
            WriteU32(rec, pos, 0xFFFFFFFFu);
            WriteU32(rec, 0x18, (uint)(pos + 4));

            if (applyUsaFixup)
            {
                WriteU16(rec, usaOffset, usaSignature);
                for (int s = 1; s <= sectors; s++)
                {
                    int sectorEnd = s * 512 - 2;
                    rec[usaOffset + s * 2] = rec[sectorEnd];
                    rec[usaOffset + s * 2 + 1] = rec[sectorEnd + 1];
                    WriteU16(rec, sectorEnd, usaSignature);
                }
            }

            Buffer.BlockCopy(rec, 0, image, recordIndex * recordSize, recordSize);
        }

        internal static int Align8(int value)
        {
            return (value + 7) & ~7;
        }

        internal static void WriteU16(byte[] buf, int offset, ushort val)
        {
            buf[offset] = (byte)(val & 0xFF);
            buf[offset + 1] = (byte)((val >> 8) & 0xFF);
        }

        internal static void WriteU32(byte[] buf, int offset, uint val)
        {
            buf[offset] = (byte)(val & 0xFF);
            buf[offset + 1] = (byte)((val >> 8) & 0xFF);
            buf[offset + 2] = (byte)((val >> 16) & 0xFF);
            buf[offset + 3] = (byte)((val >> 24) & 0xFF);
        }

        internal static void WriteU64(byte[] buf, int offset, ulong val)
        {
            WriteU32(buf, offset, (uint)(val & 0xFFFFFFFFUL));
            WriteU32(buf, offset + 4, (uint)(val >> 32));
        }

        internal static void WriteI64(byte[] buf, int offset, long val)
        {
            WriteU64(buf, offset, unchecked((ulong)val));
        }
    }
}
#endif
