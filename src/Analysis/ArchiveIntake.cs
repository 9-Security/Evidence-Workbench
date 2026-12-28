using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using IR_Collect.Utils;

namespace IR_Collect.Analysis
{
    public sealed class ArchiveEntryRecord
    {
        public string OriginalPath { get; set; }
        public string ExtractedPath { get; set; }
        public string EntryType { get; set; }
        public string LinkTarget { get; set; }
        public long SizeBytes { get; set; }
        public string Status { get; set; }
    }

    public sealed class ArchiveExtractionResult
    {
        public string Format { get; set; }
        public int ExtractedFiles { get; set; }
        public long ExtractedBytes { get; set; }
        public int IndexedLinks { get; set; }
        public List<ArchiveEntryRecord> Entries { get; private set; }
        /// <summary>Names that collide on Windows, mostly because it ignores case; the first few are listed.</summary>
        public int NameConflicts { get; private set; }
        public List<string> NameConflictSamples { get; private set; }
        /// <summary>Bounded extraction warnings (for example, companion files that could not be regrouped).</summary>
        public List<string> Warnings { get; private set; }
        public int RegroupFailedMoves { get; internal set; }

        public ArchiveExtractionResult()
        {
            Entries = new List<ArchiveEntryRecord>();
            NameConflictSamples = new List<string>();
            Warnings = new List<string>();
        }

        internal void AddNameConflict(string originalPath)
        {
            NameConflicts++;
            if (NameConflictSamples.Count < 20) NameConflictSamples.Add(ArchiveIntake.PrintableName(originalPath));
        }

        // Extraction state: the next ~dup- number of a path, and the first spelling of each folder.
        internal readonly Dictionary<string, int> NextDuplicate = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        internal readonly Dictionary<string, string> FolderSpelling = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        internal readonly HashSet<string> KnownFolders = new HashSet<string>(StringComparer.Ordinal);
    }

    internal sealed class ArchiveIntakeOptions
    {
        public int MaxArchiveEntries { get; set; }
        public long MaxExtractedBytes { get; set; }
        public long MaxSingleEntryBytes { get; set; }
        public long ExpansionRatioMinimumBytes { get; set; }
        public double MaxExpansionRatio { get; set; }
        public long MinimumFreeSpaceBytes { get; set; }
        public long? AvailableFreeSpaceBytesOverride { get; set; }
        public CancellationToken CancellationToken { get; set; }

        public ArchiveIntakeOptions()
        {
            MaxArchiveEntries = 200000;
            MaxExtractedBytes = 750L * 1024 * 1024 * 1024;
            MaxSingleEntryBytes = 300L * 1024 * 1024 * 1024;
            ExpansionRatioMinimumBytes = 1024L * 1024 * 1024;
            MaxExpansionRatio = 1000.0;
            MinimumFreeSpaceBytes = 1024L * 1024 * 1024;
            CancellationToken = CancellationToken.None;
        }
    }

    /// <summary>
    /// Dependency-free archive intake for native cases and UAC output. UAC defaults to tar (usually
    /// gzip-compressed), while the original application accepted ZIP only.
    /// </summary>
    public static partial class ArchiveIntake
    {
        private const int MaxMetadataEntryBytes = 4 * 1024 * 1024;
        private const int TarBlockSize = 512;

        public static bool IsSupportedArchive(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                return false;

            string lower = path.ToLowerInvariant();
            if (lower.EndsWith(".zip") || lower.EndsWith(".tar") ||
                lower.EndsWith(".tar.gz") || lower.EndsWith(".tgz"))
                return true;

            byte[] magic = ReadMagic(path, 4);
            return IsZipMagic(magic) || IsGzipMagic(magic);
        }

        public static string DetectFormat(string path)
        {
            byte[] magic = ReadMagic(path, 4);
            if (IsZipMagic(magic)) return "zip";
            if (IsGzipMagic(magic)) return "tar.gz";

            string lower = (path ?? "").ToLowerInvariant();
            if (lower.EndsWith(".tar.gz") || lower.EndsWith(".tgz")) return "tar.gz";
            if (lower.EndsWith(".tar")) return "tar";
            if (lower.EndsWith(".zip")) return "zip";
            throw new InvalidDataException("Unsupported evidence archive. Supported formats: ZIP, TAR, TAR.GZ, TGZ.");
        }

        public static ArchiveExtractionResult ExtractSafely(string archivePath, string destination)
        {
            return ExtractSafely(archivePath, destination, new ArchiveIntakeOptions());
        }

        public static ArchiveExtractionResult ExtractSafely(string archivePath, string destination, CancellationToken cancellationToken)
        {
            var options = new ArchiveIntakeOptions();
            options.CancellationToken = cancellationToken;
            return ExtractSafely(archivePath, destination, options);
        }

        internal static ArchiveExtractionResult ExtractSafely(
            string archivePath,
            string destination,
            ArchiveIntakeOptions options, bool requireNew = false)
        {
            if (string.IsNullOrWhiteSpace(archivePath))
                throw new ArgumentException("archivePath is null or empty.", "archivePath");
            if (!File.Exists(archivePath))
                throw new FileNotFoundException("Evidence archive not found.", archivePath);
            if (string.IsNullOrWhiteSpace(destination))
                throw new ArgumentException("destination is null or empty.", "destination");
            if (options == null)
                throw new ArgumentNullException("options");

            ValidateOptions(options);
            options.CancellationToken.ThrowIfCancellationRequested();

            archivePath = Path.GetFullPath(archivePath);
            destination = Path.GetFullPath(destination).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string parent = Path.GetDirectoryName(destination);
            if (string.IsNullOrEmpty(parent))
                throw new InvalidDataException("Evidence extraction destination must have a parent directory.");
            Directory.CreateDirectory(parent);

            string staging = null;
            string candidate = destination + ".partial-" + Guid.NewGuid().ToString("N"); // see StagingSuffixLength
            string format = DetectFormat(archivePath);
            try
            {
                string warning = PrivateDirectory.Create(candidate);
                staging = candidate;
                EnsureDiskCapacity(staging, 0, options);

                ArchiveExtractionResult result;
                if (string.Equals(format, "zip", StringComparison.Ordinal))
                    result = ExtractZip(archivePath, staging, options);
                else
                    result = ExtractTar(archivePath, staging, string.Equals(format, "tar.gz", StringComparison.Ordinal), options);

                options.CancellationToken.ThrowIfCancellationRequested();
                result.Format = format;
                if (result.ExtractedFiles <= 0 && result.IndexedLinks <= 0)
                    throw new InvalidDataException("Evidence archive did not contain any supported file entries.");

                ReserveWrapperLongPathIfUnwrappable(staging, result, options.CancellationToken);
                options.CancellationToken.ThrowIfCancellationRequested();

                RegroupRelocatedCompanions(staging, result, options.CancellationToken);
                options.CancellationToken.ThrowIfCancellationRequested();

                WriteEntryIndex(staging, result.Entries);
                options.CancellationToken.ThrowIfCancellationRequested();
                if (warning.Length != 0) result.Warnings.Add(warning);
                if (requireNew) Directory.Move(staging, destination);
                else PublishStagingDirectory(staging, destination);
                staging = null;
                return result;
            }
            finally
            {
                TryDeleteDirectory(staging);
            }
        }

        private static ArchiveExtractionResult ExtractZip(
            string archivePath,
            string destination,
            ArchiveIntakeOptions options)
        {
            var result = new ArchiveExtractionResult();
            PreflightZip(archivePath, destination, options);
            int entryCount = 0;
            using (ZipArchive archive = ZipFile.OpenRead(archivePath))
            {
                foreach (ZipArchiveEntry entry in archive.Entries)
                {
                    options.CancellationToken.ThrowIfCancellationRequested();
                    entryCount++;
                    EnsureArchiveLimits(entryCount, result.ExtractedBytes, 0, options);
                    if (string.IsNullOrEmpty(entry.FullName)) continue;
                    bool isDirectory = IsZipDirectory(entry);
                    string name = NormalizeZipName(entry.FullName, isDirectory);

                    string safeRelative;
                    bool renamed;
                    if (isDirectory && IsArchiveRoot(name)) continue;
                    if (!TryMapArchivePath(name, isDirectory, destination, out safeRelative, out renamed))
                        throw new InvalidDataException("Archive entry path was rejected: " + PrintableName(name));

                    bool isSymlink = IsZipSymlink(entry);
                    long size = 0;
                    try { size = entry.Length; } catch { }
                    EnsureArchiveLimits(entryCount, result.ExtractedBytes, size, options);

                    if (isDirectory)
                    {
                        string dirPath = PlaceDirectory(destination, safeRelative, name, result, ref renamed);
                        result.Entries.Add(CreateEntry(name, ToRelative(destination, dirPath), "directory", "", size,
                            size > 0 ? "content-skipped" : renamed ? "renamed-for-windows" : "indexed"));
                        continue;
                    }

                    if (isSymlink)
                    {
                        string target = ReadZipLinkTarget(entry);
                        result.IndexedLinks++;
                        result.Entries.Add(CreateEntry(name, safeRelative, "symbolic-link", target, size, "link-indexed"));
                        continue;
                    }

                    string destinationPath = PlaceFile(destination, safeRelative, name, result, ref renamed);
                    EnsureDiskCapacity(destination, size, options);

                    using (Stream input = entry.Open())
                    using (FileStream output = new FileStream(destinationPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        long copied = CopyLimited(input, output, options.MaxSingleEntryBytes, options.CancellationToken);
                        if (size > 0 && copied != size)
                            throw new InvalidDataException("ZIP entry size mismatch: " + PrintableName(name));
                        result.ExtractedBytes += copied;
                        size = copied;
                    }

                    TrySetLastWriteTime(destinationPath, entry.LastWriteTime.UtcDateTime);
                    result.ExtractedFiles++;
                    result.Entries.Add(CreateEntry(name, ToRelative(destination, destinationPath), "file", "", size,
                        renamed ? "renamed-for-windows" : "extracted"));
                }
            }
            return result;
        }

        private static ArchiveExtractionResult ExtractTar(
            string archivePath,
            string destination,
            bool gzip,
            ArchiveIntakeOptions options)
        {
            var result = new ArchiveExtractionResult();
            long compressedBytes = new FileInfo(archivePath).Length;
            using (FileStream file = new FileStream(archivePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (Stream input = gzip ? (Stream)new GZipStream(file, CompressionMode.Decompress) : file)
            {
                byte[] header = new byte[TarBlockSize];
                string pendingLongName = null;
                string pendingLongLink = null;
                var pendingPax = new Dictionary<string, string>(StringComparer.Ordinal);
                var globalPax = new Dictionary<string, string>(StringComparer.Ordinal);
                int entryCount = 0;

                while (ReadBlock(input, header))
                {
                    options.CancellationToken.ThrowIfCancellationRequested();
                    if (IsZeroBlock(header)) break;
                    ValidateTarChecksum(header);
                    entryCount++;
                    EnsureArchiveLimits(entryCount, result.ExtractedBytes, 0, options);

                    string name = ReadTarString(header, 0, 100);
                    string prefix = ReadTarString(header, 345, 155);
                    if (!string.IsNullOrEmpty(prefix)) name = prefix.TrimEnd('/') + "/" + name;
                    char type = (char)header[156];
                    long size = ReadTarNumber(header, 124, 12);
                    long mtime = ReadTarNumber(header, 136, 12);
                    string linkName = ReadTarString(header, 157, 100);
                    EnsureArchiveLimits(entryCount, result.ExtractedBytes, size, options);

                    if (type == 'L' || type == 'K' || type == 'x' || type == 'g')
                    {
                        if (size > MaxMetadataEntryBytes)
                            throw new InvalidDataException("TAR metadata entry exceeds the supported size limit.");
                        byte[] metadata = ReadTarPayload(input, size, options.CancellationToken);
                        SkipTarPadding(input, size, options.CancellationToken);
                        if (type == 'L') pendingLongName = Encoding.UTF8.GetString(metadata).TrimEnd('\0');
                        else if (type == 'K') pendingLongLink = Encoding.UTF8.GetString(metadata).TrimEnd('\0');
                        else ParsePax(metadata, type == 'g' ? globalPax : pendingPax);
                        continue;
                    }

                    if (!string.IsNullOrEmpty(pendingLongName)) name = pendingLongName;
                    string paxValue;
                    if (TryGetPaxValue(globalPax, pendingPax, "path", out paxValue) && !string.IsNullOrEmpty(paxValue)) name = paxValue;
                    if (!string.IsNullOrEmpty(pendingLongLink)) linkName = pendingLongLink;
                    if (TryGetPaxValue(globalPax, pendingPax, "linkpath", out paxValue) && !string.IsNullOrEmpty(paxValue)) linkName = paxValue;
                    if (TryGetPaxValue(globalPax, pendingPax, "size", out paxValue))
                    {
                        long paxSize;
                        if (long.TryParse(paxValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out paxSize))
                            size = paxSize;
                    }
                    if (TryGetPaxValue(globalPax, pendingPax, "mtime", out paxValue))
                    {
                        double paxTime;
                        if (double.TryParse(paxValue, NumberStyles.Float, CultureInfo.InvariantCulture, out paxTime))
                            mtime = (long)Math.Floor(paxTime);
                    }

                    pendingLongName = null;
                    pendingLongLink = null;
                    pendingPax.Clear();
                    EnsureArchiveLimits(entryCount, result.ExtractedBytes, size, options);
                    if (gzip && (type == '\0' || type == '0' || type == '7'))
                        EnsureExpansionRatio(result.ExtractedBytes + size, compressedBytes, options);

                    string safeRelative;
                    bool renamed;
                    bool isRegular = type == '\0' || type == '0' || type == '7';
                    // Old TAR writers store a directory as a regular entry with a trailing slash.
                    bool isDirectory = type == '5' || (isRegular && name.EndsWith("/", StringComparison.Ordinal));
                    if (isDirectory && IsArchiveRoot(name))
                    {
                        SkipExactly(input, size, options.CancellationToken);
                        SkipTarPadding(input, size, options.CancellationToken);
                        continue;
                    }
                    if (!TryMapArchivePath(name, isDirectory, destination, out safeRelative, out renamed))
                        throw new InvalidDataException("Archive entry path was rejected: " + PrintableName(name));

                    bool isLink = type == '1' || type == '2';

                    if (isDirectory)
                    {
                        string dirPath = PlaceDirectory(destination, safeRelative, name, result, ref renamed);
                        result.Entries.Add(CreateEntry(name, ToRelative(destination, dirPath), "directory", "", size,
                            size > 0 ? "content-skipped" : renamed ? "renamed-for-windows" : "indexed"));
                        SkipExactly(input, size, options.CancellationToken);
                    }
                    else if (isLink)
                    {
                        result.IndexedLinks++;
                        result.Entries.Add(CreateEntry(name, safeRelative, type == '2' ? "symbolic-link" : "hard-link",
                            linkName, size, "link-indexed"));
                        SkipExactly(input, size, options.CancellationToken);
                    }
                    else if (isRegular)
                    {
                        string destinationPath = PlaceFile(destination, safeRelative, name, result, ref renamed);
                        EnsureDiskCapacity(destination, size, options);

                        using (FileStream output = new FileStream(destinationPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                            CopyExactly(input, output, size, options);
                        result.ExtractedBytes += size;
                        result.ExtractedFiles++;
                        TrySetUnixLastWriteTime(destinationPath, mtime);
                        result.Entries.Add(CreateEntry(name, ToRelative(destination, destinationPath), "file", "", size,
                            renamed ? "renamed-for-windows" : "extracted"));
                    }
                    else
                    {
                        SkipExactly(input, size, options.CancellationToken);
                        result.Entries.Add(CreateEntry(name, safeRelative, "special-" + type, linkName, size, "metadata-only"));
                    }

                    SkipTarPadding(input, size, options.CancellationToken);
                }
            }
            return result;
        }

        private static void WriteEntryIndex(string destination, List<ArchiveEntryRecord> entries)
        {
            string path = Path.Combine(destination, ArtifactNames.UacArchiveEntriesCsv);
            using (var sw = new StreamWriter(path, false, new UTF8Encoding(false)))
            {
                sw.WriteLine("OriginalPath,ExtractedPath,EntryType,LinkTarget,SizeBytes,Status");
                foreach (ArchiveEntryRecord entry in entries)
                {
                    sw.WriteLine(string.Join(",", new string[] {
                        CsvUtils.EscapeField(EncodeIndexName(entry.OriginalPath)),
                        CsvUtils.EscapeField(entry.ExtractedPath ?? ""),
                        CsvUtils.EscapeField(EncodeIndexName(entry.EntryType)),
                        CsvUtils.EscapeField(EncodeIndexName(entry.LinkTarget)),
                        entry.SizeBytes.ToString(CultureInfo.InvariantCulture),
                        CsvUtils.EscapeField(entry.Status ?? "")
                    }));
                }
            }
        }

        /// <summary>
        /// Maps files moved to __longpath__ during extraction back to the path they would have had.
        /// Names are encoded as on disk, so the result may be longer than Windows allows but has no illegal characters.
        /// The folder name is a hash of the original path (or of the companion group base for hive/SRUM companion
        /// files, in which case the extracted file name must also match the sanitized original file name),
        /// so a forged or damaged index row is not accepted.
        /// </summary>
        internal static Dictionary<string, string> ReadRelocatedPaths(string root)
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string index = Path.Combine(root, ArtifactNames.UacArchiveEntriesCsv);
            if (!File.Exists(index)) return map;
            using (var reader = new StreamReader(index, Encoding.UTF8))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.IndexOf(LongPathFolder + "/", StringComparison.Ordinal) < 0) continue;
                    string[] fields = CsvUtils.SplitLine(line);
                    if (fields.Length < 2) continue;
                    string[] moved = fields[1].Split('/');
                    if (moved.Length != 3 || moved[0] != LongPathFolder) continue;
                    // Indexes written before 0.28 have the name without encoding; try the decoded name first
                    // and accept the raw name only if the decoded one fails both companion and per-file checks.
                    bool inWrapper = fields.Length > 5 && fields[5].EndsWith(InWrapperSuffix, StringComparison.Ordinal);
                    string decoded = DecodeIndexName(fields[0]);
                    string original;
                    if (MatchesRelocationIndexRow(moved[1], moved[2], decoded, inWrapper))
                        original = decoded;
                    else if (!string.Equals(fields[0], decoded, StringComparison.Ordinal) &&
                        MatchesRelocationIndexRow(moved[1], moved[2], fields[0], inWrapper))
                        original = fields[0];
                    else
                        continue;
                    string path = DiskPath(original);
                    map[fields[1]] = inWrapper ? path.Substring(path.IndexOf('/') + 1) : path;
                }
            }
            return map;
        }

        /// <summary>
        /// Makes the only top folder of an extracted archive the place of the relocated files and the index, so that
        /// the folder is a complete collection. Returns false and changes nothing when that is not possible.
        /// </summary>
        internal static bool TryMoveIntoWrapper(string root, string wrapper)
        {
            string index = Path.Combine(root, ArtifactNames.UacArchiveEntriesCsv), newIndex = Path.Combine(wrapper, ArtifactNames.UacArchiveEntriesCsv);
            string relocated = Path.Combine(root, LongPathFolder), newRelocated = Path.Combine(wrapper, LongPathFolder);
            string name = Path.GetFileName(wrapper);
            if (name.Length + 1 > StagingSuffixLength || File.Exists(newIndex) || Directory.Exists(newIndex) ||
                File.Exists(newRelocated) || Directory.Exists(newRelocated)) return false;
            try
            {
                using (var reader = new StreamReader(index, Encoding.UTF8))
                using (var writer = new StreamWriter(newIndex, false, new UTF8Encoding(false)))
                {
                    writer.WriteLine(reader.ReadLine());
                    string line;
                    while ((line = reader.ReadLine()) != null)
                    {
                        string[] fields = CsvUtils.SplitLine(line);
                        if (fields.Length != 6) throw new InvalidDataException("unexpected index row");
                        // ExtractedPath is relative to the folder of the index. OriginalPath stays as in the archive.
                        if (fields[1].StartsWith(LongPathFolder + "/", StringComparison.Ordinal))
                        {
                            // Another top folder may exist only in relocated paths; its files do not belong here.
                            if (!DiskPath(DecodeIndexName(fields[0])).StartsWith(name + "/", StringComparison.OrdinalIgnoreCase))
                                throw new InvalidDataException("the archive has more than one top folder");
                            fields[5] += InWrapperSuffix;
                        }
                        else if (fields[1].StartsWith(name + "/", StringComparison.OrdinalIgnoreCase)) fields[1] = fields[1].Substring(name.Length + 1);
                        else if (string.Equals(fields[1], name, StringComparison.OrdinalIgnoreCase)) fields[1] = ".";
                        else fields[1] = "../" + fields[1];
                        writer.WriteLine(string.Join(",", fields.Select(f => CsvUtils.EscapeField(f)).ToArray()));
                    }
                }
                Directory.Move(relocated, newRelocated);
            }
            catch (Exception ex)
            {
                if (!(ex is IOException || ex is UnauthorizedAccessException || ex is InvalidDataException)) throw;
                Logger.Warning("Archive wrapper folder: " + ex.Message);
                try { File.Delete(newIndex); } catch (Exception inner) { Logger.Warning("Archive wrapper index: " + inner.Message); }
                return false;
            }
            // The old index is outside the evidence now; a leftover does no harm.
            try { File.Delete(index); } catch (Exception ex) { Logger.Warning("Archive entry index: " + ex.Message); }
            return true;
        }

        private const string InWrapperSuffix = ";in-wrapper";

        // The path an archive entry would have on disk without relocation.
        private static string DiskPath(string original)
        {
            return string.Join("/", original.Split(new[] { '/' }, StringSplitOptions.RemoveEmptyEntries)
                .Where(p => p != ".").Select(SanitizeWindowsComponent).ToArray());
        }

        // Index rows are read line by line, and messages go to a log: a name must not start a new line.
        private static string EncodeIndexName(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            var sb = new StringBuilder();
            foreach (char c in value)
                if (c == '%' || char.IsControl(c)) sb.Append('%').Append(((int)c).ToString("X4", CultureInfo.InvariantCulture));
                else sb.Append(c);
            return sb.ToString();
        }

        private static string DecodeIndexName(string value)
        {
            return System.Text.RegularExpressions.Regex.Replace(value, "%(00[0-9A-F][0-9A-F])", m =>
                ((char)int.Parse(m.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture)).ToString());
        }

        internal static string PrintableName(string value)
        {
            string text = EncodeIndexName(value);
            return text.Length > 200 ? text.Substring(0, 200) + "..." : text;
        }

        private static ArchiveEntryRecord CreateEntry(string original, string extracted, string type, string target, long size, string status)
        {
            return new ArchiveEntryRecord
            {
                OriginalPath = original ?? "",
                ExtractedPath = (extracted ?? "").Replace('\\', '/'),
                EntryType = type ?? "",
                LinkTarget = target ?? "",
                SizeBytes = size,
                Status = status ?? ""
            };
        }

        internal const string LongPathFolder = "__longpath__";

        /// <summary>Paths were kept short enough for the staging folder, so the final ones have this much room left.</summary>
        internal const int StagingSuffixLength = 41;

        /// <summary>Name of the folder under __longpath__ that holds the file with this archive path.</summary>
        internal static string RelocationKey(string path)
        {
            return HashText(path).Substring(0, 24);
        }

        // ZIP writers on Windows may separate folders with a backslash. In a name where that reading gives
        // "..", it is part of a Linux file name instead. In TAR it always is, and is encoded like ':'.
        private static string NormalizeZipName(string name, bool isDirectory)
        {
            if (!isDirectory && name.EndsWith("\\", StringComparison.Ordinal)) return name;
            string slashed = name.Replace('\\', '/');
            return HasParentSegment(slashed) && !HasParentSegment(name) ? name : slashed;
        }

        // A folder has no content: with content, a name that ends with a backslash is a Linux file.
        private static bool IsZipDirectory(ZipArchiveEntry entry)
        {
            return entry.FullName.EndsWith("/", StringComparison.Ordinal) ||
                (entry.FullName.EndsWith("\\", StringComparison.Ordinal) && entry.Length == 0);
        }

        private static bool HasParentSegment(string path)
        {
            return Array.IndexOf(path.Split('/'), "..") >= 0;
        }

        // "./" is the first entry of an archive made with "tar -c .".
        private static bool IsArchiveRoot(string name)
        {
            return !name.StartsWith("/", StringComparison.Ordinal) &&
                name.Split(new char[] { '/' }, StringSplitOptions.RemoveEmptyEntries).All(p => p == ".");
        }

        private static string PlaceDirectory(string destination, string relative, string original,
            ArchiveExtractionResult result, ref bool renamed)
        {
            string path = ResolveDestination(destination, relative, ref renamed, original, true);
            try
            {
                Directory.CreateDirectory(path);
                NoteFolder(relative, original, result);
                return path;
            }
            catch (IOException)
            {
                // Linux allows a file "A" next to a folder "a". The later one gets its own folder.
                string moved = ResolveDestination(destination,
                    RelocatedPath(destination, original, Path.GetFileName(path), true), ref renamed, original, true);
                if (string.Equals(moved, path, StringComparison.OrdinalIgnoreCase)) throw;
                Directory.CreateDirectory(moved);
                renamed = true;
                result.AddNameConflict(original);
                return moved;
            }
        }

        private static string PlaceFile(string destination, string relative, string original,
            ArchiveExtractionResult result, ref bool renamed)
        {
            string wanted = ResolveDestination(destination, relative, ref renamed, original);
            string path = MakeUniqueDestination(wanted, destination, original, result, ref renamed);
            bool conflict = !string.Equals(path, wanted, StringComparison.Ordinal);
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path));
            }
            catch (IOException)
            {
                string moved = ResolveDestination(destination,
                    RelocatedPath(destination, original, Path.GetFileName(wanted), false), ref renamed, original, false);
                if (string.Equals(moved, wanted, StringComparison.OrdinalIgnoreCase)) throw;
                path = MakeUniqueDestination(moved, destination, original, result, ref renamed);
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                renamed = true;
                conflict = true;
            }
            if (conflict) result.AddNameConflict(original);
            else NoteFolder(Path.GetDirectoryName(relative), original, result);
            return path;
        }

        // Folders whose names differ only by case become one folder on Windows.
        private static void NoteFolder(string relative, string original, ArchiveExtractionResult result)
        {
            bool merged = false;
            while (!string.IsNullOrEmpty(relative) && result.KnownFolders.Add(relative))
            {
                string first;
                if (!result.FolderSpelling.TryGetValue(relative, out first)) result.FolderSpelling[relative] = relative;
                // Compare the last name only: below a merged folder every path differs.
                else if (!string.Equals(Path.GetFileName(first), Path.GetFileName(relative), StringComparison.Ordinal)) merged = true;
                relative = Path.GetDirectoryName(relative);
            }
            if (merged) result.AddNameConflict(original);
        }

        private static string RelocatedPath(string destination, string original, string fileName, bool isDirectory)
        {
            string basePath = isDirectory ? null : CompanionBase(original);
            string key = RelocationKey(basePath ?? original);
            string folder = Path.Combine(LongPathFolder, key);
            // Archived journal names have about 80 characters and can still pass the Windows limit.
            // Keep the end, which has the type; the entry index holds the full name.
            // The prefix keeps the cut name from starting as a Windows device name.
            int length = Path.Combine(destination, folder).Length;
            int room = Math.Max(20, 240 - length - 2);
            // Other parsers recognize some files by how the name starts, so cut only what Windows refuses.
            if (length + 1 + fileName.Length > (isDirectory ? 247 : MaxWindowsPath) && fileName.Length > room)
            {
                int start = fileName.Length - room;
                if (char.IsLowSurrogate(fileName[start])) start++;
                fileName = "_" + fileName.Substring(start);
            }
            return Path.Combine(folder, fileName);
        }

        private const int MaxWindowsPath = 259;

        // original uses '/' as its only separator; a backslash is part of a name.
        private static bool TryMapArchivePath(string original, bool isDirectory, string destination, out string relative, out bool renamed)
        {
            relative = "";
            renamed = false;
            if (string.IsNullOrEmpty(original)) return false;
            if (original.StartsWith("/", StringComparison.Ordinal) ||
                original.StartsWith("\\", StringComparison.Ordinal) ||
                (original.Length >= 2 && char.IsLetter(original[0]) && original[1] == ':'))
                return false;

            string[] parts = original.Split(new char[] { '/' }, StringSplitOptions.RemoveEmptyEntries);
            var safeParts = new List<string>();
            foreach (string part in parts)
            {
                if (part == "..") return false;
                if (part == ".") continue;
                string safe = SanitizeWindowsComponent(part);
                if (!string.Equals(safe, part, StringComparison.Ordinal)) renamed = true;
                safeParts.Add(safe);
            }
            if (safeParts.Count == 0) return false;
            // The entry index and relocation folder are written at the extraction root, so archive
            // content must not occupy them. Wrapper-level __longpath__ is reserved after extraction
            // only when the staging root will be unwrapped by CaseManager.FindEvidenceRoot.
            if (string.Equals(safeParts[0], ArtifactNames.UacArchiveEntriesCsv, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(safeParts[0], LongPathFolder, StringComparison.OrdinalIgnoreCase))
            {
                safeParts[0] = "%005F" + safeParts[0];
                renamed = true;
            }

            relative = string.Join(Path.DirectorySeparatorChar.ToString(), safeParts.ToArray());
            string candidate = Path.Combine(destination, relative);
            // Framework path limits apply to the full staging path, not the archive name.
            if (candidate.Length > (isDirectory ? 247 : MaxWindowsPath) ||
                (!isDirectory && Path.GetDirectoryName(candidate).Length > 247))
            {
                relative = RelocatedPath(destination, original, safeParts[safeParts.Count - 1], isDirectory);
                renamed = true;
            }
            return true;
        }

        // Windows ignores the extension and any spaces before it.
        private static readonly HashSet<string> ReservedNames = new HashSet<string>(
            new[] { "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$" }.Concat(
                from port in new[] { "COM", "LPT" } from digit in "0123456789\u00B9\u00B2\u00B3" select port + digit),
            StringComparer.OrdinalIgnoreCase);

        private static string SanitizeWindowsComponent(string value)
        {
            if (string.IsNullOrEmpty(value)) return "%0000";
            var sb = new StringBuilder();
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                // .NET path functions also drop trailing Unicode spaces such as U+00A0 and U+0085.
                bool trailingDotOrSpace = i == value.Length - 1 && (c == '.' || char.IsWhiteSpace(c));
                if (char.IsControl(c) || c == '<' || c == '>' || c == ':' || c == '"' || c == '/' ||
                    c == '\\' || c == '|' || c == '?' || c == '*' || c == '%' || trailingDotOrSpace)
                    sb.Append('%').Append(((int)c).ToString("X4", CultureInfo.InvariantCulture));
                else
                    sb.Append(c);
            }

            string safe = sb.ToString();
            string stem = safe;
            int dot = stem.IndexOf('.');
            if (dot >= 0) stem = stem.Substring(0, dot);
            if (ReservedNames.Contains(stem.TrimEnd()))
                safe = "%005F" + safe;
            if (safe.Length > 120)
            {
                // Parsers choose files by extension, so a cut name keeps it.
                int extension = safe.LastIndexOf('.');
                safe = safe.Substring(0, 80) + "~" + HashText(value).Substring(0, 20) +
                    (extension >= 80 && safe.Length - extension <= 16 ? safe.Substring(extension) : "");
            }
            return safe;
        }

        private static string ResolveDestination(string destination, string relative, ref bool renamed, string original = null, bool isDirectory = false)
        {
            string root = Path.GetFullPath(destination).TrimEnd(Path.DirectorySeparatorChar, '/', '\\') + Path.DirectorySeparatorChar;
            string full;
            try { full = Path.GetFullPath(Path.Combine(destination, relative)); }
            catch (PathTooLongException)
            {
                renamed = true;
                full = Path.GetFullPath(Path.Combine(destination,
                    RelocatedPath(destination, original ?? relative.Replace(Path.DirectorySeparatorChar, '/').Replace("%0025", "%"), Path.GetFileName(relative), isDirectory)));
            }
            if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Archive entry escaped the extraction root.");
            return full;
        }

        private static string MakeUniqueDestination(string destinationPath, string root, string original,
            ArchiveExtractionResult result, ref bool renamed)
        {
            if (!File.Exists(destinationPath) && !Directory.Exists(destinationPath))
                return destinationPath;

            string dir = Path.GetDirectoryName(destinationPath) ?? root;
            string name = Path.GetFileNameWithoutExtension(destinationPath);
            string ext = Path.GetExtension(destinationPath);
            if (ext.Length > 16) { name += ext; ext = ""; }
            string suffix = "~dup-" + HashText(original + "|" + destinationPath).Substring(0, 12);
            string candidate, key = destinationPath + "|" + suffix;
            int counter;
            result.NextDuplicate.TryGetValue(key, out counter);
            do
            {
                string tail = suffix + (counter == 0 ? "" : "-" + counter.ToString(CultureInfo.InvariantCulture)) + ext;
                int room = MaxWindowsPath - dir.Length - 1 - tail.Length;
                if (room < 1)
                {
                    // Already moved aside once: a second move would not get shorter and would never end.
                    if (string.Equals(Path.GetFileName(Path.GetDirectoryName(dir)), LongPathFolder, StringComparison.Ordinal))
                        throw new PathTooLongException("Archive entry name does not fit even after it was moved aside.");
                    renamed = true;
                    string moved = Path.Combine(root, RelocatedPath(root, original, Path.GetFileName(destinationPath), false));
                    return MakeUniqueDestination(moved, root, original, result, ref renamed);
                }
                candidate = Path.Combine(dir, (name.Length > room ? name.Substring(0, room) : name) + tail);
                counter++;
            } while (File.Exists(candidate) || Directory.Exists(candidate));
            result.NextDuplicate[key] = counter;
            renamed = true;
            return candidate;
        }

        private static string ToRelative(string root, string path)
        {
            string rootFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, '/', '\\') + Path.DirectorySeparatorChar;
            string full = Path.GetFullPath(path);
            return full.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase) ? full.Substring(rootFull.Length) : Path.GetFileName(full);
        }

        private static bool IsZipSymlink(ZipArchiveEntry entry)
        {
            try
            {
                int unixMode = (entry.ExternalAttributes >> 16) & 0xF000;
                return unixMode == 0xA000;
            }
            catch { return false; }
        }

        private static string ReadZipLinkTarget(ZipArchiveEntry entry)
        {
            try
            {
                if (entry.Length <= 0 || entry.Length > 65536) return "";
                using (StreamReader sr = new StreamReader(entry.Open(), Encoding.UTF8, true))
                    return sr.ReadToEnd().TrimEnd('\0', '\r', '\n');
            }
            catch { return ""; }
        }

        private static long CopyLimited(Stream input, Stream output, long limit, CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[81920];
            long total = 0;
            int read;
            while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                total += read;
                if (total > limit) throw new InvalidDataException("Archive entry exceeded the supported size limit.");
                output.Write(buffer, 0, read);
            }
            return total;
        }

        private static void CopyExactly(Stream input, Stream output, long count, ArchiveIntakeOptions options)
        {
            if (count < 0 || count > options.MaxSingleEntryBytes)
                throw new InvalidDataException("Archive entry size is outside the supported range.");
            byte[] buffer = new byte[81920];
            long remaining = count;
            while (remaining > 0)
            {
                options.CancellationToken.ThrowIfCancellationRequested();
                int wanted = (int)Math.Min((long)buffer.Length, remaining);
                int read = input.Read(buffer, 0, wanted);
                if (read <= 0) throw new EndOfStreamException("Unexpected end of TAR entry.");
                output.Write(buffer, 0, read);
                remaining -= read;
            }
        }

        private static void SkipExactly(Stream input, long count, CancellationToken cancellationToken)
        {
            if (count <= 0) return;
            byte[] buffer = new byte[81920];
            long remaining = count;
            while (remaining > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int wanted = (int)Math.Min((long)buffer.Length, remaining);
                int read = input.Read(buffer, 0, wanted);
                if (read <= 0) throw new EndOfStreamException("Unexpected end of TAR stream.");
                remaining -= read;
            }
        }

        private static bool ReadBlock(Stream input, byte[] block)
        {
            int offset = 0;
            while (offset < block.Length)
            {
                int read = input.Read(block, offset, block.Length - offset);
                if (read <= 0)
                {
                    if (offset == 0) return false;
                    throw new EndOfStreamException("Truncated TAR header.");
                }
                offset += read;
            }
            return true;
        }

        private static byte[] ReadTarPayload(Stream input, long size, CancellationToken cancellationToken)
        {
            byte[] data = new byte[(int)size];
            int offset = 0;
            while (offset < data.Length)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int read = input.Read(data, offset, data.Length - offset);
                if (read <= 0) throw new EndOfStreamException("Truncated TAR metadata entry.");
                offset += read;
            }
            return data;
        }

        private static void SkipTarPadding(Stream input, long size, CancellationToken cancellationToken)
        {
            long remainder = size % TarBlockSize;
            if (remainder != 0) SkipExactly(input, TarBlockSize - remainder, cancellationToken);
        }

        private static string ReadTarString(byte[] buffer, int offset, int length)
        {
            int end = offset;
            int max = Math.Min(buffer.Length, offset + length);
            while (end < max && buffer[end] != 0) end++;
            return Encoding.UTF8.GetString(buffer, offset, end - offset);
        }

        private static long ReadTarNumber(byte[] buffer, int offset, int length)
        {
            if ((buffer[offset] & 0x80) != 0)
            {
                long value = buffer[offset] & 0x7f;
                for (int i = 1; i < length; i++) value = (value << 8) | buffer[offset + i];
                return value;
            }

            string text = Encoding.ASCII.GetString(buffer, offset, length).Trim('\0', ' ');
            if (text.Length == 0) return 0;
            long valueOctal = 0;
            foreach (char c in text)
            {
                if (c < '0' || c > '7') break;
                checked { valueOctal = (valueOctal * 8) + (c - '0'); }
            }
            return valueOctal;
        }

        private static void ValidateTarChecksum(byte[] header)
        {
            long expected = ReadTarNumber(header, 148, 8);
            long actual = 0;
            for (int i = 0; i < header.Length; i++)
                actual += (i >= 148 && i < 156) ? 32 : header[i];
            if (expected != 0 && expected != actual)
                throw new InvalidDataException("TAR header checksum mismatch.");
        }

        private static bool IsZeroBlock(byte[] block)
        {
            for (int i = 0; i < block.Length; i++)
                if (block[i] != 0) return false;
            return true;
        }

        private static void ParsePax(byte[] data, Dictionary<string, string> values)
        {
            if (data == null || data.Length == 0 || values == null) return;
            int offset = 0;
            while (offset < data.Length)
            {
                int space = offset;
                while (space < data.Length && data[space] != (byte)' ') space++;
                if (space <= offset) break;
                int length;
                string lengthText = Encoding.ASCII.GetString(data, offset, space - offset);
                if (!int.TryParse(lengthText, NumberStyles.Integer, CultureInfo.InvariantCulture, out length) || length <= 0)
                    break;
                int recordEnd = Math.Min(data.Length, offset + length);
                int valueLength = recordEnd - space - 1;
                if (valueLength <= 0) break;
                // The record ends with one newline; a file name may end with more.
                string record = Encoding.UTF8.GetString(data, space + 1, valueLength);
                if (record.EndsWith("\n", StringComparison.Ordinal)) record = record.Substring(0, record.Length - 1);
                int equals = record.IndexOf('=');
                if (equals > 0) values[record.Substring(0, equals)] = record.Substring(equals + 1);
                offset += length;
            }
        }

        private static bool TryGetPaxValue(Dictionary<string, string> globalValues, Dictionary<string, string> entryValues, string key, out string value)
        {
            value = null;
            if (entryValues != null && entryValues.TryGetValue(key, out value))
                return true;
            return globalValues != null && globalValues.TryGetValue(key, out value);
        }

        private static void EnsureArchiveLimits(
            int entryCount,
            long extractedBytes,
            long nextSize,
            ArchiveIntakeOptions options)
        {
            if (entryCount > options.MaxArchiveEntries)
                throw new InvalidDataException("Archive entry count exceeded the safety limit of " + options.MaxArchiveEntries + ".");
            if (nextSize < 0 || nextSize > options.MaxSingleEntryBytes)
                throw new InvalidDataException("Archive entry size exceeded the safety limit.");
            if (extractedBytes > options.MaxExtractedBytes - nextSize)
                throw new InvalidDataException("Archive expanded size exceeded the safety limit.");
        }

        private static void PreflightZip(string archivePath, string destination, ArchiveIntakeOptions options)
        {
            int entryCount = 0;
            long expandedBytes = 0;
            long compressedBytes = 0;
            using (ZipArchive archive = ZipFile.OpenRead(archivePath))
            {
                foreach (ZipArchiveEntry entry in archive.Entries)
                {
                    options.CancellationToken.ThrowIfCancellationRequested();
                    entryCount++;
                    long size = entry.Length;
                    EnsureArchiveLimits(entryCount, expandedBytes, size, options);

                    bool isDirectory = IsZipDirectory(entry);
                    if (!isDirectory && !IsZipSymlink(entry))
                    {
                        expandedBytes += size;
                        compressedBytes += entry.CompressedLength;
                        EnsureExpansionRatio(expandedBytes, compressedBytes, options);
                    }
                }
            }

            EnsureDiskCapacity(destination, expandedBytes, options);
        }

        private static void EnsureExpansionRatio(
            long expandedBytes,
            long compressedBytes,
            ArchiveIntakeOptions options)
        {
            if (expandedBytes < options.ExpansionRatioMinimumBytes)
                return;
            if (compressedBytes <= 0 ||
                ((double)expandedBytes / (double)compressedBytes) > options.MaxExpansionRatio)
                throw new InvalidDataException("Archive expansion ratio exceeded the safety limit.");
        }

        private static void EnsureDiskCapacity(
            string destination,
            long nextWriteBytes,
            ArchiveIntakeOptions options)
        {
            options.CancellationToken.ThrowIfCancellationRequested();
            long available;
            if (options.AvailableFreeSpaceBytesOverride.HasValue)
            {
                available = options.AvailableFreeSpaceBytesOverride.Value;
            }
            else
            {
                string root = Path.GetPathRoot(Path.GetFullPath(destination));
                if (string.IsNullOrEmpty(root))
                    throw new IOException("Unable to resolve the destination volume for archive extraction.");
                available = new DriveInfo(root).AvailableFreeSpace;
            }

            long required = nextWriteBytes;
            if (required > long.MaxValue - options.MinimumFreeSpaceBytes)
                required = long.MaxValue;
            else
                required += options.MinimumFreeSpaceBytes;
            if (available < required)
                throw new IOException(
                    "Insufficient free space for evidence extraction. Required " +
                    required.ToString(CultureInfo.InvariantCulture) + " bytes; available " +
                    available.ToString(CultureInfo.InvariantCulture) + " bytes.");
        }

        private static void ValidateOptions(ArchiveIntakeOptions options)
        {
            if (options.MaxArchiveEntries <= 0)
                throw new ArgumentOutOfRangeException("options.MaxArchiveEntries");
            if (options.MaxExtractedBytes <= 0 || options.MaxSingleEntryBytes <= 0)
                throw new ArgumentOutOfRangeException("options", "Archive byte limits must be positive.");
            if (options.MaxSingleEntryBytes > options.MaxExtractedBytes)
                throw new ArgumentException("The single-entry limit cannot exceed the total extraction limit.", "options");
            if (options.ExpansionRatioMinimumBytes < 0 || options.MaxExpansionRatio <= 1.0)
                throw new ArgumentOutOfRangeException("options", "Archive expansion-ratio limits are invalid.");
            if (options.MinimumFreeSpaceBytes < 0)
                throw new ArgumentOutOfRangeException("options.MinimumFreeSpaceBytes");
        }

        private static void PublishStagingDirectory(string staging, string destination)
        {
            if (Directory.Exists(destination))
            {
                if (Directory.EnumerateFileSystemEntries(destination).Any())
                    throw new IOException("Evidence extraction destination is not empty.");
                Directory.Delete(destination, false);
            }
            else if (File.Exists(destination))
            {
                throw new IOException("Evidence extraction destination is an existing file.");
            }

            Directory.Move(staging, destination);
        }

        private static void TryDeleteDirectory(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                if (!string.IsNullOrEmpty(path)) HandleTreeDelete.DeleteTree(path);
            }
            catch (Exception ex)
            {
                Logger.Warning("ArchiveIntake staging cleanup: " + HandleTreeDelete.SafeMessage(ex));
            }
        }

        private static byte[] ReadMagic(string path, int count)
        {
            try
            {
                byte[] bytes = new byte[count];
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    int read = fs.Read(bytes, 0, bytes.Length);
                    if (read == bytes.Length) return bytes;
                    return bytes.Take(read).ToArray();
                }
            }
            catch { return new byte[0]; }
        }

        private static bool IsZipMagic(byte[] magic)
        {
            return magic != null && magic.Length >= 4 && magic[0] == 0x50 && magic[1] == 0x4b &&
                ((magic[2] == 0x03 && magic[3] == 0x04) || (magic[2] == 0x05 && magic[3] == 0x06) ||
                 (magic[2] == 0x07 && magic[3] == 0x08));
        }

        private static bool IsGzipMagic(byte[] magic)
        {
            return magic != null && magic.Length >= 2 && magic[0] == 0x1f && magic[1] == 0x8b;
        }

        private static string HashText(string value)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(value ?? ""));
                var sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2", CultureInfo.InvariantCulture));
                return sb.ToString();
            }
        }

        private static void TrySetLastWriteTime(string path, DateTime utc)
        {
            try
            {
                if (utc.Year >= 1970 && utc.Year <= 3000) File.SetLastWriteTimeUtc(path, utc);
            }
            catch { }
        }

        private static void TrySetUnixLastWriteTime(string path, long seconds)
        {
            if (seconds <= 0) return;
            try
            {
                DateTime utc = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(seconds);
                TrySetLastWriteTime(path, utc);
            }
            catch { }
        }
    }
}
