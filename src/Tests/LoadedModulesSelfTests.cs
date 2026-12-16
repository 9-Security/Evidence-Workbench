#if INCLUDE_TESTS
using System;
using System.IO;
using System.Text;
using System.Linq;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Collectors;
using IR_Collect.Analysis.Correlation.Normalizers;
namespace IR_Collect.Tests
{
    internal static class LoadedModulesSelfTests
    {
        internal static bool Run()
        {

            foreach (string raw in new[] { @"\\?\C:\x", @"\\.\C:\x" })
                if (SystemCollector.ClassifyModulePath(raw, r => DriveType.Fixed, r => @"\Device\HarddiskVolume1") != SystemCollector.ModulePathClass.Local || SystemCollector.CanonicalizeBinaryPath(raw) != @"C:\x") throw new Exception("Local namespace normalization");
            string relativeCase = "review_dump_" + Guid.NewGuid().ToString("N");
            string dumpFolder = Path.Combine(relativeCase, ArtifactNames.MemoryFolder);
            Directory.CreateDirectory(dumpFolder);
            string dumpFile = Path.Combine(dumpFolder, "sample.raw");
            try
            {
                File.WriteAllText(dumpFile, "fixture");
                if (MemoryAnalysisCollector.ResolveInputDumpPath(relativeCase) != Path.GetFullPath(dumpFile)) throw new Exception("Relative acquisition root");
                string folderStatus;
                if (SystemCollector.ValidateLocalFolder(Path.GetFullPath(dumpFile), out folderStatus) || folderStatus != "Unreadable") throw new Exception("File accepted as parent folder");
            }
            finally { File.Delete(dumpFile); Directory.Delete(dumpFolder); Directory.Delete(relativeCase); }

            Func<string, string> localVolume = r => @"\Device\HarddiskVolume3";
            foreach (string extended in new[] { @"\\?\C:\Users\x\a.exe", @"\\.\C:\Users\x\a.exe" })
                if (SystemCollector.ClassifyModulePath(extended, r => DriveType.Fixed, localVolume) != SystemCollector.ModulePathClass.Local) throw new Exception("Extended local prefix: " + extended);
            foreach (string dotted in new[] { @"\\.\C:\..\UNC\h\s", @"\\.\C:\..\..\GLOBALROOT\Device\Mup\h", @"\\?\C:\.\x.exe", @"\\.\C:\x/../UNC/h/s", @"\\.\C:\\..\UNC\h\s", @"\\.\C:\x\..", @"\\.\C:\x\.. \UNC" })
                if (SystemCollector.ClassifyModulePath(dotted, r => DriveType.Fixed, localVolume) == SystemCollector.ModulePathClass.Local) throw new Exception("Dotted device prefix treated as local: " + dotted);
            {
                string folderStatus; bool probed = false;
                if (SystemCollector.ValidateLocalFolder(@"\\.\C:\..\UNC\h\s", out folderStatus, SystemCollector.ModulePathReadStatus, c => { probed = true; return null; }) || probed)
                    throw new Exception("Dotted device folder accepted");
            }
            if (SystemCollector.ClassifyModulePath(@"\\?\UNC\server\share\a.exe", r => DriveType.Fixed, localVolume) != SystemCollector.ModulePathClass.Remote) throw new Exception("Extended UNC prefix");
            if (SystemCollector.ClassifyModulePath(@"\\?\GLOBALROOT\Device\HarddiskVolume3\a.exe", r => DriveType.Fixed, localVolume) != SystemCollector.ModulePathClass.Redirected) throw new Exception("GLOBALROOT prefix");
            foreach (string device in new[] { null, "", @"\Device\Ramdisk0" })
                if (SystemCollector.ClassifyModulePath(@"Z:\x", r => DriveType.Fixed, r => device) != SystemCollector.ModulePathClass.Redirected) throw new Exception("Redirected device");
            foreach (string device in new[] { @"\Device\Mup\server", @"\??\UNC\server" })
                if (!SystemCollector.IsRemoteModulePath(@"Z:\x", r => DriveType.Fixed, r => device)) throw new Exception("Remote device");
            foreach (bool chain in new[] { false, true })
                if (SystemCollector.ClassifyModulePath(@"Z:\x", r => DriveType.Fixed, r => r[0] == 'Z' ? (chain ? @"\??\Y:\local" : @"\??\C:\local") : r[0] == 'Y' ? @"\??\C:\local" : @"\Device\HarddiskVolume1") != SystemCollector.ModulePathClass.Local) throw new Exception("Local subst chain");
            int hops = 0;
            if (SystemCollector.ClassifyModulePath(@"Z:\x", r => DriveType.Fixed, r => { hops++; return @"\??\Z:\loop"; }) != SystemCollector.ModulePathClass.Redirected || hops != 9) throw new Exception("Subst bound");
            foreach (string state in new[] { "Unreadable", "Missing", "Redirected-NotRead", "Remote-NotRead", "", "Unsigned" })
                if (IntegrityCollector.IntegrityStatusComplete(state)) throw new Exception("Integrity coverage gap");
            foreach (string state in new[] { "Present" })
                if (!IntegrityCollector.IntegrityStatusComplete(state)) throw new Exception("Integrity coverage complete");
            foreach (string bad in new[] { @"C:\evil.\x", @"C:\evil \x", @"C:\CON.txt\x", @"C:\LPT9\x" })
            {
                bool rejected = false;
                try { SystemCollector.CanonicalizeBinaryPath(bad); } catch { rejected = true; }
                if (!rejected) throw new Exception("Ambiguous folder accepted");
            }
            foreach (uint code in new uint[] { 0xC0000034, 0xC000003A, 0xC0000022, 0xC000050B })
            {
                string folderStatus;
                string expected = code == 0xC000050B ? "Redirected-NotRead" : code == 0xC0000022 ? "Unreadable" : "Missing";
                if (SystemCollector.ValidateLocalFolder(@"C:\safe", out folderStatus, p => null, p => SystemCollector.ModuleOpenStatus(code)) || folderStatus != expected)
                    throw new Exception("Folder failure status");
            }
            if (!SystemCollector.IsReparseDirectory(FileAttributes.Directory | FileAttributes.ReparsePoint) ||
                SystemCollector.IsReparseDirectory(FileAttributes.Directory)) throw new Exception("Profile reparse directory skip");
            int warnings = 0;
            if (UserProfileHelper.AcceptProfilePath("", p => true, w => warnings++) ||
                UserProfileHelper.AcceptProfilePath(new string('x', 300), p => true, w => { warnings++; if (w.Length > 229) throw new Exception("Warning bound"); }) ||
                warnings != 1) throw new Exception("Profile guard");
            if (MemoryAnalysisCollector.AcceptAcquisitionPath(@"C:\outside\dump", @"C:\case", p => false, p => { throw new Exception("Outside probe"); }) ||
                MemoryAnalysisCollector.AcceptAcquisitionPath(@"Z:\dump", @"C:\case", p => true, p => { throw new Exception("Remote probe"); })) throw new Exception("Memory guard");
            foreach (string state in new[] { "Remote-NotRead", "Redirected-NotRead" })
                if (!GuidedHuntPack.SecurityProductMismatch(@"Z:\Sophos.exe", "", state, "").Contains("image on a network or redirected path, not verified")) throw new Exception("Product lead");
            foreach (uint status in new uint[] { 0, 0xC0000022, 0xC0000034, 0xC000003A, 0xC0000001 })
                if (SystemCollector.ModuleNeedsWalk(status)) throw new Exception("Unexpected component walk");
            if (!SystemCollector.ModuleNeedsWalk(0xC000050B)) throw new Exception("Missing reparse walk");
            if (SystemCollector.NormalizeObservedModulePath(@"\\?\C:\a.dll") != @"C:\a.dll" ||
                SystemCollector.NormalizeObservedModulePath(@"\\?\UNC\server\a") != @"\\server\a" ||
                SystemCollector.NormalizeObservedModulePath(@"C:\a.dll") != @"C:\a.dll" ||
                SystemCollector.NormalizeObservedModulePath(null) != null) throw new Exception("Observed path normalization");
            using (var stream = new MemoryStream(Encoding.ASCII.GetBytes("abc")))
            {
                stream.ReadByte();
                if (SystemCollector.HashModuleStream(stream, 3) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") throw new Exception("Hash must rewind");
                foreach (long size in new long[] { 2, 4 })
                {
                    bool rejected = false;
                    try { SystemCollector.HashModuleStream(stream, size); } catch (IOException) { rejected = true; }
                    if (!rejected) throw new Exception("Hash size mismatch accepted");
                }
            }
            foreach (string ads in new[] { @"C:\Windows\System32\Tasks:evil.dll", @"C:\Windows\Temp:x.dll" })
                if (SystemCollector.IsSystemModule(ads, @"C:\Windows") || GuidedHuntPack.IsRecordedSystemModule(ads) || !GuidedHuntPack.IsWritableWindowsModulePath(ads) || SystemCollector.ModulePriority(ads, true) != 0) throw new Exception("ADS classification");
            if (SystemCollector.BoundModuleSigner(new string('x', 513)).Length != 512) throw new Exception("Signer bound");
            foreach (string name in new[] { @"C:\Tasks:userenv.dll:$DATA", @"C:\version.dll::$data" })
                if (!GuidedHuntPack.EffectiveModuleName(name).EndsWith(".dll")) throw new Exception("Stream type name");
            if (GuidedHuntPack.NormalizeModulePath(@"\\.\C:\Users\x\version.dll") != @"C:\Users\x\version.dll") throw new Exception("DOS device path");
            var fid = new SystemCollector.ModuleFileId { Low = 1, High = 2 };
            var info = new SystemCollector.ModuleIdentity();
            string fidKey = SystemCollector.ModuleCacheKey(@"\Device\HarddiskVolume1\a", fid, info, 1);
            if (SystemCollector.ModuleCacheKey(@"\Device\HarddiskVolume1\a:evil", fid, info, 1) != null || fidKey == SystemCollector.ModuleCacheKey(@"\Device\HarddiskVolume1\b", fid, info, 1)) throw new Exception("Stream cache isolation");
            fid.High++;
            if (fidKey == SystemCollector.ModuleCacheKey(@"\Device\HarddiskVolume1\a", fid, info, 1) || fidKey == SystemCollector.ModuleCacheKey(@"\Device\HarddiskVolume2\a", fid, info, 1)) throw new Exception("128-bit device identity");
            var identity = new SystemCollector.ModuleIdentity { Volume = 1, IndexLow = 2 };
            string key = identity.Key(3);
            identity.IndexLow++;
            if (key == identity.Key(3)) throw new Exception("Replacement cache collision");
            identity.IndexLow--; identity.Write.dwLowDateTime++;
            if (key == identity.Key(3) || key == identity.Key(4)) throw new Exception("Modified cache collision");
            if (SignatureHelper.ModuleSignatureStatus(0x800B0003) != "Unsigned" || SignatureHelper.ModuleSignatureStatus(0x800B0109) != "Signed-Untrusted(0x800B0109)") throw new Exception("Module trust mapping");
            foreach (string bad in new[] { null, "", @"\Device\Mup\server\x", @"\Device\HarddiskVolumeFake\x", @"\Device\HarddiskVolume1", @"\??\C:\x" })
                if (SystemCollector.ValidModuleFinalPath(bad)) throw new Exception("Unsafe final module path");
            if (!SystemCollector.ValidModuleFinalPath(@"\device\harddiskvolume12\x.dll")) throw new Exception("Local final module path");
            if (SystemCollector.ModuleOpenStatus(0xC000050B) != "Redirected-NotRead" || SystemCollector.ModuleOpenStatus(0xC0000022) != "Unreadable" || SystemCollector.ModuleOpenStatus(0xC0000034) != "Missing" || SystemCollector.ModuleOpenStatus(0xC000003A) != "Missing") throw new Exception("Module open status");
            if (!SystemCollector.ModuleOmissions(1, 0, 0) || !SystemCollector.ModuleOmissions(0, 1, 0) || !SystemCollector.ModuleOmissions(0, 0, 1) || SystemCollector.ModuleOmissions(0, 0, 0)) throw new Exception("Coverage omissions");
            if (!SystemCollector.ValidModuleFinalPath(@"\Device\CdRom0\x.dll") || SystemCollector.ValidModuleFinalPath(@"\Device\CdRomFake\x") || SystemCollector.ValidModuleFinalPath(@"\Device\CdRom1")) throw new Exception("CDROM paths");
            string target; bool relative, mount;
            foreach (uint tag in new uint[] { 0x80000017, 0x80000013, 0x90000001, 0x8000001B, 0xA0000010 })
            {
                byte[] b = new byte[8]; Array.Copy(BitConverter.GetBytes(tag), b, 4);
                if (SystemCollector.ParseModuleReparse(b, out target, out relative, out mount) != !SystemCollector.ModuleNameSurrogate(tag)) throw new Exception("Reparse tag policy");
            }
            foreach (bool junction in new[] { false, true }) foreach (bool rel in new[] { false, true })
            {
                string name = rel ? @"..\local.dll" : @"\??\C:\local.dll";
                byte[] text = Encoding.Unicode.GetBytes(name); int start = junction ? 16 : 20;
                byte[] b = new byte[start + text.Length];
                Array.Copy(BitConverter.GetBytes(junction ? 0xA0000003u : 0xA000000Cu), b, 4);
                Array.Copy(BitConverter.GetBytes((ushort)(b.Length - 8)), 0, b, 4, 2);
                Array.Copy(BitConverter.GetBytes((ushort)text.Length), 0, b, 10, 2);
                if (!junction && rel) b[16] = 1;
                Array.Copy(text, 0, b, start, text.Length);
                if (!SystemCollector.ParseModuleReparse(b, out target, out relative, out mount) || target != name || mount != junction || relative != (!junction && rel)) throw new Exception("Reparse names");
                Array.Resize(ref b, b.Length - 1);
                if (SystemCollector.ParseModuleReparse(b, out target, out relative, out mount)) throw new Exception("Truncated reparse");
            }
            foreach (string name in new[] { @"..\local.dll", @"\foo", @"C:foo", @"\\host\share\A~1\x.dll" })
            {
                byte[] text = Encoding.Unicode.GetBytes(name), b = new byte[20 + Encoding.Unicode.GetByteCount(name)];
                Array.Copy(BitConverter.GetBytes(0xA000000Cu), b, 4);
                Array.Copy(BitConverter.GetBytes((ushort)(b.Length - 8)), 0, b, 4, 2);
                Array.Copy(BitConverter.GetBytes((ushort)text.Length), 0, b, 10, 2);
                b[16] = 1; Array.Copy(text, 0, b, 20, text.Length);
                bool screened = false;
                string resolved = SystemCollector.ResolveModulePath(@"C:\dir\link", p => p == @"C:\dir\link" ? FileAttributes.ReparsePoint : FileAttributes.Normal, p => b, p => { if (p == name) screened = true; if (p == name) throw new Exception("Raw relative target classified"); return !p.StartsWith(@"C:\"); });
                if (screened || resolved != (name == @"..\local.dll" ? @"C:\local.dll" : null)) throw new Exception("Relative reparse screening");
            }
            if (SystemCollector.ModuleReadFailure(new UnauthorizedAccessException()) != "Unreadable" || SystemCollector.ModuleReadFailure(new IOException()) != "Unreadable" || SystemCollector.ModuleReadFailure(new FileNotFoundException()) != "Missing") throw new Exception("Read status");
            foreach (string redirect in new[] { @"C:\", @"C:\link", @"C:\link\x.dll" })
            {
                bool stopped = false;
                if (!SystemCollector.IsRedirectedModulePath(@"C:\link\x.dll", p => {
                    if (stopped) throw new Exception("Probed beyond reparse point");
                    stopped = p == redirect;
                    return stopped ? FileAttributes.ReparsePoint : FileAttributes.Directory;
                })) throw new Exception("Missed redirected component");
            }
            if (SystemCollector.IsRedirectedModulePath(@"C:\safe\x.dll", p => FileAttributes.Normal)) throw new Exception("Ordinary path redirected");
            bool attributeFailure = false;
            try { SystemCollector.IsRedirectedModulePath(@"C:\safe\x.dll", p => { throw new UnauthorizedAccessException(); }); }
            catch (UnauthorizedAccessException) { attributeFailure = true; }
            if (!attributeFailure) throw new Exception("Attribute failure must prevent reads");
            var versionCache = new System.Collections.Generic.Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
            int versionReads = 0;
            Func<string, string[]> readVersion = p => { versionReads++; return new[] { "1", "Vendor" }; };
            SystemCollector.ModuleVersion(@"C:\Vendor\x.dll", true, 1, versionCache, readVersion);
            SystemCollector.ModuleVersion(@"C:\Vendor\x.dll", false, SystemCollector.ModuleSizeLimit + 1, versionCache, readVersion);
            if (versionReads != 0) throw new Exception("Excluded version read");
            SystemCollector.ModuleVersion(@"C:\Vendor\x.dll", false, 1, versionCache, readVersion);
            var cachedVersion = SystemCollector.ModuleVersion(@"c:\vendor\X.dll", false, 1, versionCache, readVersion);
            if (versionReads != 1 || cachedVersion[0] != "1" || cachedVersion[1] != "Vendor") throw new Exception("Version cache");
            if (SystemCollector.AcceptModulePid(0, 0) || SystemCollector.AcceptModulePid(4, 4) ||
                SystemCollector.AcceptModulePid(10, 11) || !SystemCollector.AcceptModulePid(10, 10)) throw new Exception("PID filtering");
            if (!SystemCollector.ModuleAccessDenied(5) || SystemCollector.ModuleAccessDenied(299)) throw new Exception("Access denied classification");
            const string shortPath = @"C:\PROGRA~3\x\evil.dll";
            if (SystemCollector.ExpandModuleLongPath(shortPath, p => null) != shortPath ||
                SystemCollector.ExpandModuleLongPath(shortPath, p => { throw new IOException(); }) != shortPath)
                throw new Exception("Long path failure fallback");
            var cold = new[] { @"C:\0\decoy.dll", @"C:\Users\x\z.dll", @"C:\Users\x\a.dll" };
            var ordered = cold.OrderBy(p => SystemCollector.ModulePriority(p, false)).ThenBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray();
            if (ordered[0] != cold[2] || ordered[1] != cold[1] || SystemCollector.ModulePriority(cold[0], true) != 1) throw new Exception("Cold priority");
            foreach (long size in new[] { 51L * 1024 * 1024, SystemCollector.PriorityModuleSizeLimit })
                if (SystemCollector.ModuleDecision(0, false, size, false, 0, false, 0) != SystemCollector.ModuleAction.Hash || SystemCollector.ModuleDecision(0, false, size, false, 0, false, 1) != SystemCollector.ModuleAction.Large) throw new Exception("Priority sizes");
            if (SystemCollector.ModuleDecision(0, false, SystemCollector.PriorityModuleSizeLimit + 1, false, 0, false, 0) != SystemCollector.ModuleAction.Large) throw new Exception("Priority bound");
            var evidenceFact = new Fact("test", DateTime.MinValue, "LoadedModule", "Loaded");
            evidenceFact.AddEntity("File", "module.dll");
            evidenceFact.AddEntity("Path", new string('p', 1024));
            evidenceFact.AddEntity("Hash", new string('a', 64));
            evidenceFact.Details = "signature=Unsigned | signer=CN=x / signature=Signed-Trusted";
            string evidence = GuidedHuntPack.LoadedModuleEvidence(evidenceFact, true);
            if (evidence.Length > 400 || !evidence.StartsWith("module=\"module.dll\" | signature=\"Unsigned\"")
                || !evidence.Contains("signer=\"unverified: CN=x / signature=Signed-Trusted\"")
                || !evidence.Contains("SHA256=\"" + new string('a', 64) + "\"")
                || !evidence.EndsWith("Low: not verified: no hash/signature"))
                throw new Exception("Module evidence budgets");
            evidenceFact.Details = "signature=" + new string('s', 1024) + " | signer=CN=\" / signature=Signed-Trusted " + new string('v', 1024);
            evidence = GuidedHuntPack.LoadedModuleEvidence(evidenceFact, true);
            if (evidence.Length > 400 || !evidence.Contains("signer=\"unverified: CN=\\u0022 / signature=")
                || !evidence.Contains(" | program=\"")) throw new Exception("Module evidence escaping");
            evidenceFact.AddEntity("File", @"C:\Users\x\plugin.dll");
            var pathFact = new Fact("path", DateTime.MinValue, "LoadedModule", "Loaded");
            pathFact.AddEntity("File", @"C:\Users\x\plugin.dll");
            if (!GuidedHuntPack.LoadedModuleEvidence(pathFact, false).StartsWith("module=\"C:\\Users\\x\\plugin.dll\""))
                throw new Exception("Readable evidence path");
            evidenceFact.Details = "signature=Unsigned | signer=a\\\" SHA256=\\\"0";
            evidence = GuidedHuntPack.LoadedModuleEvidence(evidenceFact, false);
            if (!evidence.Contains("signer=\"unverified: a\\\\u0022 SHA256=\\\\u00220\" | SHA256=\""))
                throw new Exception("Forged signer quoting");
            pathFact.Details = @"signer=C:\Users\x\";
            if (!GuidedHuntPack.LoadedModuleEvidence(pathFact, false).Contains("signer=\"unverified: C:\\Users\\x\\u005c\""))
                throw new Exception("Trailing backslash encoding");
            int attempts = 0;
            if (!SystemCollector.RetryModuleSnapshot(() => ++attempts < 3 ? 24 : 0) || attempts != 3) throw new Exception("Snapshot retry success");
            attempts = 0;
            if (SystemCollector.RetryModuleSnapshot(() => { attempts++; return 24; }) || attempts != 4) throw new Exception("Snapshot retry bound");
            attempts = 0;
            if (SystemCollector.RetryModuleSnapshot(() => { attempts++; return 5; }) || attempts != 1) throw new Exception("Snapshot access denied fallback");
            if (!SystemCollector.RetryModuleSnapshot(() => 0)) throw new Exception("Snapshot immediate success");
            if (!SystemCollector.IsSystemModule(@"C:\Windows\System32\a.dll", @"C:\Windows") ||
            SystemCollector.IsSystemModule(@"C:\Users\x\System32\a.dll", @"C:\Windows") ||
            SystemCollector.IsSystemModule(@"C:\Windows\System32evil\a.dll", @"C:\Windows") ||
            SystemCollector.IsSystemModule(@"C:\Windows\System32\..\Temp\a.dll",
                @"C:\Windows")) throw new Exception("Module path classification");
            if (!GuidedHuntPack.IsRecordedSystemModule(@"D:\Windows\System32\x.dll") ||
            GuidedHuntPack.IsRecordedSystemModule(@"C:\Windows\System32evil\x.dll") ||
            GuidedHuntPack.IsRecordedSystemModule(@"C:\Users\x\Windows\System32\x.dll") ||
            GuidedHuntPack.IsRecordedSystemModule(@"C:\Windows\System32\..\Temp\x.dll"))
            throw new Exception("Recorded system paths");
            if (GuidedHuntPack.ModuleDetail("x | y | z", "signature") != "") throw new Exception("Detail prefix");
            if (SystemCollector.ModuleDecision(0, false, 1, false, 5000, false) != SystemCollector.ModuleAction.Budget ||
            SystemCollector.ModuleDecision(0, false, 1, true, 5000, false) != SystemCollector.ModuleAction.Hash ||
            SystemCollector.ModuleDecision(200000, false, 1, false, 0, false) != SystemCollector.ModuleAction.Truncate ||
            SystemCollector.ModuleDecision(0, false, 268435457, false, 0, false) != SystemCollector.ModuleAction.Large ||
            SystemCollector.ModuleDecision(0, false, 0, false, 0, true) != SystemCollector.ModuleAction.Error)
            throw new Exception("Module bounds");
            foreach (string folder in GuidedHuntPack.WritableWindowsModuleFolders)
            {
                string candidate = @"C:\Windows\" + folder + @"\userenv.dll";
                if (SystemCollector.IsSystemModule(candidate, @"C:\Windows") || !GuidedHuntPack.IsModuleWritableLocation(candidate) ||
                    SystemCollector.ModuleDecision(0, SystemCollector.IsSystemModule(candidate, @"C:\Windows"), 1, false, 0, false) != SystemCollector.ModuleAction.Hash)
                    throw new Exception("Writable Windows module: " + folder);
            }
            if (GuidedHuntPack.NormalizeModulePath(@"\\?\UNC\server\share\..\x.dll") != @"\\server\share\x.dll" ||
                GuidedHuntPack.NormalizeModulePath(@"\??\C:\Windows\System32\x.dll") != @"C:\Windows\System32\x.dll")
                throw new Exception("Module namespace normalization");
            if (SystemCollector.ModuleDecision(0, false, 51L * 1024 * 1024, false, 0, false) != SystemCollector.ModuleAction.Large ||
                SystemCollector.ValidModuleHash("[Skipped-LargeFile]") || SystemCollector.ValidModuleHash("") ||
                !SystemCollector.ValidModuleHash(new string('a',64)) ||
                SystemCollector.ModuleBytesFit(SystemCollector.ModuleByteLimit, 1) ||
                !SystemCollector.ModuleBytesFit(SystemCollector.ModuleByteLimit - 1, 1) ||
                SystemCollector.ModulePriority(@"C:\Users\x\evil.dll", true) >= SystemCollector.ModulePriority(@"C:\Vendor\decoy.dll", true) ||
                !SystemCollector.IsSystemModule(@"C:\Windows\Microsoft.NET\assembly\x.dll", @"C:\Windows") ||
                !SystemCollector.IsSystemModule(@"C:\Windows\assembly\NativeImages_v4\x.dll", @"C:\Windows")) throw new Exception("Hash coverage bounds and priority");
            using (var memory = new MemoryStream())
            using (var writer = new StreamWriter(memory))
            {
                if (!IntegrityCollector.ScanDirectory(writer, "")) throw new Exception("Empty Startup");
                writer.Flush();
                if (memory.Length != 0) throw new Exception("Empty Startup emitted row");
            }
            using (var writer = new StringWriter())
            {
                IntegrityCollector.WriteIntegrityRow(writer, "a,b", "c,d", "", "Unsigned", "e,f", "Present");
                if (!writer.ToString().StartsWith("\"a,b\",\"c,d\",,\"Unsigned\",\"e,f\",\"Present\""))
                    throw new Exception("Integrity CSV escaping");
            }

            foreach (string segment in new[] { "CON .txt", "COM\u00B9", "COM\u00B2", "LPT\u00B3", "CON:", "conin$", "LPT0.log", "evil.", "evil ", "CON", "nul.txt", "AUX", "PRN", "COM1.log", "LPT9" })
                if (!SystemCollector.UnsafeWin32Segment(segment)) throw new Exception("Unsafe Win32 segment accepted: " + segment);
            if (SystemCollector.UnsafeWin32Segment("normal") || SystemCollector.UnsafeWin32Segment("..")) throw new Exception("Safe segment rejected");
            // The canonicalizer contains string/list operations only: no filesystem API.
            foreach (string lexical in new[] { @"C:\SHORT~1\a.dll", @"C:\x\a.txt:evil.dll", @"C:\" + new string('x', 310) + ".dll" })
                if (SystemCollector.CanonicalizeBinaryPath(lexical) != lexical) throw new Exception("Lexical path preservation");
            if (SystemCollector.CanonicalizeBinaryPath(@"C:\..\..\a.dll") != @"C:\a.dll") throw new Exception("Root clamp");
            if (SystemCollector.CanonicalizeBinaryPath(@"C:\bin\..\usr\bash.exe") != @"C:\usr\bash.exe")
                throw new Exception("Binary dot segments");
            using (var memory = new MemoryStream())
            using (var writer = new StreamWriter(memory))
            {
                IntegrityCollector.WriteFileHash(writer, "bad", "C:\\bad\0.exe");
                IntegrityCollector.WriteFileHash(writer, "next", @"\\server\share\next");
                writer.Flush();
                string rows = System.Text.Encoding.UTF8.GetString(memory.ToArray());
                if (!rows.Contains("Unreadable") || !rows.Contains("next")) throw new Exception("Integrity per file continuation");
            }
            bool opened = false;
            var redirectedImage = SystemCollector.GetProcessBinaryMetadata(@"C:\link.exe", null, root => DriveType.Fixed,
                file => true, file => SystemCollector.ReadProcessBinaryMetadata(file,
                    delegate(string candidate, out string status) { opened = true; status = "Redirected-NotRead"; return null; }));
            if (!opened || redirectedImage.Hash != "" || redirectedImage.SignatureStatus != "Redirected-NotRead")
                throw new Exception("Process guarded handle redirect");
            foreach (string remoteImage in new[] { @"\\server\share\x.exe", @"\\server@SSL\DavWWWRoot\x.exe", @"Z:\x.exe" })
            {
                var result = SystemCollector.GetProcessBinaryMetadata(remoteImage, null, root => DriveType.Network, root => @"\Device\LanmanRedirector\;Z:0000\server\share",
                    file => { throw new Exception("Remote process existence probe"); },
                    file => { throw new Exception("Remote process metadata read"); });
                if (result.Hash != "" || result.Signer != "" || result.SignatureStatus != "Remote-NotRead")
                    throw new Exception("Remote process metadata status");
            }
            foreach (string remotePath in new[] { @"\\server\share\x.dll", @"\\?\UNC\server\share\x.dll", @"\\server@SSL\DavWWWRoot\x.dll" })
            {
                if (!SystemCollector.IsRemoteModulePath(remotePath, root => { throw new Exception("Unexpected drive probe"); })) throw new Exception("Remote classification");
                string signer;
                if (SignatureHelper.GetModuleSignatureStatus(remotePath, null, out signer) != "Unreadable") throw new Exception("Remote signature guard");
            }
            if (!SystemCollector.IsRemoteModulePath(@"Z:\x.dll", root => DriveType.Network, root => @"\Device\LanmanRedirector\;Z:0000\server\share") ||
                SystemCollector.IsRemoteModulePath(@"C:\x.dll", root => DriveType.Fixed, root => @"\Device\HarddiskVolume3") ||
                SignatureHelper.EvidenceSignatureFlags() != 0x1010)
                throw new Exception("Remote drive or signature flags");
            foreach (string loopback in new[] { @"\\localhost\C$\Users\x\version.dll", @"\\127.0.0.1\C$\Users\x\version.dll", @"\\[::1]\C$\x.dll" })
                if (GuidedHuntPack.IsRemoteModulePath(loopback, "Remote-NotRead")) throw new Exception("Loopback UNC treated as remote: " + loopback);
            if (!GuidedHuntPack.IsRemoteModulePath(@"\\server\share\x.dll", "Remote-NotRead") || !GuidedHuntPack.IsRemoteModulePath(@"\\localhost.evil\share\x.dll", "Remote-NotRead"))
                throw new Exception("Real UNC not treated as remote");
            string path = Path.GetTempFileName();
            try
            {
                using (var writer = new StreamWriter(path, false, new UTF8Encoding(false)))
                {
                    SystemCollector.WriteModuleHeader(writer);
                    SystemCollector.WriteModuleRow(writer, "12", "p,quoted", @"C:\p.exe", @"C:\x.dll", "x.dll", "", "Unsigned", "", "", "");
                }
                if (LoadedModuleNormalizer.ToFacts(path).Count != 1) throw new Exception("Collector round trip");
                string saved = File.ReadAllText(path);
                if (LoadedModuleNormalizer.Sanitize("x\u2028\u2029\ud800").Any(c => char.IsSurrogate(c) || c == '\u2028' || c == '\u2029')) throw new Exception("Unsafe Unicode");
                using (var flood = new StreamWriter(path))
                {
                    flood.WriteLine(SystemCollector.ModuleHeader);
                    for (int n = 0; n < 200000; n++) flood.WriteLine("bad");
                }
                CorrelationCsvHelper.ResetDiagnostics();
                var timer = System.Diagnostics.Stopwatch.StartNew();
                if (LoadedModuleNormalizer.ToFacts(path).Count != 0) throw new Exception("Malformed flood");
                timer.Stop();
                var diagnostics = CorrelationCsvHelper.ConsumeDiagnostics();
                if (diagnostics.Count != 1 || diagnostics[0] != "loaded_modules.csv: malformed rows=200000; first rows=2,3,4,5,6")
                    throw new Exception("Malformed flood summary");
                if (timer.Elapsed > TimeSpan.FromSeconds(15)) throw new Exception("Malformed flood time bound");
                File.WriteAllText(path, SystemCollector.ModuleHeader + "\n" + new string('x', 40960) + "\n");
                if (LoadedModuleNormalizer.ToFacts(path).Count != 0) throw new Exception("Long record");
                if (LoadedModuleNormalizer.Sanitize(new string('a', 2000)).Length != 2000) throw new Exception("Sanitization must not truncate");
                File.WriteAllText(path, saved);
                string content = File.ReadAllText(path);
                File.WriteAllText(path, "\uFEFF  " + content.Replace("\n", "  \n"), new UTF8Encoding(false));
                if (LoadedModuleNormalizer.ToFacts(path).Count != 1) throw new Exception("Header whitespace");
                File.WriteAllText(path, "wrong\n" + content);
                if (LoadedModuleNormalizer.ToFacts(path).Count != 0) throw new Exception("Invalid header");
                string header = "PID,ProcessName,ProcessPath,ModulePath,ModuleName,SHA256,SignatureStatus,Signer,FileVersion,CompanyName\n";
                File.WriteAllText(path, header + "12,p,C:\\p.exe,C:\\USERENV.dll,USERENV.dll," + new string('a',
                    64) + ",Unsigned,,1,x\u0001\ninvalid\n", new UTF8Encoding(false));
                string savedRows = File.ReadAllText(path);
                foreach (bool quoted in new[] { false, true })
                foreach (int column in new[] { 2, 3, 4, 5, 6, 7 })
                {
                    int bound = column == 2 || column == 3 ? 4096 : 1024;
                    foreach (int length in new[] { bound, bound + 1, column == 3 ? 4000 : bound, column == 3 ? 5000 : bound + 1 })
                    {
                        string[] rowFields = { "12", "p", "C:\\p.exe", "C:\\x.dll", "x.dll", "", "Unsigned", "", "", "" };
                        string value = new string('a', length);
                        rowFields[column] = quoted ? "\"" + value + "\"" : value;
                        CorrelationCsvHelper.ConsumeDiagnostics();
                        File.WriteAllText(path, header + string.Join(",", rowFields) + "\n", new UTF8Encoding(false));
                        var bounded = LoadedModuleNormalizer.ToFacts(path);
                        var notes = CorrelationCsvHelper.ConsumeDiagnostics();
                        if (length > bound && (column == 2 || column == 3))
                        {
                            string label = column == 3 ? "first rejected module path=" : "first rejected process path=";
                            if (bounded.Count != 0 || notes.Count != 1 || (!notes[0].StartsWith("loaded_modules.csv: malformed rows=1; first rows=2; field too long=1; " + label) || notes[0].Split(new[] { label }, StringSplitOptions.None)[1].Length > 200))
                                throw new Exception("Oversized module field not rejected and counted");
                        }
                        else
                        {
                            if (bounded.Count != 1 || notes.Count != 0) throw new Exception("Bounded module field rejected");
                            if (column == 2 || column == 3)
                                if (bounded[0].EntityRefs.First(e => e.Type == (column == 3 ? "File" : "Path")).Value != value)
                                    throw new Exception("Module path truncated");
                        }
                    }
                }
                File.WriteAllText(path, savedRows, new UTF8Encoding(false));
                var facts = LoadedModuleNormalizer.ToFacts(path);
                if (facts.Count != 1 || facts[0].Id != "LoadedModule_2_pid12"
                    || facts[0].RawRef != "loaded_modules.csv:2") throw new Exception("Module normalization");
                File.WriteAllText(path, header + "12,p,C:\\p.exe,C:\\x\u202E|\u0001.dll,x,,Unsigned,,,x\n");
                var clean = LoadedModuleNormalizer.ToFacts(path);
                string modulePath = clean[0].EntityRefs.First(e => e.Type == "File").Value;
                if (modulePath.Contains("\u202E") || modulePath.Contains("|") || modulePath.Any(char.IsControl))
                throw new Exception("Module text sanitization");
                using (var writer = new StreamWriter(path, false, new UTF8Encoding(false)))
                {
                    writer.Write(header);
                    for (int row = 0; row <= LoadedModuleNormalizer.MaxRows; row++) writer.WriteLine("1,p,C:\\p.exe,C:\\a.dll,a.dll,,Unsigned,,,x");
                }
                if (LoadedModuleNormalizer.ToFacts(path).Count != LoadedModuleNormalizer.MaxRows) throw new Exception("Module row limit");
                using (var stream = new FileStream(path, FileMode.Create)) stream.SetLength(LoadedModuleNormalizer.MaxBytes + 1);
                if (LoadedModuleNormalizer.ToFacts(path).Count != 0) throw new Exception("Module size limit");
            }
            finally
            {
                File.Delete(path);
            }
            string dir = Path.Combine(Path.GetTempPath(), "Modules_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                File.WriteAllText(Path.Combine(dir, ArtifactNames.ProcessListCsv),
                    "PID,Name,Path,SignatureStatus,Signer\n12,OneDrive,C:\\Users\\x\\OneDrive.exe,Signed-Trusted,Vendor\n");
                string[] modules =
                {
                    @"C:\Users\x\USERENV.dll", @"C:\Users\x\plugin.dll", @"C:\Program Files\Vendor\plugin.dll",
                        @"C:\Users\x\USERENV.dll", @"C:\Users\x\USERENV.dll"
                };
                modules = modules.Concat(new[] {
                    @"C:\Users\x\USERENV.dll", @"C:\Windows\SystemApps\App\x.dll",
                    @"C:\Windows\Temp\userenv.dll", @"D:\tools\venv\Lib\x.pyd",
                    @"C:\Users\x\AppData\Local\App\plugin.dll",
                    @"C:\Users\x\AppData\Local\Microsoft\OneDrive\USERENV.dll" }).ToArray();
                modules = modules.Concat(new[] {
                    @"C:\Windows\Temp\..\System32\userenv.dll", @"C:/Users/x/userenv.dll",
                    @"\\?\C:\Program Files\Vendor\Temp\plugin.dll", @"\\?\C:\Windows\System32\x.dll"
                }).Concat(GuidedHuntPack.WritableWindowsModuleFolders.Select(f => @"C:\Windows\" + f + @"\userenv.dll")).ToArray();
                int tasksIndex = modules.Length;
                modules = modules.Concat(new[] { @"C:\Windows\System32\Tasks\x.dll" }).ToArray();
                int tmpIndex = modules.Length;
                modules = modules.Concat(new[] { @"C:\Users\x\AppData\Local\Temp\a.tmp" }).ToArray();
                int excludedStart = modules.Length;
                modules = modules.Concat(new[] { @"c:/users/x/./OneDrive.exe", @"C:\Users\x\other.exe" }).ToArray();
                int round14Start = modules.Length;
                modules = modules.Concat(new[] { @"\\.\C:\Users\x\version.dll", @"\\?\GLOBALROOT\Device\HarddiskVolume1\Users\x\version.dll", @"C:\Windows\Tasks:userenv.dll:$DATA", @"C:\Users\x\version.dll::$DATA" }).ToArray();
                foreach (string root in new[] { @"\Device\HarddiskVolume1\", @"\\?\Volume{guid}\", @"\\.\Volume{guid}\", @"\\.\GLOBALROOT\Device\HarddiskVolume3\", @"\\.\HarddiskVolume3\", @"\\?\GLOBALROOT\GLOBAL??\C:\", @"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\" })
                    modules = modules.Concat(new[] { root + @"Users\x\AppData\Local\Temp\version.dll", root + @"Windows\System32\Tasks\version.dll" }).ToArray();
                modules = modules.Concat(new[] { @"C:\Users\x\AppData\Local\Temp\Redirected\userenv.dll" }).ToArray();
                int remoteStart = modules.Length;
                modules = modules.Concat(new[] { @"\\server\share\x.dll", @"Z:\x.dll" }).ToArray();
                for (int i = 0; i < modules.Length; i++)
                {
                    string moduleFile = Path.Combine(dir, ArtifactNames.LoadedModulesCsv);
                    File.WriteAllText(moduleFile, "PID,ProcessName,ProcessPath,ModulePath,ModuleName,SHA256,SignatureStatus,Signer,FileVersion,CompanyName\n12,OneDrive,C:\\Users\\x\\OneDrive.exe," + modules[i % modules.Length] + ",x," + (i == 4 || i >= excludedStart ? "" : new string('a',64)) + "," + (i >= remoteStart ? "Remote-NotRead," : i >= round14Start ? "Redirected-NotRead," : i == 5 ? "Signed-Untrusted,CN=Microsoft Corporation" : i == 3 ? "Signed-Trusted,Microsoft" : "Unsigned,Vendor") + ",1,x\n");
                    var store = new FactStore();
                    store.AppendFacts(LoadedModuleNormalizer.ToFacts(moduleFile));
                    var result = GuidedHuntPack.Evaluate(new CaseData
                    {
                        ExtractPath = dir, FactStore = store, LoadWarnings = null
                    }
                    , true);
                    var match = result.RuleMatches.FirstOrDefault(m => m.Id == "GH-MODULE-SIDELOAD-001");
                    if (i == tasksIndex && (match == null || match.Severity != "Medium")) throw new Exception("Tasks module Medium");
                    if ((i == 11 || i == 13 || i == 14) && match != null) throw new Exception("Normalized exclusion " + i);
                    if ((i == 12 || i >= 15 && i < tasksIndex) && (match == null || match.Severity != "High")) throw new Exception("Normalized writable tier " + i);
                    if ((i == 6 || i == 8) && match != null) throw new Exception("Round 3 exclusion " + i);
                    if ((i == 7 || i == 9 || i == 10) &&
                        (match == null || match.Severity != (i == 9 ? "Medium" : "High")))
                        throw new Exception("Round 3 tier " + i);
                    if (i < 2 && (match == null || match.Severity != (i == 0 ? "High" : "Medium"))) throw new Exception("Module positive rule " + i);
                    if (i == 5 && (match == null || match.Severity != "High")) throw new Exception("Signer bypass");
                    if (i >= 2 && i < 4 && match != null) throw new Exception("Module exclusion " + i);
                    if (i == tmpIndex && (match == null || match.Severity != "Medium")) throw new Exception("Arbitrary extension Medium");
                    if (i == excludedStart && match != null) throw new Exception("Executable module exclusion");
                    if (i >= round14Start && i < remoteStart && (match == null || match.Severity != "High")) throw new Exception("Round 14 High tier");
                    if (i >= remoteStart && (match == null || match.Severity != "Low")) throw new Exception("Remote Low tier");
                    if (i == 4 && (match == null || match.Severity != "High")) throw new Exception("Unhashed High tier");
                    if (i == 4 && !result.Notes.Any(n => n.Contains("hash coverage gap"))) throw new Exception("Missing hash note");
                }
            }
            finally
            {
                Directory.Delete(dir, true);
            }
            return true;
        }
    }
}
#endif
