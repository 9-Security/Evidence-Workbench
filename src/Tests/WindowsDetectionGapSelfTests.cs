#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Utils;
namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool WindowsGaps_prefetch_priority()
        {
            string folder = @"C:\Users\a\AppData\Local\Microsoft\OneDrive\";
            foreach (string name in new[] { "ucrtbase", "api-ms-win-core", "msvcp140", "vcruntime140", "concrt140", "mfc140", "d3dcompiler_47", "dbghelp", "dbgcore", "dxil", "opengl32", "libegl", "libglesv2", "webview2loader", "sqlite3" })
                if (GuidedHuntPack.IsSystemModuleNameOutsideSystem(folder + name + ".dll")) return false;
            if (!GuidedHuntPack.IsSystemModuleNameOutsideSystem(folder + "USERENV.DLL") ||
                !GuidedHuntPack.IsSystemModuleNameOutsideSystem(@"C:\Windows\Temp\userenv.dll") ||
                GuidedHuntPack.IsSystemModuleNameOutsideSystem(@"C:\Windows\System32\userenv.dll")) return false;
            foreach (string path in new[] { @"C:\Users\a\Windows\userenv.dll", @"C:\Users\a\Program Files\userenv.dll", @"\VOLUME{abc}\Users\a\Windows\userenv.dll", @"\DEVICE\HARDDISKVOLUME2\Users\a\Windows\userenv.dll" })
                if (!GuidedHuntPack.IsSystemModuleNameOutsideSystem(path)) return false;
            foreach (string path in new[] { @"C:\Program Files\App\Temp\userenv.dll", @"C:\Users\a\..\..\Windows\System32\userenv.dll", @"\VOLUME{abc}\Windows\System32\userenv.dll", @"\DEVICE\HARDDISKVOLUME2\Windows\System32\userenv.dll" })
                if (GuidedHuntPack.IsSystemModuleNameOutsideSystem(path)) return false;
            var tempFact = CreateFact("temp", EvStart, "Prefetch", "Executed", "FileName", "test.exe");
            typeof(PrefetchNormalizer).GetMethod("AddSuspiciousReferencedFiles", BindingFlags.NonPublic | BindingFlags.Static).Invoke(null, new object[] { tempFact, new List<string> { @"C:\Windows\Temp\other.dll", @"C:\Windows\Temp\userenv.dll", @"C:\Users\a\Windows\version.dll" } });
            if (tempFact.EntityRefs.Count(x => x.Type == "ReferencedFile") != 2) return false;
            var planted = CreateFact("planted", EvStart, "Prefetch", "Executed", "FileName", "OneDrive.exe");
            var refs = Enumerable.Range(0, 20).Select(i => folder + "data" + i + ".txt").ToList();
            refs.Add(folder + @"25.222\UCRTBASE.DLL"); refs.Add(folder + "MICROSOFT-NETWORK-TRAFFIC.DLL"); refs.Add(folder + "USERENV.DLL");
            typeof(PrefetchNormalizer).GetMethod("AddSuspiciousReferencedFiles", BindingFlags.NonPublic | BindingFlags.Static).Invoke(null, new object[] { planted, refs });
            if (planted.EntityRefs.Count(x => x.Type == "ReferencedFile") != 15 || planted.EntityRefs.First(x => x.Type == "ReferencedFile").Value != folder + "USERENV.DLL") return false;
            for (int i = 0; i < 6; i++) planted.AddEntity("ReferencedFile", folder + "extra" + i + ".dll");
            var normal = CreateFact("normal", EvStart.AddDays(2), "Prefetch", "Executed", "ReferencedFile", folder + @"25.222\UCRTBASE.DLL");
            var drop = CreateFact("drop", EvStart.AddDays(1), "Prefetch", "Executed", "ReferencedFile", @"C:\Temp\other.dll");
            var store = new FactStore(); store.AppendFacts(new[] { normal, drop, planted });
            var result = GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true);
            var match = result.RuleMatches.First(x => x.Id == "GH-PF-SIDELOAD-001");
            string line = match.Evidence[0];
            return match.Severity == "High" && match.FactIds.SequenceEqual(new[] { "planted", "drop", "normal" }) &&
                line.IndexOf("USERENV.DLL", StringComparison.Ordinal) < line.IndexOf("MICROSOFT-NETWORK-TRAFFIC.DLL", StringComparison.Ordinal) && line.Contains("(+4 more)");
        }

        private static bool WindowsGaps_autorun_commands()
        {
            string key = @"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\";
            Func<string, string, int> signals = (name, command) => GuidedHuntPack.HiddenAutorunSignals(key + name, command);
            if (signals("TrustedInstaller", "cmd /c start \"\" /b \"C:\\payloads\\index.html\"") != 7 ||
                signals("x", "%ComSpec% /k start /b \"title\" C:\\x\\page.html") != 3 ||
                signals("x", "cmd.exe /c start /b C:\\P\\app.exe") != 1 || signals("x", "C:\\x\\page.html") != 2 ||
                signals("svchost.exe", "C:\\P\\app.exe") != 4) return false;
            foreach (string command in new[] { "cmd /c \"start /b C:\\payloads\\index.html\"", "cmd /s /c \"start /b C:\\payloads\\index.html\"", "cmd /d /s /c \"start /b C:\\payloads\\index.html\"", @"cmd /cstart /b C:\payloads\index.html", @"cmd /c @start /b C:\payloads\index.html" })
                if (signals("x", command) != 3) return false;
            if (signals("svchost", "svchost.exe") != 0 || signals("svchost", "other.exe") != 4 || signals("svchost", @"C:\Windows\Temp\svchost.exe") != 4) return false;
            foreach (string command in new[] { "\"C:\\Users\\a\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background", @"%windir%\system32\SecurityHealthSystray.exe", @"rundll32.exe C:\P\x.dll,Start", "", "\"broken", "\"C:\\P\\app.exe\" C:\\x\\page.html", "https://example.org/page.html", "mailto:test.html" })
                if (signals("x", command) != 0) return false;
            if (signals("TrustedInstaller", @"C:\Windows\System32\TrustedInstaller.exe") != 0 || signals("x", new string('x', 9000)) != 0) return false;
            if (signals("TrustedInstaller", @"%windir%\System32\TrustedInstaller.exe") != 0 ||
                signals("TrustedInstaller", @"C:\Windows\..\payloads\app.exe") != 4 ||
                signals("TrustedInstaller", @"%SystemDrive%\Windows\System32\TrustedInstaller.exe") != 0) return false;
            if (signals("x", "cmd /c start \"\" /b \"C:\\payloads\\index.html\"&exit") != 3 || signals("x", @"cmd /c cd C:\p & start C:\p\a.html") != 3 ||
                signals("x", "cmd /c start \"\" \"C:\\a&b\\index.html\"") != 3 || signals("x", @"cmd /c start C:\a^&b\app.exe>C:\p\out.log") != 1 ||
                signals("x", @"cmd /c C:\app.exe | C:\tool.exe") != 0) return false;
            foreach (string command in new[] { "cmd /c start >nul \"\" /b \"C:\\payloads\\index.html\"", "cmd /c start \"\" 2>nul C:\\p\\a.html", "cmd /c start \"\" >>\"C:\\my log.txt\" 2>&1 C:\\p\\a.html", @"cmd /c echo x>C:\p\y.txt&start C:\p\a.html" })
                if (signals("x", command) != 3) return false;
            if (signals("TrustedInstaller", @"cmd /c C:\Windows\servicing\TrustedInstaller.exe & exit") != 0 || signals("x", @"cmd /c type C:\p\a.txt") != 0 ||
                signals("TrustedInstaller", @"cmd /c cd C:\p & C:\p\a.exe") != 4 || signals("x", @"cmd /c call C:\p\a.html") != 2) return false;
            foreach (string path in new[] { @"HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce\x", @"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnceEx\001\x", @"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run\x" })
                if (GuidedHuntPack.HiddenAutorunSignals(path, @"C:\x\page.html") != 2) return false;
            if (GuidedHuntPack.HiddenAutorunSignals(@"HKLM\Other\Run\x", @"C:\x\page.html") != 0) return false;
            var fact = CreateFact("run", EvStart, "Autorun", "Autorun", "RegistryKey", key + "TrustedInstaller", "Path", "cmd /c start \"\" /b \"C:\\payloads\\index.html\"");
            fact.Details = "cmd /c start \"\" /b \"C:\\payloads\\index.html\"";
            var store = new FactStore(); store.AppendFacts(new[] { fact });
            var result = GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true);
            var match = result.RuleMatches.First(x => x.Id == "GH-AUTORUN-002");
            if (match.Evidence[0].Split(new[] { "command=" }, StringSplitOptions.None).Length != 2 || match.Evidence[0].Contains("path=") || match.Evidence[0].Contains("detail=")) return false;
            for (int i = 0; i < 8; i++) store.AppendFacts(new[] { CreateFact("weak" + i, EvStart.AddDays(1), "Autorun", "Persist", "RegistryKey", key + "x", "Path", @"cmd /c start /b C:\app.exe") });
            var ranked = GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true).RuleMatches.First(x => x.Id == "GH-AUTORUN-002");
            if (ranked.FactIds[0] != "run") return false;
            return match.Severity == "High" && match.Evidence[0].Contains(key + "TrustedInstaller") && match.Evidence[0].Contains(fact.Details) &&
                match.Summary.Contains("A (cmd start): 1") && result.HypothesisTemplates.Any(x => x.Id == "GH-HYP-AUTORUN-002");
        }

        private static bool WindowsGaps_security_product_names()
        {
            string hash = new string('a', 64), trusted = "Signed-Trusted", untrusted = "Signed-Untrusted(0x800B0109)";
            Func<string, string, string, string> check = (path, status, signer) => GuidedHuntPack.SecurityProductMismatch(path, hash, status, signer);
            foreach (string path in new[] { @"C:\Program Files (x86)\Sophos\SophosEndpoint.exe", @"C:\p\ekrn.exe", @"C:\p\Trend Micro.exe", @"C:\p\CSFalconService.exe" })
                if (check(path, "Unsigned", "").Length == 0) return false;
            if (check(@"C:\p\SophosUI.exe", trusted, "CN=Evil Ltd").Length == 0 ||
                check(@"C:\p\SophosUI.exe", trusted, "CN=Unrelated Publisher, OU=Sophos compatibility").Length == 0 ||
                check(@"C:\p\SophosUI.exe", "Signed-Untrusted(0x80096010)", "CN=Sophos Ltd").Length == 0) return false;
            if (check(@"C:\p\SophosUI.exe", untrusted, "CN=Sophos Ltd") != "" || check(@"C:\p\mcshield.exe", trusted, "CN=\"McAfee, LLC\", O=\"McAfee, LLC\"") != "") return false;
            // Real products, sold products, other words, other files of a product, and files that could not be judged.
            if (check(@"C:\p\SophosUI.exe", trusted, "CN=Sophos Ltd, O=Sophos Ltd") != "" || check(@"C:\p\AvastUI.exe", trusted, "CN=Gen Digital Inc.") != "" ||
                check(@"C:\p\avgcalc.exe", "Unsigned", "") != "" || check(@"C:\p\reset.exe", "Unsigned", "") != "" || check(@"C:\p\SentinelHasp.exe", "Unsigned", "") != "" ||
                check(@"C:\Program Files\Sophos\python.exe", "Unsigned", "") != "" || check(@"C:\Windows\System32\SecurityHealthSystray.exe", "Unsigned", "") != "" ||
                check(@"C:\p\SophosUI.exe", "", "") != "" || check(@"C:\p\SophosUI.exe", "Missing", "") != "" || check(null, "Unsigned", "") != "") return false;
            if (GuidedHuntPack.SecurityProductMismatch(@"C:\p\SophosUI.exe", "", "Unsigned", "") != "" ||
                GuidedHuntPack.SecurityProductMismatch(@"C:\p\SophosUI.exe", "[Skipped-LargeFile]", "Unsigned", "") != "") return false;

            string file = System.IO.Path.GetTempFileName();
            try
            {
                System.IO.File.WriteAllText(file, "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer\r\n" +
                    "1,SophosEndpoint,C:\\S\\SophosEndpoint.exe,C:\\S\\SophosEndpoint.exe,2026-12-14 05:52:10,," + hash + ",Unsigned,\r\n" +
                    "2,SophosUI,C:\\S\\SophosUI.exe,C:\\S\\SophosUI.exe,2026-12-14 05:52:10,," + hash + ",Signed-Trusted,CN=Sophos Ltd\r\n");
                List<Fact> facts = ProcessNormalizer.ToFacts(file);
                facts.Add(CreateFact("run", EvStart, "Autorun", "Persist", "RegistryKey", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SophosAgent", "Path", "\"C:\\S\\SophosEndpoint.exe\" /background"));
                facts.Add(CreateFact("other", EvStart, "Autorun", "Persist", "RegistryKey", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\x", "Path", @"C:\S\SophosUI.exe"));
                facts.Add(CreateFact("scan", EvStart, "Autorun", "Persist", "RegistryKey", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\y", "Path", @"C:\Tools\scanner.exe --scan C:\S\SophosEndpoint.exe"));
                facts.Add(CreateFact("wrapped", EvStart.AddDays(-1), "Autorun", "Persist", "RegistryKey", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\z", "Path", "cmd /c start \"\" \"C:\\S\\SophosEndpoint.exe\""));
                var store = new FactStore(); store.AppendFacts(facts);
                var match = GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true).RuleMatches.Single(x => x.Id == "GH-SECPRODUCT-001");
                return match.Severity == "High" && match.FactIds.SequenceEqual(new[] { "Process_1", "run", "wrapped" }) &&
                    match.Evidence[0].Contains("Sophos: no signature") && match.Evidence[1].Contains("SophosAgent");
            }
            finally { System.IO.File.Delete(file); }
        }

        // A newer harmless entry must not push the suspicious service out of the evidence lines.
        private static bool WindowsGaps_suspicious_service_first()
        {
            var facts = new List<Fact> { CreateFact("bad", EvStart, "Service", "Installed", "Path", @"C:\Users\a\AppData\Local\Temp\x.exe") };
            for (int i = 0; i < 6; i++)
                facts.Add(CreateFact("plain" + i, EvStart.AddDays(i + 1), "Service", "Installed", "Path", @"C:\Program Files\Some App\service.exe"));
            var store = new FactStore(); store.AppendFacts(facts);
            var match = GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true).RuleMatches.Single(x => x.Id == "GH-SVC-001");
            if (match.Severity != "High" || match.FactIds.Count != 4 || match.FactIds[0] != "bad") return false;

            // The service of Defender is normal. The text of the event must not add a path that ends at the space.
            string data = "ServiceName=Defender | ImagePath=\"C:\\ProgramData\\Microsoft\\Windows Defender\\platform\\4.18\\MpDefenderCoreService.exe\"";
            string file = System.IO.Path.GetTempFileName();
            try
            {
                System.IO.File.WriteAllText(file, OlderKeyEvents.Header + "\r\n" + string.Join(",", new[] { "2026-06-01T12:00:00Z", "7045", "", "Service Control Manager", "host", "", "", data, data }.Select(CsvUtils.EscapeField).ToArray()) + "\r\n");
                List<Fact> defender = EventLogNormalizer.ToFacts(file, "System");
                if (defender.Single().EntityRefs.Where(x => x.Type == "Path").Select(x => x.Value).Distinct().Count() != 1) return false;
                store = new FactStore(); store.AppendFacts(defender);
                return GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true).RuleMatches.All(x => x.Id != "GH-SVC-001");
            }
            finally { System.IO.File.Delete(file); }
        }

        private static OlderKeyEvents.Candidate KeyCandidate(int id, DateTime time, string data)
        {
            string row = string.Join(",", new[] { time.ToUniversalTime().ToString("o"), id.ToString(), "", "Microsoft-Windows-Eventlog", "host", "", "", "", data }.Select(CsvUtils.EscapeField).ToArray()) + "\r\n";
            return new OlderKeyEvents.Candidate { Id = id, Time = time.ToUniversalTime(), Provider = "Microsoft-Windows-Eventlog", Data = data, Row = row };
        }

        private static bool WindowsGaps_older_event_selection()
        {
            string oldNote = EventLogLimitNote.Prefix + " 10 events in 1 log(s) are older than the 7-day window (EventLogDays).";
            if (OlderKeyEvents.WithoutWindowClause(oldNote, 1) != "" || OlderKeyEvents.WithoutWindowClause(oldNote, 0) != oldNote || OlderKeyEvents.WithoutWindowClause("other warning", 1) != "other warning" ||
                !OlderKeyEvents.WithoutWindowClause(EventLogLimitNote.Prefix + " A skipped 2 events; 3 events in 1 log(s) are older than the 7-day window (EventLogDays).", 1).Contains("A skipped 2 events")) return false;
            var clear = KeyCandidate(1102, new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc), "x");
            var winter = KeyCandidate(1102, clear.Time.AddMonths(6), "winter");
            var different = KeyCandidate(1102, clear.Time, "different"); // Record IDs are intentionally irrelevant.
            var events = new List<OlderKeyEvents.Candidate> { clear };
            for (int i = 0; i < 1200; i++) events.Add(KeyCandidate(7045, clear.Time.AddMinutes(i), "service"));
            var selected = OlderKeyEvents.Select(events);
            if (selected.Count != 500 || !selected.Contains(clear) || !selected.Contains(events.Last())) return false;
            string header = OlderKeyEvents.Header + "\r\n";
            // Newest by time, not by position, so a clock that was set back does not hide older events.
            if (OlderKeyEvents.CompareText(new OlderKeyEvents.Candidate[0], header + winter.Row + clear.Row).Newest != winter.Time) return false;
            string local = clear.Row.Replace(clear.Time.ToString("o"), clear.Time.AddHours(-4).ToString("yyyy-MM-dd HH:mm:ss")) +
                winter.Row.Replace(winter.Time.ToString("o"), winter.Time.AddHours(-5).ToString("yyyy-MM-dd HH:mm:ss"));
            if (OlderKeyEvents.CompareText(new[] { clear, winter }, header + local).Missing.Count != 0) return false;
            if (OlderKeyEvents.CompareText(new[] { clear, different }, header + clear.Row).Missing.Single() != different) return false;
            if (OlderKeyEvents.CompareText(new[] { clear }, header + clear.Row).Missing.Count != 0) return false;
            var quoted = KeyCandidate(1102, clear.Time, "a\nb");
            string multiline = quoted.Row.Replace(@"a\nb", "a\nb");
            if (OlderKeyEvents.CompareText(new[] { quoted }, header + multiline).Missing.Count != 0) return false;
            using (var reader = new System.IO.StringReader(header))
                if (OlderKeyEvents.Compare(new[] { clear }, reader, CorrelationCsvHelper.MaxCsvFileBytes + 1).Error == null) return false;
            if (OlderKeyEvents.CompareText(new[] { clear }, header + "\"unfinished").Error == null) return false;
            string failure = OlderKeyEvents.Warning(new[] { new OlderKeyEvents.Check { Label = "Security", Older = true, Oldest = clear.Time, Error = "copy failed" } }, 7);
            if (!failure.StartsWith(OlderKeyEvents.Prefix) || !failure.Contains("0 key event(s) added") || !failure.Contains("coverage unknown") || !failure.Contains("EventLogDays") || failure.Length > 1500) return false;
            if (OlderKeyEvents.Warning(new OlderKeyEvents.Check[0], 7) != "") return false;
            return WindowsGaps_case_copy(clear, different, header);
        }

        private static bool WindowsGaps_case_copy(OlderKeyEvents.Candidate clear, OlderKeyEvents.Candidate different, string header)
        {
            string folder = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "kg" + Guid.NewGuid().ToString("N").Substring(0, 8));
            System.IO.Directory.CreateDirectory(folder);
            try
            {
                string source = System.IO.Path.Combine(folder, "source.csv"), output = System.IO.Path.Combine(folder, "copy.csv");
                string original = header + clear.Row;
                System.IO.File.WriteAllText(source, original, new System.Text.UTF8Encoding(false));
                int rows;
                if (OlderKeyEvents.Supplement(source, output, new[] { clear, different }, out rows) != 1 || rows != 1) return false;
                if (System.IO.File.ReadAllText(source) != original || System.IO.File.ReadAllText(output) != header + different.Row + clear.Row) return false;
                if (OlderKeyEvents.Supplement(output, output, new[] { clear, different }, out rows) != 0 || rows != 2) return false;
                foreach (System.Text.Encoding encoding in new System.Text.Encoding[] { new System.Text.UTF8Encoding(true), System.Text.Encoding.Unicode })
                {
                    string marked = System.IO.Path.Combine(folder, "marked.csv"), markedCopy = System.IO.Path.Combine(folder, "markedcopy.csv");
                    System.IO.File.WriteAllText(marked, original, encoding);
                    if (OlderKeyEvents.Supplement(marked, markedCopy, new[] { clear, different }, out rows) != 1 ||
                        System.IO.File.ReadAllText(markedCopy) != header + different.Row + clear.Row) return false;
                }
                var third = KeyCandidate(1102, clear.Time.AddDays(-1), "third");
                if (OlderKeyEvents.Supplement(output, output, new[] { third }, out rows) != 1) return false;
                var facts = EventLogNormalizer.ToFacts(output, "Security");
                if (!facts.Any(f => f.Time.ToUniversalTime() == third.Time && f.Time.Kind != DateTimeKind.Unspecified)) return false;
                string tooLarge = System.IO.Path.Combine(folder, "large.csv");
                using (var large = new System.IO.FileStream(tooLarge, System.IO.FileMode.Create)) large.SetLength(CorrelationCsvHelper.MaxCsvFileBytes + 1);
                string beforeFailure = System.IO.File.ReadAllText(output);
                try { OlderKeyEvents.Supplement(tooLarge, output, new[] { third }, out rows); return false; }
                catch (System.IO.IOException) { if (System.IO.File.ReadAllText(output) != beforeFailure) return false; }
                // A copy must not push a readable source over the reader's row cap.
                System.IO.File.WriteAllText(tooLarge, header + new string('\n', CorrelationCsvHelper.MaxCsvRows), new System.Text.UTF8Encoding(false));
                try { OlderKeyEvents.Supplement(tooLarge, output, new[] { third }, out rows); return false; }
                catch (System.IO.IOException) { if (System.IO.File.ReadAllText(output) != beforeFailure) return false; }
                string localRow = clear.Row.Replace(clear.Time.ToString("o"), "2026-06-01 08:00:00");
                System.IO.File.WriteAllText(output, header + different.Row + localRow, new System.Text.UTF8Encoding(false));
                facts = EventLogNormalizer.ToFacts(output, "Security");
                DateTime before = facts[1].Time;
                var c = new CaseData { EvidencePath = folder, ExtractPath = folder, AnalysisPath = System.IO.Path.Combine(folder, "a"), CollectionCoverage = new CollectionCoverageReport() };
                c.CollectionCoverage.TimeZoneId = "Eastern Standard Time";
                HostTimeZone.Apply(c, facts);
                if (before.Kind != DateTimeKind.Unspecified || facts[0].Time.ToUniversalTime() != different.Time || facts[1].Time.ToUniversalTime() != clear.Time) return false;
                var check = OlderKeyEvents.Run("Security", System.IO.Path.Combine(folder, "bad.evtx"), source, output, 7);
                if (check.Error == null || check.Added != 0 || System.IO.File.ReadAllText(source) != original) return false;
                string evtx = System.IO.Path.Combine(folder, "Security.evtx");
                System.IO.File.WriteAllText(evtx, "invalid EVTX");
                c.Artifacts["EventLogs/Security.evtx"] = evtx;
                c.Artifacts["nested/EventLogs/Security_filtered.csv"] = source;
                string derivative = System.IO.Path.Combine(c.AnalysisPath, "EventLogs", "Security_filtered.csv");
                System.IO.Directory.CreateDirectory(System.IO.Path.GetDirectoryName(derivative));
                System.IO.File.Copy(output, derivative);
                CaseManager.RebuildFilteredEventLogs(c, false);
                CaseManager.RebuildFilteredEventLogs(c, false);
                // The collected file with the same name must not be read a second time by the timeline.
                System.IO.Directory.CreateDirectory(System.IO.Path.Combine(folder, "EventLogs"));
                System.IO.File.Copy(source, System.IO.Path.Combine(folder, "EventLogs", "Security_filtered.csv"));
                if (MainForm.GetFilteredEventLogCsvPaths(c).Count(p => p.Item1 == "Security") != 1 ||
                    MainForm.GetFilteredEventLogCsvPaths(c).First(p => p.Item1 == "Security").Item2 != derivative) return false;
                return System.IO.File.ReadAllText(source) == original &&
                    FactStore.GetEventLogFilteredCsvPaths(c)["Security"] == derivative &&
                    c.LoadWarnings.Count(w => w.StartsWith(OlderKeyEvents.Prefix)) == 1 &&
                    c.LoadWarnings.Any(w => w.Contains("coverage unknown"));
            }
            finally { System.IO.Directory.Delete(folder, true); }
        }
    }
}
#endif
