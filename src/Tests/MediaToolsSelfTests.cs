#if INCLUDE_TESTS
using System;
using System.Linq;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static Fact HuntInput(string source, params string[] fields)
        {
            var f = new Fact { Source = source, Id = Guid.NewGuid().ToString(), Time = DateTime.UtcNow, Action = "Executed" };
            for (int i = 0; i < fields.Length; i += 2) f.EntityRefs.Add(new EntityRef(fields[i], fields[i+1]));
            return f;
        }

        private static Fact VolumeInput(string type, string serial, string label = "", string path = @"E:\x")
        {
            return HuntInput("JumpList", "Path", path, "DriveType", type, "VolumeSerial", serial, "VolumeLabel", label);
        }

        private static GuidedHuntRuleMatch MediaMatch(params Fact[] facts)
        {
            var store = new FactStore();
            store.AppendFacts(facts);
            return GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true).RuleMatches.FirstOrDefault(m => m.Id == "GH-USB-001");
        }

        private static bool GuidedHunt_media()
        {
            Fact usb = VolumeInput("fixed", "5C754D3E", "Authorized USB");
            Fact system = VolumeInput("fixed", "CA0C7A48", "", @"C:\x");
            system.Source = "RecentFiles";
            if (MediaMatch(usb) != null || MediaMatch(system,
                VolumeInput("fixed", ""), VolumeInput("unknown", "1"), VolumeInput("network", "2")) != null) return false;
            var sequence = Enumerable.Range(0, 10).Select(i => VolumeInput("removable",
                (i % 2).ToString("X8"), "", @"E:\item" + i + new string('x', 600))).ToArray();
            for (int i = 0; i < sequence.Length; i++)
            {
                sequence[i].Time = DateTime.UtcNow.Date.AddMinutes(i);
                sequence[i].Details = new string('z', 150);
            }
            var rotation = MediaMatch(sequence);
            int slot = 0;
            foreach (int index in new[] { 9, 8, 7, 6, 5, 4, 3, 2 })
            {
                string evidence = rotation.Evidence[slot++];
                if (!evidence.Contains("item" + index) || evidence.Length != 512) return false;
            }
            var nine = Enumerable.Range(0, 9).Select(i => VolumeInput("removable",
                i.ToString("X8"), "", @"E:\item" + i)).ToArray();
            for (int i = 0; i < nine.Length; i++) nine[i].Time = DateTime.UtcNow.Date.AddMinutes(i);
            nine[8].Details = new string('a', 116) + "\U0001F600tail";
            var latest = MediaMatch(nine);
            string detail = latest.Evidence.First();
            if (!latest.Summary.Contains("serial=00000000") || latest.Summary.Contains("serial=00000008") ||
                !detail.Contains("item8") || !detail.Contains("detail=" + new string('a', 116) + "...") ||
                detail.Any(char.IsSurrogate)) return false;
            var conflict = MediaMatch(system, VolumeInput("fixed", "ca0c7a48"));
            if (conflict.Severity != "Medium" || !conflict.Summary.Contains("conflicting fixed volume")) return false;
            var full = Enumerable.Range(0, 257).Select(i => VolumeInput("fixed", i.ToString("X8"), "", @"C:\x")).ToList();
            full.Add(usb);
            var store = new FactStore();
            store.AppendFacts(full);
            var result = GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true);
            const string warning = "fixed-volume inference disabled: system serial limit reached";
            if (!result.Notes.Any(n => n.Contains(warning)) || result.RuleMatches.Any(x => x.Id == "GH-USB-001")) return false;
            full.Add(VolumeInput("removable", ""));
            var over = MediaMatch(full.ToArray());
            if (!over.Summary.Contains(warning) || over.FactIds.Count != 1) return false;
            var fallback = HuntInput("RecentFiles", "DriveType", "removable", "LocalBasePath", @"D:\x");
            var rotated = MediaMatch(fallback, VolumeInput("removable", ""), VolumeInput("removable", "", "", @"F:\x"),
                VolumeInput("removable", "", "", @"G:\x"), VolumeInput("CD-ROM", "", "", @"H:\y"));
            if (!rotated.Summary.Contains("2 volumes") || !rotated.Summary.Contains("drives=D:,E:,F: records=4") ||
                !rotated.Evidence.Take(2).Any(e => e.Contains(@"H:\y"))) return false;
            var unsafeLabel = MediaMatch(VolumeInput("removable", "1", "\u202e\u200b\ufeff\ud800A", @"E:\x | user=forged"),
                VolumeInput("removable", "2", new string('z', 31) + "\ud83d\ude00"));
            if (unsafeLabel.Summary.IndexOfAny(new[] { '\u202e', '\u200b', '\ufeff' }) >= 0 ||
                unsafeLabel.Summary.Any(char.IsSurrogate) || !unsafeLabel.Summary.Contains(new string('z', 31) + "\"") ||
                !unsafeLabel.Evidence.Any(e => e.Contains("x / user=forged"))) return false;
            var m = MediaMatch(usb, system, VolumeInput("CD-ROM", "AE88F176", "IAMAN CD"), VolumeInput("CD-ROM", "E297F1A5", "IAMAN CD"));
            if (m == null || m.FactIds.Count != 3 || !new[] { "3 volumes", "Authorized USB", "IAMAN CD", "optical", "non-system fixed volume" }.All(m.Summary.Contains)) return false;
            m = MediaMatch(Enumerable.Range(0, 300).Select(i => VolumeInput("removable", i.ToString("X8"), "\nA\t" + new string('x', 200))).ToArray());
            return m != null && m.Summary.Contains("256 volumes") && m.Summary.Contains("volume limit reached") &&
                m.Summary.Contains("\"A " + new string('x', 30) + "\"") && !m.Summary.Any(char.IsControl) &&
                m.FactIds.Count == 200 && m.Evidence.Count == 8;
        }

        private const string FitClass = "Disk&Ven_SanDisk&Prod_Cruzer_Fit&Rev_1.27";

        private static Fact BoostInput(string serial, string label, string device, DateTime time)
        {
            Fact f = HuntInput("EMDMgmt", "VolumeSerial", serial, "VolumeLabel", label, "DeviceSerial", device);
            f.Action = "VolumeObserved";
            f.Time = time;
            return f;
        }

        private static Fact DeviceInput(string action, string cls, string serial, string name, DateTime time, string unique = "true")
        {
            Fact f = HuntInput("UsbDevice", "DeviceVendor", "SanDisk", "DeviceProduct", "Cruzer_Fit", "DeviceSerial", serial,
                "SerialUnique", unique, "DeviceClass", cls, "FriendlyName", name);
            f.Action = action;
            f.Time = time;
            return f;
        }

        private static string MediaSegment(string summary, string serial)
        {
            int start = summary.IndexOf("serial=" + serial, StringComparison.Ordinal);
            if (start < 0) return "";
            int end = summary.IndexOf(';', start);
            return end < 0 ? summary.Substring(start) : summary.Substring(start, end - start);
        }

        private static bool GuidedHunt_media_registry()
        {
            // CFReDS-like: USB sticks that reported fixed disks, ReadyBoost records without a device serial, Windows 7 devices.
            Fact system = VolumeInput("fixed", "CA0C7A48", "", @"C:\x");
            system.Source = "RecentFiles";
            Fact usb1 = VolumeInput("fixed", "5C754D3E", "Authorized USB");
            Fact usb2 = VolumeInput("fixed", "9E6A5B82", "IAMAN $_@");
            DateTime t1 = new DateTime(2015, 3, 23, 18, 31, 12, DateTimeKind.Utc), t2 = new DateTime(2015, 3, 24, 13, 58, 34, DateTimeKind.Utc);
            Fact[] registry = { BoostInput("5C754D3E", "Authorized USB", "", t1.AddDays(1)), BoostInput("5c754d3e", "Authorized USB", "", t1),
                BoostInput("9E6A5B82", "IAMAN $_@", "", t2),
                DeviceInput("DeviceRecorded", FitClass, "4C530012550531106501", "", DateTime.MinValue),
                DeviceInput("DeviceRecorded", FitClass, "4C530012450531101593", "", DateTime.MinValue) };
            var m = MediaMatch(new[] { system, usb1, usb2 }.Concat(registry).ToArray());
            string s = m.Summary;
            if (!s.Contains("non-system fixed volume serial=5C754D3E \"Authorized USB\" drives=E: records=1 ") ||
                !MediaSegment(s, "5C754D3E").Contains(" readyboost=" + t1.ToString("o")) ||
                !MediaSegment(s, "9E6A5B82").Contains(" readyboost=" + t2.ToString("o")) || s.Contains("device=") ||
                !s.EndsWith(" USB storage devices recorded in SYSTEM: 2 (\"SanDisk Cruzer_Fit\" serial=4C530012450531101593 last=time unavailable; " +
                    "\"SanDisk Cruzer_Fit\" serial=4C530012550531106501 last=time unavailable)") ||
                !m.Explanation.Contains("ReadyBoost (EMDMgmt) record for the same volume serial indicates removable flash media") ||
                !m.Explanation.Contains("drive used to collect the evidence") || m.Explanation.Contains("device= value")) return false;
            if (m.FactIds.Count != 7 || !m.FactIds.Take(2).OrderBy(x => x).SequenceEqual(new[] { usb1.Id, usb2.Id }.OrderBy(x => x)) ||
                !m.FactIds.Skip(2).OrderBy(x => x).SequenceEqual(registry.Select(f => f.Id).OrderBy(x => x)) || m.Evidence.Count != 7) return false;

            // EMDMgmt device serial joins exactly one unique registry device; letters are never used.
            DateTime c0 = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            const string dt = "Disk&Ven_Kingston&Prod_DT";
            Fact stick = VolumeInput("removable", "1234ABCD", "STICK");
            Fact boost = BoostInput("1234ABCD", "STICK", "aa11", c0);
            Fact first = DeviceInput("DeviceFirstInstalled", dt, "AA11", "", c0);
            Fact last = DeviceInput("DeviceLastConnected", dt, "AA11", "Kingston DT USB Device", c0.AddDays(2));
            Fact removed = DeviceInput("DeviceLastRemoved", dt, "AA11", "", c0.AddDays(3));
            var joined = MediaMatch(stick, boost, first, last, removed);
            if (!joined.Summary.Contains("STICK\" drives=E: records=1 ") ||
                !joined.Summary.Contains(" readyboost=" + c0.ToString("o") + " device=\"Kingston DT USB Device\" serial=AA11") ||
                !joined.Summary.EndsWith("SYSTEM: 1 (\"Kingston DT USB Device\" serial=AA11 last=" + c0.AddDays(2).ToString("o") + ")") ||
                !joined.Explanation.Contains("device= value") || joined.FactIds.Count != 5) return false;
            var ambiguous = MediaMatch(stick, boost, first, last, DeviceInput("DeviceRecorded", "Disk&Ven_Other", "AA11", "Other", DateTime.MinValue));
            if (ambiguous.Summary.Contains("device=") || !ambiguous.Summary.Contains("readyboost=") ||
                !ambiguous.Summary.Contains("SYSTEM: 2 (\"Kingston DT USB Device\" serial=AA11 last=")) return false;
            var generated = MediaMatch(stick, boost, DeviceInput("DeviceLastConnected", dt, "AA11", "Gen", c0, "false"));
            if (generated.Summary.Contains("device=") || !generated.Summary.Contains("(\"Gen\" serial=AA11 last=" + c0.ToString("o") + ")")) return false;
            var twoSerials = MediaMatch(stick, boost, BoostInput("1234ABCD", "STICK", "BB22", c0), first, last);
            if (twoSerials.Summary.Contains("device=")) return false;
            var fallback = MediaMatch(stick, DeviceInput("DeviceInstalled", dt, "CC33", "", c0), DeviceInput("DeviceLastRemoved", dt, "CC33", "", c0.AddDays(1)));
            if (fallback.Summary.Contains("readyboost=") ||
                !fallback.Summary.EndsWith("(\"SanDisk Cruzer_Fit\" serial=CC33 last=" + c0.AddDays(1).ToString("o") + ")")) return false;

            // Registry records alone never create a match, not even with system-volume shortcuts.
            return MediaMatch(boost, first, last, removed) == null && MediaMatch(system, boost, first, last) == null;
        }

        private static bool GuidedHunt_media_registry_limits()
        {
            DateTime c0 = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            var five = Enumerable.Range(0, 5).Select(i => DeviceInput("DeviceLastConnected", "Disk&Ven_X", "S" + i, "Dev" + i, c0.AddHours(i))).ToList();
            five.Insert(0, VolumeInput("removable", "00000001"));
            string expected = "SYSTEM: 5 (\"Dev4\" serial=S4 last=" + c0.AddHours(4).ToString("o") + "; \"Dev3\" serial=S3 last=" +
                c0.AddHours(3).ToString("o") + "; \"Dev2\" serial=S2 last=" + c0.AddHours(2).ToString("o") + ") (+2 more)";
            var listed = MediaMatch(five.ToArray());
            if (!listed.Summary.EndsWith(expected) || listed.Summary.Contains("Dev1") || listed.FactIds.Count != 4) return false;

            DateTime wall = DateTime.SpecifyKind(c0, DateTimeKind.Unspecified);
            string hostileSerial = "\u0007" + new string('s', 100);
            var hostile = MediaMatch(VolumeInput("removable", "0000BEEF"), BoostInput("0000beef", "", hostileSerial, wall),
                DeviceInput("DeviceLastConnected", "\nClass", hostileSerial, "\u202e" + new string('n', 100) + "\r\n|x", wall),
                HuntInput("UsbDevice"), HuntInput("EMDMgmt"), HuntInput("EMDMgmt", "VolumeSerial", new string('F', 40)),
                HuntInput("UsbDevice", "DeviceSerial", "\ud800", "FriendlyName", "\u200b\t"));
            string h = hostile.Summary;
            if (h.Any(char.IsControl) || h.IndexOfAny(new[] { '\u202e', '\u200b', '|' }) >= 0 || h.Any(char.IsSurrogate) ||
                !h.Contains(" readyboost=time unavailable device=\"") || !h.Contains(new string('n', 60)) || h.Contains(new string('n', 65)) ||
                !h.Contains(new string('s', 31)) || h.Contains(new string('s', 33)) || !h.Contains("\"unknown device\" serial=unknown last=") ||
                !h.Contains("SYSTEM: 3 (") || h.Length > 1500) return false;

            // Shortcut IDs come first; registry IDs fill the rest of the 200-ID limit.
            var bulk = Enumerable.Range(0, 198).Select(i => VolumeInput("removable", "0000ABCD")).ToList();
            Fact boostZ = BoostInput("0000ABCD", "", "Z1", c0);
            var devZ = Enumerable.Range(0, 3).Select(i => DeviceInput("DeviceInstalled", "Disk&Ven_Z", "Z1", "Z", c0.AddDays(i))).ToList();
            var capped = MediaMatch(bulk.Concat(new[] { boostZ }).Concat(devZ).ToArray());
            if (capped.FactIds.Count != 200 || !capped.FactIds.Take(198).OrderBy(x => x).SequenceEqual(bulk.Select(f => f.Id).OrderBy(x => x)) ||
                capped.FactIds[198] != boostZ.Id || capped.FactIds[199] != devZ[2].Id || capped.Evidence.Count != 8 ||
                !capped.Summary.Contains("device=\"Z\" serial=Z1") || !capped.Explanation.EndsWith(" Fact IDs limited to 200.")) return false;
            bulk.Add(VolumeInput("removable", "0000ABCD"));
            bulk.Add(VolumeInput("removable", "0000ABCD"));
            bulk.Add(VolumeInput("removable", "0000ABCD"));
            var full = MediaMatch(bulk.Concat(new[] { boostZ }).Concat(devZ).ToArray());
            if (full.FactIds.Count != 200 || full.FactIds.Contains(boostZ.Id) ||
                full.Explanation.Split(new[] { "Fact IDs limited to 200." }, StringSplitOptions.None).Length != 2) return false;
            return GuidedHunt_media_registry_provenance(c0);
        }

        private static bool GuidedHunt_media_registry_provenance(DateTime c0)
        {
            // The ninth ReadyBoost record carries the device serial and the earliest time; the ninth device fact
            // carries the shown connection time. Both must be in the fact IDs.
            const string cls = "Disk&Ven_P";
            var input = new System.Collections.Generic.List<Fact> { VolumeInput("removable", "0000CAFE", "P") };
            for (int i = 0; i < 8; i++) input.Add(BoostInput("0000CAFE", "P", "", c0.AddDays(10 + i)));
            Fact boostKey = BoostInput("0000CAFE", "P", "PP1", c0);
            input.Add(boostKey);
            for (int i = 0; i < 8; i++) input.Add(DeviceInput("DeviceInstalled", cls, "PP1", "", c0.AddHours(i)));
            Fact connected = DeviceInput("DeviceLastConnected", cls, "PP1", "", c0.AddDays(1));
            input.Add(connected);
            var m = MediaMatch(input.ToArray());
            if (!m.Summary.Contains(" readyboost=" + c0.ToString("o") + " device=\"SanDisk Cruzer_Fit\" serial=PP1") ||
                !m.Summary.Contains("last=" + c0.AddDays(1).ToString("o")) ||
                !m.FactIds.Contains(boostKey.Id) || !m.FactIds.Contains(connected.Id)) return false;

            // Past the 1,024-device cap a dropped device could share the serial: no device= then.
            var many = new System.Collections.Generic.List<Fact> { VolumeInput("removable", "0000D00D", "Q"), BoostInput("0000D00D", "Q", "QQ1", c0),
                DeviceInput("DeviceRecorded", "Disk&Ven_A", "QQ1", "A", DateTime.MinValue) };
            for (int i = 0; i < 1024; i++) many.Add(DeviceInput("DeviceRecorded", "Disk&Ven_F", "F" + i, "F", DateTime.MinValue));
            many.Add(DeviceInput("DeviceRecorded", "Disk&Ven_B", "QQ1", "B", DateTime.MinValue));
            var capped = MediaMatch(many.ToArray());
            if (capped.Summary.Contains("device=") || !capped.Summary.Contains("readyboost=") ||
                !capped.Summary.Contains("SYSTEM: 1024+ (")) return false;

            // The reader marked its device list incomplete (cap, budget or stop): no device= either.
            Fact noted = DeviceInput("DeviceRecorded", "Disk&Ven_A", "QQ1", "A", DateTime.MinValue);
            noted.ParserNote = TreeRegistryFacts.UsbDeviceIncompleteNote;
            var partial = MediaMatch(VolumeInput("removable", "0000D00D", "Q"), BoostInput("0000D00D", "Q", "QQ1", c0), noted);
            var whole = MediaMatch(VolumeInput("removable", "0000D00D", "Q"), BoostInput("0000D00D", "Q", "QQ1", c0),
                DeviceInput("DeviceRecorded", "Disk&Ven_A", "QQ1", "A", DateTime.MinValue));
            if (partial.Summary.Contains("device=") || !whole.Summary.Contains("device=\"A\" serial=QQ1")) return false;

            // Overlong identity values are never compared by prefix.
            string longClass = new string('C', 1030);
            var longId = MediaMatch(VolumeInput("removable", "0000E00E", "R"), BoostInput("0000E00E", "R", "RR1", c0),
                DeviceInput("DeviceRecorded", longClass + "1", "RR1", "One", DateTime.MinValue),
                DeviceInput("DeviceRecorded", longClass + "2", "RR1", "Two", DateTime.MinValue));
            return !longId.Summary.Contains("device=") && longId.Summary.Contains("readyboost=");
        }

        private static GuidedHuntRuleMatch ToolMatch(params Fact[] facts)
        {
            var store = new FactStore();
            store.AppendFacts(facts);
            return GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true).RuleMatches.Single(m => m.Id == "GH-ANTIFOR-001");
        }

        private static bool GuidedHunt_tools()
        {
            const string rule = "GH-ANTIFOR-001";
            var shim = HuntInput("ShimCache", "Path", "ccsetup504.exe");
            var run = HuntInput("Prefetch", "FileName", "ccsetup504.exe");
            var instant = new DateTime(2015, 3, 25, 14, 0, 0, DateTimeKind.Utc);
            shim.Time = instant.ToLocalTime();
            // Place the run between the UTC instant and the local wall clock on non-UTC hosts.
            run.Time = instant.AddTicks((shim.Time.Ticks - instant.Ticks) / 2);
            var store = new FactStore();
            store.AppendFacts(new[] { shim, run });
            var mixed = GuidedHuntPack.Evaluate(new CaseData { FactStore = store }, true).RuleMatches.Single(m => m.Id == rule);
            string stamp = run.Time.ToString("o");
            if (mixed.Severity != "Low" || !mixed.Summary.Contains("CCleaner installer executed " + stamp +
                " to " + stamp + " (sources Prefetch; also present in ShimCache)")) return false;

            var local = VolumeInput("removable", "12345678");
            var other = VolumeInput("removable", "12345678");
            local.Time = shim.Time;
            other.Time = DateTime.SpecifyKind(run.Time, DateTimeKind.Unspecified);
            var media = MediaMatch(local, other);
            if (!media.Summary.Contains(instant.ToString("o") + " to " + instant.ToString("o")) ||
                !media.Evidence.Any(e => e.StartsWith(other.Time.ToString("o") + " |"))) return false;
            other.Time = DateTime.MinValue;
            if (!MediaMatch(other).Summary.Contains("time unavailable")) return false;

            var set = HuntInput("DAM", "Path", "setmace.exe");
            var stomp = HuntInput("UserAssist", "Path", "timestomp.exe");
            set.Time = instant;
            stomp.Time = instant.AddDays(1);
            var separate = ToolMatch(set, stomp);
            if (!separate.Summary.StartsWith("2 tool group(s) from 2 fact(s)") ||
                !separate.Summary.Contains("SetMACE (timestomp) executed " + instant.ToString("o") + " to " + instant.ToString("o")) ||
                !separate.Summary.Contains("Timestomp (timestomp) executed " + stomp.Time.ToString("o") + " to " + stomp.Time.ToString("o"))) return false;
            var bulk = Enumerable.Range(0, 201).Select(i => HuntInput("Amcache", "Path", "eraser.exe")).ToList();
            bulk.Add(set);
            var capped = ToolMatch(bulk.ToArray());
            if (capped.FactIds.Count != 200 || capped.FactIds.First() != set.Id || capped.FactIds.Last() != bulk[198].Id) return false;

            var many = new FactStore();
            many.AppendFacts(new[] { "eraser", "sdelete", "bleachbit", "privazer", "ccleaner", "setmace", "ccsetup504" }
                .Select(n => HuntInput("ShimCache", "Path", n + ".exe")).ToList());
            var summary = GuidedHuntPack.Evaluate(new CaseData { FactStore = many }, true).RuleMatches.Single(m => m.Id == rule).Summary;
            if (!summary.StartsWith("7 tool group(s) from 7 fact(s): ") || !summary.Contains("installer present") ||
                !summary.EndsWith("(+1 more tools)")) return false;
            foreach (string source in new[] { "Prefetch", "BAM", "DAM", "UserAssist", "SRUMApp", "Amcache", "ShimCache" })
            foreach (string name in new[] { "eraser.exe", "setmace.exe", "ccleaner.exe" })
            {
                bool inventory = source == "Amcache" || source == "ShimCache";
                string expected = name == "ccleaner.exe" ? (inventory ? "Low" : "Medium") : (inventory ? "Medium" : "High");
                Fact f = source == "Prefetch" ? HuntInput(source, "FileName", name) : HuntInput(source, "Path", @"C:\tools\" + name);
                if (RuleSeverity(rule, f) != expected) return false;
            }
            foreach (string name in new[] { "CCSETUP504.EXE", "ccsetup624_pro.exe", "ERASER 6.2.0.2962.EXE", "bleachbit-1.2-setup.exe", "privazer_free_installer.exe" })
                if (RuleSeverity(rule, HuntInput("Prefetch", "FileName", name)) != "Low") return false;
            foreach (string prefix in new[] { string.Concat(Enumerable.Repeat("echo&", 63)),
                string.Concat(Enumerable.Repeat("sdelete&", 15)), "echo&" + new string(' ', 32763 - "vssadmin delete shadows".Length) })
            {
                var boundary = ToolMatch(HuntInput("Process", "CommandLine", prefix + "vssadmin delete shadows&wevtutil cl"));
                if (boundary == null || !boundary.Summary.Contains("vssadmin") || boundary.Summary.Contains("wevtutil")) return false;
            }
            foreach (string cmd in new[] { "echo cmd /c wevtutil cl Security", "echo powershell -c sdelete",
                "powershell -File x.ps1 wevtutil cl", "powershell -enc AAAA", "powershell -e AAAA -c sdelete",
                "pwsh -c Write-Output ok; Write-Output 'example; wevtutil cl Security'",
                "powershell -Command \"'sdelete'\"", "powershell -Command \"'Clear-EventLog'\"",
                "cmd /c echo x ^& vssadmin delete shadows",
                "powershell -c \"Write-Host \\\"a; vssadmin delete shadows \\\"\"",
                "cmd /c cmd /c sdelete", "cmd x /c sdelete", "powershell.exe -Command \"Write-Output 'example; wevtutil cl Security'\"",
                "pwsh -c Write-Output 'it''s; wevtutil cl Security'", "echo&" + "vssadmin delete shadows".PadLeft(32763) + "-backup",
                "sdelete \"" + new string('x', 32768) + "\"" })
                if (RuleSeverity(rule, HuntInput("Process", "CommandLine", cmd)) != "none") return false;
            foreach (string cmd in new[] { "cmd /c \"vssadmin delete shadows /all\"", "cmd.exe /k sdelete64a",
                "powershell -Command \"& 'C:\\x\\sdelete.exe' -p 3 f\"",
                "pwsh -c echo ok && sdelete", "powershell -Command \"  wevtutil cl Security\"",
                "cmd /c \" vssadmin delete shadows /all\"", "cmd /c sd^elete",
                "cmd /q /c vssadmin delete shadows", "cmd /c \"\"C:\\x\\vssadmin.exe\" delete shadows\"",
                "powershell -NoProfile -ExecutionPolicy Bypass -Command \"Clear-EventLog Security\"",
                "pwsh -w hidden \"wevtutil cl Security\"", "pwsh -ep Bypass sdelete", "cmd /c echo 'x; sdelete y'",
                "pwsh -c Clear-EventLog", "powershell.exe -Command wevtutil cl Security",
                @"""C:\Program Files\Sysinternals\sdelete64.exe"" -p 3 file.txt", "cipher /w:C:", "sdelete x", "sdelete64.exe x", "fsutil usn deletejournal", "vssadmin delete shadows",
                "wmic shadowcopy delete", "wbadmin delete catalog", "wevtutil cl Security", "wevtutil clear-log System", "Clear-EventLog System" })
                if (RuleSeverity(rule, HuntInput("EventLog:Security", "Provider", "Microsoft-Windows-Security-Auditing", "EventId", "4688", "CommandLine", cmd)) != "High") return false;
            foreach (string id in new[] { "1", "4688", "4104" })
                if (RuleSeverity(rule, HuntInput("EventLog:Sysmon", "Provider", "Microsoft-Windows-Sysmon",
                    "EventId", id, "CommandLine", "sdelete")) != (id == "1" ? "High" : "none")) return false;
            foreach (string tail in new[] { string.Concat(Enumerable.Repeat(" /c cipher", 3276)), " /c" + new string(' ', 30000) + "x", new string('&', 32768) })
            {
                var input = HuntInput("Process", "CommandLine", "sdelete &" + tail);
                var watch = System.Diagnostics.Stopwatch.StartNew();
                if (RuleSeverity(rule, input) != "High" || watch.ElapsedMilliseconds >= 200) return false;
            }
            foreach (string cmd in new[] { "ccsetup5-notes.exe", "eraser6.2-report.exe", "notepad wevtutil cl",
                "cmd.exe /c echo \"example & wevtutil cl Security\"", "vssadmin delete shadows-backup", @"C:\tools\sdelete-notes.txt", "cipher /e", @"C:\wevtutil cl\x", "eraser2.exe", "myccleaner.exe", @"type C:\tools\sdelete.exe" })
                if (RuleSeverity(rule, HuntInput("Process", "CommandLine", cmd, "Path", cmd == @"type C:\tools\sdelete.exe" ? "" : cmd)) != "none") return false;
            return true;
        }
    }
}
#endif