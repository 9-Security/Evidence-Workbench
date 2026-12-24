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
            if (MediaMatch(usb) != null || MediaMatch(system, VolumeInput("fixed", "ca0c7a48"),
                VolumeInput("fixed", ""), VolumeInput("unknown", "1"), VolumeInput("network", "2")) != null) return false;
            var m = MediaMatch(usb, system, VolumeInput("CD-ROM", "AE88F176", "IAMAN CD"), VolumeInput("CD-ROM", "E297F1A5", "IAMAN CD"));
            if (m == null || m.FactIds.Count != 3 || !new[] { "3 volumes", "Authorized USB", "IAMAN CD", "optical", "non-system fixed volume" }.All(m.Summary.Contains)) return false;
            m = MediaMatch(Enumerable.Range(0, 300).Select(i => VolumeInput("removable", i.ToString("X8"), "\nA\t" + new string('x', 200))).ToArray());
            return m != null && m.Summary.Contains("256 volumes") && m.Summary.Contains("volume limit reached") &&
                m.Summary.Contains("\"A" + new string('x', 31) + "\"") && !m.Summary.Any(char.IsControl) &&
                m.FactIds.Count == 200 && m.Evidence.Count == 8;
        }

        private static bool GuidedHunt_tools()
        {
            const string rule = "GH-ANTIFOR-001";
            foreach (string source in new[] { "Prefetch", "BAM", "Amcache", "ShimCache" })
            foreach (string name in new[] { "eraser.exe", "setmace.exe", "ccleaner.exe" })
            {
                bool inventory = source == "Amcache" || source == "ShimCache";
                string expected = name == "ccleaner.exe" ? (inventory ? "Low" : "Medium") : (inventory ? "Medium" : "High");
                Fact f = source == "Prefetch" ? HuntInput(source, "FileName", name) : HuntInput(source, "Path", @"C:\tools\" + name);
                if (RuleSeverity(rule, f) != expected) return false;
            }
            foreach (string name in new[] { "CCSETUP504.EXE", "ERASER 6.2.0.2962.EXE", "bleachbit-1.2-setup.exe", "privazer_free_installer.exe" })
                if (RuleSeverity(rule, HuntInput("Prefetch", "FileName", name)) != "Low") return false;
            foreach (string cmd in new[] { "cipher /w:C:", "sdelete x", "sdelete64.exe x", "fsutil usn deletejournal", "vssadmin delete shadows",
                "wmic shadowcopy delete", "wbadmin delete catalog", "wevtutil cl Security", "wevtutil clear-log System", "Clear-EventLog System" })
                if (RuleSeverity(rule, HuntInput("EventLog:Security", "CommandLine", cmd)) != "High") return false;
            foreach (string cmd in new[] { @"C:\tools\sdelete-notes.txt", "cipher /e", @"C:\wevtutil cl\x", "eraser2.exe", "myccleaner.exe", @"type C:\tools\sdelete.exe" })
                if (RuleSeverity(rule, HuntInput("Process", "CommandLine", cmd, "Path", cmd == @"type C:\tools\sdelete.exe" ? "" : cmd)) != "none") return false;
            return true;
        }
    }
}
#endif