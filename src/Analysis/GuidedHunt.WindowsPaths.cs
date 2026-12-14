using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using IR_Collect.Analysis.Correlation;

namespace IR_Collect.Analysis
{
    /// <summary>
    /// Severity by location for the Windows rules. A location alone is High only where installed software does
    /// not run from; per-user installations and Windows Defender use the other writable folders every day.
    /// </summary>
    public static partial class GuidedHuntPack
    {
        private static readonly string[] DropFolders =
        {
            "\\temp\\", "\\tmp\\", "\\downloads\\", "\\$recycle.bin\\", "\\users\\public\\", "\\perflogs\\"
        };

        private static readonly string[] ModuleExtensions = { ".dll", ".ocx", ".cpl", ".drv", ".sys", ".ax" };

        internal static bool IsDropLocation(string path)
        {
            string text = (path ?? "").Trim().Trim('"').ToLowerInvariant();
            if (text.Length == 0) return false;
            if (DropFolders.Any(f => text.IndexOf(f, StringComparison.Ordinal) >= 0)) return true;
            // A program directly in a data folder instead of a folder of its own.
            return IsDirectChild(text, "\\programdata\\") || IsDirectChild(text, "\\appdata\\roaming\\") || IsDirectChild(text, "\\appdata\\local\\");
        }

        private static bool IsDirectChild(string path, string folder)
        {
            int start = path.IndexOf(folder, StringComparison.Ordinal);
            return start >= 0 && path.IndexOf('\\', start + folder.Length) < 0;
        }

        // Only the real folder at the top of a drive, which ordinary users cannot write to.
        private static readonly Regex WindowsDefenderPath = new Regex(
            @"^""?([a-z]:|\\volume\{[^\\}]*\})\\programdata\\microsoft\\windows defender\\(?!(.*[\\/])?\.\.[\\/])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private static bool IsWindowsDefenderPath(string path)
        {
            return WindowsDefenderPath.IsMatch((path ?? "").Trim());
        }

        internal static bool IsModulePath(string path)
        {
            string text = (path ?? "").Trim();
            return ModuleExtensions.Any(e => text.EndsWith(e, StringComparison.OrdinalIgnoreCase)) && !IsWindowsDefenderPath(text);
        }

        // Amcache and ShimCache also list programs that were only present.
        private static bool IsExecutionAction(Fact fact)
        {
            return !string.Equals(fact.Source, "ShimCache", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(fact.Action, "FirstObserved", StringComparison.OrdinalIgnoreCase);
        }

        private static string GetExecutionSeverity(IEnumerable<Fact> matches)
        {
            List<Fact> executed = matches.Where(IsExecutionAction).ToList();
            if (executed.Any(f => GetEntityValues(f, "Path").Any(p => IsSuspiciousExecutablePath(p) && IsDropLocation(p)))) return "High";
            return executed.Count > 0 ? "Medium" : "Low";
        }

        // "cmd.exe /c echo x > \\.\pipe\x" is how common attack tools take over SYSTEM.
        private static bool IsPipeCommand(string value)
        {
            string text = (value ?? "").ToLowerInvariant();
            return text.IndexOf("\\\\.\\pipe\\", StringComparison.Ordinal) >= 0 &&
                (text.IndexOf("cmd", StringComparison.Ordinal) >= 0 || text.IndexOf("%comspec%", StringComparison.Ordinal) >= 0 || text.IndexOf("echo", StringComparison.Ordinal) >= 0);
        }

        private static bool IsSuspiciousServicePath(string value)
        {
            return (IsTaskOrServiceSuspiciousPath(value) && !IsWindowsDefenderPath(value)) || IsPipeCommand(value);
        }

        // The fact holds the full command and, from it, the program without quotes. Only the command shows
        // whether the path is quoted.
        private static bool HasUnquotedServicePath(Fact fact)
        {
            List<string> paths = GetEntityValues(fact, "Path").ToList();
            return !paths.Any(p => p.TrimStart().StartsWith("\"", StringComparison.Ordinal)) && paths.Any(IsPotentialUnquotedServicePath);
        }
    }
}
