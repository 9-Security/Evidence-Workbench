#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.MFT;

namespace IR_Collect.Tests
{
    public static partial class IRCollectSelfTests
    {
        private static bool TreeUsn_R2_DriveFromEvidenceRootName(StringBuilder log)
        {
            string[][] cases =
            {
                new[] { "C", "", "", "C" },
                new[] { "d", "", "", "D" },
                new[] { "C%3A", "", "", "C" },
                new[] { "HOST1", "", "", "" },
                new[] { "C", "HOST1", "", "" },
                new[] { "C", "", "E", "E" },
                new[] { null, "", "", "" }
            };
            for (int i = 0; i < cases.Length; i++)
            {
                string got = WindowsTreeIntake.ResolveDriveLetter(cases[i][0], cases[i][1], cases[i][2]);
                if (got != cases[i][3])
                    return LogFailCheck(log, "TreeUsnDriveFromRoot", "root=" + cases[i][0] + ", container=" + cases[i][1] + ", got=" + got);
            }

            // A folder named like a drive that the analyst opened directly is a case name: no drive letter.
            // The same folder as the lone child of the opened folder is unwrapped by the loader and gives its letter.
            string root = Path.Combine(Path.GetTempPath(), "IRCollectTreeUsnDrive_" + Guid.NewGuid().ToString("N"));
            try
            {
                string driveFolder = Path.Combine(root, "E");
                Directory.CreateDirectory(Path.Combine(driveFolder, "Windows", "Prefetch"));
                File.WriteAllBytes(Path.Combine(driveFolder, "Windows", "Prefetch", "A.EXE-1.pf"), new byte[] { 1, 2, 3, 4 });
                // A second entry at the top keeps the loader from opening Windows as the root.
                File.WriteAllBytes(Path.Combine(driveFolder, "readme.txt"), new byte[] { 1 });
                CaseData direct = CaseManager.LoadCaseFromFolder(driveFolder);
                CaseData wrapped = CaseManager.LoadCaseFromFolder(root);
                string directDrive = direct.WindowsTree != null ? direct.WindowsTree.DriveLetter : "<no tree>";
                string wrappedDrive = wrapped.WindowsTree != null ? wrapped.WindowsTree.DriveLetter : "<no tree>";
                if (directDrive != "" || wrappedDrive != "E")
                    return LogFailCheck(log, "TreeUsnDriveProvenance", "direct=" + directDrive + ", wrapped=" + wrappedDrive);
            }
            finally
            {
                try { if (Directory.Exists(root)) Directory.Delete(root, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
            return true;
        }

        private static bool TreeUsn_R2_ForbiddenNameChars(StringBuilder log)
        {
            string[] bad = { "x:y", "a*b", "q?", "a\"b", "a<b", "a>b", "a|b", "a\\b", "a/b", "..", " " };
            for (int i = 0; i < bad.Length; i++)
                if (TreeUsnJournalReader.IsCleanPathSegment(bad[i], false))
                    return LogFailCheck(log, "TreeUsnForbiddenChar", "accepted " + bad[i]);
            string[] good = { "file.txt", "My Documents", "a#b$c", "名稱.doc" };
            for (int i = 0; i < good.Length; i++)
                if (!TreeUsnJournalReader.IsCleanPathSegment(good[i], false))
                    return LogFailCheck(log, "TreeUsnAllowedName", "rejected " + good[i]);
            return true;
        }
    }
}
#endif
