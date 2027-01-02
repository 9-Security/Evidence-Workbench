using System;
#if !ANALYSIS_ONLY
using System.Runtime.InteropServices;
#endif

namespace IR_Collect.Utils
{
    /// <summary>
    /// Console attach/detach for the command-line modes. The Windows build is a GUI-subsystem EXE
    /// (/target:winexe), so a CLI run attaches to the parent console and detaches before it exits.
    /// The analysis-only build (ANALYSIS_ONLY, build/net10) is a console application, so both calls
    /// are no-ops there.
    /// </summary>
    internal static class ConsoleHost
    {
#if !ANALYSIS_ONLY
        private const int ATTACH_PARENT_PROCESS = -1;

        [DllImport("kernel32.dll")]
        private static extern bool AttachConsole(int dwProcessId);

        [DllImport("kernel32.dll")]
        private static extern bool FreeConsole();
#endif

        internal static void AttachParent()
        {
#if !ANALYSIS_ONLY
            AttachConsole(ATTACH_PARENT_PROCESS);
#endif
        }

        internal static void Detach()
        {
#if !ANALYSIS_ONLY
            FreeConsole();
#endif
        }
    }
}
