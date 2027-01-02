using System;
using System.Runtime.InteropServices;

namespace IR_Collect.Utils
{
    /// <summary>
    /// Best-effort hardening: native DLLs loaded by name are searched in System32 only, when the OS supports it.
    /// Effects and limits (see docs/SECURITY.md):
    /// - The application directory is no longer searched for a DLL loaded by name, so a native dependency
    ///   shipped next to the EXE (for example a VC runtime) is not found that way.
    /// - It cannot protect DLLs the loader or the CLR maps before Main runs; running from a directory that
    ///   only administrators can write to remains the real defence against EXE-directory planting.
    /// </summary>
    internal static class NativeDllSearchPolicy
    {
        private const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800;

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        private static extern IntPtr GetModuleHandle(string lpModuleName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
        private delegate bool SetDefaultDllDirectoriesDelegate(uint DirectoryFlags);

        internal static void TryApplyAtStartup()
        {
            // kernel32 exists only on Windows; the analysis-only build can run elsewhere.
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) return;
            try
            {
                IntPtr kernel = GetModuleHandle("kernel32.dll");
                if (kernel == IntPtr.Zero)
                {
                    Logger.Warning("NativeDllSearchPolicy: kernel32 handle unavailable; default DLL search order unchanged.");
                    return;
                }
                IntPtr proc = GetProcAddress(kernel, "SetDefaultDllDirectories");
                if (proc == IntPtr.Zero)
                {
                    // Windows 7 / Server 2008 R2 without KB2533623.
                    Logger.Warning("NativeDllSearchPolicy: SetDefaultDllDirectories is not available on this OS; default DLL search order unchanged.");
                    return;
                }
                var setDirs = (SetDefaultDllDirectoriesDelegate)Marshal.GetDelegateForFunctionPointer(
                    proc, typeof(SetDefaultDllDirectoriesDelegate));
                if (!setDirs(LOAD_LIBRARY_SEARCH_SYSTEM32))
                {
                    Logger.Warning("NativeDllSearchPolicy: SetDefaultDllDirectories failed (error "
                        + Marshal.GetLastWin32Error() + "); default DLL search order unchanged.");
                }
            }
            catch (Exception ex)
            {
                // Never fail startup over this hardening step.
                Logger.Warning("NativeDllSearchPolicy: could not restrict the DLL search order: " + (ex.Message ?? ""));
            }
        }
    }
}
