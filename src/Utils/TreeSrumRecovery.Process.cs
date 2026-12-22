using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace IR_Collect.Utils
{
    internal interface IEsentutlProcess : IDisposable
    {
        bool HasExited { get; }
        int ExitCode { get; }
        bool AssignToJob();
        void StartOutputReaders(int maxChars);
        bool WaitForExit(int milliseconds);
        bool TerminateJob();
        void TryKillProcess();
        void WaitForOutputReaders(int milliseconds);
        string ReadStdOut();
        string ReadStdErr();
    }

    internal static partial class TreeSrumRecovery
    {
        private const int JobObjectExtendedLimitInformation = 9;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000u;
        internal const uint HANDLE_FLAG_INHERIT = 0x00000001u;

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        private sealed class SafeJobHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            internal SafeJobHandle(IntPtr preexistingHandle) : base(true)
            {
                SetHandle(preexistingHandle);
            }

            protected override bool ReleaseHandle()
            {
                return CloseHandle(handle);
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObjectW(ref SECURITY_ATTRIBUTES lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool GetHandleInformation(IntPtr hObject, out uint lpdwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(
            IntPtr hJob,
            int jobObjectInfoClass,
            ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInfo,
            uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(SafeJobHandle hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(SafeJobHandle hJob, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        internal static bool TryCreateKillOnCloseJobObject(out IntPtr jobHandle, out int win32Error)
        {
            jobHandle = IntPtr.Zero;
            win32Error = 0;

            var sa = new SECURITY_ATTRIBUTES();
            sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
            sa.lpSecurityDescriptor = IntPtr.Zero;
            sa.bInheritHandle = 0;

            IntPtr job = CreateJobObjectW(ref sa, null);
            if (job == IntPtr.Zero)
            {
                win32Error = Marshal.GetLastWin32Error();
                return false;
            }

            if (!SetHandleInformation(job, HANDLE_FLAG_INHERIT, 0u))
            {
                win32Error = Marshal.GetLastWin32Error();
                CloseHandle(job);
                return false;
            }

            var limitInfo = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            limitInfo.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            uint size = (uint)Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, ref limitInfo, size))
            {
                win32Error = Marshal.GetLastWin32Error();
                CloseHandle(job);
                return false;
            }

            jobHandle = job;
            return true;
        }

        internal static bool TryTerminateAndCloseJobObject(IntPtr jobHandle)
        {
            if (jobHandle == IntPtr.Zero)
                return false;
            bool ok = TerminateJobObject(jobHandle, 1u);
            CloseHandle(jobHandle);
            return ok;
        }

        private sealed class Win32JobEsentutlProcess : IEsentutlProcess
        {
            private readonly Process _process;
            private readonly SafeJobHandle _jobHandle;
            private readonly StringBuilder _outSb = new StringBuilder();
            private readonly StringBuilder _errSb = new StringBuilder();
            private StreamReader _outReader;
            private StreamReader _errReader;
            private Thread _outThread;
            private Thread _errThread;
            private bool _readersWaited;
            private bool _disposed;

            private Win32JobEsentutlProcess(Process process, SafeJobHandle jobHandle)
            {
                _process = process;
                _jobHandle = jobHandle;
            }

            internal static Win32JobEsentutlProcess Start(string executablePath, string arguments, string workingDirectory)
            {
                IntPtr rawJobHandle;
                int jobErr;
                if (!TryCreateKillOnCloseJobObject(out rawJobHandle, out jobErr))
                    throw new Win32Exception(jobErr, "Could not create Windows Job Object for esentutl.");

                SafeJobHandle jobHandle = new SafeJobHandle(rawJobHandle);

                var psi = new ProcessStartInfo();
                psi.FileName = executablePath;
                psi.Arguments = arguments ?? "";
                psi.WorkingDirectory = workingDirectory;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                IR_Collect.Collector.CommandHelper.ApplyNoDefaultCurrentDirectoryInExePath(psi);

                Process p = null;
                try
                {
                    p = Process.Start(psi);
                    if (p == null)
                        throw new InvalidOperationException("Process.Start returned null for esentutl.");
                    return new Win32JobEsentutlProcess(p, jobHandle);
                }
                catch
                {
                    if (p != null)
                    {
                        try { if (!p.HasExited) p.Kill(); } catch { }
                        try { p.WaitForExit(2000); } catch { }
                        try { p.Dispose(); } catch { }
                    }
                    jobHandle.Dispose();
                    throw;
                }
            }

            public bool HasExited
            {
                get { return _process.HasExited; }
            }

            public int ExitCode
            {
                get { return _process.ExitCode; }
            }

            public bool AssignToJob()
            {
                if (_disposed || _jobHandle == null || _jobHandle.IsInvalid || _jobHandle.IsClosed)
                    return false;
                try
                {
                    bool assigned = AssignProcessToJobObject(_jobHandle, _process.Handle);
                    GC.KeepAlive(_jobHandle);
                    return assigned;
                }
                catch
                {
                    return false;
                }
            }

            public void StartOutputReaders(int maxChars)
            {
                StreamReader outReader = null;
                StreamReader errReader = null;
                try { outReader = _process.StandardOutput; } catch { }
                try { errReader = _process.StandardError; } catch { }
                _outReader = outReader;
                _errReader = errReader;

                if (outReader != null)
                {
                    var t = new Thread(delegate()
                    {
                        try { ReadStreamBounded(outReader, _outSb, maxChars); }
                        catch { }
                    });
                    t.IsBackground = true;
                    t.Start();
                    _outThread = t;
                }

                if (errReader != null)
                {
                    var t = new Thread(delegate()
                    {
                        try { ReadStreamBounded(errReader, _errSb, maxChars); }
                        catch { }
                    });
                    t.IsBackground = true;
                    t.Start();
                    _errThread = t;
                }
            }

            public bool WaitForExit(int milliseconds)
            {
                bool exited = _process.WaitForExit(milliseconds);
                GC.KeepAlive(_jobHandle);
                return exited;
            }

            public bool TerminateJob()
            {
                if (_disposed || _jobHandle == null || _jobHandle.IsInvalid || _jobHandle.IsClosed)
                    return false;
                bool ok = TerminateJobObject(_jobHandle, 1u);
                GC.KeepAlive(_jobHandle);
                return ok;
            }

            public void TryKillProcess()
            {
                try
                {
                    if (!_process.HasExited)
                        _process.Kill();
                }
                catch { }
            }

            public void WaitForOutputReaders(int milliseconds)
            {
                if (milliseconds < 0) milliseconds = 0;
                _readersWaited = true;
                var sw = Stopwatch.StartNew();
                JoinReaderThreadBounded(_outThread, milliseconds);
                long remaining = (long)milliseconds - sw.ElapsedMilliseconds;
                int errWait = remaining > 0L ? (int)remaining : 0;
                JoinReaderThreadBounded(_errThread, errWait);
            }

            private static void JoinReaderThreadBounded(Thread thread, int milliseconds)
            {
                if (thread == null)
                    return;
                try
                {
                    if (thread.IsAlive)
                        thread.Join(milliseconds);
                }
                catch { }
            }

            private static bool IsThreadEnded(Thread thread)
            {
                if (thread == null)
                    return true;
                try { return !thread.IsAlive; }
                catch { return false; }
            }

            public string ReadStdOut()
            {
                lock (_outSb) { return _outSb.ToString(); }
            }

            public string ReadStdErr()
            {
                lock (_errSb) { return _errSb.ToString(); }
            }

            public void Dispose()
            {
                if (_disposed)
                    return;
                _disposed = true;

                try
                {
                    if (!_readersWaited && (_outThread != null || _errThread != null))
                        WaitForOutputReaders(200);
                }
                catch { }

                bool outEnded = IsThreadEnded(_outThread);
                bool errEnded = IsThreadEnded(_errThread);

                // Only dispose readers when both threads finished; if a bounded join timed out,
                // leave the readers to the finalizer so Dispose never races a blocked Read.
                if (outEnded && errEnded)
                {
                    if (_outReader != null)
                    {
                        try { _outReader.Dispose(); } catch { }
                        _outReader = null;
                    }
                    if (_errReader != null)
                    {
                        try { _errReader.Dispose(); } catch { }
                        _errReader = null;
                    }
                }

                // Dispose the process only after both threads ended or their bounded join timed out.
                try { _process.Dispose(); } catch { }
                GC.KeepAlive(_jobHandle);
                if (_jobHandle != null)
                {
                    try { _jobHandle.Dispose(); } catch { }
                }
            }
        }

        private static EsentutlRunResult RunEsentutl(
            string executablePath,
            string arguments,
            string workingDirectory,
            PrivateDirIdentity expectedPrivateIdentity,
            SafeFileHandle privateDirHandle,
            int timeoutMs,
            long maxGrowthBytes)
        {
#if INCLUDE_TESTS
            if (RunEsentutlForTest != null)
                return RunEsentutlForTest(executablePath, arguments, workingDirectory, timeoutMs);
#endif
            return RunEsentutlCore(
                executablePath,
                arguments,
                workingDirectory,
                expectedPrivateIdentity,
                privateDirHandle,
                timeoutMs,
                maxGrowthBytes);
        }

        private static IEsentutlProcess StartEsentutlProcess(
            string executablePath,
            string arguments,
            string workingDirectory)
        {
#if INCLUDE_TESTS
            if (StartEsentutlProcessForTest != null)
                return StartEsentutlProcessForTest(executablePath, arguments, workingDirectory);
#endif
            return Win32JobEsentutlProcess.Start(executablePath, arguments, workingDirectory);
        }

#if INCLUDE_TESTS
        internal static IEsentutlProcess StartRealEsentutlProcessForTest(
            string executablePath,
            string arguments,
            string workingDirectory)
        {
            return Win32JobEsentutlProcess.Start(executablePath, arguments, workingDirectory);
        }
#endif

        private static EsentutlRunResult RunEsentutlCore(
            string executablePath,
            string arguments,
            string workingDirectory,
            PrivateDirIdentity expectedPrivateIdentity,
            SafeFileHandle privateDirHandle,
            int timeoutMs,
            long maxGrowthBytes)
        {
            IEsentutlProcess proc = StartEsentutlProcess(executablePath, arguments, workingDirectory);
            if (proc == null)
                throw new InvalidOperationException("Process start returned null for esentutl.");

            int pollIntervalMs = GetEffectiveGrowthPollIntervalMs();
            if (pollIntervalMs < 1) pollIntervalMs = 1;
            int stopConfirmMs = GetEffectiveStopConfirmTimeoutMs();
            if (stopConfirmMs < 1) stopConfirmMs = 1;

            bool assignedToJob = false;
            bool normalExitConfirmed = false;
            bool stoppedByUs = false;
            bool timedOut = false;
            bool grewPastCap = false;
            bool measurementFailed = false;
            bool lowFreeSpace = false;
            bool freeSpaceCheckFailed = false;
            long availableFreeBytes = -1L;
            bool assignFailed = false;
            bool couldNotStop = false;
            int exitCode = -1;
            string stdOut = "";
            string stdErr = "";
            Exception runException = null;

            try
            {
                assignedToJob = proc.AssignToJob();
                if (!assignedToJob)
                {
                    assignFailed = true;
                    stoppedByUs = true;
                }
                else
                {
                    proc.StartOutputReaders(MaxCapturedOutputChars);

                    var retriedTransientEntries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    bool previousMeasurementIncomplete = false;
                    var sw = Stopwatch.StartNew();
                    while (true)
                    {
                        long remainingMs = (long)timeoutMs - sw.ElapsedMilliseconds;
                        if (remainingMs <= 0L)
                        {
                            timedOut = true;
                            stoppedByUs = true;
                            break;
                        }

                        int sliceMs = remainingMs < (long)pollIntervalMs ? (int)remainingMs : pollIntervalMs;
                        if (sliceMs < 1) sliceMs = 1;

                        if (proc.WaitForExit(sliceMs))
                        {
                            proc.WaitForExit(1000);
                            if (proc.HasExited)
                            {
                                normalExitConfirmed = true;
                                exitCode = proc.ExitCode;
                                break;
                            }
                        }

                        long currentBytes;
                        int retriedBefore = retriedTransientEntries.Count;
                        if (!TryMeasurePrivateDirectorySize(
                            workingDirectory,
                            expectedPrivateIdentity,
                            privateDirHandle,
                            maxGrowthBytes,
                            retriedTransientEntries,
                            out currentBytes))
                        {
                            measurementFailed = true;
                            stoppedByUs = true;
                            break;
                        }
                        // A measurement that skipped an entry is incomplete. Two incomplete
                        // measurements in a row (whatever the entry names) stop the replay, so
                        // entries that keep changing names cannot hide growth from the cap.
                        bool measurementIncomplete = retriedTransientEntries.Count > retriedBefore;
                        if (measurementIncomplete && previousMeasurementIncomplete)
                        {
                            measurementFailed = true;
                            stoppedByUs = true;
                            break;
                        }
                        previousMeasurementIncomplete = measurementIncomplete;
                        if (currentBytes > maxGrowthBytes)
                        {
                            grewPastCap = true;
                            stoppedByUs = true;
                            break;
                        }

                        long currentFreeBytes;
                        if (!TryGetAvailableFreeSpaceBytes(workingDirectory, out currentFreeBytes))
                        {
                            freeSpaceCheckFailed = true;
                            stoppedByUs = true;
                            break;
                        }
                        if (currentFreeBytes < MinFreeSpaceMarginBytes)
                        {
                            lowFreeSpace = true;
                            availableFreeBytes = currentFreeBytes;
                            stoppedByUs = true;
                            break;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                runException = ex;
                stoppedByUs = true;
            }
            finally
            {
                // Always verify/terminate on every path after Process.Start.
                bool needsStop = !normalExitConfirmed || stoppedByUs;
                if (!needsStop)
                {
                    try { needsStop = !proc.HasExited; }
                    catch { needsStop = true; }
                }

                if (needsStop)
                {
                    if (assignedToJob)
                    {
                        try { proc.TerminateJob(); } catch { }
                    }
                    try { proc.TryKillProcess(); } catch { }

                    if (!WaitUntilExitedBounded(proc, stopConfirmMs))
                        couldNotStop = true;
                }

                try { proc.WaitForOutputReaders(couldNotStop ? 200 : 2000); } catch { }
                try { stdOut = proc.ReadStdOut() ?? ""; } catch { }
                try { stdErr = proc.ReadStdErr() ?? ""; } catch { }
                GC.KeepAlive(proc);
                try { proc.Dispose(); } catch { }
            }

            return new EsentutlRunResult
            {
                ExitCode = exitCode,
                TimedOut = timedOut,
                GrewPastCap = grewPastCap,
                GrowthCapBytes = maxGrowthBytes,
                MeasurementFailed = measurementFailed,
                LowFreeSpace = lowFreeSpace,
                FreeSpaceCheckFailed = freeSpaceCheckFailed,
                AvailableFreeSpaceBytes = availableFreeBytes,
                JobAssignFailed = assignFailed,
                CouldNotStop = couldNotStop,
                ErrorMessage = runException != null ? runException.Message : null,
                StdOut = stdOut,
                StdErr = stdErr
            };
        }

        private static bool WaitUntilExitedBounded(IEsentutlProcess proc, int maxWaitMs)
        {
            if (proc == null)
                return true;

            var sw = Stopwatch.StartNew();
            while (true)
            {
                try
                {
                    if (proc.HasExited)
                        return true;
                }
                catch { }

                long remaining = (long)maxWaitMs - sw.ElapsedMilliseconds;
                if (remaining <= 0L)
                    break;

                int step = remaining < 250L ? (int)remaining : 250;
                if (step < 1) step = 1;
                try
                {
                    if (proc.WaitForExit(step))
                    {
                        if (proc.HasExited)
                            return true;
                    }
                }
                catch { }
            }

            try { return proc.HasExited; }
            catch { return false; }
        }

        private static void ReadStreamBounded(StreamReader reader, StringBuilder target, int maxChars)
        {
            try
            {
                if (reader == null || target == null)
                    return;
                char[] buffer = new char[1024];
                int read;
                while ((read = reader.Read(buffer, 0, buffer.Length)) > 0)
                {
                    lock (target)
                    {
                        int room = maxChars - target.Length;
                        if (room > 0)
                            target.Append(buffer, 0, read < room ? read : room);
                    }
                }
            }
            catch { }
        }
    }
}
