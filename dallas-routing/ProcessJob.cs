using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

internal sealed class ProcessJob : IDisposable
{
    private const uint KillOnClose = 0x2000;
    private const uint CreateSuspendedWithConsole = 0x00000014;
    private static readonly ConsoleHandler IgnoreStop = delegate { return true; };
    private readonly SafeFileHandle handle;

    internal ProcessJob()
    {
        handle = CreateJobObject(IntPtr.Zero, null);
        if (handle.IsInvalid) throw new Win32Exception();
        var limits = new ExtendedLimits();
        limits.Basic.Flags = KillOnClose;
        if (!SetInformationJobObject(handle, 9, ref limits, Marshal.SizeOf(typeof(ExtendedLimits))))
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(error);
        }
    }

    internal Process Start(string executable, string arguments, string directory)
    {
        var startup = new StartupInfo { Size = Marshal.SizeOf(typeof(StartupInfo)), Flags = 1, Show = 0 };
        var commandLine = new StringBuilder(DallasRouting.Quote(executable) + " " + arguments);
        ProcessInfo child;
        if (!CreateProcess(executable, commandLine, IntPtr.Zero, IntPtr.Zero, false,
            CreateSuspendedWithConsole, IntPtr.Zero, directory, ref startup, out child))
            throw new Win32Exception();

        using (var process = new SafeFileHandle(child.Process, true))
        using (var thread = new SafeFileHandle(child.Thread, true))
        {
            Process result = null;
            try
            {
                if (!AssignProcessToJobObject(handle, process)) throw new Win32Exception();
                result = Process.GetProcessById(child.ProcessId);
                var unused = result.Handle; // Keep a handle even if the child exits immediately.
                if (ResumeThread(thread) == uint.MaxValue) throw new Win32Exception();
                return result;
            }
            catch
            {
                TerminateProcess(process, 1);
                if (result != null) result.Dispose();
                throw;
            }
        }
    }

    public void Dispose() { handle.Dispose(); }

    internal static void RequestStop(Process process)
    {
        if (process.HasExited || !AttachConsole(process.Id)) return;
        try
        {
            if (SetConsoleCtrlHandler(IgnoreStop, true) && GenerateConsoleCtrlEvent(1, 0))
                process.WaitForExit(3500);
        }
        finally { FreeConsole(); }
    }

    private delegate bool ConsoleHandler(uint code);

    [DllImport("kernel32.dll")]
    private static extern bool AttachConsole(int processId);

    [DllImport("kernel32.dll")]
    private static extern bool SetConsoleCtrlHandler(ConsoleHandler handler, bool add);

    [DllImport("kernel32.dll")]
    private static extern bool FreeConsole();

    [DllImport("kernel32.dll")]
    private static extern bool GenerateConsoleCtrlEvent(uint code, uint processGroup);

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimits
    {
        internal long PerProcessTime, PerJobTime;
        internal uint Flags;
        internal UIntPtr MinWorkingSet, MaxWorkingSet;
        internal uint ActiveProcessLimit;
        internal UIntPtr Affinity;
        internal uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimits
    {
        internal BasicLimits Basic;
        internal ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
        internal UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        internal int Size;
        internal IntPtr Reserved, Desktop, Title;
        internal uint X, Y, Width, Height, XChars, YChars, Fill, Flags;
        internal ushort Show, ReservedSize;
        internal IntPtr ReservedBytes, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo
    {
        internal IntPtr Process, Thread;
        internal int ProcessId, ThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int type, ref ExtendedLimits limits, int length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeFileHandle process);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcess(string application, StringBuilder command, IntPtr processAttributes,
        IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory,
        ref StartupInfo startup, out ProcessInfo process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(SafeFileHandle thread);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeFileHandle process, uint exitCode);
}
