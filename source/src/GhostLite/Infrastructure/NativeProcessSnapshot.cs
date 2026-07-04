using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using GhostLite.Models;

namespace GhostLite.Infrastructure
{
    internal static class NativeProcessSnapshot
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ProcessEntry32
        {
            public uint Size;
            public uint Usage;
            public uint ProcessId;
            public IntPtr DefaultHeapId;
            public uint ModuleId;
            public uint Threads;
            public uint ParentProcessId;
            public int PriorityClassBase;
            public uint Flags;

            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string ExecutableFile;
        }

        private const uint SnapshotProcesses = 2;
        private const uint ProcessQueryLimitedInformation = 0x1000;
        private const uint ProcessQueryInformation = 0x0400;
        private const uint ProcessVmRead = 0x0010;
        private const uint ProcessAllAccess = 0x001F0FFF;
        private static readonly IntPtr InvalidHandle = new IntPtr(-1);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Process32FirstW(IntPtr snapshot, ref ProcessEntry32 entry);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Process32NextW(IntPtr snapshot, ref ProcessEntry32 entry);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationProcess(
            IntPtr process,
            int processInformationClass,
            IntPtr processInformation,
            int processInformationLength,
            out int returnLength);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageNameW(
            IntPtr process,
            uint flags,
            StringBuilder executableName,
            ref int size);

        [DllImport("psapi.dll", SetLastError = true)]
        private static extern bool EnumProcessModulesEx(
            IntPtr process,
            [Out] IntPtr[] modules,
            int size,
            out int needed,
            uint filterFlag);

        [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetModuleBaseNameW(
            IntPtr process,
            IntPtr module,
            StringBuilder baseName,
            int size);

        public static IList<ProcessEntry> Read()
        {
            List<ProcessEntry> result = new List<ProcessEntry>();
            IntPtr snapshot = CreateToolhelp32Snapshot(SnapshotProcesses, 0);
            if (snapshot == IntPtr.Zero || snapshot == InvalidHandle)
                return result;

            try
            {
                ProcessEntry32 entry = new ProcessEntry32();
                entry.Size = (uint)Marshal.SizeOf(typeof(ProcessEntry32));
                if (!Process32FirstW(snapshot, ref entry))
                    return result;
                do
                {
                    result.Add(new ProcessEntry
                    {
                        Pid = (int)entry.ProcessId,
                        ParentPid = (int)entry.ParentProcessId,
                        Name = entry.ExecutableFile ?? string.Empty
                    });
                    entry.Size = (uint)Marshal.SizeOf(typeof(ProcessEntry32));
                }
                while (Process32NextW(snapshot, ref entry));
            }
            finally
            {
                CloseHandle(snapshot);
            }
            return result;
        }

        public static bool TryGetImagePath(int pid, out string path, out int errorCode)
        {
            path = string.Empty;
            errorCode = 0;
            IntPtr process = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
            if (process == IntPtr.Zero)
            {
                errorCode = Marshal.GetLastWin32Error();
                return false;
            }
            try
            {
                StringBuilder buffer = new StringBuilder(32768);
                int size = buffer.Capacity;
                if (!QueryFullProcessImageNameW(process, 0, buffer, ref size))
                {
                    errorCode = Marshal.GetLastWin32Error();
                    return false;
                }
                path = buffer.ToString(0, size);
                return path.Length > 0;
            }
            finally
            {
                CloseHandle(process);
            }
        }

        public static bool CanOpenForInjection(int pid, out int errorCode)
        {
            errorCode = 0;
            IntPtr process = OpenProcess(ProcessAllAccess, false, (uint)pid);
            if (process == IntPtr.Zero)
            {
                errorCode = Marshal.GetLastWin32Error();
                return false;
            }
            CloseHandle(process);
            return true;
        }

        public static bool TryGetCommandLine(int pid, out string commandLine, out int errorCode)
        {
            commandLine = string.Empty;
            errorCode = 0;
            IntPtr process = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
            if (process == IntPtr.Zero)
            {
                errorCode = Marshal.GetLastWin32Error();
                return false;
            }
            IntPtr buffer = IntPtr.Zero;
            try
            {
                const int ProcessCommandLineInformation = 60;
                int required;
                NtQueryInformationProcess(process, ProcessCommandLineInformation, IntPtr.Zero, 0, out required);
                if (required <= 0 || required > 1048576)
                {
                    errorCode = required;
                    return false;
                }
                buffer = Marshal.AllocHGlobal(required);
                int status = NtQueryInformationProcess(
                    process,
                    ProcessCommandLineInformation,
                    buffer,
                    required,
                    out required);
                if (status != 0)
                {
                    errorCode = status;
                    return false;
                }

                int length = Marshal.ReadInt16(buffer, 0);
                int pointerOffset = IntPtr.Size == 8 ? 8 : 4;
                IntPtr text = Marshal.ReadIntPtr(buffer, pointerOffset);
                if (length < 0 || length > 1048576 || text == IntPtr.Zero)
                    return false;
                commandLine = Marshal.PtrToStringUni(text, length / 2) ?? string.Empty;
                return true;
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                    Marshal.FreeHGlobal(buffer);
                CloseHandle(process);
            }
        }

        public static bool TryHasLoadedModule(int pid, string moduleName, out bool loaded, out int errorCode)
        {
            loaded = false;
            errorCode = 0;
            IntPtr process = OpenProcess(ProcessQueryInformation | ProcessVmRead, false, (uint)pid);
            if (process == IntPtr.Zero)
            {
                errorCode = Marshal.GetLastWin32Error();
                return false;
            }
            try
            {
                IntPtr[] modules = new IntPtr[1024];
                int needed;
                if (!EnumProcessModulesEx(
                    process,
                    modules,
                    modules.Length * IntPtr.Size,
                    out needed,
                    3))
                {
                    errorCode = Marshal.GetLastWin32Error();
                    return false;
                }
                int count = Math.Min(modules.Length, needed / IntPtr.Size);
                StringBuilder name = new StringBuilder(260);
                for (int i = 0; i < count; i++)
                {
                    name.Length = 0;
                    if (GetModuleBaseNameW(process, modules[i], name, name.Capacity) > 0 &&
                        string.Equals(name.ToString(), moduleName, StringComparison.OrdinalIgnoreCase))
                    {
                        loaded = true;
                        break;
                    }
                }
                return true;
            }
            finally
            {
                CloseHandle(process);
            }
        }
    }
}
