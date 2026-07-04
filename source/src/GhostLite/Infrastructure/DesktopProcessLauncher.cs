using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace GhostLite.Infrastructure
{
    internal static class DesktopProcessLauncher
    {
        private const uint CreateUnicodeEnvironment = 0x00000400;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct StartupInfo
        {
            public int Size;
            public string Reserved;
            public string Desktop;
            public string Title;
            public uint X;
            public uint Y;
            public uint XSize;
            public uint YSize;
            public uint XCountChars;
            public uint YCountChars;
            public uint FillAttribute;
            public uint Flags;
            public short ShowWindow;
            public short Reserved2;
            public IntPtr Reserved2Pointer;
            public IntPtr StandardInput;
            public IntPtr StandardOutput;
            public IntPtr StandardError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInformation
        {
            public IntPtr Process;
            public IntPtr Thread;
            public int ProcessId;
            public int ThreadId;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcess(
            string applicationName,
            StringBuilder commandLine,
            IntPtr processAttributes,
            IntPtr threadAttributes,
            bool inheritHandles,
            uint creationFlags,
            IntPtr environment,
            string currentDirectory,
            ref StartupInfo startupInfo,
            out ProcessInformation processInformation);

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        public static Process Start(
            string executablePath,
            string arguments,
            string workingDirectory,
            out int removedGhostVariables)
        {
            string environmentBlock = CreateSanitizedEnvironment(
                Environment.GetEnvironmentVariables(),
                out removedGhostVariables);
            IntPtr environmentPointer = Marshal.StringToHGlobalUni(environmentBlock);
            ProcessInformation processInformation = new ProcessInformation();
            StartupInfo startupInfo = new StartupInfo();
            startupInfo.Size = Marshal.SizeOf(typeof(StartupInfo));
            try
            {
                StringBuilder commandLine = new StringBuilder(
                    QuoteCommandLineArgument(executablePath) +
                    (string.IsNullOrWhiteSpace(arguments) ? string.Empty : " " + arguments));
                if (!CreateProcess(
                    executablePath,
                    commandLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    CreateUnicodeEnvironment,
                    environmentPointer,
                    workingDirectory,
                    ref startupInfo,
                    out processInformation))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(),
                        "Desktop target could not be started.");
                }
                return Process.GetProcessById(processInformation.ProcessId);
            }
            finally
            {
                if (processInformation.Thread != IntPtr.Zero)
                    CloseHandle(processInformation.Thread);
                if (processInformation.Process != IntPtr.Zero)
                    CloseHandle(processInformation.Process);
                Marshal.FreeHGlobal(environmentPointer);
            }
        }

        internal static string CreateSanitizedEnvironment(IDictionary source, out int removedGhostVariables)
        {
            if (source == null)
                throw new ArgumentNullException("source");
            SortedDictionary<string, string> values =
                new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            removedGhostVariables = 0;
            foreach (DictionaryEntry entry in source)
            {
                string key = entry.Key == null ? string.Empty : entry.Key.ToString();
                if (key.StartsWith("GHOST_", StringComparison.OrdinalIgnoreCase))
                {
                    removedGhostVariables++;
                    continue;
                }
                if (key.Length == 0 || key.IndexOf('\0') >= 0)
                    continue;
                string value = entry.Value == null ? string.Empty : entry.Value.ToString();
                if (value.IndexOf('\0') >= 0)
                    continue;
                values[key] = value;
            }

            StringBuilder block = new StringBuilder();
            foreach (KeyValuePair<string, string> item in values)
                block.Append(item.Key).Append('=').Append(item.Value).Append('\0');
            block.Append('\0');
            return block.ToString();
        }

        private static string QuoteCommandLineArgument(string value)
        {
            return "\"" + (value ?? string.Empty).Replace("\"", "\\\"") + "\"";
        }
    }
}
