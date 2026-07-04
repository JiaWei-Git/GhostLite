using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using GhostLite.Models;
using Microsoft.Win32;

namespace GhostLite.Infrastructure
{
    internal static class PackagedAppResolver
    {
        private const string InstallToken = "%InstallLocation%";
        private const string CodexAumid = "OpenAI.Codex_2p2nqsd0c76g0!App";
        private const string CodexPath = "%InstallLocation%\\app\\Codex.exe";
        private static readonly Regex ValidAumid = new Regex(
            "^[A-Za-z0-9._-]+![A-Za-z0-9._-]+$",
            RegexOptions.Compiled | RegexOptions.CultureInvariant);
        private static readonly Regex CodexAppServerCommandLine = new Regex(
            @"^\s*(?:""[^""]*(?:\\|/)codex\.exe""|""codex\.exe""|[^""\s]*(?:\\|/)codex\.exe|codex\.exe)\s+app-server(?:\s|$)",
            RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);
        private static readonly IntPtr InvalidHandle = new IntPtr(-1);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string fileName,
            uint desiredAccess,
            uint shareMode,
            IntPtr securityAttributes,
            uint creationDisposition,
            uint flagsAndAttributes,
            IntPtr templateFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(
            IntPtr file,
            StringBuilder filePath,
            uint filePathSize,
            uint flags);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        public static TargetItem CreateCodexTarget()
        {
            TargetItem target = new TargetItem
            {
                Name = "Codex.exe",
                Path = CodexPath,
                Aumid = CodexAumid,
                ProcessScope = "name"
            };
            target.Normalize();
            return target;
        }

        public static bool TryResolveExecutablePath(TargetItem target, out string executablePath, out string error)
        {
            executablePath = string.Empty;
            error = string.Empty;
            if (target == null)
            {
                error = "Target is missing.";
                return false;
            }
            if (!target.IsPackagedApp)
            {
                executablePath = target.Path ?? string.Empty;
                if (File.Exists(executablePath))
                    return true;
                error = "Target executable does not exist: " + executablePath;
                return false;
            }
            if (!IsValidAumid(target.Aumid))
            {
                error = "The stored Microsoft Store application ID is invalid.";
                return false;
            }

            string relativePath;
            if (!TryGetRelativePath(target.Path, out relativePath))
            {
                error = "Packaged target path must begin with " + InstallToken + ".";
                return false;
            }

            string packageFamily = target.Aumid.Substring(0, target.Aumid.IndexOf('!'));
            string registryError;
            string installLocation = FindInstallLocation(packageFamily, relativePath, out registryError);
            if (string.IsNullOrEmpty(installLocation))
                installLocation = FindInstallLocationFromRunningProcess(target.ExecutableName, relativePath);
            if (string.IsNullOrEmpty(installLocation))
            {
                error = "Cannot locate the installed package " + packageFamily + "." +
                    (string.IsNullOrEmpty(registryError) ? string.Empty : " " + registryError);
                return false;
            }

            executablePath = Path.GetFullPath(Path.Combine(installLocation, relativePath));
            if (!File.Exists(executablePath))
            {
                error = "Packaged executable does not exist: " + executablePath;
                executablePath = string.Empty;
                return false;
            }
            return true;
        }

        public static Process Launch(TargetItem target)
        {
            if (target == null || !target.IsPackagedApp || !IsValidAumid(target.Aumid))
                throw new InvalidOperationException("A valid Microsoft Store application ID is required.");
            if (!string.IsNullOrWhiteSpace(target.Args))
                throw new InvalidOperationException("Arguments are not supported for Microsoft Store targets.");

            ProcessStartInfo startInfo = new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = "shell:AppsFolder\\" + target.Aumid,
                UseShellExecute = true
            };
            return Process.Start(startInfo);
        }

        public static bool IsExpectedPackageProcess(string processPath, string resolvedTargetPath)
        {
            if (string.IsNullOrWhiteSpace(processPath) || string.IsNullOrWhiteSpace(resolvedTargetPath))
                return false;

            string root = GetPackageRoot(resolvedTargetPath);
            if (string.IsNullOrEmpty(root))
                return false;
            string normalizedProcess = Path.GetFullPath(processPath).TrimEnd(Path.DirectorySeparatorChar);
            string normalizedRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (normalizedProcess.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase))
                return true;

            string canonicalProcess;
            string canonicalTarget;
            if (!TryGetFinalPath(processPath, out canonicalProcess) ||
                !TryGetFinalPath(resolvedTargetPath, out canonicalTarget))
                return false;
            string canonicalRoot = GetPackageRoot(canonicalTarget).TrimEnd(Path.DirectorySeparatorChar) +
                Path.DirectorySeparatorChar;
            return canonicalProcess.StartsWith(canonicalRoot, StringComparison.OrdinalIgnoreCase);
        }

        public static bool ShouldInjectProcess(
            TargetItem target,
            string processPath,
            string commandLine,
            bool hasPackagedParent,
            out string reason)
        {
            reason = string.Empty;
            if (target == null || !target.IsPackagedApp)
                return true;
            if (!target.Aumid.StartsWith("OpenAI.Codex_", StringComparison.OrdinalIgnoreCase))
                return true;

            string normalized = (processPath ?? string.Empty).Replace('/', '\\');
            if (normalized.EndsWith("\\app\\resources\\codex.exe", StringComparison.OrdinalIgnoreCase))
            {
                if (IsCodexAppServer(commandLine))
                {
                    reason = "Codex app-server";
                    return true;
                }
                reason = "non-app-server Codex resource process";
                return false;
            }
            if ((commandLine ?? string.Empty).IndexOf(
                "--utility-sub-type=network.mojom.NetworkService",
                StringComparison.OrdinalIgnoreCase) >= 0)
            {
                reason = "Codex network service";
                return true;
            }
            if (!hasPackagedParent &&
                (commandLine ?? string.Empty).IndexOf("--type=", StringComparison.OrdinalIgnoreCase) < 0)
            {
                reason = "Codex main process";
                return true;
            }

            reason = "non-network Codex helper";
            return false;
        }

        private static bool IsCodexAppServer(string commandLine)
        {
            return !string.IsNullOrWhiteSpace(commandLine) &&
                CodexAppServerCommandLine.IsMatch(commandLine);
        }

        internal static bool IsValidAumid(string aumid)
        {
            return !string.IsNullOrWhiteSpace(aumid) && ValidAumid.IsMatch(aumid);
        }

        private static string FindInstallLocation(string packageFamily, string relativePath, out string error)
        {
            error = string.Empty;
            string[] paths =
            {
                @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages",
                @"Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications"
            };
            RegistryKey[] roots = { Registry.CurrentUser, Registry.LocalMachine };
            for (int rootIndex = 0; rootIndex < roots.Length; rootIndex++)
            {
                for (int pathIndex = 0; pathIndex < paths.Length; pathIndex++)
                {
                    try
                    {
                        string found = FindInstallLocation(roots[rootIndex], paths[pathIndex], packageFamily, relativePath);
                        if (!string.IsNullOrEmpty(found))
                            return found;
                    }
                    catch (Exception ex)
                    {
                        error = "Package registry lookup failed: " + ex.Message;
                    }
                }
            }
            return string.Empty;
        }

        private static string FindInstallLocation(
            RegistryKey root,
            string registryPath,
            string packageFamily,
            string relativePath)
        {
            using (RegistryKey packages = root.OpenSubKey(registryPath))
            {
                if (packages == null)
                    return string.Empty;
                string[] names = packages.GetSubKeyNames();
                Array.Sort(names, StringComparer.OrdinalIgnoreCase);
                Array.Reverse(names);
                for (int i = 0; i < names.Length; i++)
                {
                    if (!MatchesPackageFamily(names[i], packageFamily))
                        continue;
                    using (RegistryKey package = packages.OpenSubKey(names[i]))
                    {
                        if (package == null)
                            continue;
                        string location = ReadString(package, "PackageRootFolder");
                        if (string.IsNullOrEmpty(location))
                            location = ReadString(package, "Path");
                        if (!string.IsNullOrEmpty(location) &&
                            File.Exists(Path.Combine(location, relativePath)))
                            return location;
                    }
                }
            }
            return string.Empty;
        }

        private static string FindInstallLocationFromRunningProcess(string executableName, string relativePath)
        {
            IList<ProcessEntry> snapshot = NativeProcessSnapshot.Read();
            for (int i = 0; i < snapshot.Count; i++)
            {
                if (!string.Equals(snapshot[i].Name, executableName, StringComparison.OrdinalIgnoreCase))
                    continue;
                string processPath;
                int error;
                if (!NativeProcessSnapshot.TryGetImagePath(snapshot[i].Pid, out processPath, out error))
                    continue;
                string suffix = Path.DirectorySeparatorChar + relativePath.TrimStart(Path.DirectorySeparatorChar);
                if (!processPath.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                    continue;
                string root = processPath.Substring(0, processPath.Length - suffix.Length);
                if (Directory.Exists(root))
                    return root;
            }
            return string.Empty;
        }

        private static string GetPackageRoot(string resolvedTargetPath)
        {
            string normalized = resolvedTargetPath.Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar);
            string marker = Path.DirectorySeparatorChar + "app" + Path.DirectorySeparatorChar;
            int index = normalized.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            return index > 0 ? normalized.Substring(0, index) : Path.GetDirectoryName(resolvedTargetPath);
        }

        private static bool TryGetFinalPath(string path, out string finalPath)
        {
            finalPath = string.Empty;
            const uint ShareAll = 1 | 2 | 4;
            const uint OpenExisting = 3;
            const uint FileAttributeNormal = 0x80;
            IntPtr file = CreateFileW(
                path,
                0,
                ShareAll,
                IntPtr.Zero,
                OpenExisting,
                FileAttributeNormal,
                IntPtr.Zero);
            if (file == IntPtr.Zero || file == InvalidHandle)
                return false;
            try
            {
                StringBuilder buffer = new StringBuilder(32768);
                uint length = GetFinalPathNameByHandleW(file, buffer, (uint)buffer.Capacity, 0);
                if (length == 0 || length >= buffer.Capacity)
                    return false;
                finalPath = buffer.ToString();
                if (finalPath.StartsWith(@"\\?\", StringComparison.Ordinal))
                    finalPath = finalPath.Substring(4);
                return finalPath.Length > 0;
            }
            finally
            {
                CloseHandle(file);
            }
        }

        private static bool TryGetRelativePath(string template, out string relativePath)
        {
            relativePath = string.Empty;
            if (string.IsNullOrWhiteSpace(template) ||
                !template.StartsWith(InstallToken, StringComparison.OrdinalIgnoreCase))
                return false;
            relativePath = template.Substring(InstallToken.Length)
                .TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            return relativePath.Length > 0 && !Path.IsPathRooted(relativePath) &&
                relativePath.IndexOf("..", StringComparison.Ordinal) < 0;
        }

        private static bool MatchesPackageFamily(string packageFullName, string packageFamily)
        {
            int separator = packageFamily.LastIndexOf('_');
            if (separator <= 0 || separator == packageFamily.Length - 1)
                return false;
            string name = packageFamily.Substring(0, separator);
            string publisherId = packageFamily.Substring(separator + 1);
            return packageFullName.StartsWith(name + "_", StringComparison.OrdinalIgnoreCase) &&
                packageFullName.EndsWith("_" + publisherId, StringComparison.OrdinalIgnoreCase);
        }

        private static string ReadString(RegistryKey key, string name)
        {
            object value = key.GetValue(name);
            return value == null ? string.Empty : Convert.ToString(value);
        }
    }
}
