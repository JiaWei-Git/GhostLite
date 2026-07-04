using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace GhostLite.Infrastructure
{
    internal sealed class RuntimeLayout
    {
        public string RootDirectory { get; private set; }
        public string RuntimeDirectory { get; private set; }
        public string CliPath { get; private set; }
        public string ConfigPath { get; private set; }
        public string DataDirectory { get; private set; }
        public string TargetsPath { get; private set; }
        public string UiSettingsPath { get; private set; }
        public string LogPath { get; private set; }
        public bool UsingDataRuntimeCopy { get; private set; }

        private readonly string bundledRuntimeDirectory;

        public RuntimeLayout(string rootDirectory)
        {
            RootDirectory = rootDirectory;
            bundledRuntimeDirectory = Path.Combine(rootDirectory, "runtime", "ghost-proxifier", "ghost-proxifier-amd64");
            SetRuntimeDirectory(bundledRuntimeDirectory);
            DataDirectory = Path.Combine(rootDirectory, "data");
            TargetsPath = Path.Combine(DataDirectory, "targets.json");
            UiSettingsPath = Path.Combine(DataDirectory, "ui-settings.json");
            LogPath = Path.Combine(DataDirectory, "GhostLite.log");
        }

        public void EnsureWritableDirectories()
        {
            Directory.CreateDirectory(DataDirectory);
        }

        public void Validate()
        {
            if (!File.Exists(CliPath))
            {
                throw new FileNotFoundException(
                    "Ghost Proxifier runtime is missing. Do not run source\\artifacts\\build\\GhostLite.exe directly; use source\\scripts\\Run.ps1 or the staged source\\artifacts\\run\\GhostLite\\GhostLite.exe.",
                    CliPath);
            }
            string[] required =
            {
                CliPath,
                Path.Combine(RuntimeDirectory, "ghost_core_x64.dll"),
                Path.Combine(RuntimeDirectory, "ghost_core_x86.dll"),
                Path.Combine(RuntimeDirectory, "ghost_launcher_x64.exe"),
                Path.Combine(RuntimeDirectory, "ghost_launcher_x86.exe")
            };
            for (int i = 0; i < required.Length; i++)
            {
                if (!File.Exists(required[i]))
                    throw new FileNotFoundException("Required Ghost Proxifier runtime file is missing.", required[i]);
            }
        }

        public bool EnsureAppContainerReadAccess()
        {
            string ignored;
            return EnsureAppContainerReadAccess(out ignored);
        }

        public bool EnsureAppContainerReadAccess(out string detail)
        {
            detail = string.Empty;
            try
            {
                return EnsureAppContainerReadAccessCore(RuntimeDirectory);
            }
            catch (UnauthorizedAccessException ex)
            {
                if (UsingDataRuntimeCopy)
                    throw new InvalidOperationException(
                        "Cannot grant AppContainer read access to the user runtime copy: " + RuntimeDirectory,
                        ex);

                string originalRuntime = RuntimeDirectory;
                try
                {
                    UseDataRuntimeCopyForAppContainers(out detail);
                    EnsureAppContainerReadAccessCore(RuntimeDirectory);
                    detail = detail + " Bundled runtime ACL update failed at " +
                        originalRuntime + ": " + ex.Message;
                    return true;
                }
                catch (UnauthorizedAccessException copyEx)
                {
                    throw new InvalidOperationException(
                        "Cannot prepare the Ghost runtime for Microsoft Store injection. " +
                        "Move or extract the portable folder under the current user account, " +
                        "or run Ghost Lite once with permission to update file ACLs. Original ACL error: " +
                        ex.Message + " Runtime copy or ACL error: " + copyEx.Message,
                        copyEx);
                }
            }
        }

        internal bool UseDataRuntimeCopyForAppContainers(out string detail)
        {
            detail = string.Empty;
            string destination = Path.Combine(
                DataDirectory,
                "runtime",
                "ghost-proxifier",
                "ghost-proxifier-amd64");
            if (IsSamePath(RuntimeDirectory, destination))
                return false;

            CopyDirectory(bundledRuntimeDirectory, destination);
            SetRuntimeDirectory(destination);
            UsingDataRuntimeCopy = true;
            Validate();
            detail = "Using user-owned runtime copy for Microsoft Store targets: " + RuntimeDirectory + ".";
            return true;
        }

        private bool EnsureAppContainerReadAccessCore(string runtimeDirectory)
        {
            SecurityIdentifier allApplicationPackages = new SecurityIdentifier("S-1-15-2-1");
            bool changed = EnsureDirectoryAccess(runtimeDirectory, allApplicationPackages);
            string[] files =
            {
                Path.Combine(runtimeDirectory, "ghost_core_x64.dll"),
                Path.Combine(runtimeDirectory, "ghost_core_x86.dll")
            };
            for (int i = 0; i < files.Length; i++)
                changed |= EnsureFileAccess(files[i], allApplicationPackages);
            return changed;
        }

        private void SetRuntimeDirectory(string runtimeDirectory)
        {
            RuntimeDirectory = runtimeDirectory;
            CliPath = Path.Combine(RuntimeDirectory, "ghost-proxifier.exe");
            ConfigPath = Path.Combine(RuntimeDirectory, "config.json");
        }

        private static void CopyDirectory(string source, string destination)
        {
            Directory.CreateDirectory(destination);
            string[] directories = Directory.GetDirectories(source, "*", SearchOption.AllDirectories);
            for (int i = 0; i < directories.Length; i++)
            {
                string relative = directories[i].Substring(source.Length)
                    .TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                Directory.CreateDirectory(Path.Combine(destination, relative));
            }

            string[] files = Directory.GetFiles(source, "*", SearchOption.AllDirectories);
            for (int i = 0; i < files.Length; i++)
            {
                string relative = files[i].Substring(source.Length)
                    .TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                string target = Path.Combine(destination, relative);
                string parent = Path.GetDirectoryName(target);
                if (!string.IsNullOrEmpty(parent))
                    Directory.CreateDirectory(parent);
                File.Copy(files[i], target, true);
            }
        }

        private static bool IsSamePath(string left, string right)
        {
            try
            {
                string a = Path.GetFullPath(left ?? string.Empty)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                string b = Path.GetFullPath(right ?? string.Empty)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private static bool EnsureDirectoryAccess(string path, SecurityIdentifier identity)
        {
            DirectoryInfo directory = new DirectoryInfo(path);
            DirectorySecurity security = directory.GetAccessControl(AccessControlSections.Access);
            if (HasReadExecuteRule(security, identity))
                return false;
            security.AddAccessRule(new FileSystemAccessRule(
                identity,
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            directory.SetAccessControl(security);
            return true;
        }

        private static bool EnsureFileAccess(string path, SecurityIdentifier identity)
        {
            FileInfo file = new FileInfo(path);
            FileSecurity security = file.GetAccessControl(AccessControlSections.Access);
            if (HasReadExecuteRule(security, identity))
                return false;
            security.AddAccessRule(new FileSystemAccessRule(
                identity,
                FileSystemRights.ReadAndExecute,
                AccessControlType.Allow));
            file.SetAccessControl(security);
            return true;
        }

        private static bool HasReadExecuteRule(FileSystemSecurity security, SecurityIdentifier identity)
        {
            AuthorizationRuleCollection rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
            for (int i = 0; i < rules.Count; i++)
            {
                FileSystemAccessRule rule = rules[i] as FileSystemAccessRule;
                if (rule != null && rule.AccessControlType == AccessControlType.Allow &&
                    identity.Equals(rule.IdentityReference) &&
                    (rule.FileSystemRights & FileSystemRights.ReadAndExecute) == FileSystemRights.ReadAndExecute)
                    return true;
            }
            return false;
        }

    }
}
