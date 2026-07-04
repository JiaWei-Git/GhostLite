using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using GhostLite.Application;
using GhostLite.Infrastructure;
using GhostLite.Models;

namespace GhostLite.Tests
{
    internal static class TestRunner
    {
        private static int passed;
        private static int failed;

        private static int Main(string[] args)
        {
            if (args.Length == 1 && string.Equals(args[0], "--inspect-installed-codex", StringComparison.OrdinalIgnoreCase))
                return InspectInstalledCodex();

            Run("Stats parser accepts core heartbeat", TestStatsParser);
            Run("Stats parser rejects malformed input", TestStatsParserRejectsMalformed);
            Run("Endpoint parser matches upstream host format", TestEndpointParser);
            Run("Process tree expansion and grace period", TestProcessTreeMonitor);
            Run("Name-only targets exclude descendants and controller PIDs", TestNameOnlyProcessScope);
            Run("Fallback coverage excludes managed role targets", TestFallbackCoverageExcludesManagedTargets);
            Run("Version 1 target JSON remains compatible", TestLegacyTargetCompatibility);
            Run("Gemini packaged target JSON remains compatible", TestPackagedTargetCompatibility);
            Run("Packaged app resolver validates identity and package boundary", TestPackagedResolver);
            Run("Codex packaged process roles limit injection", TestCodexProcessRoles);
            Run("Antigravity process roles limit injection", TestAntigravityProcessRoles);
            Run("Desktop launch removes inherited Ghost environment", TestGhostEnvironmentSanitization);
            Run("Runtime config round trips atomically", TestConfigRoundTrip);
            Run("UI settings round trip independently", TestUiSettingsRoundTrip);
            Run("Runtime layout validates complete package", TestRuntimeLayoutValidation);
            Run("Runtime grants AppContainer read access idempotently", TestAppContainerRuntimeAccess);
            Run("Runtime stages user-owned AppContainer copy", TestAppContainerRuntimeCopy);
            Run("Stats listener uses an ephemeral port", TestEphemeralStatsPort);
            Run("CLI injection output is classified", TestCliOutputClassification);
            Run("Proxy handshake targets are parsed", TestProxyHandshakeParser);
            Run("TCP monitor classifies proxy coverage and direct risk", TestTcpMonitorClassification);

            Console.WriteLine("RESULT: {0} passed, {1} failed", passed, failed);
            return failed == 0 ? 0 : 1;
        }

        private static int InspectInstalledCodex()
        {
            TargetItem target = PackagedAppResolver.CreateCodexTarget();
            string resolvedPath;
            string error;
            if (!PackagedAppResolver.TryResolveExecutablePath(target, out resolvedPath, out error))
            {
                Console.WriteLine("RESOLVE_FAILED: " + error);
                return 2;
            }

            IList<ProcessEntry> snapshot = NativeProcessSnapshot.Read();
            int matching = 0;
            int packageMatches = 0;
            int networkRoles = 0;
            int injectable = 0;
            int alreadyLoaded = 0;
            int[] targetPids = ProcessTreeMonitor.GetTargetPids(snapshot, target).ToArray();
            HashSet<int> targetPidSet = new HashSet<int>(targetPids);
            foreach (int pid in targetPids)
            {
                matching++;
                string imagePath;
                int errorCode;
                if (!NativeProcessSnapshot.TryGetImagePath(pid, out imagePath, out errorCode))
                {
                    Console.WriteLine("PID {0}: protected, path error {1}", pid, errorCode);
                    continue;
                }
                if (!PackagedAppResolver.IsExpectedPackageProcess(imagePath, resolvedPath))
                {
                    Console.WriteLine("PID {0}: outside package ({1})", pid, imagePath);
                    continue;
                }
                packageMatches++;
                string commandLine;
                if (!NativeProcessSnapshot.TryGetCommandLine(pid, out commandLine, out errorCode))
                {
                    Console.WriteLine("PID {0}: command line error {1}", pid, errorCode);
                    continue;
                }
                ProcessEntry entry = snapshot.FirstOrDefault(delegate(ProcessEntry item) { return item.Pid == pid; });
                bool hasPackagedParent = entry != null && targetPidSet.Contains(entry.ParentPid);
                string role;
                if (!PackagedAppResolver.ShouldInjectProcess(target, imagePath, commandLine, hasPackagedParent, out role))
                {
                    Console.WriteLine("PID {0}: skipped role ({1})", pid, role);
                    continue;
                }
                networkRoles++;
                if (NativeProcessSnapshot.CanOpenForInjection(pid, out errorCode))
                {
                    injectable++;
                    bool loaded;
                    int moduleError;
                    if (NativeProcessSnapshot.TryHasLoadedModule(pid, "ghost_core_x64.dll", out loaded, out moduleError) && loaded)
                    {
                        alreadyLoaded++;
                        Console.WriteLine("PID {0}: eligible {1}, core already loaded ({2})", pid, role, imagePath);
                    }
                    else
                    {
                        Console.WriteLine("PID {0}: eligible {1}, core not loaded ({2})", pid, role, imagePath);
                    }
                }
                else
                {
                    Console.WriteLine("PID {0}: protected, access error {1} ({2})", pid, errorCode, imagePath);
                }
            }
            Console.WriteLine("RESOLVED: " + resolvedPath);
            Console.WriteLine("SUMMARY: matching={0}, package={1}, networkRoles={2}, eligible={3}, loaded={4}, skipped={5}",
                matching, packageMatches, networkRoles, injectable, alreadyLoaded, matching - injectable);
            return matching > 0 && injectable > 0 ? 0 : 3;
        }

        private static void Run(string name, Action test)
        {
            try
            {
                test();
                passed++;
                Console.WriteLine("PASS: " + name);
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine("FAIL: " + name);
                Console.WriteLine(ex);
            }
        }

        private static void TestStatsParser()
        {
            LiveProcessStats stats;
            DateTime now = new DateTime(2026, 7, 3, 1, 2, 3, DateTimeKind.Utc);
            bool ok = StatsParser.TryParse(
                "[stats] guid:x|pid:321|ppid:12|up:1000|down:2000|lat:8|conns:4|node:Active Proxy|dns:dot|blocked:0",
                now,
                out stats);
            Assert(ok, "Expected heartbeat to parse.");
            AssertEqual(321, stats.Pid, "PID");
            AssertEqual(12, stats.ParentPid, "PPID");
            AssertEqual(1000UL, stats.Up, "Upload");
            AssertEqual(2000UL, stats.Down, "Download");
            AssertEqual(8, stats.Latency, "Latency");
            AssertEqual(4, stats.Connections, "Connections");
            AssertEqual("Active Proxy", stats.Node, "Node");
            AssertEqual(now, stats.LastUpdateUtc, "Timestamp");
        }

        private static void TestStatsParserRejectsMalformed()
        {
            LiveProcessStats stats;
            Assert(!StatsParser.TryParse("noise", DateTime.UtcNow, out stats), "Noise was accepted.");
            Assert(!StatsParser.TryParse("[stats] pid:0|up:1", DateTime.UtcNow, out stats), "PID zero was accepted.");
            Assert(!StatsParser.TryParse("[stats] up:1", DateTime.UtcNow, out stats), "Missing PID was accepted.");
        }

        private static void TestEndpointParser()
        {
            string host;
            int port;
            Assert(SettingsStore.TryParseEndpoint("127.0.0.1:7890", out host, out port), "IPv4 endpoint failed.");
            AssertEqual("127.0.0.1", host, "IPv4 host");
            AssertEqual(7890, port, "IPv4 port");
            Assert(SettingsStore.TryParseEndpoint("proxy.local:8080", out host, out port), "Host endpoint failed.");
            Assert(!SettingsStore.TryParseEndpoint("[::1]:7890", out host, out port), "Unsupported IPv6 endpoint accepted.");
            Assert(!SettingsStore.TryParseEndpoint("127.0.0.1", out host, out port), "Missing port accepted.");
            Assert(!SettingsStore.TryParseEndpoint("127.0.0.1:70000", out host, out port), "Invalid port accepted.");
        }

        private static void TestProcessTreeMonitor()
        {
            List<ProcessEntry> snapshot = new List<ProcessEntry>
            {
                new ProcessEntry { Pid = 10, ParentPid = 1, Name = "App.exe" },
                new ProcessEntry { Pid = 11, ParentPid = 10, Name = "child.exe" },
                new ProcessEntry { Pid = 12, ParentPid = 11, Name = "grandchild.exe" },
                new ProcessEntry { Pid = 20, ParentPid = 1, Name = "other.exe" }
            };
            int[] tree = ProcessTreeMonitor.ExpandTree(snapshot, new[] { 10 }).OrderBy(delegate(int value) { return value; }).ToArray();
            AssertSequence(new[] { 10, 11, 12 }, tree, "Expanded tree");

            ProcessTreeMonitor monitor = new ProcessTreeMonitor(TimeSpan.FromSeconds(1));
            TargetItem target = new TargetItem { Path = "C:\\Apps\\App.exe", Name = "App.exe" };
            DateTime start = DateTime.UtcNow;
            AssertEqual(0, monitor.FindDue(snapshot, new[] { target }, start).Count, "Initial due count");
            IList<InjectionCandidate> due = monitor.FindDue(snapshot, new[] { target }, start.AddSeconds(2));
            AssertEqual(3, due.Count, "Delayed due count");
            AssertEqual(0, monitor.FindDue(snapshot, new[] { target }, start.AddSeconds(3)).Count, "Duplicate due count");
        }

        private static void TestLegacyTargetCompatibility()
        {
            string root = CreateWorkRoot("legacy-target");
            RuntimeLayout layout = PrepareLayout(root);
            string legacy = "{\"Id\":\"legacy-id\",\"Name\":\"Legacy.exe\",\"Path\":\"C:\\\\Apps\\\\Legacy.exe\",\"Args\":\"--test\",\"AddedAt\":\"2026-01-01T00:00:00\"}";
            File.WriteAllText(layout.TargetsPath, legacy, new UTF8Encoding(false));
            SettingsStore store = new SettingsStore(layout);
            IList<TargetItem> targets = store.LoadTargets();
            AssertEqual(1, targets.Count, "Legacy target count");
            AssertEqual("legacy-id", targets[0].Id, "Legacy ID");
            AssertEqual("--test", targets[0].Args, "Legacy args");
            AssertEqual("tree", targets[0].ProcessScope, "Legacy process scope");
            store.SaveTargets(targets);
            string saved = File.ReadAllText(layout.TargetsPath, Encoding.UTF8).Trim();
            Assert(saved.StartsWith("[", StringComparison.Ordinal), "Saved targets are not an array.");
            AssertEqual(0, Directory.GetFiles(layout.DataDirectory, "*.tmp.*").Length, "Temporary files remain");
        }

        private static void TestNameOnlyProcessScope()
        {
            List<ProcessEntry> snapshot = new List<ProcessEntry>
            {
                new ProcessEntry { Pid = 10, ParentPid = 1, Name = "Codex.exe" },
                new ProcessEntry { Pid = 11, ParentPid = 10, Name = "powershell.exe" },
                new ProcessEntry { Pid = 20, ParentPid = 1, Name = "Codex.exe" }
            };
            TargetItem target = new TargetItem
            {
                Id = "codex",
                Name = "Codex.exe",
                Path = "%InstallLocation%\\app\\Codex.exe",
                Aumid = "OpenAI.Codex_2p2nqsd0c76g0!App",
                ProcessScope = "name"
            };
            int[] pids = ProcessTreeMonitor.GetTargetPids(snapshot, target).OrderBy(delegate(int value) { return value; }).ToArray();
            AssertSequence(new[] { 10, 20 }, pids, "Name-only target PIDs");

            ProcessTreeMonitor monitor = new ProcessTreeMonitor(TimeSpan.FromSeconds(1));
            IList<InjectionCandidate> due = monitor.FindImmediateNameMatches(
                snapshot,
                new[] { target },
                new[] { 20 },
                DateTime.UtcNow);
            AssertEqual(1, due.Count, "Immediate candidate count");
            AssertEqual(10, due[0].Pid, "Immediate candidate PID");
            AssertEqual(0, monitor.FindImmediateNameMatches(
                snapshot, new[] { target }, new[] { 20 }, DateTime.UtcNow).Count, "Duplicate immediate candidates");
            AssertEqual(1, monitor.FindImmediateNameMatches(
                snapshot, new[] { target }, new int[0], DateTime.UtcNow).Count, "Released exclusion was not discovered");
        }

        private static void TestPackagedTargetCompatibility()
        {
            string root = CreateWorkRoot("packaged-target");
            RuntimeLayout layout = PrepareLayout(root);
            string json = "[{\"Id\":\"codex-id\",\"Name\":\"Codex.exe\",\"Path\":\"%InstallLocation%\\\\app\\\\Codex.exe\",\"Args\":\"\",\"AddedAt\":\"2026-07-03T10:57:58\",\"Aumid\":\"OpenAI.Codex_2p2nqsd0c76g0!App\"}]";
            File.WriteAllText(layout.TargetsPath, json, new UTF8Encoding(false));
            IList<TargetItem> targets = new SettingsStore(layout).LoadTargets();
            AssertEqual(1, targets.Count, "Packaged target count");
            Assert(targets[0].IsPackagedApp, "Packaged target was not recognized.");
            AssertEqual("name", targets[0].ProcessScope, "Packaged process scope");
            Assert(!targets[0].IncludeDescendants, "Packaged target includes descendants.");
        }

        private static void TestFallbackCoverageExcludesManagedTargets()
        {
            TargetItem antigravity = new TargetItem
            {
                Id = "antigravity",
                Name = "Antigravity.exe",
                Path = "C:\\Apps\\Antigravity.exe",
                ProcessScope = "tree"
            };
            TargetItem desktop = new TargetItem
            {
                Id = "desktop",
                Name = "DesktopApp.exe",
                Path = "C:\\Apps\\DesktopApp.exe",
                ProcessScope = "tree"
            };
            TargetItem codex = PackagedAppResolver.CreateCodexTarget();
            TargetItem[] fallback = SessionCoordinator.FallbackCoverageTargets(new[] { antigravity, desktop, codex });
            AssertEqual(1, fallback.Length, "Fallback target count");
            AssertEqual("desktop", fallback[0].Id, "Fallback target id");
        }

        private static void TestPackagedResolver()
        {
            Assert(PackagedAppResolver.IsValidAumid("OpenAI.Codex_2p2nqsd0c76g0!App"), "Valid AUMID rejected.");
            Assert(!PackagedAppResolver.IsValidAumid("OpenAI.Codex!App extra"), "Unsafe AUMID accepted.");
            string target = "C:\\Program Files\\WindowsApps\\OpenAI.Codex_1.0_x64_pub\\app\\Codex.exe";
            string process = "C:\\Program Files\\WindowsApps\\OpenAI.Codex_1.0_x64_pub\\app\\resources\\codex.exe";
            Assert(PackagedAppResolver.IsExpectedPackageProcess(process, target), "Package child path rejected.");
            Assert(!PackagedAppResolver.IsExpectedPackageProcess("C:\\Tools\\Codex.exe", target), "Outside process accepted.");
        }

        private static void TestCodexProcessRoles()
        {
            TargetItem target = PackagedAppResolver.CreateCodexTarget();
            string reason;
            Assert(PackagedAppResolver.ShouldInjectProcess(
                target, "C:\\WindowsApps\\pkg\\app\\Codex.exe", "\"Codex.exe\"", false, out reason),
                "Main Codex process rejected.");
            Assert(PackagedAppResolver.ShouldInjectProcess(
                target,
                "C:\\WindowsApps\\pkg\\app\\Codex.exe",
                "Codex.exe --type=utility --utility-sub-type=network.mojom.NetworkService",
                true,
                out reason),
                "Network service rejected.");
            Assert(PackagedAppResolver.ShouldInjectProcess(
                target,
                "C:\\WindowsApps\\pkg\\app\\resources\\codex.exe",
                "codex.exe app-server",
                true,
                out reason),
                "App server rejected.");
            Assert(PackagedAppResolver.ShouldInjectProcess(
                target,
                "C:\\WindowsApps\\pkg\\app\\resources\\codex.exe",
                "\"D:\\WindowsApps\\OpenAI.Codex_26.623.9142.0_x64__2p2nqsd0c76g0\\app\\resources\\codex.exe\" app-server --analytics-default-enabled",
                true,
                out reason),
                "Quoted app server command line rejected.");
            Assert(!PackagedAppResolver.ShouldInjectProcess(
                target,
                "C:\\WindowsApps\\pkg\\app\\resources\\codex.exe",
                "\"D:\\WindowsApps\\OpenAI.Codex_26.623.9142.0_x64__2p2nqsd0c76g0\\app\\resources\\codex.exe\" exec --json",
                true,
                out reason),
                "Codex exec resource process accepted.");
            Assert(!PackagedAppResolver.ShouldInjectProcess(
                target,
                "C:\\WindowsApps\\pkg\\app\\resources\\codex.exe",
                "codex.exe --version",
                true,
                out reason),
                "Codex version resource process accepted.");
            Assert(!PackagedAppResolver.ShouldInjectProcess(
                target,
                "C:\\WindowsApps\\pkg\\app\\resources\\codex.exe",
                string.Empty,
                true,
                out reason),
                "Codex resource process without command line accepted.");
            Assert(!PackagedAppResolver.ShouldInjectProcess(
                target,
                "C:\\WindowsApps\\pkg\\app\\resources\\codex.exe",
                "cmd.exe /c \"C:\\WindowsApps\\pkg\\app\\resources\\codex.exe\" app-server",
                true,
                out reason),
                "Wrapped Codex resource command accepted.");
            Assert(!PackagedAppResolver.ShouldInjectProcess(
                target, "C:\\WindowsApps\\pkg\\app\\Codex.exe", "Codex.exe --type=renderer", true, out reason),
                "Renderer accepted.");
            Assert(!PackagedAppResolver.ShouldInjectProcess(
                target, "C:\\WindowsApps\\pkg\\app\\Codex.exe", "Codex.exe --type=crashpad-handler", true, out reason),
                "Crashpad accepted.");
        }

        private static void TestAntigravityProcessRoles()
        {
            string reason;
            Assert(SessionCoordinator.ShouldInjectAntigravityProcess(
                "Antigravity.exe",
                "Antigravity.exe --type=utility --utility-sub-type=network.mojom.NetworkService",
                out reason),
                "Antigravity network service rejected.");
            Assert(SessionCoordinator.ShouldInjectAntigravityProcess(
                "language_server.exe",
                "language_server.exe --standalone",
                out reason),
                "Antigravity language server rejected.");
            Assert(!SessionCoordinator.ShouldInjectAntigravityProcess(
                "Antigravity.exe",
                "Antigravity.exe",
                out reason),
                "Antigravity main process accepted.");
            Assert(!SessionCoordinator.ShouldInjectAntigravityProcess(
                "Antigravity.exe",
                "Antigravity.exe --type=gpu-process",
                out reason),
                "Antigravity GPU process accepted.");
            Assert(!SessionCoordinator.ShouldInjectAntigravityProcess(
                "Antigravity.exe",
                "Antigravity.exe --type=renderer",
                out reason),
                "Antigravity renderer accepted.");
        }

        private static void TestGhostEnvironmentSanitization()
        {
            Hashtable source = new Hashtable();
            source["Path"] = "first";
            source["PATH"] = "second";
            source["GHOST_PROXY"] = "127.0.0.1";
            source["ghost_log_port"] = "12345";
            source["KEEP_ME"] = "yes";
            int removed;
            string block = DesktopProcessLauncher.CreateSanitizedEnvironment(source, out removed);
            AssertEqual(2, removed, "Removed Ghost environment count");
            Assert(block.IndexOf("GHOST_", StringComparison.OrdinalIgnoreCase) < 0, "Ghost environment remained.");
            Assert(block.IndexOf("KEEP_ME=yes", StringComparison.Ordinal) >= 0, "Unrelated environment changed.");
            AssertEqual(1, block.ToUpperInvariant().Split(new[] { "PATH=" }, StringSplitOptions.None).Length - 1,
                "Case-insensitive environment key was not deduplicated.");
        }

        private static void TestConfigRoundTrip()
        {
            string root = CreateWorkRoot("config");
            RuntimeLayout layout = PrepareLayout(root);
            SettingsStore store = new SettingsStore(layout);
            GhostConfig config = new GhostConfig();
            config.ActiveUpstream().Address = "127.0.0.1:9999";
            config.Dns.Server = "1.1.1.1";
            store.SaveConfig(config);
            GhostConfig loaded = store.LoadConfig();
            AssertEqual("127.0.0.1:9999", loaded.ActiveUpstream().Address, "Proxy address");
            AssertEqual("1.1.1.1", loaded.Dns.Server, "DNS server");
            AssertEqual(0, Directory.GetFiles(layout.RuntimeDirectory, "*.tmp.*").Length, "Temporary config files remain");
        }

        private static void TestRuntimeLayoutValidation()
        {
            string root = CreateWorkRoot("runtime-layout");
            RuntimeLayout layout = PrepareLayout(root);
            string[] required =
            {
                layout.CliPath,
                Path.Combine(layout.RuntimeDirectory, "ghost_core_x64.dll"),
                Path.Combine(layout.RuntimeDirectory, "ghost_core_x86.dll"),
                Path.Combine(layout.RuntimeDirectory, "ghost_launcher_x64.exe"),
                Path.Combine(layout.RuntimeDirectory, "ghost_launcher_x86.exe")
            };
            for (int i = 0; i < required.Length; i++)
                File.WriteAllText(required[i], string.Empty);
            layout.Validate();
            File.Delete(required[2]);
            bool failed = false;
            try { layout.Validate(); }
            catch (FileNotFoundException) { failed = true; }
            Assert(failed, "Incomplete runtime was accepted.");
        }

        private static void TestUiSettingsRoundTrip()
        {
            string root = CreateWorkRoot("ui-settings");
            RuntimeLayout layout = PrepareLayout(root);
            SettingsStore store = new SettingsStore(layout);
            UiSettings defaults = store.LoadUiSettings();
            Assert(defaults.CloseToTray, "Default close-to-tray setting is not enabled.");
            defaults.CloseToTray = false;
            store.SaveUiSettings(defaults);
            UiSettings loaded = store.LoadUiSettings();
            Assert(!loaded.CloseToTray, "Close-to-tray setting did not round trip.");
            Assert(File.Exists(layout.UiSettingsPath), "UI settings were not saved separately.");
        }

        private static void TestAppContainerRuntimeAccess()
        {
            string root = CreateWorkRoot("appcontainer-acl");
            RuntimeLayout layout = PrepareLayout(root);
            File.WriteAllText(Path.Combine(layout.RuntimeDirectory, "ghost_core_x64.dll"), string.Empty);
            File.WriteAllText(Path.Combine(layout.RuntimeDirectory, "ghost_core_x86.dll"), string.Empty);
            layout.EnsureAppContainerReadAccess();
            Assert(HasAppContainerReadRule(Path.Combine(layout.RuntimeDirectory, "ghost_core_x64.dll")),
                "x64 DLL is not readable by AppContainer applications.");
            Assert(!layout.EnsureAppContainerReadAccess(), "ACL update is not idempotent.");
        }

        private static void TestAppContainerRuntimeCopy()
        {
            string root = CreateWorkRoot("appcontainer-copy");
            RuntimeLayout layout = PrepareLayout(root);
            File.WriteAllText(layout.CliPath, "cli");
            File.WriteAllText(layout.ConfigPath, "config");
            File.WriteAllText(Path.Combine(layout.RuntimeDirectory, "ghost_core_x64.dll"), "x64");
            File.WriteAllText(Path.Combine(layout.RuntimeDirectory, "ghost_core_x86.dll"), "x86");
            File.WriteAllText(Path.Combine(layout.RuntimeDirectory, "ghost_launcher_x64.exe"), "launcher64");
            File.WriteAllText(Path.Combine(layout.RuntimeDirectory, "ghost_launcher_x86.exe"), "launcher86");

            string originalRuntime = layout.RuntimeDirectory;
            string detail;
            Assert(layout.UseDataRuntimeCopyForAppContainers(out detail), "Runtime copy was not staged.");
            Assert(layout.UsingDataRuntimeCopy, "Runtime copy flag was not set.");
            Assert(!string.Equals(originalRuntime, layout.RuntimeDirectory, StringComparison.OrdinalIgnoreCase),
                "Runtime directory did not switch.");
            Assert(layout.RuntimeDirectory.StartsWith(layout.DataDirectory, StringComparison.OrdinalIgnoreCase),
                "Runtime copy is not under data.");
            AssertEqual("config", File.ReadAllText(layout.ConfigPath), "Copied config");
            Assert(File.Exists(layout.CliPath), "Copied CLI is missing.");

            layout.EnsureAppContainerReadAccess();
            Assert(HasAppContainerReadRule(Path.Combine(layout.RuntimeDirectory, "ghost_core_x64.dll")),
                "Runtime copy x64 DLL is not readable by AppContainer applications.");
        }

        private static bool HasAppContainerReadRule(string path)
        {
            SecurityIdentifier identity = new SecurityIdentifier("S-1-15-2-1");
            AuthorizationRuleCollection rules = File.GetAccessControl(path)
                .GetAccessRules(true, true, typeof(SecurityIdentifier));
            for (int i = 0; i < rules.Count; i++)
            {
                FileSystemAccessRule rule = rules[i] as FileSystemAccessRule;
                if (rule != null && identity.Equals(rule.IdentityReference) &&
                    rule.AccessControlType == AccessControlType.Allow &&
                    (rule.FileSystemRights & FileSystemRights.ReadAndExecute) == FileSystemRights.ReadAndExecute)
                    return true;
            }
            return false;
        }

        private static void TestEphemeralStatsPort()
        {
            string root = CreateWorkRoot("stats-listener");
            LogSink log = new LogSink(Path.Combine(root, "stats.log"));
            using (StatsListener listener = new StatsListener(log))
            {
                listener.Start(0);
                Assert(listener.Port > 0 && listener.Port <= 65535, "Invalid listener port.");
            }
        }

        private static void TestCliOutputClassification()
        {
            int pid;
            bool success;
            string code;
            Assert(GhostCliClient.TryParseInjectionResult(
                "  Injected PID 321 (x64)", out pid, out success, out code), "Success line was not parsed.");
            AssertEqual(321, pid, "Success PID");
            Assert(success, "Success line classified as failure.");
            Assert(GhostCliClient.TryParseInjectionResult(
                "Error: Injection failed for PID 654: DLL load failed (code 8)",
                out pid, out success, out code), "Failure line was not parsed.");
            AssertEqual(654, pid, "Failure PID");
            Assert(!success, "Failure line classified as success.");
            AssertEqual("8", code, "Failure code");
            Assert(!GhostCliClient.TryParseInjectionResult("unrelated", out pid, out success, out code),
                "Unrelated line was classified.");
        }

        private static void TestProxyHandshakeParser()
        {
            int pid;
            string destination;
            Assert(SessionCoordinator.TryParseProxyHandshakeLine(
                "[2026-07-03 15:15:38.580] watch:Antigravity.exe | [000.281] [19856:12740] [Proxy] Handshake Request: chatgpt.com:443 (via 127.0.0.1:7890)",
                out pid,
                out destination),
                "Proxy handshake line was not parsed.");
            AssertEqual(19856, pid, "Proxy handshake PID");
            AssertEqual("chatgpt.com:443", destination, "Proxy handshake destination");
            Assert(!SessionCoordinator.TryParseProxyHandshakeLine(
                "[2026-07-03 15:15:39.305] Proxy TCP observed PID 19856 -> 127.0.0.1:7890 (Established).",
                out pid,
                out destination),
                "TCP observation line was classified as a proxy handshake.");
        }

        private static void TestTcpMonitorClassification()
        {
            List<TcpConnectionEntry> connections = new List<TcpConnectionEntry>
            {
                new TcpConnectionEntry
                {
                    Pid = 10,
                    LocalAddress = "127.0.0.1",
                    LocalPort = 51001,
                    RemoteAddress = "127.0.0.1",
                    RemotePort = 7890,
                    State = "Established"
                },
                new TcpConnectionEntry
                {
                    Pid = 10,
                    LocalAddress = "10.0.0.5",
                    LocalPort = 51002,
                    RemoteAddress = "8.8.8.8",
                    RemotePort = 443,
                    State = "Established"
                },
                new TcpConnectionEntry
                {
                    Pid = 10,
                    LocalAddress = "10.0.0.5",
                    LocalPort = 51003,
                    RemoteAddress = "192.168.1.1",
                    RemotePort = 443,
                    State = "Established"
                },
                new TcpConnectionEntry
                {
                    Pid = 20,
                    LocalAddress = "10.0.0.5",
                    LocalPort = 51004,
                    RemoteAddress = "1.1.1.1",
                    RemotePort = 443,
                    State = "Established"
                },
                new TcpConnectionEntry
                {
                    Pid = 10,
                    LocalAddress = "10.0.0.5",
                    LocalPort = 51005,
                    RemoteAddress = "9.9.9.9",
                    RemotePort = 443,
                    State = "TimeWait"
                },
                new TcpConnectionEntry
                {
                    Pid = 10,
                    LocalAddress = "10.0.0.5",
                    LocalPort = 51006,
                    RemoteAddress = "34.54.84.110",
                    RemotePort = 443,
                    State = "FinWait1"
                },
                new TcpConnectionEntry
                {
                    Pid = 11,
                    LocalAddress = "127.0.0.1",
                    LocalPort = 51007,
                    RemoteAddress = "127.0.0.1",
                    RemotePort = 7890,
                    State = "CloseWait"
                }
            };

            NetworkObservation observation = TcpConnectionMonitor.Evaluate(
                connections,
                new[] { 10, 11 },
                "127.0.0.1",
                7890);
            AssertEqual(2, observation.ActiveProcessCount, "Active PID count");
            AssertEqual(2, observation.ProxyConnectionCount, "Proxy count");
            AssertEqual(1, observation.DirectExternalConnectionCount, "Direct count");
            AssertEqual("8.8.8.8", observation.DirectExternalConnections[0].RemoteAddress, "Direct remote");

            NetworkObservation localhostObservation = TcpConnectionMonitor.Evaluate(
                connections,
                new[] { 10 },
                "localhost",
                7890);
            AssertEqual(1, localhostObservation.ProxyConnectionCount, "Localhost proxy count");
        }

        private static RuntimeLayout PrepareLayout(string root)
        {
            RuntimeLayout layout = new RuntimeLayout(root);
            Directory.CreateDirectory(layout.RuntimeDirectory);
            layout.EnsureWritableDirectories();
            return layout;
        }

        private static string CreateWorkRoot(string name)
        {
            string root = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "work", name);
            if (Directory.Exists(root))
                Directory.Delete(root, true);
            Directory.CreateDirectory(root);
            return root;
        }

        private static void Assert(bool condition, string message)
        {
            if (!condition)
                throw new InvalidOperationException(message);
        }

        private static void AssertEqual<T>(T expected, T actual, string label)
        {
            if (!object.Equals(expected, actual))
                throw new InvalidOperationException(label + ": expected " + expected + ", got " + actual + ".");
        }

        private static void AssertSequence(int[] expected, int[] actual, string label)
        {
            if (!expected.SequenceEqual(actual))
                throw new InvalidOperationException(label + ": expected [" + string.Join(",", expected) +
                    "], got [" + string.Join(",", actual) + "].");
        }
    }
}
