using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using GhostLite.Infrastructure;
using GhostLite.Models;

namespace GhostLite.Application
{
    internal sealed class SessionCoordinator : IDisposable
    {
        private const int MaxProxyDestinationsPerPid = 6;
        private const int MaxDisplayedDestinations = 3;
        private static readonly Regex ProxyHandshakeRequest = new Regex(
            "\\[(\\d+):\\d+\\]\\s+\\[Proxy\\]\\s+Handshake Request:\\s+([^\\s(]+)",
            RegexOptions.Compiled);

        private sealed class ProcessNetworkSummary
        {
            public string Status = string.Empty;
            public string Detail = string.Empty;
        }

        private sealed class PackagedLaunchState
        {
            public DateTime StartedUtc;
            public int Attempts;
        }

        private readonly object sync = new object();
        private readonly object monitorSync = new object();
        private readonly RuntimeLayout layout;
        private readonly SettingsStore store;
        private readonly LogSink log;
        private readonly StatsListener stats;
        private readonly GhostCliClient cli;
        private readonly ProcessTreeMonitor treeMonitor;
        private readonly ProcessTreeMonitor roleMonitor;
        private readonly TcpConnectionMonitor tcpMonitor;
        private readonly List<TargetItem> targets;
        private readonly HashSet<string> activeTargetIds = new HashSet<string>();
        private HashSet<int> activeFamilyPids = new HashSet<int>();
        private HashSet<int> lastReportingPids = new HashSet<int>();
        private readonly HashSet<int> activityLoggedPids = new HashSet<int>();
        private readonly HashSet<string> tcpLoggedEndpoints = new HashSet<string>();
        private readonly Dictionary<string, CliProcessHandle> watchers = new Dictionary<string, CliProcessHandle>();
        private readonly Dictionary<string, string> resolvedTargetPaths = new Dictionary<string, string>();
        private readonly Dictionary<int, List<string>> proxyDestinationsByPid = new Dictionary<int, List<string>>();
        private readonly Dictionary<string, PackagedLaunchState> packagedLaunches =
            new Dictionary<string, PackagedLaunchState>();
        private readonly HashSet<int> packagedEligiblePids = new HashSet<int>();
        private NetworkObservation currentNetwork = NetworkObservation.Empty;
        private System.Threading.Timer managedScanTimer;
        private int managedScanBusy;
        private GhostConfig config;
        private SessionState state;
        private string stateMessage = string.Empty;
        private bool tcpMonitorFailureLogged;
        private bool disposed;

        public event EventHandler<CoordinatorStatus> StatusChanged;
        public event EventHandler TargetsChanged;

        public SessionCoordinator(RuntimeLayout layout, LogSink log)
        {
            this.layout = layout;
            this.log = log;
            this.log.MessageLogged += OnLogMessageLogged;
            layout.EnsureWritableDirectories();
            layout.Validate();
            store = new SettingsStore(layout);
            targets = new List<TargetItem>(store.LoadTargets());
            config = store.LoadConfig();
            SettingsStore.ValidateRuntimeSettings(
                config.ActiveUpstream().Address,
                config.Dns.Server);

            treeMonitor = new ProcessTreeMonitor(TimeSpan.FromMilliseconds(1200));
            roleMonitor = new ProcessTreeMonitor(TimeSpan.FromMilliseconds(1500));
            tcpMonitor = new TcpConnectionMonitor();
            stats = new StatsListener(log);
            try
            {
                stats.Start(45002);
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException(
                    "Cannot listen on 127.0.0.1:45002. Close Ghost Lite 1.0 or another stats listener, then retry.",
                    ex);
            }
            cli = new GhostCliClient(layout, log);
            cli.InjectionResult += OnInjectionResult;
            cli.ProcessExited += OnCliProcessExited;
            SetStatus(SessionState.Idle, "Ready");
        }

        public TargetItem[] Targets
        {
            get
            {
                lock (sync)
                    return targets.ToArray();
            }
        }

        public GhostConfig Config
        {
            get
            {
                lock (sync)
                    return config;
            }
        }

        public bool HasActiveTargets
        {
            get
            {
                lock (sync)
                    return activeTargetIds.Count > 0;
            }
        }

        public LiveProcessStats[] ActiveStats
        {
            get
            {
                LiveProcessStats[] snapshot = stats.SnapshotActive(DateTime.UtcNow, TimeSpan.FromSeconds(6));
                lock (sync)
                {
                    return snapshot.Where(delegate(LiveProcessStats item)
                    {
                        return activeFamilyPids.Contains(item.Pid);
                    }).ToArray();
                }
            }
        }

        public NetworkObservation CurrentNetwork
        {
            get
            {
                lock (sync)
                    return currentNetwork;
            }
        }

        public TargetItem AddTarget(string inputPath, string argumentOverride)
        {
            if (string.IsNullOrWhiteSpace(inputPath) || !File.Exists(inputPath))
                throw new FileNotFoundException("Target file does not exist.", inputPath);

            string targetPath = inputPath;
            string arguments = argumentOverride ?? string.Empty;
            if (string.Equals(Path.GetExtension(targetPath), ".lnk", StringComparison.OrdinalIgnoreCase))
                ShortcutResolver.Resolve(targetPath, out targetPath, out arguments);

            if (!File.Exists(targetPath))
                throw new FileNotFoundException("Shortcut target does not exist.", targetPath);
            if (!string.Equals(Path.GetExtension(targetPath), ".exe", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Only .exe and .lnk targets are supported.");

            lock (sync)
            {
                TargetItem existing = targets.FirstOrDefault(delegate(TargetItem item)
                {
                    return string.Equals(item.Path, targetPath, StringComparison.OrdinalIgnoreCase);
                });
                if (existing != null)
                    return existing;

                TargetItem target = new TargetItem();
                target.Name = Path.GetFileName(targetPath);
                target.Path = targetPath;
                target.Args = arguments ?? string.Empty;
                target.ProcessScope = "tree";
                target.Normalize();
                targets.Add(target);
                store.SaveTargets(targets);
                RaiseTargetsChanged();
                log.Append("Target added: " + target.Path);
                return target;
            }
        }

        public TargetItem AddMicrosoftStoreCodex()
        {
            TargetItem candidate = PackagedAppResolver.CreateCodexTarget();
            string resolvedPath;
            string error;
            if (!PackagedAppResolver.TryResolveExecutablePath(candidate, out resolvedPath, out error))
                throw new FileNotFoundException(error, candidate.Path);

            lock (sync)
            {
                TargetItem existing = targets.FirstOrDefault(delegate(TargetItem item)
                {
                    return string.Equals(item.Aumid, candidate.Aumid, StringComparison.OrdinalIgnoreCase);
                });
                if (existing != null)
                    return existing;
                targets.Add(candidate);
                resolvedTargetPaths[candidate.Id] = resolvedPath;
                store.SaveTargets(targets);
            }
            RaiseTargetsChanged();
            log.Append("Microsoft Store target added: Codex (" + candidate.Aumid + ").");
            return candidate;
        }

        public void RemoveTargets(IEnumerable<TargetItem> selected)
        {
            TargetItem[] items = selected.ToArray();
            lock (sync)
            {
                for (int i = 0; i < items.Length; i++)
                {
                    string targetId = items[i].Id;
                    string companionPrefix = targetId + "|";
                    string[] watcherKeys = watchers.Keys.Where(delegate(string key)
                    {
                        return string.Equals(key, targetId, StringComparison.Ordinal) ||
                            key.StartsWith(companionPrefix, StringComparison.Ordinal);
                    }).ToArray();
                    for (int keyIndex = 0; keyIndex < watcherKeys.Length; keyIndex++)
                    {
                        watchers[watcherKeys[keyIndex]].Dispose();
                        watchers.Remove(watcherKeys[keyIndex]);
                    }
                    activeTargetIds.Remove(items[i].Id);
                    resolvedTargetPaths.Remove(items[i].Id);
                    packagedLaunches.Remove(items[i].Id);
                    targets.Remove(items[i]);
                }
                store.SaveTargets(targets);
                StopManagedMonitorIfUnusedLocked();
            }
            RaiseTargetsChanged();
            log.Append(items.Length +
                " target(s) removed. Matching watchers stopped; injected cores remain loaded until target processes exit.");
        }

        public void UpdateSettings(string proxyAddress, string dnsAddress)
        {
            RuntimeSettings validated = SettingsStore.ValidateRuntimeSettings(proxyAddress, dnsAddress);
            lock (sync)
            {
                UpstreamConfig upstream = config.ActiveUpstream();
                upstream.Address = FormatEndpoint(validated.ProxyHost, validated.ProxyPort);
                config.Dns.Server = validated.DnsServer;
                config.Dns.Port = validated.DnsPort;
                store.SaveConfig(config);
            }
            log.Append("Runtime settings saved: " + proxyAddress.Trim() + ".");
            SetStatus(HasActiveTargets ? SessionState.Watching : SessionState.Idle, "Settings saved");
        }

        public void StartAndLaunch(IEnumerable<TargetItem> selected)
        {
            TargetItem[] items = selected.ToArray();
            if (items.Length == 0)
                throw new InvalidOperationException("Select at least one target.");

            List<TargetItem> alreadyRunning = new List<TargetItem>();
            for (int i = 0; i < items.Length; i++)
            {
                string resolvedPath = ResolveTargetPath(items[i]);
                EnsureTargetExists(items[i], resolvedPath);
                if (items[i].IsPackagedApp)
                {
                    bool wasUsingDataRuntimeCopy = layout.UsingDataRuntimeCopy;
                    string accessDetail;
                    bool aclChanged = layout.EnsureAppContainerReadAccess(out accessDetail);
                    if (!string.IsNullOrWhiteSpace(accessDetail))
                        log.Append(accessDetail);
                    if (!wasUsingDataRuntimeCopy && layout.UsingDataRuntimeCopy)
                    {
                        store.SaveConfig(config);
                        log.Append("Runtime settings saved to the user-owned runtime copy.");
                    }
                    if (aclChanged)
                        log.Append("Runtime read/execute access granted to ALL APPLICATION PACKAGES.");
                }
                bool watcherStarted = EnsureWatcher(items[i]);
                if (watcherStarted && !IsManagedRoleFilteredTarget(items[i]))
                    System.Threading.Thread.Sleep(1000);
                int[] runningPids = FindRunningTargetPids(items[i], resolvedPath);
                if (runningPids.Length > 0)
                {
                    alreadyRunning.Add(items[i]);
                    log.Append("Target already running; attached without launching: " + items[i].Name +
                        " (PID(s) " + string.Join(", ", runningPids) + ").");
                    continue;
                }
                if (items[i].IsPackagedApp)
                {
                    LaunchPackagedTarget(items[i], false);
                }
                else
                {
                    int removedEnvironmentVariables;
                    using (Process process = DesktopProcessLauncher.Start(
                        resolvedPath,
                        items[i].Args ?? string.Empty,
                        Path.GetDirectoryName(resolvedPath),
                        out removedEnvironmentVariables))
                    {
                        log.Append("Target launched: " + items[i].Name +
                            (process == null ? string.Empty : " (PID " + process.Id + ")."));
                    }
                    if (removedEnvironmentVariables > 0)
                    {
                        log.Append("Removed " + removedEnvironmentVariables +
                            " inherited stale GHOST_* environment variable(s) before target launch.");
                    }
                }
            }
            if (alreadyRunning.Count > 0)
                InjectRunning(alreadyRunning);
            SetStatus(SessionState.Watching, "Watching selected targets");
            RaiseTargetsChanged();
        }

        public int InjectRunning(IEnumerable<TargetItem> selected)
        {
            TargetItem[] items = selected.ToArray();
            if (items.Length == 0)
                throw new InvalidOperationException("Select at least one target.");

            IList<ProcessEntry> snapshot = NativeProcessSnapshot.Read();
            HashSet<int> requested = new HashSet<int>();
            HashSet<int> excluded = ControllerOwnedPids();
            for (int i = 0; i < items.Length; i++)
            {
                string name = items[i].ExecutableName;
                string resolvedPath = ResolveTargetPath(items[i]);
                int[] targetPids = ProcessTreeMonitor.GetTargetPids(snapshot, items[i]).ToArray();
                HashSet<int> targetPidSet = new HashSet<int>(targetPids);
                foreach (int pid in targetPids)
                {
                    if (excluded.Contains(pid))
                        continue;
                    ProcessEntry entry = snapshot.FirstOrDefault(delegate(ProcessEntry item) { return item.Pid == pid; });
                    bool hasPackagedParent = entry != null && targetPidSet.Contains(entry.ParentPid);
                    if (items[i].IsPackagedApp)
                    {
                        lock (monitorSync)
                            treeMonitor.MarkAttempted(pid);
                    }
                    if (items[i].IsPackagedApp &&
                        !TryValidatePackagedProcess(pid, resolvedPath, name, items[i], hasPackagedParent))
                        continue;
                    if (IsAntigravityTarget(items[i]) && !TryValidateAntigravityProcess(pid, entry))
                        continue;
                    if (!NeedsInjection(pid, name))
                        continue;
                    if (!requested.Add(pid))
                        continue;
                    if (!items[i].IsPackagedApp)
                    {
                        lock (monitorSync)
                            treeMonitor.MarkAttempted(pid);
                    }
                    cli.InjectOnce(pid, "manual " + name);
                }
                EnsureWatcher(items[i]);
            }

            bool packagedAlreadyCovered;
            lock (sync)
                packagedAlreadyCovered = items.Any(delegate(TargetItem item) { return item.IsPackagedApp; }) &&
                    packagedEligiblePids.Count > 0;
            SetStatus(
                requested.Count > 0 ? SessionState.Injecting :
                    (packagedAlreadyCovered ? SessionState.Active : SessionState.Degraded),
                requested.Count > 0 ? "Injection requested" :
                    (packagedAlreadyCovered ? "Packaged network processes already covered" : "No running target found"));
            RaiseTargetsChanged();
            return requested.Count;
        }

        public void Tick(bool coverProcessTree)
        {
            TargetItem[] activeTargets;
            lock (sync)
            {
                if (disposed || activeTargetIds.Count == 0)
                    return;
                activeTargets = targets.Where(delegate(TargetItem item)
                {
                    return activeTargetIds.Contains(item.Id);
                }).ToArray();
            }

            IList<ProcessEntry> snapshot = NativeProcessSnapshot.Read();
            HashSet<int> familyPids = new HashSet<int>();
            HashSet<int> excludedPids = ControllerOwnedPids();
            HashSet<int> livePids = new HashSet<int>(snapshot.Select(delegate(ProcessEntry item) { return item.Pid; }));
            cli.PruneInjectionListeners(livePids);
            lock (sync)
            {
                packagedEligiblePids.RemoveWhere(delegate(int pid) { return !livePids.Contains(pid); });
                TrimProxyDestinationCacheLocked(livePids);
            }
            for (int i = 0; i < activeTargets.Length; i++)
            {
                if (activeTargets[i].IsPackagedApp)
                {
                    lock (sync)
                        familyPids.UnionWith(packagedEligiblePids);
                }
                else
                {
                    familyPids.UnionWith(ProcessTreeMonitor.GetTargetPids(snapshot, activeTargets[i]));
                }
            }
            familyPids.ExceptWith(excludedPids);
            lock (sync)
                activeFamilyPids = familyPids;

            LiveProcessStats[] active = ActiveStats;
            lock (monitorSync)
            {
                for (int i = 0; i < active.Length; i++)
                    treeMonitor.MarkAttempted(active[i].Pid);
            }
            cli.MarkCoreReporting(active.Select(delegate(LiveProcessStats item) { return item.Pid; }));
            NetworkObservation network = CaptureNetworkObservation(familyPids);
            lock (sync)
                currentNetwork = network;
            LogNetworkObservation(network);

            if (coverProcessTree)
            {
                TargetItem[] fallbackTargets = FallbackCoverageTargets(activeTargets);
                IList<InjectionCandidate> due;
                lock (monitorSync)
                    due = treeMonitor.FindDue(snapshot, fallbackTargets, DateTime.UtcNow, excludedPids);
                for (int i = 0; i < due.Count; i++)
                {
                    log.Append("Fallback injection requested for PID " + due[i].Pid + " (" + due[i].TargetName + ").");
                    cli.InjectOnce(due[i].Pid, "family fallback " + due[i].TargetName);
                }
            }

            HashSet<int> reporting = new HashSet<int>(active.Select(delegate(LiveProcessStats item) { return item.Pid; }));
            bool reportingChanged;
            lock (sync)
            {
                reportingChanged = !lastReportingPids.SetEquals(reporting);
                lastReportingPids = reporting;
            }
            if (reportingChanged)
            {
                log.Append(reporting.Count == 0
                    ? "Core stats heartbeat is no longer active."
                    : "Core stats active for PID(s): " + string.Join(", ", reporting.OrderBy(delegate(int pid) { return pid; })) + ".");
            }
            for (int i = 0; i < active.Length; i++)
            {
                if ((active[i].Connections > 0 || active[i].Up > 0 || active[i].Down > 0 || active[i].Latency >= 0) &&
                    activityLoggedPids.Add(active[i].Pid))
                {
                    log.Append("Core proxy activity PID " + active[i].Pid +
                        ": connections=" + active[i].Connections +
                        ", up=" + active[i].Up +
                        ", down=" + active[i].Down +
                        ", latency=" + active[i].Latency + " ms.");
                }
            }
            activityLoggedPids.RemoveWhere(delegate(int pid) { return !familyPids.Contains(pid); });
            if (network.HasDirectExternalRisk)
                SetStatus(SessionState.Degraded, "Direct external TCP observed");
            else if (active.Length > 0)
                SetStatus(SessionState.Active, active.Length + " core process(es) reporting");
            else
                SetStatus(SessionState.Watching, "Waiting for target process or core traffic");
        }

        private NetworkObservation CaptureNetworkObservation(HashSet<int> familyPids)
        {
            if (familyPids == null || familyPids.Count == 0)
                return NetworkObservation.Create(0, null, null);

            string proxyAddress;
            lock (sync)
                proxyAddress = config.ActiveUpstream().Address;

            string proxyHost;
            int proxyPort;
            if (!SettingsStore.TryParseEndpoint(proxyAddress, out proxyHost, out proxyPort))
                return NetworkObservation.Unavailable(familyPids.Count, "Proxy endpoint is not parseable.");

            try
            {
                NetworkObservation observation = TcpConnectionMonitor.Evaluate(
                    tcpMonitor.Read(),
                    familyPids,
                    proxyHost,
                    proxyPort);
                tcpMonitorFailureLogged = false;
                return observation;
            }
            catch (Exception ex)
            {
                if (!tcpMonitorFailureLogged)
                {
                    tcpMonitorFailureLogged = true;
                    log.Append("TCP monitor unavailable: " + ex.Message);
                }
                return NetworkObservation.Unavailable(familyPids.Count, ex.Message);
            }
        }

        private void LogNetworkObservation(NetworkObservation observation)
        {
            if (observation == null || !observation.Available)
                return;

            for (int i = 0; i < observation.ProxyConnections.Length; i++)
            {
                TcpConnectionEntry connection = observation.ProxyConnections[i];
                if (tcpLoggedEndpoints.Add(TcpLogKey("proxy", connection)))
                {
                    log.Append("Proxy TCP observed PID " + connection.Pid +
                        " -> " + connection.FormatRemoteEndpoint() +
                        " (" + connection.State + ").");
                }
            }

            for (int i = 0; i < observation.DirectExternalConnections.Length; i++)
            {
                TcpConnectionEntry connection = observation.DirectExternalConnections[i];
                if (tcpLoggedEndpoints.Add(TcpLogKey("direct", connection)))
                {
                    log.Append("Direct external TCP observed PID " + connection.Pid +
                        " -> " + connection.FormatRemoteEndpoint() +
                        " (" + connection.State + "). Proxy coverage may be late or incomplete.");
                }
            }
        }

        private static string TcpLogKey(string kind, TcpConnectionEntry connection)
        {
            return kind + "|" + connection.Pid + "|" +
                connection.RemoteAddress + "|" + connection.RemotePort;
        }

        public bool IsTargetWatching(TargetItem target)
        {
            lock (sync)
            {
                if (IsManagedRoleFilteredTarget(target))
                    return activeTargetIds.Contains(target.Id) && managedScanTimer != null;
                CliProcessHandle watcher;
                return watchers.TryGetValue(target.Id, out watcher) && watcher.IsRunning;
            }
        }

        public TargetProcessView[] GetTargetProcessViews(TargetItem target)
        {
            if (target == null)
                return new TargetProcessView[0];

            IList<ProcessEntry> snapshot = NativeProcessSnapshot.Read();
            int[] pids = target.IsPackagedApp
                ? ProcessTreeMonitor.GetTargetPids(snapshot, target).ToArray()
                : ProcessTreeMonitor.GetTargetPids(snapshot, target).ToArray();
            Dictionary<int, List<TcpConnectionEntry>> proxyConnectionsByPid;
            Dictionary<int, List<TcpConnectionEntry>> directConnectionsByPid;
            Dictionary<int, List<string>> proxyDestinationsByPidSnapshot;
            HashSet<int> corePids;
            lock (sync)
            {
                NetworkObservation network = currentNetwork ?? NetworkObservation.Empty;
                proxyConnectionsByPid = GroupConnectionsByPid(network.ProxyConnections);
                directConnectionsByPid = GroupConnectionsByPid(network.DirectExternalConnections);
                proxyDestinationsByPidSnapshot = CloneProxyDestinationsLocked();
                corePids = new HashSet<int>(lastReportingPids);
            }

            List<TargetProcessView> views = new List<TargetProcessView>();
            for (int i = 0; i < pids.Length; i++)
            {
                ProcessEntry entry = snapshot.FirstOrDefault(delegate(ProcessEntry item) { return item.Pid == pids[i]; });
                if (entry == null)
                    continue;
                string processPath = string.Empty;
                int errorCode;
                if (!NativeProcessSnapshot.TryGetImagePath(pids[i], out processPath, out errorCode))
                    processPath = "path unavailable, error " + errorCode;

                ProcessNetworkSummary networkSummary = CreateProcessNetworkSummary(
                    entry.Pid,
                    proxyConnectionsByPid,
                    directConnectionsByPid,
                    proxyDestinationsByPidSnapshot,
                    corePids);

                views.Add(new TargetProcessView
                {
                    TargetId = target.Id,
                    Pid = entry.Pid,
                    ParentPid = entry.ParentPid,
                    Name = entry.Name,
                    Path = processPath,
                    NetworkStatus = networkSummary.Status,
                    NetworkDetail = networkSummary.Detail
                });
            }
            return views
                .OrderBy(delegate(TargetProcessView item) { return item.ParentPid; })
                .ThenBy(delegate(TargetProcessView item) { return item.Name; })
                .ThenBy(delegate(TargetProcessView item) { return item.Pid; })
                .ToArray();
        }

        private static ProcessNetworkSummary CreateProcessNetworkSummary(
            int pid,
            Dictionary<int, List<TcpConnectionEntry>> proxyConnectionsByPid,
            Dictionary<int, List<TcpConnectionEntry>> directConnectionsByPid,
            Dictionary<int, List<string>> proxyDestinationsByPid,
            HashSet<int> corePids)
        {
            List<TcpConnectionEntry> proxyConnections;
            List<TcpConnectionEntry> directConnections;
            List<string> proxyDestinations;
            bool proxy = proxyConnectionsByPid.TryGetValue(pid, out proxyConnections);
            bool direct = directConnectionsByPid.TryGetValue(pid, out directConnections);
            bool hasProxyDestinations = proxyDestinationsByPid.TryGetValue(pid, out proxyDestinations) &&
                proxyDestinations.Count > 0;
            proxy = proxy || hasProxyDestinations;

            ProcessNetworkSummary summary = new ProcessNetworkSummary();
            if (proxy && direct)
                summary.Status = "混合";
            else if (direct)
                summary.Status = "直连";
            else if (proxy)
                summary.Status = "代理";
            else
                summary.Status = "无活动";

            List<string> details = new List<string>();
            if (hasProxyDestinations)
                details.Add("代理 " + FormatLimitedList(proxyDestinations));
            else if (proxyConnections != null && proxyConnections.Count > 0)
                details.Add("代理连接 " + proxyConnections.Count);
            if (directConnections != null && directConnections.Count > 0)
                details.Add("直连 " + FormatLimitedList(directConnections.Select(delegate(TcpConnectionEntry item)
                {
                    return item.FormatRemoteEndpoint();
                })));
            if (details.Count == 0)
                details.Add(corePids.Contains(pid) ? "已接管，暂无连接" : "暂无连接");
            summary.Detail = string.Join("；", details.ToArray());
            return summary;
        }

        private static Dictionary<int, List<TcpConnectionEntry>> GroupConnectionsByPid(
            IEnumerable<TcpConnectionEntry> connections)
        {
            Dictionary<int, List<TcpConnectionEntry>> result = new Dictionary<int, List<TcpConnectionEntry>>();
            foreach (TcpConnectionEntry connection in connections ?? new TcpConnectionEntry[0])
            {
                if (connection == null)
                    continue;
                List<TcpConnectionEntry> entries;
                if (!result.TryGetValue(connection.Pid, out entries))
                {
                    entries = new List<TcpConnectionEntry>();
                    result[connection.Pid] = entries;
                }
                entries.Add(connection);
            }
            return result;
        }

        private Dictionary<int, List<string>> CloneProxyDestinationsLocked()
        {
            Dictionary<int, List<string>> snapshot = new Dictionary<int, List<string>>();
            foreach (KeyValuePair<int, List<string>> item in proxyDestinationsByPid)
                snapshot[item.Key] = new List<string>(item.Value);
            return snapshot;
        }

        private static string FormatLimitedList(IEnumerable<string> values)
        {
            string[] items = (values ?? new string[0])
                .Where(delegate(string item) { return !string.IsNullOrWhiteSpace(item); })
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Take(MaxDisplayedDestinations + 1)
                .ToArray();
            if (items.Length == 0)
                return string.Empty;
            int visibleCount = Math.Min(items.Length, MaxDisplayedDestinations);
            string text = string.Join(", ", items.Take(visibleCount).ToArray());
            if (items.Length > MaxDisplayedDestinations)
                text += " 等";
            return text;
        }

        internal static bool TryParseProxyHandshakeLine(string line, out int pid, out string destination)
        {
            pid = 0;
            destination = string.Empty;
            Match match = ProxyHandshakeRequest.Match(line ?? string.Empty);
            if (!match.Success)
                return false;
            if (!int.TryParse(match.Groups[1].Value, out pid) || pid <= 0)
                return false;
            destination = (match.Groups[2].Value ?? string.Empty).Trim();
            if (destination.Length == 0 || destination.Length > 180)
                return false;
            return true;
        }

        private void OnLogMessageLogged(object sender, LogMessageEventArgs args)
        {
            int pid;
            string destination;
            if (!TryParseProxyHandshakeLine(args == null ? null : args.Line, out pid, out destination))
                return;

            lock (sync)
            {
                List<string> destinations;
                if (!proxyDestinationsByPid.TryGetValue(pid, out destinations))
                {
                    destinations = new List<string>();
                    proxyDestinationsByPid[pid] = destinations;
                }
                if (!destinations.Any(delegate(string item)
                {
                    return string.Equals(item, destination, StringComparison.OrdinalIgnoreCase);
                }))
                {
                    destinations.Add(destination);
                    while (destinations.Count > MaxProxyDestinationsPerPid)
                        destinations.RemoveAt(0);
                }
            }
        }

        private void TrimProxyDestinationCacheLocked(HashSet<int> livePids)
        {
            int[] stale = proxyDestinationsByPid.Keys
                .Where(delegate(int pid) { return livePids == null || !livePids.Contains(pid); })
                .ToArray();
            for (int i = 0; i < stale.Length; i++)
                proxyDestinationsByPid.Remove(stale[i]);
        }

        public void StopAll()
        {
            SetStatus(SessionState.Stopping, "Stopping owned listeners");
            StopManagedMonitor();
            cli.StopAll();
            lock (sync)
            {
                watchers.Clear();
                activeTargetIds.Clear();
                activeFamilyPids.Clear();
                lastReportingPids.Clear();
                activityLoggedPids.Clear();
                tcpLoggedEndpoints.Clear();
                proxyDestinationsByPid.Clear();
                currentNetwork = NetworkObservation.Empty;
                tcpMonitorFailureLogged = false;
                resolvedTargetPaths.Clear();
                packagedEligiblePids.Clear();
                packagedLaunches.Clear();
            }
            lock (monitorSync)
            {
                treeMonitor.Reset();
                roleMonitor.Reset();
            }
            RaiseTargetsChanged();
            SetStatus(SessionState.Idle, "Stopped");
            log.Append("All owned CLI listeners stopped. Injected cores remain loaded until targets exit.");
        }

        internal static TargetItem[] FallbackCoverageTargets(IEnumerable<TargetItem> activeTargets)
        {
            if (activeTargets == null)
                return new TargetItem[0];
            return activeTargets.Where(delegate(TargetItem target)
            {
                return target != null && !IsManagedRoleFilteredTarget(target);
            }).ToArray();
        }

        private bool EnsureWatcher(TargetItem target)
        {
            bool started = false;
            lock (sync)
            {
                if (IsManagedRoleFilteredTarget(target))
                {
                    bool wasActive = activeTargetIds.Contains(target.Id);
                    activeTargetIds.Add(target.Id);
                    EnsureManagedMonitorStartedLocked();
                    if (IsAntigravityTarget(target))
                    {
                        string companionKey = target.Id + "|language_server.exe";
                        CliProcessHandle companion;
                        if (!watchers.TryGetValue(companionKey, out companion) || !companion.IsRunning)
                        {
                            watchers[companionKey] = cli.StartNameWatcher(
                                companionKey,
                                "language_server.exe",
                                "watch:language_server.exe",
                                false);
                            log.Append("Dedicated Antigravity language-server watcher started.");
                            started = true;
                        }
                    }
                    if (!wasActive)
                    {
                        log.Append(target.IsPackagedApp
                            ? "Managed name-only watcher started for packaged target: " + target.Name + "."
                            : "Managed network-role watcher started for Antigravity.");
                        started = true;
                    }
                    return started;
                }

                CliProcessHandle existing;
                if (watchers.TryGetValue(target.Id, out existing) && existing.IsRunning)
                {
                    activeTargetIds.Add(target.Id);
                }
                else
                {
                    CliProcessHandle watcher = cli.StartWatcher(target);
                    watchers[target.Id] = watcher;
                    activeTargetIds.Add(target.Id);
                    log.Append("Watcher started for process family: " + target.Name + ".");
                    started = true;
                }

                return started;
            }
        }

        private string ResolveTargetPath(TargetItem target)
        {
            string cached;
            lock (sync)
            {
                if (resolvedTargetPaths.TryGetValue(target.Id, out cached) && File.Exists(cached))
                    return cached;
            }

            string resolved;
            string error;
            if (!PackagedAppResolver.TryResolveExecutablePath(target, out resolved, out error))
                throw new FileNotFoundException(error, target.Path);
            lock (sync)
                resolvedTargetPaths[target.Id] = resolved;
            return resolved;
        }

        private void EnsureManagedMonitorStartedLocked()
        {
            if (managedScanTimer == null)
                managedScanTimer = new System.Threading.Timer(ScanManagedTargets, null, 0, 100);
        }

        private void StopManagedMonitorIfUnusedLocked()
        {
            bool hasManagedTarget = targets.Any(delegate(TargetItem item)
            {
                return IsManagedRoleFilteredTarget(item) && activeTargetIds.Contains(item.Id);
            });
            if (!hasManagedTarget && managedScanTimer != null)
            {
                managedScanTimer.Dispose();
                managedScanTimer = null;
            }
        }

        private void StopManagedMonitor()
        {
            System.Threading.Timer timer;
            lock (sync)
            {
                timer = managedScanTimer;
                managedScanTimer = null;
            }
            if (timer == null)
                return;
            using (System.Threading.ManualResetEvent stopped = new System.Threading.ManualResetEvent(false))
            {
                if (timer.Dispose(stopped))
                    stopped.WaitOne(2000);
            }
        }

        private void ScanManagedTargets(object state)
        {
            if (System.Threading.Interlocked.Exchange(ref managedScanBusy, 1) != 0)
                return;
            try
            {
                TargetItem[] activeTargets;
                lock (sync)
                {
                    if (disposed || managedScanTimer == null)
                        return;
                    activeTargets = targets.Where(delegate(TargetItem item)
                    {
                        return IsManagedRoleFilteredTarget(item) && activeTargetIds.Contains(item.Id);
                    }).ToArray();
                }
                if (activeTargets.Length == 0)
                    return;

                IList<ProcessEntry> snapshot = NativeProcessSnapshot.Read();
                HashSet<int> excluded = ControllerOwnedPids();
                IList<InjectionCandidate> candidates = new List<InjectionCandidate>();
                TargetItem[] packagedTargets = activeTargets.Where(delegate(TargetItem item)
                {
                    return item.IsPackagedApp;
                }).ToArray();
                TargetItem[] antigravityTargets = activeTargets.Where(delegate(TargetItem item)
                {
                    return IsAntigravityTarget(item);
                }).ToArray();
                lock (monitorSync)
                {
                    foreach (InjectionCandidate candidate in treeMonitor.FindImmediateNameMatches(
                        snapshot, packagedTargets, excluded, DateTime.UtcNow))
                        candidates.Add(candidate);
                    foreach (InjectionCandidate candidate in roleMonitor.FindDue(
                        snapshot, antigravityTargets, DateTime.UtcNow, excluded))
                        candidates.Add(candidate);
                }

                for (int i = 0; i < candidates.Count; i++)
                {
                    TargetItem target = activeTargets.FirstOrDefault(delegate(TargetItem item)
                    {
                        return string.Equals(item.Id, candidates[i].TargetId, StringComparison.Ordinal);
                    });
                    if (target == null)
                        continue;
                    ProcessEntry entry = snapshot.FirstOrDefault(delegate(ProcessEntry item)
                    {
                        return item.Pid == candidates[i].Pid;
                    });
                    bool accepted = false;
                    if (target.IsPackagedApp)
                    {
                        string resolvedPath;
                        lock (sync)
                            resolvedTargetPaths.TryGetValue(target.Id, out resolvedPath);
                        if (string.IsNullOrEmpty(resolvedPath))
                            continue;
                        HashSet<int> targetPids = new HashSet<int>(ProcessTreeMonitor.GetTargetPids(snapshot, target));
                        bool hasPackagedParent = entry != null && targetPids.Contains(entry.ParentPid);
                        accepted = TryValidatePackagedProcess(
                            candidates[i].Pid,
                            resolvedPath,
                            candidates[i].TargetName,
                            target,
                            hasPackagedParent);
                    }
                    else
                    {
                        if (entry != null && string.Equals(
                            entry.Name,
                            "language_server.exe",
                            StringComparison.OrdinalIgnoreCase))
                            continue;
                        accepted = TryValidateAntigravityProcess(candidates[i].Pid, entry);
                    }

                    if (accepted && NeedsInjection(candidates[i].Pid, candidates[i].TargetName))
                        cli.InjectOnce(
                            candidates[i].Pid,
                            target.IsPackagedApp ? "packaged " + candidates[i].TargetName : "Antigravity network role");
                }
                RecoverPackagedLaunches(activeTargets, snapshot);
            }
            catch (Exception ex)
            {
                log.Append("Managed process scan failed: " + ex.Message);
                SetStatus(SessionState.Degraded, "Managed process scan failed");
            }
            finally
            {
                System.Threading.Interlocked.Exchange(ref managedScanBusy, 0);
            }
        }

        private void LaunchPackagedTarget(TargetItem target, bool automaticRetry)
        {
            using (Process process = PackagedAppResolver.Launch(target))
            {
            }

            int attempt;
            lock (sync)
            {
                PackagedLaunchState launch;
                if (!packagedLaunches.TryGetValue(target.Id, out launch))
                {
                    launch = new PackagedLaunchState();
                    packagedLaunches[target.Id] = launch;
                }
                launch.Attempts++;
                launch.StartedUtc = DateTime.UtcNow;
                attempt = launch.Attempts;
            }
            log.Append((automaticRetry ? "Microsoft Store target automatically relaunched: " :
                "Microsoft Store target launched: ") + target.Name + " (" + target.Aumid +
                ", attempt " + attempt + ").");
        }

        private void RecoverPackagedLaunches(TargetItem[] activeTargets, IList<ProcessEntry> snapshot)
        {
            string[] dueIds;
            DateTime nowUtc = DateTime.UtcNow;
            lock (sync)
            {
                dueIds = packagedLaunches
                    .Where(delegate(KeyValuePair<string, PackagedLaunchState> item)
                    {
                        return nowUtc - item.Value.StartedUtc >= TimeSpan.FromSeconds(6);
                    })
                    .Select(delegate(KeyValuePair<string, PackagedLaunchState> item) { return item.Key; })
                    .ToArray();
            }

            for (int i = 0; i < dueIds.Length; i++)
            {
                TargetItem target = activeTargets.FirstOrDefault(delegate(TargetItem item)
                {
                    return item.IsPackagedApp && string.Equals(item.Id, dueIds[i], StringComparison.Ordinal);
                });
                if (target == null)
                {
                    lock (sync)
                        packagedLaunches.Remove(dueIds[i]);
                    continue;
                }

                string resolvedPath;
                PackagedLaunchState launch;
                lock (sync)
                {
                    resolvedTargetPaths.TryGetValue(target.Id, out resolvedPath);
                    packagedLaunches.TryGetValue(target.Id, out launch);
                }
                if (launch == null || string.IsNullOrEmpty(resolvedPath))
                    continue;
                if (nowUtc - launch.StartedUtc < TimeSpan.FromSeconds(6))
                    continue;

                int[] rootPids = snapshot
                    .Where(delegate(ProcessEntry item)
                    {
                        return string.Equals(item.Name, target.ExecutableName, StringComparison.OrdinalIgnoreCase);
                    })
                    .Select(delegate(ProcessEntry item) { return item.Pid; })
                    .ToArray();
                HashSet<int> rootPidSet = new HashSet<int>(rootPids);
                bool running = rootPids.Any(delegate(int pid)
                {
                    return IsRunningTargetProcess(snapshot, rootPidSet, pid, target, resolvedPath);
                });
                if (running)
                {
                    lock (sync)
                        packagedLaunches.Remove(target.Id);
                    log.Append("Microsoft Store target launch verified stable after 6 seconds: " + target.Name + ".");
                    continue;
                }

                if (launch.Attempts < 2)
                {
                    log.Append("Microsoft Store target exited during startup; retrying once automatically: " +
                        target.Name + ".");
                    LaunchPackagedTarget(target, true);
                }
                else
                {
                    lock (sync)
                        packagedLaunches.Remove(target.Id);
                    log.Append("Microsoft Store target failed to remain running after automatic retry: " +
                        target.Name + ".");
                    SetStatus(SessionState.Degraded, "Packaged target exited during startup");
                }
            }
        }

        private bool TryValidateAntigravityProcess(int pid, ProcessEntry entry)
        {
            if (entry == null)
                return false;
            string commandLine;
            int errorCode;
            if (!NativeProcessSnapshot.TryGetCommandLine(pid, out commandLine, out errorCode))
            {
                log.Append("Antigravity process skipped because its role could not be read: " + entry.Name +
                    " (PID " + pid + ", error " + errorCode + ").");
                return false;
            }
            string role;
            if (!ShouldInjectAntigravityProcess(entry.Name, commandLine, out role))
            {
                log.Append("Antigravity helper skipped: " + entry.Name + " (PID " + pid + ", " + role + ").");
                return false;
            }
            if (!NativeProcessSnapshot.CanOpenForInjection(pid, out errorCode))
            {
                log.Append("Antigravity network process skipped: " + entry.Name + " (PID " + pid +
                    ", access error " + errorCode + "). No elevation attempted.");
                return false;
            }
            log.Append("Antigravity network process accepted: " + entry.Name + " (PID " + pid + ", " + role + ").");
            return true;
        }

        private bool TryValidatePackagedProcess(
            int pid,
            string resolvedPath,
            string targetName,
            TargetItem target,
            bool hasPackagedParent)
        {
            string processPath;
            int errorCode;
            if (!NativeProcessSnapshot.TryGetImagePath(pid, out processPath, out errorCode))
            {
                log.Append("Protected packaged process skipped: " + targetName + " (PID " + pid +
                    ", path query error " + errorCode + "). No elevation attempted.");
                return false;
            }
            if (!PackagedAppResolver.IsExpectedPackageProcess(processPath, resolvedPath))
            {
                log.Append("Same-name process outside the target package skipped: PID " + pid + " (" + processPath + ").");
                return false;
            }
            string commandLine;
            if (!NativeProcessSnapshot.TryGetCommandLine(pid, out commandLine, out errorCode))
            {
                log.Append("Packaged process skipped because its role could not be read: " + targetName +
                    " (PID " + pid + ", error " + errorCode + ").");
                return false;
            }
            string role;
            if (!PackagedAppResolver.ShouldInjectProcess(target, processPath, commandLine, hasPackagedParent, out role))
            {
                log.Append("Packaged helper skipped: " + targetName + " (PID " + pid + ", " + role + ").");
                return false;
            }
            if (!NativeProcessSnapshot.CanOpenForInjection(pid, out errorCode))
            {
                log.Append("Protected packaged process skipped: " + targetName + " (PID " + pid +
                    ", access error " + errorCode + "). No elevation attempted.");
                return false;
            }
            lock (sync)
                packagedEligiblePids.Add(pid);
            log.Append("Packaged network process accepted: " + targetName + " (PID " + pid + ", " + role + ").");
            return true;
        }

        private HashSet<int> ControllerOwnedPids()
        {
            HashSet<int> excluded = new HashSet<int>(cli.OwnedProcessIds);
            excluded.Add(Process.GetCurrentProcess().Id);
            return excluded;
        }

        private int[] FindRunningTargetPids(TargetItem target, string resolvedPath)
        {
            IList<ProcessEntry> snapshot = NativeProcessSnapshot.Read();
            HashSet<int> excluded = ControllerOwnedPids();
            string targetName = target.ExecutableName;
            int[] rootPids = snapshot
                .Where(delegate(ProcessEntry item)
                {
                    return string.Equals(item.Name, targetName, StringComparison.OrdinalIgnoreCase);
                })
                .Select(delegate(ProcessEntry item) { return item.Pid; })
                .ToArray();
            HashSet<int> rootPidSet = new HashSet<int>(rootPids);
            List<int> matches = new List<int>();
            for (int i = 0; i < rootPids.Length; i++)
            {
                if (excluded.Contains(rootPids[i]))
                    continue;
                if (IsRunningTargetProcess(snapshot, rootPidSet, rootPids[i], target, resolvedPath))
                    matches.Add(rootPids[i]);
            }
            return matches.ToArray();
        }

        private static bool IsRunningTargetProcess(
            IList<ProcessEntry> snapshot,
            HashSet<int> rootPidSet,
            int pid,
            TargetItem target,
            string resolvedPath)
        {
            int errorCode;
            string processPath;
            if (!NativeProcessSnapshot.TryGetImagePath(pid, out processPath, out errorCode))
                return false;
            if (!target.IsPackagedApp)
                return IsSameExecutablePath(processPath, resolvedPath);

            if (!PackagedAppResolver.IsExpectedPackageProcess(processPath, resolvedPath))
                return false;
            string commandLine;
            if (!NativeProcessSnapshot.TryGetCommandLine(pid, out commandLine, out errorCode))
                return false;
            ProcessEntry entry = snapshot.FirstOrDefault(delegate(ProcessEntry item) { return item.Pid == pid; });
            bool hasPackagedParent = entry != null && rootPidSet.Contains(entry.ParentPid);
            string role;
            return PackagedAppResolver.ShouldInjectProcess(target, processPath, commandLine, hasPackagedParent, out role);
        }

        private static bool IsSameExecutablePath(string processPath, string expectedPath)
        {
            try
            {
                string process = Path.GetFullPath(processPath ?? string.Empty)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                string expected = Path.GetFullPath(expectedPath ?? string.Empty)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                return string.Equals(process, expected, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private bool NeedsInjection(int pid, string targetName)
        {
            bool loaded;
            string moduleName;
            int errorCode;
            if (!TryFindLoadedGhostCore(pid, out loaded, out moduleName, out errorCode))
            {
                log.Append("Process module check failed: " + targetName + " (PID " + pid +
                    ", error " + errorCode + "). Injection skipped to avoid duplication.");
                return false;
            }
            if (loaded)
            {
                log.Append("Process already contains " + moduleName + ": " + targetName +
                    " (PID " + pid + "). Injection not repeated.");
                return false;
            }
            return true;
        }

        private static bool TryFindLoadedGhostCore(
            int pid,
            out bool loaded,
            out string moduleName,
            out int errorCode)
        {
            string[] modules = { "ghost_core_x64.dll", "ghost_core_x86.dll" };
            loaded = false;
            moduleName = string.Empty;
            errorCode = 0;
            bool anyCheckSucceeded = false;
            for (int i = 0; i < modules.Length; i++)
            {
                bool moduleLoaded;
                int moduleError;
                if (NativeProcessSnapshot.TryHasLoadedModule(pid, modules[i], out moduleLoaded, out moduleError))
                {
                    anyCheckSucceeded = true;
                    if (moduleLoaded)
                    {
                        loaded = true;
                        moduleName = modules[i];
                        return true;
                    }
                }
                else
                {
                    errorCode = moduleError;
                }
            }
            return anyCheckSucceeded;
        }

        private static void EnsureTargetExists(TargetItem target, string resolvedPath)
        {
            if (!File.Exists(resolvedPath))
                throw new FileNotFoundException("Target program no longer exists.", resolvedPath);
        }

        internal static bool IsManagedRoleFilteredTarget(TargetItem target)
        {
            return target != null && (target.IsPackagedApp || IsAntigravityTarget(target));
        }

        internal static bool ShouldInjectAntigravityProcess(
            string processName,
            string commandLine,
            out string role)
        {
            if (string.Equals(processName, "language_server.exe", StringComparison.OrdinalIgnoreCase))
            {
                role = "Antigravity language server";
                return true;
            }
            if (string.Equals(processName, "Antigravity.exe", StringComparison.OrdinalIgnoreCase) &&
                (commandLine ?? string.Empty).IndexOf(
                    "--utility-sub-type=network.mojom.NetworkService",
                    StringComparison.OrdinalIgnoreCase) >= 0)
            {
                role = "Antigravity network service";
                return true;
            }

            role = "non-network Antigravity helper";
            return false;
        }

        private static bool IsAntigravityTarget(TargetItem target)
        {
            return target != null && string.Equals(
                target.ExecutableName,
                "Antigravity.exe",
                StringComparison.OrdinalIgnoreCase);
        }

        private void OnInjectionResult(object sender, InjectionResultEventArgs args)
        {
            lock (monitorSync)
            {
                treeMonitor.MarkAttempted(args.Pid);
                roleMonitor.MarkAttempted(args.Pid);
            }
            if (args.Success)
                SetStatus(SessionState.Active, "Injected PID " + args.Pid);
            else
                SetStatus(SessionState.Degraded, "Injection failed for PID " + args.Pid + FormatCode(args.ErrorCode));
        }

        private void OnCliProcessExited(object sender, CliProcessExitEventArgs args)
        {
            if (args.Handle.Kind != CliProcessKind.Watcher)
                return;
            lock (sync)
            {
                if (watchers.ContainsKey(args.Handle.TargetId) &&
                    object.ReferenceEquals(watchers[args.Handle.TargetId], args.Handle))
                    watchers.Remove(args.Handle.TargetId);
            }
            if (!args.Planned)
                SetStatus(SessionState.Degraded, "A watcher exited with code " + args.ExitCode);
            RaiseTargetsChanged();
        }

        private void SetStatus(SessionState nextState, string message)
        {
            EventHandler<CoordinatorStatus> handler;
            lock (sync)
            {
                if (state == nextState && string.Equals(stateMessage, message, StringComparison.Ordinal))
                    return;
                state = nextState;
                stateMessage = message;
                handler = StatusChanged;
            }
            if (handler != null)
                handler(this, new CoordinatorStatus(nextState, message));
        }

        private void RaiseTargetsChanged()
        {
            EventHandler handler = TargetsChanged;
            if (handler != null)
                handler(this, EventArgs.Empty);
        }

        private static string FormatCode(string code)
        {
            return string.IsNullOrEmpty(code) ? string.Empty : " (code " + code + ")";
        }

        private static string FormatEndpoint(string host, int port)
        {
            return host.IndexOf(':') >= 0 ? "[" + host + "]:" + port : host + ":" + port;
        }

        public void Dispose()
        {
            lock (sync)
            {
                if (disposed)
                    return;
                disposed = true;
            }
            SetStatus(SessionState.Stopping, "Shutting down");
            StopManagedMonitor();
            log.MessageLogged -= OnLogMessageLogged;
            cli.InjectionResult -= OnInjectionResult;
            cli.ProcessExited -= OnCliProcessExited;
            cli.Dispose();
            stats.Dispose();
        }
    }
}
