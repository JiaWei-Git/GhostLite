using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using GhostLite.Models;

namespace GhostLite.Infrastructure
{
    internal enum CliProcessKind
    {
        Watcher,
        Injection
    }

    internal sealed class InjectionResultEventArgs : EventArgs
    {
        public int Pid { get; private set; }
        public bool Success { get; private set; }
        public string ErrorCode { get; private set; }

        public InjectionResultEventArgs(int pid, bool success, string errorCode)
        {
            Pid = pid;
            Success = success;
            ErrorCode = errorCode ?? string.Empty;
        }
    }

    internal sealed class CliProcessExitEventArgs : EventArgs
    {
        public CliProcessHandle Handle { get; private set; }
        public int ExitCode { get; private set; }
        public bool Planned { get; private set; }

        public CliProcessExitEventArgs(CliProcessHandle handle, int exitCode, bool planned)
        {
            Handle = handle;
            ExitCode = exitCode;
            Planned = planned;
        }
    }

    internal sealed class CliProcessHandle : IDisposable
    {
        private readonly object sync = new object();
        private readonly Process process;
        private Timer timeout;
        private bool disposed;
        private bool plannedStop;
        private int processId = -1;
        private bool resultObserved;

        public event Action<CliProcessHandle, string> LineReceived;
        public event Action<CliProcessHandle, int, bool> ProcessExited;
        public event Action<CliProcessHandle> HandleDisposed;

        public CliProcessKind Kind { get; private set; }
        public string TargetId { get; private set; }
        public string Label { get; private set; }
        public int RequestedPid { get; private set; }
        public bool ResultObserved { get { lock (sync) { return resultObserved; } } }

        public bool IsRunning
        {
            get
            {
                lock (sync)
                {
                    if (disposed)
                        return false;
                    try
                    {
                        return !process.HasExited;
                    }
                    catch
                    {
                        return false;
                    }
                }
            }
        }

        public int ProcessId
        {
            get
            {
                return processId;
            }
        }

        public CliProcessHandle(
            ProcessStartInfo startInfo,
            CliProcessKind kind,
            string targetId,
            string label,
            int requestedPid)
        {
            Kind = kind;
            TargetId = targetId ?? string.Empty;
            Label = label;
            RequestedPid = requestedPid;
            process = new Process();
            process.StartInfo = startInfo;
            process.EnableRaisingEvents = true;
            process.OutputDataReceived += OnOutput;
            process.ErrorDataReceived += OnOutput;
            process.Exited += OnExited;
        }

        public void Start(int timeoutMilliseconds)
        {
            if (!process.Start())
                throw new InvalidOperationException("Ghost Proxifier did not start.");
            processId = process.Id;
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            if (timeoutMilliseconds > 0)
                timeout = new Timer(delegate { Dispose(); }, null, timeoutMilliseconds, Timeout.Infinite);
        }

        public void CompleteSoon()
        {
            lock (sync)
            {
                if (disposed)
                    return;
                if (timeout == null)
                    timeout = new Timer(delegate { Dispose(); }, null, 450, Timeout.Infinite);
                else
                    timeout.Change(450, Timeout.Infinite);
            }
        }

        public void MarkResultObserved()
        {
            lock (sync)
                resultObserved = true;
        }

        private void OnOutput(object sender, DataReceivedEventArgs args)
        {
            if (string.IsNullOrEmpty(args.Data))
                return;
            Action<CliProcessHandle, string> handler = LineReceived;
            if (handler != null)
                handler(this, args.Data);
        }

        private void OnExited(object sender, EventArgs args)
        {
            int exitCode = -1;
            bool planned;
            lock (sync)
            {
                planned = plannedStop || disposed;
                if (timeout != null)
                {
                    timeout.Dispose();
                    timeout = null;
                }
            }
            try { exitCode = process.ExitCode; }
            catch { }
            Action<CliProcessHandle, int, bool> handler = ProcessExited;
            if (handler != null)
                handler(this, exitCode, planned);
        }

        public void Dispose()
        {
            lock (sync)
            {
                if (disposed)
                    return;
                disposed = true;
                plannedStop = true;
                if (timeout != null)
                {
                    timeout.Dispose();
                    timeout = null;
                }
            }

            try
            {
                if (!process.HasExited)
                    process.Kill();
            }
            catch { }
            try { process.WaitForExit(1500); }
            catch { }
            process.OutputDataReceived -= OnOutput;
            process.ErrorDataReceived -= OnOutput;
            process.Exited -= OnExited;
            process.Dispose();
            Action<CliProcessHandle> handler = HandleDisposed;
            if (handler != null)
                handler(this);
        }
    }

    internal sealed class GhostCliClient : IDisposable
    {
        private static readonly Regex AnsiEscape = new Regex("\u001b\\[[0-?]*[ -/]*[@-~]", RegexOptions.Compiled);
        private static readonly Regex InjectedPid = new Regex("Injected PID (\\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex FailedPidWithCode = new Regex("Injection failed for PID (\\d+).*\\(code (\\d+)\\)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex FailedPid = new Regex("Injection failed for PID (\\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private readonly RuntimeLayout layout;
        private readonly LogSink log;
        private readonly object sync = new object();
        private readonly Dictionary<int, CliProcessHandle> owned = new Dictionary<int, CliProcessHandle>();
        private readonly HashSet<int> queuedInjectionPids = new HashSet<int>();
        private bool disposed;

        public event EventHandler<InjectionResultEventArgs> InjectionResult;
        public event EventHandler<CliProcessExitEventArgs> ProcessExited;

        public int[] OwnedProcessIds
        {
            get
            {
                lock (sync)
                    return new List<int>(owned.Keys).ToArray();
            }
        }

        public GhostCliClient(
            RuntimeLayout layout,
            LogSink log)
        {
            this.layout = layout;
            this.log = log;
        }

        public CliProcessHandle StartWatcher(TargetItem target)
        {
            return StartNameWatcher(
                target.Id,
                target.ExecutableName,
                "watch:" + target.Name,
                target.IncludeDescendants);
        }

        public CliProcessHandle StartNameWatcher(string targetId, string processName, string label)
        {
            return StartNameWatcher(targetId, processName, label, true);
        }

        public CliProcessHandle StartNameWatcher(
            string targetId,
            string processName,
            string label,
            bool includeDescendants)
        {
            string name = (processName ?? string.Empty).Replace("\"", "\\\"");
            return Start(
                "inject " + (includeDescendants ? "--tree " : string.Empty) + "\"" + name + "\"",
                CliProcessKind.Watcher,
                targetId,
                label,
                0,
                0);
        }

        public void InjectOnce(int pid, string reason)
        {
            lock (sync)
            {
                if (disposed)
                    throw new ObjectDisposedException("GhostCliClient");
                if (!queuedInjectionPids.Add(pid))
                    return;
            }
            try
            {
                Start(
                    "inject " + pid,
                    CliProcessKind.Injection,
                    string.Empty,
                    "inject:" + pid + " (" + reason + ")",
                    pid,
                    0);
            }
            catch (Exception ex)
            {
                lock (sync)
                    queuedInjectionPids.Remove(pid);
                log.Append("Injection helper for PID " + pid + " failed to start: " + ex.Message);
                RaiseInjectionResult(pid, false, "start");
            }
        }

        private CliProcessHandle Start(
            string arguments,
            CliProcessKind kind,
            string targetId,
            string label,
            int requestedPid,
            int timeoutMilliseconds)
        {
            lock (sync)
            {
                if (disposed)
                    throw new ObjectDisposedException("GhostCliClient");
            }

            ProcessStartInfo startInfo = new ProcessStartInfo();
            startInfo.FileName = layout.CliPath;
            startInfo.Arguments = arguments;
            startInfo.WorkingDirectory = layout.RuntimeDirectory;
            startInfo.UseShellExecute = false;
            startInfo.CreateNoWindow = true;
            startInfo.RedirectStandardOutput = true;
            startInfo.RedirectStandardError = true;
            startInfo.StandardOutputEncoding = Encoding.UTF8;
            startInfo.StandardErrorEncoding = Encoding.UTF8;
            CliProcessHandle handle = new CliProcessHandle(startInfo, kind, targetId, label, requestedPid);
            handle.LineReceived += OnLineReceived;
            handle.ProcessExited += OnProcessExited;
            handle.HandleDisposed += OnHandleDisposed;
            handle.Start(timeoutMilliseconds);
            lock (sync)
                owned[handle.ProcessId] = handle;
            return handle;
        }

        private void OnLineReceived(CliProcessHandle handle, string rawLine)
        {
            string line = SanitizeLine(rawLine);
            if (line.StartsWith("[stats]", StringComparison.Ordinal))
                return;

            int resultPid;
            bool resultSuccess;
            string resultCode;
            if (TryParseInjectionResult(line, out resultPid, out resultSuccess, out resultCode))
            {
                handle.MarkResultObserved();
                RaiseInjectionResult(resultPid, resultSuccess, resultCode);
                if (handle.Kind == CliProcessKind.Injection && !resultSuccess)
                    handle.CompleteSoon();
            }

            log.Append(handle.Label + " | " + line);
        }

        private static string SanitizeLine(string rawLine)
        {
            string clean = AnsiEscape.Replace(rawLine ?? string.Empty, string.Empty);
            bool truncated = clean.Length > 4096;
            if (truncated)
                clean = clean.Substring(0, 4096);
            StringBuilder builder = new StringBuilder(clean.Length + 16);
            for (int i = 0; i < clean.Length; i++)
                builder.Append(char.IsControl(clean[i]) && clean[i] != '\t' ? ' ' : clean[i]);
            if (truncated)
                builder.Append(" [truncated]");
            return builder.ToString();
        }

        private void RaiseInjectionResult(int pid, bool success, string code)
        {
            EventHandler<InjectionResultEventArgs> handler = InjectionResult;
            if (handler != null)
                handler(this, new InjectionResultEventArgs(pid, success, code));
        }

        private void OnProcessExited(CliProcessHandle handle, int exitCode, bool planned)
        {
            lock (sync)
                owned.Remove(handle.ProcessId);

            if (handle.Kind == CliProcessKind.Watcher)
            {
                log.Append(handle.Label + (planned
                    ? " stopped. Injected cores remain loaded in target processes."
                    : " exited unexpectedly with code " + exitCode + "."));
            }

            EventHandler<CliProcessExitEventArgs> handler = ProcessExited;
            if (handler != null)
                handler(this, new CliProcessExitEventArgs(handle, exitCode, planned));
            ThreadPool.QueueUserWorkItem(delegate { handle.Dispose(); });
        }

        private void OnHandleDisposed(CliProcessHandle handle)
        {
            lock (sync)
            {
                owned.Remove(handle.ProcessId);
                if (handle.Kind == CliProcessKind.Injection)
                    queuedInjectionPids.Remove(handle.RequestedPid);
            }
            if (handle.Kind == CliProcessKind.Injection && !handle.ResultObserved)
                log.Append("Injection helper for PID " + handle.RequestedPid +
                    " ended without a parseable result; verify core stats and target logs.");
        }

        public void MarkCoreReporting(IEnumerable<int> pids)
        {
            HashSet<int> reporting = new HashSet<int>(pids);
            CliProcessHandle[] handles;
            lock (sync)
                handles = new List<CliProcessHandle>(owned.Values).ToArray();
            for (int i = 0; i < handles.Length; i++)
            {
                if (handles[i].Kind == CliProcessKind.Injection && reporting.Contains(handles[i].RequestedPid))
                    handles[i].MarkResultObserved();
            }
        }

        public void PruneInjectionListeners(IEnumerable<int> livePids)
        {
            HashSet<int> live = new HashSet<int>(livePids ?? new int[0]);
            CliProcessHandle[] stale;
            lock (sync)
            {
                stale = new List<CliProcessHandle>(owned.Values).FindAll(delegate(CliProcessHandle handle)
                {
                    return handle.Kind == CliProcessKind.Injection && !live.Contains(handle.RequestedPid);
                }).ToArray();
            }
            for (int i = 0; i < stale.Length; i++)
                stale[i].Dispose();
        }

        internal static bool TryParseInjectionResult(string line, out int pid, out bool success, out string code)
        {
            pid = 0;
            success = false;
            code = string.Empty;
            Match injected = InjectedPid.Match(line ?? string.Empty);
            if (injected.Success && int.TryParse(injected.Groups[1].Value, out pid))
            {
                success = true;
                return true;
            }

            Match failedWithCode = FailedPidWithCode.Match(line ?? string.Empty);
            if (failedWithCode.Success && int.TryParse(failedWithCode.Groups[1].Value, out pid))
            {
                code = failedWithCode.Groups[2].Value;
                return true;
            }

            Match failed = FailedPid.Match(line ?? string.Empty);
            return failed.Success && int.TryParse(failed.Groups[1].Value, out pid);
        }

        public void StopAll()
        {
            CliProcessHandle[] handles;
            lock (sync)
            {
                handles = new List<CliProcessHandle>(owned.Values).ToArray();
                owned.Clear();
                queuedInjectionPids.Clear();
            }
            for (int i = 0; i < handles.Length; i++)
                handles[i].Dispose();
        }

        public void Dispose()
        {
            lock (sync)
            {
                if (disposed)
                    return;
                disposed = true;
            }
            StopAll();
        }
    }
}
