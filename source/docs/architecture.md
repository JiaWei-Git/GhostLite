# Ghost Lite Architecture

## Decision

Ghost Lite remains a .NET Framework 4.8 WinForms application. The product is a
controller for the pinned Ghost Proxifier runtime, not an injector or network
hook implementation.

The version 1.0 executable was decompiled only to establish behavior. Its
single `MainForm` combined 70 methods and 55 fields, mutated process-wide
environment variables, scanned all processes every 500 ms even while idle,
used a fixed UDP port, and retained helper processes for nine seconds after
each fallback injection.

## Components

1. `MainForm` renders targets, commands, status, tray behavior, and logs.
2. `SessionCoordinator` owns active targets and session transitions.
3. `GhostCliClient` owns every CLI process and its cancellation/disposal.
4. `DesktopProcessLauncher` creates ordinary desktop targets with a Unicode,
   case-insensitive environment block. It removes inherited `GHOST_*` entries
   so stale log ports or proxy settings cannot override the current runtime
   configuration.
5. `ProcessTreeMonitor` performs delayed fallback coverage for ordinary desktop
   descendants and deduplicated role scans for Codex and Antigravity.
6. `StatsListener` binds loopback UDP port 45002 before any injection. This is a
   fixed upstream 2.0 binary contract; an occupied port is a startup error with
   an actionable message.
7. `TcpConnectionMonitor` reads Windows TCP owner-PID tables and classifies only
   active target-family connections as configured-proxy coverage or direct
   external risk.
8. `SettingsStore` reads the version 1 JSON shape and writes atomically. UI
   settings are stored in `data\ui-settings.json` instead of the upstream
   runtime `config.json`.
9. `RuntimeLayout` validates the package. Proxy and DNS settings are persisted
   in the upstream `config.json`; no process-wide environment is modified.
10. `PackagedAppResolver` validates AUMIDs, resolves package roots across
   WindowsApps reparse points, activates Store apps, and classifies Codex
   process roles.

Desktop targets default to `tree` scope. Packaged targets default to `name`
scope because development tools can launch terminals and arbitrary user tasks.
Codex monitoring uses a 100 ms active-only managed scan and does not start the
upstream `--tree` watcher. Before a one-shot injection, the controller verifies
the package boundary, command-line role, process access, and whether
`ghost_core_x64.dll` or `ghost_core_x86.dll` is already loaded.

Antigravity does not use `--tree`. A dedicated name watcher covers only
`language_server.exe`, while the managed role scan injects only Chromium's
`network.mojom.NetworkService` after a 1.5-second stability delay. Main, GPU,
renderer, audio, console, and Node helpers are excluded. One-shot role
injections can run concurrently; their log listeners remain owned until the
target PID exits so proxy evidence is not discarded.

Microsoft Store launches are checked after six seconds. If the first Codex
process family exits during startup, Ghost Lite activates the AUMID once more
automatically and records both attempts instead of requiring a second click.

The `监听/启动` command is idempotent for already-running targets: the
coordinator starts or reuses the watcher, checks for an existing matching root
process, and attaches to that process instead of launching a duplicate. The
`接管运行中` command never starts a target. `移除记录` deletes selected target
records and stops their future watchers; `停止全部` stops all owned watchers
while keeping saved targets. Neither command can unload a core that is already
injected into a live target process, so existing coverage lasts until that
target exits.

Double-clicking a target row expands or collapses a read-only process view
instead of launching the target. Child rows show PID, path, and a reduced
network state: `代理`, `直连`, `混合`, or `无活动`. Details are shown in the
status column: recent proxy handshake destinations parsed from Ghost Proxifier
logs, direct external `IP:port` endpoints from the Windows TCP owner-PID table,
or `已接管，暂无连接` when the core is present but currently idle. Browser rows
therefore expose proxy-side hostnames when the upstream runtime logs them, but
direct browser traffic remains IP-based unless a future browser-debugging
integration is added.

ZIP files do not retain NTFS ACLs. Before the first packaged target is used,
`RuntimeLayout` grants `S-1-15-2-1` (`ALL APPLICATION PACKAGES`) read/execute
access to the runtime directory and core DLLs. If the portable directory is
owned by another account and Windows denies that ACL update, `RuntimeLayout`
copies the pinned runtime to `data\runtime\ghost-proxifier\ghost-proxifier-amd64`,
switches the active CLI/config paths to that user-owned copy, applies the same
AppContainer read/execute rule there, and asks `SessionCoordinator` to write the
current proxy settings to the copy before launching or attaching the Store app.
`Package.ps1` also pre-grants the rule on the promoted `portable\` folder, but
the runtime fallback remains necessary for ZIP extractions or copied folders
whose owner cannot update ACLs.

UDP statistics are untrusted local datagrams. The listener bounds input size,
and the coordinator exposes only PIDs that belong to an active target family.
The fixed port is still spoofable by a local process that knows a valid PID;
this remains a documented upstream protocol limitation.

TCP coverage monitoring is advisory evidence. It is sampled with the UI tick,
does not start external tools, and does not drive injection by itself. A direct
external connection warning includes PID and endpoint details so validation can
distinguish proxy bypass from local proxy or LAN activity.
Closing TCP states such as `FinWait1` and `FinWait2` are not direct-risk
evidence because the core can briefly leave a closing non-proxy socket visible
while forcing a reconnect through the proxy.

## State Model

`Idle -> Watching -> Injecting -> Active`

Recoverable failures enter `Degraded`; startup/runtime contract failures enter
`Faulted`. Shutdown always enters `Stopping` and disposes listeners and owned
CLI processes before the form exits.

## Upstream Boundary

The audited upstream source is pinned at tag `2.0`, commit
`b17bdf5cd3ab930f06a6b3cf9322526963897229`. Packaging uses the tested runtime
binaries from the immutable 1.0 reference release. All six binaries match the
official upstream 2.0 GitHub release by SHA-256.
