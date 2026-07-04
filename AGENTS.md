# Ghost Project Rules

## Goal

Rebuild Ghost Lite as a small, maintainable Windows source project while keeping
the open-source Ghost Proxifier runtime as an external engine. The GUI must not
reimplement DLL injection or network hooks.

## Directory Contract

- Root: workspace entry only. Keep `AGENTS.md`, a short `README.md`, and
  top-level folders here; do not place product source files in the root.
- `source/`: the only active development tree. Future code iteration happens
  here unless the user explicitly asks for release packaging.
- `source/src/`: product source code. One responsibility per file; UI code does
  not own process scanning, persistence, CLI execution, or UDP parsing.
- `source/tests/`: dependency-free test harnesses and fixtures.
- `source/scripts/`: deterministic build, test, package, benchmark, and
  validation entry points.
- `source/third_party/`: pinned upstream source or metadata used for
  audit/reference.
- `source/docs/`: architecture, behavior notes, and validation records.
- `source/artifacts/`: generated build, test, package, benchmark, and
  validation output. Safe to delete and recreate.
- `source/dist/`: generated release ZIPs from `Package.ps1`; not the daily-use
  folder.
- `portable/`: user-facing portable builds. Do not modify this folder during
  normal source iteration; refresh it only when packaging is explicitly
  requested or when completing the current handoff.
- `reference/GhostLite-1.0.0-win-x64/`: immutable reference release. Never edit,
  build into, or use as writable test data.
- `reference/ghost-proxifier-pro/`: external Pro/free binaries used only for
  comparison and validation evidence. Do not copy these files into `source/` or
  `portable/`, and do not treat them as redistributable project output.
- `reference/ghost-gemini-audit/`: immutable Gemini implementation snapshot
  retained only to audit the Microsoft Store Codex experiment. It is not an
  active source tree and must never be built or packaged as the product.

Temporary validation data must stay under `source/artifacts/validation/`.

## Architecture Boundaries

- `MainForm` renders state and translates user actions into coordinator calls.
- `SessionCoordinator` owns the explicit session state machine.
- `GhostCliClient` is the only component allowed to start Ghost Proxifier.
- `DesktopProcessLauncher` owns ordinary desktop target creation and supplies a
  case-insensitive, Unicode environment block with inherited `GHOST_*` entries
  removed. `SessionCoordinator` does not construct target process environments.
- `ProcessTreeMonitor` owns process snapshots, family expansion, deduplication,
  managed packaged-app scans, and retry timing.
- `PackagedAppResolver` owns Microsoft Store package discovery, install-path
  resolution, AUMID validation, and packaged-app activation. Models do not read
  the registry or launch shell commands.
- `StatsListener` owns the UDP socket and statistics parsing.
- `TcpConnectionMonitor` owns active TCP connection snapshots and classifies
  active target-family traffic as local-proxy coverage or direct external risk.
- `SettingsStore` owns compatible JSON persistence and atomic writes.
- `RuntimeLayout` validates package paths. Runtime proxy configuration is
  persisted to the upstream `config.json`; the GUI does not mutate process-wide
  environment variables. It also grants the runtime DLLs read/execute access
  to `ALL APPLICATION PACKAGES` on first packaged-app use because ZIP archives
  do not preserve NTFS ACLs.

Targets have an explicit process scope. Ordinary desktop targets default to
`tree`; packaged development tools such as Codex default to `name` so terminals,
task runners, Ghost Lite itself, and unrelated descendants are never injected.

All long-running operations must support cancellation and deterministic
disposal. Never use `Thread.Abort`, fire-and-forget process objects, or silent
catch blocks.

## Technology Constraints

- Target .NET Framework 4.8 WinForms for Windows 10/11 compatibility, small
  output, and use of the installed framework runtime.
- Build with the in-box .NET Framework MSBuild/C# compiler; no package restore
  is required for the product or tests.
- Keep source and scripts ASCII unless user-facing Chinese text requires UTF-8.
- No secrets, tokens, proxy credentials, absolute developer paths, or personal
  profile data in source, tests, logs, or release archives.
- Preserve the upstream MIT license and third-party notices in every package.

## Required Commands

Run these from `source/` after implementation changes:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Test.ps1
```

From the workspace root, the equivalent commands are:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\source\scripts\Build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\source\scripts\Test.ps1
```

Before release work also run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Package.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Benchmark.ps1
```

Do not suppress compiler errors or skip failing tests to produce an artifact.

## Acceptance Criteria

- Existing `targets.json` files load without manual migration.
- Missing runtime, occupied stats port, failed injection, and exited target are
  represented as explicit states with actionable logs.
- The audited upstream 2.0 binaries use UDP port `45002`; changing that contract
  requires a separately built and validated upstream runtime.
- Repeated process scans do not submit duplicate injections or leak handles.
- Closing the GUI stops listeners and helper processes it owns.
- Product startup and idle resource use are measured against version 1.0.0;
  regressions require a documented reason.
- Final integration validation launches an isolated Antigravity instance,
  observes stable core initialization and a proxy handshake, then verifies
  owned helper cleanup. Existing Antigravity sessions must not be injected.
- Antigravity `Loading...` delays must be diagnosed with comparative evidence:
  record launch timestamps, first Ghost Lite window, first Antigravity process
  and window, first core heartbeat, first proxy activity, proxy-port reachability,
  Antigravity/language_server TCP connections, Ghost Lite logs, crash logs, and
  Windows Application errors. Do not attribute the delay to Ghost Lite,
  Antigravity, or the proxy without this evidence.
- Integration success requires a log and risk review, not only a running GUI:
  inspect `GhostLite.log`, crash logs, CLI exit codes, injection error codes,
  duplicate attempts, unexpected elevation, helper residue, and Windows
  application errors. Record every remaining warning and security limitation.
- Treat UDP statistics as untrusted local input. Bound message sizes and display
  statistics only for PIDs in an active target process family.
- Treat TCP coverage monitoring as advisory evidence. It must not replace Ghost
  core statistics, and any direct-connection warning must include PID and remote
  endpoint details for log review.
- Review package hashes, unsigned-binary risk, writable configuration, log
  privacy, DLL search paths, command argument handling, and Unicode path support
  before release.

## Change Discipline

- Update this file before changing any directory or architecture convention.
- Keep the reference release unchanged and compare behavior rather than copying
  its monolithic structure.
- Generated files are never authoritative; source, scripts, and docs are.
