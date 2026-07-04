# Antigravity Validation Record

## Current Status

The final 2026-07-04 candidate passed isolated Antigravity GUI validation with
`0` issues and `0` warnings. Only `language_server.exe` and Chromium
NetworkService loaded `ghost_core_x64.dll`; main, GPU, renderer, console, Node,
and other helpers were not injected. The run observed a stable core, successful
HTTP CONNECT handshakes, real core upload/download counters, and an established
target connection to `127.0.0.1:7890`. Direct external connections, injection
failures, Windows Application errors, crash logs, and owned helper residue were
all absent.

The original launch failure was a Ghost Lite race: `--tree` could inject the
Antigravity main process at creation time, before Electron created its renderer
and language server. A separate logging failure was caused by nine stale
`GHOST_*` variables inherited from the currently running Codex session,
including an expired `GHOST_LOG_PORT`. Desktop launch now supplies a sanitized
Unicode environment and Antigravity uses role-specific coverage instead of
tree injection.

The final Ghost Lite run showed an Antigravity window at 2,507 ms. The direct
baseline showed a window at 2,851 ms. On this machine and proxy, current evidence
does not support Ghost Lite as the cause of the earlier long `Loading...` delay.

## 2026-07-04 Final Run

Result directory:
`artifacts/validation/antigravity-20260704-151030-ghostlite`

- Proxy preflight: reachable at `127.0.0.1:7890`.
- Ghost Lite exit code: `0`.
- Issues and warnings: `0` / `0`.
- First Antigravity window: `2507 ms`.
- Stable core:
  `[2026-07-04 15:10:31.761] ... [Init] stable core initialized.`
- Successful proxy handshake:
  `[2026-07-04 15:10:32.200] ... Handshake OK: 34.54.84.110:443 | antigravity-unleash.goog`.
- Core proxy activity:
  `[2026-07-04 15:10:33.156] Core proxy activity PID 21352: connections=2, up=3092, down=0, latency=0 ms.`
- Direct TCP samples and direct-risk log lines: `0` / `0`.
- Windows Application matching events and owned helper residue: `0` / `0`.
- Nine `localhost` proxy-DNS fallback lines were classified separately as
  expected local-name handling, not external proxy failures.

The report initially counted `Done: 1 succeeded, 0 failed` as an error line
because the validator matched the word `failed` without considering the zero
count. The validator now excludes this successful summary. A repeat GUI run
after that reporting-only fix was blocked by the Codex desktop usage limit; no
product code changed after the passing run.

## Evidence Already Collected

- Ghost Lite 2.0 cold window benchmark after the `SplitContainer` crash fix:
  `startupToWindowMs=252`, private memory `25.58 MB`, working set `37.7 MB`,
  `338` handles, `11` threads, no crash log.
- The earlier crash was not an Antigravity problem. It was a Ghost Lite UI
  layout bug: `SplitterDistance` was assigned outside the valid range before
  layout had stabilized.
- A follow-up validation found a short direct-connect window from
  `language_server.exe` before fallback injection. Ghost Lite now starts an
  Antigravity companion watcher for `language_server.exe` before launching the
  root target.
- Injection `code 8` appeared for sandboxed renderer/audio utility processes.
  The known examples were non-critical process types, but each future run must
  still map every failed PID to a command line before classifying it.

## Latest Ghost Lite Run

Previous result directory:
`artifacts/validation/antigravity-20260703-094617-ghostlite`

- Proxy preflight: reachable at `127.0.0.1:7890`.
- Ghost Lite exit code: `0`.
- Windows Application matching events: `0`.
- Owned helper residue: `0`.
- Target launched:
  `[2026-07-03 09:46:18.976] Target launched: Antigravity.exe (PID 10360).`
- First core heartbeat:
  `[2026-07-03 09:46:19.847] Core stats active for PID(s): 10360.`
- First proxy activity:
  `[2026-07-03 09:46:20.841] Core proxy activity PID 5988: connections=2, up=3092, down=0, latency=0 ms.`
- First sampled `language_server.exe` PID `5988` already had
  `ghost_core_x64.dll` loaded and an established
  `127.0.0.1:9749 -> 127.0.0.1:7890` connection.
- First sampled direct external connection: none.

Remaining warnings:

- `Injection failed ... (code 8)` for three sandboxed Antigravity utility or
  renderer processes. These did not prevent the root process or
  `language_server.exe` from reporting core statistics.

## 2026-07-03 Red Indicator Follow-up

The user observed a brief red indicator during Antigravity startup. A first
reproduction run at `artifacts/validation/antigravity-20260703-151257-ghostlite`
confirmed one transient direct-risk log line:

`[2026-07-03 15:13:02.008] Direct external TCP observed PID 20920 -> 34.54.84.110:443 (FinWait1).`

The surrounding core log showed Ghost closing a non-proxy socket to force a
proxy reconnect, then successful proxy handshakes to Google endpoints through
`127.0.0.1:7890`. The TCP row was already in `FinWait1`, so it represented a
closing socket, not an active bypass. `TcpConnectionMonitor` now treats direct
risk as only `SynSent`, `SynReceived`, or `Established`; closing states are not
red-light evidence. Proxy-side `CloseWait` is still retained as proxy coverage
evidence.

Retest result directory:
`artifacts/validation/antigravity-20260703-151534-ghostlite`

- Proxy preflight: reachable at `127.0.0.1:7890`.
- Issues: `0`.
- Warnings: `3`, all classified as non-network Electron helper `code 8`.
- First Antigravity process: `2894 ms`.
- First Antigravity window: `4447 ms`.
- First core heartbeat:
  `[2026-07-03 15:15:38.338] Core stats active for PID(s): 12484.`
- First proxy activity:
  `[2026-07-03 15:15:39.309] Core proxy activity PID 19856: connections=3, up=6391, down=15075, latency=0 ms.`
- First direct remote connection: none.
- Windows Application matching events and owned helper residue: `0`.

## Pro Free Comparison

External controller:
an installed Ghost Proxifier Pro/free controller outside this repository.

Reference metadata:
`reference/ghost-proxifier-pro/external-D-GhostProxifier/metadata.json`

- File description: `Ghost Proxifier UI`.
- File/product version: `1.0.0.0`.
- SHA-256:
  `f22b43a68fd52f73cf99c19e2df9c8470d27b55be4d7a78f72fe4cc98f4e03b3`.
- Authenticode status: not signed.
- The directory contains `license.dat`; it was not copied into this project.

Observation result:
`artifacts/validation/pro-observe-20260703-094205`

- Pro controller startup to window: `148 ms`.
- Proxy preflight: reachable.
- Issues: `0`.
- Warning: Antigravity family made at least one direct external connection.
- Antigravity process first observed at `30627 ms` into the observation window;
  this includes manual UI operation time and is not a launch-speed metric.
- First proxy connection after observed Antigravity process:
  approximately `10654 ms`.
- First `ghost_core_x64.dll` module in Antigravity family after observed
  process: approximately `18228 ms`.
- First direct external connection was observed in the same sample as the
  Antigravity process.

This comparison is useful for risk and behavior, not a perfect stopwatch race:
the Pro run included manual UI operation. It still showed that Pro's own UI
opens faster than Ghost Lite, while Ghost Lite's optimized Antigravity
companion watcher produced earlier sampled proxy coverage and no sampled direct
external connection in the latest run.

## Loading Delay Diagnosis Method

The validation script must collect enough data to separate three causes:

1. Ghost Lite overhead: delayed watcher start, repeated fallback injection,
   missing core heartbeat, duplicate helper processes, or injection failures
   that align with the loading window.
2. Antigravity internal startup: direct no-proxy launch is also slow, window
   appears late, or no proxy/core errors align with the loading window.
3. Proxy/network path: proxy port is unreachable, Antigravity/language_server
   connections to `127.0.0.1:7890` stall, no proxy activity appears after core
   heartbeat, or Windows/Application logs show network-related failures.

Required evidence for every final run:

- preflight proxy reachability for `127.0.0.1:7890`;
- confirmation that no existing `Antigravity.exe` session is running before
  injection;
- Ghost Lite launch time and window time;
- Antigravity process start time and first main-window time;
- first `Core stats active` log line;
- first `Core proxy activity` log line;
- sampled Antigravity process-family TCP connections;
- `tasklist /m ghost_core_x64.dll` evidence while the target is running;
- `data/GhostLite.log`, `data/GhostLite-crash.log` state, integration marker
  files, helper residue, and Windows Application errors.

Direct Antigravity launch should be treated as a no-proxy failure/white-screen
baseline, not an equal performance comparator, because it does not force all
Antigravity traffic through the local proxy.
