# Microsoft Store Codex Validation

## Decision

The Gemini experiment proved that AUMID activation can launch Microsoft Store
Codex and that Ghost Proxifier can proxy the three network-relevant Codex
roles. Its process coverage was not safe enough to merge unchanged.

The merged source keeps AUMID/package resolution and replaces `--tree` coverage
with a managed name-only scan plus role filtering.

## Gemini Audit

The snapshot changed five active files: `TargetItem.cs`,
`SessionCoordinator.cs`, `GhostCliClient.cs`, `ProcessTreeMonitor.cs`, and
`Package.ps1`. The useful behavior was:

- persist `Aumid` and `%InstallLocation%` in `targets.json`;
- resolve the current package installation;
- activate `OpenAI.Codex_2p2nqsd0c76g0!App` through AppsFolder.

The rejected parts were registry access inside the data model, swallowed
lookup errors, manual JSON setup, an unsafe package-directory fallback, and
continued use of upstream `--tree` injection.

From 13:10 until the old controller was retired, its log recorded 63 successful
injection lines, 162 injection failures, 282 access-denied lines, 143 elevation
retries, 10 unparseable helper completions, and 4 direct external TCP warnings.
It also injected Ghost Lite itself after Ghost Lite appeared under the Codex
descendant tree. This made the old run unsuitable as a release validation even
though 29 proxy handshakes succeeded.

## Role Evidence

The installed Codex process set was mapped with executable path, parent PID,
and command line. The merged filter selected exactly:

- PID 20972: Codex main process;
- PID 12160: `network.mojom.NetworkService`;
- PID 21116: `resources\codex.exe app-server`.

It excluded six non-network helpers: two renderers, two Crashpad handlers, the
GPU process, and StorageService. All three selected processes had
`ghost_core_x64.dll` loaded and active connections to `127.0.0.1:7890`.

## Source Takeover Validation

Latest result: `artifacts/validation/codex-live-result.json`.

- build/tests: 17 passed, 0 failed;
- executable: 194,560 bytes;
- accepted network roles: 3;
- excluded helper roles: 6;
- already-loaded cores detected without reinjection: 3;
- core statistics transitions: 2;
- proxy TCP observations: 3;
- injection failures, access denied, elevation retries: 0;
- direct external warnings: 0;
- Windows Application errors: 0;
- crash log and owned helper residue: none.

The running source controller used about 33.1 MB private memory, 48.5 MB working
set, and 367 handles. The version 1 active-session baseline was 52.7 MB private,
85.8 MB working set, and 837 handles. The samples are not identical workloads,
but they show no lightweight regression in runtime resources. The current
source EXE is 65,024 bytes larger than version 1 because it now includes
explicit state, package resolution, TCP evidence, safety checks, duplicate
launch protection, tray behavior, and the expandable process view.

## Codex Stability Finding

The current Codex app-server connected over local stdio with
`reconnectAttempt=0` and remained connected during the observed run. Windows
Application logs contained no Codex crash event. The Codex desktop log did show
unrelated local copy failures and a GitHub `Empty reply from server`; the same
GitHub failure existed before this Ghost run. Current evidence therefore does
not support attributing Codex reconnects or exits solely to the proxy.

The first AUMID launch at 13:10:19 exited after about three seconds without a
Windows crash event or Crashpad report; a second launch at 13:10:38 remained
stable. Because there is no termination reason, this event remains unresolved.

## 2026-07-04 Portable Reproduction

The user's portable log confirmed the two-click symptom. The first click
launched Codex, accepted and injected the main and NetworkService roles, and
observed an established `127.0.0.1:7890` connection. That entire Codex process
family exited about four seconds later without a Windows Application crash
event. The second click launched a new family that remained stable.

Ghost Lite now records each packaged launch and checks it after six seconds. If
no eligible Codex role remains, it activates the AUMID one more time
automatically. A second manual click is no longer required, and retry is capped
at one to prevent launch loops or duplicate process families.

The current live-session validation at 14:56 reported:

- accepted packaged roles: `3`; skipped helpers: `6`;
- existing cores detected without duplicate injection: `3`;
- core-stat transitions: `2`; proxy TCP observations: `3`;
- injection failures, access denied, elevation retries, direct warnings,
  Application errors, crash logs, and helper residue: `0`;
- test suite at that validation point: `19` passed, `0` failed.

The final source suite is `20` passed, `0` failed after adding desktop launch
environment isolation. That last change does not run for packaged AUMID
activation. A clean Codex cold-start retry test still requires closing this
Codex desktop session and remains the only unexecuted integration case.

## 2026-07-04 Portable ACL Feedback

The promoted workspace portable build initially failed the user's
`监听/启动` button path for Store Codex with Windows' "attempted to perform an
unauthorized operation" message. The log showed the failure happened after
`Runtime settings saved` and before any `Microsoft Store target launched`,
`Injected PID`, `stable core`, or proxy TCP evidence. This narrowed the failure
to pre-launch runtime ACL preparation, not to Codex, the proxy endpoint, or the
injection scanner.

ACL comparison confirmed the difference:

- the older external portable folder was owned by the interactive user and
  already had `APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES` on the
  runtime;
- the new workspace `portable\` folder was owned by `CodexSandboxOffline`, so
  the interactive user could modify files but could not change ACLs.

Fixes:

- `Package.ps1` now grants `S-1-15-2-1` read/execute access to the promoted
  `portable\` runtime directory and core DLLs during packaging;
- `RuntimeLayout` now falls back to a current-user-owned runtime copy under
  `data\runtime\...` if the bundled runtime ACL cannot be updated;
- after switching to that copy, `SessionCoordinator` writes the current proxy
  settings to the active runtime config before Store-target launch/attach.

Portable launch-button validation result:
`artifacts/validation/codex-launch-portable-acl-result.json`.
The raw portable log was archived to
`artifacts/validation/codex-launch-portable-acl-GhostLite.log` before cleaning
the promoted portable folder.

- `GhostLite.exe`: `208,896` bytes;
- exit code: `0`;
- unauthorized failures and launch failures: `0`;
- Store launch/attach path reached: `1`;
- packaged network process accepted lines: `6`;
- already-loaded core detections: `6`;
- core-stat transitions: `2`;
- proxy TCP observations: `3`;
- risk lines: `0`;
- Windows Application query returned no GhostLite, Ghost Proxifier, or Codex
  errors in the validation window.

## 2026-07-03 Crash Follow-up

The user observed Codex flash/restart after the first source takeover run. The
Windows AppModel log shows that the OpenAI.Codex desktop AppX container was
destroyed at 13:55:42 and that a new container plus process PID 11048 was
created at 13:55:59. The Windows Application log had no Codex, GhostLite, or
ghost-proxifier error event in that window, and no Codex crash file was found
under the package LocalAppData tree. This is a real user-visible restart, but
not a conventional Windows-recorded application crash.

The pre-fix run log is archived at
`artifacts/validation/codex-crash-20260703/GhostLite-pre-fix.log`. Immediately
before the container was destroyed, the managed scanner incorrectly accepted
seven short-lived `resources\codex.exe` processes as `Codex app-server`:
PIDs 5072, 19824, 17708, 20316, 12424, 17752, and 21104. PID 5072 ended without
a parseable injection result. The other six produced `access denied`,
`retrying elevated`, and code 2 injection failures. This is strong temporal risk
evidence for a scanner bug, though not a definitive crash-causality proof.

The fix requires `resources\codex.exe` to have a command line that begins with
the executable followed by `app-server`. Other Store-package resource commands
such as `exec`, `--version`, empty command lines, or `cmd /c` wrappers are
rejected before injection. Unit coverage was added for each case.

Post-fix validation:

- `Build.ps1`: passed;
- `Test.ps1`: 16 passed, 0 failed;
- `Validate-Codex.ps1`: accepted 3 packaged roles, skipped 6 helpers, detected
  3 already-loaded cores, observed 3 proxy TCP connections, and reported 0
  injection failures, 0 access-denied lines, 0 elevation retries, 0 direct TCP
  warnings, 0 Application errors, and no crash log;
- daily source run at 14:04 accepted only main, network service, and app-server;
- the same run skipped three transient Store-package resource processes as
  `non-app-server Codex resource process`;
- the same run skipped sandbox/npm/vendor `codex.exe` processes outside the
  target package boundary;
- after `codex --version`, the risk scan still found 0 injection failures,
  0 access-denied lines, 0 elevation retries, 0 direct TCP warnings, and no
  GhostLite crash log.

Post UI/duplicate-launch validation at 14:32:

- `Validate-Codex.ps1`: 16 passed, 0 failed; executable 190,464 bytes;
- accepted 3 packaged roles and detected all 3 already-loaded cores without
  reinjection;
- daily source run accepted the same 3 roles, observed 3 proxy TCP connections,
  and produced 0 risk lines after startup;
- no Windows Application error, no daily-run crash log, and no ghost-proxifier
  helper residue were found after the validation controller exited.

Follow-up after the repeated 14:43-14:53 Codex restarts:

- AppModel recorded repeated Codex container destruction and recreation
  between 14:43 and 14:53, usually after 12-53 seconds;
- Windows Application still recorded no Codex, GhostLite, or ghost-proxifier
  crash event in that window;
- the active Ghost Lite log showed correct packaged-role injection for Codex,
  but also showed that the generic desktop fallback path injected three Codex
  processes at 14:48:09-14:48:10 through `family fallback Codex.exe`;
- that fallback path bypassed the packaged role filter and was unsafe for
  Microsoft Store Codex;
- the fix excludes packaged targets from desktop fallback coverage, leaving
  Codex only on the managed name-only role-filtered scanner;
- `Test.ps1` now includes `Fallback coverage excludes packaged targets` and
  reports 17 passed, 0 failed.

The current compiler output after adding the expandable process view and TCP
closing-state risk filter is 194,560 bytes. The staged daily-use executable was
refreshed at `artifacts/run/GhostLite/GhostLite.exe`; the bare
`artifacts/build/GhostLite.exe` remains a compiler output and is not directly
runnable because it has no runtime directory.

The user's VPN change is still relevant: after switching away from the previous
FLClash/Mojie route, a new Codex container created at 14:54:33 remained alive
during observation. Because Ghost Lite was not running during that stable
sample, the stable state cannot be credited to Ghost Lite. The evidence supports
a two-factor explanation: a Ghost fallback-injection bug existed and is fixed;
the VPN route likely contributed to Codex's earlier rapid exits, but no local
Codex crash event or app log was available to prove the exact network failure.

## Remaining Check

The fixed controller was validated against the currently running Codex instance
without killing the active Codex desktop session. The next clean Codex desktop
restart must confirm that an early first-family exit triggers exactly one
automatic AUMID retry and that the replacement family reaches the same three
roles. Role filtering, duplicate prevention, and live proxy coverage are
already validated; only the cold retry timing remains unverified.
