# Package Validation

## 2026-07-04 Portable ACL Feedback Fix

Scope:

- fix the promoted workspace portable build failing Store Codex
  `监听/启动` with Windows' unauthorized-operation error;
- preserve ZIP portability by keeping `data` out of the archive;
- pre-grant AppContainer read/execute access on the generated workspace
  `portable\` folder;
- add a runtime fallback copy under `data\runtime\...` for copied/extracted
  folders whose owner cannot update ACLs.

Verification:

- `Test.ps1`: `21` passed, `0` failed;
- `Package.ps1`: passed and refreshed:
  - `source/dist/GhostLite-2.0.0-win-x64.zip`;
  - `portable/GhostLite-2.0.0-win-x64`;
  - `portable/GhostLite-2.0.0-win-x64.zip`;
- final `GhostLite.exe`: `208,896` bytes;
- final portable ZIP: `950,893` bytes;
- promoted portable folder has no `data` directory after packaging;
- `icacls` confirmed `APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES`
  on:
  - `portable\GhostLite-2.0.0-win-x64\runtime\ghost-proxifier\ghost-proxifier-amd64`;
  - `portable\GhostLite-2.0.0-win-x64\runtime\ghost-proxifier\ghost-proxifier-amd64\ghost_core_x64.dll`;
- extracted final ZIP to
  `source/artifacts/verify/portable-20260704-github-final`;
- all `15` `SHA256SUMS.txt` entries matched the extracted files;
- extracted ZIP did not contain `data`;
- portable `--integration-codex-launch` validation passed:
  `source/artifacts/validation/codex-launch-portable-acl-result.json`;
- that validation reported `0` unauthorized failures, `0` launch failures,
  `6` packaged accepted lines, `6` already-loaded core detections, `2`
  core-stat transitions, `3` proxy TCP observations, and `0` risk lines.

This supersedes the earlier limitation that the final ZIP still needed an
independent extraction/hash comparison.

## 2026-07-03 UI and Portable Refresh

Scope:

- close-button tray behavior, with normal minimize-to-taskbar behavior;
- tray icon left-click restore;
- simplified process network states;
- proxy handshake destination parsing for expanded process rows;
- portable folder and ZIP refresh.

Verification:

- `Build.ps1`: passed, `GhostLite.exe` 197,632 bytes;
- `Test.ps1`: 18 passed, 0 failed;
- `Package.ps1`: passed and refreshed both:
  - `source/dist/GhostLite-2.0.0-win-x64.zip`;
  - `portable/GhostLite-2.0.0-win-x64`;
  - `portable/GhostLite-2.0.0-win-x64.zip`;
- extracted `portable/GhostLite-2.0.0-win-x64.zip` to
  `source/artifacts/verify/portable-20260703-153935`;
- required files were present:
  - `GhostLite.exe`;
  - `Start-GhostLite.cmd`;
  - `runtime/ghost-proxifier/ghost-proxifier-amd64/ghost-proxifier.exe`;
  - `ghost_core_x64.dll`;
  - `ghost_core_x86.dll`;
  - `SHA256SUMS.txt`;
- every entry in `SHA256SUMS.txt` matched the extracted file content;
- verified ZIP size: 946,835 bytes.

Limitations:

- Antigravity GUI integration validation was requested after packaging, but the
  execution approval was rejected by the Codex environment due to usage-limit
  enforcement. No workaround was attempted. Current validation therefore covers
  build, tests, package integrity, and static log/parser risk checks, but not a
  fresh GUI launch of Antigravity for this exact package.

Behavior notes:

- Minimize now remains a normal taskbar minimize.
- Closing the window hides to tray only when the UI setting is enabled.
- Left-clicking the tray icon restores the window.
- Expanded child process rows use only four network states:
  `代理`, `直连`, `混合`, and `无活动`.
- The status column carries evidence such as recent proxy destinations parsed
  from `[Proxy] Handshake Request` log lines or direct external `IP:port`
  endpoints from the Windows TCP owner-PID table.
- Browser proxy-side hostnames can be shown when Ghost Proxifier logs them.
  Direct browser traffic remains IP-based unless a future browser-debugging
  integration is added.

## 2026-07-04 Startup Reliability Refresh

Scope:

- Antigravity role-specific injection without `Antigravity.exe --tree`;
- dedicated `language_server.exe` watcher and delayed NetworkService coverage;
- concurrent owned one-shot injection listeners;
- Unicode desktop process creation with inherited `GHOST_*` removal;
- one automatic retry when a newly launched Store Codex family exits early;
- stricter validation for stable core, successful proxy handshake, established
  direct TCP, application errors, and helper residue.

Verification:

- `Test.ps1`: `20` passed, `0` failed;
- final `GhostLite.exe`: `205,312` bytes;
- Antigravity result:
  `source/artifacts/validation/antigravity-20260704-151030-ghostlite`;
- Antigravity issues/warnings: `0` / `0`;
- stable core and `Handshake OK` observed;
- direct TCP samples/log lines, Windows Application events, and residue: `0`;
- live Codex takeover accepted three network roles, observed three proxy TCP
  connections, and reported no injection, access, elevation, direct, crash, or
  residue risk;
- portable ZIP: `949,796` bytes;
- the preceding 202,752-byte candidate was independently extracted to
  `source/artifacts/verify/portable-20260704-final`; all 15 hash entries matched
  and no `data` directory was included;
- `Package.ps1` regenerated the final 205,312-byte folder and ZIP successfully.

Remaining limitations:

- The automatic Store Codex cold-start retry cannot be exercised without
  terminating the Codex desktop process hosting this work. The retry is capped
  at one and the final unit suite passes, but a clean restart remains required
  for end-to-end timing confirmation.
- The final desktop benchmark was run before the 2,560-byte environment-launcher
  addition: 249 ms to window, 25.84 MB private memory, 39.46 MB working set,
  340 handles, and 11 threads. A repeat GUI benchmark was rejected by the Codex
  usage limit. Final build, package, and Antigravity integration were still
  verified on the 205,312-byte executable.
- Independent extraction and hash comparison for the final 205,312-byte ZIP was
  also rejected by the Codex usage limit. `SHA256SUMS.txt` was regenerated by
  `Package.ps1`, but that final archive still needs a separate extraction check.
