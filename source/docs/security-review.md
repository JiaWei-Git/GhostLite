# Security And Risk Review

## Release Gate

Opening Ghost Lite and Antigravity is not sufficient evidence. Final validation
must retain and inspect:

- `data/GhostLite.log` and `data/GhostLite-crash.log` if present;
- watcher and one-shot CLI exit codes;
- every `Injection failed`, `access denied`, `code N`, `Error`, and exception;
- `stable core initialized` and at least one successful proxy handshake;
- duplicate injection submissions and unexpected privilege elevation attempts;
- Ghost Lite, Ghost Proxifier, and isolated Antigravity process residue;
- Windows Application event errors during the validation window.

## Known Trust Boundaries

- Ghost Proxifier performs DLL injection and Winsock API hooks. Endpoint security
  software can block it, and a target update can make injection unstable.
- Runtime binaries are currently unsigned. `SHA256SUMS.txt` detects package
  modification but does not establish publisher identity.
- The six bundled runtime binaries were compared by SHA-256 with the official
  Ghost Proxifier 2.0 GitHub release; all six matched exactly.
- UDP statistics on loopback port 45002 have no authentication. Ghost Lite
  filters reports to active target-family PIDs, but a malicious local process
  can still spoof a valid PID.
- `config.json` and logs are writable beside the portable executable. Anyone
  who can modify that folder can redirect proxied traffic or alter evidence.
- Full core logs can contain destination domains and local executable paths.
  Logs are local and rotate at 2 MB, but they should still be treated as
  sensitive diagnostic data.
- Upstream 2.0 uses narrow-path operations in parts of its injector/config code.
  Non-ASCII runtime paths require explicit integration testing and remain a
  release risk until the upstream runtime is rebuilt with verified wide-path
  handling.
- Upstream injection requests `PROCESS_ALL_ACCESS` and may invoke a launcher
  with the Windows `runas` verb after access denial. Unexpected elevation or
  repeated access-denied retries fail the final validation review.
- Packaged Codex does not use the upstream name/tree watcher. Ghost Lite first
  verifies the final NTFS package path, reads the process role, tests access,
  and skips protected processes without invoking the CLI. Only the main
  process, Chromium network service, and app-server are eligible.
- Antigravity does not use the upstream tree watcher. Only
  `language_server.exe` and Chromium NetworkService are injected; main, GPU,
  renderer, audio, console, and Node helpers are excluded.
- Desktop targets receive a freshly built Unicode environment block with all
  inherited `GHOST_*` variables removed. This prevents an old controller's
  `GHOST_LOG_PORT` or proxy endpoint from silently overriding the package-local
  `ghost_config.ini`.
- Microsoft Store packages may be registered under one WindowsApps root while
  the running image resolves through another moved/junctioned WindowsApps root.
  Package boundary checks use final file-handle paths so junction aliases
  cannot cause false rejection or broaden the accepted path.
- `ALL APPLICATION PACKAGES` read/execute permission is applied at runtime
  because archive extraction does not preserve NTFS ACLs. `Package.ps1` also
  pre-grants it on the promoted workspace `portable\` folder. If Windows denies
  ACL changes on the bundled runtime, Ghost Lite stages a runtime copy under
  `data\runtime\...` owned by the current user and applies the AppContainer
  rule there before Store-target injection.

## Validation Outcome

Antigravity validation evidence and unresolved findings are tracked in
`docs/validation-antigravity.md`. A run is not accepted if it only proves that
windows opened; it must also review logs, errors, process residue, and proxy
activity.

Codex evidence and the remaining fresh-launch check are tracked in
`docs/validation-codex.md`.
