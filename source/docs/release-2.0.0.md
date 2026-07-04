# Ghost Lite 2.0.0

Ghost Lite 2.0.0 is a lightweight Windows GUI controller for the open-source
Ghost Proxifier runtime. It focuses on process-scoped proxy control for
Antigravity, Microsoft Store Codex, and ordinary desktop applications.

## Download

Use the release asset:

```text
GhostLite-2.0.0-win-x64.zip
```

SHA-256:

```text
cd580b238a15b96950455c9e55517431edfab27d0066a7e77b2f2cf69324ddc2
```

Extract the whole archive to a writable folder and run:

```text
Start-GhostLite.cmd
```

## What's Included

- .NET Framework 4.8 WinForms controller.
- Pinned Ghost Proxifier 2.0 runtime binaries.
- Microsoft Store Codex AUMID launch and role-filtered process coverage.
- Antigravity role-specific coverage for `language_server.exe` and Chromium
  NetworkService.
- Duplicate-launch prevention for already-running targets.
- Expandable process rows with proxy/direct/no-activity status.
- Close-to-tray option and left-click tray restore.
- Runtime ACL handling for Microsoft Store/AppContainer processes.

## Runtime Source

Network hooks and injection are provided by Ghost Proxifier:

- upstream: `https://github.com/liliBestCoder/ghost-proxifier`
- pin: tag `2.0`, commit `b17bdf5cd3ab930f06a6b3cf9322526963897229`
- license: MIT

The Ghost Lite GUI does not contain Ghost Proxifier Pro binaries or licensing
code.

## Validation

Release validation completed on 2026-07-04:

- test suite: `21 passed, 0 failed`
- final executable: `208,896` bytes
- final portable ZIP: `950,893` bytes
- ZIP extraction/hash verification: `15/15` entries matched
- Codex `监听/启动` portable validation: 0 unauthorized failures, 0 launch
  failures, 3 proxy TCP observations, 0 risk lines
- Antigravity validation: stable core initialization, proxy handshake, no
  direct external TCP evidence, no helper residue

Detailed records are in:

- `source/docs/validation-package.md`
- `source/docs/validation-codex.md`
- `source/docs/validation-antigravity.md`
- `source/docs/security-review.md`

## Known Limitation

The capped one-time automatic retry for a fresh Microsoft Store Codex family
cannot be end-to-end validated without closing the Codex desktop session that
hosted development. Live takeover, role filtering, proxy evidence, and duplicate
prevention were validated.
