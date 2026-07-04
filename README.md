# Ghost Lite

Ghost Lite is a small Windows GUI controller for the open-source Ghost
Proxifier runtime. It helps selected desktop applications, Microsoft Store
Codex, and Antigravity route their network traffic through a local proxy while
keeping the GUI itself lightweight and maintainable.

The GUI does not implement DLL injection, Winsock hooks, DNS handling, or HTTP
CONNECT. Those pieces come from Ghost Proxifier.

## Download And Use

Use the GitHub release asset:

```text
GhostLite-2.0.0-win-x64.zip
```

Extract the whole folder to a writable location and run:

```text
Start-GhostLite.cmd
```

Requirements:

- 64-bit Windows 10 or Windows 11
- Microsoft .NET Framework 4.8
- a local HTTP or mixed proxy, for example `127.0.0.1:7890`

## Source Layout

- `source/`: active source tree for future development.
- `source/src/`: .NET Framework 4.8 WinForms product source.
- `source/tests/`: dependency-free test harness.
- `source/scripts/`: build, test, package, benchmark, and validation scripts.
- `source/third_party/ghost-proxifier/`: pinned upstream Ghost Proxifier source
  used for audit/reference.
- `source/docs/`: architecture, validation, package, and security notes.
- `portable/`: local generated portable build, ignored by Git.
- `reference/`: local audit/comparison input, ignored by Git.

## Build And Test

Run from the repository root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\source\scripts\Build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\source\scripts\Test.ps1
```

During this release, `Test.ps1` reported:

```text
21 passed, 0 failed
```

The bare compiler output under `source/artifacts/build/` is not the daily-use
package because it does not contain the runtime folder. Use the release ZIP for
normal use.

## Continue Development

For Codex or another development machine:

```powershell
git clone <this-repository-url>
cd GhostLite
powershell -NoProfile -ExecutionPolicy Bypass -File .\source\scripts\Test.ps1
```

Project rules and architecture boundaries are in `AGENTS.md`. The active
mainline is always `source/`; generated files are not authoritative.

Packaging expects the Ghost Proxifier runtime binaries. The published release
ZIP already contains them. The source repository keeps the upstream source and
license, while generated portable binaries are distributed as release assets.
On a clean clone, `source\scripts\Package.ps1` accepts `-RuntimeSource` pointing
to an extracted release `runtime` folder or a `ghost-proxifier-amd64` folder.

## Runtime Source And License

Ghost Proxifier:

- upstream repository: `https://github.com/liliBestCoder/ghost-proxifier`
- pinned source: tag `2.0`, commit
  `b17bdf5cd3ab930f06a6b3cf9322526963897229`
- license: MIT

The runtime binaries bundled in the release were compared against the upstream
2.0 release by SHA-256 during validation. The upstream license is included in
the portable package at `LICENSES/Ghost-Proxifier-MIT.txt`.

Ghost Lite itself is released under the MIT License. See `LICENSE`.

## Release 2.0.0

Main validation records:

- `source/docs/validation-package.md`
- `source/docs/validation-codex.md`
- `source/docs/validation-antigravity.md`
- `source/docs/security-review.md`

Portable release asset:

- file: `GhostLite-2.0.0-win-x64.zip`
- SHA-256:
  `cd580b238a15b96950455c9e55517431edfab27d0066a7e77b2f2cf69324ddc2`
