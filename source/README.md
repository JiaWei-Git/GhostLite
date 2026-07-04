# Ghost Lite Source

This is the active development tree for Ghost Lite 2.0. The repository root
contains the public README and project rules; this folder contains the product
source, tests, scripts, docs, and pinned third-party source.

## Requirements

- 64-bit Windows 10 or Windows 11
- Microsoft .NET Framework 4.8
- in-box .NET Framework C# compiler:
  `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`

No NuGet restore is required for the product or tests.

## Build And Test

From `source/`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Test.ps1
```

From the repository root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\source\scripts\Build.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\source\scripts\Test.ps1
```

`source/artifacts/build/GhostLite.exe` is only the compiler output. Do not run
it directly as a product package because it has no runtime directory beside it.

## Run During Development

Use the staging script when the local runtime reference is present:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Run.ps1 -StartCodex
```

The staged run folder is `artifacts/run/GhostLite`. It is local state and is
ignored by Git.

## Package

Release packaging is done with:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Package.ps1
```

On a clean clone, pass a runtime source from an extracted release package or an
official Ghost Proxifier runtime folder:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Package.ps1 -RuntimeSource C:\Path\To\runtime
```

The generated portable folder and ZIP are intentionally ignored by Git. Publish
the ZIP as a GitHub Release asset instead of committing it.

## Runtime Boundary

Ghost Lite is a C# controller. It does not implement process injection or
network hooks. Those are supplied by Ghost Proxifier:

- upstream: `https://github.com/liliBestCoder/ghost-proxifier`
- pin: tag `2.0`, commit `b17bdf5cd3ab930f06a6b3cf9322526963897229`
- license: MIT

The upstream source is kept under `third_party/ghost-proxifier` for audit and
reference. Runtime binaries are distributed through the portable release asset.

## Validation Notes

Important release records:

- `docs/architecture.md`
- `docs/security-review.md`
- `docs/validation-package.md`
- `docs/validation-codex.md`
- `docs/validation-antigravity.md`
