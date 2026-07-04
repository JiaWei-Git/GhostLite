[CmdletBinding()]
param(
    [switch]$StartCodex,
    [switch]$Wait
)

$ErrorActionPreference = 'Stop'
$sourceRoot = Split-Path -Parent $PSScriptRoot
$projectRoot = Split-Path -Parent $sourceRoot
$reference = Join-Path $projectRoot 'reference\GhostLite-1.0.0-win-x64'
$stage = Join-Path $sourceRoot 'artifacts\run\GhostLite'
$runtime = Join-Path $stage 'runtime\ghost-proxifier\ghost-proxifier-amd64'

if (-not (Test-Path -LiteralPath $reference)) {
    throw "Reference runtime not found: $reference"
}

& (Join-Path $PSScriptRoot 'Build.ps1')
New-Item -ItemType Directory -Path $stage -Force | Out-Null
if (-not (Test-Path -LiteralPath $runtime)) {
    New-Item -ItemType Directory -Path (Split-Path -Parent $runtime) -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $reference 'runtime\ghost-proxifier\ghost-proxifier-amd64') `
        -Destination $runtime -Recurse
}
Copy-Item -LiteralPath (Join-Path $sourceRoot 'artifacts\build\GhostLite.exe') `
    -Destination (Join-Path $stage 'GhostLite.exe') -Force

$arguments = if ($StartCodex) { '--start-codex' } else { '' }
$process = Start-Process -FilePath (Join-Path $stage 'GhostLite.exe') `
    -WorkingDirectory $stage -ArgumentList $arguments -PassThru
Write-Host ("Source run started: PID {0}" -f $process.Id)
Write-Host ("Entry: {0}" -f (Join-Path $stage 'GhostLite.exe'))
if ($Wait) {
    $process.WaitForExit()
    exit $process.ExitCode
}

