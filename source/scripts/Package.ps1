[CmdletBinding()]
param(
    [string]$RuntimeSource
)

$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path -LiteralPath (Join-Path $workspace 'src\GhostLite'))) {
    throw "Cannot find source root from $PSScriptRoot"
}
$projectRoot = if ((Split-Path -Leaf $workspace) -eq 'source') {
    Split-Path -Parent $workspace
} else {
    $workspace
}
& (Join-Path $PSScriptRoot 'Test.ps1')

$name = 'GhostLite-2.0.0-win-x64'
$packageRoot = Join-Path $workspace 'artifacts\package'
$stage = Join-Path $packageRoot $name
$dist = Join-Path $workspace 'dist'
function Invoke-IcaclsGrant {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Grant
    )

    $output = & icacls $Path /grant $Grant 2>&1
    if ($LASTEXITCODE -ne 0) {
        $text = ($output | Out-String).Trim()
        throw "Failed to grant AppContainer runtime access on $Path. $text"
    }
}

function Resolve-RuntimeSource {
    param([string]$Source)

    if (-not [string]::IsNullOrWhiteSpace($Source)) {
        $resolved = [IO.Path]::GetFullPath($Source)
        if (Test-Path -LiteralPath (Join-Path $resolved 'ghost-proxifier.exe')) {
            return @{
                Mode = 'Leaf'
                Path = $resolved
            }
        }
        if (Test-Path -LiteralPath (Join-Path $resolved 'ghost-proxifier\ghost-proxifier-amd64\ghost-proxifier.exe')) {
            return @{
                Mode = 'RuntimeTree'
                Path = $resolved
            }
        }
        throw "RuntimeSource must point to a runtime tree or ghost-proxifier-amd64 folder: $resolved"
    }

    $reference = Join-Path $projectRoot 'reference\GhostLite-1.0.0-win-x64'
    if (-not (Test-Path -LiteralPath $reference)) {
        $reference = Join-Path $workspace 'GhostLite-1.0.0-win-x64'
    }
    if (Test-Path -LiteralPath (Join-Path $reference 'runtime\ghost-proxifier\ghost-proxifier-amd64\ghost-proxifier.exe')) {
        return @{
            Mode = 'PackageRoot'
            Path = $reference
        }
    }

    throw "Reference runtime not found. Pass -RuntimeSource with either an extracted runtime folder or a ghost-proxifier-amd64 folder."
}

$runtime = Resolve-RuntimeSource -Source $RuntimeSource

function Grant-AppContainerRuntimeAccess {
    param([Parameter(Mandatory=$true)][string]$PackagePath)

    $runtimePath = Join-Path $PackagePath 'runtime\ghost-proxifier\ghost-proxifier-amd64'
    if (-not (Test-Path -LiteralPath $runtimePath)) {
        throw "Runtime path not found for ACL grant: $runtimePath"
    }

    Invoke-IcaclsGrant -Path $runtimePath -Grant '*S-1-15-2-1:(OI)(CI)(RX)'
    foreach ($fileName in @('ghost_core_x64.dll', 'ghost_core_x86.dll')) {
        Invoke-IcaclsGrant -Path (Join-Path $runtimePath $fileName) -Grant '*S-1-15-2-1:(RX)'
    }
}

if (Test-Path -LiteralPath $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
New-Item -ItemType Directory -Path $stage | Out-Null
New-Item -ItemType Directory -Path (Join-Path $stage 'LICENSES') | Out-Null
New-Item -ItemType Directory -Path $dist -Force | Out-Null

Copy-Item -LiteralPath (Join-Path $workspace 'artifacts\build\GhostLite.exe') -Destination $stage
if ($runtime.Mode -eq 'PackageRoot') {
    Copy-Item -LiteralPath (Join-Path $runtime.Path 'runtime') -Destination $stage -Recurse
} elseif ($runtime.Mode -eq 'RuntimeTree') {
    Copy-Item -LiteralPath $runtime.Path -Destination $stage -Recurse
} else {
    $runtimeDestination = Join-Path $stage 'runtime\ghost-proxifier\ghost-proxifier-amd64'
    New-Item -ItemType Directory -Path $runtimeDestination -Force | Out-Null
    Copy-Item -Path (Join-Path $runtime.Path '*') -Destination $runtimeDestination -Recurse
}
Copy-Item -LiteralPath (Join-Path $workspace 'README.md') -Destination $stage
Copy-Item -LiteralPath (Join-Path $workspace 'docs\README-PORTABLE.txt') -Destination $stage
Copy-Item -LiteralPath (Join-Path $workspace 'docs\THIRD_PARTY_NOTICES.txt') -Destination $stage
Copy-Item -LiteralPath (Join-Path $workspace 'third_party\ghost-proxifier\LICENSE') -Destination (Join-Path $stage 'LICENSES\Ghost-Proxifier-MIT.txt')

Set-Content -LiteralPath (Join-Path $stage 'VERSION') -Value '2.0.0' -Encoding Ascii
@'
@echo off
setlocal
cd /d "%~dp0"
if not exist "%~dp0GhostLite.exe" (
  echo GhostLite.exe is missing.
  pause
  exit /b 1
)
if not exist "%~dp0runtime\ghost-proxifier\ghost-proxifier-amd64\ghost-proxifier.exe" (
  echo Ghost Proxifier runtime is missing.
  pause
  exit /b 1
)
start "" "%~dp0GhostLite.exe"
endlocal
'@ | Set-Content -LiteralPath (Join-Path $stage 'Start-GhostLite.cmd') -Encoding Ascii

Grant-AppContainerRuntimeAccess -PackagePath $stage

$hashLines = Get-ChildItem -LiteralPath $stage -Recurse -File |
    Where-Object { $_.Name -ne 'SHA256SUMS.txt' } |
    Sort-Object FullName |
    ForEach-Object {
        $relative = $_.FullName.Substring($stage.Length + 1)
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $relative"
    }
$hashLines | Set-Content -LiteralPath (Join-Path $stage 'SHA256SUMS.txt') -Encoding Ascii

$zip = Join-Path $dist ($name + '.zip')
if (Test-Path -LiteralPath $zip) {
    Remove-Item -LiteralPath $zip -Force
}
Compress-Archive -LiteralPath $stage -DestinationPath $zip -CompressionLevel Optimal
Write-Host "Packaged $zip"

$portableRoot = Join-Path $projectRoot 'portable'
$portableStage = Join-Path $portableRoot $name
$portableZip = Join-Path $portableRoot ($name + '.zip')
New-Item -ItemType Directory -Path $portableRoot -Force | Out-Null
if (Test-Path -LiteralPath $portableStage) {
    Remove-Item -LiteralPath $portableStage -Recurse -Force
}
if (Test-Path -LiteralPath $portableZip) {
    Remove-Item -LiteralPath $portableZip -Force
}
Copy-Item -LiteralPath $stage -Destination $portableRoot -Recurse
Grant-AppContainerRuntimeAccess -PackagePath $portableStage
Copy-Item -LiteralPath $zip -Destination $portableZip
Write-Host "Portable folder $portableStage"
Write-Host "Portable zip $portableZip"
