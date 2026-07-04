[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RuntimeSource,

    [string]$PreviousControllerPath,

    [int]$ObservationSeconds = 15,

    [switch]$NoKeepControllerRunning
)

$ErrorActionPreference = 'Stop'
$sourceRoot = Split-Path -Parent $PSScriptRoot
$validationRoot = [IO.Path]::GetFullPath((Join-Path $sourceRoot 'artifacts\validation'))
$stage = [IO.Path]::GetFullPath((Join-Path $validationRoot 'codex-live'))
$runtimeDestination = Join-Path $stage 'runtime\ghost-proxifier\ghost-proxifier-amd64'
$resultPath = Join-Path $validationRoot 'codex-live-result.json'

if (-not $stage.StartsWith($validationRoot, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Unsafe validation stage: $stage"
}
if (-not (Test-Path -LiteralPath (Join-Path $RuntimeSource 'ghost-proxifier.exe'))) {
    throw "Ghost Proxifier runtime not found: $RuntimeSource"
}

& (Join-Path $PSScriptRoot 'Test.ps1')

if ($PreviousControllerPath) {
    $expected = [IO.Path]::GetFullPath($PreviousControllerPath)
    $previous = Get-Process -Name GhostLite -ErrorAction SilentlyContinue | Where-Object {
        try { [IO.Path]::GetFullPath($_.Path) -eq $expected } catch { $false }
    }
    foreach ($process in $previous) {
        if (-not $process.CloseMainWindow()) {
            throw "Previous controller has no closeable main window: PID $($process.Id)"
        }
        if (-not $process.WaitForExit(5000)) {
            throw "Previous controller did not exit cleanly: PID $($process.Id)"
        }
    }
}

if (Test-Path -LiteralPath $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
New-Item -ItemType Directory -Path (Split-Path -Parent $runtimeDestination) -Force | Out-Null
Copy-Item -LiteralPath $RuntimeSource -Destination $runtimeDestination -Recurse
Copy-Item -LiteralPath (Join-Path $sourceRoot 'artifacts\build\GhostLite.exe') `
    -Destination (Join-Path $stage 'GhostLite.exe')

$startedAt = Get-Date
$durationMs = [Math]::Max(5000, $ObservationSeconds * 1000)
$integration = Start-Process -FilePath (Join-Path $stage 'GhostLite.exe') `
    -WorkingDirectory $stage `
    -ArgumentList @('--integration-codex-existing', $durationMs) `
    -PassThru
if (-not $integration.WaitForExit($durationMs + 10000)) {
    throw 'Codex integration controller did not exit on schedule.'
}

$logPath = Join-Path $stage 'data\GhostLite.log'
if (-not (Test-Path -LiteralPath $logPath)) {
    throw "Integration log was not created: $logPath"
}
$lines = Get-Content -LiteralPath $logPath -Encoding UTF8
$riskLines = @($lines | Where-Object {
    $_ -match '(?i)(Injection failed|access denied|retrying elevated|without a parseable result|Direct external TCP|scan failed|module check failed)'
})
$applicationErrors = @(Get-WinEvent -FilterHashtable @{
    LogName = 'Application'
    StartTime = $startedAt
    Level = 1, 2, 3
} -ErrorAction SilentlyContinue | Where-Object {
    $_.Message -match '(?i)(Codex|GhostLite|ghost-proxifier)'
})
$residue = @(Get-Process -Name 'ghost-proxifier' -ErrorAction SilentlyContinue | Where-Object {
    try { $_.Path.StartsWith($stage, [StringComparison]::OrdinalIgnoreCase) } catch { $false }
})

$result = [ordered]@{
    measuredAt = (Get-Date).ToString('o')
    sourceExecutableBytes = (Get-Item -LiteralPath (Join-Path $stage 'GhostLite.exe')).Length
    packagedAccepted = @($lines | Select-String 'Packaged network process accepted').Count
    packagedHelpersSkipped = @($lines | Select-String 'Packaged helper skipped').Count
    alreadyLoaded = @($lines | Select-String 'already contains ghost_core_x64.dll').Count
    coreStatsActive = @($lines | Select-String 'Core stats active').Count
    proxyTcpObserved = @($lines | Select-String 'Proxy TCP observed').Count
    injectionFailures = @($lines | Select-String 'Injection failed').Count
    accessDenied = @($lines | Select-String 'access denied').Count
    elevationRetries = @($lines | Select-String 'retrying elevated').Count
    directExternalWarnings = @($lines | Select-String 'Direct external TCP').Count
    riskLines = $riskLines
    applicationErrorCount = $applicationErrors.Count
    helperResidueCount = $residue.Count
    crashLogPresent = Test-Path -LiteralPath (Join-Path $stage 'data\GhostLite-crash.log')
}
$result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $resultPath -Encoding UTF8

if (-not $NoKeepControllerRunning) {
    $live = Start-Process -FilePath (Join-Path $stage 'GhostLite.exe') `
        -WorkingDirectory $stage -ArgumentList '--start-codex' -PassThru
    Start-Sleep -Seconds 2
    $live.Refresh()
    if ($live.HasExited) {
        throw "Replacement source controller exited early with code $($live.ExitCode)."
    }
    Write-Host ("Replacement source controller running: PID {0}" -f $live.Id)
}

$result | Format-List
Write-Host ("Validation result: {0}" -f $resultPath)
if ($riskLines.Count -gt 0 -or $applicationErrors.Count -gt 0 -or
    $residue.Count -gt 0 -or $result.crashLogPresent) {
    throw 'Codex integration validation found unresolved risk evidence.'
}
