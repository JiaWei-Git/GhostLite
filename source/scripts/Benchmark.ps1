[CmdletBinding()]
param(
    [int]$IdleSeconds = 3
)

$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path -LiteralPath (Join-Path $workspace 'src\GhostLite'))) {
    throw "Cannot find source root from $PSScriptRoot"
}
$stage = Join-Path $workspace 'artifacts\package\GhostLite-2.0.0-win-x64'
& (Join-Path $PSScriptRoot 'Package.ps1')
$data = Join-Path $stage 'data'
if (Test-Path -LiteralPath $data) {
    Remove-Item -LiteralPath $data -Recurse -Force
}

$resultDir = Join-Path $workspace 'artifacts\benchmark'
New-Item -ItemType Directory -Path $resultDir -Force | Out-Null
$watch = [Diagnostics.Stopwatch]::StartNew()
$process = Start-Process -FilePath (Join-Path $stage 'GhostLite.exe') -WorkingDirectory $stage -PassThru
try {
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    do {
        Start-Sleep -Milliseconds 50
        $process.Refresh()
    } while ($process.MainWindowHandle -eq 0 -and -not $process.HasExited -and [DateTime]::UtcNow -lt $deadline)
    $watch.Stop()
    if ($process.HasExited -or $process.MainWindowHandle -eq 0) {
        throw 'GhostLite did not create a main window within 10 seconds.'
    }
    if ($process.MainWindowTitle -ne 'Ghost Lite - process proxy controller') {
        throw "Unexpected main window: '$($process.MainWindowTitle)'"
    }
    Start-Sleep -Seconds $IdleSeconds
    $process.Refresh()
    $crashLog = Join-Path $data 'GhostLite-crash.log'
    if (Test-Path -LiteralPath $crashLog) {
        throw "GhostLite wrote a crash log: $crashLog"
    }
    $result = [ordered]@{
        measuredAt = [DateTime]::UtcNow.ToString('o')
        startupToWindowMs = $watch.ElapsedMilliseconds
        privateMemoryMB = [math]::Round($process.PrivateMemorySize64 / 1MB, 2)
        workingSetMB = [math]::Round($process.WorkingSet64 / 1MB, 2)
        handles = $process.HandleCount
        threads = $process.Threads.Count
        executableBytes = (Get-Item -LiteralPath (Join-Path $stage 'GhostLite.exe')).Length
        idleSeconds = $IdleSeconds
    }
    $result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $resultDir 'GhostLite-2.0.0.json') -Encoding UTF8
    $result | Format-List
}
finally {
    if (-not $process.HasExited) {
        $null = $process.CloseMainWindow()
        if (-not $process.WaitForExit(3000)) {
            $process.Kill()
            $process.WaitForExit()
        }
    }
    $process.Dispose()
}
