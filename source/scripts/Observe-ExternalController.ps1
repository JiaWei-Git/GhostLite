[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ControllerPath,
    [string]$AntigravityPath = (Join-Path $env:LOCALAPPDATA 'Programs\antigravity\Antigravity.exe'),
    [string]$ProxyEndpoint = '127.0.0.1:7890',
    [int]$DurationSeconds = 120,
    [int]$SampleIntervalSeconds = 1,
    [switch]$KeepTarget
)

$ErrorActionPreference = 'Stop'

function Split-Endpoint {
    param([string]$Endpoint)
    $separator = $Endpoint.LastIndexOf(':')
    if ($separator -le 0 -or $separator -eq ($Endpoint.Length - 1)) {
        throw "Endpoint must be host:port: $Endpoint"
    }
    [pscustomobject]@{
        Host = $Endpoint.Substring(0, $separator).Trim()
        Port = [int]$Endpoint.Substring($separator + 1)
    }
}

function Test-TcpEndpoint {
    param([string]$HostName, [int]$Port)
    $client = New-Object Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne(1500, $false)) {
            return $false
        }
        $client.EndConnect($async)
        return $true
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

function Get-TrackedProcessSnapshot {
    $filter = "Name='Antigravity.exe' OR Name='language_server.exe' OR Name='ghost-proxifier.exe' OR Name='msedgewebview2.exe' OR Name='conhost.exe'"
    $processes = @(Get-CimInstance Win32_Process -Filter $filter -ErrorAction SilentlyContinue)
    $windowMap = @{}
    foreach ($proc in @(Get-Process Antigravity,ghost-proxifier,msedgewebview2,language_server -ErrorAction SilentlyContinue)) {
        $windowMap[[int]$proc.Id] = [pscustomobject]@{
            Handle = $proc.MainWindowHandle.ToInt64()
            Title = $proc.MainWindowTitle
        }
    }
    foreach ($process in $processes) {
        $window = $windowMap[[int]$process.ProcessId]
        [pscustomobject]@{
            ProcessId = [int]$process.ProcessId
            ParentProcessId = [int]$process.ParentProcessId
            Name = $process.Name
            Path = $process.ExecutablePath
            CommandLine = $process.CommandLine
            MainWindowHandle = if ($window) { [int64]$window.Handle } else { 0 }
            MainWindowTitle = if ($window) { $window.Title } else { '' }
        }
    }
}

function Get-AntigravityFamilyMap {
    param([object[]]$Processes)
    $children = @{}
    foreach ($process in $Processes) {
        $processId = [int]$process.ProcessId
        $parentId = [int]$process.ParentProcessId
        if (-not $children.ContainsKey($parentId)) {
            $children[$parentId] = New-Object System.Collections.Generic.List[int]
        }
        $children[$parentId].Add($processId)
    }
    $family = @{}
    $queue = New-Object System.Collections.Generic.Queue[int]
    foreach ($process in $Processes) {
        if ($process.Name -eq 'Antigravity.exe') {
            $processId = [int]$process.ProcessId
            if (-not $family.ContainsKey($processId)) {
                $family[$processId] = $true
                $queue.Enqueue($processId)
            }
        }
    }
    while ($queue.Count -gt 0) {
        $current = $queue.Dequeue()
        if (-not $children.ContainsKey($current)) {
            continue
        }
        foreach ($childId in $children[$current]) {
            if (-not $family.ContainsKey($childId)) {
                $family[$childId] = $true
                $queue.Enqueue($childId)
            }
        }
    }
    return $family
}

function Get-TcpSnapshot {
    param([object[]]$Processes)
    $pidSet = @{}
    foreach ($process in $Processes) {
        $pidSet[[int]$process.ProcessId] = $true
    }
    if ($pidSet.Count -eq 0) {
        return @()
    }
    @(Get-NetTCPConnection -ErrorAction SilentlyContinue |
        Where-Object { $pidSet.ContainsKey([int]$_.OwningProcess) } |
        ForEach-Object {
            [pscustomobject]@{
                OwningProcess = [int]$_.OwningProcess
                State = $_.State.ToString()
                LocalAddress = $_.LocalAddress
                LocalPort = [int]$_.LocalPort
                RemoteAddress = $_.RemoteAddress
                RemotePort = [int]$_.RemotePort
            }
        })
}

function Get-CoreModuleSnapshot {
    param($FamilyMap)
    try {
        $lines = @(& tasklist.exe /m ghost_core_x64.dll /fo csv /nh 2>$null)
        if ($LASTEXITCODE -ne 0 -or $lines.Count -eq 0) {
            return @()
        }
        @($lines | ConvertFrom-Csv -Header ImageName,ProcessId,Modules | ForEach-Object {
            $processId = [int]$_.ProcessId
            if ($FamilyMap.ContainsKey($processId)) {
                [pscustomobject]@{
                    ImageName = $_.ImageName
                    ProcessId = $processId
                    Modules = $_.Modules
                }
            }
        })
    }
    catch {
        @()
    }
}

function Get-WindowsApplicationEvents {
    param([datetime]$StartTime)
    try {
        @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $StartTime } -ErrorAction SilentlyContinue |
            Where-Object {
                ($_.ProviderName -match 'Application Error|\.NET Runtime|Windows Error Reporting') -or
                ($_.Message -match 'Ghost Proxifier|ghost-proxifier|Antigravity|language_server')
            } |
            Select-Object TimeCreated, ProviderName, Id, LevelDisplayName, Message)
    }
    catch {
        @()
    }
}

function Stop-IsolatedAntigravity {
    foreach ($process in @(Get-Process Antigravity -ErrorAction SilentlyContinue)) {
        try {
            if ($process.MainWindowHandle -ne 0) {
                $null = $process.CloseMainWindow()
            }
        }
        catch { }
    }
    Start-Sleep -Seconds 2
    foreach ($process in @(Get-Process Antigravity -ErrorAction SilentlyContinue)) {
        try {
            if (-not $process.HasExited) {
                Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
            }
        }
        catch { }
    }
}

function Find-FirstEvidence {
    param(
        [object[]]$Samples,
        [object]$Endpoint
    )
    $firstAntigravityProcess = $null
    $firstAntigravityWindow = $null
    $firstProxyConnection = $null
    $firstDirectRemoteConnection = $null
    $firstCoreModule = $null

    foreach ($sample in $Samples) {
        foreach ($process in @($sample.processes)) {
            if (-not $firstAntigravityProcess -and $process.Name -eq 'Antigravity.exe') {
                $firstAntigravityProcess = [pscustomobject]@{
                    elapsedMs = $sample.elapsedMs
                    processId = $process.ProcessId
                    commandLine = $process.CommandLine
                }
            }
            if (-not $firstAntigravityWindow -and $process.Name -eq 'Antigravity.exe' -and $process.MainWindowHandle -ne 0) {
                $firstAntigravityWindow = [pscustomobject]@{
                    elapsedMs = $sample.elapsedMs
                    processId = $process.ProcessId
                    title = $process.MainWindowTitle
                }
            }
        }
        foreach ($connection in @($sample.tcpConnections)) {
            if (-not $firstProxyConnection -and
                $connection.RemoteAddress -eq $Endpoint.Host -and
                [int]$connection.RemotePort -eq $Endpoint.Port) {
                $firstProxyConnection = [pscustomobject]@{
                    elapsedMs = $sample.elapsedMs
                    owningProcess = $connection.OwningProcess
                    state = $connection.State
                    local = "$($connection.LocalAddress):$($connection.LocalPort)"
                    remote = "$($connection.RemoteAddress):$($connection.RemotePort)"
                }
            }
            if (-not $firstDirectRemoteConnection -and
                [int]$connection.RemotePort -gt 0 -and
                $connection.RemoteAddress -ne '0.0.0.0' -and
                $connection.RemoteAddress -ne '127.0.0.1' -and
                $connection.RemoteAddress -ne '::' -and
                $connection.RemoteAddress -ne '::1') {
                $firstDirectRemoteConnection = [pscustomobject]@{
                    elapsedMs = $sample.elapsedMs
                    owningProcess = $connection.OwningProcess
                    state = $connection.State
                    local = "$($connection.LocalAddress):$($connection.LocalPort)"
                    remote = "$($connection.RemoteAddress):$($connection.RemotePort)"
                }
            }
        }
        if (-not $firstCoreModule -and @($sample.coreModules).Count -gt 0) {
            $firstCoreModule = [pscustomobject]@{
                elapsedMs = $sample.elapsedMs
                modules = $sample.coreModules
            }
        }
    }

    [pscustomobject]@{
        firstAntigravityProcess = $firstAntigravityProcess
        firstAntigravityWindow = $firstAntigravityWindow
        firstProxyConnection = $firstProxyConnection
        firstDirectRemoteConnection = $firstDirectRemoteConnection
        firstCoreModule = $firstCoreModule
    }
}

$workspace = Split-Path -Parent $PSScriptRoot
$endpoint = Split-Endpoint $ProxyEndpoint
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$resultDir = Join-Path $workspace ("artifacts\validation\pro-observe-{0}" -f $timestamp)
New-Item -ItemType Directory -Path $resultDir -Force | Out-Null

$report = [ordered]@{
    mode = 'ExternalControllerObserve'
    startedAt = (Get-Date).ToString('o')
    controllerPath = $ControllerPath
    antigravityPath = $AntigravityPath
    proxyEndpoint = $ProxyEndpoint
    durationSeconds = $DurationSeconds
    proxyReachable = $false
    controllerStartupToWindowMs = $null
    controllerPid = $null
    issues = @()
    warnings = @()
    evidence = [ordered]@{}
}

$controller = $null
$startedLocal = Get-Date
try {
    if (-not (Test-Path -LiteralPath $ControllerPath)) {
        throw "Controller not found: $ControllerPath"
    }
    if (-not (Test-Path -LiteralPath $AntigravityPath)) {
        throw "Antigravity not found: $AntigravityPath"
    }
    if (@(Get-Process Antigravity -ErrorAction SilentlyContinue).Count -gt 0) {
        $report.issues += 'Existing Antigravity.exe process found before validation.'
        throw 'Close existing Antigravity.exe before observation.'
    }

    $report.proxyReachable = Test-TcpEndpoint -HostName $endpoint.Host -Port $endpoint.Port
    if (-not $report.proxyReachable) {
        $report.issues += 'Proxy endpoint was not reachable at validation start.'
    }

    $controllerWatch = [Diagnostics.Stopwatch]::StartNew()
    $controller = Start-Process -FilePath $ControllerPath -WorkingDirectory (Split-Path -Parent $ControllerPath) -PassThru
    $report.controllerPid = [int]$controller.Id
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    do {
        Start-Sleep -Milliseconds 100
        $controller.Refresh()
    } while ($controller.MainWindowHandle -eq 0 -and -not $controller.HasExited -and [DateTime]::UtcNow -lt $deadline)
    $controllerWatch.Stop()
    if ($controller.MainWindowHandle -ne 0) {
        $report.controllerStartupToWindowMs = $controllerWatch.ElapsedMilliseconds
        $report.evidence.controllerWindowTitle = $controller.MainWindowTitle
    }
    else {
        $report.issues += 'Controller did not create a main window.'
    }

    Write-Host 'READY: use the external controller to launch/inject Antigravity now.'
    $samples = New-Object System.Collections.Generic.List[object]
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $end = [DateTime]::UtcNow.AddSeconds($DurationSeconds)
    while ([DateTime]::UtcNow -lt $end) {
        $allProcesses = @(Get-TrackedProcessSnapshot)
        $familyMap = Get-AntigravityFamilyMap -Processes $allProcesses
        $familyProcesses = @($allProcesses | Where-Object { $familyMap.ContainsKey([int]$_.ProcessId) })
        $processes = @($allProcesses | Where-Object {
            $familyMap.ContainsKey([int]$_.ProcessId) -or
            ([string]$_.Path).Equals($ControllerPath, [StringComparison]::OrdinalIgnoreCase) -or
            $_.Name -eq 'msedgewebview2.exe'
        })
        $samples.Add([pscustomobject]@{
            elapsedMs = [int]$watch.ElapsedMilliseconds
            capturedAt = (Get-Date).ToString('o')
            processes = $processes
            tcpConnections = @(Get-TcpSnapshot -Processes $familyProcesses)
            coreModules = @(Get-CoreModuleSnapshot -FamilyMap $familyMap)
        })
        Start-Sleep -Seconds ([Math]::Max(1, $SampleIntervalSeconds))
    }
    $samples | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $resultDir 'samples.json') -Encoding UTF8

    $evidence = Find-FirstEvidence -Samples $samples -Endpoint $endpoint
    if (-not $evidence.firstAntigravityProcess) {
        $report.issues += 'No Antigravity.exe process was observed during the window.'
    }
    if (-not $evidence.firstCoreModule) {
        $report.issues += 'No ghost_core_x64.dll module was observed in the Antigravity family.'
    }
    if (-not $evidence.firstProxyConnection) {
        $report.issues += "No Antigravity-family TCP connection to $ProxyEndpoint was observed."
    }
    if ($evidence.firstDirectRemoteConnection) {
        $report.warnings += 'Antigravity family made at least one direct external connection during observation.'
    }
    if (-not $evidence.firstAntigravityWindow) {
        $report.warnings += 'No Antigravity main window was observed.'
    }

    $events = @(Get-WindowsApplicationEvents -StartTime $startedLocal)
    $events | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $resultDir 'windows-application-events.json') -Encoding UTF8
    if ($events.Count -gt 0) {
        $report.warnings += "Windows Application log contained $($events.Count) matching event(s)."
    }

    $report.evidence.firstAntigravityProcess = $evidence.firstAntigravityProcess
    $report.evidence.firstAntigravityWindow = $evidence.firstAntigravityWindow
    $report.evidence.firstProxyConnection = $evidence.firstProxyConnection
    $report.evidence.firstDirectRemoteConnection = $evidence.firstDirectRemoteConnection
    $report.evidence.firstCoreModule = $evidence.firstCoreModule
    $report.evidence.windowsApplicationEventCount = $events.Count
}
finally {
    if ($controller -and -not $controller.HasExited) {
        try { $null = $controller.CloseMainWindow() } catch { }
        try {
            if (-not $controller.WaitForExit(5000)) {
                Stop-Process -Id $controller.Id -Force -ErrorAction SilentlyContinue
            }
        }
        catch { }
    }
    if (-not $KeepTarget) {
        Stop-IsolatedAntigravity
    }
}

$report.finishedAt = (Get-Date).ToString('o')
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $resultDir 'report.json') -Encoding UTF8
$summary = @(
    "Mode: ExternalControllerObserve",
    "Result directory: $resultDir",
    "Controller startup to window ms: $($report.controllerStartupToWindowMs)",
    "Proxy reachable: $($report.proxyReachable)",
    "Issues: $($report.issues.Count)",
    "Warnings: $($report.warnings.Count)"
)
$summary | Set-Content -LiteralPath (Join-Path $resultDir 'summary.txt') -Encoding UTF8
$summary | ForEach-Object { Write-Host $_ }

if ($report.issues.Count -gt 0) {
    Write-Error ("External controller observation failed. See {0}" -f (Join-Path $resultDir 'report.json'))
}
