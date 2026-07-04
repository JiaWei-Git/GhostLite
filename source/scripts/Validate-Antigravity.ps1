[CmdletBinding()]
param(
    [ValidateSet('GhostLite', 'DirectBaseline')]
    [string]$Mode = 'GhostLite',

    [string]$AntigravityPath = (Join-Path $env:LOCALAPPDATA 'Programs\antigravity\Antigravity.exe'),

    [string]$ProxyEndpoint = '127.0.0.1:7890',

    [int]$DurationSeconds = 60,

    [int]$SampleIntervalSeconds = 2,

    [string]$LaunchArguments = '',

    [switch]$SkipPackage,

    [switch]$KeepTarget
)

$ErrorActionPreference = 'Stop'

function Resolve-GhostWorkspace {
    $workspace = Split-Path -Parent $PSScriptRoot
    if (-not (Test-Path -LiteralPath (Join-Path $workspace 'src\GhostLite'))) {
        throw "Cannot find source root from $PSScriptRoot"
    }
    $projectRoot = if ((Split-Path -Leaf $workspace) -eq 'source') {
        Split-Path -Parent $workspace
    } else {
        $workspace
    }
    [pscustomobject]@{
        SourceRoot = $workspace
        ProjectRoot = $projectRoot
    }
}

function Split-Endpoint {
    param([string]$Endpoint)
    $separator = $Endpoint.LastIndexOf(':')
    if ($separator -le 0 -or $separator -eq ($Endpoint.Length - 1)) {
        throw "Endpoint must be host:port: $Endpoint"
    }
    $hostName = $Endpoint.Substring(0, $separator).Trim()
    $port = [int]$Endpoint.Substring($separator + 1)
    if ($hostName.Length -eq 0 -or $port -lt 1 -or $port -gt 65535) {
        throw "Endpoint must be host:port: $Endpoint"
    }
    [pscustomobject]@{
        Host = $hostName
        Port = $port
    }
}

function Test-TcpEndpoint {
    param(
        [string]$HostName,
        [int]$Port,
        [int]$TimeoutMilliseconds = 1500
    )
    $client = New-Object Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne($TimeoutMilliseconds, $false)) {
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
    $filter = "Name='Antigravity.exe' OR Name='language_server.exe' OR Name='GhostLite.exe' OR Name='ghost-proxifier.exe' OR Name='conhost.exe'"
    $processes = @(Get-CimInstance Win32_Process -Filter $filter -ErrorAction SilentlyContinue)
    $windowMap = @{}
    foreach ($proc in @(Get-Process Antigravity,GhostLite,ghost-proxifier,language_server -ErrorAction SilentlyContinue)) {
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

function Get-CoreModuleSnapshot {
    try {
        $lines = @(& tasklist.exe /m ghost_core_x64.dll /fo csv /nh 2>$null)
        if ($LASTEXITCODE -ne 0 -or $lines.Count -eq 0) {
            return @()
        }
        @($lines | ConvertFrom-Csv -Header ImageName,Pid,Modules | ForEach-Object {
            [pscustomobject]@{
                ImageName = $_.ImageName
                Pid = [int]$_.Pid
                Modules = $_.Modules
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
                ($_.Message -match 'GhostLite|Ghost Proxifier|ghost-proxifier|Antigravity|language_server')
            } |
            Select-Object TimeCreated, ProviderName, Id, LevelDisplayName, Message)
    }
    catch {
        @()
    }
}

function Get-FirstLogLine {
    param(
        [string[]]$Lines,
        [string]$Pattern
    )
    foreach ($line in $Lines) {
        if ($line -match $Pattern) {
            return $line
        }
    }
    return $null
}

function Convert-LogTimestamp {
    param([string]$Line)
    if (-not $Line -or $Line -notmatch '^\[(?<ts>[^\]]+)\]') {
        return $null
    }
    $value = $Matches.ts
    $parsed = Get-Date
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $styles = [Globalization.DateTimeStyles]::AssumeLocal
    if ([datetime]::TryParse($value, $culture, $styles, [ref]$parsed)) {
        return $parsed.ToString('o')
    }
    return $null
}

function Find-ProcessCommandLine {
    param(
        [object[]]$Samples,
        [int]$ProcessId
    )
    foreach ($sample in $Samples) {
        foreach ($process in @($sample.Processes)) {
            if ([int]$process.ProcessId -eq $ProcessId) {
                return $process.CommandLine
            }
        }
    }
    return ''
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

function Stop-OwnedGhostLite {
    param([string]$Stage)
    $runtimePrefix = (Join-Path $Stage 'runtime').ToLowerInvariant()
    $stagePrefix = $Stage.ToLowerInvariant()
    $rows = @(Get-CimInstance Win32_Process -Filter "Name='GhostLite.exe' OR Name='ghost-proxifier.exe'" -ErrorAction SilentlyContinue)
    foreach ($row in $rows) {
        $path = ''
        if ($row.ExecutablePath) {
            $path = $row.ExecutablePath.ToLowerInvariant()
        }
        if ($path.StartsWith($stagePrefix) -or $path.StartsWith($runtimePrefix)) {
            Stop-Process -Id $row.ProcessId -Force -ErrorAction SilentlyContinue
        }
    }
}

$workspaceInfo = Resolve-GhostWorkspace
$sourceRoot = $workspaceInfo.SourceRoot
$endpoint = Split-Endpoint $ProxyEndpoint
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$resultDir = Join-Path $sourceRoot ("artifacts\validation\antigravity-{0}-{1}" -f $timestamp, $Mode.ToLowerInvariant())
New-Item -ItemType Directory -Path $resultDir -Force | Out-Null

$report = [ordered]@{
    mode = $Mode
    startedAt = (Get-Date).ToString('o')
    antigravityPath = $AntigravityPath
    proxyEndpoint = $ProxyEndpoint
    durationSeconds = $DurationSeconds
    sampleIntervalSeconds = $SampleIntervalSeconds
    proxyReachable = $false
    ghostLiteExitCode = $null
    issues = @()
    warnings = @()
    evidence = [ordered]@{}
}

try {
    if (-not (Test-Path -LiteralPath $AntigravityPath)) {
        throw "Antigravity not found: $AntigravityPath"
    }

    $existingAntigravity = @(Get-Process Antigravity -ErrorAction SilentlyContinue)
    if ($existingAntigravity.Count -gt 0) {
        $report.issues += "Existing Antigravity.exe process(es) found before validation. Close them before injection."
        throw "Existing Antigravity.exe process found. Refusing to mix validation with an existing session."
    }

    $report.proxyReachable = Test-TcpEndpoint -HostName $endpoint.Host -Port $endpoint.Port
    if (-not $report.proxyReachable) {
        $report.issues += "Proxy endpoint was not reachable at validation start."
    }

    $stage = Join-Path $sourceRoot 'artifacts\package\GhostLite-2.0.0-win-x64'
    $dataDir = Join-Path $stage 'data'
    if ($Mode -eq 'GhostLite') {
        if (-not $SkipPackage) {
            & (Join-Path $PSScriptRoot 'Package.ps1')
        }
        if (-not (Test-Path -LiteralPath (Join-Path $stage 'GhostLite.exe'))) {
            throw "Packaged GhostLite.exe not found: $stage"
        }
        if (Test-Path -LiteralPath $dataDir) {
            Remove-Item -LiteralPath $dataDir -Recurse -Force
        }
        New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
    }

    $samples = New-Object System.Collections.Generic.List[object]
    $startedLocal = Get-Date
    $stopwatch = [Diagnostics.Stopwatch]::StartNew()
    $validationProcess = $null

    if ($Mode -eq 'GhostLite') {
        $durationMs = [Math]::Max(5000, $DurationSeconds * 1000)
        $arguments = @('--integration-launch', ('"{0}"' -f $AntigravityPath), $durationMs.ToString())
        if (-not [string]::IsNullOrWhiteSpace($LaunchArguments)) {
            $arguments += ('"{0}"' -f $LaunchArguments)
        }
        $validationProcess = Start-Process -FilePath (Join-Path $stage 'GhostLite.exe') -WorkingDirectory $stage -ArgumentList $arguments -PassThru
        $report.evidence.ghostLitePid = [int]$validationProcess.Id
    }
    else {
        $startInfo = @{
            FilePath = $AntigravityPath
            WorkingDirectory = (Split-Path -Parent $AntigravityPath)
            PassThru = $true
        }
        if (-not [string]::IsNullOrWhiteSpace($LaunchArguments)) {
            $startInfo.ArgumentList = $LaunchArguments
        }
        $validationProcess = Start-Process @startInfo
        $report.evidence.directAntigravityPid = [int]$validationProcess.Id
    }

    $deadline = [DateTime]::UtcNow.AddSeconds($DurationSeconds + 20)
    do {
        $allProcesses = @(Get-TrackedProcessSnapshot)
        $familyMap = Get-AntigravityFamilyMap -Processes $allProcesses
        $familyProcesses = @($allProcesses | Where-Object { $familyMap.ContainsKey([int]$_.ProcessId) })
        $processes = @($allProcesses | Where-Object {
            $familyMap.ContainsKey([int]$_.ProcessId) -or
            $_.Name -eq 'GhostLite.exe' -or
            $_.Name -eq 'ghost-proxifier.exe'
        })
        $tcp = @(Get-TcpSnapshot -Processes $familyProcesses)
        $core = @(Get-CoreModuleSnapshot | Where-Object { $familyMap.ContainsKey([int]$_.Pid) })
        $samples.Add([pscustomobject]@{
            elapsedMs = [int]$stopwatch.ElapsedMilliseconds
            capturedAt = (Get-Date).ToString('o')
            processes = $processes
            tcpConnections = $tcp
            coreModules = $core
        })
        Start-Sleep -Seconds ([Math]::Max(1, $SampleIntervalSeconds))
        if ($Mode -eq 'GhostLite') {
            $validationProcess.Refresh()
        }
    } while ([DateTime]::UtcNow -lt $deadline -and ($Mode -eq 'DirectBaseline' -or -not $validationProcess.HasExited))

    if ($Mode -eq 'GhostLite') {
        if (-not $validationProcess.HasExited) {
            $report.issues += "GhostLite did not exit after the integration duration."
            try { $null = $validationProcess.CloseMainWindow() } catch { }
            if (-not $validationProcess.WaitForExit(5000)) {
                Stop-Process -Id $validationProcess.Id -Force -ErrorAction SilentlyContinue
            }
        }
        $validationProcess.Refresh()
        $report.ghostLiteExitCode = $validationProcess.ExitCode
    }

    $samples | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $resultDir 'samples.json') -Encoding UTF8

    $logPath = Join-Path $dataDir 'GhostLite.log'
    $crashPath = Join-Path $dataDir 'GhostLite-crash.log'
    $logLines = @()
    if ($Mode -eq 'GhostLite' -and (Test-Path -LiteralPath $logPath)) {
        Copy-Item -LiteralPath $logPath -Destination (Join-Path $resultDir 'GhostLite.log') -Force
        $logLines = @(Get-Content -LiteralPath $logPath -Encoding UTF8)
    }
    if ($Mode -eq 'GhostLite' -and (Test-Path -LiteralPath $crashPath)) {
        Copy-Item -LiteralPath $crashPath -Destination (Join-Path $resultDir 'GhostLite-crash.log') -Force
        $report.issues += "GhostLite crash log was written."
    }

    $firstTargetLaunch = Get-FirstLogLine -Lines $logLines -Pattern 'Target launched'
    $firstStableCore = Get-FirstLogLine -Lines $logLines -Pattern 'stable core initialized'
    $firstHandshakeOk = Get-FirstLogLine -Lines $logLines -Pattern '\[Proxy\] Handshake OK'
    $firstCoreStats = Get-FirstLogLine -Lines $logLines -Pattern 'Core stats active'
    $firstProxyActivity = Get-FirstLogLine -Lines $logLines -Pattern 'Core proxy activity'
    $expectedLocalFallbackLines = @($logLines |
        Where-Object { $_ -match '(?i)DNS-Proxy.*failed for localhost, fallback' } |
        ForEach-Object { [string]$_ })
    $errorLines = @($logLines |
        Where-Object {
            $_ -match '(?i)(error|failed|exception|access denied|code [0-9]+|without a parseable result|Direct external TCP)' -and
            $_ -notmatch '(?i)DNS-Proxy.*failed for localhost, fallback' -and
            $_ -notmatch '(?i)Done:\s+\d+ succeeded,\s+0 failed'
        } |
        ForEach-Object { [string]$_ })
    $directLogLines = @($logLines |
        Where-Object { $_ -match '(?i)Direct external TCP observed' } |
        ForEach-Object { [string]$_ })

    $firstAntigravityProcess = $null
    $firstAntigravityWindow = $null
    $firstProxyConnection = $null
    $firstDirectRemoteConnection = $null
    $directRemoteSamples = New-Object System.Collections.Generic.List[object]
    $firstCoreModule = $null
    foreach ($sample in $samples) {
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
                $connection.RemoteAddress -eq $endpoint.Host -and
                [int]$connection.RemotePort -eq $endpoint.Port) {
                $firstProxyConnection = [pscustomobject]@{
                    elapsedMs = $sample.elapsedMs
                    owningProcess = $connection.OwningProcess
                    state = $connection.State
                    local = "$($connection.LocalAddress):$($connection.LocalPort)"
                    remote = "$($connection.RemoteAddress):$($connection.RemotePort)"
                }
            }
            if ([int]$connection.RemotePort -gt 0 -and
                $connection.RemoteAddress -ne '0.0.0.0' -and
                $connection.RemoteAddress -ne '127.0.0.1' -and
                $connection.RemoteAddress -ne '::' -and
                $connection.RemoteAddress -ne '::1') {
                $directObservation = [pscustomobject]@{
                    elapsedMs = $sample.elapsedMs
                    owningProcess = $connection.OwningProcess
                    state = $connection.State
                    local = "$($connection.LocalAddress):$($connection.LocalPort)"
                    remote = "$($connection.RemoteAddress):$($connection.RemotePort)"
                }
                $directRemoteSamples.Add($directObservation)
                if (-not $firstDirectRemoteConnection) {
                    $firstDirectRemoteConnection = $directObservation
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

    $failureClassifications = @()
    foreach ($line in $errorLines) {
        if ($line -match 'Injection failed for PID (?<pid>\d+).*code (?<code>\d+)') {
            $failedPid = [int]$Matches.pid
            $code = $Matches.code
            $cmd = Find-ProcessCommandLine -Samples $samples -ProcessId $failedPid
            $knownNonNetwork = $code -eq '8' -and
                ($cmd -match '--enable-sandbox|--service-sandbox-type=audio|--type=gpu-process')
            $failureClassifications += [pscustomobject]@{
                pid = $failedPid
                code = $code
                commandLine = $cmd
                classification = if ($knownNonNetwork) { 'known-non-network-warning' } else { 'unresolved-risk' }
                line = [string]$line
            }
        }
    }

    foreach ($failure in $failureClassifications) {
        if ($failure.classification -eq 'known-non-network-warning') {
            $report.warnings += "Non-network Electron helper injection failed with code $($failure.code) for PID $($failure.pid)."
        }
        else {
            $report.issues += "Unresolved injection failure for PID $($failure.pid), code $($failure.code)."
        }
    }

    if ($Mode -eq 'GhostLite') {
        if (-not (Test-Path -LiteralPath (Join-Path $dataDir 'integration-started.txt'))) {
            $report.issues += "Missing integration-started marker."
        }
        if (-not (Test-Path -LiteralPath (Join-Path $dataDir 'integration-finished.txt'))) {
            $report.issues += "Missing integration-finished marker."
        }
        if ($report.ghostLiteExitCode -ne 0) {
            $report.issues += "GhostLite exited with code $($report.ghostLiteExitCode)."
        }
        if (-not $firstCoreStats) {
            $report.issues += "No Core stats active log line was observed."
        }
        if (-not $firstStableCore) {
            $report.issues += "No stable core initialized log line was observed."
        }
        if (-not $firstHandshakeOk) {
            $report.issues += "No successful proxy handshake log line was observed."
        }
        if (-not $firstProxyActivity) {
            $report.issues += "No Core proxy activity log line was observed."
        }
    }

    if ($Mode -eq 'GhostLite' -and -not $firstProxyConnection) {
        $report.warnings += "No sampled Antigravity/language_server TCP connection to $ProxyEndpoint was observed."
    }
    if ($Mode -eq 'GhostLite' -and $directRemoteSamples.Count -gt 0) {
        $establishedDirect = @($directRemoteSamples | Where-Object { $_.state -eq 'Established' })
        if ($establishedDirect.Count -gt 0) {
            $report.issues += "Sampled $($establishedDirect.Count) established direct external connection(s) while Ghost Lite was active."
        }
        else {
            $report.warnings += "Sampled $($directRemoteSamples.Count) transient direct external connection attempt(s) before proxy coverage."
        }
    }
    if ($Mode -eq 'GhostLite' -and $directLogLines.Count -gt 0) {
        $establishedDirectLogs = @($directLogLines | Where-Object { $_ -match '\(Established\)' })
        if ($establishedDirectLogs.Count -gt 0) {
            $report.issues += "Ghost Lite logged $($establishedDirectLogs.Count) established direct external connection(s)."
        }
        elseif ($directRemoteSamples.Count -eq 0) {
            $report.warnings += "Ghost Lite logged $($directLogLines.Count) transient direct external connection attempt(s)."
        }
    }
    if ($Mode -eq 'DirectBaseline' -and -not $firstProxyConnection) {
        $report.warnings += "Direct baseline did not use $ProxyEndpoint; it is a proxyless baseline, not an equal-overhead comparator."
    }
    if (-not $firstAntigravityWindow) {
        $report.warnings += "No Antigravity main window was observed in process samples."
    }

    $events = @(Get-WindowsApplicationEvents -StartTime $startedLocal)
    if ($events.Count -gt 0) {
        $report.warnings += "Windows Application log contained $($events.Count) matching event(s)."
    }
    ConvertTo-Json -InputObject @($events) -Depth 5 |
        Set-Content -LiteralPath (Join-Path $resultDir 'windows-application-events.json') -Encoding UTF8

    $residue = @(Get-CimInstance Win32_Process -Filter "Name='GhostLite.exe' OR Name='ghost-proxifier.exe'" -ErrorAction SilentlyContinue |
        Where-Object {
            $path = ''
            if ($_.ExecutablePath) {
                $path = $_.ExecutablePath.ToLowerInvariant()
            }
            $path.StartsWith($stage.ToLowerInvariant())
        } |
        Select-Object ProcessId, Name, ExecutablePath, CommandLine)
    if ($Mode -eq 'GhostLite' -and $residue.Count -gt 0) {
        $report.issues += "Owned GhostLite or ghost-proxifier process residue remains."
    }

    $report.evidence.targetLaunchLog = $firstTargetLaunch
    $report.evidence.targetLaunchTime = Convert-LogTimestamp $firstTargetLaunch
    $report.evidence.firstStableCoreLog = $firstStableCore
    $report.evidence.firstStableCoreTime = Convert-LogTimestamp $firstStableCore
    $report.evidence.firstHandshakeOkLog = $firstHandshakeOk
    $report.evidence.firstHandshakeOkTime = Convert-LogTimestamp $firstHandshakeOk
    $report.evidence.firstCoreStatsLog = $firstCoreStats
    $report.evidence.firstCoreStatsTime = Convert-LogTimestamp $firstCoreStats
    $report.evidence.firstProxyActivityLog = $firstProxyActivity
    $report.evidence.firstProxyActivityTime = Convert-LogTimestamp $firstProxyActivity
    $report.evidence.errorLines = $errorLines
    $report.evidence.expectedLocalFallbackCount = $expectedLocalFallbackLines.Count
    $report.evidence.directLogLines = $directLogLines
    $report.evidence.failureClassifications = $failureClassifications
    $report.evidence.firstAntigravityProcess = $firstAntigravityProcess
    $report.evidence.firstAntigravityWindow = $firstAntigravityWindow
    $report.evidence.firstProxyConnection = $firstProxyConnection
    $report.evidence.firstDirectRemoteConnection = $firstDirectRemoteConnection
    $report.evidence.directRemoteSampleCount = $directRemoteSamples.Count
    $report.evidence.lastDirectRemoteConnection = if ($directRemoteSamples.Count -gt 0) {
        $directRemoteSamples[$directRemoteSamples.Count - 1]
    } else { $null }
    $report.evidence.firstCoreModule = $firstCoreModule
    $report.evidence.windowsApplicationEventCount = $events.Count
    $report.evidence.residue = $residue

    if ($Mode -eq 'GhostLite') {
        if (-not $firstCoreStats) {
            $report.evidence.loadingInterpretation = 'Core heartbeat missing; investigate Ghost Lite injection/watcher path before blaming proxy or Antigravity.'
        }
        elseif (-not $firstProxyActivity -or -not $firstProxyConnection) {
            $report.evidence.loadingInterpretation = 'Core heartbeat exists but proxy activity/connection evidence is missing; compare DirectBaseline and inspect proxy/network path.'
        }
        else {
            $report.evidence.loadingInterpretation = 'Core heartbeat and proxy activity exist; compare DirectBaseline before attributing any remaining Loading screen to Ghost Lite.'
        }
    }
    else {
        if (-not $firstProxyConnection) {
            $report.evidence.loadingInterpretation = 'Direct baseline did not use the local proxy. Treat white screen or Loading here as no-proxy evidence, not as Ghost Lite overhead evidence.'
        }
        else {
            $report.evidence.loadingInterpretation = 'Direct baseline reached the local proxy; compare process/window/proxy timings with the GhostLite mode report, but child helper coverage may still differ.'
        }
    }
}
finally {
    if (-not $KeepTarget) {
        Stop-IsolatedAntigravity
    }
    if ($Mode -eq 'GhostLite' -and $stage) {
        Stop-OwnedGhostLite -Stage $stage
    }
}

$report.finishedAt = (Get-Date).ToString('o')
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $resultDir 'report.json') -Encoding UTF8

$summary = @(
    "Mode: $Mode",
    "Result directory: $resultDir",
    "Proxy reachable: $($report.proxyReachable)",
    "Issues: $($report.issues.Count)",
    "Warnings: $($report.warnings.Count)",
    "Loading interpretation: $($report.evidence.loadingInterpretation)"
)
$summary | Set-Content -LiteralPath (Join-Path $resultDir 'summary.txt') -Encoding UTF8
$summary | ForEach-Object { Write-Host $_ }

if ($report.issues.Count -gt 0) {
    Write-Error ("Antigravity validation failed. See {0}" -f (Join-Path $resultDir 'report.json'))
}
