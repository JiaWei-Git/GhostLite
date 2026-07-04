[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path -LiteralPath (Join-Path $workspace 'src\GhostLite'))) {
    throw "Cannot find source root from $PSScriptRoot"
}
& (Join-Path $PSScriptRoot 'Build.ps1')

$compiler = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$testOutput = Join-Path $workspace 'artifacts\test'
if (Test-Path -LiteralPath $testOutput) {
    Remove-Item -LiteralPath $testOutput -Recurse -Force
}
New-Item -ItemType Directory -Path $testOutput | Out-Null

$testSources = Get-ChildItem -LiteralPath (Join-Path $workspace 'tests\GhostLite.Tests') -Filter '*.cs' -File |
    Sort-Object FullName |
    ForEach-Object { $_.FullName }

$arguments = @(
    '/nologo',
    '/target:exe',
    '/platform:x64',
    '/optimize+',
    '/warn:4',
    "/out:$testOutput\GhostLite.Tests.exe",
    "/reference:$workspace\artifacts\build\GhostLite.exe",
    '/reference:System.dll',
    '/reference:System.Core.dll',
    '/reference:System.Runtime.Serialization.dll',
    '/reference:System.Xml.dll'
) + $testSources

& $compiler $arguments
if ($LASTEXITCODE -ne 0) {
    throw "Test build failed with exit code $LASTEXITCODE"
}

Copy-Item -LiteralPath (Join-Path $workspace 'artifacts\build\GhostLite.exe') -Destination $testOutput -Force
& (Join-Path $testOutput 'GhostLite.Tests.exe')
if ($LASTEXITCODE -ne 0) {
    throw "Tests failed with exit code $LASTEXITCODE"
}
