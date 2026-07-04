[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path -LiteralPath (Join-Path $workspace 'src\GhostLite'))) {
    throw "Cannot find source root from $PSScriptRoot"
}
$sourceRoot = Join-Path $workspace 'src\GhostLite'
$output = Join-Path $workspace 'artifacts\build'
$compiler = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'

if (-not (Test-Path -LiteralPath $compiler)) {
    throw "C# compiler not found: $compiler"
}

if (Test-Path -LiteralPath $output) {
    Remove-Item -LiteralPath $output -Recurse -Force
}
New-Item -ItemType Directory -Path $output | Out-Null

$sources = Get-ChildItem -LiteralPath $sourceRoot -Recurse -Filter '*.cs' -File |
    Sort-Object FullName |
    ForEach-Object { $_.FullName }

$arguments = @(
    '/nologo',
    '/target:winexe',
    '/platform:x64',
    '/optimize+',
    '/debug:pdbonly',
    '/warn:4',
    "/out:$output\GhostLite.exe",
    "/pdb:$output\GhostLite.pdb",
    "/win32icon:$sourceRoot\Assets\app.ico",
    "/win32manifest:$sourceRoot\app.manifest",
    '/reference:System.dll',
    '/reference:System.Core.dll',
    '/reference:System.Drawing.dll',
    '/reference:System.Runtime.Serialization.dll',
    '/reference:System.Windows.Forms.dll',
    '/reference:System.Xml.dll'
) + $sources

& $compiler $arguments
if ($LASTEXITCODE -ne 0) {
    throw "Build failed with exit code $LASTEXITCODE"
}

$built = Get-Item -LiteralPath (Join-Path $output 'GhostLite.exe')
Write-Host ("Built {0} ({1:N0} bytes)" -f $built.FullName, $built.Length)
