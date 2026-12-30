param(
    [string]$Destination = (Join-Path $HOME "bin")
)

$ErrorActionPreference = "Stop"
$source = Join-Path $PSScriptRoot "spectrascan-engine.exe"
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
    throw "Package executable not found: $source"
}

New-Item -ItemType Directory -Path $Destination -Force | Out-Null
$target = Join-Path $Destination "spectrascan-engine.exe"
Copy-Item -LiteralPath $source -Destination $target -Force
Write-Output "Installed SpectraScan Go Engine to $target"
Write-Output "Add $Destination to your user PATH before invoking spectrascan-engine.exe."
