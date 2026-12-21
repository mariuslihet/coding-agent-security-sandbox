param([Parameter(Mandatory=$true)][string]$Python, [Parameter(Mandatory=$true)][string]$GpuManifest)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$pythonPath = (Resolve-Path -LiteralPath $Python).Path
$manifestPath = (Resolve-Path -LiteralPath $GpuManifest).Path
& $pythonPath launch.py configure --python $pythonPath --manifest $manifestPath
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $pythonPath launch.py doctor
exit $LASTEXITCODE
