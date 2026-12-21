$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$configPath = Join-Path $PSScriptRoot 'local-runtime.json'
if (-not (Test-Path -LiteralPath $configPath)) { throw 'Run setup.ps1 with your local Python runtime and GPU manifest first.' }
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
$runArgs = @($args)
if (-not $runArgs) { $runArgs = @('serve') }
& $config.python launch.py @runArgs
exit $LASTEXITCODE
