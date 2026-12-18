[CmdletBinding()]
param(
    [string]$Output,
    [ValidateSet('msedge', 'chrome')][string]$Browser = 'msedge'
)
$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
$python = Join-Path $project '.venv\Scripts\python.exe'
$npm = Join-Path $project '.tools\node-v24.24.0-win-x64\npm.cmd'
if (-not (Test-Path -LiteralPath $npm)) { $npm = (Get-Command npm.cmd).Source }
if (-not $Output) { $Output = Join-Path 'D:\CyberGuard-Audits\Phase7' (Get-Date -Format 'yyyyMMdd-HHmmss-fff') }
$Output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
if (Test-Path -LiteralPath $Output) { throw 'Choose a fresh output folder.' }
New-Item -ItemType Directory -Path $Output | Out-Null
$originalFlag = $env:VITE_SAVED_EVIDENCE_REVIEW
Push-Location -LiteralPath $project
try {
    # Native Vite warnings can arrive on stderr even when a build succeeds.
    $ErrorActionPreference = 'Continue'
    foreach ($flag in @('0','1')) {
        $env:VITE_SAVED_EVIDENCE_REVIEW = $flag
        & $npm --prefix frontend run build -- --outDir (Join-Path $Output "build-$flag")
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    & $python -B backend/tests/phase7_demo.py (Join-Path $Output 'browser') --default (Join-Path $Output 'build-0') --flag (Join-Path $Output 'build-1') --channel $Browser
    exit $LASTEXITCODE
} finally {
    $env:VITE_SAVED_EVIDENCE_REVIEW = $originalFlag
    Pop-Location
}
