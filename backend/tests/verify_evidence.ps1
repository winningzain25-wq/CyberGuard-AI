param(
    [string]$Python = '.\.venv\Scripts\python.exe',
    [string]$Baseline,
    [string]$Artifacts = 'runtime\verification'
)

$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..\..')
New-Item -ItemType Directory -Path $Artifacts -Force | Out-Null
npm.cmd --prefix frontend run build
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& $Python -m pytest backend/tests -q
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& $Python -m backend.app.evidence_pilot
if ($LASTEXITCODE) { exit $LASTEXITCODE }
if ($Baseline) {
    $review = Join-Path $Artifacts ('visual-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
    & $Python backend/tests/evidence_visual_check.py $review --baseline $Baseline
    exit $LASTEXITCODE
}

