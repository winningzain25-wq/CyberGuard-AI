
param(
    [ValidateRange(1, 65535)]
    [int]$Port = 8770,
    [switch]$Gemini,
    [switch]$LocalOnly,
    [switch]$ImpactML,
    [switch]$UpdateGeminiKey,
    [switch]$ForgetGeminiKey
)

$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) {
    throw 'Restore the CyberGuard project virtual environment before starting.'
}
$options = @('--port', "$Port")
if ($Gemini) { $options += '--gemini' }
if ($LocalOnly) { $options += '--local-only' }
if ($UpdateGeminiKey) { $options += '--update-gemini-key' }
if ($ForgetGeminiKey) { $options += '--forget-gemini-key' }

$previousImpactSetting = $env:CYBERGUARD_EXPERIMENTAL_ML
Push-Location -LiteralPath $PSScriptRoot
try {
    if ($ImpactML) { $env:CYBERGUARD_EXPERIMENTAL_ML = '1' }
    & $python -m backend.app.windows_launch @options
    $result = $LASTEXITCODE
} finally {
    if ($ImpactML) {
        if ($null -eq $previousImpactSetting) {
            Remove-Item Env:CYBERGUARD_EXPERIMENTAL_ML -ErrorAction SilentlyContinue
        } else {
            $env:CYBERGUARD_EXPERIMENTAL_ML = $previousImpactSetting
        }
    }
    Pop-Location
}
exit $result
