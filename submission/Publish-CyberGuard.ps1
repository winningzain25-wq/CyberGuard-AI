
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$owner = 'winningzain25-wq'
$remote = "https://github.com/$owner/CyberGuard-AI.git"
$python = Join-Path $root '.venv\Scripts\python.exe'
function Assert-Success($operation) {
    if ($LASTEXITCODE) { throw "$operation failed with exit code $LASTEXITCODE." }
}
if (-not (Test-Path -LiteralPath $python)) { throw 'Restore the local project virtual environment first.' }
Set-Location -LiteralPath $root
if ((git branch --show-current) -ne 'main') { throw 'Switch to the local main branch before preparing a release.' }
$localRemotes = @(git remote)
Assert-Success 'Inspection of local Git remotes'
if ('origin' -in $localRemotes -and (git remote get-url origin) -ne $remote) { throw 'The local origin is not the CyberGuard submission repository.' }
$accounts = @(git credential-manager github list)
if ($accounts.Count -ne 1 -or $accounts[0].Trim() -ne $owner) {
    throw "Use official GitHub sign-in and select only the intended CyberGuard publishing account $owner."
}
$stage = Join-Path (Split-Path $root -Parent) ('CyberGuard-Publish-' + [Guid]::NewGuid().ToString('N'))
& $python submission/package_source.py --output $stage
Assert-Success 'Safe source export'
$checkout = Join-Path $stage 'publish'
git clone --branch main --single-branch $remote $checkout
Assert-Success 'Clone of the reviewed production branch'
Set-Location -LiteralPath $checkout
if ((git remote get-url origin) -ne $remote -or (git branch --show-current) -ne 'main') {
    throw 'The isolated checkout does not match the expected repository and branch.'
}
$source = Join-Path $stage 'source-checkpoint'
$files = @(Get-ChildItem -LiteralPath $source -File -Recurse -Force)
foreach ($file in $files) {
    $relative = $file.FullName.Substring($source.Length + 1)
    $destination = Join-Path $checkout $relative
    New-Item -Path (Split-Path $destination -Parent) -ItemType Directory -Force | Out-Null
    Copy-Item -LiteralPath $file.FullName -Destination $destination
    git --literal-pathspecs add -- $relative
    Assert-Success 'Allowed-file staging'
}
git diff --cached --quiet
if ($LASTEXITCODE -eq 0) { Write-Host 'No reviewed changes to publish.'; exit 0 }
if ($LASTEXITCODE -ne 1) { throw 'Unable to inspect reviewed changes.' }
Write-Host 'Proposed source changes'
git --no-pager diff --cached --name-status
Write-Host 'Excluded: local databases, reports outside the bundled sample, credentials, runtime, logs, caches and browser profiles.'
Write-Host "Destination $remote (main)"
if ((Read-Host 'Type PUBLISH to approve the listed changes') -cne 'PUBLISH') { exit 0 }
npm.cmd --prefix frontend ci --no-audit --no-fund
Assert-Success 'Dependency install'
npm.cmd --prefix frontend run build:submission
Assert-Success 'Public demo build'
& $python submission/check_demo.py
Assert-Success 'Desktop and mobile demo test'
& $python -m pytest backend/tests/test_ml_impact.py backend/tests/test_finding_impact.py -q
Assert-Success 'Backend smoke tests'
$account = Invoke-RestMethod "https://api.github.com/users/$owner" -TimeoutSec 15
if ($account.login -ne $owner) { throw 'GitHub did not return the intended release identity.' }
$email = 'user.email=' + $account.id + '+' + $owner + '@users.noreply.github.com'
git -c "user.name=$owner" -c $email commit -m 'Update reviewed CyberGuard submission'
Assert-Success 'Commit'
git -c http.version=HTTP/1.1 push origin main
Assert-Success 'Push'
$commit = git rev-parse HEAD
$remoteCommit = (git ls-remote origin refs/heads/main) -split '\s+' | Select-Object -First 1
if ($commit -ne $remoteCommit) { throw 'The exact pushed commit did not match remote main.' }
Write-Host "Published $commit. Verify Vercel production at https://cyberguard-ai-henna.vercel.app/"
