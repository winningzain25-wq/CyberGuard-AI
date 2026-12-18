
param(
    [ValidateRange(1, 65535)]
    [int]$Port = 8770,
    [string]$DesktopDirectory = [Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory)
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$python = Join-Path $root '.venv\Scripts\pythonw.exe'
$entry = Join-Path $root 'CyberGuard Desktop.pyw'
$icon = Join-Path $root 'windows\CyberGuard.ico'
foreach ($file in @($python, $entry, $icon, (Join-Path $root 'frontend\dist\index.html'))) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw 'A CyberGuard shortcut prerequisite is missing.' }
}
if (-not $DesktopDirectory -or -not (Test-Path -LiteralPath $DesktopDirectory -PathType Container)) {
    throw 'The current Windows Desktop known folder is unavailable.'
}
$desktop = (Resolve-Path -LiteralPath $DesktopDirectory).ProviderPath
$runtime = Join-Path $root 'runtime'
New-Item -ItemType Directory -Path $runtime -Force | Out-Null
$ownerFile = Join-Path $runtime 'windows-shortcut-owner.txt'
if (-not (Test-Path -LiteralPath $ownerFile)) {
    $newOwner = [Guid]::NewGuid().ToString('N')
    try {
        $stream = [IO.File]::Open($ownerFile, [IO.FileMode]::CreateNew)
        try {
            $bytes = [Text.Encoding]::ASCII.GetBytes($newOwner)
            $stream.Write($bytes, 0, $bytes.Length)
        } finally { $stream.Dispose() }
    } catch [IO.IOException] {
        if (-not (Test-Path -LiteralPath $ownerFile)) { throw }
    }
}
$owner = (Get-Content -Raw -LiteralPath $ownerFile).Trim()
if ($owner -notmatch '^[0-9a-f]{32}$') { throw 'The shortcut ownership marker is invalid.' }
$description = "CyberGuard AI launcher ($owner)"
$quotedEntry = '"' + $entry + '"'
$shell = New-Object -ComObject WScript.Shell

function Save-OwnedShortcut($Path, $Arguments) {
    $link = $shell.CreateShortcut($Path)
    if ((Test-Path -LiteralPath $Path) -and $link.Description -ne $description) {
        throw "An unrelated shortcut already exists at $Path."
    }
    $link.TargetPath = $python
    $link.Arguments = $Arguments
    $link.WorkingDirectory = $root
    $link.IconLocation = "$icon,0"
    $link.Description = $description
    $link.WindowStyle = 1
    $link.Save()
    $saved = $shell.CreateShortcut($Path)
    if ($saved.TargetPath -ne $python -or $saved.Arguments -ne $Arguments -or
        $saved.WorkingDirectory -ne $root -or $saved.IconLocation -notmatch ('^' + [Regex]::Escape($icon) + ',\s*0$')) {
        throw "Windows did not save the expected shortcut settings at $Path."
    }
}

$dashboard = Join-Path $desktop 'CyberGuard AI.lnk'
if (Test-Path -LiteralPath $dashboard) {
    $existing = $shell.CreateShortcut($dashboard)
    if ($existing.Description -ne $description) { throw 'An unrelated CyberGuard AI shortcut already exists on the Desktop.' }
    if (-not $PSBoundParameters.ContainsKey('Port') -and $existing.Arguments -match ' open (\d+)$') {
        $Port = [int]$Matches[1]
        if ($Port -notin 1..65535) { throw 'The saved shortcut port is invalid.' }
    }
}
Save-OwnedShortcut (Join-Path $root 'Configure Gemini.lnk') "$quotedEntry configure"
Save-OwnedShortcut (Join-Path $root 'Stop CyberGuard.lnk') "$quotedEntry stop $Port"
Save-OwnedShortcut $dashboard "$quotedEntry open $Port"
if (-not ('CyberGuard.ShellChange' -as [type])) {
    Add-Type -Namespace CyberGuard -Name ShellChange -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("shell32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
public static extern void SHChangeNotify(int evt, uint flags, string path, System.IntPtr unused);
"@
}
[CyberGuard.ShellChange]::SHChangeNotify(0x2000, 0x0005, $dashboard, [IntPtr]::Zero)
Write-Output "Installed and verified $dashboard"
