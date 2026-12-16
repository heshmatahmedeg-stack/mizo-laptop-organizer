# Mizo Laptop Organizer uninstaller - removes shortcuts and program files to the recycle bin.
# Settings, log and backups in data\ and backup\ are kept unless the user explicitly chooses to remove them too.
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName Microsoft.VisualBasic

$ErrorActionPreference = 'SilentlyContinue'
$installRoot = $PSScriptRoot
if ((Split-Path $installRoot -Leaf) -ne 'MizoOrganizer') {
    $installRoot = Join-Path $env:LOCALAPPDATA 'MizoOrganizer'
}

function Send-ToRecycleBin([string]$Path) {
    try {
        if (Test-Path -LiteralPath $Path -PathType Container) {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($Path, 'OnlyErrorDialogs', 'SendToRecycleBin')
        } elseif (Test-Path -LiteralPath $Path) {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($Path, 'OnlyErrorDialogs', 'SendToRecycleBin')
        }
        return $true
    } catch { return $false }
}

$answer = [System.Windows.Forms.MessageBox]::Show('أشيل «منظم اللاب» من الجهاز؟ الاختصارات والبرنامج هيروحوا سلة المحذوفات.', 'ميزو - إلغاء التثبيت', 'YesNo', 'Question')
if ($answer -ne 'Yes') { return }

$removeData = [System.Windows.Forms.MessageBox]::Show('أشيل كمان إعداداتك وسجلك والنسخ الاحتياطية؟' + "`r`n" + 'لو دوست «لا» هيفضلوا محفوظين، ولو ثبت البرنامج تاني هتلاقيهم زي ما هم.', 'ميزو - الإعدادات والسجل', 'YesNo', 'Question')

# Keep a copy of the hidden opener in TEMP before app\ is removed, so the
# cleanup helper can also run with no black console window.
$tempVbs = Join-Path $env:TEMP 'mizo-open-organizer.vbs'
try {
    $sourceVbs = Join-Path $installRoot 'app\open-organizer.vbs'
    if (Test-Path -LiteralPath $sourceVbs) { Copy-Item -LiteralPath $sourceVbs -Destination $tempVbs -Force }
} catch { }
$desktop = [Environment]::GetFolderPath('Desktop')
$programs = [Environment]::GetFolderPath('Programs')
$shortcutFolders = @($desktop, (Join-Path $env:USERPROFILE 'Desktop'), $programs, (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'))
if ($env:OneDrive) { $shortcutFolders += (Join-Path $env:OneDrive 'Desktop') }
foreach ($folder in ($shortcutFolders | Select-Object -Unique)) {
    if (-not [string]::IsNullOrWhiteSpace($folder)) {
        [void](Send-ToRecycleBin (Join-Path $folder 'منظم اللاب.lnk'))
    }
}
[void](Send-ToRecycleBin (Join-Path $installRoot 'app'))
[void](Send-ToRecycleBin (Join-Path $installRoot 'منظم-اللاب.cmd'))
[void](Send-ToRecycleBin (Join-Path $installRoot 'launcher.vbs'))

if ($removeData -eq 'Yes') {
    [void](Send-ToRecycleBin (Join-Path $installRoot 'data'))
    [void](Send-ToRecycleBin (Join-Path $installRoot 'backup'))
}

# The uninstaller itself and any leftovers are removed by a small helper after this window closes,
# so nothing is deleted while it is still running. Everything goes to the recycle bin, nothing permanent.
$helperPath = Join-Path $env:TEMP 'mizo-organizer-uninstall-helper.ps1'
$helperCode = @'
param([string]$InstallRoot, [string]$RemoveData)
Add-Type -AssemblyName Microsoft.VisualBasic
Add-Type -AssemblyName System.Windows.Forms
Start-Sleep -Seconds 2
function Send-ToRecycleBin([string]$Path) {
    try {
        if (Test-Path -LiteralPath $Path -PathType Container) {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($Path, 'OnlyErrorDialogs', 'SendToRecycleBin')
        } elseif (Test-Path -LiteralPath $Path) {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($Path, 'OnlyErrorDialogs', 'SendToRecycleBin')
        }
    } catch { }
}
Send-ToRecycleBin (Join-Path $InstallRoot 'uninstall.ps1')
if ($RemoveData -eq 'Yes') {
    Send-ToRecycleBin $InstallRoot
    [System.Windows.Forms.MessageBox]::Show('اتشال «منظم اللاب» بالكامل، وكل حاجة في سلة المحذوفات لو احتجت ترجع فيها.', 'ميزو') | Out-Null
} else {
    [System.Windows.Forms.MessageBox]::Show('اتشال «منظم اللاب». إعداداتك وسجلك لسه محفوظين في مجلد MizoOrganizer لو ثبتّه تاني.', 'ميزو') | Out-Null
}
'@
Set-Content -LiteralPath $helperPath -Value $helperCode -Encoding UTF8
$removeFlag = 'No'
if ($removeData -eq 'Yes') { $removeFlag = 'Yes' }
$wscriptExe = Join-Path $env:SystemRoot 'System32\wscript.exe'
if ((Test-Path -LiteralPath $tempVbs) -and (Test-Path -LiteralPath $wscriptExe)) {
    Start-Process $wscriptExe -ArgumentList @(('"' + $tempVbs + '"'), '-RunScript', ('"' + $helperPath + '"'), '-InstallRoot', ('"' + $installRoot + '"'), '-RemoveData', $removeFlag)
} else {
    Start-Process powershell -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', ('"' + $helperPath + '"'), '-InstallRoot', ('"' + $installRoot + '"'), '-RemoveData', $removeFlag)
}
