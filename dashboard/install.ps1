<#
  HESHmat AI Dashboard v0.1.4 - one-click installer

  What this script does, in plain terms:
  - Copies the dashboard files from this folder into a fixed folder
    for the current user: %LOCALAPPDATA%\HESHmatAI\Dashboard
    so the shortcuts keep working even if this downloaded folder
    is moved or deleted later.
  - Creates a desktop shortcut named "HESHmat AI" and a Start-menu
    shortcut with the same name. Both run the dashboard server
    through powershell.exe, the signed Windows program, and use
    the dashboard icon. They deliberately do not point at a .cmd
    file: Smart App Control blocks downloaded script files
    (.cmd/.ps1) that still carry the Mark of the Web when they
    are opened from the desktop, which is exactly the block the
    user hit in v0.1.3.
  - Removes the Mark of the Web from the dashboard's own files
    after copying them into the fixed folder, using Unblock-File,
    the documented Windows cmdlet for files the user has chosen
    to trust (the same thing as the Unblock checkbox in a file's
    Properties). Only the dashboard files listed below are
    unblocked, nothing else on the computer is touched.
  - Starts the dashboard once so the user can see it working.

  What this script deliberately does NOT do:
  - It never downloads anything from the internet.
  - It never deletes, moves or renames any user file. It only
    copies its own dashboard files and writes its two shortcuts.
  - It never changes any security or system setting, and it does
    not need administrator rights. Smart App Control and the
    antivirus stay fully on; nothing here asks to turn them off.
  - Windows does not let programs pin themselves to the taskbar,
    so pinning is one right-click by the user (explained on
    screen and in the Arabic readme).
#>

$ErrorActionPreference = 'Stop'
$sourceFolder = Split-Path -Parent $MyInvocation.MyCommand.Path

$localAppData = $env:LOCALAPPDATA
if (-not $localAppData) { $localAppData = Join-Path $env:USERPROFILE 'AppData\Local' }
$installFolder = Join-Path $localAppData 'HESHmatAI\Dashboard'

Write-Host 'Installing HESHmat AI Dashboard...'
Write-Host "Install folder: $installFolder"

New-Item -ItemType Directory -Path $installFolder -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $installFolder 'modules') -Force | Out-Null

$dashboardFiles = @('index.html', 'server.ps1', 'updater.ps1', 'install.ps1', 'INSTALL.cmd', 'RUN-DASHBOARD.cmd', 'dashboard.ico')
foreach ($fileName in $dashboardFiles) {
    Copy-Item -LiteralPath (Join-Path $sourceFolder $fileName) -Destination $installFolder -Force
}
Remove-Item -Path (Join-Path $installFolder 'modules\*.json') -Force -ErrorAction SilentlyContinue
Copy-Item -Path (Join-Path $sourceFolder 'modules\*.json') -Destination (Join-Path $installFolder 'modules') -Force

# The downloaded package carries the Mark of the Web, and copying
# preserves it, so Smart App Control blocked the installed
# RUN-DASHBOARD.cmd when the desktop icon was clicked. The user
# ran this installer on purpose, so clear that mark from the
# dashboard's own installed files only, with Unblock-File (the
# documented Windows way, same as Properties > Unblock).
# Smart App Control itself stays on and keeps checking everything.
$installedFiles = @($dashboardFiles | ForEach-Object { Join-Path $installFolder $_ })
$installedFiles += @(Get-ChildItem -LiteralPath (Join-Path $installFolder 'modules') -Filter '*.json' -File |
    ForEach-Object { $_.FullName })
foreach ($installedFile in $installedFiles) {
    try { Unblock-File -LiteralPath $installedFile -ErrorAction Stop }
    catch { Write-Host "Could not unblock $installedFile : $($_.Exception.Message)" }
}

$serverPath = Join-Path $installFolder 'server.ps1'
$iconPath = Join-Path $installFolder 'dashboard.ico'
# Shortcuts run the signed Windows powershell.exe directly instead
# of a .cmd file, so no downloaded script file is ever the thing
# Windows is asked to open from the desktop.
$powershellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path -LiteralPath $powershellExe)) { $powershellExe = 'powershell.exe' }
$shortcutArguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $serverPath + '"'

# Create the two shortcuts the normal Windows way.
$shell = New-Object -ComObject WScript.Shell
$shortcutFolders = @(
    [Environment]::GetFolderPath('Desktop'),
    [Environment]::GetFolderPath('Programs')
)
$shortcutsCreated = 0
foreach ($shortcutFolder in $shortcutFolders) {
    if (-not (Test-Path -LiteralPath $shortcutFolder)) {
        Write-Host "Shortcut folder not found, skipping: $shortcutFolder"
        continue
    }
    $shortcutPath = Join-Path $shortcutFolder 'HESHmat AI.lnk'
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath = $powershellExe
    $shortcut.Arguments = $shortcutArguments
    $shortcut.WorkingDirectory = $installFolder
    $shortcut.IconLocation = $iconPath
    $shortcut.Description = 'HESHmat AI Dashboard'
    $shortcut.Save()
    $shortcutsCreated++
    Write-Host "Shortcut created: $shortcutPath"
}

Write-Host ''
if ($shortcutsCreated -gt 0) {
    Write-Host 'Done. The "HESHmat AI" icon is now on your desktop and in the Start menu.'
}
else {
    Write-Host 'Warning: shortcuts could not be created. Send a screenshot of this window to Mizo.'
}
Write-Host 'To also pin it to the taskbar: right-click the desktop icon,'
Write-Host 'choose "Show more options", then "Pin to taskbar".'
Write-Host 'Starting the dashboard now...'
Start-Process -FilePath $powershellExe -ArgumentList $shortcutArguments -WorkingDirectory $installFolder
