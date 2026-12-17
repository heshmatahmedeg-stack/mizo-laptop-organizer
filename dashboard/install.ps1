<#
  HESHmat AI Dashboard v0.1.3 - one-click installer

  What this script does, in plain terms:
  - Copies the dashboard files from this folder into a fixed folder
    for the current user: %LOCALAPPDATA%\HESHmatAI\Dashboard
    so the shortcuts keep working even if this downloaded folder
    is moved or deleted later.
  - Creates a desktop shortcut named "HESHmat AI" and a Start-menu
    shortcut with the same name. Both point to RUN-DASHBOARD.cmd
    in the installed folder and use the dashboard icon.
  - Starts the dashboard once so the user can see it working.

  What this script deliberately does NOT do:
  - It never downloads anything from the internet.
  - It never deletes, moves or renames any user file. It only
    copies its own dashboard files and writes its two shortcuts.
  - It never changes any security or system setting, and it does
    not need administrator rights.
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

foreach ($fileName in @('index.html', 'server.ps1', 'updater.ps1', 'install.ps1', 'INSTALL.cmd', 'RUN-DASHBOARD.cmd', 'dashboard.ico')) {
    Copy-Item -LiteralPath (Join-Path $sourceFolder $fileName) -Destination $installFolder -Force
}
Remove-Item -Path (Join-Path $installFolder 'modules\*.json') -Force -ErrorAction SilentlyContinue
Copy-Item -Path (Join-Path $sourceFolder 'modules\*.json') -Destination (Join-Path $installFolder 'modules') -Force

$launcherPath = Join-Path $installFolder 'RUN-DASHBOARD.cmd'
$iconPath = Join-Path $installFolder 'dashboard.ico'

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
    $shortcut.TargetPath = $launcherPath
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
Start-Process -FilePath $launcherPath
