param([switch]$AutoScan, [switch]$HiddenLaunch)
# Mizo Laptop Organizer launcher v3.1.2 - shortcuts point at open-organizer.vbs
# (wscript.exe, a GUI program with no console at all), which starts THIS file
# hidden. -WindowStyle Hidden alone is ignored when Windows Terminal is the
# default console on Windows 11, which left a black window on screen.
# This file is separate on purpose: if the program file has a parse error, a missing
# file, or any startup failure, this launcher catches it, shows an Arabic message box,
# and writes the details to mizo-organizer-error.txt on the real Desktop and in data\.
# No silent failure ever. No black console window in normal use.
$ErrorActionPreference = 'Stop'

$script:AppDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($script:AppDir)) { $script:AppDir = (Get-Location).Path }
if ((Split-Path $script:AppDir -Leaf) -eq 'app') {
    $script:InstallRoot = Split-Path $script:AppDir -Parent
} else {
    $script:InstallRoot = $script:AppDir
}
$script:DataDir = Join-Path $script:InstallRoot 'data'
$script:DesktopDir = [Environment]::GetFolderPath('Desktop')
if ([string]::IsNullOrWhiteSpace($script:DesktopDir)) {
    $script:DesktopDir = Join-Path $env:USERPROFILE 'Desktop'
}
$script:DesktopLog = Join-Path $script:DesktopDir 'mizo-organizer-error.txt'
$script:DataLog = Join-Path $script:DataDir 'mizo-organizer-error.txt'

function Set-ConsoleVisible([bool]$Visible) {
    $cmd = 0
    if ($Visible) { $cmd = 5 }
    try {
        if (-not ('MizoLauncher.ConsoleWin' -as [type])) {
            Add-Type -Name ConsoleWin -Namespace MizoLauncher -MemberDefinition '[DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow(); [DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr hWnd, int nCmdShow);'
        }
        [void][MizoLauncher.ConsoleWin]::ShowWindow([MizoLauncher.ConsoleWin]::GetConsoleWindow(), $cmd)
    } catch { }
}

function Write-ErrorLog([string]$Text) {
    foreach ($f in @($script:DesktopLog, $script:DataLog)) {
        try {
            $dir = Split-Path $f -Parent
            if (-not [string]::IsNullOrWhiteSpace($dir) -and -not (Test-Path -LiteralPath $dir)) {
                New-Item -ItemType Directory -Path $dir -Force | Out-Null
            }
            Add-Content -LiteralPath $f -Value $Text -Encoding UTF8
        } catch { }
    }
}

function Show-ErrorBox([string]$Text) {
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        [System.Windows.Forms.MessageBox]::Show($Text, 'ميزو - منظم اللاب', 'OK', 'Error') | Out-Null
        return
    } catch { }
    try {
        Add-Type -AssemblyName PresentationFramework -ErrorAction Stop
        [System.Windows.MessageBox]::Show($Text, 'ميزو - منظم اللاب') | Out-Null
        return
    } catch { }
    # Last resort: show the console and wait, so the message can never vanish silently.
    Set-ConsoleVisible $true
    Write-Host $Text
    Read-Host 'دوس Enter عشان تقفل النافذة دي'
}

function Repair-Shortcuts {
    # v3.1.2 black-window fix for installs updated in place: the in-program
    # update only replaces app\, so existing shortcuts still start
    # powershell.exe directly. Repoint every existing shortcut that belongs
    # to THIS install at wscript.exe + open-organizer.vbs, and refresh the
    # legacy launcher.vbs / منظم-اللاب.cmd in the install root. Never fatal:
    # if repair fails the program still opens and the failure is logged.
    try {
        if ((Split-Path $script:AppDir -Leaf) -ne 'app') { return }
        $vbsFile = Join-Path $script:AppDir 'open-organizer.vbs'
        if (-not (Test-Path -LiteralPath $vbsFile)) { return }
        $wscriptExe = Join-Path $env:SystemRoot 'System32\wscript.exe'
        $shortcutArgs = '"' + $vbsFile + '"'
        $isStandardInstall = ($script:InstallRoot -eq (Join-Path $env:LOCALAPPDATA 'MizoOrganizer'))
        $shell = New-Object -ComObject WScript.Shell
        $desktopFolders = @($script:DesktopDir, (Join-Path $env:USERPROFILE 'Desktop'))
        if ($env:OneDrive) { $desktopFolders += (Join-Path $env:OneDrive 'Desktop') }
        $desktopFolders = @($desktopFolders | Select-Object -Unique)
        $programsDir = [Environment]::GetFolderPath('Programs')
        $programsFolders = @(@($programsDir, (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs')) | Select-Object -Unique)
        foreach ($group in @($desktopFolders, $programsFolders)) {
            $foundAny = $false
            foreach ($folder in $group) {
                if ([string]::IsNullOrWhiteSpace($folder)) { continue }
                $lnk = Join-Path $folder 'منظم اللاب.lnk'
                if (-not (Test-Path -LiteralPath $lnk)) { continue }
                $foundAny = $true
                try {
                    $sc = $shell.CreateShortcut($lnk)
                    $pointsHere = ($sc.Arguments -like ('*' + $script:InstallRoot + '*')) -or ($sc.TargetPath -like ($script:InstallRoot + '*')) -or ($sc.WorkingDirectory -eq $script:InstallRoot)
                    if (-not $pointsHere) { continue }
                    if ($sc.TargetPath -eq $wscriptExe -and $sc.Arguments -eq $shortcutArgs) { continue }
                    $sc.TargetPath = $wscriptExe
                    $sc.Arguments = $shortcutArgs
                    $sc.WorkingDirectory = $script:InstallRoot
                    $iconPath = Join-Path $script:AppDir 'mizo.ico'
                    if (Test-Path -LiteralPath $iconPath) { $sc.IconLocation = $iconPath + ',0' }
                    $sc.Description = 'ميزو - منظم اللاب وتوفير المساحة'
                    $sc.Save()
                } catch { Write-ErrorLog ('Shortcut repair failed for ' + $lnk + ': ' + $_.Exception.Message) }
            }
            if (-not $foundAny -and $isStandardInstall) {
                # No shortcut at all in this group: recreate one in the real
                # folder only, so a deliberate deletion elsewhere is respected.
                try {
                    $folder = $group[0]
                    if (-not [string]::IsNullOrWhiteSpace($folder)) {
                        if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
                        $lnk = Join-Path $folder 'منظم اللاب.lnk'
                        $sc = $shell.CreateShortcut($lnk)
                        $sc.TargetPath = $wscriptExe
                        $sc.Arguments = $shortcutArgs
                        $sc.WorkingDirectory = $script:InstallRoot
                        $iconPath = Join-Path $script:AppDir 'mizo.ico'
                        if (Test-Path -LiteralPath $iconPath) { $sc.IconLocation = $iconPath + ',0' }
                        $sc.Description = 'ميزو - منظم اللاب وتوفير المساحة'
                        $sc.Save()
                    }
                } catch { Write-ErrorLog ('Shortcut recreate failed: ' + $_.Exception.Message) }
            }
        }
        $legacyVbs = Join-Path $script:InstallRoot 'launcher.vbs'
        if ((Test-Path -LiteralPath $legacyVbs) -or $isStandardInstall) {
            $legacyLine = 'CreateObject("WScript.Shell").Run "wscript.exe ""' + $vbsFile + '""", 0, False'
            $current = ''
            if (Test-Path -LiteralPath $legacyVbs) { $current = ((Get-Content -LiteralPath $legacyVbs -Raw -Encoding Unicode) + '').Trim() }
            if ($current -ne $legacyLine) { Set-Content -LiteralPath $legacyVbs -Value $legacyLine -Encoding Unicode }
        }
        $cmdFile = Join-Path $script:InstallRoot 'منظم-اللاب.cmd'
        if ((Test-Path -LiteralPath $cmdFile) -or $isStandardInstall) {
            $cmdLines = @('@echo off', 'start "" wscript.exe "%~dp0app\open-organizer.vbs"', 'exit')
            $desired = ($cmdLines -join "`r`n")
            $currentCmd = ''
            if (Test-Path -LiteralPath $cmdFile) { $currentCmd = ((Get-Content -LiteralPath $cmdFile -Raw -Encoding ASCII) + '').Trim() }
            if ($currentCmd -ne $desired) { Set-Content -LiteralPath $cmdFile -Value $cmdLines -Encoding ASCII }
        }
    } catch {
        Write-ErrorLog ('Shortcut repair failed: ' + $_.Exception.Message)
    }
}

try {
    Set-ConsoleVisible $false
    Repair-Shortcuts
    if (-not $HiddenLaunch -and $env:MIZO_NO_HIDDEN_RELAUNCH -ne '1') {
        # Started the old way (pre-3.1.2 shortcut, or powershell by hand):
        # this console may already be visible under Windows Terminal and
        # cannot be hidden from inside. Hand over to the wscript opener and
        # exit, so the black window closes and the program opens with no
        # console at all. Set MIZO_NO_HIDDEN_RELAUNCH=1 to debug in-console.
        $vbsFile = Join-Path $script:AppDir 'open-organizer.vbs'
        $wscriptExe = Join-Path $env:SystemRoot 'System32\wscript.exe'
        if ((Test-Path -LiteralPath $vbsFile) -and (Test-Path -LiteralPath $wscriptExe)) {
            try {
                $relaunchArgs = @(('"' + $vbsFile + '"'))
                if ($AutoScan) { $relaunchArgs += '-AutoScan' }
                Start-Process $wscriptExe -ArgumentList $relaunchArgs -ErrorAction Stop
                exit 0
            } catch {
                Write-ErrorLog ('Hidden relaunch failed, opening directly: ' + $_.Exception.Message)
            }
        }
    }
    $mainFile = Join-Path $script:AppDir 'mizo-organizer.ps1'
    if (-not (Test-Path -LiteralPath $mainFile)) {
        throw ('ملف البرنامج نفسه مش موجود: ' + $mainFile)
    }
    # Parse-check the program first, so a code error is reported with its line number
    # instead of killing a hidden console with no trace (the 3.1.0 bug).
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($mainFile, [ref]$tokens, [ref]$parseErrors)
    if ($null -ne $parseErrors -and $parseErrors.Count -gt 0) {
        $first = $parseErrors[0]
        throw ('في غلطة في كود البرنامج عند سطر ' + $first.Extent.StartLineNumber + ': ' + $first.Message)
    }
    & $mainFile -AutoScan:$AutoScan -HiddenLaunch
} catch {
    $err = $_
    $lines = @()
    $lines += '===== ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ====='
    $lines += 'البرنامج ما فتحش. السبب: ' + $err.Exception.Message
    $lines += 'نوع الخطأ: ' + $err.Exception.GetType().FullName
    if ($null -ne $err.InvocationInfo -and $err.InvocationInfo.PositionMessage) {
        $lines += 'المكان: ' + $err.InvocationInfo.PositionMessage
    }
    if ($err.ScriptStackTrace) {
        $lines += 'التفاصيل:'
        $lines += $err.ScriptStackTrace
    }
    $lines += ''
    Write-ErrorLog ($lines -join "`r`n")
    $message = 'البرنامج ما فتحش.' + "`r`n`r`n" +
        'السبب: ' + $err.Exception.Message + "`r`n`r`n" +
        'ابعت صورة الرسالة دي لميزو، وكمان ملف mizo-organizer-error.txt اللي هتلاقيه على سطح المكتب.'
    Show-ErrorBox $message
    exit 1
}
exit 0
