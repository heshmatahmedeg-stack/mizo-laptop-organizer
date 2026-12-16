# Mizo Laptop Organizer installer v3.1.2 - per-user install, no admin rights needed.
# Every step is shown in Arabic and written to install-log.txt on the Desktop.
# The window never closes by itself; the final message states success or the exact failure.
$ErrorActionPreference = 'Stop'
try {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName Microsoft.VisualBasic
} catch {
    Write-Host ('خطأ بدري في التثبيت: ' + $_.Exception.Message)
    exit 1
}
$sourceApp = Join-Path $PSScriptRoot 'app'
$installRoot = Join-Path $env:LOCALAPPDATA 'MizoOrganizer'
$appDir = Join-Path $installRoot 'app'
$dataDir = Join-Path $installRoot 'data'
$backupDir = Join-Path $installRoot 'backup'
$desktop = [Environment]::GetFolderPath('Desktop')
$programs = [Environment]::GetFolderPath('Programs')
$logFile = Join-Path $desktop 'install-log.txt'

function Write-Step([string]$Text) {
    Write-Host $Text
    try { Add-Content -LiteralPath $logFile -Value $Text -Encoding UTF8 } catch { }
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

try {
    Write-Step 'بنبدأ التثبيت...'
    if (-not (Test-Path -LiteralPath (Join-Path $sourceApp 'mizo-organizer.ps1')) -or -not (Test-Path -LiteralPath (Join-Path $sourceApp 'launcher.ps1')) -or -not (Test-Path -LiteralPath (Join-Path $sourceApp 'open-organizer.vbs'))) {
        Write-Step 'خطأ: ملفات البرنامج ناقصة جنب المثبّت. فك ضغط الملف كله في مجلد واحد وشغّل المثبّت من جواه.'
        [System.Windows.Forms.MessageBox]::Show('ملفات البرنامج ناقصة جنب المثبّت. فك ضغط الملف كله في مجلد واحد وشغّل «ثبّت-منظم-اللاب» من جواه.', 'ميزو') | Out-Null
        exit 1
    }
    Write-Step 'ملفات البرنامج موجودة.'

    $isUpgrade = Test-Path -LiteralPath (Join-Path $appDir 'mizo-organizer.ps1')
    foreach ($d in @($installRoot, $appDir, $dataDir, $backupDir)) {
        if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    }
    Write-Step ('مجلد التثبيت جاهز: ' + $installRoot)

    if ($isUpgrade) {
        $oldVersion = 'unknown'
        $oldVersionFile = Join-Path $appDir 'version.txt'
        if (Test-Path -LiteralPath $oldVersionFile) {
            $oldVersion = ((Get-Content -LiteralPath $oldVersionFile -Raw -Encoding UTF8) + '').Trim()
        }
        $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        Copy-Item -LiteralPath $appDir -Destination (Join-Path $backupDir ('app-' + $oldVersion + '-preinstall-' + $stamp)) -Recurse -Force
        Write-Step ('فيه نسخة قديمة ' + $oldVersion + '، عملنا منها نسخة احتياطية.')
    }

    Get-ChildItem -LiteralPath $sourceApp -Force | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $appDir -Recurse -Force }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'uninstall.ps1') -Destination (Join-Path $installRoot 'uninstall.ps1') -Force
    Write-Step 'ملفات البرنامج اتنسخت.'

    # Shortcuts point at wscript.exe + app\open-organizer.vbs: wscript is a GUI
    # program with no console at all, and it starts PowerShell hidden at
    # creation time. That is the only reliable no-black-window launch on
    # Windows 11, where Windows Terminal ignores -WindowStyle Hidden.
    # launcher.ps1 still catches any startup failure and shows it in Arabic,
    # so the program can never die silently (the 3.1.0 bug).
    $launcherFile = Join-Path $appDir 'launcher.ps1'
    $vbsFile = Join-Path $appDir 'open-organizer.vbs'
    $wscriptExe = Join-Path $env:SystemRoot 'System32\wscript.exe'
    $shortcutArgs = '"' + $vbsFile + '"'
    # Old shortcuts from earlier versions point at launcher.vbs: repoint that
    # file at the new opener too, so every old icon keeps working hidden.
    $vbsPath = Join-Path $installRoot 'launcher.vbs'
    $vbsLine = 'CreateObject("WScript.Shell").Run "wscript.exe ""' + $vbsFile + '""", 0, False'
    Set-Content -LiteralPath $vbsPath -Value $vbsLine -Encoding Unicode
    $launcherLines = @(
        '@echo off',
        'start "" wscript.exe "%~dp0app\open-organizer.vbs"',
        'exit'
    )
    Set-Content -LiteralPath (Join-Path $installRoot 'منظم-اللاب.cmd') -Value $launcherLines -Encoding ASCII
    Write-Step 'مشغّل البرنامج من غير شاشة سودا جاهز، وأي خطأ هيظهر برسالة واضحة.'

    $settingsFile = Join-Path $dataDir 'settings.json'
    if (-not (Test-Path -LiteralPath $settingsFile)) {
        $seed = [PSCustomObject]@{
            updateManifestUrl = ''
            checkOnStartup = $true
            declinedVersion = ''
            lastUpdateCheck = ''
        }
        $seed | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $settingsFile -Encoding UTF8
    }

    $legacyLastMove = Join-Path $installRoot 'last-move.json'
    $newLastMove = Join-Path $dataDir 'last-move.json'
    if ((Test-Path -LiteralPath $legacyLastMove) -and -not (Test-Path -LiteralPath $newLastMove)) {
        Copy-Item -LiteralPath $legacyLastMove -Destination $newLastMove
        [void](Send-ToRecycleBin $legacyLastMove)
    }

    # Shortcuts in every real Desktop location (OneDrive can redirect the Desktop),
    # plus Start Menu. Each location is tried separately and logged by full path.
    $shell = New-Object -ComObject WScript.Shell
    $desktopFolders = @($desktop, (Join-Path $env:USERPROFILE 'Desktop'))
    if ($env:OneDrive) { $desktopFolders += (Join-Path $env:OneDrive 'Desktop') }
    $desktopFolders = $desktopFolders | Select-Object -Unique
    $programsFolders = @($programs, (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs')) | Select-Object -Unique
    $madeDesktop = @()
    $madePrograms = @()
    foreach ($folder in $desktopFolders) {
        try {
            if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
            $lnk = Join-Path $folder 'منظم اللاب.lnk'
            $shortcut = $shell.CreateShortcut($lnk)
            $shortcut.TargetPath = $wscriptExe
            $shortcut.Arguments = $shortcutArgs
            $shortcut.WorkingDirectory = $installRoot
            $iconPath = Join-Path $appDir 'mizo.ico'
            if (Test-Path -LiteralPath $iconPath) { $shortcut.IconLocation = $iconPath + ',0' }
            $shortcut.Description = 'ميزو - منظم اللاب وتوفير المساحة'
            $shortcut.Save()
            if (Test-Path -LiteralPath $lnk) { $madeDesktop += $lnk; Write-Step ('اختصار سطح المكتب اتعمل: ' + $lnk) }
        } catch { Write-Step ('تنبيه: ما قدرناش نعمل اختصار سطح مكتب في ' + $folder + ' - ' + $_.Exception.Message) }
    }
    foreach ($folder in $programsFolders) {
        try {
            if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
            $lnk = Join-Path $folder 'منظم اللاب.lnk'
            $shortcut = $shell.CreateShortcut($lnk)
            $shortcut.TargetPath = $wscriptExe
            $shortcut.Arguments = $shortcutArgs
            $shortcut.WorkingDirectory = $installRoot
            $iconPath = Join-Path $appDir 'mizo.ico'
            if (Test-Path -LiteralPath $iconPath) { $shortcut.IconLocation = $iconPath + ',0' }
            $shortcut.Description = 'ميزو - منظم اللاب وتوفير المساحة'
            $shortcut.Save()
            if (Test-Path -LiteralPath $lnk) { $madePrograms += $lnk; Write-Step ('اختصار قائمة ابدأ اتعمل: ' + $lnk) }
        } catch { Write-Step ('تنبيه: ما قدرناش نعمل اختصار قائمة ابدأ في ' + $folder + ' - ' + $_.Exception.Message) }
    }

    # Verification: never claim success unless everything is really there.
    Write-Step 'بنراجع إن كل حاجة في مكانها...'
    $missing = @()
    foreach ($f in @('mizo-organizer.ps1', 'launcher.ps1', 'open-organizer.vbs', 'version.txt', 'config.json', 'core\MizoOrganizer.Core.psm1', 'plugins\PluginHost.psm1', 'plugins\device-info\plugin.json', 'plugins\device-info\MizoDeviceInfo.psm1')) {
        if (-not (Test-Path -LiteralPath (Join-Path $appDir $f))) { $missing += ('ملف البرنامج ' + $f) }
    }
    # Parse-check both scripts: a code error must fail HERE, loudly, not on first click.
    foreach ($f in @('mizo-organizer.ps1', 'launcher.ps1', 'core\MizoOrganizer.Core.psm1', 'plugins\PluginHost.psm1', 'plugins\device-info\MizoDeviceInfo.psm1')) {
        $checkTokens = $null
        $checkErrors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $appDir $f), [ref]$checkTokens, [ref]$checkErrors)
        if ($null -ne $checkErrors -and $checkErrors.Count -gt 0) {
            $missing += ('غلطة في كود ' + $f + ' عند سطر ' + $checkErrors[0].Extent.StartLineNumber + ': ' + $checkErrors[0].Message)
        }
    }
    if ($madeDesktop.Count -eq 0) { $missing += 'اختصار سطح المكتب' }
    if ($madePrograms.Count -eq 0) { $missing += 'اختصار قائمة ابدأ' }

    if ($missing.Count -gt 0) {
        $detail = 'التثبيت ما كملش، الناقص: ' + ($missing -join '، ')
        Write-Step ('خطأ: ' + $detail)
        [System.Windows.Forms.MessageBox]::Show($detail + "`r`n" + 'ابعت صورة الرسالة دي وملف install-log.txt اللي على سطح المكتب لميزو.', 'ميزو - التثبيت ما كملش') | Out-Null
        exit 1
    }
    Write-Step 'المراجعة تمام: ملفات البرنامج والاختصارات موجودين.'

    $newVersion = ((Get-Content -LiteralPath (Join-Path $appDir 'version.txt') -Raw -Encoding UTF8) + '').Trim()
    Write-Step ('تم التثبيت بنجاح، إصدار ' + $newVersion + '.')
    $message = 'تم التثبيت بنجاح، «منظم اللاب» إصدار ' + $newVersion + '.' + "`r`n`r`n" +
        'هتلاقيه على سطح المكتب وفي قائمة ابدأ باسم «منظم اللاب».' + "`r`n" +
        'إعداداتك وسجلك محفوظين لوحدهم ومش هيتلمسوا في التحديثات.' + "`r`n`r`n" +
        'أفتحه دلوقتي؟'
    $answer = [System.Windows.Forms.MessageBox]::Show($message, 'ميزو - التثبيت خلص', 'YesNo', 'Information')
    if ($answer -eq 'Yes') {
        try {
            Start-Process $wscriptExe -ArgumentList @(('"' + $vbsFile + '"'))
        } catch { Write-Step ('تنبيه: التثبيت خلص بس البرنامج ما فتحش لوحده: ' + $_.Exception.Message) }
    }
    exit 0
} catch {
    Write-Step ('خطأ: التثبيت فشل: ' + $_.Exception.Message)
    try { Add-Content -LiteralPath $logFile -Value ($_.ScriptStackTrace) -Encoding UTF8 } catch { }
    [System.Windows.Forms.MessageBox]::Show('التثبيت فشل: ' + $_.Exception.Message + "`r`n" + 'ابعت صورة الرسالة دي وملف install-log.txt اللي على سطح المكتب لميزو.', 'ميزو') | Out-Null
    exit 1
}
