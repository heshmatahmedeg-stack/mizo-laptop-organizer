param([switch]$AutoScan, [switch]$HiddenLaunch)
# v3.1.2: if this file was started directly from a console (old shortcut or by
# hand), hand over to the wscript opener first so no black console window stays
# on screen (Windows Terminal ignores -WindowStyle Hidden). The normal path is
# open-organizer.vbs -> launcher.ps1 -> here, always with -HiddenLaunch.
if (-not $HiddenLaunch -and $env:MIZO_NO_HIDDEN_RELAUNCH -ne '1') {
    try {
        $guardVbs = Join-Path $PSScriptRoot 'open-organizer.vbs'
        $guardWscript = Join-Path $env:SystemRoot 'System32\wscript.exe'
        if ((Test-Path -LiteralPath $guardVbs) -and (Test-Path -LiteralPath $guardWscript)) {
            $guardArgs = @(('"' + $guardVbs + '"'))
            if ($AutoScan) { $guardArgs += '-AutoScan' }
            Start-Process $guardWscript -ArgumentList $guardArgs -ErrorAction Stop
            return
        }
    } catch { }
}
# Mizo Laptop Organizer v3.4 - professional RTL platform interface (sidebar sections:
# organizer, tools library, device info, app store coming soon) plus tools library (Plugins platform:
# app\core logic module, app\plugins host, 'مواصفات جهازي' first official plugin).
# Same safe organizer behaviour, settings and data as 3.1.2; updates only with user approval.
# Safe scan first: nothing deleted or moved without user choice and confirmation.
# No silent update ever: check -> show notes -> user approves -> download -> verify SHA256 -> backup -> swap -> rollback on failure.
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# Hide the black PowerShell console: only the program window should ever show.
try {
    Add-Type -Name ConsoleWin -Namespace Mizo -MemberDefinition '[DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow(); [DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr hWnd, int nCmdShow);'
    [void][Mizo.ConsoleWin]::ShowWindow([Mizo.ConsoleWin]::GetConsoleWindow(), 0)
} catch { }
Add-Type -AssemblyName Microsoft.VisualBasic

$ErrorActionPreference = 'SilentlyContinue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

# --- Paths: program files and user data are separate; updates replace app\ only, never data\ ---
$script:AppDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($script:AppDir)) { $script:AppDir = (Get-Location).Path }
if ((Split-Path $script:AppDir -Leaf) -eq 'app') {
    $script:InstallRoot = Split-Path $script:AppDir -Parent
} else {
    $script:InstallRoot = $script:AppDir
}
$script:DataDir = Join-Path $script:InstallRoot 'data'
$script:AppBackupDir = Join-Path $script:InstallRoot 'backup'
$script:UpdatesDir = Join-Path $script:DataDir 'updates'
foreach ($d in @($script:DataDir, $script:AppBackupDir, $script:UpdatesDir)) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}
$script:StateDir = $script:DataDir
$script:LogFile = Join-Path $script:DataDir 'mizo-organizer-log.txt'
$script:SettingsFile = Join-Path $script:DataDir 'settings.json'
$script:BackupRoot = Join-Path $env:USERPROFILE 'Mizo-Organizer-Backup'
$script:Proposals = New-Object System.Collections.ArrayList

$script:Version = '3.4.0'
$versionFile = Join-Path $script:AppDir 'version.txt'
if (Test-Path -LiteralPath $versionFile) {
    $v = (Get-Content -LiteralPath $versionFile -Raw -Encoding UTF8).Trim()
    if ($v) { $script:Version = $v }
}

function Write-Log([string]$Text) {
    $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $Text
    Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8
}
function Format-Size([long]$Bytes) {
    if ($Bytes -ge 1GB) { return ('{0:N2} جيجا' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N1} ميجا' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N0} كيلوبايت' -f ($Bytes / 1KB)) }
    return ($Bytes.ToString() + ' بايت')
}
function Get-FolderSize([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return [long]0 }
    $sum = [long]0
    Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object { $sum += $_.Length }
    return $sum
}
function Test-ProtectedPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $true }
    $p = $Path.ToLowerInvariant()
    $bad = @('\windows\', '\program files\', '\program files (x86)\', '\programdata\', '\system volume information\', '\$recycle.bin\')
    foreach ($b in $bad) { if ($p.Contains($b)) { return $true } }
    if ($p -match '^[a-z]:\\?$') { return $true }
    return $false
}
function Send-ToRecycleBin([string]$Path) {
    if (Test-ProtectedPath $Path) { return $false }
    try {
        if (Test-Path -LiteralPath $Path -PathType Container) {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($Path, 'OnlyErrorDialogs', 'SendToRecycleBin')
        } else {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($Path, 'OnlyErrorDialogs', 'SendToRecycleBin')
        }
        return $true
    } catch { return $false }
}
function Get-UniqueDest([string]$Dest) {
    if (-not (Test-Path -LiteralPath $Dest)) { return $Dest }
    $dir = Split-Path $Dest -Parent
    $name = [IO.Path]::GetFileNameWithoutExtension($Dest)
    $ext = [IO.Path]::GetExtension($Dest)
    $i = 1
    do { $candidate = Join-Path $dir ($name + ' (' + $i + ')' + $ext); $i++ } while (Test-Path -LiteralPath $candidate)
    return $candidate
}
function Move-Safe([string]$Source, [string]$DestDir) {
    if (Test-ProtectedPath $Source) { return $null }
    if (-not (Test-Path -LiteralPath $Source)) { return $null }
    if (-not (Test-Path -LiteralPath $DestDir)) { New-Item -ItemType Directory -Path $DestDir -Force | Out-Null }
    $dest = Get-UniqueDest (Join-Path $DestDir (Split-Path $Source -Leaf))
    try {
        Move-Item -LiteralPath $Source -Destination $dest -ErrorAction Stop
        Write-Log ('MOVE: ' + $Source + ' -> ' + $dest)
        return $dest
    } catch { return $null }
}
function Save-LastMove($Pairs) {
    $file = Join-Path $script:StateDir 'last-move.json'
    @($Pairs) | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $file -Encoding UTF8
}

# --- Settings live in data\ and are never touched by updates ---
function Load-Settings {
    $defaults = [PSCustomObject]@{
        updateManifestUrl = ''
        checkOnStartup = $true
        declinedVersion = ''
        lastUpdateCheck = ''
        quietMode = $false
        uiMode = 'advanced'
    }
    if (Test-Path -LiteralPath $script:SettingsFile) {
        try {
            $loaded = Get-Content -LiteralPath $script:SettingsFile -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($prop in @($defaults.PSObject.Properties | ForEach-Object { $_.Name })) {
                if ($null -eq $loaded.PSObject.Properties[$prop]) {
                    $loaded | Add-Member -NotePropertyName $prop -NotePropertyValue $defaults.$prop
                }
            }
            # v3.4 fields fail safe: only a real boolean true enables quiet
            # mode (the string 'false' must never read as true), and uiMode
            # is only ever 'simple' or 'advanced' (default keeps the old UI).
            $loaded.quietMode = ($loaded.quietMode -is [bool] -and $loaded.quietMode)
            if ($loaded.uiMode -ne 'simple') { $loaded.uiMode = 'advanced' }
            return $loaded
        } catch { return $defaults }
    }
    return $defaults
}
function Save-Settings($Settings) {
    try {
        $Settings | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $script:SettingsFile -Encoding UTF8 -ErrorAction Stop
        return $true
    } catch {
        Write-Log ('SETTINGS save failed: ' + $_.Exception.Message)
        return $false
    }
}
$script:Settings = Load-Settings
function Get-ManifestUrl {
    if (-not [string]::IsNullOrWhiteSpace($script:Settings.updateManifestUrl)) {
        return $script:Settings.updateManifestUrl.Trim()
    }
    $configFile = Join-Path $script:AppDir 'config.json'
    if (Test-Path -LiteralPath $configFile) {
        try {
            $config = Get-Content -LiteralPath $configFile -Raw -Encoding UTF8 | ConvertFrom-Json
            if (-not [string]::IsNullOrWhiteSpace($config.manifestUrl)) { return $config.manifestUrl.Trim() }
        } catch { }
    }
    return ''
}

# --- v3 interface: light clean background, navy header, drive cards, flat colored buttons ---
# Light background chosen over full dark: clearer for a non-technical eye and closer to
# official Windows tools, which reads as trustworthy. Navy is kept for the header only.
# Buttons are bold Arabic text only, no symbols: decorative glyphs can render as
# missing-glyph boxes in Segoe UI/GDI, and a clear label beats decoration.
function Get-Color([string]$Hex) {
    return [System.Drawing.ColorTranslator]::FromHtml($Hex)
}
function New-RoundedPath($Rect, [int]$Radius) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $maxRadius = [int]([math]::Min($Rect.Width, $Rect.Height) / 2)
    if ($Radius -gt $maxRadius) { $Radius = $maxRadius }
    if ($Radius -le 0) { $path.AddRectangle($Rect); return $path }
    $d = $Radius * 2
    $path.AddArc($Rect.X, $Rect.Y, $d, $d, 180, 90)
    $path.AddArc($Rect.Right - $d, $Rect.Y, $d, $d, 270, 90)
    $path.AddArc($Rect.Right - $d, $Rect.Bottom - $d, $d, $d, 0, 90)
    $path.AddArc($Rect.X, $Rect.Bottom - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}
function Set-RoundedRegion($Control, [int]$Radius) {
    if ($Control.Width -le 0 -or $Control.Height -le 0) { return }
    $rect = New-Object System.Drawing.Rectangle(0, 0, $Control.Width, $Control.Height)
    $path = New-RoundedPath $rect $Radius
    $Control.Region = New-Object System.Drawing.Region($path)
}
# Rounded corners must be redrawn whenever DPI auto-scaling resizes a control,
# otherwise the old region clips the resized button. Re-apply on every SizeChanged.
$script:RoundedHandler = { param($sender, $e) Set-RoundedRegion $sender ([int]$sender.Tag) }
function Register-Rounded($Control, [int]$Radius) {
    $Control.Tag = $Radius
    Set-RoundedRegion $Control $Radius
    $Control.Add_SizeChanged($script:RoundedHandler)
}
# Paint handler for white rounded cards (drive cards and the status strip).
$script:CardPaint = {
    param($sender, $e)
    $e.Graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $rect = New-Object System.Drawing.Rectangle(0, 0, ($sender.Width - 1), ($sender.Height - 1))
    $path = New-RoundedPath $rect 14
    $fill = New-Object System.Drawing.SolidBrush (Get-Color '#1C1F24')
    $pen = New-Object System.Drawing.Pen (Get-Color '#2A2E35'), 1
    $e.Graphics.FillPath($fill, $path)
    $e.Graphics.DrawPath($pen, $path)
    $fill.Dispose(); $pen.Dispose(); $path.Dispose()
}
# Owner-drawn thin progress bar: green under 75% full, amber 75-85%, red over 85%.
$script:BarPaint = {
    param($sender, $e)
    $e.Graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $pct = [double]$sender.Tag.Percent
    if ($pct -lt 0) { $pct = 0 }
    if ($pct -gt 100) { $pct = 100 }
    $w = $sender.Width - 1
    $h = $sender.Height - 1
    if ($w -le 0 -or $h -le 0) { return }
    $radius = [math]::Min(6, [int]($h / 2))
    $trackRect = New-Object System.Drawing.Rectangle(0, 0, $w, $h)
    $trackPath = New-RoundedPath $trackRect $radius
    $trackBrush = New-Object System.Drawing.SolidBrush (Get-Color '#2A2E35')
    $e.Graphics.FillPath($trackBrush, $trackPath)
    $trackBrush.Dispose(); $trackPath.Dispose()
    $fillWidth = [int][math]::Round($w * $pct / 100)
    if ($fillWidth -gt 0) {
        # Even under 3% the fill must show: smallest drawable pill is one diameter wide.
        if ($fillWidth -lt ($radius * 2)) { $fillWidth = [math]::Min($w, $radius * 2) }
        # RTL: the bar fills from the right, the reading start side.
        $fillRect = New-Object System.Drawing.Rectangle(($w - $fillWidth), 0, $fillWidth, $h)
        $fillPath = New-RoundedPath $fillRect $radius
        $fillBrush = New-Object System.Drawing.SolidBrush (Get-Color ([string]$sender.Tag.Color))
        $e.Graphics.FillPath($fillBrush, $fillPath)
        $fillBrush.Dispose(); $fillPath.Dispose()
    }
}

# Fluent RTL dark identity (Gemini design, adapted to WinForms): prefer Cairo /
# IBM Plex Sans Arabic when installed, else Segoe UI. No font is downloaded.
$script:UiFont = 'Segoe UI'
try {
    $installedFonts = (New-Object System.Drawing.Text.InstalledFontCollection).Families | ForEach-Object { $_.Name }
    foreach ($candidate in @('Cairo', 'IBM Plex Sans Arabic')) {
        if ($installedFonts -contains $candidate) { $script:UiFont = $candidate; break }
    }
} catch { }
$form = New-Object System.Windows.Forms.Form
$form.Text = 'ميزو - منظم اللاب وتوفير المساحة - إصدار ' + $script:Version
$form.AutoScaleDimensions = New-Object System.Drawing.SizeF(96, 96)
$form.AutoScaleMode = 'Dpi'
$form.ClientSize = New-Object System.Drawing.Size(1184, 760)
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedSingle'
$form.MaximizeBox = $false
$form.RightToLeft = 'Yes'
$form.RightToLeftLayout = $false
$form.BackColor = Get-Color '#121417'
$form.Font = New-Object System.Drawing.Font($script:UiFont, 11)
$iconFile = Join-Path $script:AppDir 'mizo.ico'
if (Test-Path -LiteralPath $iconFile) {
    try { $form.Icon = New-Object System.Drawing.Icon($iconFile) } catch { }
}
$toolTip = New-Object System.Windows.Forms.ToolTip

# Header band (navy), title on the right (RTL start), version pill on the left.
$header = New-Object System.Windows.Forms.Panel
$header.Location = New-Object System.Drawing.Point(0, 0)
$header.Size = New-Object System.Drawing.Size(1184, 76)
$header.BackColor = Get-Color '#121417'
$form.Controls.Add($header)
$accentStrip = New-Object System.Windows.Forms.Panel
$accentStrip.Location = New-Object System.Drawing.Point(0, 76)
$accentStrip.Size = New-Object System.Drawing.Size(1184, 4)
$accentStrip.BackColor = Get-Color '#06B6D4'
$form.Controls.Add($accentStrip)

if (Test-Path -LiteralPath $iconFile) {
    try {
        $headerIcon = New-Object System.Windows.Forms.PictureBox
        $headerIcon.Location = New-Object System.Drawing.Point(1120, 14)
        $headerIcon.Size = New-Object System.Drawing.Size(48, 48)
        $headerIcon.SizeMode = 'StretchImage'
        $headerIcon.Image = (New-Object System.Drawing.Icon($iconFile, 48, 48)).ToBitmap()
        $header.Controls.Add($headerIcon)
    } catch { }
}

$title = New-Object System.Windows.Forms.Label
$title.Text = 'منظم اللاب'
$title.Location = New-Object System.Drawing.Point(240, 4)
$title.Size = New-Object System.Drawing.Size(864, 36)
$title.TextAlign = 'MiddleRight'
$title.ForeColor = Get-Color '#FFFFFF'
$title.BackColor = Get-Color '#121417'
$title.Font = New-Object System.Drawing.Font($script:UiFont, 19, [System.Drawing.FontStyle]::Bold)
$header.Controls.Add($title)

$subtitle = New-Object System.Windows.Forms.Label
$subtitle.Text = 'منصة أدواتك الذكية، افحص الأول واختار بنفسك. مفيش مسح ولا نقل من غير تأكيدك.'
$subtitle.Location = New-Object System.Drawing.Point(240, 44)
$subtitle.Size = New-Object System.Drawing.Size(864, 24)
$subtitle.TextAlign = 'MiddleRight'
$subtitle.ForeColor = Get-Color '#CBD5E1'
$subtitle.BackColor = Get-Color '#121417'
$subtitle.Font = New-Object System.Drawing.Font($script:UiFont, 11)
$header.Controls.Add($subtitle)

$versionPill = New-Object System.Windows.Forms.Label
$versionPill.Text = 'إصدار ' + $script:Version
$versionPill.Location = New-Object System.Drawing.Point(20, 20)
$versionPill.Size = New-Object System.Drawing.Size(140, 36)
$versionPill.TextAlign = 'MiddleCenter'
$versionPill.ForeColor = Get-Color '#FFFFFF'
$versionPill.BackColor = Get-Color '#2563EB'
$versionPill.Font = New-Object System.Drawing.Font($script:UiFont, 12, [System.Drawing.FontStyle]::Bold)
Register-Rounded $versionPill 17
$header.Controls.Add($versionPill)

# Drive cards: C on the right (RTL first), D on the left.
$script:DriveCards = @{}
function New-DriveCard([string]$Letter, [string]$Subtitle, [int]$X) {
    $card = New-Object System.Windows.Forms.Panel
    $card.Location = New-Object System.Drawing.Point($X, 96)
    $card.Size = New-Object System.Drawing.Size(436, 100)
    $card.BackColor = Get-Color '#121417'
    $card.Add_Paint($script:CardPaint)
    $form.Controls.Add($card)

    $badge = New-Object System.Windows.Forms.Label
    $badge.Text = $Letter
    $badge.Location = New-Object System.Drawing.Point(382, 12)
    $badge.Size = New-Object System.Drawing.Size(38, 38)
    $badge.TextAlign = 'MiddleCenter'
    $badge.ForeColor = Get-Color '#FFFFFF'
    $badge.BackColor = Get-Color '#2563EB'
    $badge.Font = New-Object System.Drawing.Font($script:UiFont, 18, [System.Drawing.FontStyle]::Bold)
    Register-Rounded $badge 10
    $card.Controls.Add($badge)

    $name = New-Object System.Windows.Forms.Label
    $name.Text = 'قرص ' + $Letter + ' - ' + $Subtitle
    $name.Location = New-Object System.Drawing.Point(148, 14)
    $name.Size = New-Object System.Drawing.Size(220, 32)
    $name.TextAlign = 'MiddleRight'
    $name.ForeColor = Get-Color '#F9FAFB'
    $name.BackColor = Get-Color '#1C1F24'
    $name.Font = New-Object System.Drawing.Font($script:UiFont, 13.5, [System.Drawing.FontStyle]::Bold)
    $card.Controls.Add($name)

    $percent = New-Object System.Windows.Forms.Label
    $percent.Text = ''
    $percent.Location = New-Object System.Drawing.Point(16, 14)
    $percent.Size = New-Object System.Drawing.Size(140, 32)
    $percent.TextAlign = 'MiddleLeft'
    $percent.ForeColor = Get-Color '#059669'
    $percent.BackColor = Get-Color '#1C1F24'
    $percent.Font = New-Object System.Drawing.Font($script:UiFont, 15, [System.Drawing.FontStyle]::Bold)
    $card.Controls.Add($percent)

    $bar = New-Object System.Windows.Forms.Panel
    $bar.Location = New-Object System.Drawing.Point(20, 60)
    $bar.Size = New-Object System.Drawing.Size(396, 12)
    $bar.BackColor = Get-Color '#1C1F24'
    $bar.Tag = @{ Percent = 0; Color = '#10B981' }
    $bar.Add_Paint($script:BarPaint)
    $card.Controls.Add($bar)

    $detail = New-Object System.Windows.Forms.Label
    $detail.Text = ''
    $detail.Location = New-Object System.Drawing.Point(20, 78)
    $detail.Size = New-Object System.Drawing.Size(396, 22)
    $detail.TextAlign = 'MiddleRight'
    $detail.ForeColor = Get-Color '#9CA3AF'
    $detail.BackColor = Get-Color '#1C1F24'
    $detail.Font = New-Object System.Drawing.Font($script:UiFont, 11)
    $card.Controls.Add($detail)

    $script:DriveCards[$Letter] = @{ Percent = $percent; Bar = $bar; Detail = $detail }
}
New-DriveCard 'C' 'النظام والبرامج' 508
New-DriveCard 'D' 'ملفاتك والتخزين' 20

function Update-DriveCards {
    foreach ($letter in @('C', 'D')) {
        $refs = $script:DriveCards[$letter]
        $d = Get-PSDrive -Name $letter -ErrorAction SilentlyContinue
        if ($null -eq $d -or $null -eq $d.Free -or $null -eq $d.Used) {
            $refs.Percent.Text = '-'
            $refs.Percent.ForeColor = Get-Color '#94A3B8'
            $refs.Detail.Text = 'القرص ده مش موجود على الجهاز.'
            $refs.Bar.Tag = @{ Percent = 0; Color = '#94A3B8' }
            $refs.Bar.Invalidate()
            continue
        }
        $free = [double]$d.Free
        $used = [double]$d.Used
        $total = $free + $used
        $pct = 0
        if ($total -gt 0) { $pct = [math]::Round($used * 100 / $total) }
        $color = '#10B981'
        if ($pct -gt 85) { $color = '#EF4444' }
        elseif ($pct -ge 75) { $color = '#F59E0B' }
        $refs.Percent.Text = 'ممتلئ ' + ([string]$pct) + '%'
        $refs.Percent.ForeColor = Get-Color $color
        $refs.Detail.Text = 'الفاضي: ' + ('{0:N1}' -f ($free / 1GB)) + ' جيجا من أصل ' + ('{0:N1}' -f ($total / 1GB)) + ' جيجا'
        $refs.Bar.Tag = @{ Percent = $pct; Color = $color }
        $refs.Bar.Invalidate()
    }
}

# Action buttons, right to left: scan first and widest, one color per action.
$buttons = @(
    @{ Key = 'scan';     Text = 'افحص الجهاز';          X = 812; W = 132; Back = '#2563EB'; Hover = '#1D4ED8'; Fore = '#FFFFFF'; Bold = $true; Tip = 'بيشوف المساحة والملفات الكبيرة بس، مش بيمسح ولا بينقل أي حاجة.' },
    @{ Key = 'clean';    Text = 'وفّر مساحة';           X = 692; W = 112; Back = '#1C1F24'; Hover = '#242932'; Fore = '#F9FAFB'; Bold = $true; Tip = 'بيعلّم على المؤقتات والكاش وسلة المحذوفات، وانت تراجع وتأكد قبل أي مسح.' },
    @{ Key = 'move';     Text = 'انقل الكبير لـ D';     X = 556; W = 128; Back = '#1C1F24'; Hover = '#242932'; Fore = '#F9FAFB'; Bold = $true; Tip = 'بيعلّم على الملفات الكبيرة اللي على C عشان تتنقل لـ D بأمان، وتقدر تتراجع.' },
    @{ Key = 'games';    Text = 'انقل الألعاب لـ D';    X = 420; W = 128; Back = '#1C1F24'; Hover = '#242932'; Fore = '#F9FAFB'; Bold = $true; Tip = 'بيشوف ألعاب Steam الكبيرة اللي على C ويمشي معاك لنقلها لـ D بالطريقة الرسمية من Steam نفسه، وبيوضح حل Google Play Games الآمن.' },
    @{ Key = 'organize'; Text = 'نظّم التنزيلات';       X = 290; W = 122; Back = '#1C1F24'; Hover = '#242932'; Fore = '#F9FAFB'; Bold = $true; Tip = 'بيعلّم على التنزيلات القديمة والمكررة، وبتتنقل لمجلد احتياطي مش بتتمسح.' },
    @{ Key = 'undo';     Text = 'تراجع عن آخر نقل';     X = 144; W = 138; Back = '#1C1F24'; Hover = '#242932'; Fore = '#F9FAFB'; Bold = $true; Tip = 'بيرجع ملفات آخر عملية نقل لمكانها الأصلي.' },
    @{ Key = 'update';   Text = 'في تحديث؟';            X = 20;  W = 116; Back = '#1C1F24'; Hover = '#242932'; Fore = '#F9FAFB'; Bold = $true; Tip = 'بيدور على نسخة جديدة، ولو فيه هيعرضها عليك الأول ومش هيتثبت حاجة من غير موافقتك.' }
)
$btnRefs = @{}
foreach ($b in $buttons) {
    $btn = New-Object System.Windows.Forms.Button
    $btn.Text = $b.Text
    $btn.Location = New-Object System.Drawing.Point($b.X, 212)
    $btn.Size = New-Object System.Drawing.Size($b.W, 50)
    $btn.FlatStyle = 'Flat'
    $btn.BackColor = Get-Color $b.Back
    $btn.ForeColor = Get-Color $b.Fore
    $btn.FlatAppearance.MouseOverBackColor = Get-Color $b.Hover
    $btn.FlatAppearance.MouseDownBackColor = Get-Color $b.Hover
    if ($b.Key -ne 'scan') {
        $btn.FlatAppearance.BorderSize = 1
        $btn.FlatAppearance.BorderColor = Get-Color '#2A2E35'
    } else {
        $btn.FlatAppearance.BorderSize = 0
    }
    if ($b.Bold) {
        $btn.Font = New-Object System.Drawing.Font($script:UiFont, 12, [System.Drawing.FontStyle]::Bold)
    } else {
        $btn.Font = New-Object System.Drawing.Font($script:UiFont, 11.5, [System.Drawing.FontStyle]::Bold)
    }
    $btn.Cursor = 'Hand'
    Register-Rounded $btn 10
    $toolTip.SetToolTip($btn, $b.Tip)
    $form.Controls.Add($btn)
    $btnRefs[$b.Key] = $btn
}

# --- Tools library (Plugins platform) ---
# Plugins are discovered from app\plugins\<id>\plugin.json by PluginHost.psm1
# and appear here automatically - adding a tool needs no UI change. Registry
# (grants/enabled) and per-plugin logs live in data\, never in app\, so an
# update replacing app\ cannot wipe the user's permission decisions.
$script:PluginsRoot = Join-Path $script:AppDir 'plugins'
$script:PluginRegistryFile = Join-Path $script:DataDir 'plugins-registry.json'
$script:PluginLogRoot = Join-Path $script:DataDir 'plugin-logs'
$script:PluginHostLoaded = $false
$script:PluginHostError = ''
try {
    $hostModule = Join-Path $script:PluginsRoot 'PluginHost.psm1'
    if (-not (Test-Path -LiteralPath $hostModule)) { throw 'ملف مضيف الإضافات مش موجود في حزمة البرنامج.' }
    Import-Module $hostModule -Force -ErrorAction Stop
    $script:PluginHostLoaded = $true
} catch {
    $script:PluginHostError = $_.Exception.Message
    Write-Log ('PLUGINS host load failed: ' + $script:PluginHostError)
}
function Get-ToolsCatalog {
    if (-not $script:PluginHostLoaded) { return @() }
    try {
        return @(Get-MizoPluginCatalog -PluginsRoot $script:PluginsRoot -RegistryPath $script:PluginRegistryFile)
    } catch {
        Write-Log ('PLUGINS catalog failed: ' + $_.Exception.Message)
        return @()
    }
}
function Get-PermissionArabic([string]$Permission) {
    switch ($Permission) {
        'device.read' { return 'قراءة مواصفات الجهاز (قراءة فقط، من غير أي تعديل أو إرسال للإنترنت)' }
        'storage.read' { return 'قراءة مساحات الأقراص' }
        'report.export.local' { return 'تصدير تقرير PDF على جهازك في مكان تختاره بنفسك' }
        'assistant.commands' { return 'استدعاء أوامر الأداة من المساعد الذكي مستقبلاً' }
        'network.update-check' { return 'فحص تحديثات الأداة من الإنترنت' }
        default { return $Permission }
    }
}
function Confirm-PluginReady($Plugin) {
    # Returns $true when the plugin may run: valid, permissions granted by an
    # approval bound to this plugin+version+permission set, and enabled.
    if (-not $Plugin.Valid) {
        [System.Windows.Forms.MessageBox]::Show('تعريف الأداة دي غير صالح ومش هتشتغل:' + "`r`n" + ($Plugin.Problems -join "`r`n"), 'ميزو') | Out-Null
        return $false
    }
    if ($Plugin.Enabled) { return $true }
    if (@($Plugin.MissingPermissions).Count -gt 0) {
        $lines = @($Plugin.Permissions | ForEach-Object { '- ' + (Get-PermissionArabic $_) })
        $message = 'الأداة «' + $Plugin.Name + '» (إصدار ' + $Plugin.Version + ') محتاجة موافقتك على الصلاحيات دي بالذات:' + "`r`n`r`n" +
            ($lines -join "`r`n") + "`r`n`r`n" +
            'مفيش صلاحيات عامة، والموافقة مرتبطة بالأداة وإصدارها وصلاحياتها دي بس. توافق؟'
        $answer = [System.Windows.Forms.MessageBox]::Show($message, 'موافقة على صلاحيات أداة', 'YesNo', 'Question')
        if ($answer -ne 'Yes') {
            $status.Text = 'ما وافقتش على صلاحيات «' + $Plugin.Name + '»، فمش هتشتغل.'
            return $false
        }
        try {
            $approval = New-MizoPluginApproval -PluginId $Plugin.Id -Version $Plugin.Version -Permissions @($Plugin.Permissions)
            $grant = Grant-MizoPluginPermissions -PluginsRoot $script:PluginsRoot -PluginId $Plugin.Id -Approval $approval -RegistryPath $script:PluginRegistryFile -LogRoot $script:PluginLogRoot
        } catch {
            [System.Windows.Forms.MessageBox]::Show('منح الصلاحيات فشل: ' + $_.Exception.Message, 'ميزو') | Out-Null
            return $false
        }
        if (-not $grant.Success) {
            [System.Windows.Forms.MessageBox]::Show('منح الصلاحيات اترفض: ' + $grant.Error, 'ميزو') | Out-Null
            return $false
        }
        Write-Log ('PLUGINS granted ' + $Plugin.Id + ' v' + $Plugin.Version + ': ' + (@($Plugin.Permissions) -join ','))
        return $true
    }
    # Permissions granted but the user had disabled it: ask before re-enabling.
    $answer = [System.Windows.Forms.MessageBox]::Show('الأداة «' + $Plugin.Name + '» معطلة حالياً. تفعّلها وتشتغل؟', 'ميزو', 'YesNo', 'Question')
    if ($answer -ne 'Yes') { return $false }
    $set = Set-MizoPluginEnabled -PluginsRoot $script:PluginsRoot -PluginId $Plugin.Id -Enabled $true -RegistryPath $script:PluginRegistryFile -LogRoot $script:PluginLogRoot
    if (-not $set.Success) {
        [System.Windows.Forms.MessageBox]::Show('تفعيل الأداة فشل: ' + $set.Error, 'ميزو') | Out-Null
        return $false
    }
    return $true
}
function Invoke-ToolPlugin([string]$PluginId) {
    if (-not $script:PluginHostLoaded) {
        [System.Windows.Forms.MessageBox]::Show('مكتبة الأدوات مش متاحة: ' + $script:PluginHostError + "`r`n" + 'باقي وظائف البرنامج شغالة عادي. كلم ميزو.', 'ميزو') | Out-Null
        return
    }
    $plugin = @(Get-ToolsCatalog | Where-Object { $_.Id -eq $PluginId }) | Select-Object -First 1
    if ($null -eq $plugin) {
        [System.Windows.Forms.MessageBox]::Show('الأداة دي مش موجودة في مكتبة الأدوات.', 'ميزو') | Out-Null
        return
    }
    if (-not (Confirm-PluginReady $plugin)) { return }
    if ($PluginId -eq 'device-info') {
        Show-DeviceInfoDialog $plugin
        return
    }
    $commands = @($plugin.Manifest.commands | ForEach-Object { '- ' + $_.title })
    [System.Windows.Forms.MessageBox]::Show('الأداة «' + $plugin.Name + '» مسجلة ومفعلة.' + "`r`n" + $plugin.Description + "`r`n`r`n" + 'أوامرها:' + "`r`n" + ($commands -join "`r`n"), 'مكتبة الأدوات') | Out-Null
}
$script:DeviceInfo = $null
$script:DeviceAnalysis = $null
function Get-DeviceCardLines($Info) {
    # Summary lines for the PNG card. Deliberately no serial numbers,
    # MAC/UUID, user name or network identifiers. Mirrored in core.
    $lines = New-Object System.Collections.ArrayList
    $add = { param([string]$Label, $Value) if (-not [string]::IsNullOrWhiteSpace([string]$Value)) { [void]$lines.Add($Label + ': ' + [string]$Value) } }
    if ($null -eq $Info) { return @($lines) }
    & $add 'الجهاز' (([string]$Info.System.Manufacturer + ' ' + [string]$Info.System.Model).Trim())
    & $add 'المعالج' $Info.Cpu.Name
    if ($Info.Cpu.Cores) { & $add 'الأنوية' $Info.Cpu.Cores }
    if ($Info.Memory.TotalGB) { & $add 'الرام' ([string]$Info.Memory.TotalGB + ' جيجا') }
    foreach ($g in @($Info.Gpu)) { & $add 'كارت الشاشة' $g.Name }
    foreach ($d in @($Info.Disks)) { & $add 'التخزين' (([string]$d.Model + ' - ' + [string]$d.SizeGB + ' جيجا').Trim()) }
    foreach ($v in @($Info.Volumes)) { & $add ('قرص ' + [string]$v.Drive) ('فاضي ' + [string]$v.FreeGB + ' من ' + [string]$v.SizeGB + ' جيجا') }
    & $add 'ويندوز' (([string]$Info.Windows.Caption + ' ' + [string]$Info.Windows.Version).Trim())
    foreach ($d in @($Info.Display)) { & $add 'الشاشة' $d.Resolution }
    if ($Info.Battery.Present -and $Info.Battery.HealthPercent) { & $add 'صحة البطارية' ([string]$Info.Battery.HealthPercent + '%') }
    return @($lines)
}
function Export-DeviceCardPng($Owner) {
    # Local PNG card with the program logo/name and date. The user picks
    # the save location; nothing is sent anywhere.
    if ($null -eq $script:DeviceInfo) { return }
    $save = New-Object System.Windows.Forms.SaveFileDialog
    $save.Title = 'صدّر صورة مواصفات جهازي'
    $save.Filter = 'PNG (*.png)|*.png'
    $save.FileName = 'مواصفات-جهازي.png'
    $save.OverwritePrompt = $true
    try { $save.InitialDirectory = [Environment]::GetFolderPath('Desktop') } catch { }
    if ($save.ShowDialog($Owner) -ne 'OK') { return }
    $path = $save.FileName
    $lines = @(Get-DeviceCardLines $script:DeviceInfo)
    $width = 1200
    $height = 300 + ($lines.Count * 48)
    $bitmap = New-Object System.Drawing.Bitmap($width, $height)
    try {
        $g = [System.Drawing.Graphics]::FromImage($bitmap)
        try {
            $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
            $bg = New-Object System.Drawing.SolidBrush (Get-Color '#121417')
            $g.FillRectangle($bg, 0, 0, $width, $height); $bg.Dispose()
            $cardRect = New-Object System.Drawing.Rectangle(40, 40, ($width - 80), ($height - 80))
            $cardPath = New-RoundedPath $cardRect 24
            $cardBrush = New-Object System.Drawing.SolidBrush (Get-Color '#1C1F24')
            $g.FillPath($cardBrush, $cardPath); $cardBrush.Dispose(); $cardPath.Dispose()
            $accent = New-Object System.Drawing.SolidBrush (Get-Color '#06B6D4')
            $g.FillRectangle($accent, 40, 40, ($width - 80), 8); $accent.Dispose()
            if (Test-Path -LiteralPath $iconFile) {
                try {
                    $logo = (New-Object System.Drawing.Icon($iconFile, 72, 72)).ToBitmap()
                    $g.DrawImage($logo, ($width - 152), 72, 72, 72)
                    $logo.Dispose()
                } catch { }
            }
            $rtl = [System.Windows.Forms.TextFormatFlags]::Right -bor [System.Windows.Forms.TextFormatFlags]::RightToLeft -bor [System.Windows.Forms.TextFormatFlags]::VerticalCenter -bor [System.Windows.Forms.TextFormatFlags]::EndEllipsis
            $titleFont = New-Object System.Drawing.Font($script:UiFont, 30, [System.Drawing.FontStyle]::Bold)
            $subFont = New-Object System.Drawing.Font($script:UiFont, 16)
            $lineFont = New-Object System.Drawing.Font($script:UiFont, 19)
            [System.Windows.Forms.TextRenderer]::DrawText($g, 'منظم اللاب - مواصفات جهازي', $titleFont, (New-Object System.Drawing.Rectangle(80, 72, ($width - 260), 56)), (Get-Color '#FFFFFF'), $rtl)
            $stamp = 'تاريخ الفحص: ' + (Get-Date -Format 'yyyy-MM-dd') + ' - إصدار البرنامج ' + $script:Version
            [System.Windows.Forms.TextRenderer]::DrawText($g, $stamp, $subFont, (New-Object System.Drawing.Rectangle(80, 132, ($width - 260), 36)), (Get-Color '#9CA3AF'), $rtl)
            $y = 196
            foreach ($line in $lines) {
                [System.Windows.Forms.TextRenderer]::DrawText($g, [string]$line, $lineFont, (New-Object System.Drawing.Rectangle(80, $y, ($width - 160), 44)), (Get-Color '#E5E7EB'), $rtl)
                $y += 48
            }
            [System.Windows.Forms.TextRenderer]::DrawText($g, 'بطاقة محلية من غير معرفات حساسة، وما اتبعتش لأي مكان.', $subFont, (New-Object System.Drawing.Rectangle(80, ($height - 96), ($width - 160), 36)), (Get-Color '#9CA3AF'), $rtl)
            $titleFont.Dispose(); $subFont.Dispose(); $lineFont.Dispose()
        } finally { $g.Dispose() }
        $bitmap.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
    } catch {
        [System.Windows.Forms.MessageBox]::Show('تصدير الصورة فشل: ' + $_.Exception.Message, 'ميزو') | Out-Null
        return
    } finally { $bitmap.Dispose() }
    [System.Windows.Forms.MessageBox]::Show('صورة المواصفات اتحفظت على جهازك:' + "`r`n" + $path, 'ميزو') | Out-Null
    Write-Log ('DEVICE-INFO png card exported: ' + $path)
}
function Show-DeviceInfoDialog($Plugin) {
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = 'My Laptop Info - مواصفات جهازي'
    $dlg.AutoScaleDimensions = New-Object System.Drawing.SizeF(96, 96)
    $dlg.AutoScaleMode = 'Dpi'
    $dlg.ClientSize = New-Object System.Drawing.Size(900, 640)
    $dlg.StartPosition = 'CenterParent'
    $dlg.FormBorderStyle = 'FixedSingle'
    $dlg.MaximizeBox = $false
    $dlg.RightToLeft = 'Yes'
    $dlg.RightToLeftLayout = $false
    $dlg.BackColor = Get-Color '#121417'
    $dlg.Font = New-Object System.Drawing.Font($script:UiFont, 11)
    if (Test-Path -LiteralPath $iconFile) {
        try { $dlg.Icon = New-Object System.Drawing.Icon($iconFile) } catch { }
    }
    $head = New-Object System.Windows.Forms.Label
    $head.Text = 'مواصفات جهازي - فحص قراءة فقط من Windows، من غير إدخال موديل ومن غير إرسال أي بيانات للإنترنت.'
    $head.Location = New-Object System.Drawing.Point(20, 12)
    $head.Size = New-Object System.Drawing.Size(860, 26)
    $head.TextAlign = 'MiddleRight'
    $head.ForeColor = Get-Color '#F9FAFB'
    $head.Font = New-Object System.Drawing.Font($script:UiFont, 12, [System.Drawing.FontStyle]::Bold)
    $dlg.Controls.Add($head)
    $box = New-Object System.Windows.Forms.TextBox
    $box.Multiline = $true
    $box.ReadOnly = $true
    $box.ScrollBars = 'Vertical'
    $box.Location = New-Object System.Drawing.Point(20, 46)
    $box.Size = New-Object System.Drawing.Size(860, 510)
    $box.BackColor = Get-Color '#1C1F24'
    $box.ForeColor = Get-Color '#E5E7EB'
    $box.BorderStyle = 'FixedSingle'
    $box.Font = New-Object System.Drawing.Font($script:UiFont, 11.5)
    $box.Text = 'دوس «افحص الجهاز الآن» وأنا أقرأ مواصفات جهازك وأعرضها مع تحليل محلي. الأرقام التسلسلية والمعرفات الحساسة محجوبة.'
    $dlg.Controls.Add($box)
    $mkBtn = {
        param([string]$Text, [int]$X, [int]$W, [string]$Back, [string]$Hover)
        $b = New-Object System.Windows.Forms.Button
        $b.Text = $Text
        $b.Location = New-Object System.Drawing.Point($X, 568)
        $b.Size = New-Object System.Drawing.Size($W, 48)
        $b.FlatStyle = 'Flat'
        $b.FlatAppearance.BorderSize = 0
        $b.BackColor = Get-Color $Back
        $b.ForeColor = Get-Color '#FFFFFF'
        $b.FlatAppearance.MouseOverBackColor = Get-Color $Hover
        $b.FlatAppearance.MouseDownBackColor = Get-Color $Hover
        $b.Font = New-Object System.Drawing.Font($script:UiFont, 12, [System.Drawing.FontStyle]::Bold)
        $b.Cursor = 'Hand'
        Register-Rounded $b 10
        $dlg.Controls.Add($b)
        return $b
    }
    $scanBtn = & $mkBtn 'افحص الجهاز الآن' 700 180 '#2563EB' '#1D4ED8'
    $refreshBtn = & $mkBtn 'حدّث المواصفات' 512 180 '#0F766E' '#115E59'
    $pdfBtn = & $mkBtn 'صدّر تقرير PDF' 324 180 '#C2410C' '#9A3412'
    $pngBtn = & $mkBtn 'صدّر صورة المواصفات' 160 152 '#7C3AED' '#6D28D9'
    $closeBtn = & $mkBtn 'إغلاق' 20 132 '#64748B' '#475569'
    $doScan = {
        $box.Text = 'بفحص الجهاز قراءة فقط... استنى شوية.'
        $dlg.Refresh()
        $scan = Invoke-MizoPluginCommand -PluginsRoot $script:PluginsRoot -PluginId 'device-info' -CommandId 'device.scan' -RegistryPath $script:PluginRegistryFile -LogRoot $script:PluginLogRoot
        if (-not $scan.Success) {
            $box.Text = 'الفحص فشل: ' + $scan.Error
            Write-Log ('DEVICE-INFO scan failed: ' + $scan.Error)
            return $false
        }
        $script:DeviceInfo = $scan.Output
        $analysis = Invoke-MizoPluginCommand -PluginsRoot $script:PluginsRoot -PluginId 'device-info' -CommandId 'device.analysis' -Arguments @{ Info = $script:DeviceInfo } -RegistryPath $script:PluginRegistryFile -LogRoot $script:PluginLogRoot
        if ($analysis.Success) { $script:DeviceAnalysis = $analysis.Output } else { $script:DeviceAnalysis = $null }
        $reportArgs = @{ Info = $script:DeviceInfo }
        if ($null -ne $script:DeviceAnalysis) { $reportArgs['Analysis'] = $script:DeviceAnalysis }
        $rep = Invoke-MizoPluginCommand -PluginsRoot $script:PluginsRoot -PluginId 'device-info' -CommandId 'device.report' -Arguments $reportArgs -RegistryPath $script:PluginRegistryFile -LogRoot $script:PluginLogRoot
        if (-not $rep.Success) {
            $box.Text = 'الفحص خلص بس تنسيق التقرير فشل: ' + $rep.Error
            return $false
        }
        $box.Text = (@($rep.Output) -join "`r`n")
        $box.SelectionStart = 0
        $box.ScrollToCaret()
        Write-Log 'DEVICE-INFO scan shown (read-only, identifiers masked)'
        return $true
    }
    $scanBtn.Add_Click({ [void](& $doScan) })
    $refreshBtn.Add_Click({ [void](& $doScan) })
    $pdfBtn.Add_Click({
        if ($null -eq $script:DeviceInfo) {
            if (-not (& $doScan)) { return }
        }
        $save = New-Object System.Windows.Forms.SaveFileDialog
        $save.Title = 'صدّر تقرير مواصفات جهازي'
        $save.Filter = 'PDF (*.pdf)|*.pdf'
        $save.FileName = 'مواصفات-جهازي.pdf'
        try { $save.InitialDirectory = [Environment]::GetFolderPath('Desktop') } catch { }
        if ($save.ShowDialog($dlg) -ne 'OK') { return }
        $path = $save.FileName
        $overwrite = $false
        if (Test-Path -LiteralPath $path) {
            $answer = [System.Windows.Forms.MessageBox]::Show('الملف ده موجود أصلاً:' + "`r`n" + $path + "`r`n`r`n" + 'أستبدله؟', 'ميزو', 'YesNo', 'Warning')
            if ($answer -ne 'Yes') { return }
            $overwrite = $true
        }
        try {
            $snapshot = Get-MizoPluginExportSnapshot -Path $path -OverwriteExisting:$overwrite
            $approval = New-MizoPluginApproval -PluginId 'device-info' -Version $Plugin.Version -Permissions @('device.read', 'report.export.local') -Purpose 'report-export' -Snapshot $snapshot
            $exportArgs = @{ Info = $script:DeviceInfo; Path = $path }
            if ($null -ne $script:DeviceAnalysis) { $exportArgs['Analysis'] = $script:DeviceAnalysis }
            if ($overwrite) { $exportArgs['OverwriteExisting'] = $true }
            $exp = Invoke-MizoPluginCommand -PluginsRoot $script:PluginsRoot -PluginId 'device-info' -CommandId 'device.report-pdf' -Arguments $exportArgs -Approval $approval -RegistryPath $script:PluginRegistryFile -LogRoot $script:PluginLogRoot
        } catch {
            [System.Windows.Forms.MessageBox]::Show('تصدير التقرير فشل: ' + $_.Exception.Message, 'ميزو') | Out-Null
            return
        }
        if ($exp.Success -and $exp.Output.Success) {
            [System.Windows.Forms.MessageBox]::Show('التقرير اتصدّر محلياً من غير معرفات حساسة:' + "`r`n" + $path, 'ميزو') | Out-Null
            Write-Log ('DEVICE-INFO pdf exported: ' + $path)
        } else {
            $err = $exp.Error
            if ([string]::IsNullOrWhiteSpace($err) -and $null -ne $exp.Output) { $err = [string]$exp.Output.Error }
            [System.Windows.Forms.MessageBox]::Show('تصدير التقرير فشل: ' + $err, 'ميزو') | Out-Null
        }
    })
    $pngBtn.Add_Click({
        if ($null -eq $script:DeviceInfo) {
            if (-not (& $doScan)) { return }
        }
        Export-DeviceCardPng $dlg
    })
    $closeBtn.Add_Click({ $dlg.Close() })
    [void]$dlg.ShowDialog($form)
    $dlg.Dispose()
}
$toolsLabel = New-Object System.Windows.Forms.Label
$toolsLabel.Text = 'مكتبة الأدوات:'
$toolsLabel.Visible = $false
$toolsLabel.Location = New-Object System.Drawing.Point(828, 212)
$toolsLabel.Size = New-Object System.Drawing.Size(132, 44)
$toolsLabel.TextAlign = 'MiddleRight'
$toolsLabel.ForeColor = Get-Color '#F9FAFB'
$toolsLabel.Font = New-Object System.Drawing.Font($script:UiFont, 12.5, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($toolsLabel)
$toolX = 816
$toolsCatalog = @(Get-ToolsCatalog)
if ($toolsCatalog.Count -eq 0) {
    $none = New-Object System.Windows.Forms.Label
    $none.Text = 'مفيش أدوات متاحة حالياً.'
    $none.Visible = $false
    $none.Location = New-Object System.Drawing.Point(20, 212)
    $none.Size = New-Object System.Drawing.Size(796, 44)
    $none.TextAlign = 'MiddleRight'
    $none.ForeColor = Get-Color '#64748B'
    $form.Controls.Add($none)
}
foreach ($tool in $toolsCatalog) {
    $toolBtn = New-Object System.Windows.Forms.Button
    if ($tool.Id -eq 'device-info') { $toolBtn.Text = 'مواصفات جهازي' } else { $toolBtn.Text = $tool.Name }
    $toolBtn.Visible = $false
    $toolBtn.Location = New-Object System.Drawing.Point(($toolX - 220), 212)
    $toolBtn.Size = New-Object System.Drawing.Size(220, 44)
    $toolBtn.FlatStyle = 'Flat'
    $toolBtn.FlatAppearance.BorderSize = 0
    $toolBtn.BackColor = Get-Color '#0E7490'
    $toolBtn.ForeColor = Get-Color '#FFFFFF'
    $toolBtn.FlatAppearance.MouseOverBackColor = Get-Color '#155E75'
    $toolBtn.FlatAppearance.MouseDownBackColor = Get-Color '#155E75'
    $toolBtn.Font = New-Object System.Drawing.Font($script:UiFont, 12.5, [System.Drawing.FontStyle]::Bold)
    $toolBtn.Cursor = 'Hand'
    $toolBtn.Name = $tool.Id
    Register-Rounded $toolBtn 10
    $toolTip.SetToolTip($toolBtn, ($tool.Description + ' (إصدار ' + $tool.Version + ' - ' + $tool.Category + ')'))
    $toolBtn.Add_Click({ param($sender, $e) Invoke-ToolPlugin ([string]$sender.Name) })
    $form.Controls.Add($toolBtn)
    $toolX = $toolX - 228
    if ($toolX -lt 240) { break }
}


$reportLabel = New-Object System.Windows.Forms.Label
$reportLabel.Text = 'نتيجة الفحص:'
$reportLabel.Location = New-Object System.Drawing.Point(20, 278)
$reportLabel.Size = New-Object System.Drawing.Size(924, 22)
$reportLabel.TextAlign = 'MiddleRight'
$reportLabel.ForeColor = Get-Color '#F9FAFB'
$reportLabel.Font = New-Object System.Drawing.Font($script:UiFont, 11.5, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($reportLabel)

$report = New-Object System.Windows.Forms.TextBox
$report.Multiline = $true
$report.ReadOnly = $true
$report.ScrollBars = 'Vertical'
$report.Location = New-Object System.Drawing.Point(20, 306)
$report.Size = New-Object System.Drawing.Size(924, 180)
$report.BackColor = Get-Color '#1C1F24'
$report.ForeColor = Get-Color '#E5E7EB'
$report.BorderStyle = 'FixedSingle'
$report.Font = New-Object System.Drawing.Font($script:UiFont, 12)
$report.Text = 'دوس «افحص الجهاز» عشان أشوف المساحة والملفات الكبيرة والمؤقتات، وأعرض لك الاقتراحات. الفحص مش بيمسح ولا بينقل أي حاجة.'
$form.Controls.Add($report)

$listLabel = New-Object System.Windows.Forms.Label
$listLabel.Text = 'الاقتراحات: علّم على اللي توافق عليه بس'
$listLabel.Location = New-Object System.Drawing.Point(20, 500)
$listLabel.Size = New-Object System.Drawing.Size(924, 22)
$listLabel.TextAlign = 'MiddleRight'
$listLabel.ForeColor = Get-Color '#F9FAFB'
$listLabel.Font = New-Object System.Drawing.Font($script:UiFont, 11.5, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($listLabel)

$list = New-Object System.Windows.Forms.CheckedListBox
$list.Location = New-Object System.Drawing.Point(20, 528)
$list.Size = New-Object System.Drawing.Size(924, 136)
$list.CheckOnClick = $true
$list.BackColor = Get-Color '#1C1F24'
$list.ForeColor = Get-Color '#E5E7EB'
$list.BorderStyle = 'FixedSingle'
$list.ItemHeight = 26
$list.Font = New-Object System.Drawing.Font($script:UiFont, 12)
$form.Controls.Add($list)

# v3.4 advanced-mode toolbar: real sorting/selection/path options.
# Hidden in simple mode; safety logic is identical in both modes.
$script:ShowPaths = $false
$advBar = New-Object System.Windows.Forms.Panel
$advBar.Location = New-Object System.Drawing.Point(20, 632)
$advBar.Size = New-Object System.Drawing.Size(924, 40)
$advBar.BackColor = Get-Color '#121417'
$form.Controls.Add($advBar)
function New-AdvButton([string]$Text, [int]$X, [int]$W) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text
    $b.Location = New-Object System.Drawing.Point($X, 2)
    $b.Size = New-Object System.Drawing.Size($W, 36)
    $b.FlatStyle = 'Flat'
    $b.FlatAppearance.BorderSize = 1
    $b.FlatAppearance.BorderColor = Get-Color '#2A2E35'
    $b.BackColor = Get-Color '#1C1F24'
    $b.ForeColor = Get-Color '#F9FAFB'
    $b.FlatAppearance.MouseOverBackColor = Get-Color '#242932'
    $b.Font = New-Object System.Drawing.Font($script:UiFont, 11.5, [System.Drawing.FontStyle]::Bold)
    $b.Cursor = 'Hand'
    Register-Rounded $b 8
    $advBar.Controls.Add($b)
    return $b
}
$sortSizeBtn = New-AdvButton 'رتّب بالحجم' 784 140
$sortTypeBtn = New-AdvButton 'رتّب بالنوع' 634 140
$selectAllBtn = New-AdvButton 'علّم على الكل' 484 140
$clearAllBtn = New-AdvButton 'شيل كل العلامات' 324 150
$pathsCheck = New-Object System.Windows.Forms.CheckBox
$pathsCheck.Text = 'إظهار المسارات الكاملة'
$pathsCheck.Location = New-Object System.Drawing.Point(60, 4)
$pathsCheck.Size = New-Object System.Drawing.Size(250, 32)
$pathsCheck.TextAlign = 'MiddleRight'
$pathsCheck.ForeColor = Get-Color '#F9FAFB'
$pathsCheck.BackColor = Get-Color '#121417'
$pathsCheck.Font = New-Object System.Drawing.Font($script:UiFont, 11.5, [System.Drawing.FontStyle]::Bold)
$advBar.Controls.Add($pathsCheck)
$script:AdvControls = @($sortSizeBtn, $sortTypeBtn, $selectAllBtn, $clearAllBtn, $pathsCheck)

# v3.4 duplicate preview: read-only thumbnail for a selected duplicate
# image, with keep/move wording. Failures are ignored silently.
$previewPanel = New-Object System.Windows.Forms.Panel
$previewPanel.Location = New-Object System.Drawing.Point(20, 528)
$previewPanel.Size = New-Object System.Drawing.Size(330, 136)
$previewPanel.BackColor = Get-Color '#1C1F24'
$previewPanel.Visible = $false
Register-Rounded $previewPanel 10
$form.Controls.Add($previewPanel)
$previewPic = New-Object System.Windows.Forms.PictureBox
$previewPic.Location = New-Object System.Drawing.Point(196, 8)
$previewPic.Size = New-Object System.Drawing.Size(124, 96)
$previewPic.SizeMode = 'Zoom'
$previewPic.BackColor = Get-Color '#121417'
$previewPanel.Controls.Add($previewPic)
$previewLabel = New-Object System.Windows.Forms.Label
$previewLabel.Location = New-Object System.Drawing.Point(8, 8)
$previewLabel.Size = New-Object System.Drawing.Size(180, 96)
$previewLabel.TextAlign = 'TopRight'
$previewLabel.ForeColor = Get-Color '#E5E7EB'
$previewLabel.BackColor = Get-Color '#1C1F24'
$previewLabel.Font = New-Object System.Drawing.Font($script:UiFont, 10.5)
$previewPanel.Controls.Add($previewLabel)
$previewCloseBtn = New-Object System.Windows.Forms.Button
$previewCloseBtn.Text = 'اقفل المعاينة'
$previewCloseBtn.Location = New-Object System.Drawing.Point(196, 106)
$previewCloseBtn.Size = New-Object System.Drawing.Size(124, 24)
$previewCloseBtn.FlatStyle = 'Flat'
$previewCloseBtn.FlatAppearance.BorderSize = 1
$previewCloseBtn.FlatAppearance.BorderColor = Get-Color '#2A2E35'
$previewCloseBtn.BackColor = Get-Color '#242932'
$previewCloseBtn.ForeColor = Get-Color '#F9FAFB'
$previewCloseBtn.Font = New-Object System.Drawing.Font($script:UiFont, 10.5, [System.Drawing.FontStyle]::Bold)
$previewCloseBtn.Cursor = 'Hand'
$previewPanel.Controls.Add($previewCloseBtn)
$previewCloseBtn.Add_Click({ $previewPanel.Visible = $false })
function Show-DuplicatePreview($Proposal) {
    $previewPanel.Visible = $false
    if ($null -eq $Proposal -or [string]::IsNullOrWhiteSpace([string]$Proposal.KeepPath)) { return }
    $ext = [IO.Path]::GetExtension([string]$Proposal.Path).ToLowerInvariant()
    if ($ext -notin @('.jpg', '.jpeg', '.png', '.gif', '.bmp')) { return }
    if ([long]$Proposal.Size -gt 25MB) { return }
    try {
        # Read through a stream copy so the file itself is never locked.
        $bytes = [IO.File]::ReadAllBytes([string]$Proposal.Path)
        $stream = New-Object IO.MemoryStream(, $bytes)
        $img = [System.Drawing.Image]::FromStream($stream)
        $scale = [math]::Min(248 / [math]::Max(1, $img.Width), 192 / [math]::Max(1, $img.Height))
        $thumbW = [math]::Max(1, [int][math]::Round($img.Width * $scale))
        $thumbH = [math]::Max(1, [int][math]::Round($img.Height * $scale))
        $thumb = New-Object System.Drawing.Bitmap($img, $thumbW, $thumbH)
        $img.Dispose(); $stream.Dispose()
        if ($null -ne $previewPic.Image) { $previewPic.Image.Dispose() }
        $previewPic.Image = $thumb
        $previewLabel.Text = 'نسخة مكررة مقترح نقلها لمجلد احتياطي.' + "`r`n" + 'النسخة المقترح الاحتفاظ بها:' + "`r`n" + [string]$Proposal.KeepPath
        $previewPanel.Visible = $true
        $previewPanel.BringToFront()
        $sidebar.BringToFront()
    } catch { $previewPanel.Visible = $false }
}
$list.Add_SelectedIndexChanged({
    $idx = $list.SelectedIndex
    if ($idx -ge 0 -and $idx -lt $script:Proposals.Count) { Show-DuplicatePreview $script:Proposals[$idx] }
    else { $previewPanel.Visible = $false }
})

$execBtn = New-Object System.Windows.Forms.Button
$execBtn.Text = 'نفّذ اللي علّمت عليه'
$execBtn.Location = New-Object System.Drawing.Point(684, 680)
$execBtn.Size = New-Object System.Drawing.Size(260, 48)
$execBtn.FlatStyle = 'Flat'
$execBtn.FlatAppearance.BorderSize = 0
$execBtn.BackColor = Get-Color '#047857'
$execBtn.ForeColor = Get-Color '#FFFFFF'
$execBtn.FlatAppearance.MouseOverBackColor = Get-Color '#065F46'
$execBtn.FlatAppearance.MouseDownBackColor = Get-Color '#065F46'
$execBtn.Font = New-Object System.Drawing.Font($script:UiFont, 13, [System.Drawing.FontStyle]::Bold)
$execBtn.Cursor = 'Hand'
Register-Rounded $execBtn 10
$toolTip.SetToolTip($execBtn, 'هيسألك تأكيد الأول، والمسح بيروح سلة المحذوفات أو مجلد احتياطي.')
$form.Controls.Add($execBtn)

$statusPanel = New-Object System.Windows.Forms.Panel
$statusPanel.Location = New-Object System.Drawing.Point(20, 680)
$statusPanel.Size = New-Object System.Drawing.Size(648, 48)
$statusPanel.BackColor = Get-Color '#121417'
$statusPanel.Add_Paint($script:CardPaint)
$form.Controls.Add($statusPanel)

$status = New-Object System.Windows.Forms.Label
$status.Location = New-Object System.Drawing.Point(14, 4)
$status.Size = New-Object System.Drawing.Size(620, 40)
$status.TextAlign = 'MiddleRight'
$status.ForeColor = Get-Color '#D1D5DB'
$status.BackColor = Get-Color '#1C1F24'
$status.Font = New-Object System.Drawing.Font($script:UiFont, 11.5)
$status.Text = 'جاهز. إصدار ' + $script:Version + ' - دوس «افحص الجهاز» نبدأ.'
$statusPanel.Controls.Add($status)


# --- v3.3 platform shell: right sidebar sections + overlay pages ---
# The organizer controls keep their exact behaviour; the sidebar only switches
# which page is visible. Tools/device/store pages are overlays on the content
# area, so no organizer logic, data or settings are touched.
$script:SectionPages = @{}
$script:NavCards = @{}
$script:NavSubLabels = @{}
$script:ShellReady = $false
$script:SectionTitles = @{ organizer = 'المنظم'; tools = 'مكتبة الأدوات'; device = 'مواصفات جهازي'; store = 'متجر الإضافات' }
function New-SectionPage([string]$Key, [string]$Title, [string]$Subtitle) {
    $page = New-Object System.Windows.Forms.Panel
    $page.Location = New-Object System.Drawing.Point(0, 80)
    $page.Size = New-Object System.Drawing.Size(964, 680)
    $page.BackColor = Get-Color '#121417'
    $page.Visible = $false
    $form.Controls.Add($page)
    $h = New-Object System.Windows.Forms.Label
    $h.Text = $Title
    $h.Location = New-Object System.Drawing.Point(20, 18)
    $h.Size = New-Object System.Drawing.Size(924, 40)
    $h.TextAlign = 'MiddleRight'
    $h.ForeColor = Get-Color '#F9FAFB'
    $h.Font = New-Object System.Drawing.Font($script:UiFont, 20, [System.Drawing.FontStyle]::Bold)
    $page.Controls.Add($h)
    $sub = New-Object System.Windows.Forms.Label
    $sub.Text = $Subtitle
    $sub.Location = New-Object System.Drawing.Point(20, 60)
    $sub.Size = New-Object System.Drawing.Size(924, 26)
    $sub.TextAlign = 'MiddleRight'
    $sub.ForeColor = Get-Color '#9CA3AF'
    $sub.Font = New-Object System.Drawing.Font($script:UiFont, 12)
    $page.Controls.Add($sub)
    $script:SectionPages[$Key] = $page
    return $page
}
function Add-PageCard($Page, [int]$X, [int]$Y, [int]$W, [int]$H) {
    $card = New-Object System.Windows.Forms.Panel
    $card.Location = New-Object System.Drawing.Point($X, $Y)
    $card.Size = New-Object System.Drawing.Size($W, $H)
    $card.BackColor = Get-Color '#121417'
    $card.Add_Paint($script:CardPaint)
    $Page.Controls.Add($card)
    return $card
}
function Add-CardLabel($Card, [string]$Text, [int]$Y, [int]$H, [double]$Size, [bool]$Bold, [string]$Color) {
    $lbl = New-Object System.Windows.Forms.Label
    $lbl.Text = $Text
    $lbl.Location = New-Object System.Drawing.Point(20, $Y)
    $lbl.Size = New-Object System.Drawing.Size(($Card.Width - 40), $H)
    $lbl.TextAlign = 'TopRight'
    $lbl.ForeColor = Get-Color $Color
    $lbl.BackColor = Get-Color '#1C1F24'
    if ($Bold) { $lbl.Font = New-Object System.Drawing.Font($script:UiFont, $Size, [System.Drawing.FontStyle]::Bold) }
    else { $lbl.Font = New-Object System.Drawing.Font($script:UiFont, $Size) }
    $Card.Controls.Add($lbl)
    return $lbl
}
function Add-CardButton($Card, [string]$Text, [int]$Y, [string]$Back, [string]$Hover) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text
    $b.Location = New-Object System.Drawing.Point(($Card.Width - 240), $Y)
    $b.Size = New-Object System.Drawing.Size(220, 48)
    $b.FlatStyle = 'Flat'
    $b.FlatAppearance.BorderSize = 0
    $b.BackColor = Get-Color $Back
    $b.ForeColor = Get-Color '#FFFFFF'
    $b.FlatAppearance.MouseOverBackColor = Get-Color $Hover
    $b.FlatAppearance.MouseDownBackColor = Get-Color $Hover
    $b.Font = New-Object System.Drawing.Font($script:UiFont, 13, [System.Drawing.FontStyle]::Bold)
    $b.Cursor = 'Hand'
    Register-Rounded $b 10
    $Card.Controls.Add($b)
    return $b
}

# Tools library page: one card per discovered plugin, automatic from catalog.
$toolsPage = New-SectionPage 'tools' 'مكتبة الأدوات' 'كل أدواتك في مكان واحد. أي أداة جديدة هتظهر هنا لوحدها، بصلاحياتها اللي توافق عليها بنفسك.'
$toolCardY = 104
$toolsPage.AutoScroll = $true
$libraryCatalog = @($toolsCatalog)
if ($libraryCatalog.Count -eq 0) {
    $emptyCard = Add-PageCard $toolsPage 20 $toolCardY 924 140
    [void](Add-CardLabel $emptyCard 'مفيش أدوات متاحة حالياً.' 24 36 15 $true '#F9FAFB')
    [void](Add-CardLabel $emptyCard 'باقي وظائف البرنامج شغالة عادي من قسم المنظم.' 66 30 12 $false '#9CA3AF')
}
foreach ($tool in $libraryCatalog) {
    $card = Add-PageCard $toolsPage 20 $toolCardY 924 150
    $toolTitle = $tool.Name
    if ($tool.Id -eq 'device-info') { $toolTitle = 'مواصفات جهازي' }
    [void](Add-CardLabel $card $toolTitle 16 36 17 $true '#F9FAFB')
    [void](Add-CardLabel $card ([string]$tool.Description) 54 42 12 $false '#D1D5DB')
    $stateText = 'مفعلة'
    if (-not $tool.Valid) { $stateText = 'تعريفها غير صالح ومش هتشتغل' }
    elseif (-not $tool.Enabled) { $stateText = 'تحتاج موافقتك على الصلاحيات أو معطلة' }
    $metaLabel = Add-CardLabel $card ('إصدار ' + $tool.Version + ' - ' + $tool.Category + ' - ' + $stateText) 102 26 11.5 $false '#9CA3AF'
    $metaLabel.Width = 640
    $metaLabel.Location = New-Object System.Drawing.Point(20, 102)
    $openBtn = Add-CardButton $card 'افتح الأداة' 88 '#0E7490' '#155E75'
    $openBtn.Name = $tool.Id
    $openBtn.Add_Click({ param($sender, $e) Invoke-ToolPlugin ([string]$sender.Name) })
    $toolCardY += 166
}

# Device info page: explains the tool, opens the existing read-only dialog.
$devicePage = New-SectionPage 'device' 'مواصفات جهازي' 'فحص قراءة فقط من Windows، من غير إدخال موديل ومن غير إرسال أي بيانات للإنترنت.'
$deviceCard = Add-PageCard $devicePage 20 104 924 260
[void](Add-CardLabel $deviceCard 'اعرف جهازك كله بضغطة واحدة' 22 40 18 $true '#F9FAFB')
[void](Add-CardLabel $deviceCard 'المعالج والرام وكارت الشاشة والأقراص والبطارية والشبكة والتعريفات، مع تحليل محلي لنقاط القوة والضعف والترقيات الممكنة.' 72 56 13 $false '#D1D5DB')
[void](Add-CardLabel $deviceCard 'الأرقام التسلسلية والمعرفات الحساسة محجوبة، وتقدر تصدّر تقرير PDF على جهازك.' 132 30 12.5 $false '#9CA3AF')
$deviceBtn = Add-CardButton $deviceCard 'افحص مواصفات جهازي' 196 '#2563EB' '#1D4ED8'
$deviceBtn.Add_Click({ Invoke-ToolPlugin 'device-info' })

# App store page: honest placeholder until the store is approved and merged.
$storePage = New-SectionPage 'store' 'متجر الإضافات' 'قريباً: هتقدر تثبّت أدوات جديدة وتحدّثها وتعطّلها من هنا، بصلاحيات توافق عليها بنفسك.'
$storeCard = Add-PageCard $storePage 20 104 924 260
[void](Add-CardLabel $storeCard 'المتجر لسه في التجهيز' 22 40 18 $true '#F9FAFB')
[void](Add-CardLabel $storeCard 'أدوات مستقبلية مخططة: مدير البرامج، فحص وصيانة الجهاز، إدارة بدء التشغيل، مراقبة الشبكة، تحليل التخزين، مركز الحماية، والمساعد الذكي.' 72 56 13 $false '#D1D5DB')
[void](Add-CardLabel $storeCard 'مش هيتثبت أي حاجة على جهازك من غير مراجعتك وموافقتك الصريحة.' 132 30 12.5 $false '#9CA3AF')
$storeBtn = Add-CardButton $storeCard 'قريباً' 196 '#64748B' '#64748B'
$storeBtn.Enabled = $false

function Show-Section([string]$Key) {
    foreach ($k in @($script:SectionPages.Keys)) {
        $script:SectionPages[$k].Visible = ($k -eq $Key)
        if ($script:SectionPages[$k].Visible) { $script:SectionPages[$k].BringToFront() }
    }
    # Organizer controls must not stay tabbable/live under a covering page.
    $mainEnabled = ($Key -eq 'organizer')
    foreach ($c in @($btnRefs.Values) + @($report, $list, $execBtn) + @($script:AdvControls)) {
        $c.Enabled = $mainEnabled
        $c.TabStop = $mainEnabled
    }
    foreach ($k in @($script:NavCards.Keys)) {
        if ($k -eq $Key) {
            $script:NavCards[$k].BackColor = Get-Color '#2563EB'
            $script:NavSubLabels[$k].ForeColor = Get-Color '#DBEAFE'
        } else {
            $script:NavCards[$k].BackColor = Get-Color '#1C1F24'
            $script:NavSubLabels[$k].ForeColor = Get-Color '#9CA3AF'
        }
        $script:NavCards[$k].Invalidate($true)
    }
    $sidebar.BringToFront()
}

$sidebar = New-Object System.Windows.Forms.Panel
$sidebar.Location = New-Object System.Drawing.Point(964, 80)
$sidebar.Size = New-Object System.Drawing.Size(220, 680)
$sidebar.BackColor = Get-Color '#0D0F12'
$form.Controls.Add($sidebar)
$navItems = @(
    @{ Key = 'organizer'; Title = 'المنظم'; Sub = 'تنظيف وتوفير المساحة' },
    @{ Key = 'tools'; Title = 'مكتبة الأدوات'; Sub = 'كل أدواتك في مكان واحد' },
    @{ Key = 'device'; Title = 'مواصفات جهازي'; Sub = 'فحص قراءة فقط' },
    @{ Key = 'store'; Title = 'متجر الإضافات'; Sub = 'قريباً' }
)
$navY = 24
foreach ($item in $navItems) {
    $nav = New-Object System.Windows.Forms.Panel
    $nav.Location = New-Object System.Drawing.Point(20, $navY)
    $nav.Size = New-Object System.Drawing.Size(180, 64)
    $nav.BackColor = Get-Color '#1C1F24'
    $nav.Cursor = 'Hand'
    $nav.Name = $item.Key
    Register-Rounded $nav 14
    $navTitle = New-Object System.Windows.Forms.Label
    $navTitle.Text = $item.Title
    $navTitle.Location = New-Object System.Drawing.Point(12, 8)
    $navTitle.Size = New-Object System.Drawing.Size(156, 28)
    $navTitle.TextAlign = 'MiddleRight'
    $navTitle.ForeColor = Get-Color '#FFFFFF'
    $navTitle.BackColor = [System.Drawing.Color]::Transparent
    $navTitle.Font = New-Object System.Drawing.Font($script:UiFont, 14, [System.Drawing.FontStyle]::Bold)
    $navTitle.Cursor = 'Hand'
    $navTitle.Name = $item.Key
    $nav.Controls.Add($navTitle)
    $navSub = New-Object System.Windows.Forms.Label
    $navSub.Text = $item.Sub
    $navSub.Location = New-Object System.Drawing.Point(12, 36)
    $navSub.Size = New-Object System.Drawing.Size(156, 22)
    $navSub.TextAlign = 'MiddleRight'
    $navSub.ForeColor = Get-Color '#9CA3AF'
    $navSub.BackColor = [System.Drawing.Color]::Transparent
    $navSub.Font = New-Object System.Drawing.Font($script:UiFont, 10.5)
    $navSub.Cursor = 'Hand'
    $navSub.Name = $item.Key
    $nav.Controls.Add($navSub)
    $navClick = { param($sender, $e) Show-Section ([string]$sender.Name) }
    $nav.Add_Click($navClick)
    $navTitle.Add_Click($navClick)
    $navSub.Add_Click($navClick)
    $sidebar.Controls.Add($nav)
    $script:NavCards[$item.Key] = $nav
    $script:NavSubLabels[$item.Key] = $navSub
    $navY += 78
}
$safetyCard = New-Object System.Windows.Forms.Panel
$safetyCard.Location = New-Object System.Drawing.Point(20, 480)
$safetyCard.Size = New-Object System.Drawing.Size(180, 150)
$safetyCard.BackColor = Get-Color '#1C1F24'
Register-Rounded $safetyCard 14
$sidebar.Controls.Add($safetyCard)
$safetyTitle = New-Object System.Windows.Forms.Label
$safetyTitle.Text = 'أمانك أولاً'
$safetyTitle.Location = New-Object System.Drawing.Point(12, 12)
$safetyTitle.Size = New-Object System.Drawing.Size(156, 28)
$safetyTitle.TextAlign = 'MiddleRight'
$safetyTitle.ForeColor = Get-Color '#34D399'
$safetyTitle.BackColor = [System.Drawing.Color]::Transparent
$safetyTitle.Font = New-Object System.Drawing.Font($script:UiFont, 13, [System.Drawing.FontStyle]::Bold)
$safetyCard.Controls.Add($safetyTitle)
$safetyText = New-Object System.Windows.Forms.Label
$safetyText.Text = 'مفيش مسح ولا نقل من غير تأكيدك، وكل حاجة بسجل.'
$safetyText.Location = New-Object System.Drawing.Point(12, 46)
$safetyText.Size = New-Object System.Drawing.Size(156, 92)
$safetyText.TextAlign = 'TopRight'
$safetyText.ForeColor = Get-Color '#E2E8F0'
$safetyText.BackColor = [System.Drawing.Color]::Transparent
$safetyText.Font = New-Object System.Drawing.Font($script:UiFont, 11.5)
$safetyCard.Controls.Add($safetyText)

# v3.4 toggles: quiet (game/work) mode and simple/advanced UI mode.
# Both persist in data\settings.json; confirmations and critical errors
# are never muted, only toasts and the gentle drive alert are.
function New-SidebarToggle([int]$Y) {
    $b = New-Object System.Windows.Forms.Button
    $b.Location = New-Object System.Drawing.Point(20, $Y)
    $b.Size = New-Object System.Drawing.Size(180, 36)
    $b.FlatStyle = 'Flat'
    $b.FlatAppearance.BorderSize = 1
    $b.FlatAppearance.BorderColor = Get-Color '#2A2E35'
    $b.BackColor = Get-Color '#1C1F24'
    $b.ForeColor = Get-Color '#F9FAFB'
    $b.FlatAppearance.MouseOverBackColor = Get-Color '#242932'
    $b.Font = New-Object System.Drawing.Font($script:UiFont, 11.5, [System.Drawing.FontStyle]::Bold)
    $b.Cursor = 'Hand'
    Register-Rounded $b 8
    $sidebar.Controls.Add($b)
    return $b
}
$quietBtn = New-SidebarToggle 338
$modeBtn = New-SidebarToggle 380
function Update-ToggleLabels {
    if ($script:Settings.quietMode) { $quietBtn.Text = 'الوضع الصامت: شغال' }
    else { $quietBtn.Text = 'الوضع الصامت: مقفول' }
    if ($script:Settings.uiMode -eq 'simple') { $modeBtn.Text = 'الواجهة: مبسطة' }
    else { $modeBtn.Text = 'الواجهة: متقدمة' }
}
$toolTip.SetToolTip($quietBtn, 'بيكتم الإشعارات والتنبيهات غير الحرجة وقت اللعب أو الشغل. تأكيدات المسح والنقل والأخطاء الحرجة هتفضل تظهر دايماً.')
$toolTip.SetToolTip($modeBtn, 'المبسطة بتخفي الخيارات المتقدمة وتبقي الأزرار الأساسية. المتقدمة بتظهر فرز الاقتراحات وتحديد الكل وتفاصيل المسارات.')
$quietBtn.Add_Click({
    $script:Settings.quietMode = (-not $script:Settings.quietMode)
    $saved = Save-Settings $script:Settings
    Update-ToggleLabels
    if (-not $saved) { $status.Text = 'الوضع الصامت اتبدل دلوقتي بس ما قدرتش أحفظه في الإعدادات، فممكن ما يفضلش بعد إعادة الفتح.'; Write-Log ('SETTINGS quietMode=' + $script:Settings.quietMode + ' (save failed)'); return }
    if ($script:Settings.quietMode) { $status.Text = 'الوضع الصامت اشتغل: مفيش إشعارات غير حرجة، والتأكيدات والأخطاء الحرجة هتظهر زي ما هي.' }
    else { $status.Text = 'الوضع الصامت اتقفل، الإشعارات رجعت.' }
    Write-Log ('SETTINGS quietMode=' + $script:Settings.quietMode)
})
$modeBtn.Add_Click({
    if ($script:Settings.uiMode -eq 'simple') { $script:Settings.uiMode = 'advanced' }
    else { $script:Settings.uiMode = 'simple' }
    $saved = Save-Settings $script:Settings
    Update-ToggleLabels
    Apply-UiMode
    if (-not $saved) { $status.Text = 'الواجهة اتبدلت دلوقتي بس ما قدرتش أحفظ اختيارها في الإعدادات، فممكن ما يفضلش بعد إعادة الفتح.' }
    Write-Log ('SETTINGS uiMode=' + $script:Settings.uiMode)
})
Update-ToggleLabels

# Top notification bar (instead of popups for minor feedback) with auto-hide.
$toast = New-Object System.Windows.Forms.Panel
$toast.Location = New-Object System.Drawing.Point(20, 88)
$toast.Size = New-Object System.Drawing.Size(924, 38)
$toast.BackColor = Get-Color '#164E63'
$toast.Visible = $false
Register-Rounded $toast 8
$form.Controls.Add($toast)
$toastLabel = New-Object System.Windows.Forms.Label
$toastLabel.Location = New-Object System.Drawing.Point(16, 4)
$toastLabel.Size = New-Object System.Drawing.Size(892, 30)
$toastLabel.TextAlign = 'MiddleRight'
$toastLabel.ForeColor = Get-Color '#ECFEFF'
$toastLabel.BackColor = [System.Drawing.Color]::Transparent
$toastLabel.Font = New-Object System.Drawing.Font($script:UiFont, 12, [System.Drawing.FontStyle]::Bold)
$toast.Controls.Add($toastLabel)
$toastTimer = New-Object System.Windows.Forms.Timer
$toastTimer.Interval = 3500
$toastTimer.Add_Tick({ $toastTimer.Stop(); $toast.Visible = $false })
function Show-Toast([string]$Text, [bool]$Critical = $false) {
    # Quiet mode mutes non-critical toasts only; the status line still
    # carries the message so nothing is silently lost.
    if ($script:Settings.quietMode -and -not $Critical) { $status.Text = $Text; return }
    $toastLabel.Text = $Text
    $toast.Visible = $true
    $toast.BringToFront()
    $sidebar.BringToFront()
    $toastTimer.Stop(); $toastTimer.Start()
}

# v3.4 smart drive alert: calm banner when C or D is nearly full
# (>=85% used OR under 10GB free). Shown at most once per session, its
# button only starts the normal read-only scan, nothing runs by itself.
$script:DriveAlertShown = $false
$alertPanel = New-Object System.Windows.Forms.Panel
$alertPanel.Location = New-Object System.Drawing.Point(20, 88)
$alertPanel.Size = New-Object System.Drawing.Size(924, 44)
$alertPanel.BackColor = Get-Color '#3A2E12'
$alertPanel.Visible = $false
Register-Rounded $alertPanel 8
$form.Controls.Add($alertPanel)
$alertLabel = New-Object System.Windows.Forms.Label
$alertLabel.Location = New-Object System.Drawing.Point(300, 4)
$alertLabel.Size = New-Object System.Drawing.Size(608, 36)
$alertLabel.TextAlign = 'MiddleRight'
$alertLabel.ForeColor = Get-Color '#FEF3C7'
$alertLabel.BackColor = [System.Drawing.Color]::Transparent
$alertLabel.Font = New-Object System.Drawing.Font($script:UiFont, 11.5, [System.Drawing.FontStyle]::Bold)
$alertPanel.Controls.Add($alertLabel)
$alertScanBtn = New-Object System.Windows.Forms.Button
$alertScanBtn.Text = 'افحص دلوقتي'
$alertScanBtn.Location = New-Object System.Drawing.Point(150, 6)
$alertScanBtn.Size = New-Object System.Drawing.Size(140, 32)
$alertScanBtn.FlatStyle = 'Flat'
$alertScanBtn.FlatAppearance.BorderSize = 0
$alertScanBtn.BackColor = Get-Color '#2563EB'
$alertScanBtn.ForeColor = Get-Color '#FFFFFF'
$alertScanBtn.Font = New-Object System.Drawing.Font($script:UiFont, 11.5, [System.Drawing.FontStyle]::Bold)
$alertScanBtn.Cursor = 'Hand'
Register-Rounded $alertScanBtn 8
$alertPanel.Controls.Add($alertScanBtn)
$alertCloseBtn = New-Object System.Windows.Forms.Button
$alertCloseBtn.Text = 'تمام، فهمت'
$alertCloseBtn.Location = New-Object System.Drawing.Point(12, 6)
$alertCloseBtn.Size = New-Object System.Drawing.Size(128, 32)
$alertCloseBtn.FlatStyle = 'Flat'
$alertCloseBtn.FlatAppearance.BorderSize = 1
$alertCloseBtn.FlatAppearance.BorderColor = Get-Color '#92400E'
$alertCloseBtn.BackColor = Get-Color '#3A2E12'
$alertCloseBtn.ForeColor = Get-Color '#FEF3C7'
$alertCloseBtn.Font = New-Object System.Drawing.Font($script:UiFont, 11.5, [System.Drawing.FontStyle]::Bold)
$alertCloseBtn.Cursor = 'Hand'
Register-Rounded $alertCloseBtn 8
$alertPanel.Controls.Add($alertCloseBtn)
$alertScanBtn.Add_Click({ $alertPanel.Visible = $false; Invoke-Scan })
$alertCloseBtn.Add_Click({ $alertPanel.Visible = $false })
function Get-DriveAlertText {
    # Pure threshold logic mirrored in core (Get-MizoDriveAlert) and tests.
    $notes = @()
    foreach ($letter in @('C', 'D')) {
        $d = Get-PSDrive -Name $letter -ErrorAction SilentlyContinue
        if ($null -eq $d -or $null -eq $d.Free -or $null -eq $d.Used) { continue }
        $free = [double]$d.Free; $total = $free + [double]$d.Used
        if ($total -le 0) { continue }
        $exactPct = ([double]$d.Used) * 100 / $total
        $pct = [math]::Round($exactPct)
        if ($exactPct -ge 85 -or $free -lt 10GB) {
            $notes += ('قرص ' + $letter + ' ممتلئ ' + $pct + '% والفاضي ' + ('{0:N1}' -f ($free / 1GB)) + ' جيجا')
        }
    }
    if ($notes.Count -eq 0) { return '' }
    return ('خد بالك: ' + ($notes -join '، و') + '. تنظيف المؤقتات والكاش ممكن يفضي مساحة، والفحص قراءة فقط.')
}
function Show-DriveAlertIfNeeded {
    if ($script:DriveAlertShown) { return }
    $text = Get-DriveAlertText
    if ([string]::IsNullOrWhiteSpace($text)) { return }
    $script:DriveAlertShown = $true
    if ($script:Settings.quietMode) { $status.Text = $text; return }
    $alertLabel.Text = $text
    $alertPanel.Visible = $true
    $alertPanel.BringToFront()
    $sidebar.BringToFront()
    Write-Log 'DRIVE-ALERT shown once this session'
}

# Sidebar bottom: update status/action (same approved update flow as main button).
$sideUpdateBtn = New-Object System.Windows.Forms.Button
$sideUpdateBtn.Text = 'في تحديث؟'
$sideUpdateBtn.Location = New-Object System.Drawing.Point(20, 424)
$sideUpdateBtn.Size = New-Object System.Drawing.Size(180, 44)
$sideUpdateBtn.FlatStyle = 'Flat'
$sideUpdateBtn.FlatAppearance.BorderSize = 1
$sideUpdateBtn.FlatAppearance.BorderColor = Get-Color '#2A2E35'
$sideUpdateBtn.BackColor = Get-Color '#1C1F24'
$sideUpdateBtn.ForeColor = Get-Color '#F9FAFB'
$sideUpdateBtn.FlatAppearance.MouseOverBackColor = Get-Color '#242932'
$sideUpdateBtn.Font = New-Object System.Drawing.Font($script:UiFont, 12.5, [System.Drawing.FontStyle]::Bold)
$sideUpdateBtn.Cursor = 'Hand'
Register-Rounded $sideUpdateBtn 8
$sidebar.Controls.Add($sideUpdateBtn)

# Device page Bento grid: category cards filled by the read-only scan dialog.
$script:BentoLabels = @()
$bentoTitles = @('المعالج والرام', 'الشاشة وكارت الشاشة', 'الأقراص والبطارية', 'الشبكة والتعريفات')
$bentoIndex = 0
foreach ($bentoTitle in $bentoTitles) {
    $bentoX = 508
    if (($bentoIndex % 2) -eq 1) { $bentoX = 20 }
    $bentoY = 380
    if ($bentoIndex -ge 2) { $bentoY = 516 }
    $bento = Add-PageCard $devicePage $bentoX $bentoY 436 120
    [void](Add-CardLabel $bento $bentoTitle 18 34 15 $true '#F9FAFB')
    $script:BentoLabels += (Add-CardLabel $bento 'تفاصيلها في تقرير الفحص الكامل.' 58 28 12 $false '#9CA3AF')
    $bentoIndex++
}
# Copy-report button: read-only scan + report text to clipboard, no identifiers.
$copyBtn = New-Object System.Windows.Forms.Button
$copyBtn.Text = 'انسخ التقرير'
$copyBtn.Location = New-Object System.Drawing.Point(444, 196)
$copyBtn.Size = New-Object System.Drawing.Size(220, 48)
$copyBtn.FlatStyle = 'Flat'
$copyBtn.FlatAppearance.BorderSize = 1
$copyBtn.FlatAppearance.BorderColor = Get-Color '#2A2E35'
$copyBtn.BackColor = Get-Color '#242932'
$copyBtn.ForeColor = Get-Color '#F9FAFB'
$copyBtn.FlatAppearance.MouseOverBackColor = Get-Color '#2A2E35'
$copyBtn.Font = New-Object System.Drawing.Font($script:UiFont, 13, [System.Drawing.FontStyle]::Bold)
$copyBtn.Cursor = 'Hand'
Register-Rounded $copyBtn 8
$deviceCard.Controls.Add($copyBtn)
$copyBtn.Add_Click({
    $plugin = @(Get-ToolsCatalog | Where-Object { $_.Id -eq 'device-info' }) | Select-Object -First 1
    if ($null -eq $plugin -or -not (Confirm-PluginReady $plugin)) { return }
    Show-Toast 'بفحص الجهاز قراءة فقط عشان أنسخ التقرير...'
    $form.Refresh(); [System.Windows.Forms.Application]::DoEvents()
    $scan = Invoke-MizoPluginCommand -PluginsRoot $script:PluginsRoot -PluginId 'device-info' -CommandId 'device.scan' -RegistryPath $script:PluginRegistryFile -LogRoot $script:PluginLogRoot
    if (-not $scan.Success) { Show-Toast ('الفحص فشل: ' + $scan.Error) $true; return }
    $script:DeviceInfo = $scan.Output
    $analysis = Invoke-MizoPluginCommand -PluginsRoot $script:PluginsRoot -PluginId 'device-info' -CommandId 'device.analysis' -Arguments @{ Info = $script:DeviceInfo } -RegistryPath $script:PluginRegistryFile -LogRoot $script:PluginLogRoot
    $reportArgs = @{ Info = $script:DeviceInfo }
    if ($analysis.Success) { $script:DeviceAnalysis = $analysis.Output; $reportArgs['Analysis'] = $script:DeviceAnalysis }
    $rep = Invoke-MizoPluginCommand -PluginsRoot $script:PluginsRoot -PluginId 'device-info' -CommandId 'device.report' -Arguments $reportArgs -RegistryPath $script:PluginRegistryFile -LogRoot $script:PluginLogRoot
    if (-not $rep.Success) { Show-Toast ('تنسيق التقرير فشل: ' + $rep.Error) $true; return }
    try { [System.Windows.Forms.Clipboard]::SetText((@($rep.Output) -join "`r`n")) }
    catch { Show-Toast 'الحافظة مشغولة، جرّب النسخ تاني.' $true; return }
    foreach ($bentoLabel in @($script:BentoLabels)) { $bentoLabel.Text = 'تم فحصها، والتفاصيل في التقرير المنسوخ.' }
    Show-Toast 'التقرير اتنسخ، من غير معرفات حساسة.'
    Write-Log 'DEVICE-INFO report copied to clipboard (identifiers masked)'
})

$pngPageBtn = New-Object System.Windows.Forms.Button
$pngPageBtn.Text = 'صدّر صورة المواصفات'
$pngPageBtn.Location = New-Object System.Drawing.Point(204, 196)
$pngPageBtn.Size = New-Object System.Drawing.Size(220, 48)
$pngPageBtn.FlatStyle = 'Flat'
$pngPageBtn.FlatAppearance.BorderSize = 1
$pngPageBtn.FlatAppearance.BorderColor = Get-Color '#2A2E35'
$pngPageBtn.BackColor = Get-Color '#242932'
$pngPageBtn.ForeColor = Get-Color '#F9FAFB'
$pngPageBtn.FlatAppearance.MouseOverBackColor = Get-Color '#2A2E35'
$pngPageBtn.Font = New-Object System.Drawing.Font($script:UiFont, 13, [System.Drawing.FontStyle]::Bold)
$pngPageBtn.Cursor = 'Hand'
Register-Rounded $pngPageBtn 8
$deviceCard.Controls.Add($pngPageBtn)
$pngPageBtn.Add_Click({
    $plugin = @(Get-ToolsCatalog | Where-Object { $_.Id -eq 'device-info' }) | Select-Object -First 1
    if ($null -eq $plugin -or -not (Confirm-PluginReady $plugin)) { return }
    if ($null -eq $script:DeviceInfo) {
        Show-Toast 'بفحص الجهاز قراءة فقط عشان أعمل صورة المواصفات...'
        $form.Refresh(); [System.Windows.Forms.Application]::DoEvents()
        $scan = Invoke-MizoPluginCommand -PluginsRoot $script:PluginsRoot -PluginId 'device-info' -CommandId 'device.scan' -RegistryPath $script:PluginRegistryFile -LogRoot $script:PluginLogRoot
        if (-not $scan.Success) { Show-Toast ('الفحص فشل: ' + $scan.Error) $true; return }
        $script:DeviceInfo = $scan.Output
    }
    Export-DeviceCardPng $form
})

Show-Section 'organizer'
$script:ShellReady = $true
$sideUpdateBtn.Add_Click({ Check-Update $true })
$form.KeyPreview = $true
$form.Add_KeyDown({
    param($sender, $e)
    if (-not $e.Control) { return }
    switch ($e.KeyCode) {
        'D1' { Show-Section 'organizer'; $e.SuppressKeyPress = $true }
        'NumPad1' { Show-Section 'organizer'; $e.SuppressKeyPress = $true }
        'D2' { Show-Section 'tools'; $e.SuppressKeyPress = $true }
        'NumPad2' { Show-Section 'tools'; $e.SuppressKeyPress = $true }
        'D3' { Show-Section 'device'; $e.SuppressKeyPress = $true }
        'NumPad3' { Show-Section 'device'; $e.SuppressKeyPress = $true }
        'D4' { Show-Section 'store'; $e.SuppressKeyPress = $true }
        'NumPad4' { Show-Section 'store'; $e.SuppressKeyPress = $true }
    }
})

# On a short screen (1366x768, or 125% display scaling) the execute button must
# never fall below the taskbar: shrink only the two text boxes, equally, and
# pull everything under them up. Runs once, after DPI auto-scaling has applied.
$script:FormFitted = $false
function Fit-FormToScreen {
    if ($script:FormFitted) { return }
    $script:FormFitted = $true
    $work = [System.Windows.Forms.Screen]::FromControl($form).WorkingArea
    # Scale the whole shell as one unit (sidebar, pages and organizer alike)
    # so nothing is clipped at 125/150% scaling or on short screens.
    $factorW = $work.Width / $form.Width
    $factorH = $work.Height / $form.Height
    $factor = [math]::Min(1.0, [math]::Min($factorW, $factorH))
    if ($factor -lt 1.0) {
        $f = [single]$factor
        $form.Scale((New-Object System.Drawing.SizeF($f, $f)))
    }
    $x = $work.X + [math]::Max(0, [int](($work.Width - $form.Width) / 2))
    $y = $work.Y + [math]::Max(0, [int](($work.Height - $form.Height) / 2))
    $form.Location = New-Object System.Drawing.Point($x, $y)
}
$form.Add_Shown({ Fit-FormToScreen })

Update-DriveCards

function Format-ProposalText($Item) {
    $text = '[' + $Item.Category + '] ' + $Item.Title + '  -  ' + (Format-Size ([long]$Item.Size))
    if ($script:ShowPaths -and -not [string]::IsNullOrWhiteSpace([string]$Item.Path) -and $Item.Title -notlike ('*' + $Item.Path + '*')) {
        $text += '  -  ' + $Item.Path
    }
    return $text
}
$script:DuplicateKeepPaths = @{}
function Add-Proposal([string]$Category, [string]$Title, [long]$Size, [string]$Action, [string]$Path, [string]$Extra, [string]$KeepPath = '') {
    # Never propose the same file twice, whatever the action: with
    # select-all, one file must never be moved AND recycled in one run.
    if (-not [string]::IsNullOrWhiteSpace($Path)) {
        foreach ($existing in $script:Proposals) {
            if ($existing.Path -eq $Path) { return }
        }
        # A duplicate's suggested keep copy is never itself proposed for
        # recycling or moving to D in the same scan.
        if ($Action -in @('broken', 'moveD') -and $script:DuplicateKeepPaths.ContainsKey($Path.ToLowerInvariant())) { return }
    }
    $item = [PSCustomObject]@{ Category = $Category; Title = $Title; Size = $Size; Action = $Action; Path = $Path; Extra = $Extra; KeepPath = $KeepPath }
    [void]$script:Proposals.Add($item)
    [void]$list.Items.Add((Format-ProposalText $item))
}
function Refresh-ProposalList {
    # Rebuilds list rows from Proposals, preserving checked items by
    # object identity so sorting/path toggling never changes a choice.
    $checked = @()
    for ($i = 0; $i -lt $list.Items.Count; $i++) {
        if ($list.GetItemChecked($i)) { $checked += $script:Proposals[$i] }
    }
    $list.Items.Clear()
    foreach ($item in $script:Proposals) { [void]$list.Items.Add((Format-ProposalText $item)) }
    for ($i = 0; $i -lt $script:Proposals.Count; $i++) {
        $list.SetItemChecked($i, ($checked -contains $script:Proposals[$i]))
    }
}
function Sort-Proposals([string]$Mode) {
    if ($script:Proposals.Count -lt 2) { return }
    if ($Mode -eq 'size') { $sorted = @($script:Proposals | Sort-Object Size -Descending) }
    else { $sorted = @($script:Proposals | Sort-Object Category, Action, @{ Expression = 'Size'; Descending = $true }) }
    $checked = @()
    for ($i = 0; $i -lt $list.Items.Count; $i++) {
        if ($list.GetItemChecked($i)) { $checked += $script:Proposals[$i] }
    }
    $script:Proposals.Clear()
    foreach ($item in $sorted) { [void]$script:Proposals.Add($item) }
    $list.Items.Clear()
    foreach ($item in $script:Proposals) { [void]$list.Items.Add((Format-ProposalText $item)) }
    for ($i = 0; $i -lt $script:Proposals.Count; $i++) {
        $list.SetItemChecked($i, ($checked -contains $script:Proposals[$i]))
    }
    $status.Text = 'اترتّبت الاقتراحات، وعلاماتك زي ما هي من غير تغيير.'
}
function Apply-UiMode([bool]$Announce = $true) {
    # Simple mode keeps the basic buttons and hides advanced options;
    # advanced mode shows them. Nothing here changes safety logic.
    $advanced = ($script:Settings.uiMode -ne 'simple')
    $advBar.Visible = $advanced
    if (-not $advanced -and $script:ShowPaths) {
        $script:ShowPaths = $false
        $pathsCheck.Checked = $false
        Refresh-ProposalList
    }
    if ($advanced) { $list.Height = 100 } else { $list.Height = 136 }
    $btnRefs['games'].Visible = $advanced
    $btnRefs['organize'].Visible = $advanced
    if (-not $Announce) { return }
    if ($advanced) { $status.Text = 'الواجهة المتقدمة: فرز وتحديد الكل وإظهار المسارات تحت الاقتراحات.' }
    else { $status.Text = 'الواجهة المبسطة: الأزرار الأساسية بس. تقدر ترجع للمتقدمة من الشريط الجانبي.' }
}
$sortSizeBtn.Add_Click({ Sort-Proposals 'size' })
$sortTypeBtn.Add_Click({ Sort-Proposals 'type' })
$selectAllBtn.Add_Click({
    for ($i = 0; $i -lt $list.Items.Count; $i++) { $list.SetItemChecked($i, $true) }
    $status.Text = 'علّمت على كل الاقتراحات. راجعها كويس قبل التنفيذ، التنفيذ لسه هيطلب تأكيدك.'
})
$clearAllBtn.Add_Click({
    for ($i = 0; $i -lt $list.Items.Count; $i++) { $list.SetItemChecked($i, $false) }
    $status.Text = 'شلت كل العلامات.'
})
$pathsCheck.Add_CheckedChanged({
    $script:ShowPaths = $pathsCheck.Checked
    Refresh-ProposalList
})
function Select-ByAction([string[]]$Actions) {
    for ($i = 0; $i -lt $list.Items.Count; $i++) {
        $list.SetItemChecked($i, ($Actions -contains $script:Proposals[$i].Action))
    }
    $total = [long]0; $count = 0
    for ($i = 0; $i -lt $list.Items.Count; $i++) {
        if ($list.GetItemChecked($i)) { $total += $script:Proposals[$i].Size; $count++ }
    }
    $status.Text = 'الخطة: ' + $count + ' إجراء، الحجم الكلي ' + (Format-Size $total) + '. راجع العلامات وبعدين دوس تنفيذ.'
}

function Get-FileSha256([string]$Path) {
    try {
        $stream = [IO.File]::OpenRead($Path)
        try {
            $sha = [Security.Cryptography.SHA256]::Create()
            try { return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '') }
            finally { $sha.Dispose() }
        } finally { $stream.Dispose() }
    } catch { return '' }
}
function Select-KeepCopy($Copies, [string]$DownloadsPath) {
    # Keep suggestion: outside Downloads first, then newest, then the
    # shortest path. Mirrored in core (Select-MizoDuplicateKeep) + tests.
    $downloadsPrefix = ''
    if ($DownloadsPath) { $downloadsPrefix = $DownloadsPath.TrimEnd('\') + '\' }
    $ranked = @($Copies | Sort-Object `
        @{ Expression = { if ($downloadsPrefix -and $_.FullName.StartsWith($downloadsPrefix, [StringComparison]::OrdinalIgnoreCase)) { 1 } else { 0 } } }, `
        @{ Expression = 'LastWriteTime'; Descending = $true }, `
        @{ Expression = { $_.FullName.Length } })
    return $ranked[0]
}
function Test-BrokenFile($File) {
    # Very conservative, read-only "does not work" check. Returns
    # 'broken:<reason>', 'ok', or 'unverified' (locked/unreadable/unknown:
    # never called broken on a guess). Unknown extensions are never
    # judged, and protected/system paths are excluded by the caller.
    try {
        if ([long]$File.Length -eq 0) { return 'broken:ملف حجمه صفر، مفيهوش أي محتوى' }
        $ext = [IO.Path]::GetExtension($File.FullName).ToLowerInvariant()
        if ($ext -eq '.lnk') {
            try {
                $shell = New-Object -ComObject WScript.Shell
                $target = [string]$shell.CreateShortcut($File.FullName).TargetPath
            } catch { return 'unverified' }
            if ([string]::IsNullOrWhiteSpace($target)) { return 'unverified' }
            # Network/UNC, variable or relative targets cannot be verified safely.
            if ($target.StartsWith('\\') -or $target.Contains('%')) { return 'unverified' }
            if ($target -notmatch '^[a-zA-Z]:\\') { return 'unverified' }
            if (-not (Test-Path -LiteralPath $target)) { return 'broken:اختصار هدفه مش موجود: ' + $target }
            return 'ok'
        }
        $signatures = @{
            '.jpg' = @(0xFF, 0xD8, 0xFF); '.jpeg' = @(0xFF, 0xD8, 0xFF)
            '.png' = @(0x89, 0x50, 0x4E, 0x47); '.gif' = @(0x47, 0x49, 0x46, 0x38)
            '.bmp' = @(0x42, 0x4D); '.pdf' = @(0x25, 0x50, 0x44, 0x46)
            '.zip' = @(0x50, 0x4B); '.exe' = @(0x4D, 0x5A)
        }
        if (-not $signatures.ContainsKey($ext)) { return 'ok' }
        $expected = @($signatures[$ext])
        # The PDF spec allows the %PDF header within the first 1024 bytes.
        $want = $expected.Count
        if ($ext -eq '.pdf') { $want = 1024 }
        try {
            $stream = [IO.File]::OpenRead($File.FullName)
            try {
                $buffer = New-Object byte[] $want
                $read = $stream.Read($buffer, 0, $want)
            } finally { $stream.Dispose() }
        } catch { return 'unverified' }
        if ($ext -eq '.pdf') {
            for ($i = 0; $i -le $read - $expected.Count; $i++) {
                $match = $true
                for ($j = 0; $j -lt $expected.Count; $j++) {
                    if ($buffer[$i + $j] -ne $expected[$j]) { $match = $false; break }
                }
                if ($match) { return 'ok' }
            }
            return 'broken:ترويسة الملف مش مطابقة لامتداده، غالباً تالف أو الامتداد غلط'
        }
        if ($read -lt $expected.Count) { return 'broken:ملف أصغر من ترويسة نوعه، غالباً تالف أو ناقص' }
        for ($i = 0; $i -lt $expected.Count; $i++) {
            if ($buffer[$i] -ne $expected[$i]) {
                return 'broken:ترويسة الملف مش مطابقة لامتداده، غالباً تالف أو الامتداد غلط'
            }
        }
        return 'ok'
    } catch { return 'unverified' }
}

function Invoke-Scan {
    $status.Text = 'بفحص... استنى شوية.'
    $form.Refresh()
    $script:Proposals.Clear()
    $script:DuplicateKeepPaths = @{}
    $list.Items.Clear()
    Update-DriveCards
    $lines = New-Object System.Collections.ArrayList

    foreach ($driveLetter in @('C', 'D')) {
        $d = Get-PSDrive -Name $driveLetter -ErrorAction SilentlyContinue
        if ($d) {
            [void]$lines.Add('قرص ' + $driveLetter + ': فاضي ' + (Format-Size ([long]$d.Free)) + ' من أصل ' + (Format-Size ([long]($d.Used + $d.Free))))
        } else {
            [void]$lines.Add('قرص ' + $driveLetter + ': مش موجود على الجهاز ده.')
        }
    }

    $userFolders = @('Downloads', 'Documents', 'Pictures', 'Videos', 'Desktop') | ForEach-Object { Join-Path $env:USERPROFILE $_ }
    [void]$lines.Add('')
    [void]$lines.Add('أحجام مجلداتك:')
    foreach ($f in $userFolders) {
        if (Test-Path -LiteralPath $f) { [void]$lines.Add('  ' + $f + '  -  ' + (Format-Size (Get-FolderSize $f))) }
    }

    $allFiles = @()
    foreach ($f in $userFolders) {
        if (Test-Path -LiteralPath $f) {
            $allFiles += Get-ChildItem -LiteralPath $f -Recurse -File -Force -ErrorAction SilentlyContinue
        }
    }
    [void]$lines.Add('')
    [void]$lines.Add('أكبر 10 ملفات عندك:')
    $allFiles | Sort-Object Length -Descending | Select-Object -First 10 | ForEach-Object {
        [void]$lines.Add('  ' + (Format-Size ([long]$_.Length)) + '  -  ' + $_.FullName)
    }

    # Safe: user temp older than 1 day
    $tempSize = [long]0
    $cutoff = (Get-Date).AddDays(-1)
    Get-ChildItem -LiteralPath $env:TEMP -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt $cutoff } | ForEach-Object { $tempSize += $_.Length }
    if ($tempSize -gt 0) { Add-Proposal 'آمن للمسح' 'ملفات مؤقتة قديمة (لسلة المحذوفات)' $tempSize 'temp' $env:TEMP '' }

    # Safe: browser caches
    $caches = @(
        @{ Name = 'كاش جوجل كروم'; Path = (Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data\Default\Cache') },
        @{ Name = 'كاش مايكروسوفت إيدج'; Path = (Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data\Default\Cache') }
    )
    foreach ($c in $caches) {
        $s = Get-FolderSize $c.Path
        if ($s -gt 0) { Add-Proposal 'آمن للمسح' ($c.Name + ' (لسلة المحذوفات، اقفل المتصفح الأول)') $s 'cache' $c.Path '' }
    }
    $ffRoot = Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles'
    if (Test-Path -LiteralPath $ffRoot) {
        Get-ChildItem -LiteralPath $ffRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $p = Join-Path $_.FullName 'cache2'
            $s = Get-FolderSize $p
            if ($s -gt 0) { Add-Proposal 'آمن للمسح' 'كاش فايرفوكس (لسلة المحذوفات، اقفل المتصفح الأول)' $s 'cache' $p '' }
        }
    }

    # Safe: recycle bin size
    try {
        $shell = New-Object -ComObject Shell.Application
        $bin = $shell.Namespace(10)
        $binSize = [long]0
        foreach ($it in $bin.Items()) { $binSize += [long]$it.Size }
        if ($binSize -gt 0) { Add-Proposal 'آمن للمسح' 'تفريغ سلة المحذوفات (مسح نهائي، هيطلب تأكيد إضافي)' $binSize 'recycle' '' '' }
    } catch { }

    # Review: old downloads > 90 days
    $downloads = Join-Path $env:USERPROFILE 'Downloads'
    $oldCutoff = (Get-Date).AddDays(-90)
    Get-ChildItem -LiteralPath $downloads -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt $oldCutoff -and $_.Length -gt 10MB } |
        Sort-Object Length -Descending | Select-Object -First 15 | ForEach-Object {
            Add-Proposal 'يحتاج مراجعة' ('تنزيل قديم: ' + $_.Name + ' (هيتنقل لمجلد احتياطي)') ([long]$_.Length) 'backup' $_.FullName ''
        }

    # Review: duplicates by name + size (> 1 MB), confirmed by SHA256
    # before anything is proposed. Same name+size with different content
    # is NOT a duplicate. Keep suggestion: newest / outside Downloads;
    # extra copies only move to the backup folder on user confirmation.
    $status.Text = 'بفحص: المكررات وبأكدها بالبصمة...'
    $form.Refresh(); [System.Windows.Forms.Application]::DoEvents()
    $dupGroups = 0; $dupUnverified = 0
    $groups = $allFiles | Where-Object { $_.Length -gt 1MB } | Group-Object { $_.Name.ToLowerInvariant() + '|' + $_.Length } |
        Where-Object { $_.Count -gt 1 }
    foreach ($g in $groups) {
        $byHash = @{}
        foreach ($copy in @($g.Group)) {
            $hash = Get-FileSha256 $copy.FullName
            if ([string]::IsNullOrWhiteSpace($hash)) { $dupUnverified++; continue }
            if (-not $byHash.ContainsKey($hash)) { $byHash[$hash] = @() }
            $byHash[$hash] += $copy
        }
        foreach ($hash in $byHash.Keys) {
            $copies = @($byHash[$hash])
            if ($copies.Count -lt 2) { continue }
            $dupGroups++
            $keep = Select-KeepCopy $copies $downloads
            $script:DuplicateKeepPaths[$keep.FullName.ToLowerInvariant()] = $true
            foreach ($copy in $copies) {
                if ($copy.FullName -eq $keep.FullName) { continue }
                Add-Proposal 'يحتاج مراجعة' ('نسخة مكررة مؤكدة بالبصمة (مقترح نقلها لاحتياطي): ' + $copy.FullName + ' - النسخة المقترح الاحتفاظ بها: ' + $keep.FullName) ([long]$copy.Length) 'backup' $copy.FullName '' $keep.FullName
            }
        }
    }
    if ($dupGroups -gt 0) {
        [void]$lines.Add('')
        [void]$lines.Add('مكررات مؤكدة بالبصمة: ' + $dupGroups + ' مجموعة. كل اقتراح مكتوب فيه النسخة المقترح الاحتفاظ بها (الأحدث وخارج التنزيلات)، والباقي بيتنقل لمجلد احتياطي بس لو علّمت وأكدت.')
    }
    if ($dupUnverified -gt 0) {
        [void]$lines.Add('ملحوظة: ' + $dupUnverified + ' ملف مرشح للتكرار ما قدرناش نقرأ بصمته (مقفل أو مشغول)، فما اقترحناش أي إجراء عليه.')
    }

    # Review: files that do not work (conservative, read-only detection).
    # Zero-byte, dead shortcuts, known-extension header mismatch only.
    # Locked/unreadable/unknown files are reported as unverified, never
    # proposed. Deletion, if the user confirms, is Recycle Bin only.
    $status.Text = 'بفحص: الملفات اللي مش شغالة...'
    $form.Refresh(); [System.Windows.Forms.Application]::DoEvents()
    $brokenCount = 0; $brokenShown = 0; $brokenUnverified = 0
    foreach ($file in $allFiles) {
        if (Test-ProtectedPath $file.FullName) { continue }
        $verdict = Test-BrokenFile $file
        if ($verdict -eq 'unverified') { $brokenUnverified++; continue }
        if ($verdict.StartsWith('broken:')) {
            $brokenCount++
            if ($brokenShown -lt 30) {
                $reason = $verdict.Substring(7)
                $beforeCount = $script:Proposals.Count
                Add-Proposal 'يحتاج مراجعة' ('ملف مش شغال: ' + $file.FullName + ' - ' + $reason + ' (لسلة المحذوفات لو أكدت)') ([long]$file.Length) 'broken' $file.FullName ''
                if ($script:Proposals.Count -gt $beforeCount) { $brokenShown++ }
            }
        }
    }
    if ($brokenCount -gt 0 -or $brokenUnverified -gt 0) {
        [void]$lines.Add('')
        $brokenLine = 'ملفات مش شغالة (فحص محافظ): لقينا ' + $brokenCount + '، والمعروض في القائمة تحت أول ' + $brokenShown + ' منهم بس عشان القائمة ما تطولش، و' + $brokenUnverified + ' ملف ما قدرناش نتحقق منه (مقفل أو مشغول أو اختصار هدفه شبكة أو نسبي) فما اقترحناش عليه حاجة. الأنواع غير المعروفة مش بنحكم عليها أصلاً. المسح لو أكدته بيروح سلة المحذوفات بس، مفيش مسح نهائي.'
        [void]$lines.Add($brokenLine)
    }

    # Move large files to D
    if (Test-Path -LiteralPath 'D:\') {
        $allFiles | Where-Object { $_.Length -gt 500MB -and $_.FullName -like 'C:\*' } |
            Sort-Object Length -Descending | Select-Object -First 20 | ForEach-Object {
                $folderName = Split-Path (Split-Path $_.FullName -Parent) -Leaf
                Add-Proposal 'قابل للنقل لـ D' $_.Name ([long]$_.Length) 'moveD' $_.FullName $folderName
            }
    } else {
        [void]$lines.Add('')
        [void]$lines.Add('ملحوظة: مفيش قرص D، فاقتراحات النقل مش هتظهر.')
    }



    # Big games on C: display only here; the move itself is the dedicated
    # games button (official Steam move / safe Google Play Games guidance).
    try {
        $status.Text = 'بفحص: الألعاب الكبيرة على قرص C...'
        $form.Refresh()
        $steamGamesOnC = @(Get-SteamGames | Where-Object { $_.Drive -eq 'C' })
        $playGames = Get-PlayGamesInfo
        if ($steamGamesOnC.Count -gt 0 -or $null -ne $playGames) {
            [void]$lines.Add('')
            [void]$lines.Add('ألعاب كبيرة على قرص C (الأحسن تتنقل لـ D مش تتمسح، دوس زرار «انقل الألعاب لـ D»):')
            foreach ($g in $steamGamesOnC) {
                [void]$lines.Add('  Steam: ' + $g.Name + '  -  ' + (Format-Size ([long]$g.Size)))
            }
            if ($null -ne $playGames) {
                [void]$lines.Add('  Google Play Games: حوالي ' + (Format-Size ([long]$playGames.Size)) + ' (نقلها اليدوي غير آمن، الزرار بيشرح البديل الآمن)')
            }
        }
    } catch { }

    # Deep scan needs full access: ask for administrator rights (Windows prompt, user approves).
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        $ans = [System.Windows.Forms.MessageBox]::Show('الفحص العميق محتاج صلاحيات مسؤول عشان يشوف كل مجلدات الجهاز. هيظهر لك طلب ويندوز المعتاد، دوس «نعم» والبرنامج هيعيد فتح نفسه بالصلاحيات ويكمل. قواعد الأمان زي ما هي: مفيش مسح ولا نقل إلا باختيارك وتأكيدك، وملفات النظام للعرض بس.', 'صلاحيات مسؤول للفحص العميق', 'YesNo', 'Question')
        if ($ans -eq 'Yes') {
            try {
                $vbsFile = Join-Path $script:AppDir 'open-organizer.vbs'
                $wscriptExe = Join-Path $env:SystemRoot 'System32\wscript.exe'
                if ((Test-Path -LiteralPath $vbsFile) -and (Test-Path -LiteralPath $wscriptExe)) {
                    # wscript.exe is a GUI program: no console window at all,
                    # even with Windows Terminal as default. UAC still shows.
                    Start-Process $wscriptExe -Verb RunAs -ArgumentList @(('"' + $vbsFile + '"'), '-AutoScan')
                } else {
                    $launchFile = Join-Path $script:AppDir 'launcher.ps1'
                    if (-not (Test-Path -LiteralPath $launchFile)) { $launchFile = $PSCommandPath }
                    Start-Process powershell -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', ('"' + $launchFile + '"'), '-AutoScan', '-HiddenLaunch')
                }
                $form.Close()
                return
            } catch {
                [void]$lines.Add('ملحوظة: ما قدرناش ناخد صلاحيات مسؤول، الفحص هيكمل باللي يقدر يشوفه بس.')
            }
        } else {
            [void]$lines.Add('ملحوظة: الفحص من غير صلاحيات مسؤول، بعض مجلدات النظام ممكن ما تظهرش أحجامها كاملة.')
        }
    }

    # ===== Deep scan: where did the space actually go? Display only for system areas. =====
    $status.Text = 'بفحص بعمق: أكبر مجلدات قرص C... ممكن ياخد دقايق، استنى.'
    $form.Refresh(); [System.Windows.Forms.Application]::DoEvents()
    $areas = New-Object System.Collections.ArrayList
    Get-ChildItem -LiteralPath 'C:\' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { [void]$areas.Add($_.FullName) }
    foreach ($root in @($env:LOCALAPPDATA, $env:APPDATA, 'C:\Program Files', 'C:\Program Files (x86)', $env:USERPROFILE)) {
        if ($root -and (Test-Path -LiteralPath $root)) {
            Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { [void]$areas.Add($_.FullName) }
        }
    }
    $areaSizes = @()
    $areaIndex = 0
    foreach ($a in ($areas | Select-Object -Unique)) {
        $areaIndex++
        if (($areaIndex % 10) -eq 0) {
            $status.Text = 'بفحص بعمق: مجلد ' + $areaIndex + ' من ' + $areas.Count + '...'
            $form.Refresh(); [System.Windows.Forms.Application]::DoEvents()
        }
        $sz = Get-FolderSize $a
        if ($sz -gt 100MB) { $areaSizes += [PSCustomObject]@{ Path = $a; Size = [long]$sz } }
    }
    [void]$lines.Add('')
    [void]$lines.Add('أكبر مجلدات على قرص C (للعرض بس، ملفات النظام والبرامج مش هتتلمس):')
    $areaSizes | Sort-Object Size -Descending | Select-Object -First 15 | ForEach-Object {
        [void]$lines.Add('  ' + (Format-Size $_.Size) + '  -  ' + $_.Path)
    }


    [void]$lines.Add('')
    [void]$lines.Add('ملفات نظام كبيرة على C (للعرض بس، مش هتتلمس):')
    foreach ($sf in @('C:\hiberfil.sys', 'C:\pagefile.sys', 'C:\swapfile.sys')) {
        if (Test-Path -LiteralPath $sf) {
            $fi = Get-Item -LiteralPath $sf -Force -ErrorAction SilentlyContinue
            if ($fi) { [void]$lines.Add('  ' + (Format-Size ([long]$fi.Length)) + '  -  ' + $sf) }
        }
    }
    foreach ($sd in @('C:\Windows.old', 'C:\System Volume Information', 'C:\$Recycle.Bin', 'C:\Windows\SoftwareDistribution\Download')) {
        $sz = Get-FolderSize $sd
        if ($sz -gt 0) { [void]$lines.Add('  ' + (Format-Size $sz) + '  -  ' + $sd) }
    }

    $status.Text = 'بفحص بعمق: أحجام البرامج المثبتة...'
    $form.Refresh(); [System.Windows.Forms.Application]::DoEvents()
    $programs = @()
    foreach ($key in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                       'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                       'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
        Get-ItemProperty $key -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.DisplayName -and $_.EstimatedSize -and ([long]$_.EstimatedSize -gt 0)) {
                $programs += [PSCustomObject]@{ Name = $_.DisplayName; Size = [long]$_.EstimatedSize * 1KB }
            }
        }
    }
    [void]$lines.Add('')
    [void]$lines.Add('أكبر البرامج المثبتة (لو برنامج مش محتاجه، إلغاء تثبيته من إعدادات ويندوز هو الحل):')
    $programs | Group-Object Name | ForEach-Object { $_.Group | Sort-Object Size -Descending | Select-Object -First 1 } | Sort-Object Size -Descending | Select-Object -First 15 | ForEach-Object {
        [void]$lines.Add('  ' + (Format-Size $_.Size) + '  -  ' + $_.Name)
    }

    $status.Text = 'بفحص بعمق: أكبر ملفات على الجهاز...'
    $form.Refresh(); [System.Windows.Forms.Application]::DoEvents()
    $bigFiles = New-Object System.Collections.ArrayList
    foreach ($root in @('C:\Users', 'C:\Program Files', 'C:\Program Files (x86)', 'C:\ProgramData')) {
        if (Test-Path -LiteralPath $root) {
            Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Length -gt 200MB } | ForEach-Object { [void]$bigFiles.Add($_) }
        }
    }
    [void]$lines.Add('')
    [void]$lines.Add('أكبر 20 ملفاً على الجهاز (للعرض، والنقل المقترح لملفاتك بس):')
    $bigFiles | Sort-Object Length -Descending | Select-Object -First 20 | ForEach-Object {
        [void]$lines.Add('  ' + (Format-Size ([long]$_.Length)) + '  -  ' + $_.FullName)
    }

    # Extra real savings: known app caches inside the user profile (safe, recycle bin)
    $appCaches = @(
        @{ Name = 'كاش مايكروسوفت تيمز'; Path = (Join-Path $env:APPDATA 'Microsoft\Teams\Cache') },
        @{ Name = 'كاش ديسكورد'; Path = (Join-Path $env:APPDATA 'discord\Cache') },
                @{ Name = 'كاش فيجوال ستوديو كود'; Path = (Join-Path $env:APPDATA 'Code\Cache') },
        @{ Name = 'كاش npm'; Path = (Join-Path $env:LOCALAPPDATA 'npm-cache') },
        @{ Name = 'كاش pip'; Path = (Join-Path $env:LOCALAPPDATA 'pip\cache') },
        @{ Name = 'تقارير أخطاء ويندوز'; Path = (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\WER') }
    )
    foreach ($c in $appCaches) {
        $sz = Get-FolderSize $c.Path
        if ($sz -gt 10MB) { Add-Proposal 'آمن للمسح' ($c.Name + ' (لسلة المحذوفات، اقفل البرنامج الأول)') $sz 'cache' $c.Path '' }
    }
    # Large installers sitting in Downloads (review, backup folder)
    Get-ChildItem -LiteralPath $downloads -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -gt 100MB -and $_.Extension -in @('.exe', '.msi', '.iso', '.zip', '.rar') } |
        Sort-Object Length -Descending | Select-Object -First 10 | ForEach-Object {
            Add-Proposal 'يحتاج مراجعة' ('ملف تثبيت كبير في التنزيلات: ' + $_.Name + ' (هيتنقل لمجلد احتياطي)') ([long]$_.Length) 'backup' $_.FullName ''
        }

    $safeTotal = [long]0; $reviewTotal = [long]0; $moveTotal = [long]0
    foreach ($p in $script:Proposals) {
        if ($p.Category -eq 'آمن للمسح') { $safeTotal += $p.Size }
        elseif ($p.Category -eq 'يحتاج مراجعة') { $reviewTotal += $p.Size }
        else { $moveTotal += $p.Size }
    }
    [void]$lines.Add('')
    [void]$lines.Add('اللي ممكن يتوفر: آمن للمسح ' + (Format-Size $safeTotal) + '، يحتاج مراجعتك ' + (Format-Size $reviewTotal) + '، قابل للنقل لـ D ' + (Format-Size $moveTotal) + '.')
    [void]$lines.Add('مفيش حاجة اتمسحت أو اتنقلت. علّم على اللي توافق عليه وبعدين دوس تنفيذ.')
    $report.Text = ($lines -join "`r`n")
    $status.Text = 'خلص الفحص. الاقتراحات تحت، اختار بنفسك.'
    $previewPanel.Visible = $false
    Write-Log 'SCAN done'
    Show-DriveAlertIfNeeded
}

function Test-DeepClean($Selected) {
    # Restore-point boundary: system temp/cache/recycle-bin emptying, or
    # a wide batch (10+ items). A few simple moves/backups skip it so it
    # never becomes nagging. Mirrored in core + tests.
    if (@($Selected).Count -ge 10) { return $true }
    foreach ($s in @($Selected)) {
        if ($s.Action -in @('temp', 'cache', 'recycle')) { return $true }
    }
    return $false
}
function Confirm-RestorePoint($Selected) {
    # Returns $true to proceed with execution, $false to cancel it.
    # Never claims a restore point that was not verified.
    if (-not (Test-DeepClean $Selected)) { return $true }
    $answer = [System.Windows.Forms.MessageBox]::Show('التنفيذ ده فيه تنظيف عميق (مؤقتات أو كاش أو تفريغ سلة، أو عدد كبير). تحب أعمل نقطة استعادة ويندوز الأول باسم البرنامج والتاريخ، عشان تقدر ترجع لو حصلت مشكلة؟' + "`r`n`r`n" + 'نعم: اعمل نقطة الاستعادة وكمل. لا: كمل من غيرها. إلغاء: وقّف التنفيذ كله.', 'نقطة استعادة قبل التنظيف العميق', 'YesNoCancel', 'Question')
    if ($answer -eq 'Cancel') { $status.Text = 'اتلغى التنفيذ، مفيش حاجة اتغيرت.'; return $false }
    if ($answer -eq 'No') { Write-Log 'RESTORE-POINT declined by user'; return $true }
    $description = 'منظم اللاب قبل تنظيف عميق - ' + (Get-Date -Format 'yyyy-MM-dd HH:mm')
    $status.Text = 'بعمل نقطة استعادة ويندوز... ممكن تاخد شوية.'
    $form.Refresh(); [System.Windows.Forms.Application]::DoEvents()
    try {
        Checkpoint-Computer -Description $description -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
    } catch {
        Write-Log ('RESTORE-POINT failed: ' + $_.Exception.Message)
        $retry = [System.Windows.Forms.MessageBox]::Show('نقطة الاستعادة ما اتعملتش. السبب اللي ويندوز قاله:' + "`r`n" + $_.Exception.Message + "`r`n`r`n" + 'أسباب معروفة: البرنامج مش شغال بصلاحيات مسؤول، أو حماية النظام مقفولة، أو في نقطة استعادة حديثة وويندوز مانع واحدة تانية دلوقتي.' + "`r`n`r`n" + 'تكمل التنفيذ من غير نقطة استعادة؟', 'نقطة الاستعادة تعذرت', 'YesNo', 'Warning')
        return ($retry -eq 'Yes')
    }
    # Verify instead of assuming: the newest point must carry our name.
    $verified = $false
    try {
        $latest = Get-ComputerRestorePoint -ErrorAction Stop | Sort-Object CreationTime -Descending | Select-Object -First 1
        if ($null -ne $latest -and ([string]$latest.Description) -eq $description) { $verified = $true }
    } catch { }
    if ($verified) {
        Write-Log ('RESTORE-POINT created and verified: ' + $description)
        $status.Text = 'نقطة الاستعادة اتعملت واتأكدنا منها. بنكمل التنفيذ.'
        return $true
    }
    Write-Log 'RESTORE-POINT requested but could not be verified'
    $retry = [System.Windows.Forms.MessageBox]::Show('طلبت من ويندوز يعمل نقطة الاستعادة، بس ما قدرتش أتأكد إنها اتعملت فعلاً، فمش هادّعي إنها موجودة. تكمل التنفيذ ولا تلغي؟', 'نقطة الاستعادة غير مؤكدة', 'YesNo', 'Warning')
    return ($retry -eq 'Yes')
}

function Invoke-Execute {
    $selected = @()
    for ($i = 0; $i -lt $list.Items.Count; $i++) {
        if ($list.GetItemChecked($i)) { $selected += $script:Proposals[$i] }
    }
    if ($selected.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show('علّم على اقتراح واحد على الأقل الأول.', 'ميزو') | Out-Null
        return
    }
    $total = [long]0
    foreach ($s in $selected) { $total += $s.Size }
    $planLines = @('هتنفذ ' + $selected.Count + ' إجراء بحجم كلي ' + (Format-Size $total) + ':', '')
    foreach ($s in $selected) { $planLines += ('- [' + $s.Category + '] ' + $s.Title + ' (' + (Format-Size ([long]$s.Size)) + ')') }
    $planLines += @('', 'المسح هيروح سلة المحذوفات أو مجلد احتياطي. الاستثناء الوحيد: تفريغ سلة المحذوفات نفسه مسح نهائي، وهيطلب تأكيد إضافي لوحده قبل ما يحصل.', 'متأكد؟')
    $plan = $planLines -join "`r`n"
    $answer = [System.Windows.Forms.MessageBox]::Show($plan, 'تأكيد قبل التنفيذ', 'YesNo', 'Question')
    if ($answer -ne 'Yes') { $status.Text = 'اتلغى التنفيذ، مفيش حاجة اتغيرت.'; return }
    if (-not (Confirm-RestorePoint $selected)) { return }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmm'
    $backupDir = Join-Path $script:BackupRoot $stamp
    $movePairs = New-Object System.Collections.ArrayList
    $done = 0; $failed = 0
    foreach ($s in $selected) {
        $ok = $false
        switch ($s.Action) {
            'temp' {
                $cutoff = (Get-Date).AddDays(-1)
                Get-ChildItem -LiteralPath $s.Path -Recurse -File -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -lt $cutoff } | ForEach-Object {
                        if (Send-ToRecycleBin $_.FullName) { $ok = $true }
                    }
                Write-Log 'TEMP cleaned to recycle bin'
            }
            'cache' {
                Get-ChildItem -LiteralPath $s.Path -Force -ErrorAction SilentlyContinue | ForEach-Object {
                    if (Send-ToRecycleBin $_.FullName) { $ok = $true }
                }
                Write-Log ('CACHE cleaned to recycle bin: ' + $s.Path)
            }
            'recycle' {
                $confirm = [System.Windows.Forms.MessageBox]::Show('تفريغ سلة المحذوفات مسح نهائي ومفيهوش تراجع. متأكد فعلاً؟', 'تأكيد إضافي', 'YesNo', 'Warning')
                if ($confirm -eq 'Yes') {
                    try { Clear-RecycleBin -Force -ErrorAction Stop; $ok = $true; Write-Log 'RECYCLE BIN emptied by user confirmation' } catch { $ok = $false }
                }
            }
            'broken' {
                if (Send-ToRecycleBin $s.Path) { $ok = $true }
                Write-Log ('BROKEN to recycle bin: ' + $s.Path)
            }
            'backup' {
                $dest = Move-Safe $s.Path $backupDir
                if ($dest) { $ok = $true; [void]$movePairs.Add(@{ From = $s.Path; To = $dest }) }
            }
            'moveD' {
                $destDir = Join-Path 'D:\Mizo-Organized' $s.Extra
                $dest = Move-Safe $s.Path $destDir
                if ($dest) { $ok = $true; [void]$movePairs.Add(@{ From = $s.Path; To = $dest }) }
            }
        }
        if ($ok) { $done++ } else { $failed++ }
    }
    if ($movePairs.Count -gt 0) { Save-LastMove $movePairs }
    $status.Text = 'خلص التنفيذ: نجح ' + $done + '، وفشل أو اتلغى ' + $failed + '. السجل محفوظ في مجلد بيانات البرنامج.'
    Write-Log ('EXECUTE done=' + $done + ' failed=' + $failed)
    Invoke-Scan
}

function Invoke-Undo {
    $file = Join-Path $script:StateDir 'last-move.json'
    if (-not (Test-Path -LiteralPath $file)) {
        [System.Windows.Forms.MessageBox]::Show('مفيش عملية نقل سابقة أتراجع عنها.', 'ميزو') | Out-Null
        return
    }
    $pairs = @(Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json)
    $answer = [System.Windows.Forms.MessageBox]::Show('هرجع ' + $pairs.Count + ' ملف لمكانه الأصلي. متأكد؟', 'تراجع عن آخر نقل', 'YesNo', 'Question')
    if ($answer -ne 'Yes') { return }
    $done = 0
    foreach ($p in $pairs) {
        if (Test-Path -LiteralPath $p.To) {
            $destDir = Split-Path $p.From -Parent
            if (Move-Safe $p.To $destDir) { $done++ }
        }
    }
    Write-Log ('UNDO moved back ' + $done)
    $status.Text = 'رجعت ' + $done + ' ملف لمكانه.'
    Invoke-Scan
}

# --- Move big games to D (v3.1.2) ---
# Steam games are moved ONLY by Steam itself (Settings > Storage > Move), the
# official supported way. This program never moves Steam folders by hand and
# never edits libraryfolders.vdf / appmanifest files: a manual edit can make
# Steam think a game is uninstalled or force a full re-download. Instead the
# program detects the games and their real sizes, checks free space on D,
# asks for confirmation showing game + size + destination, opens Steam, walks
# the user through the official steps, then re-scans to verify the game really
# landed on D. Google Play Games data is never moved by hand either (its
# userdata image is not supported on another drive); the safe alternatives are
# explained in Arabic inside the dialog.
function Get-RealFileSize([string]$Path, [long]$Length) {
    # Sparse files (Google Play Games userdata image) report a huge logical
    # size; the allocated size is what really occupies the disk.
    if ($Length -lt 100MB) { return $Length }
    try {
        if (-not ('MizoFileSize.Native' -as [type])) {
            Add-Type -Name Native -Namespace MizoFileSize -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern uint GetCompressedFileSizeW(string lpFileName, out uint lpFileSizeHigh);'
        }
        $high = [uint32]0
        $low = [MizoFileSize.Native]::GetCompressedFileSizeW($Path, [ref]$high)
        if ($low -eq [uint32]::MaxValue -and [Runtime.InteropServices.Marshal]::GetLastWin32Error() -ne 0) { return $Length }
        return (([long]$high -shl 32) -bor [long]$low)
    } catch { return $Length }
}
function Get-FolderRealSize([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return [long]0 }
    $sum = [long]0
    Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $sum += Get-RealFileSize $_.FullName ([long]$_.Length)
    }
    return $sum
}
function Get-SteamPath {
    try {
        $p = (Get-ItemProperty 'HKCU:\Software\Valve\Steam' -Name SteamPath -ErrorAction Stop).SteamPath
        if ($p -and (Test-Path -LiteralPath (Join-Path $p 'steam.exe'))) { return $p }
    } catch { }
    try {
        $p = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam' -Name InstallPath -ErrorAction Stop).InstallPath
        if ($p -and (Test-Path -LiteralPath (Join-Path $p 'steam.exe'))) { return $p }
    } catch { }
    foreach ($p in @('C:\Program Files (x86)\Steam', 'C:\Program Files\Steam')) {
        if (Test-Path -LiteralPath (Join-Path $p 'steam.exe')) { return $p }
    }
    return $null
}
function Get-SteamLibraries([string]$SteamPath) {
    # Read-only: libraryfolders.vdf is only parsed for "path" entries, never written.
    $libs = New-Object System.Collections.ArrayList
    if ($SteamPath) { [void]$libs.Add($SteamPath) }
    $vdf = $null
    if ($SteamPath) { $vdf = Join-Path $SteamPath 'steamapps\libraryfolders.vdf' }
    if ($vdf -and (Test-Path -LiteralPath $vdf)) {
        try {
            $text = Get-Content -LiteralPath $vdf -Raw -Encoding UTF8
            foreach ($m in [regex]::Matches($text, '"path"\s*"([^"]+)"')) {
                $libPath = $m.Groups[1].Value.Replace('\\', '\')
                if ($libPath -and -not $libs.Contains($libPath)) { [void]$libs.Add($libPath) }
            }
        } catch { }
    }
    return @($libs | Where-Object { Test-Path -LiteralPath (Join-Path $_ 'steamapps') })
}
function Get-AcfValue([string]$Text, [string]$Key) {
    $m = [regex]::Match($Text, '"' + $Key + '"\s*"([^"]*)"')
    if ($m.Success) { return $m.Groups[1].Value }
    return ''
}
function Get-SteamGames {
    $games = New-Object System.Collections.ArrayList
    $steamPath = Get-SteamPath
    if (-not $steamPath) { return @() }
    foreach ($lib in (Get-SteamLibraries $steamPath)) {
        $steamapps = Join-Path $lib 'steamapps'
        Get-ChildItem -LiteralPath $steamapps -Filter 'appmanifest_*.acf' -File -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                $text = Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8
                $appId = Get-AcfValue $text 'appid'
                $name = Get-AcfValue $text 'name'
                $installDir = Get-AcfValue $text 'installdir'
                $sizeText = Get-AcfValue $text 'SizeOnDisk'
                $flagsText = Get-AcfValue $text 'StateFlags'
                if (-not $name -or -not $installDir) { return }
                if ($appId -eq '228980' -or $name -like 'Steamworks*Redistributables*') { return }
                $flags = 0
                [void][int]::TryParse($flagsText, [ref]$flags)
                if ($flags -ne 0 -and ($flags -band 4) -eq 0) { return }
                $gamePath = Join-Path (Join-Path $steamapps 'common') $installDir
                if (-not (Test-Path -LiteralPath $gamePath)) { return }
                $size = [long]0
                [void][long]::TryParse($sizeText, [ref]$size)
                if ($size -le 0) { $size = Get-FolderRealSize $gamePath }
                $drive = ''
                if ($lib.Length -ge 2) { $drive = $lib.Substring(0, 1).ToUpperInvariant() }
                [void]$games.Add([PSCustomObject]@{
                    Name = $name; AppId = $appId; Size = [long]$size
                    Library = $lib; GamePath = $gamePath; Drive = $drive
                })
            } catch { }
        }
    }
    return @($games | Sort-Object Size -Descending)
}
function Get-PlayGamesInfo {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'Google\Play Games'),
        (Join-Path $env:USERPROFILE 'AppData\LocalLow\Google\Google Play Games'),
        (Join-Path $env:ProgramFiles 'Google\Play Games')
    )
    $found = @()
    $total = [long]0
    foreach ($c in ($candidates | Select-Object -Unique)) {
        if ($c -and (Test-Path -LiteralPath $c)) {
            $sz = Get-FolderRealSize $c
            if ($sz -gt 0) { $found += $c; $total += $sz }
        }
    }
    if ($found.Count -eq 0) { return $null }
    return [PSCustomObject]@{ Size = [long]$total; Paths = $found }
}
function Get-DriveFree([string]$Letter) {
    $d = Get-PSDrive -Name $Letter -ErrorAction SilentlyContinue
    if ($null -eq $d -or $null -eq $d.Free) { return [long]-1 }
    return [long]$d.Free
}
$script:GamesUi = $null
$script:GamesOnC = @()
function Update-GamesDialog {
    $ui = $script:GamesUi
    if ($null -eq $ui) { return }
    $allGames = @(Get-SteamGames)
    $script:GamesOnC = @($allGames | Where-Object { $_.Drive -eq 'C' })
    $onD = @($allGames | Where-Object { $_.Drive -eq 'D' })
    $ui.List.Items.Clear()
    foreach ($g in $script:GamesOnC) {
        [void]$ui.List.Items.Add($g.Name + '  -  ' + (Format-Size ([long]$g.Size)) + '  -  على قرص C')
    }
    if ($ui.List.Items.Count -gt 0) { $ui.List.SelectedIndex = 0 }
    $freeD = Get-DriveFree 'D'
    $lines = New-Object System.Collections.ArrayList
    if ($freeD -lt 0) {
        [void]$lines.Add('مفيش قرص D على الجهاز، فمش هينفع ننقل ألعاب له.')
    } else {
        [void]$lines.Add('الفاضي على قرص D دلوقتي: ' + (Format-Size $freeD) + '.')
    }
    if ($allGames.Count -eq 0) {
        [void]$lines.Add('مش لاقي ألعاب Steam مثبتة على الجهاز. لو Steam مثبت في مكان غير معتاد، افتحه وروح Settings > Storage وهتلاقي ألعابك وأحجامها هناك.')
        [void]$lines.Add('')
    }
    if ($onD.Count -gt 0) {
        [void]$lines.Add('ألعاب Steam اللي على D أصلاً: ' + (($onD | ForEach-Object { $_.Name }) -join '، ') + '.')
    }
    [void]$lines.Add('')
    [void]$lines.Add('نقل لعبة Steam بالطريقة الرسمية الآمنة (Steam نفسه هو اللي بينقل، البرنامج مش بيحرّك مجلدات Steam ولا بيعدّل ملفاته عشان اللعبة ما تبوظش):')
    [void]$lines.Add('1. اقفل اللعبة خالص، واستنى أي تنزيل أو تحديث شغال في Steam يخلص.')
    [void]$lines.Add('2. دوس زرار «أكّد وافتح Steam للنقل» تحت، هيفتح لك Steam على الإعدادات.')
    [void]$lines.Add('3. في Steam اختار Storage، وبعدين دوس + Add Drive واختار قرص D عشان يعمل مكتبة ألعاب عليه (لو مكتبة D موجودة أصلاً تخطى الخطوة دي).')
    [void]$lines.Add('4. في نفس صفحة Storage اختار قرص C، وعلّم على اللعبة، ودوس Move، واختار مكتبة قرص D.')
    [void]$lines.Add('5. استنى النقل يخلص خالص، وما تقفلش Steam ولا الجهاز أثناء النقل.')
    [void]$lines.Add('6. شغّل اللعبة مرة للتأكد إنها شغالة، وبعدين ارجع هنا ودوس «خلصت النقل، اتأكد».')
    [void]$lines.Add('تقدمك وحفظك في اللعبة مش بيتنقلوا مع مجلد اللعبة، هما في مكانهم وSteam Cloud زي ما هما.')
    $gpg = Get-PlayGamesInfo
    if ($null -ne $gpg) {
        [void]$lines.Add('')
        [void]$lines.Add('Google Play Games واخد حوالي ' + (Format-Size ([long]$gpg.Size)) + ' على قرص C.')
        [void]$lines.Add('نقل مجلداته يدوياً غير آمن وغير مدعوم من جوجل، فالبرنامج مش هينقلها ولا هيعمل اختصارات وهمية ممكن تبوّظها. البديل الآمن:')
        [void]$lines.Add('1. افتح Google Play Games، ودوس صورة حسابك، وبعدين الإعدادات، ودور على «مكان تثبيت الألعاب» (Game installation location). لو الخيار موجود اختار قرص D، وبعدها الألعاب الجديدة هتتثبت على D.')
        [void]$lines.Add('2. لو الخيار مش موجود (نسخ كتير بتثبت على C بس): إلغاء تثبيت اللعبة من جوه التطبيق وإعادة تثبيتها، واختيار D لو ظهر اختيار مكان أثناء التثبيت. ولو التطبيق نفسه بيتثبت من جديد، اختار D في المثبّت لو متاح.')
        [void]$lines.Add('3. قبل إلغاء تثبيت أي لعبة اتأكد إن تقدمك محفوظ على حسابك، عشان ما يضيعش.')
    }
    $ui.Info.Text = ($lines -join "`r`n")
    $ui.MoveBtn.Enabled = ($script:GamesOnC.Count -gt 0 -and $freeD -ge 0)
}
function Invoke-GamesSteamMove {
    $ui = $script:GamesUi
    if ($null -eq $ui -or $ui.List.SelectedIndex -lt 0) {
        [System.Windows.Forms.MessageBox]::Show('اختار لعبة من القائمة الأول.', 'ميزو - نقل الألعاب') | Out-Null
        return
    }
    $game = $script:GamesOnC[$ui.List.SelectedIndex]
    $freeD = Get-DriveFree 'D'
    if ($freeD -lt 0) {
        [System.Windows.Forms.MessageBox]::Show('مفيش قرص D على الجهاز، فمش هينفع النقل.', 'ميزو - نقل الألعاب') | Out-Null
        return
    }
    if ($freeD -lt ([long]$game.Size + 1GB)) {
        [System.Windows.Forms.MessageBox]::Show('الفاضي على قرص D (' + (Format-Size $freeD) + ') مش كفاية للعبة دي (' + (Format-Size ([long]$game.Size)) + ') مع مساحة أمان. فضّي مساحة على D الأول وحاول تاني.', 'ميزو - نقل الألعاب') | Out-Null
        return
    }
    $running = @()
    try {
        $running = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($game.GamePath, [StringComparison]::OrdinalIgnoreCase) })
    } catch { }
    if ($running.Count -gt 0) {
        [System.Windows.Forms.MessageBox]::Show('اللعبة دي شغالة دلوقتي. اقفلها خالص الأول، وبعدين دوس الزرار تاني. مفيش نقل لأي لعبة وهي شغالة.', 'ميزو - نقل الألعاب') | Out-Null
        return
    }
    $steamPath = Get-SteamPath
    $destLib = $null
    if ($steamPath) {
        foreach ($lib in (Get-SteamLibraries $steamPath)) {
            if ($lib.Length -ge 2 -and $lib.Substring(0, 1).ToUpperInvariant() -eq 'D') { $destLib = $lib; break }
        }
    }
    $destText = 'مكتبة Steam جديدة على قرص D (Steam هيعملها من Storage > + Add Drive)'
    if ($destLib) { $destText = 'مكتبة Steam الموجودة على D: ' + $destLib }
    $confirmText = 'هننقل اللعبة دي بالطريقة الرسمية من جوه Steam نفسه:' + "`r`n`r`n" +
        'اللعبة: ' + $game.Name + "`r`n" +
        'حجمها: ' + (Format-Size ([long]$game.Size)) + "`r`n" +
        'من: ' + $game.Library + ' (قرص C)' + "`r`n" +
        'إلى: ' + $destText + "`r`n" +
        'الفاضي على D: ' + (Format-Size $freeD) + "`r`n`r`n" +
        'البرنامج مش هينقل أي ملف بنفسه، هو هيفتح لك Steam ويمشي معاك بالخطوات المكتوبة، وبعد ما تخلص هيتأكد إن اللعبة بقت على D فعلاً.' + "`r`n" +
        'اتأكد إن اللعبة مقفولة وإن مفيش تنزيل أو تحديث شغال في Steam. أكمل وأفتح Steam؟'
    $answer = [System.Windows.Forms.MessageBox]::Show($confirmText, 'تأكيد نقل لعبة لـ D', 'YesNo', 'Question')
    if ($answer -ne 'Yes') { return }
    Write-Log ('GAMES steam move guidance started: ' + $game.Name + ' appid=' + $game.AppId + ' size=' + $game.Size)
    $opened = $false
    try { Start-Process 'steam://open/settings' -ErrorAction Stop; $opened = $true } catch { }
    if (-not $opened -and $steamPath) {
        try { Start-Process (Join-Path $steamPath 'steam.exe') -ErrorAction Stop; $opened = $true } catch { }
    }
    if ($opened) {
        $status.Text = 'فتحت Steam. امشِ على الخطوات في نافذة نقل الألعاب، وبعد ما يخلص دوس «خلصت النقل، اتأكد».'
    } else {
        [System.Windows.Forms.MessageBox]::Show('معرفتش أفتح Steam لوحده. افتحه بنفسك وروح Steam > Settings > Storage وكمل الخطوات المكتوبة في النافذة.', 'ميزو - نقل الألعاب') | Out-Null
    }
}
function Invoke-GamesVerify {
    $ui = $script:GamesUi
    if ($null -eq $ui) { return }
    $before = @($script:GamesOnC | ForEach-Object { $_.AppId })
    Update-GamesDialog
    Update-DriveCards
    $stillOnC = @($script:GamesOnC | ForEach-Object { $_.AppId })
    $moved = @($before | Where-Object { $stillOnC -notcontains $_ })
    if ($moved.Count -gt 0) {
        $allGames = @(Get-SteamGames)
        $names = @($allGames | Where-Object { $moved -contains $_.AppId -and $_.Drive -eq 'D' } | ForEach-Object { $_.Name })
        if ($names.Count -gt 0) {
            Write-Log ('GAMES verified on D: ' + ($names -join ', '))
            [System.Windows.Forms.MessageBox]::Show('تمام، اتأكدت: ' + ($names -join '، ') + ' بقت على قرص D، ومساحتها اتفضت من C. شغّل اللعبة مرة للتأكد إنها شغالة زي ما هي.', 'ميزو - نقل الألعاب') | Out-Null
            $status.Text = 'اتأكدت إن اللعبة بقت على D ومساحتها اتفضت من C.'
            return
        }
        [System.Windows.Forms.MessageBox]::Show('اللعبة مش ظاهرة على C ولا على D في مكتبات Steam. افتح Steam واتأكد إنها موجودة وشغالة، ولو طلب إصلاح ملفات دوس Verify integrity من خصائص اللعبة. كلم ميزو لو وقفت.', 'ميزو - نقل الألعاب', 'OK', 'Warning') | Out-Null
        return
    }
    [System.Windows.Forms.MessageBox]::Show('لسه اللعبة على قرص C زي ما هي، يعني النقل لسه ما خلصش أو ما بدأش. لو Steam لسه بينقل استنى يخلص خالص وبعدين دوس «خلصت النقل، اتأكد» تاني.', 'ميزو - نقل الألعاب') | Out-Null
}
function Invoke-GamesMove {
    $status.Text = 'بدور على الألعاب الكبيرة على C...'
    $form.Refresh()
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = 'ميزو - انقل الألعاب لـ D'
    $dlg.ClientSize = New-Object System.Drawing.Size(780, 600)
    $dlg.StartPosition = 'CenterParent'
    $dlg.FormBorderStyle = 'FixedDialog'
    $dlg.MaximizeBox = $false
    $dlg.MinimizeBox = $false
    $dlg.RightToLeft = 'Yes'
    $dlg.RightToLeftLayout = $false
    $dlg.BackColor = Get-Color '#121417'
    $dlg.Font = New-Object System.Drawing.Font($script:UiFont, 11)
    $head = New-Object System.Windows.Forms.Label
    $head.Text = 'ألعاب Steam اللي على قرص C (اختار لعبة):'
    $head.Location = New-Object System.Drawing.Point(20, 14)
    $head.Size = New-Object System.Drawing.Size(740, 24)
    $head.TextAlign = 'MiddleRight'
    $head.ForeColor = Get-Color '#F9FAFB'
    $head.Font = New-Object System.Drawing.Font($script:UiFont, 12, [System.Drawing.FontStyle]::Bold)
    $dlg.Controls.Add($head)
    $listBox = New-Object System.Windows.Forms.ListBox
    $listBox.Location = New-Object System.Drawing.Point(20, 42)
    $listBox.Size = New-Object System.Drawing.Size(740, 110)
    $listBox.BackColor = Get-Color '#1C1F24'
    $listBox.ForeColor = Get-Color '#E5E7EB'
    $listBox.BorderStyle = 'FixedSingle'
    $listBox.Font = New-Object System.Drawing.Font($script:UiFont, 11.5)
    $dlg.Controls.Add($listBox)
    $info = New-Object System.Windows.Forms.TextBox
    $info.Multiline = $true
    $info.ReadOnly = $true
    $info.ScrollBars = 'Vertical'
    $info.Location = New-Object System.Drawing.Point(20, 162)
    $info.Size = New-Object System.Drawing.Size(740, 340)
    $info.Font = New-Object System.Drawing.Font($script:UiFont, 11)
    $info.TextAlign = 'Right'
    $info.BackColor = Get-Color '#1C1F24'
    $info.ForeColor = Get-Color '#E5E7EB'
    $info.BorderStyle = 'FixedSingle'
    $dlg.Controls.Add($info)
    $moveBtn = New-Object System.Windows.Forms.Button
    $moveBtn.Text = 'أكّد وافتح Steam للنقل'
    $moveBtn.Location = New-Object System.Drawing.Point(520, 516)
    $moveBtn.Size = New-Object System.Drawing.Size(240, 44)
    $moveBtn.FlatStyle = 'Flat'
    $moveBtn.FlatAppearance.BorderSize = 0
    $moveBtn.BackColor = Get-Color '#2563EB'
    $moveBtn.ForeColor = Get-Color '#FFFFFF'
    $moveBtn.Font = New-Object System.Drawing.Font($script:UiFont, 12, [System.Drawing.FontStyle]::Bold)
    $moveBtn.Cursor = 'Hand'
    $dlg.Controls.Add($moveBtn)
    $verifyBtn = New-Object System.Windows.Forms.Button
    $verifyBtn.Text = 'خلصت النقل، اتأكد'
    $verifyBtn.Location = New-Object System.Drawing.Point(300, 516)
    $verifyBtn.Size = New-Object System.Drawing.Size(200, 44)
    $verifyBtn.FlatStyle = 'Flat'
    $verifyBtn.FlatAppearance.BorderSize = 0
    $verifyBtn.BackColor = Get-Color '#047857'
    $verifyBtn.ForeColor = Get-Color '#FFFFFF'
    $verifyBtn.Font = New-Object System.Drawing.Font($script:UiFont, 12, [System.Drawing.FontStyle]::Bold)
    $verifyBtn.Cursor = 'Hand'
    $dlg.Controls.Add($verifyBtn)
    $appsBtn = New-Object System.Windows.Forms.Button
    $appsBtn.Text = 'إعدادات تطبيقات ويندوز'
    $appsBtn.Location = New-Object System.Drawing.Point(120, 516)
    $appsBtn.Size = New-Object System.Drawing.Size(160, 44)
    $appsBtn.FlatStyle = 'Flat'
    $appsBtn.BackColor = Get-Color '#1C1F24'
    $appsBtn.ForeColor = Get-Color '#F9FAFB'
    $appsBtn.Font = New-Object System.Drawing.Font($script:UiFont, 11, [System.Drawing.FontStyle]::Bold)
    $appsBtn.Cursor = 'Hand'
    $dlg.Controls.Add($appsBtn)
    $closeBtn = New-Object System.Windows.Forms.Button
    $closeBtn.Text = 'إغلاق'
    $closeBtn.Location = New-Object System.Drawing.Point(20, 516)
    $closeBtn.Size = New-Object System.Drawing.Size(80, 44)
    $closeBtn.FlatStyle = 'Flat'
    $closeBtn.BackColor = Get-Color '#64748B'
    $closeBtn.ForeColor = Get-Color '#FFFFFF'
    $closeBtn.Font = New-Object System.Drawing.Font($script:UiFont, 12, [System.Drawing.FontStyle]::Bold)
    $closeBtn.Cursor = 'Hand'
    $dlg.Controls.Add($closeBtn)
    $script:GamesUi = @{ List = $listBox; Info = $info; MoveBtn = $moveBtn }
    $moveBtn.Add_Click({ Invoke-GamesSteamMove })
    $verifyBtn.Add_Click({ Invoke-GamesVerify })
    $appsBtn.Add_Click({
        try { Start-Process 'ms-settings:appsfeatures' } catch {
            [System.Windows.Forms.MessageBox]::Show('معرفتش أفتح إعدادات ويندوز. افتحها بنفسك: الإعدادات > التطبيقات > التطبيقات المثبتة.', 'ميزو') | Out-Null
        }
    })
    $closeBtn.Add_Click({ $dlg.Close() })
    try {
        Update-GamesDialog
    } catch {
        $info.Text = 'حصلت مشكلة وأنا بدور على الألعاب: ' + $_.Exception.Message + "`r`n" + 'كلم ميزو، ومفيش حاجة اتغيرت على جهازك.'
        Write-Log ('GAMES dialog scan failed: ' + $_.Exception.Message)
    }
    $status.Text = 'نافذة نقل الألعاب مفتوحة، اختار لعبة وامشِ على الخطوات.'
    [void]$dlg.ShowDialog($form)
    $script:GamesUi = $null
    $dlg.Dispose()
}

# --- Updates: check manifest online, ask the user, verify SHA256, backup, swap, rollback on failure ---
function Invoke-UpdateInstall($Manifest) {
    $newVersion = [string]$Manifest.version
    $zipUrl = [string]$Manifest.zipUrl
    $expectedHash = ([string]$Manifest.sha256).Trim().ToLowerInvariant()
    if ($zipUrl -notlike 'https://*') {
        [System.Windows.Forms.MessageBox]::Show('رابط التحديث مش آمن (لازم يبدأ بـ https). وقفت التحديث، كلم ميزو.', 'ميزو') | Out-Null
        Write-Log 'UPDATE refused: zipUrl is not https'
        return
    }
    if ($expectedHash -notmatch '^[0-9a-f]{64}$') {
        [System.Windows.Forms.MessageBox]::Show('بصمة التحديث ناقصة أو غلط. وقفت التحديث، كلم ميزو.', 'ميزو') | Out-Null
        Write-Log 'UPDATE refused: bad sha256 in manifest'
        return
    }
    $status.Text = 'بنزّل التحديث ' + $newVersion + '...'
    $form.Refresh()
    $zipPath = Join-Path $script:UpdatesDir ('mizo-organizer-' + $newVersion + '.zip')
    try {
        Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
    } catch {
        [System.Windows.Forms.MessageBox]::Show('التنزيل فشل. اتأكد من النت وحاول تاني، والبرنامج زي ما هو متغيرش.', 'ميزو') | Out-Null
        Write-Log ('UPDATE download failed: ' + $_.Exception.Message)
        $status.Text = 'فشل تنزيل التحديث، البرنامج زي ما هو.'
        return
    }
    $actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        [void](Send-ToRecycleBin $zipPath)
        [System.Windows.Forms.MessageBox]::Show('بصمة الملف المنزّل مش مطابقة، يعني الملف مش سليم أو اتلعب فيه. رميته في سلة المحذوفات ووقفت التحديث. كلم ميزو.', 'ميزو') | Out-Null
        Write-Log 'UPDATE refused: sha256 mismatch, downloaded file sent to recycle bin'
        $status.Text = 'التحديث اترفض عشان البصمة مش مطابقة.'
        return
    }
    $stagingDir = Join-Path $script:UpdatesDir ('staging-' + $newVersion)
    if (Test-Path -LiteralPath $stagingDir) { [void](Send-ToRecycleBin $stagingDir) }
    try {
        Expand-Archive -LiteralPath $zipPath -DestinationPath $stagingDir -Force -ErrorAction Stop
    } catch {
        [System.Windows.Forms.MessageBox]::Show('فك ضغط التحديث فشل. البرنامج زي ما هو متغيرش، كلم ميزو.', 'ميزو') | Out-Null
        Write-Log ('UPDATE extract failed: ' + $_.Exception.Message)
        return
    }
    $stagedVersionFile = Join-Path $stagingDir 'version.txt'
    $stagedScript = Join-Path $stagingDir 'mizo-organizer.ps1'
    $stagedLauncher = Join-Path $stagingDir 'launcher.ps1'
    $stagedVbs = Join-Path $stagingDir 'open-organizer.vbs'
    $stagedVersion = ''
    if (Test-Path -LiteralPath $stagedVersionFile) {
        $stagedVersion = (Get-Content -LiteralPath $stagedVersionFile -Raw -Encoding UTF8).Trim()
    }
    $stagedCore = Join-Path $stagingDir 'core\MizoOrganizer.Core.psm1'
    $stagedHost = Join-Path $stagingDir 'plugins\PluginHost.psm1'
    $stagedDevice = Join-Path $stagingDir 'plugins\device-info\plugin.json'
    if (-not (Test-Path -LiteralPath $stagedScript) -or -not (Test-Path -LiteralPath $stagedLauncher) -or -not (Test-Path -LiteralPath $stagedVbs) -or -not (Test-Path -LiteralPath $stagedCore) -or -not (Test-Path -LiteralPath $stagedHost) -or -not (Test-Path -LiteralPath $stagedDevice) -or $stagedVersion -ne $newVersion) {
        [System.Windows.Forms.MessageBox]::Show('حزمة التحديث ناقصة أو إصدارها مش مطابق. وقفت التحديث والبرنامج زي ما هو، كلم ميزو.', 'ميزو') | Out-Null
        Write-Log 'UPDATE refused: staging validation failed'
        return
    }
    # Backup the current program before any swap; data\ is never touched.
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backupDir = Join-Path $script:AppBackupDir ('app-' + $script:Version + '-' + $stamp)
    try {
        Copy-Item -LiteralPath $script:AppDir -Destination $backupDir -Recurse -Force -ErrorAction Stop
    } catch {
        [System.Windows.Forms.MessageBox]::Show('معرفتش أعمل نسخة احتياطية من البرنامج الحالي، فوقف التحديث عشان سلامتك. كلم ميزو.', 'ميزو') | Out-Null
        Write-Log ('UPDATE refused: backup failed: ' + $_.Exception.Message)
        return
    }
    Write-Log ('UPDATE approved by user: ' + $script:Version + ' -> ' + $newVersion + ', backup at ' + $backupDir)
    # A separate updater waits for this window to close, swaps app\ only, verifies, rolls back on failure, relaunches.
    $updaterPath = Join-Path $script:UpdatesDir 'apply-update.ps1'
    $updaterCode = @'
param(
    [string]$AppDir,
    [string]$StagingDir,
    [string]$BackupDir,
    [string]$ExpectedVersion,
    [string]$LogFile,
    [int]$MainPid
)
$ErrorActionPreference = 'Continue'
# v3.1.2: this updater is launched hidden through wscript (open-organizer.vbs
# -RunScript). Hide the console anyway in case it was started the old way, and
# report failure with a message box instead of a black window. Success is
# visible because the program itself reopens.
try {
    Add-Type -Name ConsoleWin -Namespace MizoUpdater -MemberDefinition '[DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow(); [DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr hWnd, int nCmdShow);'
    [void][MizoUpdater.ConsoleWin]::ShowWindow([MizoUpdater.ConsoleWin]::GetConsoleWindow(), 0)
} catch { }
try { Add-Type -AssemblyName System.Windows.Forms } catch { }
function Show-UpdateBox([string]$Text) {
    try { [System.Windows.Forms.MessageBox]::Show($Text, 'ميزو - منظم اللاب', 'OK', 'Warning') | Out-Null } catch { }
}
function Write-UpdateLog([string]$Text) {
    $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $Text
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    Write-Host $Text
}
Write-Host 'ميزو بيحدّث منظم اللاب، استنى ثواني...'
try { Wait-Process -Id $MainPid -Timeout 30 -ErrorAction SilentlyContinue } catch { }
Start-Sleep -Seconds 1
$ok = $false
try {
    foreach ($sub in @('core', 'plugins')) {
        $stagedSub = Join-Path $StagingDir $sub
        $appSub = Join-Path $AppDir $sub
        if ((Test-Path -LiteralPath $stagedSub) -and (Test-Path -LiteralPath $appSub)) {
            Remove-Item -LiteralPath $appSub -Recurse -Force -ErrorAction Stop
        }
    }
    Copy-Item -Path (Join-Path $StagingDir '*') -Destination $AppDir -Recurse -Force -ErrorAction Stop
    $installedVersion = (Get-Content -LiteralPath (Join-Path $AppDir 'version.txt') -Raw -Encoding UTF8).Trim()
    if ($installedVersion -eq $ExpectedVersion -and (Test-Path -LiteralPath (Join-Path $AppDir 'mizo-organizer.ps1'))) {
        $ok = $true
    }
} catch {
    Write-UpdateLog ('UPDATE swap failed: ' + $_.Exception.Message)
}
if ($ok) {
    Write-UpdateLog ('UPDATE installed version ' + $ExpectedVersion)
    Write-Host 'خلص التحديث، بفتح البرنامج من جديد.'
} else {
    Write-Host 'التحديث فشل، برجع للنسخة القديمة...'
    try {
        foreach ($sub in @('core', 'plugins')) {
            $appSub = Join-Path $AppDir $sub
            if ((Test-Path -LiteralPath $appSub) -and -not (Test-Path -LiteralPath (Join-Path $BackupDir $sub))) {
                Remove-Item -LiteralPath $appSub -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        Copy-Item -Path (Join-Path $BackupDir '*') -Destination $AppDir -Recurse -Force -ErrorAction Stop
        Write-UpdateLog 'UPDATE rolled back to previous version'
        Write-Host 'رجعت للنسخة القديمة، البرنامج شغال زي ما كان.'
        Show-UpdateBox 'التحديث ما كملش، فرجعت للنسخة القديمة والبرنامج هيفتح زي ما كان. كلم ميزو لو اتكررت.'
    } catch {
        Write-UpdateLog ('UPDATE rollback failed: ' + $_.Exception.Message)
        Write-Host 'التراجع كمان فشل. كلم ميزو، والنسخة الاحتياطية موجودة في مجلد backup.'
        Show-UpdateBox 'التحديث والتراجع فشلوا. كلم ميزو، والنسخة الاحتياطية موجودة في مجلد backup جوه مجلد البرنامج.'
    }
}
Start-Sleep -Seconds 1
try {
    $vbsFile = Join-Path $AppDir 'open-organizer.vbs'
    $wscriptExe = Join-Path $env:SystemRoot 'System32\wscript.exe'
    if ((Test-Path -LiteralPath $vbsFile) -and (Test-Path -LiteralPath $wscriptExe)) {
        Start-Process $wscriptExe -ArgumentList @(('"' + $vbsFile + '"')) -ErrorAction Stop
    } else {
        $relaunchFile = Join-Path $AppDir 'launcher.ps1'
        if (-not (Test-Path -LiteralPath $relaunchFile)) { $relaunchFile = Join-Path $AppDir 'mizo-organizer.ps1' }
        Start-Process powershell -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', ('"' + $relaunchFile + '"'), '-HiddenLaunch') -ErrorAction Stop
    }
} catch {
    Write-UpdateLog ('UPDATE relaunch failed: ' + $_.Exception.Message)
    Show-UpdateBox 'التحديث خلص بس البرنامج ما فتحش لوحده. دوس على أيقونة «منظم اللاب» على سطح المكتب، ولو ما فتحش كلم ميزو.'
}
Start-Sleep -Seconds 3
'@
    Set-Content -LiteralPath $updaterPath -Value $updaterCode -Encoding UTF8
    $vbsFile = Join-Path $script:AppDir 'open-organizer.vbs'
    $wscriptExe = Join-Path $env:SystemRoot 'System32\wscript.exe'
    if ((Test-Path -LiteralPath $vbsFile) -and (Test-Path -LiteralPath $wscriptExe)) {
        # Hidden through wscript: no black console window during the update.
        $args = @(('"' + $vbsFile + '"'), '-RunScript', ('"' + $updaterPath + '"'),
            '-AppDir', ('"' + $script:AppDir + '"'),
            '-StagingDir', ('"' + $stagingDir + '"'),
            '-BackupDir', ('"' + $backupDir + '"'),
            '-ExpectedVersion', $newVersion,
            '-LogFile', ('"' + $script:LogFile + '"'),
            '-MainPid', $PID)
        Start-Process $wscriptExe -ArgumentList $args
    } else {
        $args = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', ('"' + $updaterPath + '"'),
            '-AppDir', ('"' + $script:AppDir + '"'),
            '-StagingDir', ('"' + $stagingDir + '"'),
            '-BackupDir', ('"' + $backupDir + '"'),
            '-ExpectedVersion', $newVersion,
            '-LogFile', ('"' + $script:LogFile + '"'),
            '-MainPid', $PID)
        Start-Process powershell -ArgumentList $args
    }
    [System.Windows.Forms.MessageBox]::Show('تمام، التحديث هيتثبت دلوقتي والبرنامج هيقفل ويفتح لوحده بالنسخة الجديدة. إعداداتك وسجلك مش هيتلمسوا.', 'ميزو') | Out-Null
    $form.Close()
}

function Check-Update([bool]$Manual) {
    $url = Get-ManifestUrl
    if ([string]::IsNullOrWhiteSpace($url)) {
        if ($Manual) {
            [System.Windows.Forms.MessageBox]::Show('رابط التحديثات لسه مش مضبوط في البرنامج. أول ما ميزو يجهز مكان النشر، التحديثات هتشتغل من هنا.', 'ميزو') | Out-Null
        }
        $status.Text = 'رابط التحديثات لسه مش مضبوط.'
        return
    }
    if ($url -notlike 'https://*') {
        if ($Manual) {
            [System.Windows.Forms.MessageBox]::Show('رابط التحديثات المضبوط مش آمن (لازم https). كلم ميزو.', 'ميزو') | Out-Null
        }
        Write-Log 'UPDATE check refused: manifest url is not https'
        return
    }
    if ($Manual) { $status.Text = 'بدور على تحديث...'; $form.Refresh() }
    $manifest = $null
    try {
        $manifest = Invoke-RestMethod -Uri $url -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
    } catch {
        if ($Manual) {
            [System.Windows.Forms.MessageBox]::Show('معرفتش أوصل لملف التحديثات. اتأكد من النت وحاول تاني.', 'ميزو') | Out-Null
        }
        $status.Text = 'فحص التحديث فشل، يمكن النت مقطوع.'
        Write-Log ('UPDATE check failed: ' + $_.Exception.Message)
        return
    }
    $script:Settings.lastUpdateCheck = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    Save-Settings $script:Settings
    $remoteVersionText = [string]$manifest.version
    $remoteVersion = $null
    $currentVersion = $null
    try {
        $remoteVersion = [version]$remoteVersionText
        $currentVersion = [version]$script:Version
    } catch {
        if ($Manual) {
            [System.Windows.Forms.MessageBox]::Show('ملف التحديثات شكله غلط. كلم ميزو.', 'ميزو') | Out-Null
        }
        Write-Log 'UPDATE check refused: unparsable version in manifest'
        return
    }
    if ($remoteVersion -le $currentVersion) {
        if ($Manual) {
            [System.Windows.Forms.MessageBox]::Show('انت على أحدث نسخة، إصدار ' + $script:Version + '.', 'ميزو') | Out-Null
        }
        $status.Text = 'انت على أحدث نسخة (' + $script:Version + ').'
        return
    }
    if (-not $Manual -and $script:Settings.declinedVersion -eq $remoteVersionText) {
        $status.Text = 'في تحديث ' + $remoteVersionText + ' وانت أجلته قبل كده. دوس «في تحديث؟» لو غيرت رأيك.'
        return
    }
    if (-not $Manual -and $script:Settings.quietMode) {
        $status.Text = 'في تحديث ' + $remoteVersionText + ' متاح. الوضع الصامت شغال فمش هزعجك بيه دلوقتي، دوس «في تحديث؟» وقت ما تحب.'
        Write-Log ('UPDATE available but quiet mode muted the startup prompt: ' + $remoteVersionText)
        return
    }
    $notes = [string]$manifest.notes
    $message = 'في تحديث جديد لمنظم اللاب.' + "`r`n" +
        'نسختك الحالية: ' + $script:Version + "`r`n" +
        'النسخة الجديدة: ' + $remoteVersionText + "`r`n`r`n" +
        'إيه الجديد:' + "`r`n" + $notes + "`r`n`r`n" +
        'أنزّل التحديث وأثبته؟ إعداداتك وسجلك مش هيتلمسوا، ولو حصلت مشكلة هرجع للنسخة القديمة لوحدي.'
    $answer = [System.Windows.Forms.MessageBox]::Show($message, 'في تحديث جديد', 'YesNo', 'Question')
    if ($answer -ne 'Yes') {
        $script:Settings.declinedVersion = $remoteVersionText
        Save-Settings $script:Settings
        $status.Text = 'أجلت التحديث ' + $remoteVersionText + '. تقدر تثبته أي وقت من زرار «في تحديث؟».'
        Write-Log ('UPDATE declined by user: ' + $remoteVersionText)
        return
    }
    $script:Settings.declinedVersion = ''
    Save-Settings $script:Settings
    Invoke-UpdateInstall $manifest
}

$btnRefs['scan'].Add_Click({ Invoke-Scan })
$btnRefs['clean'].Add_Click({
    if ($script:Proposals.Count -eq 0) { Invoke-Scan }
    Select-ByAction @('temp', 'cache', 'recycle')
})
$btnRefs['move'].Add_Click({
    if ($script:Proposals.Count -eq 0) { Invoke-Scan }
    Select-ByAction @('moveD')
})
$btnRefs['organize'].Add_Click({
    if ($script:Proposals.Count -eq 0) { Invoke-Scan }
    for ($i = 0; $i -lt $list.Items.Count; $i++) {
        $p = $script:Proposals[$i]
        $list.SetItemChecked($i, ($p.Action -eq 'backup' -and $p.Path -like '*\Downloads\*'))
    }
    $status.Text = 'علّمت على التنزيلات القديمة والمكررة. راجع وبعدين دوس تنفيذ، وهيتنقلوا لمجلد احتياطي مش هيتمسحوا.'
})
$btnRefs['games'].Add_Click({ Invoke-GamesMove })
$btnRefs['undo'].Add_Click({ Invoke-Undo })
$btnRefs['update'].Add_Click({ Check-Update $true })
$execBtn.Add_Click({ Invoke-Execute })

Apply-UiMode $false
Write-Log ('START version ' + $script:Version)
$alertTimer = New-Object System.Windows.Forms.Timer
$alertTimer.Interval = 900
$alertTimer.Add_Tick({ $alertTimer.Stop(); Show-DriveAlertIfNeeded })
$form.Add_Shown({ $alertTimer.Start() })

# Quiet update check shortly after opening; it only ever asks, never installs by itself.
if ($script:Settings.checkOnStartup) {
    $updateTimer = New-Object System.Windows.Forms.Timer
    $updateTimer.Interval = 1500
    $updateTimer.Add_Tick({
        $updateTimer.Stop()
        Check-Update $false
    })
    $form.Add_Shown({ $updateTimer.Start() })
}

if ($AutoScan) { $form.Add_Shown({ Invoke-Scan }) }
[void]$form.ShowDialog()
