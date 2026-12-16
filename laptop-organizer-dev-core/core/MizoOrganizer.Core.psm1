<#
.SYNOPSIS
    MizoOrganizer.Core - headless core logic for Mizo Laptop Organizer.
.DESCRIPTION
    Extracted from mizo-organizer.ps1 v3.1.2 (1526 lines). This module contains
    ONLY logic: no UI framework, no message boxes, no UI controls, no prompts.
    Every public function returns structured data (PSCustomObject / arrays) so
    any front end (the existing UI, or a future Windows Agent) can
    present it and collect the user's decision itself.

    Behaviour and data formats are preserved from v3.1.2:
      * Install root  : %LOCALAPPDATA%\MizoOrganizer with app\ data\ backup\
      * Settings      : data\settings.json (same fields and defaults)
      * Operation log : data\mizo-organizer-log.txt (same line format/prefixes)
      * Last move     : data\last-move.json (array of {From, To})
      * Backup folder : %USERPROFILE%\Mizo-Organizer-Backup\<yyyyMMdd-HHmm>
      * Move target   : D:\Mizo-Organized\<folder name>
      * Update flow   : check -> user approves -> download -> SHA256 verify ->
                        backup app\ -> swap app\ only -> rollback on failure.
                        data\ is never touched by an update. Never silent.

    Safety rules enforced inside the module (not left to the caller):
      * Protected paths (Windows, Program Files, ProgramData, drive roots...)
        are never deleted or moved.
      * Deletion means Recycle Bin only. There is no permanent-delete path in
        this module except emptying the Recycle Bin, which needs its own
        separate, operation-bound approval.
      * Execution requires an approval object whose SHA256 fingerprint matches
        the exact action list being executed (New-MizoApproval). Any change
        to the list invalidates the approval. There is no generic "confirmed"
        boolean anywhere in this API.
      * Cross-drive moves copy first, verify SHA256 of source and copy, and
        only then send the original to the Recycle Bin. On mismatch the
        original stays exactly where it was.
      * Every executed action is written to the operation log.

    Compatible with Windows PowerShell 5.1 (what v3.1.2 runs on) and
    PowerShell 7. Windows-only facilities (Recycle Bin, registry, COM) are
    guarded: on a non-Windows host they report failure instead of deleting.
.NOTES
    Development branch only. This module is not wired into the stable
    v3.1.2 program and does not change its behaviour.
#>

Set-StrictMode -Version Latest

$script:MizoCoreVersion = '3.1.2-core-dev'

# ---------------------------------------------------------------------------
# Internal helpers (not exported)
# ---------------------------------------------------------------------------

function Test-MizoWindows {
    return ($env:OS -eq 'Windows_NT')
}

function Get-MizoProp {
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $Default
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $Default }
    return $prop.Value
}

function Get-MizoSha256 {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
}

function Get-MizoUniqueDest {
    # Same rule as Get-UniqueDest in v3.1.2: "name (1).ext", "name (2).ext"...
    param([Parameter(Mandatory = $true)][string]$Dest)
    if (-not (Test-Path -LiteralPath $Dest)) { return $Dest }
    $dir = Split-Path $Dest -Parent
    $name = [IO.Path]::GetFileNameWithoutExtension($Dest)
    $ext = [IO.Path]::GetExtension($Dest)
    $i = 1
    do {
        $candidate = Join-Path $dir ($name + ' (' + $i + ')' + $ext)
        $i++
    } while (Test-Path -LiteralPath $candidate)
    return $candidate
}

function Send-MizoToRecycleBin {
    # The ONLY deletion primitive in this module. Returns $true/$false.
    # Never falls back to permanent deletion: if the Recycle Bin is not
    # available (non-Windows host, COM failure) it reports failure and the
    # item stays where it is.
    param([Parameter(Mandatory = $true)][string]$Path)
    if (Test-MizoProtectedPath -Path $Path) { return $false }
    if (-not (Test-MizoWindows)) { return $false }
    try {
        Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction Stop
        if (Test-Path -LiteralPath $Path -PathType Container) {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($Path, 'OnlyErrorDialogs', 'SendToRecycleBin')
        } else {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($Path, 'OnlyErrorDialogs', 'SendToRecycleBin')
        }
        return $true
    } catch { return $false }
}

function Clear-MizoRecycleBinInternal {
    # Permanent deletion. Only called from Invoke-MizoExecute after the
    # separate recycle-bin approval has been verified.
    if (-not (Test-MizoWindows)) { return $false }
    try {
        Clear-RecycleBin -Force -ErrorAction Stop
        return $true
    } catch { return $false }
}

function ConvertTo-MizoCanonicalAction {
    # One canonical line per action: type|source|destination|size
    # Paths are normalised the Windows way (backslashes, case-insensitive,
    # no trailing separator except a drive root) so the same plan always
    # produces the same fingerprint regardless of how the caller typed it.
    param([Parameter(Mandatory = $true)]$Action)
    $type = ([string](Get-MizoProp $Action 'Type' '')).Trim().ToLowerInvariant()
    $source = ([string](Get-MizoProp $Action 'Source' '')).Trim()
    $dest = ([string](Get-MizoProp $Action 'Destination' '')).Trim()
    $size = [long](Get-MizoProp $Action 'Size' 0)
    foreach ($pair in @(@('s', $source), @('d', $dest))) {
        $p = $pair[1].Replace('/', '\')
        while ($p.Length -gt 3 -and $p.EndsWith('\')) { $p = $p.Substring(0, $p.Length - 1) }
        if ($pair[0] -eq 's') { $source = $p.ToLowerInvariant() } else { $dest = $p.ToLowerInvariant() }
    }
    return ($type + '|' + $source + '|' + $dest + '|' + $size.ToString())
}

function Get-MizoActionFingerprint {
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][array]$Actions)
    $lines = @($Actions | ForEach-Object { ConvertTo-MizoCanonicalAction -Action $_ } | Sort-Object)
    $canonical = 'mizo-approval-v1' + "`n" + 'count=' + $lines.Count + "`n" + ($lines -join "`n")
    $bytes = [Text.Encoding]::UTF8.GetBytes($canonical)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($bytes)
    } finally { $sha.Dispose() }
    return ([BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
}

function Get-MizoRealFileSize {
    # Port of Get-RealFileSize v3.1.2: sparse files (Google Play Games
    # userdata image) report a huge logical size; allocated size is real.
    param([string]$Path, [long]$Length)
    if ($Length -lt 100MB) { return $Length }
    if (-not (Test-MizoWindows)) { return $Length }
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

function Get-MizoFolderRealSize {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return [long]0 }
    $sum = [long]0
    Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $sum += Get-MizoRealFileSize -Path $_.FullName -Length ([long]$_.Length)
    }
    return $sum
}

# ---------------------------------------------------------------------------
# Paths, log, formatting
# ---------------------------------------------------------------------------

function Get-MizoPaths {
    <#
    .SYNOPSIS
        Resolves the standard install/data/backup paths (v3.1.2 layout).
    .PARAMETER InstallRoot
        Defaults to %LOCALAPPDATA%\MizoOrganizer. Override only for tests or
        a portable install; app\, data\ and backup\ stay separated under it.
    .OUTPUTS
        PSCustomObject: InstallRoot, AppDir, DataDir, AppBackupDir, UpdatesDir,
        LogFile, SettingsFile, LastMoveFile, BackupRoot.
    .NOTES
        Safety: pure path computation, creates nothing. Updates replace
        AppDir only; DataDir (settings, log, last-move) is never touched.
    #>
    [CmdletBinding()]
    param([string]$InstallRoot)
    if ([string]::IsNullOrWhiteSpace($InstallRoot)) {
        if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            $InstallRoot = Join-Path $env:LOCALAPPDATA 'MizoOrganizer'
        } else {
            $InstallRoot = Join-Path ([IO.Path]::GetTempPath()) 'MizoOrganizer'
        }
    }
    $dataDir = Join-Path $InstallRoot 'data'
    $backupRoot = $null
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $backupRoot = Join-Path $env:USERPROFILE 'Mizo-Organizer-Backup'
    } else {
        $backupRoot = Join-Path $InstallRoot 'user-backup'
    }
    return [PSCustomObject]@{
        InstallRoot  = $InstallRoot
        AppDir       = Join-Path $InstallRoot 'app'
        DataDir      = $dataDir
        AppBackupDir = Join-Path $InstallRoot 'backup'
        UpdatesDir   = Join-Path $dataDir 'updates'
        LogFile      = Join-Path $dataDir 'mizo-organizer-log.txt'
        SettingsFile = Join-Path $dataDir 'settings.json'
        LastMoveFile = Join-Path $dataDir 'last-move.json'
        BackupRoot   = $backupRoot
    }
}

function Write-MizoLog {
    <#
    .SYNOPSIS
        Appends one timestamped line to the operation log (v3.1.2 format).
    .PARAMETER Text
        Log message. Keep the v3.1.2 prefixes (SCAN, MOVE, EXECUTE, UNDO,
        UPDATE, TEMP, CACHE, RECYCLE) so old and new logs read the same.
    .PARAMETER LogFile
        Defaults to data\mizo-organizer-log.txt under the standard root.
    .OUTPUTS
        None.
    .NOTES
        Safety: append-only; creates the data folder if missing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Text,
        [string]$LogFile
    )
    if ([string]::IsNullOrWhiteSpace($LogFile)) { $LogFile = (Get-MizoPaths).LogFile }
    $dir = Split-Path $LogFile -Parent
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $Text
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
}

function Format-MizoSize {
    <#
    .SYNOPSIS
        Formats a byte count the v3.1.2 way (Arabic units).
    .PARAMETER Bytes
        Size in bytes.
    .OUTPUTS
        String, e.g. "1.50 جيجا", "12.3 ميجا", "512 كيلوبايت", "42 بايت".
    .NOTES
        Safety: pure formatting, identical thresholds/precision to v3.1.2.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][long]$Bytes)
    if ($Bytes -ge 1GB) { return ('{0:N2} جيجا' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N1} ميجا' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N0} كيلوبايت' -f ($Bytes / 1KB)) }
    return ($Bytes.ToString() + ' بايت')
}

function Get-MizoFolderSize {
    <#
    .SYNOPSIS
        Total size in bytes of all files under a folder (recursive).
    .PARAMETER Path
        Folder to measure. Missing folder returns 0 (v3.1.2 behaviour).
    .OUTPUTS
        [long] bytes.
    .NOTES
        Safety: read-only; inaccessible files are skipped, never an error.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return [long]0 }
    $sum = [long]0
    Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $sum += $_.Length
    }
    return $sum
}

function Test-MizoProtectedPath {
    <#
    .SYNOPSIS
        True if a path must never be deleted or moved by this program.
    .PARAMETER Path
        Path to test. Empty/whitespace counts as protected.
    .OUTPUTS
        [bool]
    .NOTES
        Safety: v3.1.2 guard (Windows, Program Files, Program Files (x86),
        ProgramData, System Volume Information, $Recycle.Bin, drive roots),
        plus the same names at the END of a path (e.g. "C:\Windows" itself,
        which the v3.1.2 substring check missed). User folders, AppData
        caches and TEMP are not protected, exactly as before.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $true }
    $p = $Path.Trim().Replace('/', '\').ToLowerInvariant()
    while ($p.Length -gt 3 -and $p.EndsWith('\')) { $p = $p.Substring(0, $p.Length - 1) }
    if ($p -match '^[a-z]:\\?$') { return $true }
    $bad = @('\windows\', '\program files\', '\program files (x86)\', '\programdata\',
             '\system volume information\', '\$recycle.bin\')
    foreach ($b in $bad) { if ($p.Contains($b)) { return $true } }
    $badEnds = @('\windows', '\program files', '\program files (x86)', '\programdata',
                 '\system volume information', '\$recycle.bin')
    foreach ($b in $badEnds) { if ($p.EndsWith($b)) { return $true } }
    return $false
}

function Get-MizoDriveInfo {
    <#
    .SYNOPSIS
        Free/used/total space for the given drive letters.
    .PARAMETER Letters
        Drive letters, default @('C','D') as in the v3.1.2 drive cards.
    .OUTPUTS
        Array of PSCustomObject: Letter, Exists, Free, Used, Total,
        PercentFree, FreeFormatted, TotalFormatted.
    .NOTES
        Safety: read-only. A missing drive reports Exists=$false, sizes 0.
    #>
    [CmdletBinding()]
    param([string[]]$Letters = @('C', 'D'))
    $result = @()
    foreach ($letter in $Letters) {
        $d = Get-PSDrive -Name $letter -ErrorAction SilentlyContinue
        if ($null -eq $d -or $null -eq $d.Free) {
            $result += [PSCustomObject]@{
                Letter = $letter; Exists = $false; Free = [long]0; Used = [long]0
                Total = [long]0; PercentFree = 0.0; FreeFormatted = (Format-MizoSize 0)
                TotalFormatted = (Format-MizoSize 0)
            }
        } else {
            $free = [long]$d.Free
            $used = [long]$d.Used
            $total = $free + $used
            $pct = 0.0
            if ($total -gt 0) { $pct = [Math]::Round(100.0 * $free / $total, 1) }
            $result += [PSCustomObject]@{
                Letter = $letter; Exists = $true; Free = $free; Used = $used
                Total = $total; PercentFree = $pct
                FreeFormatted = (Format-MizoSize $free)
                TotalFormatted = (Format-MizoSize $total)
            }
        }
    }
    return $result
}

# ---------------------------------------------------------------------------
# Settings (same file, same fields, same defaults as v3.1.2)
# ---------------------------------------------------------------------------

function Get-MizoSettings {
    <#
    .SYNOPSIS
        Loads data\settings.json, filling any missing field with defaults.
    .PARAMETER SettingsFile
        Defaults to the standard data\settings.json.
    .OUTPUTS
        PSCustomObject: updateManifestUrl, checkOnStartup, declinedVersion,
        lastUpdateCheck (plus any extra fields already in the file).
    .NOTES
        Safety: read-only; a missing/corrupt file returns defaults, exactly
        like Load-Settings in v3.1.2. Settings are never touched by updates.
    #>
    [CmdletBinding()]
    param([string]$SettingsFile)
    if ([string]::IsNullOrWhiteSpace($SettingsFile)) { $SettingsFile = (Get-MizoPaths).SettingsFile }
    $defaults = [PSCustomObject]@{
        updateManifestUrl = ''
        checkOnStartup    = $true
        declinedVersion   = ''
        lastUpdateCheck   = ''
    }
    if (Test-Path -LiteralPath $SettingsFile) {
        try {
            $loaded = Get-Content -LiteralPath $SettingsFile -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($prop in $defaults.PSObject.Properties.Name) {
                if ($null -eq $loaded.PSObject.Properties[$prop]) {
                    $loaded | Add-Member -NotePropertyName $prop -NotePropertyValue $defaults.$prop
                }
            }
            return $loaded
        } catch { return $defaults }
    }
    return $defaults
}

function Save-MizoSettings {
    <#
    .SYNOPSIS
        Writes settings back to data\settings.json (v3.1.2 JSON format).
    .PARAMETER Settings
        Object from Get-MizoSettings (modified by the caller).
    .PARAMETER SettingsFile
        Defaults to the standard data\settings.json.
    .OUTPUTS
        None.
    .NOTES
        Safety: writes only the settings file; creates data\ if missing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Settings,
        [string]$SettingsFile
    )
    if ([string]::IsNullOrWhiteSpace($SettingsFile)) { $SettingsFile = (Get-MizoPaths).SettingsFile }
    $dir = Split-Path $SettingsFile -Parent
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $Settings | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $SettingsFile -Encoding UTF8
}

function Get-MizoManifestUrl {
    <#
    .SYNOPSIS
        Update manifest URL: user setting first, then app\config.json.
    .PARAMETER Settings
        Settings object; loaded from disk when omitted.
    .PARAMETER AppDir
        Folder containing config.json; defaults to the standard app\.
    .OUTPUTS
        String URL, or '' when nothing is configured (v3.1.2 behaviour).
    .NOTES
        Safety: read-only. Callers must still enforce https (Test-MizoUpdate
        and Invoke-MizoUpdateInstall do).
    #>
    [CmdletBinding()]
    param($Settings, [string]$AppDir)
    if ($null -eq $Settings) { $Settings = Get-MizoSettings }
    $url = [string](Get-MizoProp $Settings 'updateManifestUrl' '')
    if (-not [string]::IsNullOrWhiteSpace($url)) { return $url.Trim() }
    if ([string]::IsNullOrWhiteSpace($AppDir)) { $AppDir = (Get-MizoPaths).AppDir }
    $configFile = Join-Path $AppDir 'config.json'
    if (Test-Path -LiteralPath $configFile) {
        try {
            $config = Get-Content -LiteralPath $configFile -Raw -Encoding UTF8 | ConvertFrom-Json
            if (-not [string]::IsNullOrWhiteSpace([string]$config.manifestUrl)) {
                return ([string]$config.manifestUrl).Trim()
            }
        } catch { }
    }
    return ''
}

# ---------------------------------------------------------------------------
# Operation-bound approval
# ---------------------------------------------------------------------------

function New-MizoAction {
    <#
    .SYNOPSIS
        Builds one normalised action for a plan (the unit approvals bind to).
    .PARAMETER Type
        temp | cache | recycle | backup | moveD | move | undo | update
        (the first five are the v3.1.2 proposal actions).
    .PARAMETER Source
        Source path ('' for recycle).
    .PARAMETER Destination
        Destination DIRECTORY for backup/moveD/move/undo; '' for temp/cache/
        recycle. It is part of the approval fingerprint, so it must be fixed
        before approval - Invoke-MizoScan already fills it in.
    .PARAMETER Size
        Size in bytes as shown to the user when they approved.
    .OUTPUTS
        PSCustomObject: Type, Source, Destination, Size.
    .NOTES
        Safety: pure data. Changing any field after approval invalidates it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Type,
        [string]$Source = '',
        [string]$Destination = '',
        [long]$Size = 0
    )
    return [PSCustomObject]@{
        Type        = $Type.Trim().ToLowerInvariant()
        Source      = $Source
        Destination = $Destination
        Size        = [long]$Size
    }
}

function New-MizoApproval {
    <#
    .SYNOPSIS
        Creates an approval bound to one exact list of actions.
    .PARAMETER Actions
        The exact actions the user was shown and approved (New-MizoAction
        objects, or proposals converted with the same fields).
    .PARAMETER Purpose
        Free-text label for the log/UI, e.g. 'execute' or 'recycle-bin'.
    .PARAMETER ExpiresInMinutes
        Optional lifetime. 0 (default) = no expiry, matching a user sitting
        in front of the program; an Agent should pass a short lifetime.
    .OUTPUTS
        PSCustomObject: Id (GUID), Purpose, Fingerprint (SHA256 of the sorted
        canonical action list), ActionCount, Actions (copy), IssuedAt,
        ExpiresAt ($null when no expiry).
    .NOTES
        Safety: this replaces any generic "user confirmed" flag. The
        fingerprint covers type, source, destination and size of EVERY
        action; adding, removing or editing one action invalidates it.
        The caller must show the user this exact list before creating it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][array]$Actions,
        [string]$Purpose = 'execute',
        [int]$ExpiresInMinutes = 0
    )
    $normalised = @($Actions | ForEach-Object {
        New-MizoAction -Type ([string](Get-MizoProp $_ 'Type' (Get-MizoProp $_ 'Action' ''))) `
            -Source ([string](Get-MizoProp $_ 'Source' (Get-MizoProp $_ 'Path' ''))) `
            -Destination ([string](Get-MizoProp $_ 'Destination' '')) `
            -Size ([long](Get-MizoProp $_ 'Size' 0))
    })
    $now = Get-Date
    $expires = $null
    if ($ExpiresInMinutes -gt 0) { $expires = $now.AddMinutes($ExpiresInMinutes).ToString('yyyy-MM-ddTHH:mm:ss') }
    return [PSCustomObject]@{
        Id           = [Guid]::NewGuid().ToString()
        Purpose      = $Purpose
        Fingerprint  = (Get-MizoActionFingerprint -Actions $normalised)
        ActionCount  = $normalised.Count
        Actions      = $normalised
        IssuedAt     = $now.ToString('yyyy-MM-ddTHH:mm:ss')
        ExpiresAt    = $expires
    }
}

function Test-MizoApproval {
    <#
    .SYNOPSIS
        Verifies an approval against the action list about to be executed.
    .PARAMETER Approval
        Object from New-MizoApproval.
    .PARAMETER Actions
        The list that would actually run now.
    .OUTPUTS
        PSCustomObject: Valid [bool], Reason (Arabic, user-facing),
        ApprovalId, ExpectedFingerprint, ActualFingerprint.
    .NOTES
        Safety: also re-checks the approval's own stored actions against its
        fingerprint (tamper check) and its expiry when set. Any mismatch
        means DO NOT EXECUTE; ask the user to approve the new list.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Approval,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][array]$Actions
    )
    $normalised = @($Actions | ForEach-Object {
        New-MizoAction -Type ([string](Get-MizoProp $_ 'Type' (Get-MizoProp $_ 'Action' ''))) `
            -Source ([string](Get-MizoProp $_ 'Source' (Get-MizoProp $_ 'Path' ''))) `
            -Destination ([string](Get-MizoProp $_ 'Destination' '')) `
            -Size ([long](Get-MizoProp $_ 'Size' 0))
    })
    $actual = Get-MizoActionFingerprint -Actions $normalised
    $expected = [string](Get-MizoProp $Approval 'Fingerprint' '')
    $result = [PSCustomObject]@{
        Valid               = $false
        Reason              = ''
        ApprovalId          = [string](Get-MizoProp $Approval 'Id' '')
        ExpectedFingerprint = $expected
        ActualFingerprint   = $actual
    }
    if ([string]::IsNullOrWhiteSpace($expected)) {
        $result.Reason = 'مفيش موافقة صالحة، التنفيذ وقف. لازم موافقة على القائمة دي بالذات.'
        return $result
    }
    $stored = Get-MizoProp $Approval 'Actions' $null
    if ($null -ne $stored) {
        $storedPrint = Get-MizoActionFingerprint -Actions @($stored)
        if ($storedPrint -ne $expected) {
            $result.Reason = 'الموافقة نفسها اتعدلت بعد إصدارها، التنفيذ وقف. اطلب موافقة جديدة.'
            return $result
        }
    }
    $expiresAt = Get-MizoProp $Approval 'ExpiresAt' $null
    if (-not [string]::IsNullOrWhiteSpace([string]$expiresAt)) {
        $exp = [DateTime]::MinValue
        if ([DateTime]::TryParse([string]$expiresAt, [ref]$exp) -and (Get-Date) -gt $exp) {
            $result.Reason = 'الموافقة انتهت صلاحيتها، التنفيذ وقف. اطلب موافقة جديدة.'
            return $result
        }
    }
    if ($actual -ne $expected) {
        $result.Reason = 'قائمة الإجراءات اتغيرت بعد الموافقة (إضافة أو حذف أو تعديل مسار أو حجم)، التنفيذ وقف ومفيش حاجة اتنفذت. اعرض القائمة الجديدة وخد موافقة جديدة.'
        return $result
    }
    $result.Valid = $true
    $result.Reason = 'الموافقة مطابقة لقائمة الإجراءات.'
    return $result
}

# ---------------------------------------------------------------------------
# Duplicates: name+size candidates first, SHA256 confirmation second
# ---------------------------------------------------------------------------

function Get-MizoDuplicates {
    <#
    .SYNOPSIS
        Finds confirmed duplicate files (same name, same size, same SHA256).
    .PARAMETER Paths
        Folders to search recursively (e.g. the user folders from a scan).
    .PARAMETER Files
        Pre-collected file objects/paths instead of searching folders.
    .PARAMETER MinSizeBytes
        Only files larger than this are candidates. Default 1MB, as v3.1.2.
    .OUTPUTS
        Array of PSCustomObject: Name, Size, Hash, Keep (first copy, the one
        proposed to stay), Duplicates (array of extra paths), WastedBytes.
    .NOTES
        Safety: read-only. Hashing runs ONLY on name+size candidates, never
        on the whole disk. Same name+size but different content is NOT a
        duplicate (v3.1.2 proposed those; the core confirms by hash first).
        "Keep" is the first path in sorted order, for determinism.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Paths')]
    param(
        [Parameter(ParameterSetName = 'Paths')][string[]]$Paths,
        [Parameter(ParameterSetName = 'Files')][array]$Files,
        [long]$MinSizeBytes = 1MB
    )
    $all = @()
    if ($PSCmdlet.ParameterSetName -eq 'Files') {
        foreach ($f in $Files) {
            if ($f -is [string]) {
                $item = Get-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
                if ($item -and -not $item.PSIsContainer) { $all += $item }
            } elseif ($null -ne $f) { $all += $f }
        }
    } else {
        foreach ($p in @($Paths)) {
            if ($p -and (Test-Path -LiteralPath $p)) {
                $all += Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue
            }
        }
    }
    $candidates = @($all | Where-Object { [long]$_.Length -gt $MinSizeBytes } |
        Group-Object { $_.Name.ToLowerInvariant() + '|' + $_.Length } |
        Where-Object { $_.Count -gt 1 })
    $groups = @()
    foreach ($g in $candidates) {
        $byHash = @{}
        foreach ($file in @($g.Group)) {
            try { $hash = Get-MizoSha256 -Path $file.FullName } catch { continue }
            if (-not $byHash.ContainsKey($hash)) { $byHash[$hash] = @() }
            $byHash[$hash] += $file
        }
        foreach ($hash in $byHash.Keys) {
            $copies = @($byHash[$hash] | Sort-Object FullName)
            if ($copies.Count -lt 2) { continue }
            $extra = @($copies[1..($copies.Count - 1)] | ForEach-Object { $_.FullName })
            $groups += [PSCustomObject]@{
                Name        = $copies[0].Name
                Size        = [long]$copies[0].Length
                Hash        = $hash
                Keep        = $copies[0].FullName
                Duplicates  = $extra
                WastedBytes = [long]$copies[0].Length * $extra.Count
            }
        }
    }
    return @($groups | Sort-Object WastedBytes -Descending)
}

# ---------------------------------------------------------------------------
# Games (read-only detection; Steam moves games itself, never by hand)
# ---------------------------------------------------------------------------

function Get-MizoSteamPath {
    param([string]$SteamPath)
    if (-not [string]::IsNullOrWhiteSpace($SteamPath)) {
        if (Test-Path -LiteralPath (Join-Path $SteamPath 'steam.exe')) { return $SteamPath }
        return $null
    }
    if (-not (Test-MizoWindows)) { return $null }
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

function Get-MizoSteamGames {
    <#
    .SYNOPSIS
        Lists installed Steam games with real sizes (v3.1.2 detection).
    .PARAMETER SteamPath
        Steam install folder; auto-detected from the registry when omitted.
    .OUTPUTS
        Array of PSCustomObject: Name, AppId, Size, Library, GamePath, Drive.
        Empty array when Steam is not installed.
    .NOTES
        Safety: READ-ONLY. libraryfolders.vdf is parsed for "path" entries
        and never written; appmanifest files are never edited. Moving a game
        stays Steam's own job (Settings > Storage > Move) - a manual move
        can make Steam think the game is uninstalled. Redistributables and
        not-fully-installed games are excluded, as in v3.1.2.
    #>
    [CmdletBinding()]
    param([string]$SteamPath)
    $games = New-Object System.Collections.ArrayList
    $resolved = Get-MizoSteamPath -SteamPath $SteamPath
    if (-not $resolved) { return @() }
    $libs = New-Object System.Collections.ArrayList
    [void]$libs.Add($resolved)
    $vdf = Join-Path $resolved 'steamapps\libraryfolders.vdf'
    if (Test-Path -LiteralPath $vdf) {
        try {
            $text = Get-Content -LiteralPath $vdf -Raw -Encoding UTF8
            foreach ($m in [regex]::Matches($text, '"path"\s*"([^"]+)"')) {
                $libPath = $m.Groups[1].Value.Replace('\\', '\')
                if ($libPath -and -not $libs.Contains($libPath)) { [void]$libs.Add($libPath) }
            }
        } catch { }
    }
    foreach ($lib in @($libs | Where-Object { Test-Path -LiteralPath (Join-Path $_ 'steamapps') })) {
        $steamapps = Join-Path $lib 'steamapps'
        Get-ChildItem -LiteralPath $steamapps -Filter 'appmanifest_*.acf' -File -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                $text = Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8
                $get = {
                    param($Key)
                    $m = [regex]::Match($text, '"' + $Key + '"\s*"([^"]*)"')
                    if ($m.Success) { return $m.Groups[1].Value }
                    return ''
                }
                $appId = & $get 'appid'
                $name = & $get 'name'
                $installDir = & $get 'installdir'
                $sizeText = & $get 'SizeOnDisk'
                $flagsText = & $get 'StateFlags'
                if (-not $name -or -not $installDir) { return }
                if ($appId -eq '228980' -or $name -like 'Steamworks*Redistributables*') { return }
                $flags = 0
                [void][int]::TryParse($flagsText, [ref]$flags)
                if ($flags -ne 0 -and ($flags -band 4) -eq 0) { return }
                $gamePath = Join-Path (Join-Path $steamapps 'common') $installDir
                if (-not (Test-Path -LiteralPath $gamePath)) { return }
                $size = [long]0
                [void][long]::TryParse($sizeText, [ref]$size)
                if ($size -le 0) { $size = Get-MizoFolderRealSize -Path $gamePath }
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

function Get-MizoPlayGamesInfo {
    <#
    .SYNOPSIS
        Size of Google Play Games data on this machine, or $null if absent.
    .PARAMETER LocalAppData
        Override for tests; defaults to %LOCALAPPDATA%.
    .PARAMETER UserProfile
        Override for tests; defaults to %USERPROFILE%.
    .OUTPUTS
        PSCustomObject { Size, Paths } or $null (v3.1.2 contract).
    .NOTES
        Safety: READ-ONLY, allocated (real) size for sparse images. This
        data is never moved by hand - its userdata image is not supported
        on another drive; the UI explains the safe alternative.
    #>
    [CmdletBinding()]
    param([string]$LocalAppData, [string]$UserProfile)
    if ([string]::IsNullOrWhiteSpace($LocalAppData)) { $LocalAppData = $env:LOCALAPPDATA }
    if ([string]::IsNullOrWhiteSpace($UserProfile)) { $UserProfile = $env:USERPROFILE }
    $candidates = @()
    if ($LocalAppData) { $candidates += Join-Path $LocalAppData 'Google\Play Games' }
    if ($UserProfile) { $candidates += Join-Path $UserProfile 'AppData\LocalLow\Google\Google Play Games' }
    if ($env:ProgramFiles) { $candidates += Join-Path $env:ProgramFiles 'Google\Play Games' }
    $found = @()
    $total = [long]0
    foreach ($c in ($candidates | Select-Object -Unique)) {
        if ($c -and (Test-Path -LiteralPath $c)) {
            $sz = Get-MizoFolderRealSize -Path $c
            if ($sz -gt 0) { $found += $c; $total += $sz }
        }
    }
    if ($found.Count -eq 0) { return $null }
    return [PSCustomObject]@{ Size = [long]$total; Paths = $found }
}

# ---------------------------------------------------------------------------
# Scan: proposals only, nothing is deleted or moved here
# ---------------------------------------------------------------------------

function Invoke-MizoScan {
    <#
    .SYNOPSIS
        Scans the machine and returns categorised proposals (v3.1.2 rules).
    .PARAMETER UserProfile
        Profile folder; defaults to %USERPROFILE%. Downloads/Documents/
        Pictures/Videos/Desktop under it are measured, as in v3.1.2.
    .PARAMETER LocalAppData
        Defaults to %LOCALAPPDATA% (browser/app caches).
    .PARAMETER AppData
        Defaults to %APPDATA% (Firefox/Teams/Discord/VS Code caches).
    .PARAMETER TempPath
        Defaults to %TEMP% (files older than 1 day are "safe").
    .PARAMETER BackupRoot
        Where backup proposals would go; defaults to
        %USERPROFILE%\Mizo-Organizer-Backup. The timestamped subfolder is
        fixed at scan time and stored in each proposal's Destination, so an
        approval binds to the exact destination.
    .PARAMETER BackupStamp
        Timestamp folder name; defaults to now (yyyyMMdd-HHmm, v3.1.2).
    .PARAMETER MoveTargetRoot
        Root for moveD proposals; defaults to D:\Mizo-Organized. Move
        proposals appear only when drive D exists (or this is set explicitly).
    .PARAMETER IncludeDeepScan
        Also measure biggest folders/programs/files on C (display only).
        v3.1.2 always did this after an admin prompt; the core never
        elevates - it reports IsAdmin and measures what it can see.
    .PARAMETER SkipGames
        Skip Steam / Google Play Games detection.
    .PARAMETER RecycleBinSizeOverride
        Test hook: pretend the Recycle Bin holds this many bytes (-1 = real).
    .OUTPUTS
        PSCustomObject:
          Drives, UserFolders [{Path,Size}], LargestFiles [{Path,Size}],
          Proposals [{Category, CategoryKey, Title, Size, Action, Path,
                      Extra, Destination}],
          Totals {Safe, Review, Move}, ReportLines [string],
          SteamGamesOnC, PlayGames, IsAdmin,
          DeepAreas / SystemFiles / Programs / BiggestFiles (deep scan).
        Category is the exact v3.1.2 Arabic label; CategoryKey is
        Safe | Review | Move for programmatic use.
    .NOTES
        Safety: READ-ONLY. A scan never deletes, moves or elevates.
        Thresholds are v3.1.2's: temp >1 day, old downloads >90 days and
        >10MB (top 15), duplicates >1MB, moveD files >500MB on C (top 20),
        app caches >10MB, installers in Downloads >100MB (top 10).
        One strengthening: duplicate proposals are SHA256-confirmed
        (Get-MizoDuplicates), not name+size only.
    #>
    [CmdletBinding()]
    param(
        [string]$UserProfile,
        [string]$LocalAppData,
        [string]$AppData,
        [string]$TempPath,
        [string]$BackupRoot,
        [string]$BackupStamp,
        [string]$MoveTargetRoot,
        [switch]$IncludeDeepScan,
        [switch]$SkipGames,
        [long]$RecycleBinSizeOverride = -1
    )
    if ([string]::IsNullOrWhiteSpace($UserProfile)) { $UserProfile = $env:USERPROFILE }
    if ([string]::IsNullOrWhiteSpace($LocalAppData)) { $LocalAppData = $env:LOCALAPPDATA }
    if ([string]::IsNullOrWhiteSpace($AppData)) { $AppData = $env:APPDATA }
    if ([string]::IsNullOrWhiteSpace($TempPath)) { $TempPath = $env:TEMP }
    if ([string]::IsNullOrWhiteSpace($BackupRoot)) {
        if ($UserProfile) { $BackupRoot = Join-Path $UserProfile 'Mizo-Organizer-Backup' }
        else { $BackupRoot = (Get-MizoPaths).BackupRoot }
    }
    if ([string]::IsNullOrWhiteSpace($BackupStamp)) { $BackupStamp = Get-Date -Format 'yyyyMMdd-HHmm' }
    $backupDir = Join-Path $BackupRoot $BackupStamp
    $moveRootGiven = $PSBoundParameters.ContainsKey('MoveTargetRoot')
    if ([string]::IsNullOrWhiteSpace($MoveTargetRoot)) { $MoveTargetRoot = 'D:\Mizo-Organized' }

    $proposals = New-Object System.Collections.ArrayList
    $lines = New-Object System.Collections.ArrayList
    $addProposal = {
        param($Category, $CategoryKey, $Title, $Size, $Action, $Path, $Extra, $Destination)
        [void]$proposals.Add([PSCustomObject]@{
            Category = $Category; CategoryKey = $CategoryKey; Title = $Title
            Size = [long]$Size; Action = $Action; Path = $Path; Extra = $Extra
            Destination = $Destination
        })
    }

    $drives = @(Get-MizoDriveInfo -Letters @('C', 'D'))
    foreach ($d in $drives) {
        if ($d.Exists) {
            [void]$lines.Add('قرص ' + $d.Letter + ': فاضي ' + (Format-MizoSize $d.Free) + ' من أصل ' + (Format-MizoSize $d.Total))
        } else {
            [void]$lines.Add('قرص ' + $d.Letter + ': مش موجود على الجهاز ده.')
        }
    }

    $userFolderNames = @('Downloads', 'Documents', 'Pictures', 'Videos', 'Desktop')
    $userFolders = @()
    if ($UserProfile) { $userFolders = @($userFolderNames | ForEach-Object { Join-Path $UserProfile $_ }) }
    $userFolderSizes = @()
    [void]$lines.Add('')
    [void]$lines.Add('أحجام مجلداتك:')
    foreach ($f in $userFolders) {
        if (Test-Path -LiteralPath $f) {
            $sz = Get-MizoFolderSize -Path $f
            $userFolderSizes += [PSCustomObject]@{ Path = $f; Size = [long]$sz }
            [void]$lines.Add('  ' + $f + '  -  ' + (Format-MizoSize $sz))
        }
    }

    $allFiles = @()
    foreach ($f in $userFolders) {
        if (Test-Path -LiteralPath $f) {
            $allFiles += Get-ChildItem -LiteralPath $f -Recurse -File -Force -ErrorAction SilentlyContinue
        }
    }
    $largest = @($allFiles | Sort-Object Length -Descending | Select-Object -First 10 |
        ForEach-Object { [PSCustomObject]@{ Path = $_.FullName; Size = [long]$_.Length } })
    [void]$lines.Add('')
    [void]$lines.Add('أكبر 10 ملفات عندك:')
    foreach ($lf in $largest) {
        [void]$lines.Add('  ' + (Format-MizoSize $lf.Size) + '  -  ' + $lf.Path)
    }

    # Safe: user temp older than 1 day
    if ($TempPath -and (Test-Path -LiteralPath $TempPath)) {
        $tempSize = [long]0
        $cutoff = (Get-Date).AddDays(-1)
        Get-ChildItem -LiteralPath $TempPath -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt $cutoff } | ForEach-Object { $tempSize += $_.Length }
        if ($tempSize -gt 0) {
            & $addProposal 'آمن للمسح' 'Safe' 'ملفات مؤقتة قديمة (لسلة المحذوفات)' $tempSize 'temp' $TempPath '' ''
        }
    }

    # Safe: browser caches
    $caches = @()
    if ($LocalAppData) {
        $caches += @{ Name = 'كاش جوجل كروم'; Path = (Join-Path $LocalAppData 'Google\Chrome\User Data\Default\Cache') }
        $caches += @{ Name = 'كاش مايكروسوفت إيدج'; Path = (Join-Path $LocalAppData 'Microsoft\Edge\User Data\Default\Cache') }
    }
    foreach ($c in $caches) {
        $s = Get-MizoFolderSize -Path $c.Path
        if ($s -gt 0) {
            & $addProposal 'آمن للمسح' 'Safe' ($c.Name + ' (لسلة المحذوفات، اقفل المتصفح الأول)') $s 'cache' $c.Path '' ''
        }
    }
    if ($AppData) {
        $ffRoot = Join-Path $AppData 'Mozilla\Firefox\Profiles'
        if (Test-Path -LiteralPath $ffRoot) {
            Get-ChildItem -LiteralPath $ffRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $p = Join-Path $_.FullName 'cache2'
                $s = Get-MizoFolderSize -Path $p
                if ($s -gt 0) {
                    & $addProposal 'آمن للمسح' 'Safe' 'كاش فايرفوكس (لسلة المحذوفات، اقفل المتصفح الأول)' $s 'cache' $p '' ''
                }
            }
        }
    }

    # Safe: recycle bin size (emptying it needs its own separate approval)
    $binSize = [long]0
    if ($RecycleBinSizeOverride -ge 0) {
        $binSize = $RecycleBinSizeOverride
    } elseif (Test-MizoWindows) {
        try {
            $shell = New-Object -ComObject Shell.Application
            $bin = $shell.Namespace(10)
            foreach ($it in $bin.Items()) { $binSize += [long]$it.Size }
        } catch { }
    }
    if ($binSize -gt 0) {
        & $addProposal 'آمن للمسح' 'Safe' 'تفريغ سلة المحذوفات (مسح نهائي، هيطلب تأكيد إضافي)' $binSize 'recycle' '' '' ''
    }

    # Review: old downloads > 90 days
    $downloads = $null
    if ($UserProfile) { $downloads = Join-Path $UserProfile 'Downloads' }
    if ($downloads -and (Test-Path -LiteralPath $downloads)) {
        $oldCutoff = (Get-Date).AddDays(-90)
        Get-ChildItem -LiteralPath $downloads -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt $oldCutoff -and $_.Length -gt 10MB } |
            Sort-Object Length -Descending | Select-Object -First 15 | ForEach-Object {
                & $addProposal 'يحتاج مراجعة' 'Review' ('تنزيل قديم: ' + $_.Name + ' (هيتنقل لمجلد احتياطي)') ([long]$_.Length) 'backup' $_.FullName '' $backupDir
            }
    }

    # Review: confirmed duplicates, keep the first copy
    foreach ($dup in @(Get-MizoDuplicates -Files $allFiles)) {
        foreach ($extraPath in $dup.Duplicates) {
            & $addProposal 'يحتاج مراجعة' 'Review' ('نسخة مكررة: ' + $extraPath + ' (هيتنقل لمجلد احتياطي)') ([long]$dup.Size) 'backup' $extraPath ('keep:' + $dup.Keep) $backupDir
        }
    }

    # Move large files to D
    $dExists = ($drives | Where-Object { $_.Letter -eq 'D' -and $_.Exists }).Count -gt 0
    if ($dExists -or $moveRootGiven) {
        $allFiles | Where-Object { $_.Length -gt 500MB -and ($moveRootGiven -or $_.FullName -like 'C:\*') } |
            Sort-Object Length -Descending | Select-Object -First 20 | ForEach-Object {
                $folderName = Split-Path (Split-Path $_.FullName -Parent) -Leaf
                & $addProposal 'قابل للنقل لـ D' 'Move' $_.Name ([long]$_.Length) 'moveD' $_.FullName $folderName (Join-Path $MoveTargetRoot $folderName)
            }
    } else {
        [void]$lines.Add('')
        [void]$lines.Add('ملحوظة: مفيش قرص D، فاقتراحات النقل مش هتظهر.')
    }

    # Big games on C: display only; moving is Steam's official flow.
    $steamOnC = @()
    $playGames = $null
    if (-not $SkipGames) {
        try {
            $steamOnC = @(Get-MizoSteamGames | Where-Object { $_.Drive -eq 'C' })
            $playGames = Get-MizoPlayGamesInfo -LocalAppData $LocalAppData -UserProfile $UserProfile
            if ($steamOnC.Count -gt 0 -or $null -ne $playGames) {
                [void]$lines.Add('')
                [void]$lines.Add('ألعاب كبيرة على قرص C (الأحسن تتنقل لـ D مش تتمسح، دوس زرار «انقل الألعاب لـ D»):')
                foreach ($g in $steamOnC) {
                    [void]$lines.Add('  Steam: ' + $g.Name + '  -  ' + (Format-MizoSize ([long]$g.Size)))
                }
                if ($null -ne $playGames) {
                    [void]$lines.Add('  Google Play Games: حوالي ' + (Format-MizoSize ([long]$playGames.Size)) + ' (نقلها اليدوي غير آمن، الزرار بيشرح البديل الآمن)')
                }
            }
        } catch { }
    }

    $isAdmin = $false
    if (Test-MizoWindows) {
        try {
            $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        } catch { }
    }

    $deepAreas = @(); $systemFiles = @(); $programs = @(); $biggestFiles = @()
    if ($IncludeDeepScan) {
        $areas = New-Object System.Collections.ArrayList
        if (Test-Path -LiteralPath 'C:\') {
            Get-ChildItem -LiteralPath 'C:\' -Directory -Force -ErrorAction SilentlyContinue |
                ForEach-Object { [void]$areas.Add($_.FullName) }
        }
        foreach ($root in @($LocalAppData, $AppData, 'C:\Program Files', 'C:\Program Files (x86)', $UserProfile)) {
            if ($root -and (Test-Path -LiteralPath $root)) {
                Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue |
                    ForEach-Object { [void]$areas.Add($_.FullName) }
            }
        }
        $areaSizes = @()
        foreach ($a in ($areas | Select-Object -Unique)) {
            $sz = Get-MizoFolderSize -Path $a
            if ($sz -gt 100MB) { $areaSizes += [PSCustomObject]@{ Path = $a; Size = [long]$sz } }
        }
        $deepAreas = @($areaSizes | Sort-Object Size -Descending | Select-Object -First 15)
        [void]$lines.Add('')
        [void]$lines.Add('أكبر مجلدات على قرص C (للعرض بس، ملفات النظام والبرامج مش هتتلمس):')
        foreach ($a in $deepAreas) { [void]$lines.Add('  ' + (Format-MizoSize $a.Size) + '  -  ' + $a.Path) }

        [void]$lines.Add('')
        [void]$lines.Add('ملفات نظام كبيرة على C (للعرض بس، مش هتتلمس):')
        foreach ($sf in @('C:\hiberfil.sys', 'C:\pagefile.sys', 'C:\swapfile.sys')) {
            if (Test-Path -LiteralPath $sf) {
                $fi = Get-Item -LiteralPath $sf -Force -ErrorAction SilentlyContinue
                if ($fi) {
                    $systemFiles += [PSCustomObject]@{ Path = $sf; Size = [long]$fi.Length }
                    [void]$lines.Add('  ' + (Format-MizoSize ([long]$fi.Length)) + '  -  ' + $sf)
                }
            }
        }
        foreach ($sd in @('C:\Windows.old', 'C:\System Volume Information', 'C:\$Recycle.Bin', 'C:\Windows\SoftwareDistribution\Download')) {
            $sz = Get-MizoFolderSize -Path $sd
            if ($sz -gt 0) {
                $systemFiles += [PSCustomObject]@{ Path = $sd; Size = [long]$sz }
                [void]$lines.Add('  ' + (Format-MizoSize $sz) + '  -  ' + $sd)
            }
        }

        if (Test-MizoWindows) {
            $progList = @()
            foreach ($key in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                               'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                               'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
                Get-ItemProperty $key -ErrorAction SilentlyContinue | ForEach-Object {
                    if ($_.DisplayName -and $_.EstimatedSize -and ([long]$_.EstimatedSize -gt 0)) {
                        $progList += [PSCustomObject]@{ Name = $_.DisplayName; Size = [long]$_.EstimatedSize * 1KB }
                    }
                }
            }
            $programs = @($progList | Group-Object Name |
                ForEach-Object { $_.Group | Sort-Object Size -Descending | Select-Object -First 1 } |
                Sort-Object Size -Descending | Select-Object -First 15)
            [void]$lines.Add('')
            [void]$lines.Add('أكبر البرامج المثبتة (لو برنامج مش محتاجه، إلغاء تثبيته من إعدادات ويندوز هو الحل):')
            foreach ($pr in $programs) { [void]$lines.Add('  ' + (Format-MizoSize $pr.Size) + '  -  ' + $pr.Name) }
        }

        $bigFiles = New-Object System.Collections.ArrayList
        foreach ($root in @('C:\Users', 'C:\Program Files', 'C:\Program Files (x86)', 'C:\ProgramData')) {
            if (Test-Path -LiteralPath $root) {
                Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.Length -gt 200MB } | ForEach-Object { [void]$bigFiles.Add($_) }
            }
        }
        $biggestFiles = @($bigFiles | Sort-Object Length -Descending | Select-Object -First 20 |
            ForEach-Object { [PSCustomObject]@{ Path = $_.FullName; Size = [long]$_.Length } })
        [void]$lines.Add('')
        [void]$lines.Add('أكبر 20 ملفاً على الجهاز (للعرض، والنقل المقترح لملفاتك بس):')
        foreach ($bf in $biggestFiles) { [void]$lines.Add('  ' + (Format-MizoSize $bf.Size) + '  -  ' + $bf.Path) }
    }

    # Extra real savings: known app caches inside the user profile
    $appCaches = @()
    if ($AppData) {
        $appCaches += @{ Name = 'كاش مايكروسوفت تيمز'; Path = (Join-Path $AppData 'Microsoft\Teams\Cache') }
        $appCaches += @{ Name = 'كاش ديسكورد'; Path = (Join-Path $AppData 'discord\Cache') }
        $appCaches += @{ Name = 'كاش فيجوال ستوديو كود'; Path = (Join-Path $AppData 'Code\Cache') }
    }
    if ($LocalAppData) {
        $appCaches += @{ Name = 'كاش npm'; Path = (Join-Path $LocalAppData 'npm-cache') }
        $appCaches += @{ Name = 'كاش pip'; Path = (Join-Path $LocalAppData 'pip\cache') }
        $appCaches += @{ Name = 'تقارير أخطاء ويندوز'; Path = (Join-Path $LocalAppData 'Microsoft\Windows\WER') }
    }
    foreach ($c in $appCaches) {
        $sz = Get-MizoFolderSize -Path $c.Path
        if ($sz -gt 10MB) {
            & $addProposal 'آمن للمسح' 'Safe' ($c.Name + ' (لسلة المحذوفات، اقفل البرنامج الأول)') $sz 'cache' $c.Path '' ''
        }
    }

    # Large installers sitting in Downloads
    if ($downloads -and (Test-Path -LiteralPath $downloads)) {
        Get-ChildItem -LiteralPath $downloads -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Length -gt 100MB -and $_.Extension -in @('.exe', '.msi', '.iso', '.zip', '.rar') } |
            Sort-Object Length -Descending | Select-Object -First 10 | ForEach-Object {
                & $addProposal 'يحتاج مراجعة' 'Review' ('ملف تثبيت كبير في التنزيلات: ' + $_.Name + ' (هيتنقل لمجلد احتياطي)') ([long]$_.Length) 'backup' $_.FullName '' $backupDir
            }
    }

    $safeTotal = [long]0; $reviewTotal = [long]0; $moveTotal = [long]0
    foreach ($p in $proposals) {
        if ($p.CategoryKey -eq 'Safe') { $safeTotal += $p.Size }
        elseif ($p.CategoryKey -eq 'Review') { $reviewTotal += $p.Size }
        else { $moveTotal += $p.Size }
    }
    [void]$lines.Add('')
    [void]$lines.Add('اللي ممكن يتوفر: آمن للمسح ' + (Format-MizoSize $safeTotal) + '، يحتاج مراجعتك ' + (Format-MizoSize $reviewTotal) + '، قابل للنقل لـ D ' + (Format-MizoSize $moveTotal) + '.')
    [void]$lines.Add('مفيش حاجة اتمسحت أو اتنقلت. علّم على اللي توافق عليه وبعدين دوس تنفيذ.')

    return [PSCustomObject]@{
        Drives        = $drives
        UserFolders   = $userFolderSizes
        LargestFiles  = $largest
        Proposals     = @($proposals)
        Totals        = [PSCustomObject]@{ Safe = $safeTotal; Review = $reviewTotal; Move = $moveTotal }
        ReportLines   = @($lines)
        SteamGamesOnC = $steamOnC
        PlayGames     = $playGames
        IsAdmin       = $isAdmin
        DeepAreas     = $deepAreas
        SystemFiles   = $systemFiles
        Programs      = $programs
        BiggestFiles  = $biggestFiles
        BackupDir     = $backupDir
    }
}

# ---------------------------------------------------------------------------
# Verified move
# ---------------------------------------------------------------------------

function Invoke-MizoMoveVerified {
    <#
    .SYNOPSIS
        Moves a file/folder safely: rename on the same drive, verified copy
        across drives.
    .PARAMETER Source
        File or folder to move. Protected paths are refused.
    .PARAMETER DestinationDir
        Destination directory (created if missing). Name collisions get the
        v3.1.2 "name (1).ext" treatment; the final path is returned.
    .PARAMETER ForceCrossDrive
        Treat as cross-drive even on one volume (tests / extra caution).
    .PARAMETER HashProvider
        Test hook: scriptblock taking a path and returning its SHA256 hex.
        Defaults to Get-FileHash. Lets tests simulate a corrupted copy.
    .PARAMETER LogFile
        Operation log; defaults to the standard data log.
    .OUTPUTS
        PSCustomObject: Success, Method (SameDrive | CrossDriveVerified |
        Refused | Failed), Source, Destination (final path or $null),
        Hash (verified SHA256 for files), SourceRecycled [bool], Error.
    .NOTES
        Safety: cross-drive = copy, SHA256(source) vs SHA256(copy) for every
        file, and ONLY on a full match is the original sent to the Recycle
        Bin (never permanently deleted). On any mismatch the original stays
        untouched, the bad copy is sent to the Recycle Bin, and Success is
        $false with a clear Arabic Error. Same-drive is a direct rename,
        exactly like Move-Safe in v3.1.2.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$DestinationDir,
        [switch]$ForceCrossDrive,
        [scriptblock]$HashProvider,
        [string]$LogFile
    )
    $result = [PSCustomObject]@{
        Success = $false; Method = 'Failed'; Source = $Source
        Destination = $null; Hash = $null; SourceRecycled = $false; Error = ''
    }
    if (Test-MizoProtectedPath -Path $Source) {
        $result.Method = 'Refused'
        $result.Error = 'المسار ده محمي (نظام أو برامج) ومش هيتنقل: ' + $Source
        return $result
    }
    if (-not (Test-Path -LiteralPath $Source)) {
        $result.Error = 'المصدر مش موجود: ' + $Source
        return $result
    }
    if (-not (Test-Path -LiteralPath $DestinationDir)) {
        New-Item -ItemType Directory -Path $DestinationDir -Force | Out-Null
    }
    $dest = Get-MizoUniqueDest -Dest (Join-Path $DestinationDir (Split-Path $Source -Leaf))

    $srcRoot = [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($Source))
    $dstRoot = [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($DestinationDir))
    $crossDrive = $ForceCrossDrive -or ($srcRoot -ine $dstRoot)

    if (-not $crossDrive) {
        try {
            Move-Item -LiteralPath $Source -Destination $dest -ErrorAction Stop
            $result.Success = $true
            $result.Method = 'SameDrive'
            $result.Destination = $dest
            Write-MizoLog -Text ('MOVE: ' + $Source + ' -> ' + $dest) -LogFile $LogFile
            return $result
        } catch {
            $result.Error = 'النقل فشل: ' + $_.Exception.Message
            return $result
        }
    }

    # Cross-drive: copy -> verify every file -> recycle the original.
    $hashOf = {
        param($p)
        if ($HashProvider) { return ([string](& $HashProvider $p)).ToLowerInvariant() }
        return (Get-MizoSha256 -Path $p)
    }
    try {
        Copy-Item -LiteralPath $Source -Destination $dest -Recurse -Force -ErrorAction Stop
    } catch {
        $result.Error = 'النسخ لقرص تاني فشل والأصل زي ما هو: ' + $_.Exception.Message
        return $result
    }
    $mismatch = $null
    $fileHash = $null
    try {
        if (Test-Path -LiteralPath $Source -PathType Container) {
            $srcFiles = @(Get-ChildItem -LiteralPath $Source -Recurse -File -Force -ErrorAction SilentlyContinue)
            foreach ($f in $srcFiles) {
                $rel = $f.FullName.Substring($Source.TrimEnd('\', '/').Length)
                $copyPath = $dest + $rel
                if (-not (Test-Path -LiteralPath $copyPath)) { $mismatch = $f.FullName; break }
                if ((& $hashOf $f.FullName) -ne (& $hashOf $copyPath)) { $mismatch = $f.FullName; break }
            }
            $copyCount = @(Get-ChildItem -LiteralPath $dest -Recurse -File -Force -ErrorAction SilentlyContinue).Count
            if (-not $mismatch -and $copyCount -ne $srcFiles.Count) { $mismatch = $Source }
        } else {
            $srcHash = & $hashOf $Source
            $dstHash = & $hashOf $dest
            $fileHash = $srcHash
            if ($srcHash -ne $dstHash) { $mismatch = $Source }
        }
    } catch {
        $mismatch = $Source
        $result.Error = 'التحقق بالبصمة فشل والأصل زي ما هو: ' + $_.Exception.Message
    }
    if ($mismatch) {
        if (-not $result.Error) {
            $result.Error = 'بصمة النسخة مش مطابقة للأصل، فالأصل فضل مكانه ومتحذفش. الملف المختلف: ' + $mismatch
        }
        [void](Send-MizoToRecycleBin -Path $dest)
        Write-MizoLog -Text ('MOVE REFUSED hash mismatch, original kept: ' + $Source + ' -> ' + $dest) -LogFile $LogFile
        return $result
    }
    $result.Hash = $fileHash
    $recycled = Send-MizoToRecycleBin -Path $Source
    $result.SourceRecycled = [bool]$recycled
    $result.Destination = $dest
    $result.Method = 'CrossDriveVerified'
    if ($recycled) {
        $result.Success = $true
        Write-MizoLog -Text ('MOVE (verified copy, original to recycle bin): ' + $Source + ' -> ' + $dest) -LogFile $LogFile
    } else {
        # Copy is verified and in place; original also remains. That is a
        # duplicate, never data loss - report it plainly.
        $result.Success = $false
        $result.Error = 'النسخة اتنقلت واتحقق منها، بس معرفتش أبعت الأصل لسلة المحذوفات فهو لسه مكانه: ' + $Source
        Write-MizoLog -Text ('MOVE copy verified but original NOT recycled: ' + $Source + ' -> ' + $dest) -LogFile $LogFile
    }
    return $result
}

# ---------------------------------------------------------------------------
# Execute an approved plan
# ---------------------------------------------------------------------------

function Invoke-MizoExecute {
    <#
    .SYNOPSIS
        Executes exactly the approved action list - nothing more, nothing less.
    .PARAMETER Actions
        Actions to run (temp/cache/recycle/backup/moveD/move). Convert scan
        proposals with New-MizoAction -Type $p.Action -Source $p.Path
        -Destination $p.Destination -Size $p.Size.
    .PARAMETER Approval
        Approval from New-MizoApproval for THIS list. Verified first; any
        difference aborts before anything runs.
    .PARAMETER RecycleBinApproval
        Separate approval covering ONLY the recycle action(s), required when
        the plan empties the Recycle Bin (the one permanent deletion).
        Must be a different approval object than -Approval.
    .PARAMETER Paths
        Path set from Get-MizoPaths (log + last-move locations).
    .OUTPUTS
        PSCustomObject: Success [bool], Error (Arabic, '' on success),
        Done, Failed, Results [{Type, Source, Destination, Success, Error}],
        MovePairs [{From, To}], LastMoveFile.
    .NOTES
        Safety: approval fingerprint mismatch = zero actions executed.
        temp/cache go to the Recycle Bin only; backup/moveD/move use
        Invoke-MizoMoveVerified; protected paths are refused per action.
        Successful moves are saved to data\last-move.json (v3.1.2 format)
        for Invoke-MizoUndo, and every step is logged.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][array]$Actions,
        [Parameter(Mandatory = $true)]$Approval,
        $RecycleBinApproval,
        $Paths
    )
    if ($null -eq $Paths) { $Paths = Get-MizoPaths }
    $normalised = @($Actions | ForEach-Object {
        New-MizoAction -Type ([string](Get-MizoProp $_ 'Type' (Get-MizoProp $_ 'Action' ''))) `
            -Source ([string](Get-MizoProp $_ 'Source' (Get-MizoProp $_ 'Path' ''))) `
            -Destination ([string](Get-MizoProp $_ 'Destination' '')) `
            -Size ([long](Get-MizoProp $_ 'Size' 0))
    })
    $outcome = [PSCustomObject]@{
        Success = $false; Error = ''; Done = 0; Failed = 0
        Results = @(); MovePairs = @(); LastMoveFile = $Paths.LastMoveFile
    }
    if ($normalised.Count -eq 0) {
        $outcome.Error = 'مفيش إجراءات للتنفيذ.'
        return $outcome
    }
    $check = Test-MizoApproval -Approval $Approval -Actions $normalised
    if (-not $check.Valid) {
        $outcome.Error = $check.Reason
        Write-MizoLog -Text ('EXECUTE refused: approval mismatch (' + $check.ApprovalId + ')') -LogFile $Paths.LogFile
        return $outcome
    }
    $recycleActions = @($normalised | Where-Object { $_.Type -eq 'recycle' })
    if ($recycleActions.Count -gt 0) {
        if ($null -eq $RecycleBinApproval) {
            $outcome.Error = 'تفريغ سلة المحذوفات مسح نهائي ومحتاج موافقة منفصلة مرتبطة بيه لوحده. التنفيذ وقف ومفيش حاجة اتنفذت.'
            return $outcome
        }
        if ([string](Get-MizoProp $RecycleBinApproval 'Id' '') -eq [string](Get-MizoProp $Approval 'Id' '')) {
            $outcome.Error = 'موافقة تفريغ السلة لازم تكون منفصلة عن موافقة التنفيذ العامة. التنفيذ وقف.'
            return $outcome
        }
        $recycleCheck = Test-MizoApproval -Approval $RecycleBinApproval -Actions $recycleActions
        if (-not $recycleCheck.Valid) {
            $outcome.Error = 'موافقة تفريغ السلة مش مطابقة: ' + $recycleCheck.Reason
            return $outcome
        }
    }

    $results = @()
    $movePairs = New-Object System.Collections.ArrayList
    foreach ($action in $normalised) {
        $ok = $false
        $err = ''
        $finalDest = $action.Destination
        switch ($action.Type) {
            'temp' {
                if (Test-MizoProtectedPath -Path $action.Source) {
                    $err = 'مسار محمي، اترفض.'
                } else {
                    $cutoff = (Get-Date).AddDays(-1)
                    Get-ChildItem -LiteralPath $action.Source -Recurse -File -Force -ErrorAction SilentlyContinue |
                        Where-Object { $_.LastWriteTime -lt $cutoff } | ForEach-Object {
                            if (Send-MizoToRecycleBin -Path $_.FullName) { $ok = $true }
                        }
                    Write-MizoLog -Text 'TEMP cleaned to recycle bin' -LogFile $Paths.LogFile
                }
            }
            'cache' {
                if (Test-MizoProtectedPath -Path $action.Source) {
                    $err = 'مسار محمي، اترفض.'
                } else {
                    Get-ChildItem -LiteralPath $action.Source -Force -ErrorAction SilentlyContinue | ForEach-Object {
                        if (Send-MizoToRecycleBin -Path $_.FullName) { $ok = $true }
                    }
                    Write-MizoLog -Text ('CACHE cleaned to recycle bin: ' + $action.Source) -LogFile $Paths.LogFile
                }
            }
            'recycle' {
                $ok = Clear-MizoRecycleBinInternal
                if ($ok) {
                    Write-MizoLog -Text 'RECYCLE BIN emptied by user confirmation' -LogFile $Paths.LogFile
                } else {
                    $err = 'تفريغ السلة فشل.'
                }
            }
            { $_ -in @('backup', 'moveD', 'move') } {
                if ([string]::IsNullOrWhiteSpace($action.Destination)) {
                    $err = 'مفيش وجهة محددة للنقل، اترفض.'
                } else {
                    $moved = Invoke-MizoMoveVerified -Source $action.Source `
                        -DestinationDir $action.Destination -LogFile $Paths.LogFile
                    $ok = $moved.Success
                    $err = $moved.Error
                    $finalDest = $moved.Destination
                    if ($moved.Destination) {
                        [void]$movePairs.Add([PSCustomObject]@{ From = $action.Source; To = $moved.Destination })
                    }
                }
            }
            default {
                $err = 'نوع إجراء غير معروف: ' + $action.Type
            }
        }
        if ($ok) { $outcome.Done++ } else { $outcome.Failed++ }
        $results += [PSCustomObject]@{
            Type = $action.Type; Source = $action.Source; Destination = $finalDest
            Success = [bool]$ok; Error = $err
        }
    }
    if ($movePairs.Count -gt 0) {
        $dir = Split-Path $Paths.LastMoveFile -Parent
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        # Same {From,To} array format as v3.1.2; -InputObject keeps it an
        # array even for a single pair (v3.1.2 could write a lone object).
        ConvertTo-Json -InputObject @($movePairs) -Depth 4 |
            Set-Content -LiteralPath $Paths.LastMoveFile -Encoding UTF8
    }
    $outcome.Results = $results
    $outcome.MovePairs = @($movePairs)
    $outcome.Success = ($outcome.Failed -eq 0)
    Write-MizoLog -Text ('EXECUTE done=' + $outcome.Done + ' failed=' + $outcome.Failed) -LogFile $Paths.LogFile
    return $outcome
}

function Get-MizoUndoPlan {
    <#
    .SYNOPSIS
        Builds the action list that would undo the last recorded move.
    .PARAMETER Paths
        Path set from Get-MizoPaths (last-move location).
    .OUTPUTS
        PSCustomObject: HasPlan [bool], Pairs [{From, To}],
        Actions [undo actions to show the user and approve].
    .NOTES
        Safety: read-only. Show Actions to the user, create an approval
        from them, then call Invoke-MizoUndo with that approval.
    #>
    [CmdletBinding()]
    param($Paths)
    if ($null -eq $Paths) { $Paths = Get-MizoPaths }
    if (-not (Test-Path -LiteralPath $Paths.LastMoveFile)) {
        return [PSCustomObject]@{ HasPlan = $false; Pairs = @(); Actions = @() }
    }
    try {
        $pairs = @(Get-Content -LiteralPath $Paths.LastMoveFile -Raw -Encoding UTF8 | ConvertFrom-Json)
    } catch {
        return [PSCustomObject]@{ HasPlan = $false; Pairs = @(); Actions = @() }
    }
    $actions = @()
    foreach ($p in $pairs) {
        $size = [long]0
        if (Test-Path -LiteralPath $p.To -PathType Leaf) {
            $size = [long](Get-Item -LiteralPath $p.To -Force).Length
        } elseif (Test-Path -LiteralPath $p.To) {
            $size = Get-MizoFolderSize -Path $p.To
        }
        $actions += New-MizoAction -Type 'undo' -Source ([string]$p.To) `
            -Destination (Split-Path ([string]$p.From) -Parent) -Size $size
    }
    return [PSCustomObject]@{ HasPlan = ($pairs.Count -gt 0); Pairs = $pairs; Actions = $actions }
}

function Invoke-MizoUndo {
    <#
    .SYNOPSIS
        Moves the last recorded move back to its original places.
    .PARAMETER Approval
        Approval created from (Get-MizoUndoPlan).Actions. Verified against
        the plan re-read from data\last-move.json; a changed file aborts.
    .PARAMETER Paths
        Path set from Get-MizoPaths.
    .OUTPUTS
        PSCustomObject: Success, Error, Done, Failed, Results.
    .NOTES
        Safety: same verified-move rules as execution; name collisions get
        the "name (1)" treatment instead of overwriting anything.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Approval,
        $Paths
    )
    if ($null -eq $Paths) { $Paths = Get-MizoPaths }
    $outcome = [PSCustomObject]@{ Success = $false; Error = ''; Done = 0; Failed = 0; Results = @() }
    $plan = Get-MizoUndoPlan -Paths $Paths
    if (-not $plan.HasPlan) {
        $outcome.Error = 'مفيش عملية نقل سابقة أتراجع عنها.'
        return $outcome
    }
    $check = Test-MizoApproval -Approval $Approval -Actions $plan.Actions
    if (-not $check.Valid) {
        $outcome.Error = $check.Reason
        return $outcome
    }
    $results = @()
    foreach ($action in $plan.Actions) {
        if (Test-Path -LiteralPath $action.Source) {
            $moved = Invoke-MizoMoveVerified -Source $action.Source `
                -DestinationDir $action.Destination -LogFile $Paths.LogFile
            if ($moved.Success) { $outcome.Done++ } else { $outcome.Failed++ }
            $results += [PSCustomObject]@{
                Type = 'undo'; Source = $action.Source; Destination = $moved.Destination
                Success = [bool]$moved.Success; Error = $moved.Error
            }
        } else {
            $outcome.Failed++
            $results += [PSCustomObject]@{
                Type = 'undo'; Source = $action.Source; Destination = $null
                Success = $false; Error = 'الملف مش موجود في مكانه المنقول ليه.'
            }
        }
    }
    $outcome.Results = $results
    $outcome.Success = ($outcome.Failed -eq 0)
    Write-MizoLog -Text ('UNDO moved back ' + $outcome.Done) -LogFile $Paths.LogFile
    return $outcome
}

# ---------------------------------------------------------------------------
# Updates: check -> approve -> download -> SHA256 -> backup -> swap -> rollback
# ---------------------------------------------------------------------------

function Test-MizoUpdate {
    <#
    .SYNOPSIS
        Checks whether a newer version exists. Never installs anything.
    .PARAMETER ManifestUrl
        https URL of manifest.json. Defaults to Get-MizoManifestUrl.
    .PARAMETER ManifestPath
        Local manifest.json file instead of a URL (tests / offline check).
    .PARAMETER Manifest
        Already-parsed manifest object instead of fetching one.
    .PARAMETER CurrentVersion
        Defaults to app\version.txt, else '3.1.2'.
    .PARAMETER Settings
        Settings object for the declined-version check; loaded when omitted.
    .PARAMETER Paths
        Path set from Get-MizoPaths.
    .PARAMETER RecordCheck
        Also stamp settings.lastUpdateCheck and save (v3.1.2 did this on
        every check). Off by default so the check stays pure/read-only.
    .OUTPUTS
        PSCustomObject: UpdateAvailable, CurrentVersion, RemoteVersion,
        Notes, Manifest, Declined [bool], Reason (Arabic).
    .NOTES
        Safety: https-only for remote manifests; unparsable versions and
        fetch failures report UpdateAvailable=$false with a clear Reason.
        A version the user declined reports Declined=$true (the caller
        decides whether a manual check overrides that, as v3.1.2 did).
    #>
    [CmdletBinding()]
    param(
        [string]$ManifestUrl,
        [string]$ManifestPath,
        $Manifest,
        [string]$CurrentVersion,
        $Settings,
        $Paths,
        [switch]$RecordCheck
    )
    if ($null -eq $Paths) { $Paths = Get-MizoPaths }
    if ($null -eq $Settings) { $Settings = Get-MizoSettings -SettingsFile $Paths.SettingsFile }
    if ([string]::IsNullOrWhiteSpace($CurrentVersion)) {
        $CurrentVersion = '3.1.2'
        $versionFile = Join-Path $Paths.AppDir 'version.txt'
        if (Test-Path -LiteralPath $versionFile) {
            $v = (Get-Content -LiteralPath $versionFile -Raw -Encoding UTF8).Trim()
            if ($v) { $CurrentVersion = $v }
        }
    }
    $result = [PSCustomObject]@{
        UpdateAvailable = $false; CurrentVersion = $CurrentVersion
        RemoteVersion = ''; Notes = ''; Manifest = $null
        Declined = $false; Reason = ''
    }
    $manifest = $Manifest
    if ($null -eq $manifest -and -not [string]::IsNullOrWhiteSpace($ManifestPath)) {
        try {
            $manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
        } catch {
            $result.Reason = 'ملف التحديثات المحلي شكله غلط.'
            return $result
        }
    }
    if ($null -eq $manifest) {
        if ([string]::IsNullOrWhiteSpace($ManifestUrl)) {
            $ManifestUrl = Get-MizoManifestUrl -Settings $Settings -AppDir $Paths.AppDir
        }
        if ([string]::IsNullOrWhiteSpace($ManifestUrl)) {
            $result.Reason = 'رابط التحديثات لسه مش مضبوط في البرنامج.'
            return $result
        }
        if ($ManifestUrl -notlike 'https://*') {
            $result.Reason = 'رابط التحديثات المضبوط مش آمن (لازم https).'
            Write-MizoLog -Text 'UPDATE check refused: manifest url is not https' -LogFile $Paths.LogFile
            return $result
        }
        try {
            $manifest = Invoke-RestMethod -Uri $ManifestUrl -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
        } catch {
            $result.Reason = 'معرفتش أوصل لملف التحديثات. اتأكد من النت وحاول تاني.'
            Write-MizoLog -Text ('UPDATE check failed: ' + $_.Exception.Message) -LogFile $Paths.LogFile
            return $result
        }
    }
    if ($RecordCheck) {
        $Settings.lastUpdateCheck = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        Save-MizoSettings -Settings $Settings -SettingsFile $Paths.SettingsFile
    }
    $remoteText = [string](Get-MizoProp $manifest 'version' '')
    $remote = $null; $current = $null
    try {
        $remote = [version]$remoteText
        $current = [version]$CurrentVersion
    } catch {
        $result.Reason = 'ملف التحديثات شكله غلط.'
        Write-MizoLog -Text 'UPDATE check refused: unparsable version in manifest' -LogFile $Paths.LogFile
        return $result
    }
    $result.RemoteVersion = $remoteText
    $result.Notes = [string](Get-MizoProp $manifest 'notes' '')
    $result.Manifest = $manifest
    if ($remote -le $current) {
        $result.Reason = 'انت على أحدث نسخة (' + $CurrentVersion + ').'
        return $result
    }
    $result.UpdateAvailable = $true
    if ([string](Get-MizoProp $Settings 'declinedVersion' '') -eq $remoteText) {
        $result.Declined = $true
        $result.Reason = 'في تحديث ' + $remoteText + ' وانت أجلته قبل كده.'
    } else {
        $result.Reason = 'في تحديث جديد: ' + $remoteText
    }
    return $result
}

function Invoke-MizoUpdateInstall {
    <#
    .SYNOPSIS
        Downloads, verifies, backs up and installs an approved update.
    .PARAMETER Manifest
        Manifest object from Test-MizoUpdate (version, zipUrl, sha256, notes).
    .PARAMETER Approval
        Approval for exactly one action:
          New-MizoAction -Type update -Source <zipUrl or local zip path>
                         -Destination <AppDir> -Size 0
        No approval (or a mismatched one) = nothing is downloaded.
    .PARAMETER Paths
        Path set from Get-MizoPaths.
    .PARAMETER LocalZipPath
        Install from a local zip instead of downloading (test scenario).
        The SHA256 check still applies; https is not required for a file
        the caller already has on disk.
    .PARAMETER PrepareOnly
        Stop after download+verify+stage+backup and writing the updater
        script; do not launch it. For tests and for an Agent that wants to
        launch the swap itself after closing the UI.
    .PARAMETER CurrentVersion
        Defaults to app\version.txt, else '3.1.2' (used in backup naming).
    .OUTPUTS
        PSCustomObject: Success, Stage (Refused|Download|Verify|Extract|
        Validate|Backup|Prepared|Launched), Error (Arabic), NewVersion,
        ZipPath, StagingDir, BackupDir, UpdaterPath.
    .NOTES
        Safety: NO silent update - approval first, https-only download,
        SHA256 of the package verified BEFORE extraction (mismatch sends
        the zip to the Recycle Bin and stops), staged package validated
        (required files + version.txt match), current app\ backed up to
        backup\app-<version>-<stamp> before any swap, data\ never touched.
        The swap itself runs in a separate hidden updater (as v3.1.2) that
        waits for the caller to close, copies staging over app\, verifies
        the installed version, rolls back from the backup on failure, and
        relaunches. The core updater logs instead of showing dialogs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)]$Approval,
        $Paths,
        [string]$LocalZipPath,
        [switch]$PrepareOnly,
        [string]$CurrentVersion
    )
    if ($null -eq $Paths) { $Paths = Get-MizoPaths }
    if ([string]::IsNullOrWhiteSpace($CurrentVersion)) {
        $CurrentVersion = '3.1.2'
        $versionFile = Join-Path $Paths.AppDir 'version.txt'
        if (Test-Path -LiteralPath $versionFile) {
            $v = (Get-Content -LiteralPath $versionFile -Raw -Encoding UTF8).Trim()
            if ($v) { $CurrentVersion = $v }
        }
    }
    $newVersion = [string](Get-MizoProp $Manifest 'version' '')
    $zipUrl = [string](Get-MizoProp $Manifest 'zipUrl' '')
    $expectedHash = ([string](Get-MizoProp $Manifest 'sha256' '')).Trim().ToLowerInvariant()
    $result = [PSCustomObject]@{
        Success = $false; Stage = 'Refused'; Error = ''; NewVersion = $newVersion
        ZipPath = $null; StagingDir = $null; BackupDir = $null; UpdaterPath = $null
    }
    $approvalSource = $zipUrl
    if (-not [string]::IsNullOrWhiteSpace($LocalZipPath)) { $approvalSource = $LocalZipPath }
    $expectedAction = New-MizoAction -Type 'update' -Source $approvalSource `
        -Destination $Paths.AppDir -Size 0
    $check = Test-MizoApproval -Approval $Approval -Actions @($expectedAction)
    if (-not $check.Valid) {
        $result.Error = 'مفيش موافقة مطابقة على التحديث ده، فمفيش حاجة اتنزلت. ' + $check.Reason
        Write-MizoLog -Text 'UPDATE refused: approval mismatch' -LogFile $Paths.LogFile
        return $result
    }
    if ([string]::IsNullOrWhiteSpace($LocalZipPath) -and $zipUrl -notlike 'https://*') {
        $result.Error = 'رابط التحديث مش آمن (لازم يبدأ بـ https). وقفت التحديث، كلم ميزو.'
        Write-MizoLog -Text 'UPDATE refused: zipUrl is not https' -LogFile $Paths.LogFile
        return $result
    }
    if ($expectedHash -notmatch '^[0-9a-f]{64}$') {
        $result.Error = 'بصمة التحديث ناقصة أو غلط. وقفت التحديث، كلم ميزو.'
        Write-MizoLog -Text 'UPDATE refused: bad sha256 in manifest' -LogFile $Paths.LogFile
        return $result
    }
    foreach ($d in @($Paths.DataDir, $Paths.AppBackupDir, $Paths.UpdatesDir)) {
        if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    }

    # Download (or copy the local package) into data\updates
    $result.Stage = 'Download'
    $zipPath = Join-Path $Paths.UpdatesDir ('mizo-organizer-' + $newVersion + '.zip')
    try {
        if (-not [string]::IsNullOrWhiteSpace($LocalZipPath)) {
            Copy-Item -LiteralPath $LocalZipPath -Destination $zipPath -Force -ErrorAction Stop
        } else {
            Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
        }
    } catch {
        $result.Error = 'التنزيل فشل. اتأكد من النت وحاول تاني، والبرنامج زي ما هو متغيرش.'
        Write-MizoLog -Text ('UPDATE download failed: ' + $_.Exception.Message) -LogFile $Paths.LogFile
        return $result
    }
    $result.ZipPath = $zipPath

    # Verify SHA256 BEFORE extracting anything
    $result.Stage = 'Verify'
    $actualHash = Get-MizoSha256 -Path $zipPath
    if ($actualHash -ne $expectedHash) {
        [void](Send-MizoToRecycleBin -Path $zipPath)
        $result.Error = 'بصمة الملف المنزّل مش مطابقة، يعني الملف مش سليم أو اتلعب فيه. وقفت التحديث والبرنامج زي ما هو. كلم ميزو.'
        Write-MizoLog -Text 'UPDATE refused: sha256 mismatch, downloaded file sent to recycle bin' -LogFile $Paths.LogFile
        return $result
    }

    # Extract to staging and validate the package contents
    $result.Stage = 'Extract'
    $stagingDir = Join-Path $Paths.UpdatesDir ('staging-' + $newVersion)
    if (Test-Path -LiteralPath $stagingDir) { [void](Send-MizoToRecycleBin -Path $stagingDir) }
    try {
        Expand-Archive -LiteralPath $zipPath -DestinationPath $stagingDir -Force -ErrorAction Stop
    } catch {
        $result.Error = 'فك ضغط التحديث فشل. البرنامج زي ما هو متغيرش، كلم ميزو.'
        Write-MizoLog -Text ('UPDATE extract failed: ' + $_.Exception.Message) -LogFile $Paths.LogFile
        return $result
    }
    $result.StagingDir = $stagingDir
    $result.Stage = 'Validate'
    $stagedVersion = ''
    $stagedVersionFile = Join-Path $stagingDir 'version.txt'
    if (Test-Path -LiteralPath $stagedVersionFile) {
        $stagedVersion = (Get-Content -LiteralPath $stagedVersionFile -Raw -Encoding UTF8).Trim()
    }
    $required = @('mizo-organizer.ps1', 'launcher.ps1', 'open-organizer.vbs')
    $missing = @($required | Where-Object { -not (Test-Path -LiteralPath (Join-Path $stagingDir $_)) })
    if ($missing.Count -gt 0 -or $stagedVersion -ne $newVersion) {
        $result.Error = 'حزمة التحديث ناقصة أو إصدارها مش مطابق. وقفت التحديث والبرنامج زي ما هو، كلم ميزو.'
        Write-MizoLog -Text 'UPDATE refused: staging validation failed' -LogFile $Paths.LogFile
        return $result
    }

    # Backup the current program before any swap; data\ is never touched.
    $result.Stage = 'Backup'
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backupDir = Join-Path $Paths.AppBackupDir ('app-' + $CurrentVersion + '-' + $stamp)
    try {
        if (Test-Path -LiteralPath $Paths.AppDir) {
            Copy-Item -LiteralPath $Paths.AppDir -Destination $backupDir -Recurse -Force -ErrorAction Stop
        } else {
            New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
        }
    } catch {
        $result.Error = 'معرفتش أعمل نسخة احتياطية من البرنامج الحالي، فوقف التحديث عشان سلامتك. كلم ميزو.'
        Write-MizoLog -Text ('UPDATE refused: backup failed: ' + $_.Exception.Message) -LogFile $Paths.LogFile
        return $result
    }
    $result.BackupDir = $backupDir
    Write-MizoLog -Text ('UPDATE approved by user: ' + $CurrentVersion + ' -> ' + $newVersion + ', backup at ' + $backupDir) -LogFile $Paths.LogFile

    # Separate updater: waits for the caller to close, swaps app\ only,
    # verifies, rolls back on failure, relaunches. Logs only, no UI.
    $updaterPath = Join-Path $Paths.UpdatesDir 'apply-update.ps1'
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
function Write-UpdateLog([string]$Text) {
    $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $Text
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
}
try { Wait-Process -Id $MainPid -Timeout 30 -ErrorAction SilentlyContinue } catch { }
Start-Sleep -Seconds 1
$ok = $false
try {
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
} else {
    try {
        Copy-Item -Path (Join-Path $BackupDir '*') -Destination $AppDir -Recurse -Force -ErrorAction Stop
        Write-UpdateLog 'UPDATE rolled back to previous version'
    } catch {
        Write-UpdateLog ('UPDATE rollback failed: ' + $_.Exception.Message)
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
}
Start-Sleep -Seconds 3
'@
    Set-Content -LiteralPath $updaterPath -Value $updaterCode -Encoding UTF8
    $result.UpdaterPath = $updaterPath
    $result.Stage = 'Prepared'
    $result.Success = $true

    if ($PrepareOnly) { return $result }
    if (-not (Test-MizoWindows)) {
        $result.Success = $false
        $result.Error = 'التحديث اتجهز واتحقق منه، بس التثبيت الفعلي بيتم على ويندوز بس.'
        return $result
    }
    try {
        $vbsFile = Join-Path $Paths.AppDir 'open-organizer.vbs'
        $wscriptExe = Join-Path $env:SystemRoot 'System32\wscript.exe'
        $updaterArgs = @(
            '-AppDir', ('"' + $Paths.AppDir + '"'),
            '-StagingDir', ('"' + $stagingDir + '"'),
            '-BackupDir', ('"' + $backupDir + '"'),
            '-ExpectedVersion', $newVersion,
            '-LogFile', ('"' + $Paths.LogFile + '"'),
            '-MainPid', $PID
        )
        if ((Test-Path -LiteralPath $vbsFile) -and (Test-Path -LiteralPath $wscriptExe)) {
            Start-Process $wscriptExe -ArgumentList (@(('"' + $vbsFile + '"'), '-RunScript', ('"' + $updaterPath + '"')) + $updaterArgs)
        } else {
            Start-Process powershell -ArgumentList (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', ('"' + $updaterPath + '"')) + $updaterArgs)
        }
        $result.Stage = 'Launched'
    } catch {
        $result.Success = $false
        $result.Error = 'معرفتش أشغّل مثبّت التحديث، والبرنامج زي ما هو. كلم ميزو.'
        Write-MizoLog -Text ('UPDATE updater launch failed: ' + $_.Exception.Message) -LogFile $Paths.LogFile
    }
    return $result
}

Export-ModuleMember -Function @(
    'Get-MizoPaths',
    'Write-MizoLog',
    'Format-MizoSize',
    'Get-MizoFolderSize',
    'Test-MizoProtectedPath',
    'Get-MizoDriveInfo',
    'Get-MizoSettings',
    'Save-MizoSettings',
    'Get-MizoManifestUrl',
    'New-MizoAction',
    'New-MizoApproval',
    'Test-MizoApproval',
    'Get-MizoDuplicates',
    'Get-MizoSteamGames',
    'Get-MizoPlayGamesInfo',
    'Invoke-MizoScan',
    'Invoke-MizoMoveVerified',
    'Invoke-MizoExecute',
    'Get-MizoUndoPlan',
    'Invoke-MizoUndo',
    'Test-MizoUpdate',
    'Invoke-MizoUpdateInstall'
)
