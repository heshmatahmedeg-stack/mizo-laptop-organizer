<#
.SYNOPSIS
    MizoOrganizer.Core - headless core logic for Mizo Laptop Organizer.
.DESCRIPTION
    Extracted from mizo-organizer.ps1 v3.1.2 (1526 lines; that source is
    NOT yet published to the user's device, which runs v3.1.1 - v3.1.2 is
    not the stable/installed version). This module contains
    ONLY logic: no UI framework, no message boxes, no UI controls, no prompts.
    Every public function returns structured data (PSCustomObject / arrays) so
    any front end (the existing UI, or a future Windows Agent) can
    present it and collect the user's decision itself.

    Behaviour and data formats are preserved from the v3.1.2 source
    (see docs/BEHAVIOR-COMPARISON.md for every deliberate difference):
      * Install root  : derived from the app folder like the old program
                        (parent of app\), or %LOCALAPPDATA%\MizoOrganizer
                        by default in Get-MizoPaths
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

    Target: Windows 11, Windows PowerShell 5.1 (what the old program runs
    on) and PowerShell 7 on Windows. It is NOT verified on Linux/macOS and
    makes no claim to run there; Windows-only facilities (Recycle Bin,
    registry, COM) are guarded so they report failure instead of deleting.
.NOTES
    Development branch only. This module is not wired into the program on
    the user's device (v3.1.1) and does not change its behaviour.
#>

Set-StrictMode -Version Latest

$script:MizoCoreVersion = 'core-dev (extracted from unpublished 3.1.2 source)'
# Approvals are single-use, and consumption is PERSISTED on disk
# (data\consumed-approvals.log under the install root, append-only) so
# single-use survives a restart. This hashtable is only an in-session
# cache of store keys already seen/written; the disk store is the
# authority, and an unreadable/unwritable store refuses the operation
# before it runs (fail closed, never 'not consumed' by default).
$script:MizoConsumedApprovals = @{}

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


function Initialize-MizoNative {
    if ('MizoNative.Paths' -as [type]) { return $true }
    if (-not (Test-MizoWindows)) { return $false }
    try {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace MizoNative {
    public static class Paths {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint GetLongPathNameW(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool GetVolumePathNameW(string lpszFileName, StringBuilder lpszVolumePathName, uint cchBufferLength);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool GetVolumeNameForVolumeMountPointW(string lpszVolumeMountPoint, StringBuilder lpszVolumeName, uint cchBufferLength);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetFileInformationByHandle(IntPtr hFile, out ByHandleFileInformation lpFileInformation);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint QueryDosDeviceW(string lpDeviceName, StringBuilder lpTargetPath, uint ucchMax);
        [StructLayout(LayoutKind.Sequential)]
        public struct FileTime { public uint Low; public uint High; }
        [StructLayout(LayoutKind.Sequential)]
        public struct ByHandleFileInformation {
            public uint FileAttributes;
            public FileTime CreationTime;
            public FileTime LastAccessTime;
            public FileTime LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }
    }
}
"@ -ErrorAction Stop
        return $true
    } catch { return $false }
}


function Join-MizoPathString {
    # Pure string path join. Join-Path fails (returns $null) for a drive
    # letter that does not exist as a PSDrive - exactly the SUBST-alias
    # letters (X:, Y:) this module must judge BEFORE resolving them - so
    # canonicalisation must never use Join-Path.
    param([AllowEmptyString()][string]$Parent, [AllowEmptyString()][string]$Child)
    if ([string]::IsNullOrEmpty($Parent)) { return $Child }
    if ([string]::IsNullOrEmpty($Child)) { return $Parent }
    if ($Parent.EndsWith('\') -or $Parent.EndsWith('/')) { return $Parent + $Child }
    return $Parent + '\' + $Child
}

function Get-MizoLongPath {
    param([string]$Path)
    if (-not (Initialize-MizoNative)) { return $Path }
    try {
        $sb = New-Object Text.StringBuilder 32768
        $len = [MizoNative.Paths]::GetLongPathNameW($Path, $sb, [uint32]$sb.Capacity)
        if ($len -gt 0 -and $len -lt $sb.Capacity) { return $sb.ToString() }
    } catch { }
    return $Path
}

function Resolve-MizoReparsePath {
    # Resolves junction/symlink/mount-point ancestors to their real target.
    # Returns $null when a reparse point cannot be resolved (unknown = unsafe).
    param([Parameter(Mandatory = $true)][string]$FullPath)
    $current = $FullPath
    for ($hop = 0; $hop -lt 16; $hop++) {
        $root = [IO.Path]::GetPathRoot($current)
        if ([string]::IsNullOrEmpty($root)) { return $null }
        $rest = $current.Substring($root.Length)
        $parts = @($rest.Split('\') | Where-Object { $_ -ne '' })
        $built = $root
        $restarted = $false
        for ($i = 0; $i -lt $parts.Count; $i++) {
            $built = Join-MizoPathString $built $parts[$i]
            $item = Get-Item -LiteralPath $built -Force -ErrorAction SilentlyContinue
            if ($null -eq $item) { break }
            if (([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -eq 0) { continue }
            $target = $null
            try { $target = @($item.Target) | Select-Object -First 1 } catch { }
            if ([string]::IsNullOrWhiteSpace([string]$target)) {
                # OneDrive cloud placeholders carry the reparse attribute
                # with no link target and no LinkType: they are the file
                # itself, not a redirection. A real junction/symlink with
                # an unreadable target stays fail-closed ($null).
                $linkType = $null
                try { $linkType = $item.LinkType } catch { }
                if ([string]::IsNullOrWhiteSpace([string]$linkType)) { continue }
                return $null
            }
            $target = ([string]$target).Replace('/', '\')
            if ($target.StartsWith('\??\')) { $target = $target.Substring(4) }
            if ($target -match '^[A-Za-z]:[^\\]') { return $null }
            if (-not [IO.Path]::IsPathRooted($target)) {
                $target = Join-MizoPathString (Split-Path $built -Parent) $target
            }
            # A reparse point whose target is itself (OneDrive Desktop
            # redirection) is not a hop: continue instead of looping.
            try {
                if ([IO.Path]::GetFullPath($target).TrimEnd('\') -ieq $built.TrimEnd('\')) { continue }
            } catch { }
            $remaining = @()
            if ($i + 1 -lt $parts.Count) { $remaining = $parts[($i + 1)..($parts.Count - 1)] }
            $current = $target
            foreach ($r in $remaining) { $current = Join-MizoPathString $current $r }
            try { $current = [IO.Path]::GetFullPath($current) } catch { return $null }
            $restarted = $true
            break
        }
        if (-not $restarted) { return $current }
    }
    return $null
}

function ConvertTo-MizoCanonicalPath {
    # Absolute, normalised form of a path, or $null when the path is
    # ambiguous/unsafe to interpret: drive-relative (C:Windows), rooted
    # without a drive (\Windows), alternate data stream (file:stream),
    # unresolved %ENV% variable, or an unresolvable reparse point.
    # Relative paths resolve against the current location. Environment
    # variables, ~, \\?\ prefixes, forward slashes, . and .. segments,
    # trailing dots/spaces per component and 8.3 short names are all
    # normalised, and junction/symlink ancestors resolve to their target
    # (unless -NoReparseResolve, for lexical inside/outside checks).
    param(
        [AllowEmptyString()][string]$Path,
        [switch]$NoReparseResolve
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $p = $Path.Trim().Trim('"')
    if ($p -match '%[^%]+%') {
        $p = [Environment]::ExpandEnvironmentVariables($p)
        if ($p -match '%[^%]+%') { return $null }
    }
    if ($p -eq '~' -or $p.StartsWith('~\') -or $p.StartsWith('~/')) {
        if ([string]::IsNullOrWhiteSpace($env:USERPROFILE)) { return $null }
        $p = $env:USERPROFILE + $p.Substring(1)
    }
    $p = $p.Replace('/', '\')
    if ($p.StartsWith('\\?\UNC\')) { $p = '\\' + $p.Substring(8) }
    elseif ($p.StartsWith('\\?\')) { $p = $p.Substring(4) }
    elseif ($p.StartsWith('\\.\')) { $p = $p.Substring(4) }
    if ($p -match '^[A-Za-z]:[^\\]') { return $null }
    if ($p -match '^\\[^\\]') { return $null }
    $afterDrive = $p
    if ($p -match '^[A-Za-z]:\\') { $afterDrive = $p.Substring(2) }
    if ($afterDrive.Contains(':')) { return $null }
    if (-not [IO.Path]::IsPathRooted($p)) {
        $p = Join-MizoPathString (Get-Location).Path $p
    }
    try { $full = [IO.Path]::GetFullPath($p) } catch { return $null }
    $root = [IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrEmpty($root)) { return $null }
    $parts = @($full.Substring($root.Length).Split('\') | Where-Object { $_ -ne '' })
    $clean = @()
    foreach ($part in $parts) {
        $c = $part.TrimEnd('.', ' ')
        if ($c -eq '') { return $null }
        $clean += $c
    }
    $full = $root
    foreach ($c in $clean) { $full = Join-MizoPathString $full $c }
    # Expand 8.3 short names on the longest existing ancestor, then map
    # well-known short aliases for any remaining (non-existing) tail.
    $ancestor = $full
    $tail = @()
    while ($ancestor -and -not (Test-Path -LiteralPath $ancestor)) {
        $tail = @((Split-Path $ancestor -Leaf)) + $tail
        $parent = Split-Path $ancestor -Parent
        if (-not $parent -or $parent -eq $ancestor) { break }
        $ancestor = $parent
    }
    if ($ancestor -and (Test-Path -LiteralPath $ancestor)) {
        $full = Get-MizoLongPath -Path $ancestor
        foreach ($t in $tail) { $full = Join-MizoPathString $full $t }
    }
    $alias = @{
        'progra~1' = 'Program Files'; 'progra~2' = 'Program Files (x86)'
        'docume~1' = 'Documents and Settings'; 'system~1' = 'System Volume Information'
    }
    if ([string]::IsNullOrEmpty($full)) { return $null }
    $root = [IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrEmpty($root)) { return $null }
    $parts = @($full.Substring($root.Length).Split('\') | Where-Object { $_ -ne '' })
    $mapped = $root
    foreach ($part in $parts) {
        $key = $part.ToLowerInvariant()
        if ($alias.ContainsKey($key)) { $part = $alias[$key] }
        elseif ($key -match '^progra~\d$') { $part = 'Program Files' }
        $mapped = Join-MizoPathString $mapped $part
    }
    $full = $mapped
    # A SUBST drive letter is an alias, not a place: resolve it to its real
    # target BEFORE any judgement, in both the reparse-resolved and the
    # lexical form, so X:\System32 with X: => C:\Windows is judged as the
    # system path it really is. Junctions can point at a SUBST drive and a
    # SUBST target can contain a junction, so alternate until stable.
    for ($round = 0; $round -lt 4; $round++) {
        $full = Resolve-MizoSubstPath -FullPath $full
        if ($null -eq $full) { return $null }
        if ($NoReparseResolve) { break }
        $resolved = Resolve-MizoReparsePath -FullPath $full
        if ($null -eq $resolved) { return $null }
        if ($resolved -eq $full) { break }
        $full = $resolved
    }
    $full = Resolve-MizoSubstPath -FullPath $full
    if ($null -eq $full) { return $null }
    while ($full.Length -gt 3 -and $full.EndsWith('\')) { $full = $full.Substring(0, $full.Length - 1) }
    return $full
}

function Test-MizoPathInside {
    # True when Path equals Parent or sits under it (canonical, both forms:
    # reparse-resolved and lexical, so a junction cannot hide nesting).
    param([string]$Path, [string]$Parent)
    foreach ($noResolve in @($false, $true)) {
        $child = ConvertTo-MizoCanonicalPath -Path $Path -NoReparseResolve:$noResolve
        $par = ConvertTo-MizoCanonicalPath -Path $Parent -NoReparseResolve:$noResolve
        if ($null -eq $child -or $null -eq $par) { return $true }
        $c = $child.ToLowerInvariant(); $q = $par.ToLowerInvariant()
        if ($c -eq $q) { return $true }
        if (-not $q.EndsWith('\')) { $q += '\' }
        if ($c.StartsWith($q)) { return $true }
    }
    return $false
}

function Test-MizoPathHasReparse {
    param([string]$Path)
    $full = ConvertTo-MizoCanonicalPath -Path $Path -NoReparseResolve
    if ($null -eq $full) { return $true }
    $root = [IO.Path]::GetPathRoot($full)
    $built = $root
    foreach ($part in @($full.Substring($root.Length).Split('\') | Where-Object { $_ -ne '' })) {
        $built = Join-MizoPathString $built $part
        $item = Get-Item -LiteralPath $built -Force -ErrorAction SilentlyContinue
        if ($null -eq $item) { return $false }
        if (([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) { return $true }
    }
    return $false
}

function Get-MizoSubstDrives {
    # Map of SUBST (DefineDosDevice alias) drive letter -> real target path.
    # Primary source is QueryDosDevice (authoritative, no process spawn):
    # a SUBST drive reports \??\<real path>, a real volume reports
    # \Device\HarddiskVolumeN and is NOT an alias. subst.exe parsing is
    # the fallback when the native call is unavailable.
    $map = @{}
    if (-not (Test-MizoWindows)) { return $map }
    if (Initialize-MizoNative) {
        foreach ($code in 65..90) {
            $letter = [string][char]$code
            try {
                $sb = New-Object Text.StringBuilder 32768
                $len = [MizoNative.Paths]::QueryDosDeviceW(
                    ($letter + ':'), $sb, [uint32]$sb.Capacity)
                if ($len -eq 0) { continue }
                $target = ($sb.ToString() -split "`0")[0]
                if (-not $target.StartsWith('\??\')) { continue }
                $rest = $target.Substring(4)
                if ($rest.StartsWith('UNC\')) {
                    $map[$letter] = '\\' + $rest.Substring(4)
                } elseif ($rest -match '^[A-Za-z]:\\') {
                    $map[$letter] = $rest
                }
            } catch { }
        }
        return $map
    }
    try {
        foreach ($line in @(& subst.exe 2>$null)) {
            if ($line -match '^([A-Za-z]):\\:\s*=>\s*(.+)$') {
                $map[$Matches[1].ToUpperInvariant()] = $Matches[2].Trim()
            }
        }
    } catch { }
    return $map
}

function Resolve-MizoSubstPath {
    # Replaces a SUBST drive letter with its real target, following chains
    # (X: => Y:\folder, Y: => C:\Windows). Returns the path unchanged when
    # its drive is not a SUBST alias, and $null when the alias is cyclic or
    # its target is ambiguous (drive-relative, rooted without a drive,
    # alternate data stream) - unknown means unsafe, never "allowed".
    param([Parameter(Mandatory = $true)][string]$FullPath)
    $current = $FullPath
    $visited = @{}
    for ($hop = 0; $hop -lt 16; $hop++) {
        if ($current -notmatch '^([A-Za-z]):\\') { return $current }
        $letter = $Matches[1].ToUpperInvariant()
        $subst = Get-MizoSubstDrives
        if (-not $subst.ContainsKey($letter)) { return $current }
        if ($visited.ContainsKey($letter)) { return $null }
        $visited[$letter] = $true
        $target = ([string]$subst[$letter]).Trim().Trim('"').Replace('/', '\')
        if ($target.StartsWith('\??\UNC\')) { $target = '\\' + $target.Substring(8) }
        elseif ($target.StartsWith('\??\')) { $target = $target.Substring(4) }
        elseif ($target.StartsWith('\\?\UNC\')) { $target = '\\' + $target.Substring(8) }
        elseif ($target.StartsWith('\\?\')) { $target = $target.Substring(4) }
        if ($target -match '^[A-Za-z]:[^\\]') { return $null }
        if ($target -match '^\\[^\\]') { return $null }
        $afterDrive = $target
        if ($target -match '^[A-Za-z]:\\') { $afterDrive = $target.Substring(2) }
        if ($afterDrive.Contains(':')) { return $null }
        if (-not [IO.Path]::IsPathRooted($target)) { return $null }
        $remainder = $current.Substring(3)
        $joined = $target
        if (-not [string]::IsNullOrEmpty($remainder)) {
            $joined = Join-MizoPathString $target $remainder
        }
        try { $current = [IO.Path]::GetFullPath($joined) } catch { return $null }
    }
    return $null
}

function Get-MizoVolumeKey {
    # Real volume identity (GUID) of the volume holding a path, honouring
    # mount points; $null when it cannot be determined (treat as crossing).
    param([string]$Path)
    $canonical = ConvertTo-MizoCanonicalPath -Path $Path
    if ($null -eq $canonical) { return $null }
    if (-not (Test-MizoWindows)) {
        return ('root:' + [IO.Path]::GetPathRoot($canonical).ToLowerInvariant())
    }
    if (-not (Initialize-MizoNative)) { return $null }
    $probe = $canonical
    while ($probe -and -not (Test-Path -LiteralPath $probe)) {
        $parent = Split-Path $probe -Parent
        if (-not $parent -or $parent -eq $probe) { break }
        $probe = $parent
    }
    if (-not $probe) { return $null }
    try {
        $mount = New-Object Text.StringBuilder 32768
        if (-not [MizoNative.Paths]::GetVolumePathNameW($probe, $mount, [uint32]$mount.Capacity)) { return $null }
        $guid = New-Object Text.StringBuilder 32768
        if (-not [MizoNative.Paths]::GetVolumeNameForVolumeMountPointW($mount.ToString(), $guid, [uint32]$guid.Capacity)) { return $null }
        return ('volume:' + $guid.ToString().ToLowerInvariant())
    } catch { return $null }
}

function Test-MizoCrossVolume {
    <#
    .SYNOPSIS
        True when moving Source to DestinationDir crosses a volume boundary
        (or might): different volume GUIDs, a mount point, junction/symlink
        in either path, a SUBST drive, or a UNC path. Crossing moves must
        use the copy + SHA256-verify path, never a bare rename.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$DestinationDir
    )
    foreach ($p in @($Source, $DestinationDir)) {
        $t = $p.Trim().Replace('/', '\')
        if ($t.StartsWith('\\')) { return $true }
        if (Test-MizoPathHasReparse -Path $p) { return $true }
    }
    $subst = Get-MizoSubstDrives
    foreach ($p in @($Source, $DestinationDir)) {
        # Raw letter on purpose: canonicalisation resolves a SUBST alias to
        # its real target, which would hide that an alias was involved.
        $raw = $p.Trim().Trim('"').Replace('/', '\')
        if ($raw -match '^([A-Za-z]):\\' -and
            $subst.ContainsKey($Matches[1].ToUpperInvariant())) {
            return $true
        }
        $canonical = ConvertTo-MizoCanonicalPath -Path $p -NoReparseResolve
        if ($null -eq $canonical) { return $true }
    }
    $srcKey = Get-MizoVolumeKey -Path $Source
    $dstKey = Get-MizoVolumeKey -Path $DestinationDir
    if ($null -eq $srcKey -or $null -eq $dstKey) { return $true }
    return ($srcKey -ine $dstKey)
}

function Get-MizoFileIdentity {
    # Physical identity (volume serial + file index) so hardlinks and the
    # same file reached through overlapping folders count once. Falls back
    # to the canonical path when the native identity is unavailable.
    param([Parameter(Mandatory = $true)][string]$Path)
    $canonical = ConvertTo-MizoCanonicalPath -Path $Path
    if ($null -eq $canonical) { return ('path:' + $Path.ToLowerInvariant()) }
    if ((Test-MizoWindows) -and (Initialize-MizoNative) -and (Test-Path -LiteralPath $canonical)) {
        $handle = [IntPtr]::Zero
        try {
            # 0 access, share read/write/delete, OPEN_EXISTING, backup semantics
            $handle = [MizoNative.Paths]::CreateFileW($canonical, 0, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
            if ($handle -ne [IntPtr]::Zero -and $handle -ne [IntPtr](-1)) {
                $info = New-Object 'MizoNative.Paths+ByHandleFileInformation'
                if ([MizoNative.Paths]::GetFileInformationByHandle($handle, [ref]$info)) {
                    return ('file:' + $info.VolumeSerialNumber + ':' + $info.FileIndexHigh + ':' + $info.FileIndexLow)
                }
            }
        } catch { }
        finally {
            if ($handle -ne [IntPtr]::Zero -and $handle -ne [IntPtr](-1)) {
                [void][MizoNative.Paths]::CloseHandle($handle)
            }
        }
    }
    return ('path:' + $canonical.ToLowerInvariant())
}

function Get-MizoRecycleBinState {
    # Fingerprint of the Recycle Bin contents right now (name|path|size per
    # item, hashed). Emptying is approved against this exact content; any
    # change before execution refuses. Available=$false when the bin cannot
    # be read (non-Windows / COM failure) - then emptying is refused.
    $state = [PSCustomObject]@{ Available = $false; Fingerprint = ''; Size = [long]0; Count = 0 }
    if (-not (Test-MizoWindows)) { return $state }
    try {
        $shell = New-Object -ComObject Shell.Application
        $bin = $shell.Namespace(10)
        if ($null -eq $bin) { return $state }
        $lines = @()
        $total = [long]0
        foreach ($it in $bin.Items()) {
            $size = [long]0
            try { $size = [long]$it.Size } catch { }
            $itemPath = ''
            try { $itemPath = [string]$it.Path } catch { }
            $lines += (([string]$it.Name).ToLowerInvariant() + '|' + $itemPath.ToLowerInvariant() + '|' + $size)
            $total += $size
        }
        $canonical = 'mizo-recycle-bin-v1' + "`n" + 'count=' + $lines.Count + "`n" +
            (@($lines | Sort-Object) -join "`n")
        $bytes = [Text.Encoding]::UTF8.GetBytes($canonical)
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = $sha.ComputeHash($bytes) } finally { $sha.Dispose() }
        $state.Available = $true
        $state.Fingerprint = ([BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
        $state.Size = $total
        $state.Count = $lines.Count
        return $state
    } catch { return $state }
}

function Get-MizoMeasuredSize {
    # Actual current size: file length, or recursive folder total.
    # $null when the path does not exist.
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $null }
    if (-not $item.PSIsContainer) { return [long]$item.Length }
    return [long](Get-MizoFolderSize -Path $Path)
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
    # One canonical block per action: type|source|destination|size|snapshot
    # plus one sorted line per explicit file (temp/cache lists).
    # Paths are normalised the Windows way (backslashes, case-insensitive,
    # no trailing separator except a drive root) so the same plan always
    # produces the same fingerprint regardless of how the caller typed it.
    param([Parameter(Mandatory = $true)]$Action)
    $type = ([string](Get-MizoProp $Action 'Type' '')).Trim().ToLowerInvariant()
    $source = ([string](Get-MizoProp $Action 'Source' '')).Trim()
    $dest = ([string](Get-MizoProp $Action 'Destination' '')).Trim()
    $size = [long](Get-MizoProp $Action 'Size' 0)
    $snapshot = ([string](Get-MizoProp $Action 'Snapshot' '')).Trim()
    foreach ($pair in @(@('s', $source), @('d', $dest))) {
        $pp = $pair[1].Replace('/', '\')
        while ($pp.Length -gt 3 -and $pp.EndsWith('\')) { $pp = $pp.Substring(0, $pp.Length - 1) }
        if ($pair[0] -eq 's') { $source = $pp.ToLowerInvariant() } else { $dest = $pp.ToLowerInvariant() }
    }
    $lines = @(($type + '|' + $source + '|' + $dest + '|' + $size.ToString() + '|' + $snapshot))
    $files = Get-MizoProp $Action 'Files' $null
    if ($null -ne $files) {
        $fileLines = @()
        foreach ($f in @($files)) {
            $fp = ([string](Get-MizoProp $f 'Path' (Get-MizoProp $f 'FullName' ''))).Trim().Replace('/', '\').ToLowerInvariant()
            $fs = [long](Get-MizoProp $f 'Size' (Get-MizoProp $f 'Length' 0))
            $fm = ([string](Get-MizoProp $f 'LastWriteTimeUtc' '')).Trim()
            $fileLines += ('file|' + $fp + '|' + $fs.ToString() + '|' + $fm)
        }
        $lines += @($fileLines | Sort-Object)
    }
    return ($lines -join "`n")
}

function Get-MizoSha256OfText {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash($bytes) } finally { $sha.Dispose() }
    return ([BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
}

function Test-MizoVersionString {
    # Digits and dots only (x.y[.z[.w]]): a version becomes part of
    # staging/zip/backup file names, so '../' and kin are refused before
    # any path is built from it.
    param([AllowEmptyString()][string]$Version)
    return ($Version -cmatch '^[0-9]+(\.[0-9]+){1,3}$')
}

function ConvertTo-MizoStrictBoolean {
    # Strict security-flag normalisation: only $true/$false, 1/0 and
    # 'true'/'false' (any casing, no padding) are accepted; 2, 'yes',
    # $null and kin throw. ([bool]'false' is $true in PowerShell and a
    # raw 2/'yes' splats into a true [switch] - never cast raw values.)
    param($Value, [string]$Name = 'flag')
    if ($Value -is [bool]) { return [bool]$Value }
    if ($Value -is [System.Management.Automation.SwitchParameter]) {
        return [bool]$Value.IsPresent
    }
    if ($Value -is [string]) {
        $lower = $Value.ToLowerInvariant()
        if ($lower -eq 'true') { return $true }
        if ($lower -eq 'false') { return $false }
        throw ('قيمة العلم ' + $Name + ' لازم تكون true/false أو 1/0 أو ''true''/''false'' بس، واترفضت القيمة: ' + $Value)
    }
    if ($Value -is [byte] -or $Value -is [sbyte] -or $Value -is [int16] -or
        $Value -is [uint16] -or $Value -is [int] -or $Value -is [uint32] -or
        $Value -is [long] -or $Value -is [uint64] -or $Value -is [single] -or
        $Value -is [double] -or $Value -is [decimal]) {
        if ($Value -eq 1) { return $true }
        if ($Value -eq 0) { return $false }
        throw ('قيمة العلم ' + $Name + ' لازم تكون true/false أو 1/0 أو ''true''/''false'' بس، واترفضت القيمة: ' + $Value)
    }
    throw ('قيمة العلم ' + $Name + ' لازم تكون true/false أو 1/0 أو ''true''/''false'' بس، واترفض نوعها: ' +
        $(if ($null -eq $Value) { 'null' } else { $Value.GetType().Name }))
}

function Resolve-MizoConsumedApprovalsPath {
    # Explicit path wins; else the Paths set's data folder; else the
    # standard install's data folder. Always a real file on disk.
    param($Paths, [string]$ConsumedApprovalsPath)
    if (-not [string]::IsNullOrWhiteSpace($ConsumedApprovalsPath)) {
        return $ConsumedApprovalsPath
    }
    if ($null -ne $Paths) {
        $fromPaths = [string](Get-MizoProp $Paths 'ConsumedApprovalsFile' '')
        if (-not [string]::IsNullOrWhiteSpace($fromPaths)) { return $fromPaths }
        $dataDir = [string](Get-MizoProp $Paths 'DataDir' '')
        if (-not [string]::IsNullOrWhiteSpace($dataDir)) {
            return (Join-Path $dataDir 'consumed-approvals.log')
        }
    }
    return (Get-MizoPaths).ConsumedApprovalsFile
}

function Get-MizoApprovalStoreKey {
    # Fixed-format store key: SHA256(Id|Fingerprint), so no approval
    # field can inject lines into the append-only store.
    param([Parameter(Mandatory = $true)]$Approval)
    $raw = ([string](Get-MizoProp $Approval 'Id' '')) + '|' +
        ([string](Get-MizoProp $Approval 'Fingerprint' ''))
    return (Get-MizoSha256OfText -Text $raw)
}

function Read-MizoConsumedStore {
    # Hashtable of store keys; throws on an unreadable or malformed
    # store (fail closed). Missing file = empty store (fresh install).
    param([Parameter(Mandatory = $true)][string]$Path)
    $keys = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $keys }
    foreach ($line in @(Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $parts = $line -split "`t"
        if ($parts.Count -lt 1 -or $parts[0] -notmatch '^[0-9a-f]{64}$') {
            throw ('ملف استهلاك الموافقات تالف، فالعملية اترفضت احتياطياً: ' + $Path)
        }
        $keys[$parts[0]] = $true
    }
    return $keys
}

function Get-MizoActionListHash {
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][array]$Actions)
    $lines = @($Actions | ForEach-Object { ConvertTo-MizoCanonicalAction -Action $_ } | Sort-Object)
    $canonical = 'mizo-action-list-v2' + "`n" + 'count=' + $lines.Count + "`n" + ($lines -join "`n")
    return (Get-MizoSha256OfText -Text $canonical)
}

function Get-MizoApprovalFingerprint {
    # Covers EVERY approval field: id, purpose, issued/expiry and the exact
    # action list. Tampering with any field (Actions, ExpiresAt, Purpose...)
    # changes the recomputed fingerprint and is detected.
    param(
        [string]$Id, [string]$Purpose, [string]$IssuedAt, [string]$ExpiresAt,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][array]$Actions
    )
    $canonical = 'mizo-approval-v2' + "`n" +
        'id=' + $Id + "`n" + 'purpose=' + $Purpose + "`n" +
        'issued=' + $IssuedAt + "`n" + 'expires=' + $ExpiresAt + "`n" +
        'actions=' + (Get-MizoActionListHash -Actions $Actions)
    return (Get-MizoSha256OfText -Text $canonical)
}

function Test-MizoApprovalConsumed {
    # Disk store is the authority (survives restart); session cache is
    # only a shortcut. Throws when the store cannot be read/parsed so
    # callers fail closed instead of treating the approval as fresh.
    param(
        [Parameter(Mandatory = $true)]$Approval,
        $Paths, [string]$ConsumedApprovalsPath
    )
    $key = Get-MizoApprovalStoreKey -Approval $Approval
    if ($script:MizoConsumedApprovals.ContainsKey($key)) { return $true }
    $path = Resolve-MizoConsumedApprovalsPath -Paths $Paths `
        -ConsumedApprovalsPath $ConsumedApprovalsPath
    $store = Read-MizoConsumedStore -Path $path
    return $store.ContainsKey($key)
}

function Register-MizoApprovalConsumed {
    # Appends the consumption to the on-disk store FIRST and throws if
    # that fails, so the caller aborts before running anything. Only
    # then is the in-session cache updated. Entries are never pruned by
    # the core (approvals expire within the hour; a line is ~90 bytes).
    param(
        [Parameter(Mandatory = $true)]$Approval,
        $Paths, [string]$ConsumedApprovalsPath
    )
    $key = Get-MizoApprovalStoreKey -Approval $Approval
    $path = Resolve-MizoConsumedApprovalsPath -Paths $Paths `
        -ConsumedApprovalsPath $ConsumedApprovalsPath
    $dir = Split-Path $path -Parent
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
    }
    # Atomic claim under an exclusive lock file: re-read the store and
    # append inside the lock, refusing if the key is already there, so
    # two processes racing the same approval cannot both spend it.
    $lockStream = $null
    for ($attempt = 0; $attempt -lt 50 -and $null -eq $lockStream; $attempt++) {
        try {
            $lockStream = [IO.File]::Open(($path + '.lock'),
                [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite,
                [IO.FileShare]::None)
        } catch [IO.IOException] {
            Start-Sleep -Milliseconds 100
        }
    }
    if ($null -eq $lockStream) {
        throw ('سجل استهلاك الموافقات مشغول، فالعملية اترفضت احتياطياً: ' + $path)
    }
    try {
        $store = Read-MizoConsumedStore -Path $path
        if ($store.ContainsKey($key) -or
            $script:MizoConsumedApprovals.ContainsKey($key)) {
            throw 'الموافقة دي اتستخدمت قبل كده، وهي لمرة واحدة بس.'
        }
        Add-Content -LiteralPath $path -Encoding UTF8 -ErrorAction Stop `
            -Value ($key + "`t" + (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss'))
    } finally {
        $lockStream.Dispose()
    }
    $script:MizoConsumedApprovals[$key] = (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss')
}

function ConvertTo-MizoAction {
    <#
    .SYNOPSIS
        Normalises a scan proposal / action object / hashtable into the
        exact action shape approvals bind to (Type, Source, Destination,
        Size, Files, Snapshot). Use this to convert proposals so the
        explicit temp/cache file lists and the recycle-bin snapshot are
        carried into the approval instead of being dropped.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$InputObject)
    $files = Get-MizoProp $InputObject 'Files' $null
    $normalisedFiles = @()
    if ($null -ne $files) {
        foreach ($f in @($files)) {
            $normalisedFiles += [PSCustomObject]@{
                Path             = [string](Get-MizoProp $f 'Path' (Get-MizoProp $f 'FullName' ''))
                Size             = [long](Get-MizoProp $f 'Size' (Get-MizoProp $f 'Length' 0))
                LastWriteTimeUtc = [string](Get-MizoProp $f 'LastWriteTimeUtc' '')
            }
        }
    }
    return (New-MizoAction `
        -Type ([string](Get-MizoProp $InputObject 'Type' (Get-MizoProp $InputObject 'Action' ''))) `
        -Source ([string](Get-MizoProp $InputObject 'Source' (Get-MizoProp $InputObject 'Path' ''))) `
        -Destination ([string](Get-MizoProp $InputObject 'Destination' '')) `
        -Size ([long](Get-MizoProp $InputObject 'Size' 0)) `
        -Files $normalisedFiles `
        -Snapshot ([string](Get-MizoProp $InputObject 'Snapshot' '')))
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
        Explicit install root. When omitted and -AppDir is given, derived
        exactly like the old program: parent of AppDir when its leaf is
        'app', otherwise AppDir itself. When neither is given, defaults to
        %LOCALAPPDATA%\MizoOrganizer (the installer's location).
    .PARAMETER AppDir
        The running program folder ($PSScriptRoot in the old program).
    .OUTPUTS
        PSCustomObject: InstallRoot, AppDir, DataDir, AppBackupDir, UpdatesDir,
        LogFile, SettingsFile, LastMoveFile, ConsumedApprovalsFile,
        BackupRoot.
    .NOTES
        Safety: pure path computation, creates nothing. Updates replace
        AppDir only; DataDir (settings, log, last-move) is never touched.
    #>
    [CmdletBinding()]
    param([string]$InstallRoot, [string]$AppDir)
    if ([string]::IsNullOrWhiteSpace($InstallRoot) -and -not [string]::IsNullOrWhiteSpace($AppDir)) {
        # Same derivation as mizo-organizer.ps1: AppDir=$PSScriptRoot;
        # InstallRoot = parent when the leaf is 'app', else AppDir itself.
        if ((Split-Path $AppDir -Leaf) -eq 'app') {
            $InstallRoot = Split-Path $AppDir -Parent
        } else {
            $InstallRoot = $AppDir
        }
    }
    if ([string]::IsNullOrWhiteSpace($InstallRoot)) {
        if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            $InstallRoot = Join-Path $env:LOCALAPPDATA 'MizoOrganizer'
        } else {
            $InstallRoot = Join-Path ([IO.Path]::GetTempPath()) 'MizoOrganizer'
        }
    }
    if ([string]::IsNullOrWhiteSpace($AppDir)) { $AppDir = Join-Path $InstallRoot 'app' }
    $dataDir = Join-Path $InstallRoot 'data'
    $backupRoot = $null
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $backupRoot = Join-Path $env:USERPROFILE 'Mizo-Organizer-Backup'
    } else {
        $backupRoot = Join-Path $InstallRoot 'user-backup'
    }
    return [PSCustomObject]@{
        InstallRoot  = $InstallRoot
        AppDir       = $AppDir
        DataDir      = $dataDir
        AppBackupDir = Join-Path $InstallRoot 'backup'
        UpdatesDir   = Join-Path $dataDir 'updates'
        LogFile      = Join-Path $dataDir 'mizo-organizer-log.txt'
        SettingsFile = Join-Path $dataDir 'settings.json'
        LastMoveFile = Join-Path $dataDir 'last-move.json'
        ConsumedApprovalsFile = Join-Path $dataDir 'consumed-approvals.log'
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
    foreach ($file in @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue)) {
        $sum += [long]$file.Length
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
        Safety: the path is canonicalised first (relative and drive-relative
        forms, C:Windows, %SystemRoot%, 8.3 short names like PROGRA~1,
        trailing dots/spaces, \\?\ prefixes, .. segments, SUBST drive
        letters resolved to their real target, and junction/symlink
        ancestors resolved to their real target), then
        refused when it is a drive/share root, sits under the real
        SystemRoot/ProgramFiles/ProgramData, or contains a protected
        component (Windows, Program Files, Program Files (x86),
        ProgramData, System Volume Information, $Recycle.Bin) anywhere.
        Ambiguous paths (drive-relative, rooted without a drive, alternate
        data streams, unresolved variables/reparse points) are protected.
        User folders, AppData caches and TEMP are not protected.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $true }
    $canonical = ConvertTo-MizoCanonicalPath -Path $Path
    if ($null -eq $canonical) { return $true }
    $root = [IO.Path]::GetPathRoot($canonical)
    if ($canonical.TrimEnd('\') -eq $root.TrimEnd('\')) { return $true }
    $badComponents = @('windows', 'program files', 'program files (x86)',
                       'programdata', 'system volume information', '$recycle.bin')
    $parts = @($canonical.Substring($root.Length).Split('\') |
        Where-Object { $_ -ne '' } | ForEach-Object { $_.ToLowerInvariant() })
    foreach ($part in $parts) {
        if ($badComponents -contains $part) { return $true }
    }
    foreach ($envRoot in @($env:SystemRoot, $env:windir, $env:ProgramFiles,
                           ${env:ProgramFiles(x86)}, $env:ProgramData)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$envRoot)) {
            if (Test-MizoPathInside -Path $canonical -Parent ([string]$envRoot)) { return $true }
        }
    }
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
        quietMode         = $false
        uiMode            = 'advanced'
    }
    if (Test-Path -LiteralPath $SettingsFile) {
        try {
            $loaded = Get-Content -LiteralPath $SettingsFile -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($prop in @($defaults.PSObject.Properties | ForEach-Object { $_.Name })) {
                if ($null -eq $loaded.PSObject.Properties[$prop]) {
                    $loaded | Add-Member -NotePropertyName $prop -NotePropertyValue $defaults.$prop
                }
            }
            # Security flags in settings fail closed: 'false' is false
            # (never [bool]'false' = $true), and 2/'yes'/kin disable the
            # startup network check instead of enabling it.
            try {
                $loaded.checkOnStartup = ConvertTo-MizoStrictBoolean `
                    -Value $loaded.checkOnStartup -Name 'checkOnStartup'
            } catch { $loaded.checkOnStartup = $false }
            if (-not (Test-MizoVersionString -Version ([string]$loaded.declinedVersion))) {
                $loaded.declinedVersion = ''
            }
            # v3.4 fields fail safe, exactly like the UI: only a real
            # boolean true enables quiet mode; uiMode is simple/advanced.
            $loaded.quietMode = ($loaded.quietMode -is [bool] -and $loaded.quietMode)
            if ($loaded.uiMode -ne 'simple') { $loaded.uiMode = 'advanced' }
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
        (the first five are the old program's proposal actions).
    .PARAMETER Source
        Source path ('' for recycle).
    .PARAMETER Destination
        Destination DIRECTORY for backup/moveD/move/undo/update; '' for
        temp/cache/recycle. Part of the approval fingerprint, so it must
        be fixed before approval - Invoke-MizoScan already fills it in.
    .PARAMETER Size
        Size in bytes as shown to the user when they approved. Execution
        re-measures the real size and refuses any difference.
    .PARAMETER Files
        Explicit file list for temp/cache: [{Path, Size, LastWriteTimeUtc}]
        captured at scan time. Execution sends exactly these files (never
        re-enumerates the folder) and refuses if any changed or vanished.
    .PARAMETER Snapshot
        Content binding: for recycle, 'v1:<bin-fingerprint>:<size>:<count>'
        from scan time; for update, version/package-hash/notes-hash.
        Part of the fingerprint; execution refuses if reality differs.
    .OUTPUTS
        PSCustomObject: Type, Source, Destination, Size, Files, Snapshot.
    .NOTES
        Safety: pure data. Changing any field after approval invalidates it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Type,
        [string]$Source = '',
        [string]$Destination = '',
        [long]$Size = 0,
        [array]$Files = @(),
        [string]$Snapshot = ''
    )
    $normalisedFiles = @()
    foreach ($f in @($Files)) {
        if ($null -eq $f) { continue }
        $normalisedFiles += [PSCustomObject]@{
            Path             = [string](Get-MizoProp $f 'Path' (Get-MizoProp $f 'FullName' ''))
            Size             = [long](Get-MizoProp $f 'Size' (Get-MizoProp $f 'Length' 0))
            LastWriteTimeUtc = [string](Get-MizoProp $f 'LastWriteTimeUtc' '')
        }
    }
    return [PSCustomObject]@{
        Type        = $Type.Trim().ToLowerInvariant()
        Source      = $Source
        Destination = $Destination
        Size        = [long]$Size
        Files       = $normalisedFiles
        Snapshot    = $Snapshot
    }
}

function New-MizoApproval {
    <#
    .SYNOPSIS
        Creates a single-use approval bound to one exact list of actions.
    .PARAMETER Actions
        The exact actions the user was shown and approved.
    .PARAMETER Purpose
        What this approval is for: 'execute' | 'recycle-bin' | 'undo' |
        'update'. Execution functions check it; an approval issued for one
        purpose cannot be spent on another.
    .PARAMETER ExpiresInMinutes
        Lifetime. Default 15 minutes (short on purpose); values <= 0 mean
        the default, values over 60 are clamped to 60. There is no
        never-expiring approval.
    .OUTPUTS
        PSCustomObject: Id (GUID), Purpose, Fingerprint (SHA256 covering id,
        purpose, issued/expiry times and the exact action list),
        ActionCount, Actions (copy), IssuedAt, ExpiresAt.
    .NOTES
        Safety: replaces any generic "user confirmed" flag. The fingerprint
        covers every field, so tampering with Actions, Purpose, ExpiresAt
        or any other field is detected. An approval is consumed by its
        first execution attempt and can never be reused.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][array]$Actions,
        [string]$Purpose = 'execute',
        [int]$ExpiresInMinutes = 15
    )
    if ($ExpiresInMinutes -le 0) { $ExpiresInMinutes = 15 }
    if ($ExpiresInMinutes -gt 60) { $ExpiresInMinutes = 60 }
    $normalised = @($Actions | ForEach-Object { ConvertTo-MizoAction -InputObject $_ })
    $now = Get-Date
    $id = [Guid]::NewGuid().ToString()
    $issuedAt = $now.ToString('yyyy-MM-ddTHH:mm:ss')
    $expiresAt = $now.AddMinutes($ExpiresInMinutes).ToString('yyyy-MM-ddTHH:mm:ss')
    return [PSCustomObject]@{
        Id           = $id
        Purpose      = $Purpose
        Fingerprint  = (Get-MizoApprovalFingerprint -Id $id -Purpose $Purpose `
                            -IssuedAt $issuedAt -ExpiresAt $expiresAt -Actions $normalised)
        ActionCount  = $normalised.Count
        Actions      = $normalised
        IssuedAt     = $issuedAt
        ExpiresAt    = $expiresAt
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
    .PARAMETER ExpectedPurpose
        When given, the approval's Purpose must match exactly.
    .OUTPUTS
        PSCustomObject: Valid [bool], Reason (Arabic, user-facing),
        ApprovalId, ExpectedFingerprint, ActualFingerprint.
    .NOTES
        Safety: detects tampering with ANY approval field (the fingerprint
        covers id, purpose, issued/expiry and the stored actions), expiry,
        purpose mismatch, prior consumption (single-use, checked against
        the on-disk consumed-approvals store for -Paths, so it holds
        across restarts; an unreadable store fails closed), and any
        difference between the approved list and the list about to run.
        This check itself does not consume the approval; the execution
        functions consume it when execution actually starts.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Approval,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][array]$Actions,
        [string]$ExpectedPurpose,
        $Paths, [string]$ConsumedApprovalsPath
    )
    $normalised = @($Actions | ForEach-Object { ConvertTo-MizoAction -InputObject $_ })
    $expected = [string](Get-MizoProp $Approval 'Fingerprint' '')
    $id = [string](Get-MizoProp $Approval 'Id' '')
    $purpose = [string](Get-MizoProp $Approval 'Purpose' '')
    $issuedAt = [string](Get-MizoProp $Approval 'IssuedAt' '')
    $expiresAt = [string](Get-MizoProp $Approval 'ExpiresAt' '')
    $actual = Get-MizoApprovalFingerprint -Id $id -Purpose $purpose `
        -IssuedAt $issuedAt -ExpiresAt $expiresAt -Actions $normalised
    $result = [PSCustomObject]@{
        Valid               = $false
        Reason              = ''
        ApprovalId          = $id
        ExpectedFingerprint = $expected
        ActualFingerprint   = $actual
    }
    if ([string]::IsNullOrWhiteSpace($expected) -or [string]::IsNullOrWhiteSpace($id)) {
        $result.Reason = 'مفيش موافقة صالحة، التنفيذ وقف. لازم موافقة على القائمة دي بالذات.'
        return $result
    }
    $stored = Get-MizoProp $Approval 'Actions' $null
    if ($null -eq $stored) {
        $result.Reason = 'الموافقة ناقصة (مفيهاش قائمة إجراءات)، التنفيذ وقف. اطلب موافقة جديدة.'
        return $result
    }
    $storedNormalised = @(@($stored) | ForEach-Object { ConvertTo-MizoAction -InputObject $_ })
    $storedPrint = Get-MizoApprovalFingerprint -Id $id -Purpose $purpose `
        -IssuedAt $issuedAt -ExpiresAt $expiresAt -Actions $storedNormalised
    if ($storedPrint -ne $expected) {
        $result.Reason = 'الموافقة نفسها اتعدلت بعد إصدارها، التنفيذ وقف. اطلب موافقة جديدة.'
        return $result
    }
    if ([int](Get-MizoProp $Approval 'ActionCount' -1) -ne $storedNormalised.Count) {
        $result.Reason = 'الموافقة نفسها اتعدلت بعد إصدارها (عدد الإجراءات)، التنفيذ وقف. اطلب موافقة جديدة.'
        return $result
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedPurpose) -and $purpose -ne $ExpectedPurpose) {
        $result.Reason = 'الموافقة دي صادرة لغرض تاني (' + $purpose + ') ومتنفعش هنا. التنفيذ وقف.'
        return $result
    }
    $issued = [DateTime]::MinValue
    $expires = [DateTime]::MinValue
    if (-not [DateTime]::TryParse($issuedAt, [ref]$issued) -or
        -not [DateTime]::TryParse($expiresAt, [ref]$expires)) {
        $result.Reason = 'مواعيد الموافقة مش سليمة، التنفيذ وقف. اطلب موافقة جديدة.'
        return $result
    }
    $now = Get-Date
    if ($issued -gt $now.AddMinutes(5)) {
        $result.Reason = 'الموافقة صادرة بتوقيت في المستقبل، التنفيذ وقف. اطلب موافقة جديدة.'
        return $result
    }
    if ($now -gt $expires) {
        $result.Reason = 'الموافقة انتهت صلاحيتها، التنفيذ وقف. اطلب موافقة جديدة.'
        return $result
    }
    try {
        $alreadyConsumed = Test-MizoApprovalConsumed -Approval $Approval `
            -Paths $Paths -ConsumedApprovalsPath $ConsumedApprovalsPath
    } catch {
        $result.Reason = 'معرفتش أتحقق من سجل استهلاك الموافقات على القرص، فالتنفيذ وقف احتياطياً. ' + $_.Exception.Message
        return $result
    }
    if ($alreadyConsumed) {
        $result.Reason = 'الموافقة دي اتستخدمت قبل كده، وهي لمرة واحدة بس (والاستهلاك محفوظ على القرص حتى بعد إعادة التشغيل). التنفيذ وقف، اطلب موافقة جديدة.'
        return $result
    }
    if ($actual -ne $expected) {
        $result.Reason = 'قائمة الإجراءات اتغيرت بعد الموافقة (إضافة أو حذف أو تعديل مسار أو حجم أو ملفات)، التنفيذ وقف ومفيش حاجة اتنفذت. اعرض القائمة الجديدة وخد موافقة جديدة.'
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
        Only files larger than this are candidates. Default 1MB, as before.
    .PARAMETER KeepPriorityPaths
        Ordered folders deciding which copy is kept: a copy under an
        earlier folder wins. The scan passes the user folders in the old
        program's order (Downloads, Documents, Pictures, Videos, Desktop),
        matching its "keep the first copy" behaviour. Without it, input
        order decides.
    .OUTPUTS
        Array of PSCustomObject: Name, Size, Hash, Keep (the copy proposed
        to stay), Duplicates (array of extra paths), WastedBytes.
    .NOTES
        Safety: read-only. Hashing runs ONLY on name+size candidates.
        The same physical file reached twice (overlapping folders,
        junction, or hardlinks to one file) is ONE copy, never a
        duplicate of itself: entries are deduplicated by physical file
        identity (volume serial + file index) before grouping, and extra
        hardlinks of the kept file are not proposed (removing a hardlink
        frees nothing). Same name+size but different content is NOT a
        duplicate. Each extra copy appears in exactly one group.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Paths')]
    param(
        [Parameter(ParameterSetName = 'Paths')][string[]]$Paths,
        [Parameter(ParameterSetName = 'Files')][array]$Files,
        [long]$MinSizeBytes = 1MB,
        [string[]]$KeepPriorityPaths,
        [string]$DownloadsPath = ''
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
    # Deduplicate the same physical file (overlap/hardlink/junction),
    # keeping the highest-priority path as its representative.
    $rankOf = {
        param($FullName)
        if ($KeepPriorityPaths) {
            for ($i = 0; $i -lt $KeepPriorityPaths.Count; $i++) {
                if (Test-MizoPathInside -Path $FullName -Parent $KeepPriorityPaths[$i]) { return $i }
            }
        }
        return 9999
    }
    $byIdentity = @{}
    $order = 0
    foreach ($file in $all) {
        $order++
        if ([long]$file.Length -le $MinSizeBytes) { continue }
        $identity = Get-MizoFileIdentity -Path $file.FullName
        $entry = [PSCustomObject]@{
            File = $file; Identity = $identity
            Rank = (& $rankOf $file.FullName); Order = $order
        }
        if (-not $byIdentity.ContainsKey($identity)) {
            $byIdentity[$identity] = $entry
        } else {
            $existing = $byIdentity[$identity]
            if ($entry.Rank -lt $existing.Rank -or
                ($entry.Rank -eq $existing.Rank -and $entry.Order -lt $existing.Order)) {
                $byIdentity[$identity] = $entry
            }
        }
    }
    $unique = @($byIdentity.Values)
    $candidates = @($unique |
        Group-Object { $_.File.Name.ToLowerInvariant() + '|' + $_.File.Length } |
        Where-Object { $_.Count -gt 1 })
    $groups = @()
    $proposedExtra = @{}
    foreach ($g in $candidates) {
        $byHash = @{}
        foreach ($entry in @($g.Group)) {
            try { $hash = Get-MizoSha256 -Path $entry.File.FullName } catch { continue }
            if (-not $byHash.ContainsKey($hash)) { $byHash[$hash] = @() }
            $byHash[$hash] += $entry
        }
        foreach ($hash in $byHash.Keys) {
            $copies = @($byHash[$hash] | Sort-Object Rank, Order)
            if ($DownloadsPath) {
                # v3.4 keep rule (same as the UI): outside Downloads first,
                # then newest. Select-MizoDuplicateKeep is defined below;
                # PowerShell resolves it at call time.
                $keepFile = Select-MizoDuplicateKeep -Copies @($copies | ForEach-Object { $_.File }) -DownloadsPath $DownloadsPath
                $copies = @(@($copies | Where-Object { $_.File.FullName -eq $keepFile.FullName }) +
                            @($copies | Where-Object { $_.File.FullName -ne $keepFile.FullName }))
            }
            if ($copies.Count -lt 2) { continue }
            $extra = @()
            foreach ($copy in $copies[1..($copies.Count - 1)]) {
                $key = $copy.File.FullName.ToLowerInvariant()
                if ($proposedExtra.ContainsKey($key)) { continue }
                $proposedExtra[$key] = $true
                $extra += $copy.File.FullName
            }
            if ($extra.Count -eq 0) { continue }
            $groups += [PSCustomObject]@{
                Name        = $copies[0].File.Name
                Size        = [long]$copies[0].File.Length
                Hash        = $hash
                Keep        = $copies[0].File.FullName
                Duplicates  = $extra
                WastedBytes = [long]$copies[0].File.Length * $extra.Count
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
    .PARAMETER ProgramFiles
        Override for tests; defaults to %ProgramFiles%. Passing it
        (even empty) stops any read of the real machine's Program Files.
    .OUTPUTS
        PSCustomObject { Size, Paths } or $null (v3.1.2 contract).
    .NOTES
        Safety: READ-ONLY, allocated (real) size for sparse images. This
        data is never moved by hand - its userdata image is not supported
        on another drive; the UI explains the safe alternative.
    #>
    [CmdletBinding()]
    param([string]$LocalAppData, [string]$UserProfile, [string]$ProgramFiles)
    if ([string]::IsNullOrWhiteSpace($LocalAppData)) { $LocalAppData = $env:LOCALAPPDATA }
    if ([string]::IsNullOrWhiteSpace($UserProfile)) { $UserProfile = $env:USERPROFILE }
    if (-not $PSBoundParameters.ContainsKey('ProgramFiles')) { $ProgramFiles = $env:ProgramFiles }
    $candidates = @()
    if ($LocalAppData) { $candidates += Join-Path $LocalAppData 'Google\Play Games' }
    if ($UserProfile) { $candidates += Join-Path $UserProfile 'AppData\LocalLow\Google\Google Play Games' }
    if ($ProgramFiles) { $candidates += Join-Path $ProgramFiles 'Google\Play Games' }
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
    .PARAMETER ProgramFiles
        Passed to Play Games detection; set it in tests so the real
        machine's Program Files is never read.
    .PARAMETER LogFile
        When given, a 'SCAN done' line is appended like the old program.
        Omitted (default) the scan writes nothing at all.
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
        temp/cache proposals carry the explicit file list measured here
        (Files) and the recycle proposal carries a fingerprint of the
        bin's current contents (Snapshot); execution re-measures and
        refuses any difference. The same file is never proposed twice.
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
        [long]$RecycleBinSizeOverride = -1,
        [string]$ProgramFiles,
        [string]$LogFile
    )
    if ([string]::IsNullOrWhiteSpace($UserProfile)) { $UserProfile = $env:USERPROFILE }
    if ([string]::IsNullOrWhiteSpace($LocalAppData)) { $LocalAppData = $env:LOCALAPPDATA }
    if ([string]::IsNullOrWhiteSpace($AppData)) { $AppData = $env:APPDATA }
    if ([string]::IsNullOrWhiteSpace($TempPath)) { $TempPath = $env:TEMP }
    if (-not $PSBoundParameters.ContainsKey('ProgramFiles')) { $ProgramFiles = $env:ProgramFiles }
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
    $proposedSources = @{}
    $addProposal = {
        param($Category, $CategoryKey, $Title, $Size, $Action, $Path, $Extra, $Destination, $Files, $Snapshot)
        # One proposal per source file: a file that is both an old
        # download and a duplicate (etc.) is proposed once, first wins,
        # so totals never double-count it.
        if ($Action -in @('backup', 'moveD', 'move') -and $Path) {
            $key = ([string]$Path).ToLowerInvariant()
            if ($proposedSources.ContainsKey($key)) { return }
            $proposedSources[$key] = $true
        }
        [void]$proposals.Add([PSCustomObject]@{
            Category = $Category; CategoryKey = $CategoryKey; Title = $Title
            Size = [long]$Size; Action = $Action; Path = $Path; Extra = $Extra
            Destination = $Destination
            Files = @($Files); Snapshot = [string]$Snapshot
        })
    }
    $collectFiles = {
        param([string]$Root, [switch]$Recursive, $OlderThan)
        $list = @()
        if ($Root -and (Test-Path -LiteralPath $Root)) {
            $items = if ($Recursive) {
                Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue
            } else {
                Get-ChildItem -LiteralPath $Root -File -Force -ErrorAction SilentlyContinue
            }
            foreach ($item in @($items)) {
                if ($OlderThan -and $item.LastWriteTime -ge $OlderThan) { continue }
                $list += [PSCustomObject]@{
                    Path = $item.FullName; Size = [long]$item.Length
                    LastWriteTimeUtc = $item.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
                }
            }
        }
        return $list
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
    $seenIdentity = @{}
    foreach ($f in $userFolders) {
        if (Test-Path -LiteralPath $f) {
            foreach ($file in @(Get-ChildItem -LiteralPath $f -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                # Overlapping user folders / junctions / hardlinks must not
                # count (or propose) the same physical file twice.
                $identity = Get-MizoFileIdentity -Path $file.FullName
                if ($seenIdentity.ContainsKey($identity)) { continue }
                $seenIdentity[$identity] = $true
                $allFiles += $file
            }
        }
    }
    $largest = @($allFiles | Sort-Object Length -Descending | Select-Object -First 10 |
        ForEach-Object { [PSCustomObject]@{ Path = $_.FullName; Size = [long]$_.Length } })
    [void]$lines.Add('')
    [void]$lines.Add('أكبر 10 ملفات عندك:')
    foreach ($lf in $largest) {
        [void]$lines.Add('  ' + (Format-MizoSize $lf.Size) + '  -  ' + $lf.Path)
    }

    # Safe: user temp older than 1 day (explicit file list, fixed now)
    if ($TempPath -and (Test-Path -LiteralPath $TempPath)) {
        $cutoff = (Get-Date).AddDays(-1)
        $tempFiles = @(& $collectFiles $TempPath -Recursive -OlderThan $cutoff)
        $tempSize = [long]0
        foreach ($tf in $tempFiles) { $tempSize += $tf.Size }
        if ($tempSize -gt 0) {
            & $addProposal 'آمن للمسح' 'Safe' 'ملفات مؤقتة قديمة (لسلة المحذوفات)' $tempSize 'temp' $TempPath '' '' $tempFiles ''
        }
    }

    # Safe: browser caches
    $caches = @()
    if ($LocalAppData) {
        $caches += @{ Name = 'كاش جوجل كروم'; Path = (Join-Path $LocalAppData 'Google\Chrome\User Data\Default\Cache') }
        $caches += @{ Name = 'كاش مايكروسوفت إيدج'; Path = (Join-Path $LocalAppData 'Microsoft\Edge\User Data\Default\Cache') }
    }
    foreach ($c in $caches) {
        $cacheFiles = @(& $collectFiles $c.Path -Recursive)
        $s = [long]0
        foreach ($cf in $cacheFiles) { $s += $cf.Size }
        if ($s -gt 0) {
            & $addProposal 'آمن للمسح' 'Safe' ($c.Name + ' (لسلة المحذوفات، اقفل المتصفح الأول)') $s 'cache' $c.Path '' '' $cacheFiles ''
        }
    }
    if ($AppData) {
        $ffRoot = Join-Path $AppData 'Mozilla\Firefox\Profiles'
        if (Test-Path -LiteralPath $ffRoot) {
            Get-ChildItem -LiteralPath $ffRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $p = Join-Path $_.FullName 'cache2'
                $cacheFiles = @(& $collectFiles $p -Recursive)
                $s = [long]0
                foreach ($cf in $cacheFiles) { $s += $cf.Size }
                if ($s -gt 0) {
                    & $addProposal 'آمن للمسح' 'Safe' 'كاش فايرفوكس (لسلة المحذوفات، اقفل المتصفح الأول)' $s 'cache' $p '' '' $cacheFiles ''
                }
            }
        }
    }

    # Safe: recycle bin (emptying needs its own separate approval, bound
    # to a fingerprint of the bin's contents right now)
    $binSize = [long]0
    $binSnapshot = ''
    if ($RecycleBinSizeOverride -ge 0) {
        $binSize = $RecycleBinSizeOverride
        $binSnapshot = 'v1:override-' + $RecycleBinSizeOverride + ':' + $binSize + ':0'
    } else {
        $binState = Get-MizoRecycleBinState
        if ($binState.Available) {
            $binSize = [long]$binState.Size
            $binSnapshot = 'v1:' + $binState.Fingerprint + ':' + $binState.Size + ':' + $binState.Count
        }
    }
    if ($binSize -gt 0) {
        & $addProposal 'آمن للمسح' 'Safe' 'تفريغ سلة المحذوفات (مسح نهائي، هيطلب تأكيد إضافي)' $binSize 'recycle' '' '' '' @() $binSnapshot
    }

    # Review: old downloads > 90 days
    $downloads = $null
    if ($UserProfile) { $downloads = Join-Path $UserProfile 'Downloads' }
    if ($downloads -and (Test-Path -LiteralPath $downloads)) {
        $oldCutoff = (Get-Date).AddDays(-90)
        Get-ChildItem -LiteralPath $downloads -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt $oldCutoff -and $_.Length -gt 10MB } |
            Sort-Object Length -Descending | Select-Object -First 15 | ForEach-Object {
                & $addProposal 'يحتاج مراجعة' 'Review' ('تنزيل قديم: ' + $_.Name + ' (هيتنقل لمجلد احتياطي)') ([long]$_.Length) 'backup' $_.FullName '' $backupDir @() ''
            }
    }

    # Review: confirmed duplicates; keep suggestion is outside Downloads
    # first, then newest (v3.4 rule, same as the UI).
    $dupDownloads = $downloads
    if (-not $dupDownloads -and $UserProfile) { $dupDownloads = Join-Path $UserProfile 'Downloads' }
    foreach ($dup in @(Get-MizoDuplicates -Files $allFiles -KeepPriorityPaths $userFolders -DownloadsPath ([string]$dupDownloads))) {
        foreach ($extraPath in $dup.Duplicates) {
            & $addProposal 'يحتاج مراجعة' 'Review' ('نسخة مكررة مؤكدة بالبصمة (مقترح نقلها لاحتياطي): ' + $extraPath + ' - النسخة المقترح الاحتفاظ بها: ' + $dup.Keep) ([long]$dup.Size) 'backup' $extraPath ('keep:' + $dup.Keep) $backupDir @() ''
        }
    }

    # Move large files to D
    $dExists = @($drives | Where-Object { $_.Letter -eq 'D' -and $_.Exists }).Count -gt 0
    if ($dExists -or $moveRootGiven) {
        $allFiles | Where-Object { $_.Length -gt 500MB -and ($moveRootGiven -or $_.FullName -like 'C:\*') } |
            Sort-Object Length -Descending | Select-Object -First 20 | ForEach-Object {
                $folderName = Split-Path (Split-Path $_.FullName -Parent) -Leaf
                & $addProposal 'قابل للنقل لـ D' 'Move' $_.Name ([long]$_.Length) 'moveD' $_.FullName $folderName (Join-MizoPathString $MoveTargetRoot $folderName) @() ''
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
            $playGames = Get-MizoPlayGamesInfo -LocalAppData $LocalAppData -UserProfile $UserProfile -ProgramFiles $ProgramFiles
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
        $cacheFiles = @(& $collectFiles $c.Path -Recursive)
        $sz = [long]0
        foreach ($cf in $cacheFiles) { $sz += $cf.Size }
        if ($sz -gt 10MB) {
            & $addProposal 'آمن للمسح' 'Safe' ($c.Name + ' (لسلة المحذوفات، اقفل البرنامج الأول)') $sz 'cache' $c.Path '' '' $cacheFiles ''
        }
    }

    # Large installers sitting in Downloads
    if ($downloads -and (Test-Path -LiteralPath $downloads)) {
        Get-ChildItem -LiteralPath $downloads -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Length -gt 100MB -and $_.Extension -in @('.exe', '.msi', '.iso', '.zip', '.rar') } |
            Sort-Object Length -Descending | Select-Object -First 10 | ForEach-Object {
                & $addProposal 'يحتاج مراجعة' 'Review' ('ملف تثبيت كبير في التنزيلات: ' + $_.Name + ' (هيتنقل لمجلد احتياطي)') ([long]$_.Length) 'backup' $_.FullName '' $backupDir @() ''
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
    if (-not [string]::IsNullOrWhiteSpace($LogFile)) {
        Write-MizoLog -Text 'SCAN done' -LogFile $LogFile
    }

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
        Moves a file/folder safely: rename on the same volume, verified
        copy across volumes.
    .PARAMETER Source
        File or folder to move. Protected paths are refused.
    .PARAMETER DestinationDir
        Destination directory (created if missing). Refused when it is a
        protected path, inside the source itself, or inside the program's
        own install folder. Name collisions get the "name (1).ext"
        treatment; the final path is returned.
    .PARAMETER ProgramDir
        The program install folder moves must never land in. Defaults to
        the standard install root.
    .PARAMETER ForceCrossDrive
        Treat as cross-volume even on one volume (tests / extra caution).
    .PARAMETER HashProvider
        Test hook: scriptblock taking a path and returning its SHA256 hex.
        Defaults to Get-FileHash. Lets tests simulate a corrupted copy.
    .PARAMETER LogFile
        Operation log; defaults to the standard data log.
    .OUTPUTS
        PSCustomObject: Success, Method (SameDrive | CrossDriveVerified |
        Refused | Failed), Source, Destination (final path or $null),
        Hash (verified SHA256 for files), SourceRecycled [bool],
        CrossVolume [bool], Error.
    .NOTES
        Safety: the real volume is detected by volume GUID, so a mount
        point, junction/symlink, SUBST drive or UNC path counts as
        crossing and forces copy + SHA256 verification of every file;
        only on a full match is the original sent to the Recycle Bin
        (never permanently deleted). On any mismatch or copy failure the
        original stays untouched and the partial/bad copy is sent to the
        Recycle Bin; if even that cleanup fails, the leftover path is
        reported in Error and the log - never silently left. Same-volume
        is a direct rename, exactly like Move-Safe in the old program.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$DestinationDir,
        [string]$ProgramDir,
        [switch]$ForceCrossDrive,
        [scriptblock]$HashProvider,
        [string]$LogFile
    )
    $result = [PSCustomObject]@{
        Success = $false; Method = 'Failed'; Source = $Source
        Destination = $null; Hash = $null; SourceRecycled = $false
        CrossVolume = $false; Error = ''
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
    # Destination guards, checked on canonical paths BEFORE creating
    # anything: never into a protected folder, never into the source
    # itself, never into the program's own folder.
    if ([string]::IsNullOrWhiteSpace($DestinationDir) -or
        (Test-MizoProtectedPath -Path $DestinationDir)) {
        $result.Method = 'Refused'
        $result.Error = 'وجهة النقل محمية أو غير صالحة، اترفض النقل: ' + $DestinationDir
        return $result
    }
    if (Test-MizoPathInside -Path $DestinationDir -Parent $Source) {
        $result.Method = 'Refused'
        $result.Error = 'وجهة النقل جوه المصدر نفسه، اترفض النقل: ' + $DestinationDir
        return $result
    }
    if ([string]::IsNullOrWhiteSpace($ProgramDir)) {
        $ProgramDir = (Get-MizoPaths).InstallRoot
    }
    if ((Test-MizoPathInside -Path $DestinationDir -Parent $ProgramDir) -and
        -not (Test-MizoPathInside -Path $Source -Parent $ProgramDir)) {
        $result.Method = 'Refused'
        $result.Error = 'وجهة النقل جوه مجلد البرنامج نفسه، اترفض النقل: ' + $DestinationDir
        return $result
    }
    if (-not (Test-Path -LiteralPath $DestinationDir)) {
        New-Item -ItemType Directory -Path $DestinationDir -Force | Out-Null
    }
    $dest = Get-MizoUniqueDest -Dest (Join-Path $DestinationDir (Split-Path $Source -Leaf))
    $crossDrive = [bool]$ForceCrossDrive -or
        (Test-MizoCrossVolume -Source $Source -DestinationDir $DestinationDir)
    $result.CrossVolume = $crossDrive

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

    # Cross-volume: copy -> verify every file -> recycle the original.
    $hashOf = {
        param($pp)
        if ($HashProvider) { return ([string](& $HashProvider $pp)).ToLowerInvariant() }
        return (Get-MizoSha256 -Path $pp)
    }
    $cleanupPartial = {
        param([string]$PartialPath, [string]$Why)
        if (-not (Test-Path -LiteralPath $PartialPath)) { return '' }
        if (Send-MizoToRecycleBin -Path $PartialPath) {
            Write-MizoLog -Text ('MOVE cleanup: partial copy sent to recycle bin (' + $Why + '): ' + $PartialPath) -LogFile $LogFile
            return ''
        }
        Write-MizoLog -Text ('MOVE cleanup FAILED (' + $Why + '), partial copy left at: ' + $PartialPath) -LogFile $LogFile
        return (' النسخة الناقصة/الفاسدة معرفتش أشيلها ولسه موجودة هنا: ' + $PartialPath)
    }
    try {
        Copy-Item -LiteralPath $Source -Destination $dest -Recurse -Force -ErrorAction Stop
    } catch {
        $result.Error = 'النسخ لقرص تاني فشل والأصل زي ما هو: ' + $_.Exception.Message
        $result.Error += (& $cleanupPartial $dest 'copy failed')
        Write-MizoLog -Text ('MOVE copy failed, original kept: ' + $Source + ' -> ' + $dest) -LogFile $LogFile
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
        $result.Error += (& $cleanupPartial $dest 'hash mismatch')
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
        # duplicate, never data loss - report it plainly. Callers must not
        # record this as a completed move (no last-move entry).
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
        proposals with ConvertTo-MizoAction so explicit file lists and the
        recycle snapshot are preserved.
    .PARAMETER Approval
        Approval from New-MizoApproval -Purpose 'execute' for THIS list.
        Verified first; any difference aborts before anything runs. The
        approval is consumed when execution starts (single-use).
    .PARAMETER RecycleBinApproval
        Separate approval (Purpose 'recycle-bin') covering ONLY the
        recycle action(s), required when the plan empties the Recycle
        Bin (the one permanent deletion). Must differ from -Approval.
    .PARAMETER Paths
        Path set from Get-MizoPaths (log + last-move locations).
    .PARAMETER RecycleBinStateOverride
        Test hook: a Get-MizoRecycleBinState-shaped object to compare the
        approved bin snapshot against instead of reading the real bin.
    .OUTPUTS
        PSCustomObject: Success [bool], Error (Arabic, '' on success),
        Done, Failed, Results [{Type, Source, Destination, Success, Error}],
        MovePairs [{From, To}], LastMoveFile, RescanRecommended.
    .NOTES
        Safety: before ANY action runs, reality is re-measured against
        what was approved - every file's existence/size (and timestamp
        for temp/cache lists), move sources' sizes, and the Recycle
        Bin's content fingerprint. Any difference refuses the whole
        plan with zero actions executed. temp/cache send exactly the
        approved explicit file list to the Recycle Bin (the folder is
        never re-enumerated, so files created after the scan are safe).
        backup/moveD/move use Invoke-MizoMoveVerified with destination
        guards. Only fully successful moves are recorded in
        data\last-move.json. The old program re-scanned automatically
        after executing; the core sets RescanRecommended instead and the
        caller re-scans.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][array]$Actions,
        [Parameter(Mandatory = $true)]$Approval,
        $RecycleBinApproval,
        $Paths,
        $RecycleBinStateOverride
    )
    if ($null -eq $Paths) { $Paths = Get-MizoPaths }
    $normalised = @($Actions | ForEach-Object { ConvertTo-MizoAction -InputObject $_ })
    $outcome = [PSCustomObject]@{
        Success = $false; Error = ''; Done = 0; Failed = 0
        Results = @(); MovePairs = @(); LastMoveFile = $Paths.LastMoveFile
        RescanRecommended = $false
    }
    if ($normalised.Count -eq 0) {
        $outcome.Error = 'مفيش إجراءات للتنفيذ.'
        return $outcome
    }
    $check = Test-MizoApproval -Approval $Approval -Actions $normalised -ExpectedPurpose 'execute' -Paths $Paths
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
        $recycleCheck = Test-MizoApproval -Approval $RecycleBinApproval -Actions $recycleActions -ExpectedPurpose 'recycle-bin' -Paths $Paths
        if (-not $recycleCheck.Valid) {
            $outcome.Error = 'موافقة تفريغ السلة مش مطابقة: ' + $recycleCheck.Reason
            return $outcome
        }
    }

    # --- Re-measure reality against the approved plan (all or nothing) ---
    $problems = @()
    foreach ($action in $normalised) {
        switch ($action.Type) {
            { $_ -in @('temp', 'cache') } {
                if (Test-MizoProtectedPath -Path $action.Source) {
                    $problems += ('مسار محمي: ' + $action.Source); break
                }
                if (@($action.Files).Count -eq 0) {
                    $problems += ('إجراء ' + $action.Type + ' من غير قائمة ملفات صريحة من الفحص، اترفض: ' + $action.Source)
                    break
                }
                $sum = [long]0
                foreach ($f in @($action.Files)) {
                    $sum += [long]$f.Size
                    if (Test-MizoProtectedPath -Path $f.Path) {
                        $problems += ('ملف في مسار محمي: ' + $f.Path); continue
                    }
                    if (-not (Test-MizoPathInside -Path $f.Path -Parent $action.Source)) {
                        $problems += ('ملف بره مجلد الإجراء المعتمد: ' + $f.Path); continue
                    }
                    $item = Get-Item -LiteralPath $f.Path -Force -ErrorAction SilentlyContinue
                    if ($null -eq $item -or $item.PSIsContainer) {
                        $problems += ('ملف كان في القائمة المعتمدة ومبقاش موجود: ' + $f.Path); continue
                    }
                    if ([long]$item.Length -ne [long]$f.Size) {
                        $problems += ('حجم ملف اتغير بعد الموافقة: ' + $f.Path +
                            ' (المعتمد ' + $f.Size + '، الحالي ' + $item.Length + ')')
                        continue
                    }
                    if (-not [string]::IsNullOrWhiteSpace([string]$f.LastWriteTimeUtc)) {
                        $nowStamp = $item.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
                        if ($nowStamp -ne [string]$f.LastWriteTimeUtc) {
                            $problems += ('ملف اتعدل بعد الموافقة: ' + $f.Path)
                        }
                    }
                }
                if ($sum -ne [long]$action.Size) {
                    $problems += ('مجموع أحجام قائمة ' + $action.Type + ' مش مطابق للحجم المعتمد: ' + $action.Source)
                }
            }
            'recycle' {
                $state = $RecycleBinStateOverride
                if ($null -eq $state) { $state = Get-MizoRecycleBinState }
                if (-not $state.Available) {
                    $problems += 'معرفتش أقرأ محتوى سلة المحذوفات الحالي عشان أقارنه بالمعتمد، فتفريغها اترفض.'
                    break
                }
                $currentSnapshot = 'v1:' + $state.Fingerprint + ':' + $state.Size + ':' + $state.Count
                if ([string]::IsNullOrWhiteSpace([string]$action.Snapshot) -or
                    $currentSnapshot -ne [string]$action.Snapshot) {
                    $problems += 'محتوى سلة المحذوفات اتغير بعد الموافقة، فتفريغها اترفض. اعمل فحص جديد وخد موافقة جديدة.'
                }
                if ([long]$state.Size -ne [long]$action.Size) {
                    $problems += 'حجم سلة المحذوفات الحالي مش مطابق للحجم المعتمد.'
                }
            }
            { $_ -in @('backup', 'moveD', 'move') } {
                if ([string]::IsNullOrWhiteSpace($action.Destination)) {
                    $problems += ('مفيش وجهة محددة للنقل: ' + $action.Source); break
                }
                if (Test-MizoProtectedPath -Path $action.Source) {
                    $problems += ('مسار محمي: ' + $action.Source); break
                }
                if (Test-MizoProtectedPath -Path $action.Destination) {
                    $problems += ('وجهة نقل محمية: ' + $action.Destination); break
                }
                if (Test-MizoPathInside -Path $action.Destination -Parent $action.Source) {
                    $problems += ('وجهة النقل جوه المصدر: ' + $action.Destination); break
                }
                if ((Test-MizoPathInside -Path $action.Destination -Parent $Paths.InstallRoot) -and
                    -not (Test-MizoPathInside -Path $action.Source -Parent $Paths.InstallRoot)) {
                    $problems += ('وجهة النقل جوه مجلد البرنامج: ' + $action.Destination); break
                }
                $measured = Get-MizoMeasuredSize -Path $action.Source
                if ($null -eq $measured) {
                    $problems += ('المصدر المعتمد مبقاش موجود: ' + $action.Source); break
                }
                if ([long]$measured -ne [long]$action.Size) {
                    $problems += ('حجم المصدر اتغير بعد الموافقة: ' + $action.Source +
                        ' (المعتمد ' + $action.Size + '، الحالي ' + $measured + ')')
                }
            }
            default {
                $problems += ('نوع إجراء غير معروف: ' + $action.Type)
            }
        }
    }
    if ($problems.Count -gt 0) {
        $outcome.Error = 'التنفيذ وقف ومفيش حاجة اتنفذت، عشان الحالة الفعلية مختلفة عن اللي اتوافق عليه: ' +
            ($problems -join '؛ ')
        Write-MizoLog -Text ('EXECUTE refused: state changed since approval (' + $problems.Count + ' problem(s))') -LogFile $Paths.LogFile
        return $outcome
    }

    # Execution starts: approvals are single-use from here. Consumption
    # is persisted to disk BEFORE any action runs; if it cannot be
    # saved, nothing runs.
    try {
        Register-MizoApprovalConsumed -Approval $Approval -Paths $Paths
        if ($null -ne $RecycleBinApproval) {
            Register-MizoApprovalConsumed -Approval $RecycleBinApproval -Paths $Paths
        }
    } catch {
        $outcome.Error = 'معرفتش أحفظ استهلاك الموافقة على القرص، فالتنفيذ وقف ومفيش حاجة اتنفذت: ' + $_.Exception.Message
        Write-MizoLog -Text 'EXECUTE refused: consumed-approval store unwritable' -LogFile $Paths.LogFile
        return $outcome
    }

    $results = @()
    $movePairs = New-Object System.Collections.ArrayList
    foreach ($action in $normalised) {
        $ok = $false
        $err = ''
        $finalDest = $action.Destination
        switch ($action.Type) {
            { $_ -in @('temp', 'cache') } {
                $sent = 0; $failedFiles = @()
                foreach ($f in @($action.Files)) {
                    if (Send-MizoToRecycleBin -Path $f.Path) { $sent++ }
                    else { $failedFiles += $f.Path }
                }
                $ok = ($failedFiles.Count -eq 0)
                if (-not $ok) {
                    $err = 'معرفتش أبعت ' + $failedFiles.Count + ' ملف لسلة المحذوفات: ' + ($failedFiles -join '؛ ')
                }
                if ($action.Type -eq 'temp') {
                    Write-MizoLog -Text 'TEMP cleaned to recycle bin' -LogFile $Paths.LogFile
                } else {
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
                $moved = Invoke-MizoMoveVerified -Source $action.Source `
                    -DestinationDir $action.Destination -ProgramDir $Paths.InstallRoot `
                    -LogFile $Paths.LogFile
                $ok = $moved.Success
                $err = $moved.Error
                $finalDest = $moved.Destination
                # Only a fully successful move is recorded for undo; a
                # verified copy whose original could not be recycled is
                # NOT a completed move and must not enter last-move.
                if ($moved.Success -and $moved.Destination) {
                    [void]$movePairs.Add([PSCustomObject]@{ From = $action.Source; To = $moved.Destination })
                }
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
        # Same {From,To} array format as before; -InputObject keeps it an
        # array even for a single pair (the old code could write a lone object).
        ConvertTo-Json -InputObject @($movePairs) -Depth 4 |
            Set-Content -LiteralPath $Paths.LastMoveFile -Encoding UTF8
    }
    $outcome.Results = $results
    $outcome.MovePairs = @($movePairs)
    $outcome.Success = ($outcome.Failed -eq 0)
    $outcome.RescanRecommended = $true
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
        Approval (Purpose 'undo') created from (Get-MizoUndoPlan).Actions.
        Verified against the plan re-read from data\last-move.json - sizes
        are re-measured there, so a changed file aborts. Single-use.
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
    $check = Test-MizoApproval -Approval $Approval -Actions $plan.Actions -ExpectedPurpose 'undo' -Paths $Paths
    if (-not $check.Valid) {
        $outcome.Error = $check.Reason
        return $outcome
    }
    try {
        Register-MizoApprovalConsumed -Approval $Approval -Paths $Paths
    } catch {
        $outcome.Error = 'معرفتش أحفظ استهلاك الموافقة على القرص، فالتراجع وقف ومفيش حاجة اتنقلت: ' + $_.Exception.Message
        return $outcome
    }
    $results = @()
    foreach ($action in $plan.Actions) {
        if (Test-Path -LiteralPath $action.Source) {
            $moved = Invoke-MizoMoveVerified -Source $action.Source `
                -DestinationDir $action.Destination -ProgramDir $Paths.InstallRoot `
                -LogFile $Paths.LogFile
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

function Set-MizoTls12 {
    # The old program forced TLS 1.2 at startup (Windows PowerShell 5.1
    # defaults can be older and GitHub requires TLS 1.2+). The core sets
    # it additively before any update network call, never downgrading.
    try {
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch { }
}

function Get-MizoCurrentVersion {
    param($Paths, [string]$CurrentVersion)
    if (-not [string]::IsNullOrWhiteSpace($CurrentVersion)) { return $CurrentVersion }
    $versionFile = Join-Path $Paths.AppDir 'version.txt'
    if (Test-Path -LiteralPath $versionFile) {
        $v = (Get-Content -LiteralPath $versionFile -Raw -Encoding UTF8).Trim()
        if ($v) { return $v }
    }
    return ''
}

function New-MizoUpdateAction {
    <#
    .SYNOPSIS
        Builds the one action an update approval binds to: package source,
        destination AppDir, and a snapshot covering the new version, the
        package SHA256 and a hash of the release notes the user was shown.
        Changing version, hash or notes after approval invalidates it.
    .PARAMETER Manifest
        Manifest object (version, zipUrl, sha256, notes).
    .PARAMETER Destination
        AppDir the update would install into.
    .PARAMETER LocalZipPath
        Local package path instead of the manifest zipUrl (test scenario).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Manifest,
        [Parameter(Mandatory = $true)][string]$Destination,
        [string]$LocalZipPath
    )
    $source = [string](Get-MizoProp $Manifest 'zipUrl' '')
    if (-not [string]::IsNullOrWhiteSpace($LocalZipPath)) { $source = $LocalZipPath }
    $version = ([string](Get-MizoProp $Manifest 'version' '')).Trim()
    if (-not (Test-MizoVersionString -Version $version)) {
        throw ('إصدار التحديث غير صالح (أرقام ونقط بس، ممنوع ../ أو أي مسار)، ومفيش موافقة هتتبني عليه: ' + $version)
    }
    $hash = ([string](Get-MizoProp $Manifest 'sha256' '')).Trim().ToLowerInvariant()
    $notesHash = Get-MizoSha256OfText -Text ([string](Get-MizoProp $Manifest 'notes' ''))
    $snapshot = 'update-v1;version=' + $version + ';sha256=' + $hash + ';notes-sha256=' + $notesHash
    return (New-MizoAction -Type 'update' -Source $source -Destination $Destination `
        -Size 0 -Snapshot $snapshot)
}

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
        Defaults to app\version.txt. When neither is available the check
        reports it cannot tell the current version instead of assuming
        one (the old program fell back to its built-in version string).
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
        decides whether a manual check overrides that, as the old program
        did: automatic checks stay quiet, manual checks still offer it).
        This function never writes declinedVersion: the caller records a
        decline in settings; Invoke-MizoUpdateInstall clears it once an
        update is approved, like the old program.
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
    $CurrentVersion = Get-MizoCurrentVersion -Paths $Paths -CurrentVersion $CurrentVersion
    $result = [PSCustomObject]@{
        UpdateAvailable = $false; CurrentVersion = $CurrentVersion
        RemoteVersion = ''; Notes = ''; Manifest = $null
        Declined = $false; Reason = ''
    }
    if ([string]::IsNullOrWhiteSpace($CurrentVersion)) {
        $result.Reason = 'معرفتش أعرف إصدار البرنامج الحالي (ملف version.txt مش موجود)، ففحص التحديث وقف.'
        return $result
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
            Set-MizoTls12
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
    $remoteText = ([string](Get-MizoProp $manifest 'version' '')).Trim()
    $remote = $null; $current = $null
    try {
        if (-not (Test-MizoVersionString -Version $remoteText) -or
            -not (Test-MizoVersionString -Version $CurrentVersion.Trim())) {
            throw 'version pattern'
        }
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
        Approval (Purpose 'update', single-use) for exactly one action
        from New-MizoUpdateAction, binding version + package SHA256 +
        release-notes hash + source + AppDir. No approval (or a
        mismatched one) = nothing is downloaded.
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
        Defaults to app\version.txt (used in backup naming). Unknown
        current version refuses before any download.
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
    $CurrentVersion = Get-MizoCurrentVersion -Paths $Paths -CurrentVersion $CurrentVersion
    $newVersion = ([string](Get-MizoProp $Manifest 'version' '')).Trim()
    $zipUrl = [string](Get-MizoProp $Manifest 'zipUrl' '')
    $expectedHash = ([string](Get-MizoProp $Manifest 'sha256' '')).Trim().ToLowerInvariant()
    $result = [PSCustomObject]@{
        Success = $false; Stage = 'Refused'; Error = ''; NewVersion = $newVersion
        ZipPath = $null; StagingDir = $null; BackupDir = $null; UpdaterPath = $null
    }
    # Version strings become zip/staging/backup file names: validate the
    # pattern FIRST, before the approval is checked/consumed and before
    # any path is built or anything is downloaded. '../' never reaches
    # a path.
    if (-not (Test-MizoVersionString -Version $newVersion)) {
        $result.Error = 'إصدار التحديث غير صالح (أرقام ونقط بس، ممنوع ../ أو أي مسار)، فالتحديث وقف قبل أي تنزيل أو مسار.'
        Write-MizoLog -Text 'UPDATE refused: invalid version string in manifest' -LogFile $Paths.LogFile
        return $result
    }
    if (-not [string]::IsNullOrWhiteSpace($CurrentVersion) -and
        -not (Test-MizoVersionString -Version $CurrentVersion.Trim())) {
        $result.Error = 'إصدار البرنامج الحالي شكله غير صالح، فالتحديث وقف قبل أي تنزيل أو مسار.'
        Write-MizoLog -Text 'UPDATE refused: invalid current version string' -LogFile $Paths.LogFile
        return $result
    }
    if ([string]::IsNullOrWhiteSpace($CurrentVersion)) {
        $result.Error = 'معرفتش أعرف إصدار البرنامج الحالي (ملف version.txt مش موجود)، فالتحديث وقف قبل أي تنزيل.'
        Write-MizoLog -Text 'UPDATE refused: current version unknown' -LogFile $Paths.LogFile
        return $result
    }
    $expectedAction = New-MizoUpdateAction -Manifest $Manifest `
        -Destination $Paths.AppDir -LocalZipPath $LocalZipPath
    $check = Test-MizoApproval -Approval $Approval -Actions @($expectedAction) -ExpectedPurpose 'update' -Paths $Paths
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
    # Approved update starts: approval is single-use (consumption
    # persisted to disk before any download), and any earlier decline
    # of this version is cleared (old program behaviour).
    try {
        Register-MizoApprovalConsumed -Approval $Approval -Paths $Paths
    } catch {
        $result.Error = 'معرفتش أحفظ استهلاك الموافقة على القرص، فالتحديث وقف قبل أي تنزيل: ' + $_.Exception.Message
        Write-MizoLog -Text 'UPDATE refused: consumed-approval store unwritable' -LogFile $Paths.LogFile
        return $result
    }
    try {
        $settingsNow = Get-MizoSettings -SettingsFile $Paths.SettingsFile
        if (-not [string]::IsNullOrWhiteSpace([string]$settingsNow.declinedVersion)) {
            $settingsNow.declinedVersion = ''
            Save-MizoSettings -Settings $settingsNow -SettingsFile $Paths.SettingsFile
        }
    } catch { }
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
            Set-MizoTls12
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
    if (-not (Test-Path -LiteralPath (Join-Path $Paths.AppDir 'mizo-organizer.ps1')) -or
        -not (Test-Path -LiteralPath (Join-Path $Paths.AppDir 'version.txt'))) {
        # No empty/fake backup: without a real current program to roll
        # back to, the update refuses (the old program's backup copy
        # failed in this situation and stopped the update too).
        $result.Error = 'مجلد البرنامج الحالي ناقص أو فاضي، فمفيش نسخة احتياطية حقيقية أرجع لها. وقفت التحديث عشان سلامتك. كلم ميزو.'
        Write-MizoLog -Text 'UPDATE refused: current app folder missing/incomplete, no real backup possible' -LogFile $Paths.LogFile
        return $result
    }
    try {
        Copy-Item -LiteralPath $Paths.AppDir -Destination $backupDir -Recurse -Force -ErrorAction Stop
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

# ---------------------------------------------------------------------------
# v3.4 additions: pure logic mirrored by the UI script (which stays
# standalone, as before) and covered by tests/MizoOrganizer.V340.Tests.ps1
# ---------------------------------------------------------------------------

function Get-MizoDriveAlert {
    <#
    .SYNOPSIS
        Gentle drive-full alert decision: alert at >=85% used OR under
        10GB free. Pure threshold logic, no I/O, no action taken.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][double]$UsedBytes,
          [Parameter(Mandatory = $true)][double]$FreeBytes)
    $total = $UsedBytes + $FreeBytes
    $pct = 0
    $exactPct = 0
    if ($total -gt 0) {
        $exactPct = $UsedBytes * 100 / $total
        $pct = [math]::Round($exactPct)
    }
    # Decide on the exact percentage: 84.6% displays as 85% but must not
    # alert before the real 85% boundary.
    $alert = ($total -gt 0) -and ($exactPct -ge 85 -or $FreeBytes -lt 10GB)
    return [PSCustomObject]@{ Alert = [bool]$alert; PercentUsed = [int]$pct; FreeBytes = [long]$FreeBytes }
}

function Select-MizoDuplicateKeep {
    <#
    .SYNOPSIS
        Which duplicate copy is suggested to keep: outside Downloads
        first, then newest, then shortest path. Read-only suggestion;
        nothing is moved or deleted by this function.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][array]$Copies,
          [string]$DownloadsPath = '')
    $downloadsPrefix = ''
    if ($DownloadsPath) { $downloadsPrefix = $DownloadsPath.TrimEnd('\') + '\' }
    $ranked = @($Copies | Sort-Object `
        @{ Expression = { if ($downloadsPrefix -and $_.FullName.StartsWith($downloadsPrefix, [StringComparison]::OrdinalIgnoreCase)) { 1 } else { 0 } } }, `
        @{ Expression = 'LastWriteTime'; Descending = $true }, `
        @{ Expression = { $_.FullName.Length } })
    return $ranked[0]
}

function Test-MizoRestorePointNeeded {
    <#
    .SYNOPSIS
        Restore-point boundary before execution: system temp/cache or
        recycle-bin emptying, or a wide batch of 10+ items. A few simple
        moves/backups/broken-file recycles do not need one.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][array]$Actions)
    if ($Actions.Count -ge 10) { return $true }
    foreach ($a in $Actions) {
        $type = $a
        if ($null -ne $a.PSObject.Properties['Action']) { $type = $a.Action }
        elseif ($null -ne $a.PSObject.Properties['Type']) { $type = $a.Type }
        if ([string]$type -in @('temp', 'cache', 'recycle')) { return $true }
    }
    return $false
}

function Test-MizoBrokenFileHeader {
    <#
    .SYNOPSIS
        Conservative header verdict for a known extension. Returns
        'broken', 'ok' or 'unverified'. Unknown extensions and missing
        bytes are never called broken; the caller handles zero-byte,
        dead .lnk targets and locked/unreadable files as unverified.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Extension,
          [byte[]]$HeaderBytes)
    $signatures = @{
        '.jpg' = @(0xFF, 0xD8, 0xFF); '.jpeg' = @(0xFF, 0xD8, 0xFF)
        '.png' = @(0x89, 0x50, 0x4E, 0x47); '.gif' = @(0x47, 0x49, 0x46, 0x38)
        '.bmp' = @(0x42, 0x4D); '.pdf' = @(0x25, 0x50, 0x44, 0x46)
        '.zip' = @(0x50, 0x4B); '.exe' = @(0x4D, 0x5A)
    }
    $ext = $Extension.ToLowerInvariant()
    if (-not $signatures.ContainsKey($ext)) { return 'ok' }
    if ($null -eq $HeaderBytes) { return 'unverified' }
    $expected = @($signatures[$ext])
    if ($ext -eq '.pdf') {
        # The PDF spec allows the %PDF header within the first 1024 bytes,
        # so search the supplied bytes instead of demanding offset zero.
        for ($i = 0; $i -le $HeaderBytes.Count - $expected.Count; $i++) {
            $match = $true
            for ($j = 0; $j -lt $expected.Count; $j++) {
                if ($HeaderBytes[$i + $j] -ne $expected[$j]) { $match = $false; break }
            }
            if ($match) { return 'ok' }
        }
        return 'broken'
    }
    if ($HeaderBytes.Count -lt $expected.Count) { return 'broken' }
    for ($i = 0; $i -lt $expected.Count; $i++) {
        if ($HeaderBytes[$i] -ne $expected[$i]) { return 'broken' }
    }
    return 'ok'
}

function Get-MizoDeviceCardLines {
    <#
    .SYNOPSIS
        Summary lines for the local PNG device card. No serial numbers,
        MAC/UUID, user name or other sensitive identifiers, ever.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Info)
    $lines = New-Object System.Collections.ArrayList
    $add = { param([string]$Label, $Value) if (-not [string]::IsNullOrWhiteSpace([string]$Value)) { [void]$lines.Add($Label + ': ' + [string]$Value) } }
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
    'ConvertTo-MizoAction',
    'New-MizoApproval',
    'Test-MizoApproval',
    'Get-MizoDuplicates',
    'Get-MizoSteamGames',
    'Get-MizoPlayGamesInfo',
    'Invoke-MizoScan',
    'Test-MizoCrossVolume',
    'Invoke-MizoMoveVerified',
    'Invoke-MizoExecute',
    'Get-MizoUndoPlan',
    'Invoke-MizoUndo',
    'Test-MizoUpdate',
    'New-MizoUpdateAction',
    'Invoke-MizoUpdateInstall',
    'Get-MizoDriveAlert',
    'Select-MizoDuplicateKeep',
    'Test-MizoRestorePointNeeded',
    'Test-MizoBrokenFileHeader',
    'Get-MizoDeviceCardLines'
)
