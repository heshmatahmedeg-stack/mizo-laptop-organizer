<#
  HESHmat AI Dashboard v0.1.4 - local dashboard server

  What this script does, in plain terms:
  - Starts a small web server bound ONLY to 127.0.0.1 (this computer)
    and serves the dashboard page to the local browser window.
  - Shows live information about this PC: drives, RAM, specs,
    installed programs, startup programs and restore points.
  - File manager (the organizer, inside the dashboard): copy, move,
    rename, new folder, recycle-bin deletion, folder scan,
    duplicates, temp cleanup and one-click organizing. Every
    changing operation is shown as a plan first and only runs
    after the user's explicit approval in the page. Deletion from
    the file manager is recycle-bin only; Windows/system folders
    and the dashboard folder itself are protected.
  - Two more approved actions: emptying the recycle bin (final,
    with an explicit warning) and creating a restore point.
  - One-click self update: only when the user clicks update, it
    downloads the new dashboard files from the owner's own public
    GitHub repository, verifies every file's SHA256 against the
    published manifest, backs up the current version, and hands
    over to updater.ps1 which restarts and rolls back on failure.

  What it deliberately does NOT do:
  - It never permanently deletes files from the file manager, and
    never touches protected system folders.
  - It never checks or changes security settings, and it does not
    hide itself: it runs in a visible console window and stops
    when that window is closed.
#>

$ErrorActionPreference = 'Stop'
$dashboardFolder = Split-Path -Parent $MyInvocation.MyCommand.Path
$dashboardVersion = '0.1.4'
$logFile = Join-Path $dashboardFolder 'dashboard.log'
function Write-DashboardLog {
    param([string]$Message)
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $Message"
    Write-Host $line
    try { Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8 } catch { Write-Host "Log write failed: $($_.Exception.Message)" }
}

function Send-Bytes {
    param($Context, [byte[]]$Bytes, [string]$ContentType)
    $Context.Response.ContentType = $ContentType
    $Context.Response.Headers.Add('Content-Security-Policy', "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
    $Context.Response.Headers.Add('X-Content-Type-Options', 'nosniff')
    $Context.Response.Headers.Add('Cache-Control', 'no-store')
    $Context.Response.ContentLength64 = $Bytes.Length
    try {
        $Context.Response.OutputStream.Write($Bytes, 0, $Bytes.Length)
        $Context.Response.Close()
    }
    catch {
        # The browser window may have been closed mid-response.
        # That must never take the whole dashboard server down.
        Write-DashboardLog "Response could not be delivered (window closed?): $($_.Exception.Message)"
        try { $Context.Response.Abort() } catch { Write-DashboardLog "Response abort failed: $($_.Exception.Message)" }
    }
}

function Send-Json {
    param($Context, $Data)
    $json = $Data | ConvertTo-Json -Depth 6 -Compress
    Send-Bytes $Context ([System.Text.Encoding]::UTF8.GetBytes($json)) 'application/json; charset=utf-8'
}



# ===== File manager (the organizer, inside the dashboard) =====
# Copy / move / rename / new folder / recycle-bin deletion, folder
# scan, duplicates, large files, temp cleanup and one-click
# organizing. Every changing operation is planned first, shown to
# the user, and only runs after explicit approval in the page.
# Deletion is recycle-bin only: there is no permanent delete here,
# and Windows/system folders are protected from every operation.
$operationsLog = Join-Path $dashboardFolder 'operations-log.jsonl'

function Get-NormalizedPath {
    param([string]$Path)
    if (-not $Path) { return $null }
    try { return [System.IO.Path]::GetFullPath($Path).TrimEnd('\').TrimEnd('/') }
    catch { return $null }
}

function Test-ProtectedPath {
    param([string]$Path)
    if (-not $Path) { return $true }
    # Refuse device/UNC prefixes and alternate-data-stream syntax
    # outright; they are classic ways around textual path checks.
    if ($Path.StartsWith('\\') -or $Path -match '^[A-Za-z]:[^\\]') { return $true }
    # Any further colon means an alternate data stream syntax.
    if ($Path -match '^[A-Za-z]:.*:') { return $true }
    $normalized = Get-NormalizedPath $Path
    if (-not $normalized) { return $true }
    if ($normalized -match '^[A-Za-z]:$') { return $true }
    foreach ($segment in ($normalized -split '[\\/]')) {
        # Trailing-dot/space segments and 8.3 short names can alias
        # protected folders on Windows; refuse them as targets.
        if ($segment -match '\.$' -or $segment -match '\s$' -or $segment -match '~\d') { return $true }
    }
    # Resolve a junction/symlink target when the path exists, and
    # judge the real destination too.
    $candidates = @($normalized)
    try {
        # Walk every ancestor too: a path that passes THROUGH a
        # junction into a protected folder is judged by where it
        # really lands, not only by its textual form.
        $walk = $normalized
        while ($walk) {
            $existing = Get-Item -LiteralPath $walk -Force -ErrorAction SilentlyContinue
            if ($existing -and $existing.LinkType -and $existing.Target) {
                foreach ($target in @($existing.Target)) {
                    $resolvedTarget = Get-NormalizedPath ([string]$target)
                    if ($resolvedTarget) {
                        $suffix = $normalized.Substring($walk.Length)
                        $candidates += Get-NormalizedPath ($resolvedTarget + $suffix)
                    }
                }
            }
            $parent = Split-Path -Parent $walk
            if (-not $parent -or $parent -eq $walk) { break }
            $walk = $parent
        }
    }
    catch { Write-DashboardLog "Link target check failed for $normalized : $($_.Exception.Message)" }
    $protectedRoots = @()
    foreach ($candidate in @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData)) {
        if ($candidate) { $protectedRoots += Get-NormalizedPath $candidate }
    }
    $protectedRoots += Get-NormalizedPath $dashboardFolder
    $protectedRoots += Get-NormalizedPath (Split-Path -Parent $dashboardFolder)
    # The profile root and AppData roots themselves are protected;
    # normal folders inside them (Desktop, Downloads, Documents)
    # stay usable.
    $exactProtected = @()
    foreach ($candidate in @($env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA)) {
        if ($candidate) { $exactProtected += Get-NormalizedPath $candidate }
    }
    foreach ($candidatePath in $candidates) {
        foreach ($root in $protectedRoots) {
            if ($root -and ($candidatePath -eq $root -or
                $candidatePath.StartsWith($root + '\', [System.StringComparison]::OrdinalIgnoreCase) -or
                $candidatePath.StartsWith($root + '/', [System.StringComparison]::OrdinalIgnoreCase))) {
                return $true
            }
        }
        if ($exactProtected -contains $candidatePath) { return $true }
        foreach ($segment in @('System Volume Information', '$Recycle.Bin', 'Recovery')) {
            if ($candidatePath -match [regex]::Escape('\' + $segment + '\') -or
                $candidatePath -match [regex]::Escape('/' + $segment + '/') -or
                $candidatePath.EndsWith('\' + $segment, [System.StringComparison]::OrdinalIgnoreCase) -or
                $candidatePath.EndsWith('/' + $segment, [System.StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
    }
    return $false
}

function Get-PathSizeBytes {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return 0 }
    if (-not $item.PSIsContainer) { return [long]$item.Length }
    $total = [long]0
    foreach ($file in (Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction SilentlyContinue)) {
        $total += [long]$file.Length
    }
    return $total
}

function Write-OperationLog {
    param($Entry)
    $Entry.id = [guid]::NewGuid().ToString('N').Substring(0, 12)
    $Entry.time = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    try {
        Add-Content -LiteralPath $operationsLog -Value ($Entry | ConvertTo-Json -Depth 5 -Compress) -Encoding UTF8
    }
    catch { Write-DashboardLog "Operation log write failed: $($_.Exception.Message)" }
    return $Entry
}

function Send-ToRecycleBin {
    param([string]$Path)
    # Windows recycle bin only. There is deliberately no permanent
    # delete anywhere in this dashboard.
    Add-Type -AssemblyName Microsoft.VisualBasic
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer) {
        [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($Path,
            [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,
            [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)
    }
    else {
        [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($Path,
            [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,
            [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)
    }
}

function New-FilePlan {
    param($Body)
    $action = [string]$Body.action
    $sources = @($Body.sources)
    $destination = Get-NormalizedPath ([string]$Body.destination)
    $items = @()
    $errors = @()
    if ($action -notin @('copy', 'move', 'rename', 'recycle', 'mkdir')) {
        return @{ ok = $false; errors = @('عملية غير معروفة'); items = @() }
    }
    if ($action -eq 'mkdir') {
        if (-not $destination -or (Test-ProtectedPath $destination)) {
            $errors += 'مكان المجلد الجديد محمي أو غير صالح'
        }
        elseif (Test-Path -LiteralPath $destination) {
            $errors += 'في حاجة موجودة بنفس الاسم أصلاً'
        }
        else {
            $items += @{ source = $null; destination = $destination; sizeMB = 0 }
        }
        return @{ ok = ($errors.Count -eq 0); action = $action; items = $items; errors = $errors }
    }
    if ($sources.Count -eq 0) { $errors += 'ما اخترتش أي ملف' }
    if ($action -in @('copy', 'move')) {
        if (-not $destination -or -not (Test-Path -LiteralPath $destination -PathType Container)) {
            $errors += 'مجلد الوجهة مش موجود'
        }
        elseif (Test-ProtectedPath $destination) {
            $errors += 'مجلد الوجهة محمي (ملفات نظام أو اللوحة نفسها)'
        }
    }
    foreach ($sourceRaw in $sources) {
        $source = Get-NormalizedPath ([string]$sourceRaw)
        if (-not $source -or -not (Test-Path -LiteralPath $source)) {
            $errors += "مش موجود: $sourceRaw"
            continue
        }
        if (Test-ProtectedPath $source) {
            $errors += "محمي ومش هيتلمس: $source"
            continue
        }
        $target = $null
        if ($action -in @('copy', 'move')) {
            $target = Join-Path $destination (Split-Path -Leaf $source)
            if ((Get-NormalizedPath $target) -eq $source) {
                $errors += "نفس المكان أصلاً: $source"
                continue
            }
            if ($source -and ((Get-NormalizedPath $target).StartsWith($source + '\', [System.StringComparison]::OrdinalIgnoreCase) -or (Get-NormalizedPath $target).StartsWith($source + '/', [System.StringComparison]::OrdinalIgnoreCase))) {
                $errors += "ما ينفعش تنقل مجلد جواه نفسه: $source"
                continue
            }
            if (Test-Path -LiteralPath $target) {
                $errors += "في حاجة بنفس الاسم في الوجهة ومش هنكتب فوقها: $target"
                continue
            }
        }
        elseif ($action -eq 'rename') {
            $newName = [string]$Body.newName
            if (-not $newName -or $newName -match '[\\/:*?"<>|]') {
                $errors += 'الاسم الجديد غير صالح'
                continue
            }
            $target = Join-Path (Split-Path -Parent $source) $newName
            if (Test-Path -LiteralPath $target) {
                $errors += "في حاجة بنفس الاسم الجديد أصلاً: $target"
                continue
            }
        }
        $items += @{
            source      = $source
            destination = $target
            sizeMB      = [math]::Round((Get-PathSizeBytes $source) / 1MB, 2)
            isDir       = [bool](Get-Item -LiteralPath $source -Force).PSIsContainer
        }
    }
    $seenDestinations = @{}
    foreach ($item in $items) {
        if ($item.destination) {
            $key = $item.destination.ToLower()
            if ($seenDestinations.ContainsKey($key)) {
                $errors += "وجهة مكررة في نفس الخطة ومش هنكتب فوق ملف: $($item.destination)"
            }
            $seenDestinations[$key] = $true
        }
    }
    return @{
        ok       = ($errors.Count -eq 0 -and $items.Count -gt 0)
        action   = $action
        items    = $items
        errors   = $errors
        totalMB  = [math]::Round((($items | Measure-Object -Property sizeMB -Sum).Sum), 2)
    }
}

function Invoke-FilePlan {
    param($Plan)
    $done = @()
    $failed = @()
    foreach ($item in $Plan.items) {
        try {
            if ($Plan.action -in @('copy', 'move', 'rename', 'mkdir') -and
                (Test-Path -LiteralPath $item.destination)) {
                throw "الوجهة بقت موجودة ومش هنكتب فوقها: $($item.destination)"
            }
            switch ($Plan.action) {
                'copy' {
                    if ($item.isDir) { Copy-Item -LiteralPath $item.source -Destination $item.destination -Recurse }
                    else { Copy-Item -LiteralPath $item.source -Destination $item.destination }
                }
                'move' { Move-Item -LiteralPath $item.source -Destination $item.destination }
                'rename' { Move-Item -LiteralPath $item.source -Destination $item.destination }
                'recycle' { Send-ToRecycleBin $item.source }
                'mkdir' { New-Item -ItemType Directory -Path $item.destination | Out-Null }
            }
            # Verify the result before claiming success.
            $verified = switch ($Plan.action) {
                'recycle' { -not (Test-Path -LiteralPath $item.source) }
                default { Test-Path -LiteralPath $item.destination }
            }
            if (-not $verified) { throw 'التنفيذ ما اتأكدش بعد العملية' }
            $entry = Write-OperationLog @{
                action = $Plan.action; source = $item.source; destination = $item.destination
                sizeMB = $item.sizeMB; undoable = ($Plan.action -ne 'recycle')
            }
            $done += @{ source = $item.source; destination = $item.destination; logId = $entry.id }
        }
        catch {
            $failed += @{ source = $item.source; error = $_.Exception.Message }
            Write-DashboardLog "File operation failed ($($Plan.action) $($item.source)): $($_.Exception.Message)"
        }
    }
    return @{ ok = ($failed.Count -eq 0); done = $done; failed = $failed }
}

function Get-FolderScan {
    param([string]$Path)
    $root = Get-NormalizedPath $Path
    if (-not $root -or -not (Test-Path -LiteralPath $root -PathType Container)) {
        return @{ ok = $false; error = 'المجلد مش موجود' }
    }
    $maxFiles = 20000
    $files = @()
    $truncated = $false
    foreach ($file in (Get-ChildItem -LiteralPath $root -File -Recurse -Force -ErrorAction SilentlyContinue)) {
        if (Test-ProtectedPath $file.FullName) { continue }
        $files += $file
        if ($files.Count -ge $maxFiles) { $truncated = $true; break }
    }
    $totalBytes = [long]0
    foreach ($file in $files) { $totalBytes += [long]$file.Length }
    $largest = @($files | Sort-Object Length -Descending | Select-Object -First 30 | ForEach-Object {
        @{ path = $_.FullName; name = $_.Name; sizeMB = [math]::Round($_.Length / 1MB, 2) }
    })
    # Duplicates: same size first, then SHA256 confirmation.
    $duplicates = @()
    $sizeGroups = $files | Where-Object { $_.Length -gt 1MB } | Group-Object Length |
        Where-Object { $_.Count -gt 1 } | Select-Object -First 40
    foreach ($group in $sizeGroups) {
        $hashGroups = @{}
        foreach ($file in $group.Group) {
            try {
                $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
                if (-not $hashGroups.ContainsKey($hash)) { $hashGroups[$hash] = @() }
                $hashGroups[$hash] += $file
            }
            catch { Write-DashboardLog "Hash failed for $($file.FullName): $($_.Exception.Message)" }
        }
        foreach ($hash in $hashGroups.Keys) {
            if ($hashGroups[$hash].Count -gt 1) {
                $duplicates += @{
                    sizeMB = [math]::Round($hashGroups[$hash][0].Length / 1MB, 2)
                    paths  = @($hashGroups[$hash] | ForEach-Object { $_.FullName })
                }
            }
        }
    }
    $tempCandidates = @()
    foreach ($tempRoot in @($env:TEMP, $env:TMP | Select-Object -Unique)) {
        if ($tempRoot -and (Test-Path -LiteralPath $tempRoot)) {
            $tempFiles = @(Get-ChildItem -LiteralPath $tempRoot -File -Recurse -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-1) })
            if ($tempFiles.Count -gt 0) {
                $tempBytes = [long]0
                foreach ($file in $tempFiles) { $tempBytes += [long]$file.Length }
                $tempCandidates += @{
                    path = $tempRoot; count = $tempFiles.Count
                    sizeMB = [math]::Round($tempBytes / 1MB, 2)
                    sources = @($tempFiles | Select-Object -First 500 | ForEach-Object { $_.FullName })
                }
            }
        }
    }
    return @{
        ok = $true; path = $root; fileCount = $files.Count; truncated = $truncated
        totalGB = [math]::Round($totalBytes / 1GB, 2)
        largest = $largest; duplicates = $duplicates; temp = $tempCandidates
    }
}

function Get-OrganizePlan {
    param([string]$Path)
    $root = Get-NormalizedPath $Path
    if (-not $root -or -not (Test-Path -LiteralPath $root -PathType Container) -or (Test-ProtectedPath $root)) {
        return @{ ok = $false; errors = @('المجلد مش موجود أو محمي'); items = @() }
    }
    $categories = @(
        @{ folder = 'صور'; extensions = @('.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp', '.heic') },
        @{ folder = 'فيديو'; extensions = @('.mp4', '.mkv', '.avi', '.mov', '.webm') },
        @{ folder = 'صوت'; extensions = @('.mp3', '.wav', '.ogg', '.m4a', '.flac') },
        @{ folder = 'مستندات'; extensions = @('.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.md') },
        @{ folder = 'برامج'; extensions = @('.exe', '.msi', '.apk') },
        @{ folder = 'مضغوطات'; extensions = @('.zip', '.rar', '.7z', '.tar', '.gz') }
    )
    $items = @()
    $errors = @()
    foreach ($file in (Get-ChildItem -LiteralPath $root -File -Force -ErrorAction SilentlyContinue)) {
        $category = $null
        foreach ($candidate in $categories) {
            if ($candidate.extensions -contains $file.Extension.ToLower()) { $category = $candidate.folder; break }
        }
        if (-not $category) { continue }
        $targetFolder = Join-Path $root $category
        $target = Join-Path $targetFolder $file.Name
        if (Test-Path -LiteralPath $target) {
            $errors += "هيتخطى عشان في نفس الاسم في $category : $($file.Name)"
            continue
        }
        $items += @{
            source = $file.FullName; destination = $target; folder = $targetFolder
            sizeMB = [math]::Round($file.Length / 1MB, 2); isDir = $false
        }
    }
    return @{
        ok = ($items.Count -gt 0); action = 'organize'; items = $items; errors = $errors
        totalMB = [math]::Round((($items | Measure-Object -Property sizeMB -Sum).Sum), 2)
    }
}


# ===== One-click self update =====
# The update manifest and files are published in the owner's own
# public GitHub repository (the same one as the organizer). The
# dashboard only checks when the user opens the updates section,
# only downloads after the user clicks update and approves, and
# verifies the SHA256 of every downloaded file against the
# manifest before anything is replaced. The previous version is
# backed up first and updater.ps1 rolls back automatically if the
# new version does not answer its health check.
$updateManifestUrl = 'https://raw.githubusercontent.com/heshmatahmedeg-stack/mizo-laptop-organizer/main/dashboard/dashboard-manifest.json'
$updateConfigFile = Join-Path $dashboardFolder 'update-config.json'
if (Test-Path -LiteralPath $updateConfigFile) {
    try {
        $updateConfig = Get-Content -LiteralPath $updateConfigFile -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($updateConfig.manifestUrl -and
            ([string]$updateConfig.manifestUrl).StartsWith('https://raw.githubusercontent.com/heshmatahmedeg-stack/mizo-laptop-organizer/')) {
            $updateManifestUrl = [string]$updateConfig.manifestUrl
        }
    }
    catch { Write-DashboardLog "Update config could not be read: $($_.Exception.Message)" }
}

function Get-UpdateManifest {
    if ($updateManifestUrl -notmatch '^https://') { throw 'رابط التحديث مش آمن' }
    $manifest = Invoke-RestMethod -Uri $updateManifestUrl -TimeoutSec 30
    if (-not $manifest.version -or -not $manifest.files) { throw 'ملف التحديث غير مكتمل' }
    return $manifest
}

function Test-NewerVersion {
    param([string]$Remote, [string]$Current)
    try { return ([version]$Remote -gt [version]$Current) }
    catch { return $false }
}

function Invoke-DashboardUpdate {
    $manifest = Get-UpdateManifest
    if (-not (Test-NewerVersion ([string]$manifest.version) $dashboardVersion)) {
        return @{ ok = $true; updated = $false; message = 'إنت على أحدث نسخة يا أبو أحمد' }
    }
    $stagingFolder = Join-Path $dashboardFolder 'update-staging'
    if (Test-Path -LiteralPath $stagingFolder) {
        Remove-Item -LiteralPath $stagingFolder -Recurse -Force
    }
    New-Item -ItemType Directory -Path $stagingFolder -Force | Out-Null
    $allowedUpdateFiles = @('index.html', 'server.ps1', 'updater.ps1', 'install.ps1',
        'INSTALL.cmd', 'RUN-DASHBOARD.cmd')
    $relativeFiles = @()
    foreach ($file in $manifest.files) {
        $relative = [string]$file.path
        # Only plain relative paths inside the dashboard folder.
        $isAllowed = ($allowedUpdateFiles -contains $relative) -or
            ($relative -match '^modules/[A-Za-z0-9._-]+\.json$')
        if (-not $isAllowed -or $relative.Contains(':') -or ($relativeFiles -contains $relative)) {
            throw "مسار ملف تحديث غير مسموح أو مكرر: $relative"
        }
        if ([string]$file.url -notmatch '^https://raw\.githubusercontent\.com/heshmatahmedeg-stack/') {
            throw "رابط ملف تحديث من مصدر غير موثوق: $relative"
        }
        if ([string]$file.sha256 -notmatch '^[0-9a-fA-F]{64}$') {
            throw "بصمة ملف تحديث غير صالحة: $relative"
        }
        $target = Join-Path $stagingFolder $relative
        $targetFolder = Split-Path -Parent $target
        if (-not (Test-Path -LiteralPath $targetFolder)) {
            New-Item -ItemType Directory -Path $targetFolder -Force | Out-Null
        }
        Invoke-WebRequest -Uri ([string]$file.url) -OutFile $target -TimeoutSec 60
        $actualHash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
        if ($actualHash -ne ([string]$file.sha256).ToUpper()) {
            throw "بصمة الملف مش مطابقة، التحديث اتوقف قبل أي استبدال: $relative"
        }
        $relativeFiles += $relative
    }
    # Backup the current version before anything is replaced.
    $backupName = "backup-v$dashboardVersion-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    $backupFolder = Join-Path $dashboardFolder $backupName
    New-Item -ItemType Directory -Path $backupFolder -Force | Out-Null
    foreach ($relative in $relativeFiles) {
        $current = Join-Path $dashboardFolder $relative
        if (Test-Path -LiteralPath $current) {
            $backupTarget = Join-Path $backupFolder $relative
            $backupTargetFolder = Split-Path -Parent $backupTarget
            if (-not (Test-Path -LiteralPath $backupTargetFolder)) {
                New-Item -ItemType Directory -Path $backupTargetFolder -Force | Out-Null
            }
            Copy-Item -LiteralPath $current -Destination $backupTarget -Force
        }
    }
    @{
        version         = [string]$manifest.version
        previousVersion = $dashboardVersion
        backupFolder    = $backupName
        files           = $relativeFiles
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dashboardFolder 'pending-update.json') -Encoding UTF8
    Write-DashboardLog "Update $($manifest.version) downloaded, verified and backed up. Handing over to updater."
    return @{ ok = $true; updated = $true; version = [string]$manifest.version; restart = $true }
}

# Single instance: if this dashboard is already running (for
# example the user clicked the desktop icon twice, or the black
# window from before is still open), just open a window to the
# running copy instead of starting a second server on another
# port. An older version does not hold this lock, so an update
# still starts fresh on the next free port.
$portFile = Join-Path $dashboardFolder 'dashboard-port.txt'
# The running copy holds dashboard.lock open with no sharing;
# Windows releases it automatically when that window closes.
$lockFile = Join-Path $dashboardFolder 'dashboard.lock'
$dashboardLock = $null
try {
    $dashboardLock = [System.IO.File]::Open($lockFile, [System.IO.FileMode]::OpenOrCreate,
        [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
}
catch { $dashboardLock = $null }
if (-not $dashboardLock) {
    $existingPort = 8765
    if (Test-Path -LiteralPath $portFile) {
        $parsedPort = 0
        if ([int]::TryParse((Get-Content -LiteralPath $portFile -Raw).Trim(), [ref]$parsedPort) -and
            $parsedPort -ge 8765 -and $parsedPort -le 8775) { $existingPort = $parsedPort }
    }
    Write-DashboardLog "Dashboard is already running on port $existingPort; opening its window."
    $existingUrl = "http://127.0.0.1:$existingPort/"
    $reuseBrowser = $null
    foreach ($baseFolder in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)) {
        if ($baseFolder) {
            foreach ($relative in @('Google\Chrome\Application\chrome.exe', 'Microsoft\Edge\Application\msedge.exe')) {
                $candidate = Join-Path $baseFolder $relative
                if (-not $reuseBrowser -and (Test-Path -LiteralPath $candidate)) { $reuseBrowser = $candidate }
            }
        }
    }
    if ($reuseBrowser) { Start-Process -FilePath $reuseBrowser -ArgumentList "--app=$existingUrl" }
    else { Start-Process $existingUrl }
    exit 0
}

# Find a free local port and start listening on 127.0.0.1 only.
$listener = $null
$port = $null
foreach ($candidatePort in 8765..8775) {
    $tryListener = New-Object System.Net.HttpListener
    $tryListener.Prefixes.Add("http://127.0.0.1:$candidatePort/")
    try {
        $tryListener.Start()
        $listener = $tryListener
        $port = $candidatePort
        break
    }
    catch {
        Write-Host "Port $candidatePort is busy, trying the next one..."
        $tryListener.Close()
    }
}
if (-not $listener) {
    Write-Host 'Could not start the local dashboard server. Send a screenshot of this window to Mizo.'
    Read-Host 'Press Enter to close'
    exit 1
}

$dashboardUrl = "http://127.0.0.1:$port/"
try { Set-Content -LiteralPath $portFile -Value $port -Encoding ASCII } catch { Write-DashboardLog "Port file write failed: $($_.Exception.Message)" }
Write-DashboardLog "HESHmat AI Dashboard v$dashboardVersion is running at $dashboardUrl"
Write-Host 'Keep this black window open while using the dashboard; closing it stops the dashboard.'
Write-Host 'If the page ever says the local server stopped, double-click the HESHmat AI desktop icon again.'

# Open the dashboard in its own app window (no browser tabs or address
# bar) when Chrome or Edge is installed; otherwise use the default
# browser. This only opens the local dashboard page on this computer.
$browserPaths = @()
foreach ($baseFolder in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)) {
    if ($baseFolder) {
        $browserPaths += Join-Path $baseFolder 'Google\Chrome\Application\chrome.exe'
        $browserPaths += Join-Path $baseFolder 'Microsoft\Edge\Application\msedge.exe'
    }
}
$appBrowser = $null
foreach ($browserPath in $browserPaths) {
    if (Test-Path -LiteralPath $browserPath) { $appBrowser = $browserPath; break }
}
# The listener above has already started successfully before we
# get here, so the server is ready before the window opens; the
# page can never load ahead of its server. Verify once more and
# give the socket a brief moment to settle.
$ready = $listener.IsListening
if ($ready) { Start-Sleep -Milliseconds 300 }
Write-DashboardLog "Server readiness check before opening window: ready=$ready"
if ($appBrowser) {
    Start-Process -FilePath $appBrowser -ArgumentList "--app=$dashboardUrl"
}
else {
    Start-Process $dashboardUrl
}

while ($listener.IsListening) {
    try {
        $context = $listener.GetContext()
    }
    catch {
        # A dropped or aborted browser connection must never stop
        # the dashboard. Log it and keep listening.
        Write-DashboardLog "Connection dropped, still listening: $($_.Exception.Message)"
        if (-not $listener.IsListening) { break }
        continue
    }
    $request = $context.Request
    $path = '/unknown'
    $query = $null
    try {
        # A bare connection probe or an aborted request can arrive
        # with no URL at all; that must never stop the server.
        if (-not $request -or -not $request.Url) {
            Write-DashboardLog 'Ignored an empty connection with no request URL.'
            try { $context.Response.Abort() } catch { Write-DashboardLog "Empty-connection abort failed: $($_.Exception.Message)" }
            continue
        }
        $path = $request.Url.AbsolutePath
        $query = $request.QueryString
        # Only answer requests addressed to this computer. File
        # operations arrive as POST with a JSON body and must carry
        # the dashboard header, so other websites cannot drive them.
        if ($request.HttpMethod -notin @('GET', 'POST') -or $request.Url.Host -ne '127.0.0.1' -or
            ($request.HttpMethod -eq 'POST' -and $request.Headers['X-HESHmat-Dashboard'] -ne '1')) {
            $context.Response.StatusCode = 403
            Send-Json $context @{ error = 'forbidden' }
            continue
        }
        $body = $null
        if ($request.HttpMethod -eq 'POST') {
            if ($request.ContentLength64 -gt 1048576) {
                $context.Response.StatusCode = 413
                Send-Json $context @{ error = 'too-large' }
                continue
            }
            $reader = New-Object System.IO.StreamReader($request.InputStream, [System.Text.Encoding]::UTF8)
            $bodyText = $reader.ReadToEnd()
            $reader.Close()
            if ($bodyText) { $body = $bodyText | ConvertFrom-Json }
        }

        switch ($path) {
            '/api/health' {
                Send-Json $context @{ ok = $true; version = $dashboardVersion; time = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
            }
            '/' {
                $html = [System.IO.File]::ReadAllBytes((Join-Path $dashboardFolder 'index.html'))
                Send-Bytes $context $html 'text/html; charset=utf-8'
            }
            '/api/system' {
                $drives = @()
                foreach ($drive in [System.IO.DriveInfo]::GetDrives()) {
                    if ($drive.IsReady -and $drive.DriveType -eq 'Fixed') {
                        $drives += @{
                            name    = $drive.Name
                            totalGB = [math]::Round($drive.TotalSize / 1GB, 1)
                            freeGB  = [math]::Round($drive.AvailableFreeSpace / 1GB, 1)
                            usedPct = [math]::Round(100 * (1 - $drive.AvailableFreeSpace / $drive.TotalSize))
                        }
                    }
                }
                $computer = Get-CimInstance Win32_ComputerSystem
                $operatingSystem = Get-CimInstance Win32_OperatingSystem
                Send-Json $context @{
                    drives     = $drives
                    ramGB      = [math]::Round($computer.TotalPhysicalMemory / 1GB, 1)
                    freeRamGB  = [math]::Round($operatingSystem.FreePhysicalMemory / 1MB, 1)
                    time       = (Get-Date).ToString('yyyy-MM-dd HH:mm')
                }
            }
            '/api/specs' {
                $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
                $computer = Get-CimInstance Win32_ComputerSystem
                $gpu = Get-CimInstance Win32_VideoController | Select-Object -First 1
                $operatingSystem = Get-CimInstance Win32_OperatingSystem
                $battery = Get-CimInstance Win32_Battery | Select-Object -First 1
                Send-Json $context @{
                    model      = "$($computer.Manufacturer) $($computer.Model)"
                    cpu        = $cpu.Name
                    cores      = $cpu.NumberOfCores
                    threads    = $cpu.NumberOfLogicalProcessors
                    ramGB      = [math]::Round($computer.TotalPhysicalMemory / 1GB, 1)
                    gpu        = $gpu.Name
                    os         = "$($operatingSystem.Caption) $($operatingSystem.Version)"
                    batteryPct = if ($battery) { $battery.EstimatedChargeRemaining } else { $null }
                }
            }
            '/api/files' {
                $target = $query['path']
                if (-not $target) { $target = $env:USERPROFILE }
                if (-not (Test-Path -LiteralPath $target -PathType Container)) {
                    Send-Json $context @{ error = 'notfound'; path = $target }
                    break
                }
                $allItems = @(Get-ChildItem -LiteralPath $target -Force |
                    Sort-Object @{ Expression = { -not $_.PSIsContainer } }, Name)
                $items = @()
                foreach ($item in ($allItems | Select-Object -First 500)) {
                    $items += @{
                        name     = $item.Name
                        isDir    = [bool]$item.PSIsContainer
                        path     = $item.FullName
                        sizeMB   = if ($item.PSIsContainer) { $null } else { [math]::Round($item.Length / 1MB, 2) }
                        modified = $item.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
                    }
                }
                Send-Json $context @{
                    path      = $target
                    parent    = (Split-Path -Parent $target)
                    items     = $items
                    truncated = ($allItems.Count -gt 500)
                    roots     = @(
                        @{ label = 'C'; path = 'C:\' }
                        @{ label = 'D'; path = 'D:\' }
                        @{ label = 'Desktop'; path = [Environment]::GetFolderPath('Desktop') }
                        @{ label = 'Downloads'; path = (Join-Path $env:USERPROFILE 'Downloads') }
                        @{ label = 'Documents'; path = [Environment]::GetFolderPath('MyDocuments') }
                    )
                }
            }
            '/api/protection' {
                # Restore points only. Protection status belongs to
                # Windows Security; this dashboard does not query it.
                $points = @()
                try {
                    foreach ($point in (Get-ComputerRestorePoint | Select-Object -Last 5)) {
                        $created = [string]$point.CreationTime
                        try {
                            $created = [System.Management.ManagementDateTimeConverter]::ToDateTime($point.CreationTime).ToString('yyyy-MM-dd HH:mm')
                        }
                        catch {
                            Write-Host "Could not parse a restore point date: $($_.Exception.Message)"
                        }
                        $points += @{ description = $point.Description; created = $created }
                    }
                }
                catch {
                    Write-Host "Restore points could not be read: $($_.Exception.Message)"
                }
                Send-Json $context @{ restorePoints = $points }
            }
            '/api/plugins' {
                $modules = @()
                $modulesFolder = Join-Path $dashboardFolder 'modules'
                if (Test-Path -LiteralPath $modulesFolder) {
                    foreach ($file in (Get-ChildItem -LiteralPath $modulesFolder -Filter '*.json' -File)) {
                        try {
                            $modules += (Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json)
                        }
                        catch {
                            Write-Host "Skipping unreadable module file $($file.Name): $($_.Exception.Message)"
                        }
                    }
                }
                $organizerBase = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'MizoOrganizer' } else { $dashboardFolder }
                $installedPlugins = @()
                $pluginsFolder = Join-Path $organizerBase 'app\plugins'
                if (Test-Path -LiteralPath $pluginsFolder) {
                    foreach ($folder in (Get-ChildItem -LiteralPath $pluginsFolder -Directory)) {
                        $manifest = Join-Path $folder.FullName 'plugin.json'
                        if (Test-Path -LiteralPath $manifest) {
                            try {
                                $installedPlugins += (Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json)
                            }
                            catch {
                                Write-Host "Skipping unreadable plugin manifest in $($folder.Name): $($_.Exception.Message)"
                            }
                        }
                    }
                }
                Send-Json $context @{ modules = $modules; installedPlugins = $installedPlugins; organizer = @{ installed = $false; version = $null } }
            }
            '/api/device' {
                # Comprehensive read-only picture of this computer:
                # drives, CPU, RAM, graphics, battery, uptime,
                # installed programs and startup programs.
                # No serial numbers or hardware identifiers are read.
                $drives = @()
                foreach ($drive in [System.IO.DriveInfo]::GetDrives()) {
                    if ($drive.IsReady) {
                        $drives += @{
                            name    = $drive.Name
                            type    = [string]$drive.DriveType
                            totalGB = [math]::Round($drive.TotalSize / 1GB, 1)
                            freeGB  = [math]::Round($drive.AvailableFreeSpace / 1GB, 1)
                            usedPct = if ($drive.TotalSize -gt 0) { [math]::Round(100 * (1 - $drive.AvailableFreeSpace / $drive.TotalSize)) } else { 0 }
                        }
                    }
                }
                $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
                $computer = Get-CimInstance Win32_ComputerSystem
                $gpu = Get-CimInstance Win32_VideoController | Select-Object -First 1
                $operatingSystem = Get-CimInstance Win32_OperatingSystem
                $battery = Get-CimInstance Win32_Battery | Select-Object -First 1
                $uptimeHours = $null
                try {
                    $uptimeHours = [math]::Round(((Get-Date) - $operatingSystem.LastBootUpTime).TotalHours, 1)
                }
                catch {
                    Write-Host "Uptime could not be read: $($_.Exception.Message)"
                }
                $programs = @()
                $seenPrograms = @{}
                $uninstallKeys = @(
                    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
                )
                foreach ($keyPath in $uninstallKeys) {
                    try {
                        foreach ($entry in (Get-ItemProperty -Path $keyPath)) {
                            if (-not $entry.DisplayName) { continue }
                            if ($entry.SystemComponent -eq 1) { continue }
                            $programKey = "$($entry.DisplayName)|$($entry.DisplayVersion)"
                            if ($seenPrograms.ContainsKey($programKey)) { continue }
                            $seenPrograms[$programKey] = $true
                            $programs += @{
                                name      = [string]$entry.DisplayName
                                version   = [string]$entry.DisplayVersion
                                publisher = [string]$entry.Publisher
                            }
                        }
                    }
                    catch {
                        Write-Host "Installed programs could not be read from one list: $($_.Exception.Message)"
                    }
                }
                $programs = @($programs | Sort-Object { $_.name })
                $startup = @()
                try {
                    foreach ($entry in (Get-CimInstance Win32_StartupCommand | Select-Object -First 100)) {
                        $startup += @{ name = [string]$entry.Name; command = [string]$entry.Command; location = [string]$entry.Location }
                    }
                }
                catch {
                    Write-Host "Startup programs could not be read: $($_.Exception.Message)"
                }
                Send-Json $context @{
                    model       = "$($computer.Manufacturer) $($computer.Model)"
                    drives      = $drives
                    cpu         = $cpu.Name
                    cores       = $cpu.NumberOfCores
                    threads     = $cpu.NumberOfLogicalProcessors
                    cpuLoadPct  = $cpu.LoadPercentage
                    ramGB       = [math]::Round($computer.TotalPhysicalMemory / 1GB, 1)
                    freeRamGB   = [math]::Round($operatingSystem.FreePhysicalMemory / 1MB, 1)
                    gpu         = $gpu.Name
                    os          = "$($operatingSystem.Caption) $($operatingSystem.Version)"
                    batteryPct  = if ($battery) { $battery.EstimatedChargeRemaining } else { $null }
                    uptimeHours = $uptimeHours
                    programs    = $programs
                    startup     = $startup
                    time        = (Get-Date).ToString('yyyy-MM-dd HH:mm')
                }
            }
            '/api/updates' {
                # Current version information. Checking for and
                # installing a dashboard update happens through
                # /api/update-check and /api/update-install, only
                # when the user clicks the update button.
                Send-Json $context @{
                    dashboardVersion = $dashboardVersion
                    time             = (Get-Date).ToString('yyyy-MM-dd HH:mm')
                }
            }
            '/api/open-folder' {
                if ($request.Headers['X-HESHmat-Dashboard'] -ne '1') {
                    $context.Response.StatusCode = 403
                    Send-Json $context @{ error = 'forbidden' }
                    break
                }
                # Open one existing folder in Windows Explorer,
                # exactly like double-clicking it.
                $folderPath = $query['path']
                if (-not $folderPath -or $folderPath.Contains('"') -or
                    -not (Test-Path -LiteralPath $folderPath -PathType Container)) {
                    Send-Json $context @{ ok = $false; error = 'folder-not-found' }
                    break
                }
                Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$folderPath`""
                Send-Json $context @{ ok = $true }
            }
            '/api/empty-recycle-bin' {
                # Sensitive action: only runs when the dashboard
                # sends confirm=1 after the user explicitly
                # approves the warning dialog inside the page.
                if ($request.Headers['X-HESHmat-Dashboard'] -ne '1' -or $query['confirm'] -ne '1') {
                    $context.Response.StatusCode = 403
                    Send-Json $context @{ error = 'approval-required' }
                    break
                }
                try {
                    Clear-RecycleBin -Force -ErrorAction Stop
                    Send-Json $context @{ ok = $true }
                }
                catch {
                    if ($_.Exception.Message -match 'empty|فارغ') {
                        Send-Json $context @{ ok = $true; note = 'already-empty' }
                    }
                    else {
                        Write-Host "Emptying the recycle bin failed: $($_.Exception.Message)"
                        Send-Json $context @{ ok = $false; error = $_.Exception.Message }
                    }
                }
            }
            '/api/create-restore-point' {
                # Sensitive action: same explicit-approval gate.
                # Windows may refuse without administrator rights
                # or when system protection is turned off; that
                # refusal is reported back honestly.
                if ($request.Headers['X-HESHmat-Dashboard'] -ne '1' -or $query['confirm'] -ne '1') {
                    $context.Response.StatusCode = 403
                    Send-Json $context @{ error = 'approval-required' }
                    break
                }
                try {
                    Checkpoint-Computer -Description 'HESHmat AI' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
                    Send-Json $context @{ ok = $true }
                }
                catch {
                    Write-Host "Creating a restore point failed: $($_.Exception.Message)"
                    Send-Json $context @{ ok = $false; error = $_.Exception.Message }
                }
            }
            '/api/file-plan' {
                if ($request.HttpMethod -ne 'POST' -or -not $body) {
                    $context.Response.StatusCode = 400
                    Send-Json $context @{ ok = $false; errors = @('طلب غير صالح') }
                    break
                }
                Send-Json $context (New-FilePlan $body)
            }
            '/api/file-op' {
                # Changing operation: explicit approval in the page
                # (confirm=true after the plan was shown) is required,
                # and the plan is re-validated here before anything runs.
                if ($request.HttpMethod -ne 'POST' -or -not $body -or $body.confirm -ne $true) {
                    $context.Response.StatusCode = 403
                    Send-Json $context @{ ok = $false; error = 'approval-required' }
                    break
                }
                if ([string]$body.action -eq 'organize') {
                    $plan = Get-OrganizePlan ([string]$body.path)
                    if (-not $plan.ok) { Send-Json $context $plan; break }
                    foreach ($folder in @($plan.items | ForEach-Object { $_.folder } | Select-Object -Unique)) {
                        if (-not (Test-Path -LiteralPath $folder)) {
                            New-Item -ItemType Directory -Path $folder | Out-Null
                        }
                    }
                    $plan.action = 'move'
                    Send-Json $context (Invoke-FilePlan $plan)
                    break
                }
                $plan = New-FilePlan $body
                if (-not $plan.ok) { Send-Json $context $plan; break }
                Send-Json $context (Invoke-FilePlan $plan)
            }
            '/api/scan' {
                Send-Json $context (Get-FolderScan ([string]$query['path']))
            }
            '/api/organize-plan' {
                Send-Json $context (Get-OrganizePlan ([string]$query['path']))
            }
            '/api/operations' {
                $entries = @()
                if (Test-Path -LiteralPath $operationsLog) {
                    $entries = @(Get-Content -LiteralPath $operationsLog -Encoding UTF8 -Tail 50 |
                        ForEach-Object { try { $_ | ConvertFrom-Json } catch { Write-DashboardLog "Skipping unreadable log line: $($_.Exception.Message)" } } |
                        Where-Object { $_ })
                    [array]::Reverse($entries)
                }
                Send-Json $context @{ operations = $entries }
            }
            '/api/undo' {
                if ($request.HttpMethod -ne 'POST' -or -not $body -or $body.confirm -ne $true) {
                    $context.Response.StatusCode = 403
                    Send-Json $context @{ ok = $false; error = 'approval-required' }
                    break
                }
                $target = $null
                if (Test-Path -LiteralPath $operationsLog) {
                    foreach ($line in (Get-Content -LiteralPath $operationsLog -Encoding UTF8)) {
                        try {
                            $entry = $line | ConvertFrom-Json
                            if ($entry.id -eq [string]$body.logId) { $target = $entry }
                        }
                        catch { Write-DashboardLog "Skipping unreadable log line: $($_.Exception.Message)" }
                    }
                }
                if (-not $target -or -not $target.undoable) {
                    Send-Json $context @{ ok = $false; error = 'العملية دي مش قابلة للتراجع من اللوحة. اللي راح سلة المحذوفات يرجع منها يدوياً.' }
                    break
                }
                $undoBody = $null
                if ($target.action -in @('move', 'rename')) {
                    $undoBody = @{ action = 'move'; sources = @($target.destination); destination = (Split-Path -Parent $target.source) }
                    # move back to the exact original name
                    $plan = New-FilePlan $undoBody
                    if ($plan.ok -and $plan.items[0].destination -ne $target.source) {
                        $plan.items[0].destination = $target.source
                    }
                }
                elseif ($target.action -in @('copy', 'mkdir')) {
                    $undoBody = @{ action = 'recycle'; sources = @($target.destination) }
                    $plan = New-FilePlan $undoBody
                }
                if (-not $plan -or -not $plan.ok) {
                    Send-Json $context @{ ok = $false; error = 'التراجع مش ممكن دلوقتي، غالباً المكان الأصلي اتغير'; plan = $plan }
                    break
                }
                Send-Json $context (Invoke-FilePlan $plan)
            }
            '/api/update-check' {
                try {
                    $manifest = Get-UpdateManifest
                    Send-Json $context @{
                        ok             = $true
                        currentVersion = $dashboardVersion
                        latestVersion  = [string]$manifest.version
                        updateAvailable = (Test-NewerVersion ([string]$manifest.version) $dashboardVersion)
                        notes          = [string]$manifest.notes
                    }
                }
                catch {
                    Write-DashboardLog "Update check failed: $($_.Exception.Message)"
                    Send-Json $context @{ ok = $false; error = 'مش قادر أوصل لمصدر التحديث دلوقتي. اتأكد من النت وحاول تاني.' }
                }
            }
            '/api/update-install' {
                if ($request.HttpMethod -ne 'POST' -or -not $body -or $body.confirm -ne $true) {
                    $context.Response.StatusCode = 403
                    Send-Json $context @{ ok = $false; error = 'approval-required' }
                    break
                }
                try {
                    $result = Invoke-DashboardUpdate
                    Send-Json $context $result
                    if ($result.restart) {
                        # Hand over to the updater helper, then close
                        # so it can replace files and restart us.
                        $updaterPath = Join-Path $dashboardFolder 'updater.ps1'
                        Start-Process -FilePath 'powershell.exe' -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$updaterPath`""
                        Start-Sleep -Milliseconds 500
                        $listener.Stop()
                        exit 0
                    }
                }
                catch {
                    Write-DashboardLog "Update install failed before replacement: $($_.Exception.Message)"
                    Send-Json $context @{ ok = $false; error = $_.Exception.Message }
                }
            }
            default {
                $context.Response.StatusCode = 404
                Send-Json $context @{ error = 'notfound' }
            }
        }
    }
    catch {
        Write-DashboardLog "Dashboard request failed for $path : $($_.Exception.Message)"
        try { $context.Response.StatusCode = 500; Send-Json $context @{ error = 'server-error' } }
        catch { Write-Host "Could not send the error response: $($_.Exception.Message)" }
    }
}
