<#
  HESHmat AI Dashboard - self updater helper

  Started by the dashboard only after the user clicks the update
  button and approves. The dashboard has already downloaded the new
  files into update-staging and verified every file's SHA256
  against the published manifest before this helper runs.

  What this helper does, in plain terms:
  - Waits for the running dashboard to close (its lock file frees).
  - Copies the verified new files over the dashboard folder. The
    previous version was already backed up by the dashboard into a
    backup folder named in pending-update.json.
  - Starts the dashboard again and checks its local health page.
  - If the new version does not answer, restores the backup and
    starts the previous version again (automatic rollback).
  - Writes every step to update.log in the dashboard folder.

  It never downloads anything itself and never changes any
  security setting.
#>

$ErrorActionPreference = 'Stop'
$dashboardFolder = Split-Path -Parent $MyInvocation.MyCommand.Path
$logFile = Join-Path $dashboardFolder 'update.log'
function Write-UpdateLog {
    param([string]$Message)
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $Message"
    Write-Host $line
    try { Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8 }
    catch { Write-Host "Update log write failed: $($_.Exception.Message)" }
}

$pendingFile = Join-Path $dashboardFolder 'pending-update.json'
if (-not (Test-Path -LiteralPath $pendingFile)) {
    Write-UpdateLog 'No pending update found; nothing to do.'
    exit 0
}
$pending = Get-Content -LiteralPath $pendingFile -Raw -Encoding UTF8 | ConvertFrom-Json
# Re-validate everything read from pending-update.json before
# touching any file: plain relative paths from the allowlist and a
# backup folder name of the exact shape the dashboard creates.
$allowedUpdateFiles = @('index.html', 'server.ps1', 'updater.ps1', 'install.ps1',
    'INSTALL.cmd', 'RUN-DASHBOARD.cmd')
foreach ($relative in $pending.files) {
    $isAllowed = ($allowedUpdateFiles -contains [string]$relative) -or
        ([string]$relative -match '^modules/[A-Za-z0-9._-]+\.json$')
    if (-not $isAllowed -or ([string]$relative).Contains(':')) {
        Write-UpdateLog "Refusing update with disallowed file path: $relative"
        exit 1
    }
}
if ([string]$pending.backupFolder -notmatch '^backup-v[0-9.]+-\d{8}-\d{6}$') {
    Write-UpdateLog "Refusing update with unexpected backup folder: $($pending.backupFolder)"
    exit 1
}
$stagingFolder = Join-Path $dashboardFolder 'update-staging'
$backupFolder = Join-Path $dashboardFolder $pending.backupFolder
Write-UpdateLog "Applying dashboard update to version $($pending.version)."

# Wait for the old dashboard window/process to release its lock.
$lockFile = Join-Path $dashboardFolder 'dashboard.lock'
$lockFree = $false
foreach ($attempt in 1..40) {
    try {
        $probe = [System.IO.File]::Open($lockFile, [System.IO.FileMode]::OpenOrCreate,
            [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $probe.Close()
        $lockFree = $true
        break
    }
    catch { Start-Sleep -Milliseconds 500 }
}
if (-not $lockFree) {
    Write-UpdateLog 'Old dashboard did not close in time; update postponed, nothing changed.'
    exit 1
}

function Copy-UpdateFiles {
    param([string]$FromFolder, [switch]$Rollback)
    foreach ($relative in $pending.files) {
        $source = Join-Path $FromFolder $relative
        $target = Join-Path $dashboardFolder $relative
        if (-not (Test-Path -LiteralPath $source)) {
            if ($Rollback) {
                # The file did not exist before the update (it was
                # newly added by it), so rolling back removes it
                # instead of failing the whole rollback.
                if (Test-Path -LiteralPath $target) {
                    Remove-Item -LiteralPath $target -Force
                    Write-UpdateLog "Rollback removed newly added file: $relative"
                }
                continue
            }
            throw "Staged update file is missing: $relative"
        }
        $targetFolder = Split-Path -Parent $target
        if (-not (Test-Path -LiteralPath $targetFolder)) {
            New-Item -ItemType Directory -Path $targetFolder -Force | Out-Null
        }
        Copy-Item -LiteralPath $source -Destination $target -Force
        # These files were hash-verified against the published
        # manifest before this helper ran (or are the user's own
        # backup on rollback). Clear any Mark of the Web from the
        # dashboard's own file so Smart App Control does not block
        # it later; the protection itself stays fully on.
        try { Unblock-File -LiteralPath $target -ErrorAction Stop }
        catch { Write-UpdateLog "Could not unblock $relative : $($_.Exception.Message)" }
    }
}

function Start-DashboardAndCheck {
    param([string]$ExpectedVersion)
    # Start through the signed Windows powershell.exe, never by
    # opening a .cmd file: Smart App Control blocks downloaded
    # script files that carry the Mark of the Web.
    $powershellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $powershellExe)) { $powershellExe = 'powershell.exe' }
    $serverPath = Join-Path $dashboardFolder 'server.ps1'
    Start-Process -FilePath $powershellExe -WorkingDirectory $dashboardFolder -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "' + $serverPath + '"')
    foreach ($attempt in 1..30) {
        Start-Sleep -Seconds 1
        $portFile = Join-Path $dashboardFolder 'dashboard-port.txt'
        if (-not (Test-Path -LiteralPath $portFile)) { continue }
        $port = (Get-Content -LiteralPath $portFile -Raw).Trim()
        try {
            $health = Invoke-RestMethod -Uri "http://127.0.0.1:$port/api/health" -TimeoutSec 3
            if ($health.ok -and [string]$health.version -eq $ExpectedVersion) { return $true }
        }
        catch { Write-UpdateLog "Health check attempt $attempt not ready yet." }
    }
    return $false
}

function Stop-DashboardProcess {
    # Stop only the dashboard server process (its command line
    # contains this folder's server.ps1), nothing else.
    try {
        $processes = Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
            Where-Object { $_.CommandLine -like "*$dashboardFolder*server.ps1*" }
        foreach ($process in $processes) {
            Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue
        }
    }
    catch { Write-UpdateLog "Could not stop dashboard process: $($_.Exception.Message)" }
    Start-Sleep -Seconds 2
}

try {
    Copy-UpdateFiles $stagingFolder
    Write-UpdateLog 'New files copied. Starting the updated dashboard...'
    if (Start-DashboardAndCheck ([string]$pending.version)) {
        Write-UpdateLog "Update to $($pending.version) succeeded and answered its health check."
        Remove-Item -LiteralPath $pendingFile -Force -ErrorAction SilentlyContinue
        exit 0
    }
    throw 'Updated dashboard did not answer its health check.'
}
catch {
    Write-UpdateLog "Update failed: $($_.Exception.Message). Rolling back to the backup..."
    Stop-DashboardProcess
    try {
        Copy-UpdateFiles $backupFolder -Rollback
        Write-UpdateLog 'Backup restored. Starting the previous version...'
        if (Start-DashboardAndCheck ([string]$pending.previousVersion)) {
            Write-UpdateLog 'Rollback succeeded; previous version is running again.'
        }
        else {
            Write-UpdateLog 'Rollback start could not be confirmed. Open the HESHmat AI desktop icon.'
        }
    }
    catch {
        # Keep pending-update.json so the rollback can be retried;
        # deleting it would lose the only record of the backup.
        Write-UpdateLog "Rollback failed: $($_.Exception.Message). Backup is in $backupFolder and pending-update.json was kept for retry."
        exit 1
    }
    Remove-Item -LiteralPath $pendingFile -Force -ErrorAction SilentlyContinue
    exit 1
}
