<#
    Pester 5 tests for MizoOrganizer.Core.
    Run on Windows 11 (Windows PowerShell 5.1 or PowerShell 7):
        Install-Module Pester -Scope CurrentUser -MinimumVersion 5.0 -Force
        Invoke-Pester -Path .\tests\MizoOrganizer.Core.Tests.ps1 -Output Detailed
    Windows 11 only: this suite has NOT been run in the current
    development environment (no pwsh available there) and makes no
    claim about Linux/macOS. Windows-only paths (Recycle Bin, registry,
    COM) are mocked where a test must not touch the real machine.
#>

BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '..\app\core\MizoOrganizer.Core.psm1'
    Import-Module $modulePath -Force

    function New-TestPaths {
        param([string]$Root)
        $paths = Get-MizoPaths -InstallRoot $Root
        foreach ($d in @($paths.AppDir, $paths.DataDir, $paths.AppBackupDir)) {
            New-Item -ItemType Directory -Path $d -Force | Out-Null
        }
        return $paths
    }
    function Write-TestFile {
        param([string]$Path, [int]$Bytes, [byte]$Fill = 65)
        $dir = Split-Path $Path -Parent
        if ($dir -and -not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
        # NOTE: (New-Object byte[] $Bytes | ForEach-Object { $Fill })
        # writes ONE byte in Windows PowerShell - allocate and fill a
        # real byte array so the file really has $Bytes bytes.
        $data = New-Object byte[] $Bytes
        for ($i = 0; $i -lt $Bytes; $i++) { $data[$i] = $Fill }
        [IO.File]::WriteAllBytes($Path, $data)
        return $Path
    }
}

Describe 'Format-MizoSize (v3.1.2 thresholds)' {
    It 'formats bytes, KB, MB, GB like v3.1.2' {
        Format-MizoSize 42 | Should -Be '42 بايت'
        Format-MizoSize 2048 | Should -BeLike '*كيلوبايت'
        Format-MizoSize (5MB) | Should -BeLike '*ميجا'
        Format-MizoSize (2GB) | Should -BeLike '*جيجا'
    }
}

Describe 'Test-MizoProtectedPath' {
    It 'protects system paths and drive roots' {
        Test-MizoProtectedPath 'C:\Windows\System32\drivers' | Should -BeTrue
        Test-MizoProtectedPath 'C:\Windows' | Should -BeTrue
        Test-MizoProtectedPath 'C:\Program Files\App\file.exe' | Should -BeTrue
        Test-MizoProtectedPath 'C:\Program Files (x86)\App' | Should -BeTrue
        Test-MizoProtectedPath 'C:\ProgramData\App\data.db' | Should -BeTrue
        Test-MizoProtectedPath 'D:\' | Should -BeTrue
        Test-MizoProtectedPath '' | Should -BeTrue
    }
    It 'allows user folders, caches and temp' {
        Test-MizoProtectedPath 'C:\Users\Ahmed\Downloads\file.zip' | Should -BeFalse
        Test-MizoProtectedPath 'C:\Users\Ahmed\AppData\Local\Google\Chrome\User Data\Default\Cache' | Should -BeFalse
        Test-MizoProtectedPath 'D:\Mizo-Organized\Videos\movie.mp4' | Should -BeFalse
    }
}

Describe 'Operation-bound approval' {
    BeforeAll {
        $script:actions = @(
            New-MizoAction -Type backup -Source 'C:\Users\Ahmed\Downloads\old.zip' -Destination 'C:\Users\Ahmed\Mizo-Organizer-Backup\20261217-0100' -Size 12345
            New-MizoAction -Type cache -Source 'C:\Users\Ahmed\AppData\Local\Google\Chrome\User Data\Default\Cache' -Size 999
        )
    }
    It 'issues id, fingerprint, issue time' {
        $approval = New-MizoApproval -Actions $script:actions -Purpose 'execute'
        $approval.Id | Should -Not -BeNullOrEmpty
        $approval.Fingerprint | Should -Match '^[0-9a-f]{64}$'
        $approval.ActionCount | Should -Be 2
        $approval.IssuedAt | Should -Not -BeNullOrEmpty
    }
    It 'validates the exact same list, in any order, any path casing' {
        $approval = New-MizoApproval -Actions $script:actions
        (Test-MizoApproval -Approval $approval -Actions $script:actions).Valid | Should -BeTrue
        (Test-MizoApproval -Approval $approval -Actions @($script:actions[1], $script:actions[0])).Valid | Should -BeTrue
        $recased = @(
            New-MizoAction -Type BACKUP -Source 'c:/users/ahmed/downloads/old.zip' -Destination 'C:\USERS\AHMED\MIZO-ORGANIZER-BACKUP\20261217-0100\' -Size 12345
            $script:actions[1]
        )
        (Test-MizoApproval -Approval $approval -Actions $recased).Valid | Should -BeTrue
    }
    It 'is invalidated by adding an action' {
        $approval = New-MizoApproval -Actions $script:actions
        $changed = @($script:actions) + (New-MizoAction -Type recycle -Size 555)
        (Test-MizoApproval -Approval $approval -Actions $changed).Valid | Should -BeFalse
    }
    It 'is invalidated by removing an action' {
        $approval = New-MizoApproval -Actions $script:actions
        (Test-MizoApproval -Approval $approval -Actions @($script:actions[0])).Valid | Should -BeFalse
    }
    It 'is invalidated by editing a path or a size' {
        $approval = New-MizoApproval -Actions $script:actions
        $pathChanged = @(
            New-MizoAction -Type backup -Source 'C:\Users\Ahmed\Downloads\other.zip' -Destination $script:actions[0].Destination -Size 12345
            $script:actions[1]
        )
        (Test-MizoApproval -Approval $approval -Actions $pathChanged).Valid | Should -BeFalse
        $sizeChanged = @(
            New-MizoAction -Type backup -Source $script:actions[0].Source -Destination $script:actions[0].Destination -Size 12346
            $script:actions[1]
        )
        (Test-MizoApproval -Approval $approval -Actions $sizeChanged).Valid | Should -BeFalse
    }
    It 'is invalidated when the approval itself was tampered with' {
        $approval = New-MizoApproval -Actions $script:actions
        $approval.Actions[0].Size = 1
        (Test-MizoApproval -Approval $approval -Actions $script:actions).Valid | Should -BeFalse
    }
    It 'expires when a lifetime was set and has passed' {
        $approval = New-MizoApproval -Actions $script:actions -ExpiresInMinutes 30
        $approval.ExpiresAt = (Get-Date).AddMinutes(-1).ToString('yyyy-MM-ddTHH:mm:ss')
        (Test-MizoApproval -Approval $approval -Actions $script:actions).Valid | Should -BeFalse
    }
}

Describe 'Invoke-MizoMoveVerified' {
    BeforeEach {
        $script:srcDir = Join-Path $TestDrive ('src-' + [Guid]::NewGuid().ToString('N'))
        $script:dstDir = Join-Path $TestDrive ('dst-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:srcDir, $script:dstDir -Force | Out-Null
        $script:logFile = Join-Path $TestDrive 'log.txt'
    }
    It 'renames directly on the same drive' {
        $file = Write-TestFile (Join-Path $script:srcDir 'movie.mp4') 2048
        $r = Invoke-MizoMoveVerified -Source $file -DestinationDir $script:dstDir -LogFile $script:logFile
        $r.Success | Should -BeTrue
        $r.Method | Should -Be 'SameDrive'
        Test-Path -LiteralPath $r.Destination | Should -BeTrue
        Test-Path -LiteralPath $file | Should -BeFalse
    }
    It 'copies, verifies SHA256, then recycles the original across drives' {
        Mock -ModuleName MizoOrganizer.Core Send-MizoToRecycleBin {
            param($Path)
            Remove-Item -LiteralPath $Path -Recurse -Force
            return $true
        }
        $file = Write-TestFile (Join-Path $script:srcDir 'big.iso') 8192
        $expectedHash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        $r = Invoke-MizoMoveVerified -Source $file -DestinationDir $script:dstDir `
            -ForceCrossDrive -LogFile $script:logFile
        $r.Success | Should -BeTrue
        $r.Method | Should -Be 'CrossDriveVerified'
        $r.Hash | Should -Be $expectedHash
        $r.SourceRecycled | Should -BeTrue
        Test-Path -LiteralPath $r.Destination | Should -BeTrue
        Test-Path -LiteralPath $file | Should -BeFalse
    }
    It 'keeps the original when the copy hash differs (simulated corruption)' {
        Mock -ModuleName MizoOrganizer.Core Send-MizoToRecycleBin {
            param($Path)
            Remove-Item -LiteralPath $Path -Recurse -Force
            return $true
        }
        $file = Write-TestFile (Join-Path $script:srcDir 'precious.zip') 8192
        $dstDir = $script:dstDir
        $corruptHash = {
            param($p)
            if ($p -like ($dstDir + '*')) { return ('0' * 64) }
            return (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
        }.GetNewClosure()
        $r = Invoke-MizoMoveVerified -Source $file -DestinationDir $script:dstDir `
            -ForceCrossDrive -HashProvider $corruptHash -LogFile $script:logFile
        $r.Success | Should -BeFalse
        $r.Error | Should -Not -BeNullOrEmpty
        Test-Path -LiteralPath $file | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:dstDir 'precious.zip') | Should -BeFalse
    }
    It 'refuses protected paths' {
        $r = Invoke-MizoMoveVerified -Source 'C:\Windows\System32\kernel32.dll' `
            -DestinationDir $script:dstDir -LogFile $script:logFile
        $r.Success | Should -BeFalse
        $r.Method | Should -Be 'Refused'
    }
    It 'never overwrites: collision gets the (1) name' {
        Write-TestFile (Join-Path $script:dstDir 'a.txt') 10 | Out-Null
        $file = Write-TestFile (Join-Path $script:srcDir 'a.txt') 20
        $r = Invoke-MizoMoveVerified -Source $file -DestinationDir $script:dstDir -LogFile $script:logFile
        $r.Success | Should -BeTrue
        (Split-Path $r.Destination -Leaf) | Should -Be 'a (1).txt'
    }
}

Describe 'Get-MizoDuplicates' {
    It 'confirms by SHA256 and keeps the first copy' {
        $a = Join-Path $TestDrive 'dup-a'; $b = Join-Path $TestDrive 'dup-b'; $c = Join-Path $TestDrive 'dup-c'
        Write-TestFile (Join-Path $a 'same.bin') (2MB) 65 | Out-Null
        Write-TestFile (Join-Path $b 'same.bin') (2MB) 65 | Out-Null
        # Same name and size, different content: must NOT be a duplicate.
        Write-TestFile (Join-Path $c 'same.bin') (2MB) 66 | Out-Null
        $groups = @(Get-MizoDuplicates -Paths @($a, $b, $c))
        $groups.Count | Should -Be 1
        $groups[0].Duplicates.Count | Should -Be 1
        $groups[0].Keep | Should -BeLike '*dup-a*'
        $groups[0].WastedBytes | Should -Be (2MB)
        $groups[0].Hash | Should -Match '^[0-9a-f]{64}$'
    }
    It 'ignores files at or below the size threshold' {
        $a = Join-Path $TestDrive 'small-a'; $b = Join-Path $TestDrive 'small-b'
        Write-TestFile (Join-Path $a 'tiny.bin') 100 | Out-Null
        Write-TestFile (Join-Path $b 'tiny.bin') 100 | Out-Null
        @(Get-MizoDuplicates -Paths @($a, $b)).Count | Should -Be 0
    }
}

Describe 'Invoke-MizoExecute + Invoke-MizoUndo' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ('install-' + [Guid]::NewGuid().ToString('N'))
        $script:paths = New-TestPaths $script:root
        $script:work = Join-Path $TestDrive ('work-' + [Guid]::NewGuid().ToString('N'))
        $script:backupDir = Join-Path $script:work 'backup-stamp'
        New-Item -ItemType Directory -Path $script:work -Force | Out-Null
    }
    It 'executes an approved backup move and records last-move.json' {
        $file = Write-TestFile (Join-Path $script:work 'old.zip') 4096
        $actions = @(New-MizoAction -Type backup -Source $file -Destination $script:backupDir -Size 4096)
        $approval = New-MizoApproval -Actions $actions
        $r = Invoke-MizoExecute -Actions $actions -Approval $approval -Paths $script:paths
        $r.Success | Should -BeTrue
        $r.Done | Should -Be 1
        Test-Path -LiteralPath (Join-Path $script:backupDir 'old.zip') | Should -BeTrue
        $pairs = @(Get-Content -LiteralPath $script:paths.LastMoveFile -Raw | ConvertFrom-Json)
        $pairs.Count | Should -Be 1
        $pairs[0].From | Should -Be $file
    }
    It 'executes NOTHING when the list changed after approval' {
        $file = Write-TestFile (Join-Path $script:work 'keep.zip') 4096
        $approved = @(New-MizoAction -Type backup -Source $file -Destination $script:backupDir -Size 4096)
        $approval = New-MizoApproval -Actions $approved
        $tampered = @(New-MizoAction -Type backup -Source $file -Destination (Join-Path $script:work 'elsewhere') -Size 4096)
        $r = Invoke-MizoExecute -Actions $tampered -Approval $approval -Paths $script:paths
        $r.Success | Should -BeFalse
        $r.Done | Should -Be 0
        Test-Path -LiteralPath $file | Should -BeTrue
    }
    It 'requires a SEPARATE approval to empty the recycle bin' {
        Mock -ModuleName MizoOrganizer.Core Clear-MizoRecycleBinInternal { return $true }
        $state = [PSCustomObject]@{ Available = $true; Fingerprint = 'abc123'; Size = [long]1000; Count = 2 }
        $actions = @(New-MizoAction -Type recycle -Size 1000 -Snapshot 'v1:abc123:1000:2')
        $approval = New-MizoApproval -Actions $actions
        $noSeparate = Invoke-MizoExecute -Actions $actions -Approval $approval -Paths $script:paths `
            -RecycleBinStateOverride $state
        $noSeparate.Success | Should -BeFalse
        $sameObject = Invoke-MizoExecute -Actions $actions -Approval $approval `
            -RecycleBinApproval $approval -Paths $script:paths -RecycleBinStateOverride $state
        $sameObject.Success | Should -BeFalse
        $separate = New-MizoApproval -Actions $actions -Purpose 'recycle-bin'
        $ok = Invoke-MizoExecute -Actions $actions -Approval $approval `
            -RecycleBinApproval $separate -Paths $script:paths -RecycleBinStateOverride $state
        $ok.Success | Should -BeTrue
        $ok.Done | Should -Be 1
    }
    It 'undoes the last move with its own approval' {
        $file = Write-TestFile (Join-Path $script:work 'back.zip') 2048
        $actions = @(New-MizoAction -Type backup -Source $file -Destination $script:backupDir -Size 2048)
        Invoke-MizoExecute -Actions $actions -Approval (New-MizoApproval -Actions $actions) `
            -Paths $script:paths | Out-Null
        $plan = Get-MizoUndoPlan -Paths $script:paths
        $plan.HasPlan | Should -BeTrue
        $wrong = Invoke-MizoUndo -Approval (New-MizoApproval -Purpose 'undo' -Actions @(
            New-MizoAction -Type undo -Source 'C:\nope' -Destination 'C:\' -Size 1)) -Paths $script:paths
        $wrong.Success | Should -BeFalse
        $wrongPurpose = Invoke-MizoUndo -Approval (New-MizoApproval -Actions $plan.Actions) -Paths $script:paths
        $wrongPurpose.Success | Should -BeFalse
        $r = Invoke-MizoUndo -Approval (New-MizoApproval -Purpose 'undo' -Actions $plan.Actions) -Paths $script:paths
        $r.Success | Should -BeTrue
        Test-Path -LiteralPath $file | Should -BeTrue
    }
}

Describe 'Invoke-MizoScan' {
    It 'returns categorised proposals and changes nothing' {
        $profile = Join-Path $TestDrive 'profile'
        $downloads = Join-Path $profile 'Downloads'
        $documents = Join-Path $profile 'Documents'
        $temp = Join-Path $TestDrive 'temp'
        $local = Join-Path $TestDrive 'localappdata'
        $roaming = Join-Path $TestDrive 'appdata'
        foreach ($d in @($downloads, $documents, $temp, $local, $roaming)) {
            New-Item -ItemType Directory -Path $d -Force | Out-Null
        }
        $old = Write-TestFile (Join-Path $downloads 'old-setup.bin') (11MB)
        (Get-Item -LiteralPath $old).LastWriteTime = (Get-Date).AddDays(-100)
        Write-TestFile (Join-Path $downloads 'dup.bin') (2MB) 65 | Out-Null
        Write-TestFile (Join-Path $documents 'dup.bin') (2MB) 65 | Out-Null
        $tempFile = Write-TestFile (Join-Path $temp 'stale.tmp') 5000
        (Get-Item -LiteralPath $tempFile).LastWriteTime = (Get-Date).AddDays(-2)
        Write-TestFile (Join-Path $local 'Google\Chrome\User Data\Default\Cache\entry') 3000 | Out-Null

        $scan = Invoke-MizoScan -UserProfile $profile -LocalAppData $local -AppData $roaming `
            -TempPath $temp -BackupRoot (Join-Path $profile 'Mizo-Organizer-Backup') `
            -BackupStamp '20261217-0100' -SkipGames -RecycleBinSizeOverride 777 `
            -ProgramFiles (Join-Path $TestDrive 'empty-program-files')

        $byAction = $scan.Proposals | Group-Object Action
        ($byAction | Where-Object Name -eq 'temp').Count | Should -Be 1
        ($byAction | Where-Object Name -eq 'cache').Count | Should -Be 1
        ($byAction | Where-Object Name -eq 'recycle').Count | Should -Be 1
        @($scan.Proposals | Where-Object { $_.Action -eq 'backup' }).Count | Should -BeGreaterOrEqual 2
        $scan.Totals.Safe | Should -BeGreaterThan 0
        $scan.Totals.Review | Should -BeGreaterThan 0
        foreach ($p in $scan.Proposals) {
            $p.Category | Should -BeIn @('آمن للمسح', 'يحتاج مراجعة', 'قابل للنقل لـ D')
            if ($p.Action -eq 'backup') { $p.Destination | Should -BeLike '*20261217-0100' }
        }
        # temp/cache proposals carry the explicit file list fixed at scan
        # time; the recycle proposal carries a content snapshot.
        $tempProposal = $scan.Proposals | Where-Object Action -eq 'temp'
        @($tempProposal.Files).Count | Should -Be 1
        $tempProposal.Files[0].Path | Should -Be $tempFile
        $tempProposal.Files[0].Size | Should -Be 5000
        $cacheProposal = $scan.Proposals | Where-Object Action -eq 'cache'
        @($cacheProposal.Files).Count | Should -BeGreaterOrEqual 1
        $recycleProposal = $scan.Proposals | Where-Object Action -eq 'recycle'
        $recycleProposal.Snapshot | Should -Be 'v1:override-777:777:0'
        # No file is proposed twice.
        $sources = @($scan.Proposals | Where-Object { $_.Action -in @('backup', 'moveD') } |
            ForEach-Object { $_.Path.ToLowerInvariant() })
        @($sources | Select-Object -Unique).Count | Should -Be $sources.Count
        # Scan is read-only:
        Test-Path -LiteralPath $old | Should -BeTrue
        Test-Path -LiteralPath $tempFile | Should -BeTrue
    }
}

Describe 'Steam and Play Games detection (read-only)' {
    It 'parses appmanifest files and skips redistributables' {
        $steam = Join-Path $TestDrive 'Steam'
        $common = Join-Path $steam 'steamapps\common\CoolGame'
        New-Item -ItemType Directory -Path $common -Force | Out-Null
        Write-TestFile (Join-Path $steam 'steam.exe') 10 | Out-Null
        Write-TestFile (Join-Path $common 'game.exe') 1000 | Out-Null
        $acf = @"
"AppState"
{
    "appid"        "12345"
    "name"         "Cool Game"
    "installdir"   "CoolGame"
    "StateFlags"   "4"
    "SizeOnDisk"   "5000000"
}
"@
        Set-Content -LiteralPath (Join-Path $steam 'steamapps\appmanifest_12345.acf') -Value $acf -Encoding UTF8
        $redist = $acf -replace '12345', '228980' -replace 'Cool Game', 'Steamworks Common Redistributables'
        Set-Content -LiteralPath (Join-Path $steam 'steamapps\appmanifest_228980.acf') -Value $redist -Encoding UTF8

        $games = @(Get-MizoSteamGames -SteamPath $steam)
        $games.Count | Should -Be 1
        $games[0].Name | Should -Be 'Cool Game'
        $games[0].Size | Should -Be 5000000
    }
    It 'reports Play Games size, or null when absent' {
        $local = Join-Path $TestDrive 'pg-local'
        Write-TestFile (Join-Path $local 'Google\Play Games\data.bin') 4000 | Out-Null
        $emptyPf = Join-Path $TestDrive 'pg-empty-program-files'
        $info = Get-MizoPlayGamesInfo -LocalAppData $local -UserProfile (Join-Path $TestDrive 'pg-profile') `
            -ProgramFiles $emptyPf
        $info.Size | Should -Be 4000
        $none = Get-MizoPlayGamesInfo -LocalAppData (Join-Path $TestDrive 'empty-local') `
            -UserProfile (Join-Path $TestDrive 'empty-profile') -ProgramFiles $emptyPf
        $none | Should -BeNullOrEmpty
    }
}

Describe 'Settings round-trip (v3.1.2 format)' {
    It 'defaults, saves and reloads the same fields' {
        $file = Join-Path $TestDrive 'settings.json'
        $s = Get-MizoSettings -SettingsFile $file
        $s.checkOnStartup | Should -BeTrue
        $s.declinedVersion = '3.2.0'
        Save-MizoSettings -Settings $s -SettingsFile $file
        $loaded = Get-MizoSettings -SettingsFile $file
        $loaded.declinedVersion | Should -Be '3.2.0'
        $loaded.PSObject.Properties.Name | Should -Contain 'updateManifestUrl'
        $loaded.PSObject.Properties.Name | Should -Contain 'lastUpdateCheck'
    }
}

Describe 'Update check + install (local manifest and package)' {
    BeforeAll {
        $script:updateRoot = Join-Path $TestDrive 'update-install'
        $script:updatePaths = New-TestPaths $script:updateRoot
        Set-Content -LiteralPath (Join-Path $script:updatePaths.AppDir 'version.txt') -Value '3.1.2' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $script:updatePaths.AppDir 'mizo-organizer.ps1') -Value '# old' -Encoding UTF8

        $stage = Join-Path $TestDrive 'package-src'
        New-Item -ItemType Directory -Path $stage -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $stage 'version.txt') -Value '9.9.9' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $stage 'mizo-organizer.ps1') -Value '# new' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $stage 'launcher.ps1') -Value '# launcher' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $stage 'open-organizer.vbs') -Value "' vbs" -Encoding UTF8
        $script:zip = Join-Path $TestDrive 'mizo-organizer-9.9.9.zip'
        Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $script:zip -Force
        $script:zipHash = (Get-FileHash -LiteralPath $script:zip -Algorithm SHA256).Hash.ToLowerInvariant()
        $script:manifest = [PSCustomObject]@{
            version = '9.9.9'; notes = 'test'; releasedAt = '2026-12-17'
            zipUrl = 'https://example.invalid/mizo-organizer-9.9.9.zip'
            sha256 = $script:zipHash
        }
        $script:manifestFile = Join-Path $TestDrive 'manifest.json'
        $script:manifest | ConvertTo-Json | Set-Content -LiteralPath $script:manifestFile -Encoding UTF8
    }
    It 'detects a newer version from a local manifest' {
        $check = Test-MizoUpdate -ManifestPath $script:manifestFile `
            -CurrentVersion '3.1.2' -Paths $script:updatePaths
        $check.UpdateAvailable | Should -BeTrue
        $check.RemoteVersion | Should -Be '9.9.9'
        $same = Test-MizoUpdate -ManifestPath $script:manifestFile `
            -CurrentVersion '9.9.9' -Paths $script:updatePaths
        $same.UpdateAvailable | Should -BeFalse
    }
    It 'refuses a non-https manifest URL' {
        $check = Test-MizoUpdate -ManifestUrl 'http://example.invalid/manifest.json' `
            -CurrentVersion '3.1.2' -Paths $script:updatePaths
        $check.UpdateAvailable | Should -BeFalse
    }
    It 'prepares an approved local update: hash, staging, backup, updater' {
        $action = New-MizoUpdateAction -Manifest $script:manifest `
            -Destination $script:updatePaths.AppDir -LocalZipPath $script:zip
        $r = Invoke-MizoUpdateInstall -Manifest $script:manifest `
            -Approval (New-MizoApproval -Actions @($action) -Purpose 'update') `
            -Paths $script:updatePaths -LocalZipPath $script:zip -PrepareOnly
        $r.Success | Should -BeTrue
        $r.Stage | Should -Be 'Prepared'
        Test-Path -LiteralPath (Join-Path $r.StagingDir 'version.txt') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $r.BackupDir 'version.txt') | Should -BeTrue
        (Get-Content -LiteralPath (Join-Path $r.BackupDir 'version.txt') -Raw).Trim() | Should -Be '3.1.2'
        Test-Path -LiteralPath $r.UpdaterPath | Should -BeTrue
        # data\ untouched, app\ not swapped yet in PrepareOnly mode:
        (Get-Content -LiteralPath (Join-Path $script:updatePaths.AppDir 'version.txt') -Raw).Trim() | Should -Be '3.1.2'
    }
    It 'refuses when the package hash does not match the manifest' {
        Mock -ModuleName MizoOrganizer.Core Send-MizoToRecycleBin { return $true }
        $badManifest = [PSCustomObject]@{
            version = '9.9.9'; notes = 'test'
            zipUrl = 'https://example.invalid/x.zip'; sha256 = ('a' * 64)
        }
        $action = New-MizoUpdateAction -Manifest $badManifest `
            -Destination $script:updatePaths.AppDir -LocalZipPath $script:zip
        $r = Invoke-MizoUpdateInstall -Manifest $badManifest `
            -Approval (New-MizoApproval -Actions @($action) -Purpose 'update') `
            -Paths $script:updatePaths -LocalZipPath $script:zip -PrepareOnly
        $r.Success | Should -BeFalse
        $r.Stage | Should -Be 'Verify'
    }
    It 'refuses without a matching approval (no silent update)' {
        $wrongManifest = [PSCustomObject]@{
            version = '9.9.9'; notes = 'different notes'
            zipUrl = 'https://example.invalid/other.zip'; sha256 = $script:zipHash
        }
        $wrongAction = New-MizoUpdateAction -Manifest $wrongManifest `
            -Destination $script:updatePaths.AppDir -LocalZipPath $script:zip
        $r = Invoke-MizoUpdateInstall -Manifest $script:manifest `
            -Approval (New-MizoApproval -Actions @($wrongAction) -Purpose 'update') `
            -Paths $script:updatePaths -LocalZipPath $script:zip -PrepareOnly
        $r.Success | Should -BeFalse
        $r.Stage | Should -Be 'Refused'
    }
}

Describe 'Previously untested functions' {
    It 'Get-MizoPaths derives install root from AppDir like the old program' {
        $root = Join-Path $TestDrive 'install-x'
        $fromApp = Get-MizoPaths -AppDir (Join-Path $root 'app')
        $fromApp.InstallRoot | Should -Be $root
        $fromApp.AppDir | Should -Be (Join-Path $root 'app')
        $fromApp.DataDir | Should -Be (Join-Path $root 'data')
        $flat = Get-MizoPaths -AppDir $root
        $flat.InstallRoot | Should -Be $root
        $explicit = Get-MizoPaths -InstallRoot $root
        $explicit.AppDir | Should -Be (Join-Path $root 'app')
        $explicit.LogFile | Should -BeLike '*mizo-organizer-log.txt'
        $explicit.LastMoveFile | Should -BeLike '*last-move.json'
        # Pure computation: creates nothing.
        Test-Path -LiteralPath $root | Should -BeFalse
    }
    It 'Write-MizoLog appends timestamped lines and creates the folder' {
        $log = Join-Path $TestDrive 'logdir\ops.txt'
        Write-MizoLog -Text 'SCAN done' -LogFile $log
        Write-MizoLog -Text 'EXECUTE done=1 failed=0' -LogFile $log
        $lines = @(Get-Content -LiteralPath $log -Encoding UTF8)
        $lines.Count | Should -Be 2
        $lines[0] | Should -Match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}  SCAN done$'
        $lines[1] | Should -Match 'EXECUTE done=1 failed=0$'
    }
    It 'Get-MizoFolderSize sums recursively and returns 0 for missing' {
        $dir = Join-Path $TestDrive 'sizes'
        Write-TestFile (Join-Path $dir 'a.bin') 1000 | Out-Null
        Write-TestFile (Join-Path $dir 'sub\b.bin') 2000 | Out-Null
        Get-MizoFolderSize -Path $dir | Should -Be 3000
        Get-MizoFolderSize -Path (Join-Path $TestDrive 'does-not-exist') | Should -Be 0
    }
    It 'Get-MizoDriveInfo reports existing and missing drives' {
        Mock -ModuleName MizoOrganizer.Core Get-PSDrive {
            param($Name)
            if ($Name -eq 'C') { return [PSCustomObject]@{ Free = [long]50GB; Used = [long]50GB } }
            return $null
        }
        $info = @(Get-MizoDriveInfo -Letters @('C', 'Q'))
        $info[0].Exists | Should -BeTrue
        $info[0].PercentFree | Should -Be 50
        $info[1].Exists | Should -BeFalse
        $info[1].Free | Should -Be 0
    }
    It 'Get-MizoManifestUrl prefers the user setting, then app config' {
        $appDir = Join-Path $TestDrive 'manifest-app'
        New-Item -ItemType Directory -Path $appDir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $appDir 'config.json') `
            -Value '{"manifestUrl":"https://example.invalid/from-config.json"}' -Encoding UTF8
        $fromConfig = Get-MizoManifestUrl -Settings ([PSCustomObject]@{ updateManifestUrl = '' }) -AppDir $appDir
        $fromConfig | Should -Be 'https://example.invalid/from-config.json'
        $fromSetting = Get-MizoManifestUrl `
            -Settings ([PSCustomObject]@{ updateManifestUrl = 'https://example.invalid/from-setting.json' }) `
            -AppDir $appDir
        $fromSetting | Should -Be 'https://example.invalid/from-setting.json'
        $none = Get-MizoManifestUrl -Settings ([PSCustomObject]@{ updateManifestUrl = '' }) `
            -AppDir (Join-Path $TestDrive 'no-config-here')
        $none | Should -Be ''
    }
}

Describe 'Protected-path guard bypasses' {
    It 'refuses relative, drive-relative, env-var, 8.3 and dotted forms' {
        Test-MizoProtectedPath 'Windows\System32\drivers' | Should -BeTrue
        Test-MizoProtectedPath 'C:Windows\System32' | Should -BeTrue
        Test-MizoProtectedPath '\Windows\System32' | Should -BeTrue
        Test-MizoProtectedPath '%SystemRoot%\System32' | Should -BeTrue
        Test-MizoProtectedPath 'C:\PROGRA~1\SomeApp\file.exe' | Should -BeTrue
        Test-MizoProtectedPath 'C:\Program Files (x86)\SomeApp' | Should -BeTrue
        Test-MizoProtectedPath 'C:\Windows.\System32' | Should -BeTrue
        Test-MizoProtectedPath 'C:\Users\Ahmed\..\..\Windows\System32' | Should -BeTrue
        Test-MizoProtectedPath '\\?\C:\Windows\System32' | Should -BeTrue
        Test-MizoProtectedPath 'C:/Windows/System32' | Should -BeTrue
        Test-MizoProtectedPath 'C:\Users\Ahmed\file.txt:hidden-stream' | Should -BeTrue
        Test-MizoProtectedPath '%UNDEFINED_MIZO_VAR%\file.txt' | Should -BeTrue
    }
    It 'resolves a junction pointing into a protected folder' {
        $link = Join-Path $TestDrive 'innocent-link'
        try {
            New-Item -ItemType Junction -Path $link -Target 'C:\Windows' -ErrorAction Stop | Out-Null
        } catch {
            Set-ItResult -Skipped -Because 'junction creation not permitted here'
            return
        }
        Test-MizoProtectedPath (Join-Path $link 'System32\drivers') | Should -BeTrue
        Test-MizoProtectedPath $link | Should -BeTrue
    }
    It 'still allows ordinary user paths' {
        Test-MizoProtectedPath 'C:\Users\Ahmed\Downloads\setup.exe' | Should -BeFalse
        Test-MizoProtectedPath 'D:\Mizo-Organized\Videos' | Should -BeFalse
    }
}

Describe 'Approval hardening' {
    BeforeAll {
        $script:hardActions = @(
            New-MizoAction -Type backup -Source 'C:\Users\Ahmed\Downloads\old.zip' `
                -Destination 'C:\Users\Ahmed\Mizo-Organizer-Backup\stamp' -Size 100
        )
    }
    It 'expires by default after a short lifetime, never never' {
        $approval = New-MizoApproval -Actions $script:hardActions
        $approval.ExpiresAt | Should -Not -BeNullOrEmpty
        $minutes = ([DateTime]::Parse($approval.ExpiresAt) - [DateTime]::Parse($approval.IssuedAt)).TotalMinutes
        $minutes | Should -BeGreaterOrEqual 14
        $minutes | Should -BeLessOrEqual 16
        $clamped = New-MizoApproval -Actions $script:hardActions -ExpiresInMinutes 10000
        $clampedMinutes = ([DateTime]::Parse($clamped.ExpiresAt) - [DateTime]::Parse($clamped.IssuedAt)).TotalMinutes
        $clampedMinutes | Should -BeLessOrEqual 61
        $zero = New-MizoApproval -Actions $script:hardActions -ExpiresInMinutes 0
        $zero.ExpiresAt | Should -Not -BeNullOrEmpty
    }
    It 'detects tampering with every field' {
        foreach ($field in @('Purpose', 'IssuedAt', 'ExpiresAt', 'Id', 'ActionCount')) {
            $approval = New-MizoApproval -Actions $script:hardActions
            switch ($field) {
                'Purpose' { $approval.Purpose = 'recycle-bin' }
                'IssuedAt' { $approval.IssuedAt = (Get-Date).AddDays(-1).ToString('yyyy-MM-ddTHH:mm:ss') }
                'ExpiresAt' { $approval.ExpiresAt = (Get-Date).AddDays(30).ToString('yyyy-MM-ddTHH:mm:ss') }
                'Id' { $approval.Id = [Guid]::NewGuid().ToString() }
                'ActionCount' { $approval.ActionCount = 99 }
            }
            (Test-MizoApproval -Approval $approval -Actions $script:hardActions).Valid |
                Should -BeFalse -Because "tampered $field must be detected"
        }
        $approval = New-MizoApproval -Actions $script:hardActions
        $approval.Actions = @()
        (Test-MizoApproval -Approval $approval -Actions $script:hardActions).Valid | Should -BeFalse
    }
    It 'checks purpose when expected' {
        $approval = New-MizoApproval -Actions $script:hardActions -Purpose 'execute'
        (Test-MizoApproval -Approval $approval -Actions $script:hardActions -ExpectedPurpose 'execute').Valid |
            Should -BeTrue
        (Test-MizoApproval -Approval $approval -Actions $script:hardActions -ExpectedPurpose 'recycle-bin').Valid |
            Should -BeFalse
        (Test-MizoApproval -Approval $approval -Actions $script:hardActions -ExpectedPurpose 'update').Valid |
            Should -BeFalse
    }
    It 'binds the explicit file list and snapshot' {
        $files = @([PSCustomObject]@{ Path = 'C:\Temp\a.tmp'; Size = 10; LastWriteTimeUtc = '2026-12-16T00:00:00.0000000Z' })
        $action = New-MizoAction -Type temp -Source 'C:\Temp' -Size 10 -Files $files
        $approval = New-MizoApproval -Actions @($action)
        $changedFile = New-MizoAction -Type temp -Source 'C:\Temp' -Size 10 -Files @(
            [PSCustomObject]@{ Path = 'C:\Temp\b.tmp'; Size = 10; LastWriteTimeUtc = '2026-12-16T00:00:00.0000000Z' })
        (Test-MizoApproval -Approval $approval -Actions @($changedFile)).Valid | Should -BeFalse
        $noFiles = New-MizoAction -Type temp -Source 'C:\Temp' -Size 10
        (Test-MizoApproval -Approval $approval -Actions @($noFiles)).Valid | Should -BeFalse
    }
}

Describe 'Execute re-measures reality and consumes approvals' {
    BeforeEach {
        $script:root2 = Join-Path $TestDrive ('install2-' + [Guid]::NewGuid().ToString('N'))
        $script:paths2 = New-TestPaths $script:root2
        $script:work2 = Join-Path $TestDrive ('work2-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:work2 -Force | Out-Null
        $script:backup2 = Join-Path $script:work2 'backup-stamp'
    }
    It 'refuses everything when a move source changed size after approval' {
        $file = Write-TestFile (Join-Path $script:work2 'grew.zip') 1000
        $actions = @(New-MizoAction -Type backup -Source $file -Destination $script:backup2 -Size 1000)
        $approval = New-MizoApproval -Actions $actions
        Write-TestFile $file 2000 | Out-Null
        $r = Invoke-MizoExecute -Actions $actions -Approval $approval -Paths $script:paths2
        $r.Success | Should -BeFalse
        $r.Done | Should -Be 0
        Test-Path -LiteralPath $file | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:backup2 'grew.zip') | Should -BeFalse
    }
    It 'refuses when an approved source vanished' {
        $file = Write-TestFile (Join-Path $script:work2 'gone.zip') 1000
        $actions = @(New-MizoAction -Type backup -Source $file -Destination $script:backup2 -Size 1000)
        $approval = New-MizoApproval -Actions $actions
        Remove-Item -LiteralPath $file -Force
        $r = Invoke-MizoExecute -Actions $actions -Approval $approval -Paths $script:paths2
        $r.Success | Should -BeFalse
        $r.Done | Should -Be 0
    }
    It 'approval is single-use: second execution is refused' {
        $file = Write-TestFile (Join-Path $script:work2 'once.zip') 1000
        $actions = @(New-MizoAction -Type backup -Source $file -Destination $script:backup2 -Size 1000)
        $approval = New-MizoApproval -Actions $actions
        $first = Invoke-MizoExecute -Actions $actions -Approval $approval -Paths $script:paths2
        $first.Success | Should -BeTrue
        (Test-MizoApproval -Approval $approval -Actions $actions -Paths $script:paths2).Valid | Should -BeFalse
        $second = Invoke-MizoExecute -Actions $actions -Approval $approval -Paths $script:paths2
        $second.Success | Should -BeFalse
        $second.Done | Should -Be 0
    }
    It 'temp sends exactly the approved list, never re-enumerates' {
        Mock -ModuleName MizoOrganizer.Core Send-MizoToRecycleBin {
            param($Path)
            Remove-Item -LiteralPath $Path -Force
            return $true
        }
        $tempDir = Join-Path $script:work2 'temp'
        $approvedFile = Write-TestFile (Join-Path $tempDir 'approved.tmp') 500
        $item = Get-Item -LiteralPath $approvedFile
        $files = @([PSCustomObject]@{
            Path = $approvedFile; Size = [long]500
            LastWriteTimeUtc = $item.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ') })
        $actions = @(New-MizoAction -Type temp -Source $tempDir -Size 500 -Files $files)
        $approval = New-MizoApproval -Actions $actions
        # Created after approval: must NOT be touched.
        $lateFile = Write-TestFile (Join-Path $tempDir 'late.tmp') 700
        $r = Invoke-MizoExecute -Actions $actions -Approval $approval -Paths $script:paths2
        $r.Success | Should -BeTrue
        Test-Path -LiteralPath $approvedFile | Should -BeFalse
        Test-Path -LiteralPath $lateFile | Should -BeTrue
    }
    It 'temp refuses when a listed file changed, and without a list' {
        $tempDir = Join-Path $script:work2 'temp2'
        $file = Write-TestFile (Join-Path $tempDir 'changed.tmp') 500
        $item = Get-Item -LiteralPath $file
        $files = @([PSCustomObject]@{
            Path = $file; Size = [long]500
            LastWriteTimeUtc = $item.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ') })
        $actions = @(New-MizoAction -Type temp -Source $tempDir -Size 500 -Files $files)
        $approval = New-MizoApproval -Actions $actions
        Write-TestFile $file 900 | Out-Null
        $r = Invoke-MizoExecute -Actions $actions -Approval $approval -Paths $script:paths2
        $r.Success | Should -BeFalse
        Test-Path -LiteralPath $file | Should -BeTrue

        $noList = @(New-MizoAction -Type cache -Source $tempDir -Size 900)
        $r2 = Invoke-MizoExecute -Actions $noList `
            -Approval (New-MizoApproval -Actions $noList) -Paths $script:paths2
        $r2.Success | Should -BeFalse
        Test-Path -LiteralPath $file | Should -BeTrue
    }
    It 'recycle refuses when bin contents changed or cannot be read' {
        Mock -ModuleName MizoOrganizer.Core Clear-MizoRecycleBinInternal { return $true }
        $actions = @(New-MizoAction -Type recycle -Size 1000 -Snapshot 'v1:abc123:1000:2')
        $changedState = [PSCustomObject]@{ Available = $true; Fingerprint = 'different'; Size = [long]1500; Count = 3 }
        $r = Invoke-MizoExecute -Actions $actions -Approval (New-MizoApproval -Actions $actions) `
            -RecycleBinApproval (New-MizoApproval -Actions $actions -Purpose 'recycle-bin') `
            -Paths $script:paths2 -RecycleBinStateOverride $changedState
        $r.Success | Should -BeFalse
        $r.Done | Should -Be 0
        $unavailable = [PSCustomObject]@{ Available = $false; Fingerprint = ''; Size = [long]0; Count = 0 }
        $r2 = Invoke-MizoExecute -Actions $actions -Approval (New-MizoApproval -Actions $actions) `
            -RecycleBinApproval (New-MizoApproval -Actions $actions -Purpose 'recycle-bin') `
            -Paths $script:paths2 -RecycleBinStateOverride $unavailable
        $r2.Success | Should -BeFalse
    }
    It 'does not record last-move when the original could not be recycled' {
        Mock -ModuleName MizoOrganizer.Core Invoke-MizoMoveVerified {
            return [PSCustomObject]@{
                Success = $false; Method = 'CrossDriveVerified'; Source = $Source
                Destination = (Join-Path $DestinationDir 'copy.zip'); Hash = 'x'
                SourceRecycled = $false; CrossVolume = $true
                Error = 'copy verified, original not recycled'
            }
        }
        $file = Write-TestFile (Join-Path $script:work2 'copy.zip') 1000
        $actions = @(New-MizoAction -Type backup -Source $file -Destination $script:backup2 -Size 1000)
        $r = Invoke-MizoExecute -Actions $actions -Approval (New-MizoApproval -Actions $actions) `
            -Paths $script:paths2
        $r.Success | Should -BeFalse
        @($r.MovePairs).Count | Should -Be 0
        Test-Path -LiteralPath $script:paths2.LastMoveFile | Should -BeFalse
    }
    It 'refuses a move destination inside the program folder or protected' {
        $file = Write-TestFile (Join-Path $script:work2 'dest.zip') 1000
        $intoProgram = @(New-MizoAction -Type backup -Source $file `
            -Destination (Join-Path $script:paths2.InstallRoot 'data') -Size 1000)
        $r = Invoke-MizoExecute -Actions $intoProgram `
            -Approval (New-MizoApproval -Actions $intoProgram) -Paths $script:paths2
        $r.Success | Should -BeFalse
        Test-Path -LiteralPath $file | Should -BeTrue
        $intoWindows = @(New-MizoAction -Type move -Source $file -Destination 'C:\Windows\Temp' -Size 1000)
        $r2 = Invoke-MizoExecute -Actions $intoWindows `
            -Approval (New-MizoApproval -Actions $intoWindows) -Paths $script:paths2
        $r2.Success | Should -BeFalse
        Test-Path -LiteralPath $file | Should -BeTrue
    }
}

Describe 'Move destination and volume guards' {
    BeforeEach {
        $script:mvSrc = Join-Path $TestDrive ('mvsrc-' + [Guid]::NewGuid().ToString('N'))
        $script:mvDst = Join-Path $TestDrive ('mvdst-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:mvSrc, $script:mvDst -Force | Out-Null
        $script:mvLog = Join-Path $TestDrive 'mv-log.txt'
    }
    It 'refuses destination inside the source folder' {
        $folder = Join-Path $script:mvSrc 'folder'
        Write-TestFile (Join-Path $folder 'a.txt') 100 | Out-Null
        $r = Invoke-MizoMoveVerified -Source $folder `
            -DestinationDir (Join-Path $folder 'inner') -LogFile $script:mvLog
        $r.Success | Should -BeFalse
        $r.Method | Should -Be 'Refused'
        Test-Path -LiteralPath (Join-Path $folder 'a.txt') | Should -BeTrue
    }
    It 'refuses destination in a protected folder and in the program folder' {
        $file = Write-TestFile (Join-Path $script:mvSrc 'a.txt') 100
        $r = Invoke-MizoMoveVerified -Source $file -DestinationDir 'C:\Program Files\Evil' `
            -LogFile $script:mvLog
        $r.Method | Should -Be 'Refused'
        $programDir = Join-Path $TestDrive 'program-dir'
        $r2 = Invoke-MizoMoveVerified -Source $file `
            -DestinationDir (Join-Path $programDir 'data') -ProgramDir $programDir `
            -LogFile $script:mvLog
        $r2.Method | Should -Be 'Refused'
        Test-Path -LiteralPath $file | Should -BeTrue
    }
    It 'treats UNC and junction destinations as cross-volume' {
        $file = Write-TestFile (Join-Path $script:mvSrc 'a.txt') 100
        Test-MizoCrossVolume -Source $file -DestinationDir '\\server\share\folder' | Should -BeTrue
        Test-MizoCrossVolume -Source $file -DestinationDir $script:mvDst | Should -BeFalse
        $link = Join-Path $TestDrive 'dst-link'
        try {
            New-Item -ItemType Junction -Path $link -Target $script:mvDst -ErrorAction Stop | Out-Null
            Test-MizoCrossVolume -Source $file -DestinationDir $link | Should -BeTrue
        } catch {
            Set-ItResult -Skipped -Because 'junction creation not permitted here'
        }
    }
    It 'treats a SUBST drive as cross-volume' {
        Mock -ModuleName MizoOrganizer.Core Get-MizoSubstDrives {
            return @{ 'D' = 'C:\Users\Ahmed\Downloads' }
        }
        Test-MizoCrossVolume -Source 'C:\Users\Ahmed\Downloads\a.zip' `
            -DestinationDir 'D:\Mizo-Organized' | Should -BeTrue
    }
    It 'reports a bad copy it could not clean up instead of staying silent' {
        Mock -ModuleName MizoOrganizer.Core Send-MizoToRecycleBin { return $false }
        $file = Write-TestFile (Join-Path $script:mvSrc 'precious.zip') 4096
        $dstDir = $script:mvDst
        $corruptHash = {
            param($p)
            if ($p -like ($dstDir + '*')) { return ('0' * 64) }
            return (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
        }.GetNewClosure()
        $r = Invoke-MizoMoveVerified -Source $file -DestinationDir $script:mvDst `
            -ForceCrossDrive -HashProvider $corruptHash -LogFile $script:mvLog
        $r.Success | Should -BeFalse
        $r.Error | Should -BeLike ('*' + (Join-Path $script:mvDst 'precious.zip') + '*')
        Test-Path -LiteralPath $file | Should -BeTrue
        # The leftover is named, not hidden:
        Test-Path -LiteralPath (Join-Path $script:mvDst 'precious.zip') | Should -BeTrue
    }
    It 'cleans a partial copy when the copy itself fails' {
        Mock -ModuleName MizoOrganizer.Core Copy-Item {
            param($LiteralPath, $Destination)
            [IO.File]::WriteAllBytes($Destination, (New-Object byte[] 10))
            throw 'simulated copy failure'
        }
        Mock -ModuleName MizoOrganizer.Core Send-MizoToRecycleBin {
            param($Path)
            Remove-Item -LiteralPath $Path -Recurse -Force
            return $true
        }
        $file = Write-TestFile (Join-Path $script:mvSrc 'partial.zip') 4096
        $r = Invoke-MizoMoveVerified -Source $file -DestinationDir $script:mvDst `
            -ForceCrossDrive -LogFile $script:mvLog
        $r.Success | Should -BeFalse
        Test-Path -LiteralPath $file | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:mvDst 'partial.zip') | Should -BeFalse
    }
}

Describe 'Duplicates: physical identity and keep priority' {
    It 'does not call the same file through overlapping folders a duplicate' {
        $a = Join-Path $TestDrive 'overlap'
        Write-TestFile (Join-Path $a 'sub\same.bin') (2MB) 65 | Out-Null
        $groups = @(Get-MizoDuplicates -Paths @($a, (Join-Path $a 'sub')))
        $groups.Count | Should -Be 0
    }
    It 'does not propose a hardlink of the kept file as a duplicate' {
        $a = Join-Path $TestDrive 'hl-a'; $b = Join-Path $TestDrive 'hl-b'
        New-Item -ItemType Directory -Path $a, $b -Force | Out-Null
        $original = Write-TestFile (Join-Path $a 'same.bin') (2MB) 65
        try {
            New-Item -ItemType HardLink -Path (Join-Path $b 'same.bin') -Target $original `
                -ErrorAction Stop | Out-Null
        } catch {
            Set-ItResult -Skipped -Because 'hardlink creation not permitted here'
            return
        }
        $groups = @(Get-MizoDuplicates -Paths @($a, $b))
        $groups.Count | Should -Be 0
    }
    It 'keeps the copy in the higher-priority user folder' {
        $downloads = Join-Path $TestDrive 'prio\Downloads'
        $documents = Join-Path $TestDrive 'prio\Documents'
        Write-TestFile (Join-Path $downloads 'same.bin') (2MB) 65 | Out-Null
        Write-TestFile (Join-Path $documents 'same.bin') (2MB) 65 | Out-Null
        # Input order puts Downloads first, priority puts Documents first.
        $groups = @(Get-MizoDuplicates -Paths @($downloads, $documents) `
            -KeepPriorityPaths @($documents, $downloads))
        $groups.Count | Should -Be 1
        $groups[0].Keep | Should -BeLike '*Documents*'
        $groups[0].Duplicates[0] | Should -BeLike '*Downloads*'
    }
}

Describe 'Update approval binding' {
    It 'refuses when version, package hash or notes change after approval' {
        $paths = New-TestPaths (Join-Path $TestDrive 'upd-bind')
        Set-Content -LiteralPath (Join-Path $paths.AppDir 'version.txt') -Value '3.1.1' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $paths.AppDir 'mizo-organizer.ps1') -Value '# old' -Encoding UTF8
        $zip = Write-TestFile (Join-Path $TestDrive 'upd-bind.zip') 100
        $manifest = [PSCustomObject]@{
            version = '3.1.2'; notes = 'approved notes'
            zipUrl = 'https://example.invalid/x.zip'; sha256 = ('b' * 64)
        }
        $action = New-MizoUpdateAction -Manifest $manifest -Destination $paths.AppDir -LocalZipPath $zip
        foreach ($tamper in @('version', 'sha256', 'notes')) {
            $changed = [PSCustomObject]@{
                version = $manifest.version; notes = $manifest.notes
                zipUrl = $manifest.zipUrl; sha256 = $manifest.sha256
            }
            switch ($tamper) {
                'version' { $changed.version = '3.1.3' }
                'sha256' { $changed.sha256 = ('c' * 64) }
                'notes' { $changed.notes = 'different notes' }
            }
            $r = Invoke-MizoUpdateInstall -Manifest $changed `
                -Approval (New-MizoApproval -Actions @($action) -Purpose 'update') `
                -Paths $paths -LocalZipPath $zip -PrepareOnly
            $r.Success | Should -BeFalse -Because "changed $tamper must invalidate the approval"
            $r.Stage | Should -Be 'Refused'
        }
    }
    It 'refuses an empty current app folder instead of faking a backup' {
        $paths = New-TestPaths (Join-Path $TestDrive 'upd-empty')
        # version.txt exists (current version known) but the program file
        # is missing: no real backup is possible.
        Set-Content -LiteralPath (Join-Path $paths.AppDir 'version.txt') -Value '3.1.1' -Encoding UTF8
        $stage = Join-Path $TestDrive 'upd-empty-src'
        New-Item -ItemType Directory -Path $stage -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $stage 'version.txt') -Value '9.9.9' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $stage 'mizo-organizer.ps1') -Value '# new' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $stage 'launcher.ps1') -Value '# launcher' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $stage 'open-organizer.vbs') -Value "' vbs" -Encoding UTF8
        $zip = Join-Path $TestDrive 'upd-empty.zip'
        Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
        $manifest = [PSCustomObject]@{
            version = '9.9.9'; notes = 'test'
            zipUrl = 'https://example.invalid/x.zip'
            sha256 = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $action = New-MizoUpdateAction -Manifest $manifest -Destination $paths.AppDir -LocalZipPath $zip
        $r = Invoke-MizoUpdateInstall -Manifest $manifest `
            -Approval (New-MizoApproval -Actions @($action) -Purpose 'update') `
            -Paths $paths -LocalZipPath $zip -PrepareOnly
        $r.Success | Should -BeFalse
        $r.Stage | Should -Be 'Backup'
        $r.BackupDir | Should -BeNullOrEmpty
    }
    It 'clears declinedVersion once an update is approved and prepared' {
        $paths = New-TestPaths (Join-Path $TestDrive 'upd-declined')
        Set-Content -LiteralPath (Join-Path $paths.AppDir 'version.txt') -Value '3.1.1' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $paths.AppDir 'mizo-organizer.ps1') -Value '# old' -Encoding UTF8
        $settings = Get-MizoSettings -SettingsFile $paths.SettingsFile
        $settings.declinedVersion = '9.9.9'
        Save-MizoSettings -Settings $settings -SettingsFile $paths.SettingsFile
        $stage = Join-Path $TestDrive 'upd-declined-src'
        New-Item -ItemType Directory -Path $stage -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $stage 'version.txt') -Value '9.9.9' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $stage 'mizo-organizer.ps1') -Value '# new' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $stage 'launcher.ps1') -Value '# launcher' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $stage 'open-organizer.vbs') -Value "' vbs" -Encoding UTF8
        $zip = Join-Path $TestDrive 'upd-declined.zip'
        Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
        $manifest = [PSCustomObject]@{
            version = '9.9.9'; notes = 'test'
            zipUrl = 'https://example.invalid/x.zip'
            sha256 = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $action = New-MizoUpdateAction -Manifest $manifest -Destination $paths.AppDir -LocalZipPath $zip
        $approval = New-MizoApproval -Actions @($action) -Purpose 'update'
        $r = Invoke-MizoUpdateInstall -Manifest $manifest -Approval $approval `
            -Paths $paths -LocalZipPath $zip -PrepareOnly
        $r.Success | Should -BeTrue
        (Get-MizoSettings -SettingsFile $paths.SettingsFile).declinedVersion | Should -Be ''
        # And the approval cannot be spent twice.
        $again = Invoke-MizoUpdateInstall -Manifest $manifest -Approval $approval `
            -Paths $paths -LocalZipPath $zip -PrepareOnly
        $again.Success | Should -BeFalse
        $again.Stage | Should -Be 'Refused'
    }
    It 'reports unknown current version instead of assuming one' {
        $paths = New-TestPaths (Join-Path $TestDrive 'upd-unknown')
        $manifestFile = Join-Path $TestDrive 'upd-unknown-manifest.json'
        [PSCustomObject]@{ version = '9.9.9'; notes = 'x'; zipUrl = 'https://example.invalid/x.zip'; sha256 = ('d' * 64) } |
            ConvertTo-Json | Set-Content -LiteralPath $manifestFile -Encoding UTF8
        $check = Test-MizoUpdate -ManifestPath $manifestFile -Paths $paths
        $check.UpdateAvailable | Should -BeFalse
        $check.CurrentVersion | Should -Be ''
    }
}

Describe 'SUBST drive guard (independent review 2)' {
    It 'resolves a SUBST letter to its real system target before judging' {
        Mock -ModuleName MizoOrganizer.Core Get-MizoSubstDrives {
            return @{ 'X' = 'C:\Windows' }
        }
        Test-MizoProtectedPath 'X:\System32\drivers' | Should -BeTrue
        Test-MizoProtectedPath 'X:\' | Should -BeTrue
        Test-MizoProtectedPath 'x:/System32' | Should -BeTrue
    }
    It 'follows SUBST chains and refuses cycles' {
        Mock -ModuleName MizoOrganizer.Core Get-MizoSubstDrives {
            return @{ 'Z' = 'Y:\System32'; 'Y' = 'C:\Windows'
                      'A' = 'B:\folder'; 'B' = 'A:\folder' }
        }
        Test-MizoProtectedPath 'Z:\drivers' | Should -BeTrue
        Test-MizoProtectedPath 'A:\file.txt' | Should -BeTrue
    }
    It 'allows a SUBST letter pointing at an ordinary user folder' {
        Mock -ModuleName MizoOrganizer.Core Get-MizoSubstDrives {
            return @{ 'Y' = 'C:\Users\Ahmed\Downloads' }
        }
        Test-MizoProtectedPath 'Y:\setup.zip' | Should -BeFalse
    }
    It 'never sends a system path reached through SUBST to the Recycle Bin' {
        Mock -ModuleName MizoOrganizer.Core Get-MizoSubstDrives {
            return @{ 'X' = 'C:\Windows' }
        }
        InModuleScope MizoOrganizer.Core {
            Send-MizoToRecycleBin -Path 'X:\System32\drivers\etc\hosts' |
                Should -BeFalse
        }
    }
    It 'refuses a move destination that is a system folder through SUBST' {
        Mock -ModuleName MizoOrganizer.Core Get-MizoSubstDrives {
            return @{ 'X' = 'C:\Program Files' }
        }
        $srcDir = Join-Path $TestDrive ('subst-src-' + [Guid]::NewGuid().ToString('N'))
        $file = Write-TestFile (Join-Path $srcDir 'a.txt') 100
        $r = Invoke-MizoMoveVerified -Source $file -DestinationDir 'X:\Evil' `
            -LogFile (Join-Path $TestDrive 'subst-log.txt')
        $r.Success | Should -BeFalse
        $r.Method | Should -Be 'Refused'
        Test-Path -LiteralPath $file | Should -BeTrue
    }
}
Describe 'Persistent approval consumption and early version validation (review 3)' {
    It 'Get-MizoPaths exposes the on-disk consumed-approvals store under data' {
        $paths = Get-MizoPaths -InstallRoot (Join-Path $TestDrive 'paths-store')
        $paths.ConsumedApprovalsFile |
            Should -Be (Join-Path $paths.DataDir 'consumed-approvals.log')
    }
    It 'single-use survives a module reload (restart) via the disk store' {
        $root = Join-Path $TestDrive ('install-' + [Guid]::NewGuid().ToString('N'))
        $paths = New-TestPaths $root
        $work = Join-Path $TestDrive ('work-' + [Guid]::NewGuid().ToString('N'))
        $file = Write-TestFile (Join-Path $work 'once.zip') 1000
        $actions = @(New-MizoAction -Type backup -Source $file `
            -Destination (Join-Path $work 'backup-stamp') -Size 1000)
        $approval = New-MizoApproval -Actions $actions
        (Invoke-MizoExecute -Actions $actions -Approval $approval `
            -Paths $paths).Success | Should -BeTrue
        Test-Path -LiteralPath $paths.ConsumedApprovalsFile | Should -BeTrue
        (Get-Content -LiteralPath $paths.ConsumedApprovalsFile -Raw) |
            Should -Match '[0-9a-f]{64}\t'
        # Simulate a restart: fresh module session, no memory cache; only
        # the disk store can refuse the replay.
        Import-Module (Join-Path $PSScriptRoot '..\app\core\MizoOrganizer.Core.psm1') -Force
        $check = Test-MizoApproval -Approval $approval -Actions $actions -Paths $paths
        $check.Valid | Should -BeFalse
        $check.Reason | Should -BeLike '*لمرة واحدة*'
        $second = Invoke-MizoExecute -Actions $actions -Approval $approval -Paths $paths
        $second.Success | Should -BeFalse
        $second.Done | Should -Be 0
    }
    It 'a corrupt consumed store fails closed and executes nothing' {
        $root = Join-Path $TestDrive ('install-' + [Guid]::NewGuid().ToString('N'))
        $paths = New-TestPaths $root
        Set-Content -LiteralPath $paths.ConsumedApprovalsFile `
            -Value 'garbage-line' -Encoding UTF8
        $work = Join-Path $TestDrive ('work-' + [Guid]::NewGuid().ToString('N'))
        $file = Write-TestFile (Join-Path $work 'keep.zip') 1000
        $actions = @(New-MizoAction -Type backup -Source $file `
            -Destination (Join-Path $work 'backup-stamp') -Size 1000)
        $approval = New-MizoApproval -Actions $actions
        (Test-MizoApproval -Approval $approval -Actions $actions `
            -Paths $paths).Valid | Should -BeFalse
        $r = Invoke-MizoExecute -Actions $actions -Approval $approval -Paths $paths
        $r.Success | Should -BeFalse
        $r.Done | Should -Be 0
        Test-Path -LiteralPath $file | Should -BeTrue
    }
    It 'update install refuses a traversal version before any path or download' {
        $paths = New-TestPaths (Join-Path $TestDrive 'upd-traversal')
        Set-Content -LiteralPath (Join-Path $paths.AppDir 'version.txt') `
            -Value '3.1.1' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $paths.AppDir 'mizo-organizer.ps1') `
            -Value '# old' -Encoding UTF8
        foreach ($badVersion in @('../../evil', '3.1.2/../../evil', '3', '3.1.x')) {
            $manifest = [PSCustomObject]@{
                version = $badVersion; notes = 'x'
                zipUrl = 'https://example.invalid/x.zip'; sha256 = ('a' * 64) }
            $dummyAction = New-MizoAction -Type update -Source 'x' `
                -Destination $paths.AppDir -Size 0 -Snapshot 'dummy'
            $r = Invoke-MizoUpdateInstall -Manifest $manifest `
                -Approval (New-MizoApproval -Actions @($dummyAction) -Purpose 'update') `
                -Paths $paths -PrepareOnly
            $r.Success | Should -BeFalse -Because "version [$badVersion]"
            $r.Stage | Should -Be 'Refused'
            { New-MizoUpdateAction -Manifest $manifest `
                -Destination $paths.AppDir } | Should -Throw
            $check = Test-MizoUpdate -Manifest $manifest `
                -CurrentVersion '3.1.1' -Paths $paths
            $check.UpdateAvailable | Should -BeFalse
        }
        # Nothing was staged or downloaded under the updates folder.
        if (Test-Path -LiteralPath $paths.UpdatesDir) {
            @(Get-ChildItem -LiteralPath $paths.UpdatesDir -Recurse).Count |
                Should -Be 0
        }
    }
    It 'settings security flags fail closed' {
        $file = Join-Path $TestDrive 'settings-strict.json'
        foreach ($case in @(
            [PSCustomObject]@{ Value = '"false"'; Expected = $false }
            [PSCustomObject]@{ Value = '2'; Expected = $false }
            [PSCustomObject]@{ Value = '"yes"'; Expected = $false }
            [PSCustomObject]@{ Value = '"true"'; Expected = $true }
            [PSCustomObject]@{ Value = 'true'; Expected = $true }
            [PSCustomObject]@{ Value = 'false'; Expected = $false }
        )) {
            $json = '{"updateManifestUrl":"","checkOnStartup":' + $case.Value +
                ',"declinedVersion":"../evil","lastUpdateCheck":""}'
            Set-Content -LiteralPath $file -Value $json -Encoding UTF8
            $settings = Get-MizoSettings -SettingsFile $file
            $settings.checkOnStartup | Should -Be $case.Expected `
                -Because "checkOnStartup=$($case.Value)"
            $settings.declinedVersion | Should -Be ''
        }
    }
}
