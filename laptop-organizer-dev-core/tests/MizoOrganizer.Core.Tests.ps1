<#
    Pester 5 tests for MizoOrganizer.Core.
    Run on Windows 11 (Windows PowerShell 5.1 or PowerShell 7):
        Install-Module Pester -Scope CurrentUser -MinimumVersion 5.0 -Force
        Invoke-Pester -Path .\tests\MizoOrganizer.Core.Tests.ps1 -Output Detailed
    The suite also runs under pwsh on Linux/macOS: Windows-only paths
    (Recycle Bin, registry, COM) are mocked or guarded in the module.
#>

BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '..\core\MizoOrganizer.Core.psm1'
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
        [IO.File]::WriteAllBytes($Path, (New-Object byte[] $Bytes | ForEach-Object { $Fill }))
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
        $actions = @(New-MizoAction -Type recycle -Size 1000)
        $approval = New-MizoApproval -Actions $actions
        $noSeparate = Invoke-MizoExecute -Actions $actions -Approval $approval -Paths $script:paths
        $noSeparate.Success | Should -BeFalse
        $sameObject = Invoke-MizoExecute -Actions $actions -Approval $approval `
            -RecycleBinApproval $approval -Paths $script:paths
        $sameObject.Success | Should -BeFalse
        $separate = New-MizoApproval -Actions $actions -Purpose 'recycle-bin'
        $ok = Invoke-MizoExecute -Actions $actions -Approval $approval `
            -RecycleBinApproval $separate -Paths $script:paths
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
        $wrong = Invoke-MizoUndo -Approval (New-MizoApproval -Actions @(
            New-MizoAction -Type undo -Source 'C:\nope' -Destination 'C:\' -Size 1)) -Paths $script:paths
        $wrong.Success | Should -BeFalse
        $r = Invoke-MizoUndo -Approval (New-MizoApproval -Actions $plan.Actions) -Paths $script:paths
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
            -BackupStamp '20261217-0100' -SkipGames -RecycleBinSizeOverride 777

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
        $info = Get-MizoPlayGamesInfo -LocalAppData $local -UserProfile (Join-Path $TestDrive 'pg-profile')
        $info.Size | Should -Be 4000
        $none = Get-MizoPlayGamesInfo -LocalAppData (Join-Path $TestDrive 'empty-local') `
            -UserProfile (Join-Path $TestDrive 'empty-profile')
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
        $action = New-MizoAction -Type update -Source $script:zip `
            -Destination $script:updatePaths.AppDir -Size 0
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
        $action = New-MizoAction -Type update -Source $script:zip `
            -Destination $script:updatePaths.AppDir -Size 0
        $r = Invoke-MizoUpdateInstall -Manifest $badManifest `
            -Approval (New-MizoApproval -Actions @($action) -Purpose 'update') `
            -Paths $script:updatePaths -LocalZipPath $script:zip -PrepareOnly
        $r.Success | Should -BeFalse
        $r.Stage | Should -Be 'Verify'
    }
    It 'refuses without a matching approval (no silent update)' {
        $wrongAction = New-MizoAction -Type update -Source 'https://example.invalid/other.zip' `
            -Destination $script:updatePaths.AppDir -Size 0
        $r = Invoke-MizoUpdateInstall -Manifest $script:manifest `
            -Approval (New-MizoApproval -Actions @($wrongAction) -Purpose 'update') `
            -Paths $script:updatePaths -LocalZipPath $script:zip -PrepareOnly
        $r.Success | Should -BeFalse
        $r.Stage | Should -Be 'Refused'
    }
}
