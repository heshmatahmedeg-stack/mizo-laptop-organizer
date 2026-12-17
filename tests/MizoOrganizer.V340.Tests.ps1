<#
    Pester 5 tests for the v3.4.0 additions (pure logic in core):
    drive-full alert thresholds, duplicate keep classification,
    restore-point boundary, broken-file header verdicts, device-card
    lines without identifiers, and settings backward compatibility.
    Run on Windows 11 (Windows PowerShell 5.1 or PowerShell 7):
        Install-Module Pester -Scope CurrentUser -MinimumVersion 5.0 -Force
        Invoke-Pester -Path .\tests\MizoOrganizer.V340.Tests.ps1 -Output Detailed
    Run during the independent 3.4.0 review under PowerShell 7.4.6 on
    Linux (pure logic only). UI behaviour (banner, toggles, preview,
    PNG rendering, Checkpoint-Computer) and Windows PowerShell 5.1
    still need a real Windows 11 run before publishing.
#>

BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '..\app\core\MizoOrganizer.Core.psm1'
    Import-Module $modulePath -Force
}

Describe 'Get-MizoDriveAlert thresholds (>=85% used OR <10GB free)' {
    It 'alerts at exactly 85 percent used' {
        (Get-MizoDriveAlert -UsedBytes (85GB) -FreeBytes (15GB)).Alert | Should -BeTrue
    }
    It 'does not alert at 84 percent with plenty free' {
        (Get-MizoDriveAlert -UsedBytes (84GB) -FreeBytes (16GB)).Alert | Should -BeFalse
    }
    It 'alerts when free space drops under 10GB even at low percent' {
        (Get-MizoDriveAlert -UsedBytes (50GB) -FreeBytes (9GB)).Alert | Should -BeTrue
    }
    It 'does not alert at exactly 10GB free and low percent' {
        (Get-MizoDriveAlert -UsedBytes (50GB) -FreeBytes (10GB)).Alert | Should -BeFalse
    }
    It 'does not alert at 84.6 percent even though it displays as 85' {
        $r = Get-MizoDriveAlert -UsedBytes (846GB) -FreeBytes (154GB)
        $r.PercentUsed | Should -Be 85
        $r.Alert | Should -BeFalse
    }
    It 'never alerts for a zero-size drive' {
        (Get-MizoDriveAlert -UsedBytes 0 -FreeBytes 0).Alert | Should -BeFalse
    }
}

Describe 'Select-MizoDuplicateKeep (newest / outside Downloads)' {
    BeforeAll {
        $script:downloads = 'C:\Users\Ahmed\Downloads'
        $script:old = [PSCustomObject]@{ FullName = 'C:\Users\Ahmed\Pictures\photo.jpg'; LastWriteTime = [datetime]'2026-01-01' }
        $script:newInDownloads = [PSCustomObject]@{ FullName = 'C:\Users\Ahmed\Downloads\photo.jpg'; LastWriteTime = [datetime]'2026-06-01' }
        $script:newOutside = [PSCustomObject]@{ FullName = 'C:\Users\Ahmed\Pictures\photo (1).jpg'; LastWriteTime = [datetime]'2026-03-01' }
    }
    It 'prefers outside Downloads over a newer Downloads copy' {
        $keep = Select-MizoDuplicateKeep -Copies @($script:newInDownloads, $script:old) -DownloadsPath $script:downloads
        $keep.FullName | Should -Be $script:old.FullName
    }
    It 'does not treat a sibling Downloads2 folder as Downloads' {
        $sibling = [PSCustomObject]@{ FullName = 'C:\Users\Ahmed\Downloads2\photo.jpg'; LastWriteTime = [datetime]'2026-06-01' }
        $keep = Select-MizoDuplicateKeep -Copies @($sibling, $script:old) -DownloadsPath $script:downloads
        $keep.FullName | Should -Be $sibling.FullName
    }
    It 'prefers the newest among copies outside Downloads' {
        $keep = Select-MizoDuplicateKeep -Copies @($script:old, $script:newOutside) -DownloadsPath $script:downloads
        $keep.FullName | Should -Be $script:newOutside.FullName
    }
}

Describe 'Test-MizoRestorePointNeeded boundary' {
    It 'needs a restore point for temp, cache and recycle actions' {
        Test-MizoRestorePointNeeded -Actions @([PSCustomObject]@{ Action = 'temp' }) | Should -BeTrue
        Test-MizoRestorePointNeeded -Actions @([PSCustomObject]@{ Action = 'cache' }) | Should -BeTrue
        Test-MizoRestorePointNeeded -Actions @([PSCustomObject]@{ Action = 'recycle' }) | Should -BeTrue
    }
    It 'skips it for a few simple moves, backups and broken-file recycles' {
        $few = @(
            [PSCustomObject]@{ Action = 'moveD' }
            [PSCustomObject]@{ Action = 'backup' }
            [PSCustomObject]@{ Action = 'broken' }
        )
        Test-MizoRestorePointNeeded -Actions $few | Should -BeFalse
    }
    It 'needs it for a wide batch of 10 or more items' {
        $many = 1..10 | ForEach-Object { [PSCustomObject]@{ Action = 'backup' } }
        Test-MizoRestorePointNeeded -Actions @($many) | Should -BeTrue
    }
    It 'accepts plain action-name strings' {
        Test-MizoRestorePointNeeded -Actions @('cache') | Should -BeTrue
        Test-MizoRestorePointNeeded -Actions @('backup') | Should -BeFalse
    }
}

Describe 'Test-MizoBrokenFileHeader (conservative)' {
    It 'accepts a real JPEG header' {
        Test-MizoBrokenFileHeader -Extension '.jpg' -HeaderBytes ([byte[]](0xFF, 0xD8, 0xFF, 0xE0)) | Should -Be 'ok'
    }
    It 'flags a text file renamed to .jpg' {
        Test-MizoBrokenFileHeader -Extension '.jpg' -HeaderBytes ([byte[]](0x68, 0x65, 0x6C, 0x6C)) | Should -Be 'broken'
    }
    It 'flags a file shorter than its header' {
        Test-MizoBrokenFileHeader -Extension '.png' -HeaderBytes ([byte[]](0x89, 0x50)) | Should -Be 'broken'
    }
    It 'never judges an unknown extension' {
        Test-MizoBrokenFileHeader -Extension '.xyz' -HeaderBytes ([byte[]](0x00, 0x01)) | Should -Be 'ok'
    }
    It 'accepts a PDF header after leading bytes (spec allows 1024)' {
        Test-MizoBrokenFileHeader -Extension '.pdf' -HeaderBytes ([byte[]](0x00, 0x0A, 0x25, 0x50, 0x44, 0x46)) | Should -Be 'ok'
        Test-MizoBrokenFileHeader -Extension '.pdf' -HeaderBytes ([byte[]](0x00, 0x0A, 0x25, 0x50, 0x44, 0x47)) | Should -Be 'broken'
    }
    It 'returns unverified when bytes could not be read' {
        Test-MizoBrokenFileHeader -Extension '.pdf' -HeaderBytes $null | Should -Be 'unverified'
    }
}

Describe 'Get-MizoDeviceCardLines (no sensitive identifiers)' {
    It 'summarises specs and never leaks serials or MACs' {
        $info = [PSCustomObject]@{
            System  = [PSCustomObject]@{ Manufacturer = 'Lenovo'; Model = 'Legion'; SerialNumber = 'SECRET123'; Identifier = 'UUID-SECRET' }
            Cpu     = [PSCustomObject]@{ Name = 'Intel i7'; Cores = 8 }
            Memory  = [PSCustomObject]@{ TotalGB = 16 }
            Gpu     = @([PSCustomObject]@{ Name = 'RTX 4060' })
            Disks   = @([PSCustomObject]@{ Model = 'Samsung SSD'; SizeGB = 512; SerialNumber = 'DISKSECRET' })
            Volumes = @([PSCustomObject]@{ Drive = 'C'; FreeGB = 100; SizeGB = 476 })
            Windows = [PSCustomObject]@{ Caption = 'Windows 11'; Version = '23H2' }
            Display = @([PSCustomObject]@{ Resolution = '1920x1080' })
            Battery = [PSCustomObject]@{ Present = $true; HealthPercent = 92 }
            Network = @([PSCustomObject]@{ Name = 'Wi-Fi'; MacAddress = 'AA:BB:CC:DD:EE:FF' })
        }
        $text = (Get-MizoDeviceCardLines -Info $info) -join "`n"
        $text | Should -Match 'Legion'
        $text | Should -Match 'RTX 4060'
        $text | Should -Not -Match 'SECRET'
        $text | Should -Not -Match 'AA:BB'
    }
}

Describe 'Settings v3.4 backward compatibility' {
    It 'fills quietMode/uiMode defaults for an old settings file' {
        $file = Join-Path $TestDrive 'settings.json'
        '{"updateManifestUrl":"","checkOnStartup":true,"declinedVersion":"","lastUpdateCheck":""}' |
            Set-Content -LiteralPath $file -Encoding UTF8
        $settings = Get-MizoSettings -SettingsFile $file
        $settings.quietMode | Should -BeFalse
        $settings.uiMode | Should -Be 'advanced'
        $settings.checkOnStartup | Should -BeTrue
    }
    It 'keeps saved quietMode and simple mode' {
        $file = Join-Path $TestDrive 'settings2.json'
        '{"quietMode":true,"uiMode":"simple"}' | Set-Content -LiteralPath $file -Encoding UTF8
        $settings = Get-MizoSettings -SettingsFile $file
        $settings.quietMode | Should -BeTrue
        $settings.uiMode | Should -Be 'simple'
    }
    It 'fails safe on corrupt v3.4 values' {
        $file = Join-Path $TestDrive 'settings3.json'
        '{"quietMode":"false","uiMode":"banana"}' | Set-Content -LiteralPath $file -Encoding UTF8
        $settings = Get-MizoSettings -SettingsFile $file
        $settings.quietMode | Should -BeFalse
        $settings.uiMode | Should -Be 'advanced'
    }
}
