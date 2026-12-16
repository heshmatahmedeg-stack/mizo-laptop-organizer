<#
    Pester 5 tests for the Mizo Plugin Host.
    Run on Windows 11: Invoke-Pester -Path .\tests\PluginHost.Tests.ps1 -Output Detailed
    NOT run in the current development environment (no pwsh there).
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\app\plugins\PluginHost.psm1') -Force

    function New-FakePlugin {
        param(
            [string]$Root, [string]$Id = 'fake-tool', [string]$Version = '1.0.0',
            [string[]]$Permissions = @('device.read'),
            [string]$EntryFunction = 'Invoke-FakeHello',
            [string]$EntryModule = 'FakeTool.psm1',
            [string]$Icon = 'icon.svg',
            [string]$FolderName = ''
        )
        $dir = Join-Path $Root $(if ($FolderName) { $FolderName } else { $Id })
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'icon.svg') -Value '<svg/>' -Encoding UTF8
        $module = @'
function Invoke-FakeHello {
    param([string]$Name = 'world', [switch]$IncludeSensitiveIdentifiers)
    return [PSCustomObject]@{
        Message = ('hello ' + $Name)
        Sensitive = [bool]$IncludeSensitiveIdentifiers
    }
}
function Invoke-FakeBoom {
    throw 'fake plugin exploded'
}
function Invoke-FakeExport {
    param([string]$Path, [switch]$IncludeSensitiveIdentifiers, [switch]$OverwriteExisting)
    if ((Test-Path -LiteralPath $Path) -and -not $OverwriteExisting) {
        throw 'refusing to overwrite existing file'
    }
    Set-Content -LiteralPath $Path -Value ('report sensitive=' + [bool]$IncludeSensitiveIdentifiers) -Encoding UTF8
    return [PSCustomObject]@{ Success = $true; Path = $Path }
}
function Invoke-FakeNotExported {
    return 'must never run through the host'
}
Export-ModuleMember -Function @('Invoke-FakeHello', 'Invoke-FakeBoom', 'Invoke-FakeExport')
'@
        Set-Content -LiteralPath (Join-Path $dir 'FakeTool.psm1') -Value $module -Encoding UTF8
        $commands = @(
            [PSCustomObject]@{ id = 'fake.hello'; title = 'مرحباً'
                entryFunction = $EntryFunction; requiredPermissions = @('device.read') }
            [PSCustomObject]@{ id = 'fake.boom'; title = 'انفجار'
                entryFunction = 'Invoke-FakeBoom'; requiredPermissions = @('device.read') }
        )
        if ($Permissions -contains 'report.export.local') {
            $commands += [PSCustomObject]@{ id = 'fake.export'; title = 'تصدير'
                entryFunction = 'Invoke-FakeExport'
                requiredPermissions = @('device.read', 'report.export.local') }
        }
        $manifest = [PSCustomObject]@{
            id = $Id; name = 'أداة وهمية'; icon = $Icon
            description = 'أداة للاختبار'; version = $Version; category = 'اختبار'
            entryModule = $EntryModule; permissions = $Permissions
            commands = $commands
        }
        $manifest | ConvertTo-Json -Depth 6 |
            Set-Content -LiteralPath (Join-Path $dir 'plugin.json') -Encoding UTF8
        return $dir
    }
}

Describe 'Manifest validation and catalog discovery' {
    It 'discovers a plugin from plugin.json alone (tools library)' {
        $root = Join-Path $TestDrive 'plugins-a'
        New-FakePlugin -Root $root | Out-Null
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $root)
        $catalog.Count | Should -Be 1
        $catalog[0].Id | Should -Be 'fake-tool'
        $catalog[0].Valid | Should -BeTrue
        $catalog[0].Enabled | Should -BeFalse
        $catalog[0].PermissionsGranted | Should -BeFalse
    }
    It 'rejects unknown permissions and undeclared command permissions' {
        $manifest = [PSCustomObject]@{
            id = 'bad'; name = 'x'; icon = 'i.svg'; description = 'x'
            version = '1.0.0'; category = 'x'; entryModule = 'x.psm1'
            permissions = @('everything.forever')
            commands = @([PSCustomObject]@{
                id = 'bad.cmd'; title = 'x'; entryFunction = 'Invoke-X'
                requiredPermissions = @('device.read') })
        }
        $check = Test-MizoPluginManifest -Manifest $manifest
        $check.Valid | Should -BeFalse
        ($check.Problems -join ' ') | Should -BeLike '*صلاحية غير معروفة*'
    }
    It 'the official device-info plugin manifest is valid' {
        $pluginsRoot = Join-Path $PSScriptRoot '..\app\plugins'
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $pluginsRoot `
            -RegistryPath (Join-Path $TestDrive 'empty-registry.json'))
        $device = $catalog | Where-Object Id -eq 'device-info'
        $device | Should -Not -BeNullOrEmpty
        $device.Valid | Should -BeTrue
        $device.Permissions | Should -Contain 'device.read'
        $device.Enabled | Should -BeFalse
    }
}

Describe 'Per-plugin permission approval' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ('plugins-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $script:root | Out-Null
        $script:registry = Join-Path $script:root 'registry.json'
        $script:logs = Join-Path $script:root 'logs'
    }
    It 'cannot enable or invoke before a bound permission grant' {
        $enable = Set-MizoPluginEnabled -PluginsRoot $script:root -PluginId 'fake-tool' -Enabled $true
        $enable.Success | Should -BeFalse
        $invoke = Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello' -LogRoot $script:logs
        $invoke.Success | Should -BeFalse
    }
    It 'grants exactly the approved permissions, single-use' {
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read')
        $grant = Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $approval -LogRoot $script:logs
        $grant.Success | Should -BeTrue
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $script:root)
        $catalog[0].Enabled | Should -BeTrue
        $catalog[0].GrantedPermissions | Should -Be @('device.read')
        # Same approval cannot be spent again.
        $again = Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $approval -LogRoot $script:logs
        $again.Success | Should -BeFalse
    }
    It 'refuses approval for different permissions or a tampered approval' {
        $wrongPerms = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read', 'files.organize')
        (Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $wrongPerms).Success | Should -BeFalse
        $tampered = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read')
        $tampered.Permissions = @('device.read', 'files.organize')
        (Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $tampered).Success | Should -BeFalse
        $wrongVersion = New-MizoPluginApproval -PluginId 'fake-tool' -Version '2.0.0' `
            -Permissions @('device.read')
        (Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $wrongVersion).Success | Should -BeFalse
    }
    It 'disable always works; remove unregisters' {
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read')
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $approval | Out-Null
        (Set-MizoPluginEnabled -PluginsRoot $script:root -PluginId 'fake-tool' -Enabled $false).Success |
            Should -BeTrue
        @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0].Enabled | Should -BeFalse
        (Remove-MizoPlugin -PluginsRoot $script:root -PluginId 'fake-tool').Success | Should -BeTrue
        $registry = Get-Content -LiteralPath $script:registry -Raw | ConvertFrom-Json
        $registry.plugins.PSObject.Properties['fake-tool'] | Should -BeNullOrEmpty
    }
}

Describe 'Invocation isolation and per-plugin log' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ('plugins-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $script:root | Out-Null
        $script:logs = Join-Path $script:root 'logs'
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read')
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $approval -LogRoot $script:logs | Out-Null
    }
    It 'invokes with structured input/output' {
        $r = Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello' -Arguments @{ Name = 'أبو أحمد' } -LogRoot $script:logs
        $r.Success | Should -BeTrue
        $r.Output.Message | Should -Be 'hello أبو أحمد'
    }
    It 'a failing plugin does not break the host or other commands' {
        $boom = Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.boom' -LogRoot $script:logs
        $boom.Success | Should -BeFalse
        $boom.Error | Should -BeLike '*exploded*'
        $after = Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello' -LogRoot $script:logs
        $after.Success | Should -BeTrue
        $log = Get-Content -LiteralPath (Join-Path $script:logs 'fake-tool.log') -Raw -Encoding UTF8
        $log | Should -BeLike '*INVOKE fake.boom success=False*'
        $log | Should -BeLike '*PERMISSIONS granted*'
    }
}

Describe 'Plugin updates: discovery, defer, verified install' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ('plugins-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $script:root | Out-Null
        $script:logs = Join-Path $script:root 'logs'
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read')
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $approval -LogRoot $script:logs | Out-Null
    }
    It 'reports new plugin, feature/fix and permission change distinctly' {
        $catalog = [PSCustomObject]@{ plugins = @(
            [PSCustomObject]@{ id = 'fake-tool'; version = '1.1.0'; changeType = 'feature'
                changes = 'وظيفة جديدة'; permissions = @('device.read', 'storage.read') }
            [PSCustomObject]@{ id = 'brand-new'; version = '0.1.0'; changeType = 'new'
                changes = 'أداة جديدة'; permissions = @('device.read') }
        ) }
        $check = Test-MizoPluginUpdates -PluginsRoot $script:root -Catalog $catalog
        $check.Success | Should -BeTrue
        $check.Notifications.Count | Should -Be 2
        $update = $check.Notifications | Where-Object PluginId -eq 'fake-tool'
        $update.Kind | Should -Be 'permission-change'
        $update.RequiresNewApproval | Should -BeTrue
        ($update.PermissionChanges -join ' ') | Should -BeLike '*+ storage.read*'
        ($check.Notifications | Where-Object PluginId -eq 'brand-new').Kind | Should -Be 'new-plugin'
    }
    It 'deferring hides that version, accepting unhides it' {
        $catalog = [PSCustomObject]@{ plugins = @(
            [PSCustomObject]@{ id = 'fake-tool'; version = '1.0.1'; changeType = 'fix'
                changes = 'إصلاح'; permissions = @('device.read') } ) }
        Set-MizoPluginUpdateDecision -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Version '1.0.1' -Decision Defer | Out-Null
        $deferred = Test-MizoPluginUpdates -PluginsRoot $script:root -Catalog $catalog
        $deferred.Notifications[0].Kind | Should -Be 'fix'
        $deferred.Notifications[0].Deferred | Should -BeTrue
        Set-MizoPluginUpdateDecision -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Version '1.0.1' -Decision Accept | Out-Null
        $accepted = Test-MizoPluginUpdates -PluginsRoot $script:root -Catalog $catalog
        $accepted.Notifications[0].Deferred | Should -BeFalse
    }
    It 'installs a verified update, backs up, and re-approval gates new permissions' {
        # Build v1.1.0 package with an extra permission.
        $pkgRoot = Join-Path $TestDrive ('pkg-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $pkgRoot -Version '1.1.0' `
            -Permissions @('device.read', 'storage.read') | Out-Null
        $zip = Join-Path $TestDrive 'fake-tool-1.1.0.zip'
        Compress-Archive -Path (Join-Path $pkgRoot 'fake-tool\*') -DestinationPath $zip -Force
        $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
        $entry = [PSCustomObject]@{
            id = 'fake-tool'; version = '1.1.0'; changeType = 'feature'; changes = 'جديد'
            permissions = @('device.read', 'storage.read'); sha256 = $hash
            signerThumbprint = 'ABC123'; zipUrl = 'https://example.invalid/fake.zip'
        }
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.1.0' `
            -Permissions @('device.read', 'storage.read') -Purpose 'plugin-update' `
            -Snapshot (Get-MizoPluginUpdateSnapshot -CatalogEntry $entry)
        $r = Install-MizoPluginUpdate -PluginsRoot $script:root -CatalogEntry $entry `
            -Approval $approval -LocalZipPath $zip -LogRoot $script:logs `
            -SignatureVerifier { param($p, $t) [PSCustomObject]@{ Valid = ($t -eq 'ABC123'); Reason = 'test' } }
        $r.Success | Should -BeTrue
        $r.BackupDir | Should -Not -BeNullOrEmpty
        Test-Path -LiteralPath (Join-Path $r.BackupDir 'plugin.json') | Should -BeTrue
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $script:root)
        $catalog[0].Version | Should -Be '1.1.0'
        # Added permission stays ungranted until a NEW approval; the
        # already-granted device.read and the enabled choice survive.
        $r.RequiresNewApproval | Should -BeTrue
        $catalog[0].Enabled | Should -BeTrue
        $catalog[0].GrantedPermissions | Should -Be @('device.read')
        $catalog[0].MissingPermissions | Should -Be @('storage.read')
        $catalog[0].PartiallyGranted | Should -BeTrue
        $regrant = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.1.0' `
            -Permissions @('storage.read')
        (Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $regrant).Success | Should -BeTrue
        $after = @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0]
        $after.Enabled | Should -BeTrue
        $after.PermissionsGranted | Should -BeTrue
    }
    It 'refuses hash mismatch and bad signature, keeping the old version' {
        $pkgRoot = Join-Path $TestDrive ('pkg-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $pkgRoot -Version '1.1.0' | Out-Null
        $zip = Join-Path $TestDrive 'fake-tool-bad.zip'
        Compress-Archive -Path (Join-Path $pkgRoot 'fake-tool\*') -DestinationPath $zip -Force
        $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()

        $badHashEntry = [PSCustomObject]@{
            id = 'fake-tool'; version = '1.1.0'; permissions = @('device.read')
            changes = 'تغيير معلن'; changeType = 'fix'
            sha256 = ('e' * 64); signerThumbprint = 'ABC123'
            zipUrl = 'https://example.invalid/fake.zip' }
        $badHashApproval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.1.0' `
            -Permissions @('device.read') -Purpose 'plugin-update' `
            -Snapshot (Get-MizoPluginUpdateSnapshot -CatalogEntry $badHashEntry)
        $r1 = Install-MizoPluginUpdate -PluginsRoot $script:root -CatalogEntry $badHashEntry `
            -Approval $badHashApproval -LocalZipPath $zip `
            -SignatureVerifier { param($p, $t) [PSCustomObject]@{ Valid = $true; Reason = 'test' } }
        $r1.Success | Should -BeFalse
        $r1.Stage | Should -Be 'Verify'

        $entry = [PSCustomObject]@{
            id = 'fake-tool'; version = '1.1.0'; permissions = @('device.read')
            changes = 'تغيير معلن'; changeType = 'fix'
            sha256 = $hash; signerThumbprint = 'ABC123'
            zipUrl = 'https://example.invalid/fake.zip' }
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.1.0' `
            -Permissions @('device.read') -Purpose 'plugin-update' `
            -Snapshot (Get-MizoPluginUpdateSnapshot -CatalogEntry $entry)
        $r2 = Install-MizoPluginUpdate -PluginsRoot $script:root -CatalogEntry $entry `
            -Approval $approval -LocalZipPath $zip `
            -SignatureVerifier { param($p, $t) [PSCustomObject]@{ Valid = $false; Reason = 'bad signer' } }
        $r2.Success | Should -BeFalse
        $r2.Stage | Should -Be 'Signature'
        @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0].Version | Should -Be '1.0.0'
    }
}

Describe 'Assistant command interface' {
    It 'documents the six assistant commands' {
        $commands = @(Get-MizoAssistantCommands)
        $commands.Count | Should -Be 6
        ($commands.Phrase -join '،') | Should -BeLike '*اعرض مواصفات جهازي*'
        ($commands.Phrase -join '،') | Should -BeLike '*حدّث الإضافات*'
    }
    It 'plugins.add lists the tools library; unknown commands are refused' {
        $root = Join-Path $TestDrive 'plugins-assistant'
        New-FakePlugin -Root $root | Out-Null
        $r = Invoke-MizoAssistantCommand -Command 'أضف أداة' -PluginsRoot $root
        $r.Success | Should -BeTrue
        @($r.Output.Tools).Count | Should -Be 1
        $unknown = Invoke-MizoAssistantCommand -Command 'اعمل قهوة' -PluginsRoot $root
        $unknown.Success | Should -BeFalse
    }
    It 'device commands require the granted device-info plugin' {
        $root = Join-Path $TestDrive 'plugins-assistant2'
        New-FakePlugin -Root $root | Out-Null
        $r = Invoke-MizoAssistantCommand -Command 'اعرض مواصفات جهازي' -PluginsRoot $root
        $r.Success | Should -BeFalse
    }
}

Describe 'Entry function and package containment (independent review 2)' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ('plugins-' + [Guid]::NewGuid().ToString('N'))
    }
    It 'rejects entryModule/icon/ui paths escaping the plugin folder' {
        foreach ($bad in @('../outside.psm1', '..\\outside.psm1',
                           'C:\Windows\evil.psm1', '\\server\share\evil.psm1',
                           '/etc/evil.psm1', 'sub/../../evil.psm1')) {
            $manifest = [PSCustomObject]@{
                id = 'fake-tool'; name = 'x'; icon = 'icon.svg'; description = 'x'
                version = '1.0.0'; category = 'x'; entryModule = $bad
                permissions = @('device.read')
                commands = @([PSCustomObject]@{ id = 'fake.hello'; title = 'x'
                    entryFunction = 'Invoke-FakeHello'
                    requiredPermissions = @('device.read') })
            }
            (Test-MizoPluginManifest -Manifest $manifest).Valid | Should -BeFalse -Because $bad
        }
        $manifest.entryModule = 'FakeTool.psm1'
        $manifest.icon = '../../icon.svg'
        (Test-MizoPluginManifest -Manifest $manifest).Valid | Should -BeFalse
        $manifest.icon = 'icon.svg'
        $manifest | Add-Member -NotePropertyName 'ui' `
            -NotePropertyValue ([PSCustomObject]@{ entry = '../index.html' })
        (Test-MizoPluginManifest -Manifest $manifest).Valid | Should -BeFalse
        $manifest.ui.entry = 'index.html'
        (Test-MizoPluginManifest -Manifest $manifest).Valid | Should -BeTrue
    }
    It 'rejects host commands and malformed names as entryFunction' {
        foreach ($bad in @('Remove-Item', 'Invoke-Expression', 'Start-Process',
                           'hello', 'Invoke Fake', '..\Invoke-Fake')) {
            $manifest = [PSCustomObject]@{
                id = 'fake-tool'; name = 'x'; icon = 'icon.svg'; description = 'x'
                version = '1.0.0'; category = 'x'; entryModule = 'FakeTool.psm1'
                permissions = @('device.read')
                commands = @([PSCustomObject]@{ id = 'fake.hello'; title = 'x'
                    entryFunction = $bad; requiredPermissions = @('device.read') })
            }
            (Test-MizoPluginManifest -Manifest $manifest).Valid | Should -BeFalse -Because $bad
        }
    }
    It 'refuses to invoke a function the plugin module does not export' {
        New-FakePlugin -Root $script:root -EntryFunction 'Invoke-FakeNotExported' | Out-Null
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read')
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $approval | Out-Null
        $r = Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello'
        $r.Success | Should -BeFalse
        $r.Error | Should -BeLike '*مش مصدّرة من وحدة الإضافة نفسها*'
    }
    It 'refuses a host cmdlet even when the manifest declares it' {
        New-FakePlugin -Root $script:root -EntryFunction 'Get-Date' | Out-Null
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read')
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $approval | Out-Null
        $r = Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello'
        $r.Success | Should -BeFalse
    }
    It 'device-info is a self-contained package inside its own folder' {
        $pluginsRoot = Join-Path $PSScriptRoot '..\app\plugins'
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $pluginsRoot `
            -RegistryPath (Join-Path $TestDrive 'empty-registry2.json'))
        $device = $catalog | Where-Object Id -eq 'device-info'
        $device.Valid | Should -BeTrue
        $device.Manifest.entryModule | Should -Be 'MizoDeviceInfo.psm1'
        $device.Manifest.icon | Should -Be 'icon.svg'
        $device.Manifest.ui.entry | Should -Be 'index.html'
        foreach ($file in @('plugin.json', 'MizoDeviceInfo.psm1', 'icon.svg',
                            'index.html')) {
            Test-Path -LiteralPath (Join-Path $device.PluginDir $file) | Should -BeTrue
        }
        # No second copy of the code outside the plugin folder: removing
        # the folder removes the plugin.
        Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\device-info') |
            Should -BeFalse
    }
    It 'duplicate plugin ids are both invalid and cannot be granted' {
        New-FakePlugin -Root $script:root | Out-Null
        New-FakePlugin -Root $script:root -FolderName 'other-folder' | Out-Null
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $script:root)
        @($catalog | Where-Object Id -eq 'fake-tool').Count | Should -Be 2
        foreach ($entry in $catalog) {
            $entry.Valid | Should -BeFalse
            $entry.Enabled | Should -BeFalse
        }
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read')
        (Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $approval).Success | Should -BeFalse
    }
    It 'logs per plugin by default without an explicit LogRoot' {
        New-FakePlugin -Root $script:root | Out-Null
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read')
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $approval | Out-Null
        $r = Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello'
        $r.Success | Should -BeTrue
        $logFile = Join-Path $script:root 'logs\fake-tool.log'
        Test-Path -LiteralPath $logFile | Should -BeTrue
        (Get-Content -LiteralPath $logFile -Raw -Encoding UTF8) |
            Should -BeLike '*INVOKE fake.hello success=True*'
    }
}

Describe 'Partial grants and bound sensitive/export approvals (review 2)' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ('plugins-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $script:root `
            -Permissions @('device.read', 'report.export.local') | Out-Null
    }
    It 'grants a subset without forcing report.export.local' {
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read')
        $grant = Grant-MizoPluginPermissions -PluginsRoot $script:root `
            -PluginId 'fake-tool' -Approval $approval
        $grant.Success | Should -BeTrue
        $grant.GrantedPermissions | Should -Be @('device.read')
        $grant.MissingPermissions | Should -Be @('report.export.local')
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0]
        $catalog.Enabled | Should -BeTrue
        $catalog.PartiallyGranted | Should -BeTrue
        $catalog.PermissionsGranted | Should -BeFalse
        (Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello').Success | Should -BeTrue
        $exportPath = Join-Path $TestDrive 'partial-report.txt'
        $export = Invoke-MizoPluginCommand -PluginsRoot $script:root `
            -PluginId 'fake-tool' -CommandId 'fake.export' `
            -Arguments @{ Path = $exportPath }
        $export.Success | Should -BeFalse
        $export.Error | Should -BeLike '*report.export.local*'
        Test-Path -LiteralPath $exportPath | Should -BeFalse
    }
    It 'a later grant adds permissions but never re-enables a disabled plugin' {
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('device.read')) | Out-Null
        Set-MizoPluginEnabled -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Enabled $false | Out-Null
        $grant = Grant-MizoPluginPermissions -PluginsRoot $script:root `
            -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('report.export.local'))
        $grant.Success | Should -BeTrue
        $grant.Enabled | Should -BeFalse
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0]
        $catalog.Enabled | Should -BeFalse
        $catalog.PermissionsGranted | Should -BeTrue
        (Set-MizoPluginEnabled -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Enabled $true).Success | Should -BeTrue
    }
    It 'sensitive identifiers need a bound approval, single-use, per command' {
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('device.read')) | Out-Null
        $noApproval = Invoke-MizoPluginCommand -PluginsRoot $script:root `
            -PluginId 'fake-tool' -CommandId 'fake.hello' `
            -Arguments @{ IncludeSensitiveIdentifiers = $true }
        $noApproval.Success | Should -BeFalse
        $noApproval.Error | Should -BeLike '*موافقة مرتبطة*'
        $wrongCommand = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read') -Purpose 'sensitive-identifiers' `
            -Snapshot 'fake.boom'
        (Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello' -Approval $wrongCommand `
            -Arguments @{ IncludeSensitiveIdentifiers = $true }).Success |
            Should -BeFalse
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read') -Purpose 'sensitive-identifiers' `
            -Snapshot 'fake.hello'
        $ok = Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello' -Approval $approval `
            -Arguments @{ IncludeSensitiveIdentifiers = $true }
        $ok.Success | Should -BeTrue
        $ok.Output.Sensitive | Should -BeTrue
        (Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello' -Approval $approval `
            -Arguments @{ IncludeSensitiveIdentifiers = $true }).Success |
            Should -BeFalse
    }
    It 'report export is bound to the chosen path and overwrite flag' {
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('device.read', 'report.export.local')) | Out-Null
        $exportPath = Join-Path $TestDrive ('chosen-' + [Guid]::NewGuid().ToString('N') + '.txt')
        $free = Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.export' -Arguments @{ Path = $exportPath }
        $free.Success | Should -BeFalse
        Test-Path -LiteralPath $exportPath | Should -BeFalse
        $wrongPath = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read', 'report.export.local') `
            -Purpose 'report-export' `
            -Snapshot (Get-MizoPluginExportSnapshot -Path (Join-Path $TestDrive 'other.txt'))
        (Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.export' -Approval $wrongPath `
            -Arguments @{ Path = $exportPath }).Success | Should -BeFalse
        Test-Path -LiteralPath $exportPath | Should -BeFalse
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read', 'report.export.local') `
            -Purpose 'report-export' `
            -Snapshot (Get-MizoPluginExportSnapshot -Path $exportPath)
        (Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.export' -Approval $approval `
            -Arguments @{ Path = $exportPath }).Success | Should -BeTrue
        Test-Path -LiteralPath $exportPath | Should -BeTrue
        # Overwriting needs its own bound flag in the snapshot.
        $noOverwrite = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read', 'report.export.local') `
            -Purpose 'report-export' `
            -Snapshot (Get-MizoPluginExportSnapshot -Path $exportPath)
        (Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.export' -Approval $noOverwrite `
            -Arguments @{ Path = $exportPath }).Success | Should -BeFalse
        $overwrite = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read', 'report.export.local') `
            -Purpose 'report-export' `
            -Snapshot (Get-MizoPluginExportSnapshot -Path $exportPath -OverwriteExisting)
        (Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.export' -Approval $overwrite `
            -Arguments @{ Path = $exportPath; OverwriteExisting = $true }).Success |
            Should -BeTrue
    }
    It 'assistant device.specs refuses sensitive identifiers from Arguments alone' {
        $r = Invoke-MizoAssistantCommand -Command 'device.specs' `
            -PluginsRoot $script:root `
            -Arguments @{ IncludeSensitiveIdentifiers = $true }
        $r.Success | Should -BeFalse
        $r.Error | Should -BeLike '*موافقة مرتبطة*'
    }
}

Describe 'Update preservation and approval binding (review 2)' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ('plugins-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $script:root | Out-Null
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('device.read')) | Out-Null
    }
    BeforeAll {
    function New-UpdatePackage {
        param([string]$Version = '1.0.1')
        $pkgRoot = Join-Path $TestDrive ('pkg-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $pkgRoot -Version $Version | Out-Null
        $zip = Join-Path $TestDrive ('fake-tool-' + $Version + '-' +
            [Guid]::NewGuid().ToString('N') + '.zip')
        Compress-Archive -Path (Join-Path $pkgRoot 'fake-tool\*') `
            -DestinationPath $zip -Force
        $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
        $entry = [PSCustomObject]@{
            id = 'fake-tool'; version = $Version; changeType = 'fix'
            changes = 'إصلاح معلن للمستخدم'; permissions = @('device.read')
            sha256 = $hash; signerThumbprint = 'ABC123'
            zipUrl = 'https://example.invalid/fake.zip' }
        return [PSCustomObject]@{ Zip = $zip; Entry = $entry }
    }
    }
    It 'an update never re-enables a plugin the user disabled' {
        Set-MizoPluginEnabled -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Enabled $false | Out-Null
        $pkg = New-UpdatePackage
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.1' `
            -Permissions @('device.read') -Purpose 'plugin-update' `
            -Snapshot (Get-MizoPluginUpdateSnapshot -CatalogEntry $pkg.Entry)
        $r = Install-MizoPluginUpdate -PluginsRoot $script:root `
            -CatalogEntry $pkg.Entry -Approval $approval -LocalZipPath $pkg.Zip `
            -SignatureVerifier { param($p, $t) [PSCustomObject]@{ Valid = $true; Reason = 'test' } }
        $r.Success | Should -BeTrue
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0]
        $catalog.Version | Should -Be '1.0.1'
        $catalog.Enabled | Should -BeFalse
        $catalog.RegistryEnabled | Should -BeFalse
        $catalog.GrantedPermissions | Should -Be @('device.read')
        (Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello').Success | Should -BeFalse
        (Set-MizoPluginEnabled -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Enabled $true).Success | Should -BeTrue
        # The replaced previous version was moved aside, not deleted.
        $replaced = @(Get-ChildItem -LiteralPath (Join-Path $script:root '.backups') `
            -Directory | Where-Object { $_.Name -like 'fake-tool-replaced-*' })
        $replaced.Count | Should -BeGreaterOrEqual 1
        $oldManifest = Get-Content -LiteralPath (Join-Path $replaced[0].FullName 'plugin.json') `
            -Raw | ConvertFrom-Json
        $oldManifest.version | Should -Be '1.0.0'
    }
    It 'update approval binds signer, changes text and download URL' {
        $pkg = New-UpdatePackage
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.1' `
            -Permissions @('device.read') -Purpose 'plugin-update' `
            -Snapshot (Get-MizoPluginUpdateSnapshot -CatalogEntry $pkg.Entry)
        foreach ($tamper in @('signerThumbprint', 'changes', 'zipUrl')) {
            $entry = [PSCustomObject]@{
                id = $pkg.Entry.id; version = $pkg.Entry.version
                changeType = $pkg.Entry.changeType; changes = $pkg.Entry.changes
                permissions = $pkg.Entry.permissions; sha256 = $pkg.Entry.sha256
                signerThumbprint = $pkg.Entry.signerThumbprint
                zipUrl = $pkg.Entry.zipUrl }
            $entry.$tamper = 'https://evil.invalid/changed'
            if ($tamper -eq 'signerThumbprint') { $entry.$tamper = 'DEADBEEF' }
            if ($tamper -eq 'changes') { $entry.$tamper = 'تغييرات مختلفة عن المعروضة' }
            $r = Install-MizoPluginUpdate -PluginsRoot $script:root `
                -CatalogEntry $entry -Approval $approval -LocalZipPath $pkg.Zip `
                -SignatureVerifier { param($p, $t) [PSCustomObject]@{ Valid = $true; Reason = 'test' } }
            $r.Success | Should -BeFalse -Because $tamper
            $r.Stage | Should -Be 'Refused'
        }
        @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0].Version |
            Should -Be '1.0.0'
    }
    It 'the plugin host contains no permanent-delete call' {
        $hostSource = Get-Content -LiteralPath `
            (Join-Path $PSScriptRoot '..\app\plugins\PluginHost.psm1') -Raw -Encoding UTF8
        $hostSource | Should -Not -Match 'Remove-Item\s+-'
    }
}
Describe 'Strict security-flag normalisation (review 3)' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ('plugins-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $script:root `
            -Permissions @('device.read', 'report.export.local') | Out-Null
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('device.read', 'report.export.local')) | Out-Null
    }
    It 'rejects 2, yes, on, -1 and null for IncludeSensitiveIdentifiers' {
        foreach ($bad in @(2, 'yes', 'on', -1, $null, '1', '')) {
            $r = Invoke-MizoPluginCommand -PluginsRoot $script:root `
                -PluginId 'fake-tool' -CommandId 'fake.hello' `
                -Arguments @{ IncludeSensitiveIdentifiers = $bad }
            $r.Success | Should -BeFalse -Because "value [$bad] must be refused"
            $r.Error | Should -BeLike '*IncludeSensitiveIdentifiers*'
            $r.Output | Should -BeNullOrEmpty
        }
    }
    It 'accepts false, 0 and $false as genuinely false without approval' {
        foreach ($off in @('false', 'FALSE', 0, $false)) {
            $r = Invoke-MizoPluginCommand -PluginsRoot $script:root `
                -PluginId 'fake-tool' -CommandId 'fake.hello' `
                -Arguments @{ IncludeSensitiveIdentifiers = $off }
            $r.Success | Should -BeTrue -Because "value [$off] is explicit false"
            $r.Output.Sensitive | Should -BeFalse
        }
    }
    It 'accepts true and 1 only with the bound approval, normalised to bool' {
        foreach ($on in @('true', 1, $true)) {
            $noApproval = Invoke-MizoPluginCommand -PluginsRoot $script:root `
                -PluginId 'fake-tool' -CommandId 'fake.hello' `
                -Arguments @{ IncludeSensitiveIdentifiers = $on }
            $noApproval.Success | Should -BeFalse -Because "value [$on] needs approval"
            $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('device.read') -Purpose 'sensitive-identifiers' `
                -Snapshot 'fake.hello'
            $ok = Invoke-MizoPluginCommand -PluginsRoot $script:root `
                -PluginId 'fake-tool' -CommandId 'fake.hello' -Approval $approval `
                -Arguments @{ IncludeSensitiveIdentifiers = $on }
            $ok.Success | Should -BeTrue
            $ok.Output.Sensitive | Should -BeTrue
        }
    }
    It 'OverwriteExisting false-string never overwrites; 2/yes refused before consuming approval' {
        $exportPath = Join-Path $TestDrive ('strict-' + [Guid]::NewGuid().ToString('N') + '.txt')
        Set-Content -LiteralPath $exportPath -Value 'old-content' -Encoding UTF8
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read', 'report.export.local') `
            -Purpose 'report-export' `
            -Snapshot (Get-MizoPluginExportSnapshot -Path $exportPath)
        foreach ($bad in @(2, 'yes')) {
            $r = Invoke-MizoPluginCommand -PluginsRoot $script:root `
                -PluginId 'fake-tool' -CommandId 'fake.export' -Approval $approval `
                -Arguments @{ Path = $exportPath; OverwriteExisting = $bad }
            $r.Success | Should -BeFalse -Because "OverwriteExisting [$bad] must be refused"
            $r.Error | Should -BeLike '*OverwriteExisting*'
            (Get-Content -LiteralPath $exportPath -Raw) | Should -BeLike '*old-content*'
        }
        # The invalid flags refused BEFORE the approval was consumed, and
        # the string 'false' reaches the plugin as a real $false switch:
        # it refuses to overwrite the existing file.
        $noOverwrite = Invoke-MizoPluginCommand -PluginsRoot $script:root `
            -PluginId 'fake-tool' -CommandId 'fake.export' -Approval $approval `
            -Arguments @{ Path = $exportPath; OverwriteExisting = 'false' }
        $noOverwrite.Success | Should -BeFalse
        (Get-Content -LiteralPath $exportPath -Raw) | Should -BeLike '*old-content*'
    }
    It 'Set-MizoPluginEnabled strictly normalises Enabled' {
        (Set-MizoPluginEnabled -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Enabled 'false').Success | Should -BeTrue
        @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0].Enabled | Should -BeFalse
        foreach ($bad in @(2, 'yes', $null)) {
            (Set-MizoPluginEnabled -PluginsRoot $script:root -PluginId 'fake-tool' `
                -Enabled $bad).Success | Should -BeFalse -Because "Enabled [$bad]"
            @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0].Enabled | Should -BeFalse
        }
        (Set-MizoPluginEnabled -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Enabled 'true').Enabled | Should -BeTrue
        (Set-MizoPluginEnabled -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Enabled 0).Enabled | Should -BeFalse
        (Set-MizoPluginEnabled -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Enabled 1).Enabled | Should -BeTrue
    }
    It 'a tampered registry enabled flag fails closed' {
        $registryPath = Join-Path $script:root 'registry.json'
        foreach ($tampered in @('false', 2, 'yes')) {
            $registry = [PSCustomObject]@{ plugins = [PSCustomObject]@{
                'fake-tool' = [PSCustomObject]@{
                    enabled = $tampered
                    grantedPermissions = @('device.read', 'report.export.local')
                    grantedForVersion = '1.0.0'; deferredVersion = '' } } }
            $registry | ConvertTo-Json -Depth 6 |
                Set-Content -LiteralPath $registryPath -Encoding UTF8
            $catalog = @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0]
            $catalog.RegistryEnabled | Should -BeFalse -Because "enabled=[$tampered]"
            $catalog.Enabled | Should -BeFalse
        }
    }
}

Describe 'Assistant permissions are enforced (review 3)' {
    BeforeAll {
        function New-FakeDeviceInfo {
            param([string]$Root)
            $dir = Join-Path $Root 'device-info'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir 'icon.svg') -Value '<svg/>' -Encoding UTF8
            $module = @'
function Get-MizoDeviceInfo {
    param([switch]$IncludeSensitiveIdentifiers)
    return [PSCustomObject]@{
        Sensitive = [bool]$IncludeSensitiveIdentifiers
        Gpu = 'fake-gpu'; Memory = [PSCustomObject]@{ TotalGB = 16 }
        Disks = @('disk0'); Volumes = @('C:'); Unavailable = @()
    }
}
function Get-MizoDeviceAnalysis {
    param($Info)
    return [PSCustomObject]@{
        Weaknesses = @(); Recommendations = @(); Unknown = @()
        SuitableFor = @('office'); Upgrades = @()
    }
}
Export-ModuleMember -Function @('Get-MizoDeviceInfo', 'Get-MizoDeviceAnalysis')
'@
            Set-Content -LiteralPath (Join-Path $dir 'MizoDeviceInfo.psm1') `
                -Value $module -Encoding UTF8
            $manifest = [PSCustomObject]@{
                id = 'device-info'; name = 'مواصفات جهازي'; icon = 'icon.svg'
                description = 'اختبار'; version = '0.1.0'; category = 'الجهاز'
                entryModule = 'MizoDeviceInfo.psm1'
                permissions = @('device.read', 'storage.read',
                                'report.export.local', 'assistant.commands')
                commands = @(
                    [PSCustomObject]@{ id = 'device.scan'; title = 'افحص'
                        entryFunction = 'Get-MizoDeviceInfo'
                        requiredPermissions = @('device.read') }
                    [PSCustomObject]@{ id = 'device.analysis'; title = 'حلل'
                        entryFunction = 'Get-MizoDeviceAnalysis'
                        requiredPermissions = @('device.read') }
                )
            }
            $manifest | ConvertTo-Json -Depth 6 |
                Set-Content -LiteralPath (Join-Path $dir 'plugin.json') -Encoding UTF8
            return $dir
        }
        function Grant-DeviceInfo {
            param([string]$Root, [string[]]$Permissions)
            $approval = New-MizoPluginApproval -PluginId 'device-info' `
                -Version '0.1.0' -Permissions $Permissions
            $grant = Grant-MizoPluginPermissions -PluginsRoot $Root `
                -PluginId 'device-info' -Approval $approval
            if (-not $grant.Success) { throw $grant.Error }
        }
    }
    BeforeEach {
        $script:root = Join-Path $TestDrive ('plugins-' + [Guid]::NewGuid().ToString('N'))
        New-FakeDeviceInfo -Root $script:root | Out-Null
    }
    It 'device.read alone answers the UI but not the assistant' {
        Grant-DeviceInfo -Root $script:root -Permissions @('device.read')
        (Invoke-MizoPluginCommand -PluginsRoot $script:root `
            -PluginId 'device-info' -CommandId 'device.scan').Success | Should -BeTrue
        $r = Invoke-MizoAssistantCommand -Command 'device.specs' -PluginsRoot $script:root
        $r.Success | Should -BeFalse
        $r.Error | Should -BeLike '*assistant.commands*'
        (Invoke-MizoAssistantCommand -Command 'device.performance' `
            -PluginsRoot $script:root).Success | Should -BeFalse
    }
    It 'assistant.commands unlocks specs/performance; storage.scan also needs storage.read' {
        Grant-DeviceInfo -Root $script:root `
            -Permissions @('device.read', 'assistant.commands')
        (Invoke-MizoAssistantCommand -Command 'اعرض مواصفات جهازي' `
            -PluginsRoot $script:root).Success | Should -BeTrue
        (Invoke-MizoAssistantCommand -Command 'device.performance' `
            -PluginsRoot $script:root).Success | Should -BeTrue
        $storage = Invoke-MizoAssistantCommand -Command 'storage.scan' `
            -PluginsRoot $script:root
        $storage.Success | Should -BeFalse
        $storage.Error | Should -BeLike '*storage.read*'
        Grant-DeviceInfo -Root $script:root -Permissions @('storage.read')
        $storageOk = Invoke-MizoAssistantCommand -Command 'افحص التخزين' `
            -PluginsRoot $script:root
        $storageOk.Success | Should -BeTrue
        $storageOk.Output.Disks | Should -Contain 'disk0'
    }
    It 'assistant interface strictly normalises security flags' {
        Grant-DeviceInfo -Root $script:root `
            -Permissions @('device.read', 'assistant.commands')
        foreach ($bad in @(2, 'yes', $null)) {
            $r = Invoke-MizoAssistantCommand -Command 'device.specs' `
                -PluginsRoot $script:root `
                -Arguments @{ IncludeSensitiveIdentifiers = $bad }
            $r.Success | Should -BeFalse -Because "value [$bad]"
            $r.Error | Should -BeLike '*IncludeSensitiveIdentifiers*'
        }
        $off = Invoke-MizoAssistantCommand -Command 'device.specs' `
            -PluginsRoot $script:root `
            -Arguments @{ IncludeSensitiveIdentifiers = 'false' }
        $off.Success | Should -BeTrue
        $off.Output.Sensitive | Should -BeFalse
        $on = Invoke-MizoAssistantCommand -Command 'device.specs' `
            -PluginsRoot $script:root `
            -Arguments @{ IncludeSensitiveIdentifiers = 'true' }
        $on.Success | Should -BeFalse
        $on.Error | Should -BeLike '*موافقة مرتبطة*'
        # Even a non-device assistant command refuses a bad flag value.
        (Invoke-MizoAssistantCommand -Command 'plugins.add' -PluginsRoot $script:root `
            -Arguments @{ OverwriteExisting = 'yes' }).Success | Should -BeFalse
    }
}

Describe 'network.update-check gates CatalogUrl fetching (review 3)' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ('plugins-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $script:root `
            -Permissions @('device.read', 'network.update-check') | Out-Null
        $script:catalogUrl = 'https://127.0.0.1:9/catalog.json'
    }
    It 'refuses to fetch without the granted permission, then without URL-bound approval' {
        $noGrant = Test-MizoPluginUpdates -PluginsRoot $script:root `
            -CatalogUrl $script:catalogUrl
        $noGrant.Success | Should -BeFalse
        $noGrant.Error | Should -BeLike '*network.update-check*'
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('device.read')) | Out-Null
        $partial = Test-MizoPluginUpdates -PluginsRoot $script:root `
            -CatalogUrl $script:catalogUrl
        $partial.Success | Should -BeFalse
        $partial.Error | Should -BeLike '*network.update-check*'
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('network.update-check')) | Out-Null
        $noApproval = Test-MizoPluginUpdates -PluginsRoot $script:root `
            -CatalogUrl $script:catalogUrl
        $noApproval.Success | Should -BeFalse
        $noApproval.Error | Should -BeLike '*موافقة مرتبطة بالرابط*'
        $wrongUrl = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('network.update-check') -Purpose 'network-update-check' `
            -Snapshot (Get-MizoPluginNetworkSnapshot `
                -CatalogUrl 'https://127.0.0.1:9/other.json')
        $wrong = Test-MizoPluginUpdates -PluginsRoot $script:root `
            -CatalogUrl $script:catalogUrl -Approval $wrongUrl
        $wrong.Success | Should -BeFalse
        $wrong.Error | Should -BeLike '*مش مطابقة للرابط*'
        # Assistant plugins.update goes through the same gate.
        $assistant = Invoke-MizoAssistantCommand -Command 'plugins.update' `
            -PluginsRoot $script:root `
            -Arguments @{ CatalogUrl = $script:catalogUrl }
        $assistant.Success | Should -BeFalse
        $assistant.Error | Should -BeLike '*موافقة مرتبطة بالرابط*'
    }
    It 'with permission and URL-bound approval it attempts the fetch once, single-use' {
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('device.read', 'network.update-check')) | Out-Null
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('network.update-check') -Purpose 'network-update-check' `
            -Snapshot (Get-MizoPluginNetworkSnapshot -CatalogUrl $script:catalogUrl)
        $fetch = Test-MizoPluginUpdates -PluginsRoot $script:root `
            -CatalogUrl $script:catalogUrl -Approval $approval
        # Port 9 on loopback refuses: the gate passed and the fetch was
        # attempted (and failed as a fetch, not as a permission refusal).
        $fetch.Success | Should -BeFalse
        $fetch.Error | Should -BeLike '*معرفتش أوصل لكتالوج التحديثات*'
        $again = Test-MizoPluginUpdates -PluginsRoot $script:root `
            -CatalogUrl $script:catalogUrl -Approval $approval
        $again.Success | Should -BeFalse
        $again.Error | Should -BeLike '*لمرة واحدة*'
    }
    It 'a local catalog needs no network permission or approval' {
        $catalog = [PSCustomObject]@{ plugins = @(
            [PSCustomObject]@{ id = 'fake-tool'; version = '1.0.1'; changeType = 'fix'
                changes = 'إصلاح'; permissions = @('device.read') } ) }
        $check = Test-MizoPluginUpdates -PluginsRoot $script:root -Catalog $catalog
        $check.Success | Should -BeTrue
        $check.Notifications.Count | Should -Be 1
    }
}

Describe 'Physical containment: reparse points (review 3)' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ('plugins-' + [Guid]::NewGuid().ToString('N'))
        $script:outside = Join-Path $TestDrive ('outside-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:outside -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $script:outside 'FakeTool.psm1') `
            -Value "function Invoke-FakeHello { return 'outside' }`nExport-ModuleMember -Function 'Invoke-FakeHello'" `
            -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $script:outside 'icon.svg') `
            -Value '<svg/>' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $script:outside 'index.html') `
            -Value '<html/>' -Encoding UTF8
    }
    It 'a junction entryModule/icon/ui.entry leaving the folder invalidates the plugin' {
        $dir = New-FakePlugin -Root $script:root `
            -EntryModule 'linked\FakeTool.psm1' -Icon 'linked\icon.svg'
        $manifest = Get-Content -LiteralPath (Join-Path $dir 'plugin.json') -Raw |
            ConvertFrom-Json
        $manifest | Add-Member -NotePropertyName 'ui' `
            -NotePropertyValue ([PSCustomObject]@{ entry = 'linked\index.html' })
        $manifest | ConvertTo-Json -Depth 6 |
            Set-Content -LiteralPath (Join-Path $dir 'plugin.json') -Encoding UTF8
        New-Item -ItemType Junction -Path (Join-Path $dir 'linked') `
            -Target $script:outside | Out-Null
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0]
        $catalog.Valid | Should -BeFalse
        ($catalog.Problems -join ' ') | Should -BeLike '*فيزيائياً*'
        $catalog.Enabled | Should -BeFalse
        (Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('device.read'))).Success | Should -BeFalse
        (Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello').Success | Should -BeFalse
    }
    It 'a junction icon or ui.entry alone is refused even with a real entryModule' {
        $dir = New-FakePlugin -Root $script:root -Icon 'linked\icon.svg'
        New-Item -ItemType Junction -Path (Join-Path $dir 'linked') `
            -Target $script:outside | Out-Null
        @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0].Valid |
            Should -BeFalse
        $manifest = Get-Content -LiteralPath (Join-Path $dir 'plugin.json') -Raw |
            ConvertFrom-Json
        $manifest.icon = 'icon.svg'
        $manifest | Add-Member -NotePropertyName 'ui' `
            -NotePropertyValue ([PSCustomObject]@{ entry = 'linked\index.html' })
        $manifest | ConvertTo-Json -Depth 6 |
            Set-Content -LiteralPath (Join-Path $dir 'plugin.json') -Encoding UTF8
        @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0].Valid |
            Should -BeFalse
    }
    It 'a junction whose target stays inside the plugin folder is allowed' {
        $dir = New-FakePlugin -Root $script:root -EntryModule 'inner\FakeTool.psm1'
        $real = Join-Path $dir 'real'
        New-Item -ItemType Directory -Path $real -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $dir 'FakeTool.psm1') `
            -Destination (Join-Path $real 'FakeTool.psm1')
        New-Item -ItemType Junction -Path (Join-Path $dir 'inner') `
            -Target $real | Out-Null
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0]
        $catalog.Valid | Should -BeTrue
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('device.read')) | Out-Null
        (Invoke-MizoPluginCommand -PluginsRoot $script:root -PluginId 'fake-tool' `
            -CommandId 'fake.hello').Success | Should -BeTrue
    }
}

Describe 'Early id/version validation (review 3)' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ('plugins-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $script:root | Out-Null
    }
    It 'install refuses traversal id/version before any staging or zip path' {
        foreach ($bad in @(
            [PSCustomObject]@{ id = '../evil'; version = '1.0.0' }
            [PSCustomObject]@{ id = 'a/b'; version = '1.0.0' }
            [PSCustomObject]@{ id = 'UPPER'; version = '1.0.0' }
            [PSCustomObject]@{ id = 'fake-tool'; version = '../../evil' }
            [PSCustomObject]@{ id = 'fake-tool'; version = '1.0.0/../../x' }
            [PSCustomObject]@{ id = 'fake-tool'; version = '1' }
        )) {
            $entry = [PSCustomObject]@{
                id = $bad.id; version = $bad.version; changeType = 'fix'
                changes = 'تغيير'; permissions = @('device.read')
                sha256 = ('a' * 64); signerThumbprint = 'ABC123'
                zipUrl = 'https://example.invalid/fake.zip' }
            $approval = New-MizoPluginApproval -PluginId 'fake-tool' `
                -Version '1.0.0' -Permissions @('device.read') `
                -Purpose 'plugin-update' `
                -Snapshot (Get-MizoPluginUpdateSnapshot -CatalogEntry $entry)
            $r = Install-MizoPluginUpdate -PluginsRoot $script:root `
                -CatalogEntry $entry -Approval $approval
            $r.Success | Should -BeFalse -Because "$($bad.id) / $($bad.version)"
            $r.Stage | Should -Be 'Refused'
        }
        Test-Path -LiteralPath (Join-Path $script:root '.update-work') |
            Should -BeFalse
        Test-Path -LiteralPath (Join-Path (Split-Path $script:root -Parent) 'evil') |
            Should -BeFalse
    }
    It 'update catalog and registry decision refuse traversal id/version' {
        foreach ($badEntry in @(
            [PSCustomObject]@{ id = '../evil'; version = '1.0.0'
                changes = 'x'; permissions = @('device.read') }
            [PSCustomObject]@{ id = 'fake-tool'; version = '../9.9.9'
                changes = 'x'; permissions = @('device.read') }
            [PSCustomObject]@{ id = 'fake-tool'; version = '9.9.9'
                changes = 'x'; permissions = @('everything.forever') }
        )) {
            $check = Test-MizoPluginUpdates -PluginsRoot $script:root `
                -Catalog ([PSCustomObject]@{ plugins = @($badEntry) })
            $check.Success | Should -BeFalse
            $check.Notifications.Count | Should -Be 0
        }
        (Set-MizoPluginUpdateDecision -PluginsRoot $script:root `
            -PluginId '../evil' -Version '1.0.1' -Decision Defer).Success |
            Should -BeFalse
        (Set-MizoPluginUpdateDecision -PluginsRoot $script:root `
            -PluginId 'fake-tool' -Version '../x' -Decision Defer).Success |
            Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:root 'registry.json') |
            Should -BeFalse
    }
    It 'lifecycle calls refuse a traversal plugin id before registry/log paths' {
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read')
        (Grant-MizoPluginPermissions -PluginsRoot $script:root `
            -PluginId '../evil' -Approval $approval).Success | Should -BeFalse
        (Set-MizoPluginEnabled -PluginsRoot $script:root `
            -PluginId '../evil' -Enabled $true).Success | Should -BeFalse
        (Remove-MizoPlugin -PluginsRoot $script:root `
            -PluginId '../evil').Success | Should -BeFalse
        (Invoke-MizoPluginCommand -PluginsRoot $script:root `
            -PluginId '../evil' -CommandId 'fake.hello').Success | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:root 'registry.json') |
            Should -BeFalse
        Test-Path -LiteralPath (Join-Path (Split-Path $script:root -Parent) 'evil.log') |
            Should -BeFalse
        { New-MizoPluginApproval -PluginId '../evil' -Version '1.0.0' `
            -Permissions @('device.read') } | Should -Throw
        { New-MizoPluginApproval -PluginId 'fake-tool' -Version '../1.0.0' `
            -Permissions @('device.read') } | Should -Throw
    }
    It 'manifest id/version patterns are case-sensitive and path-free' {
        $manifest = [PSCustomObject]@{
            id = 'Fake-Tool'; name = 'x'; icon = 'i.svg'; description = 'x'
            version = '1.0.0'; category = 'x'; entryModule = 'x.psm1'
            permissions = @('device.read')
            commands = @([PSCustomObject]@{ id = 'fake.hello'; title = 'x'
                entryFunction = 'Invoke-FakeHello'
                requiredPermissions = @('device.read') })
        }
        (Test-MizoPluginManifest -Manifest $manifest).Valid | Should -BeFalse
        $manifest.id = 'fake-tool'
        foreach ($badVersion in @('1', '1.0.0.0.0', '../1.0.0', '1.0.x', ' 1.0.0')) {
            $manifest.version = $badVersion
            (Test-MizoPluginManifest -Manifest $manifest).Valid |
                Should -BeFalse -Because "version [$badVersion]"
        }
        $manifest.version = '1.0.0'
        (Test-MizoPluginManifest -Manifest $manifest).Valid | Should -BeTrue
    }
    It 'a tampered registry traversal key is dropped and never written back' {
        $registryPath = Join-Path $script:root 'registry.json'
        $json = '{"plugins":{"../evil":{"enabled":true,' +
            '"grantedPermissions":["device.read"],"grantedForVersion":"1.0.0",' +
            '"deferredVersion":"../../x"},"fake-tool":{"enabled":false,' +
            '"grantedPermissions":[],"grantedForVersion":"","deferredVersion":""}}}'
        Set-Content -LiteralPath $registryPath -Value $json -Encoding UTF8
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $script:root)
        $catalog.Count | Should -Be 1
        $catalog[0].Id | Should -Be 'fake-tool'
        $catalog[0].DeferredVersion | Should -Be ''
        (Set-MizoPluginEnabled -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Enabled $false).Success | Should -BeTrue
        $saved = Get-Content -LiteralPath $registryPath -Raw | ConvertFrom-Json
        $saved.plugins.PSObject.Properties['../evil'] | Should -BeNullOrEmpty
    }
}

Describe 'Persistent approval consumption (review 3)' {
    BeforeEach {
        $script:root = Join-Path $TestDrive ('plugins-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $script:root `
            -Permissions @('device.read', 'report.export.local') | Out-Null
    }
    It 'single-use survives a module reload (restart) via the on-disk store' {
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
            -Permissions @('device.read')
        (Grant-MizoPluginPermissions -PluginsRoot $script:root `
            -PluginId 'fake-tool' -Approval $approval).Success | Should -BeTrue
        $store = Join-Path $script:root 'consumed-plugin-approvals.log'
        Test-Path -LiteralPath $store | Should -BeTrue
        (Get-Content -LiteralPath $store -Raw) |
            Should -Match '[0-9a-f]{64}\t'
        # Simulate a restart: a fresh module session has no memory of the
        # consumption; only the disk store can refuse the replay.
        Import-Module (Join-Path $PSScriptRoot '..\app\plugins\PluginHost.psm1') -Force
        $replay = Grant-MizoPluginPermissions -PluginsRoot $script:root `
            -PluginId 'fake-tool' -Approval $approval
        $replay.Success | Should -BeFalse
        $replay.Error | Should -BeLike '*لمرة واحدة*'
    }
    It 'a corrupt consumed store fails closed and grants nothing' {
        Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('device.read')) | Out-Null
        Add-Content -LiteralPath (Join-Path $script:root 'consumed-plugin-approvals.log') `
            -Value 'garbage-line' -Encoding UTF8
        $r = Grant-MizoPluginPermissions -PluginsRoot $script:root `
            -PluginId 'fake-tool' `
            -Approval (New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.0.0' `
                -Permissions @('report.export.local'))
        $r.Success | Should -BeFalse
        $r.Error | Should -BeLike '*سجل استهلاك الموافقات*'
        @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0].GrantedPermissions |
            Should -Be @('device.read')
    }
}
