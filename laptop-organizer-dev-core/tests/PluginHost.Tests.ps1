<#
    Pester 5 tests for the Mizo Plugin Host.
    Run on Windows 11: Invoke-Pester -Path .\tests\PluginHost.Tests.ps1 -Output Detailed
    NOT run in the current development environment (no pwsh there).
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\plugins\PluginHost.psm1') -Force

    function New-FakePlugin {
        param(
            [string]$Root, [string]$Id = 'fake-tool', [string]$Version = '1.0.0',
            [string[]]$Permissions = @('device.read')
        )
        $dir = Join-Path $Root $Id
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'icon.svg') -Value '<svg/>' -Encoding UTF8
        $module = @'
function Invoke-FakeHello {
    param([string]$Name = 'world')
    return [PSCustomObject]@{ Message = ('hello ' + $Name) }
}
function Invoke-FakeBoom {
    throw 'fake plugin exploded'
}
Export-ModuleMember -Function @('Invoke-FakeHello', 'Invoke-FakeBoom')
'@
        Set-Content -LiteralPath (Join-Path $dir 'FakeTool.psm1') -Value $module -Encoding UTF8
        $manifest = [PSCustomObject]@{
            id = $Id; name = 'أداة وهمية'; icon = 'icon.svg'
            description = 'أداة للاختبار'; version = $Version; category = 'اختبار'
            entryModule = 'FakeTool.psm1'; permissions = $Permissions
            commands = @(
                [PSCustomObject]@{ id = 'fake.hello'; title = 'مرحباً'
                    entryFunction = 'Invoke-FakeHello'; requiredPermissions = @('device.read') }
                [PSCustomObject]@{ id = 'fake.boom'; title = 'انفجار'
                    entryFunction = 'Invoke-FakeBoom'; requiredPermissions = @('device.read') }
            )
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
        $pluginsRoot = Join-Path $PSScriptRoot '..\plugins'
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
            -Permissions @('device.read', 'storage.read') -Purpose 'plugin-update' -Snapshot $hash
        $r = Install-MizoPluginUpdate -PluginsRoot $script:root -CatalogEntry $entry `
            -Approval $approval -LocalZipPath $zip -LogRoot $script:logs `
            -SignatureVerifier { param($p, $t) [PSCustomObject]@{ Valid = ($t -eq 'ABC123'); Reason = 'test' } }
        $r.Success | Should -BeTrue
        $r.BackupDir | Should -Not -BeNullOrEmpty
        Test-Path -LiteralPath (Join-Path $r.BackupDir 'plugin.json') | Should -BeTrue
        $catalog = @(Get-MizoPluginCatalog -PluginsRoot $script:root)
        $catalog[0].Version | Should -Be '1.1.0'
        # Permission change: disabled until a NEW permission approval.
        $r.RequiresNewApproval | Should -BeTrue
        $catalog[0].Enabled | Should -BeFalse
        $regrant = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.1.0' `
            -Permissions @('device.read', 'storage.read')
        (Grant-MizoPluginPermissions -PluginsRoot $script:root -PluginId 'fake-tool' `
            -Approval $regrant).Success | Should -BeTrue
        @(Get-MizoPluginCatalog -PluginsRoot $script:root)[0].Enabled | Should -BeTrue
    }
    It 'refuses hash mismatch and bad signature, keeping the old version' {
        $pkgRoot = Join-Path $TestDrive ('pkg-' + [Guid]::NewGuid().ToString('N'))
        New-FakePlugin -Root $pkgRoot -Version '1.1.0' | Out-Null
        $zip = Join-Path $TestDrive 'fake-tool-bad.zip'
        Compress-Archive -Path (Join-Path $pkgRoot 'fake-tool\*') -DestinationPath $zip -Force
        $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()

        $badHashEntry = [PSCustomObject]@{
            id = 'fake-tool'; version = '1.1.0'; permissions = @('device.read')
            sha256 = ('e' * 64); signerThumbprint = 'ABC123'
            zipUrl = 'https://example.invalid/fake.zip' }
        $badHashApproval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.1.0' `
            -Permissions @('device.read') -Purpose 'plugin-update' -Snapshot ('e' * 64)
        $r1 = Install-MizoPluginUpdate -PluginsRoot $script:root -CatalogEntry $badHashEntry `
            -Approval $badHashApproval -LocalZipPath $zip `
            -SignatureVerifier { param($p, $t) [PSCustomObject]@{ Valid = $true; Reason = 'test' } }
        $r1.Success | Should -BeFalse
        $r1.Stage | Should -Be 'Verify'

        $entry = [PSCustomObject]@{
            id = 'fake-tool'; version = '1.1.0'; permissions = @('device.read')
            sha256 = $hash; signerThumbprint = 'ABC123'
            zipUrl = 'https://example.invalid/fake.zip' }
        $approval = New-MizoPluginApproval -PluginId 'fake-tool' -Version '1.1.0' `
            -Permissions @('device.read') -Purpose 'plugin-update' -Snapshot $hash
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
