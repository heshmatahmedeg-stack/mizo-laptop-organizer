<#
.SYNOPSIS
    Mizo Plugin Host - extensible tools platform core for the organizer
    (the nucleus of HESHmat AI). Plugins appear in the tools library from
    their plugin.json manifest alone; no UI reprogramming per plugin.
.DESCRIPTION
    Each plugin folder holds plugin.json:
      id, name, icon, description, version, category, entryModule,
      permissions[], commands[{id,title,description,entryFunction,
      requiredPermissions[]}], optional update{...}
    See plugins/plugin.schema.json for the exact schema.

    Safety contract:
      * Permissions are per-plugin and NEVER granted generally or
        automatically. Granting requires an approval bound to that exact
        plugin id + version + permission set (fingerprint, 15-minute
        expiry, single-use). A permission change in an update requires a
        NEW approval; old grants do not carry over.
      * Enable/disable/remove are registry operations. Removing files
        needs its own bound approval and sends the folder to the Recycle
        Bin (never permanent deletion).
      * Plugin failure is isolated: Invoke-MizoPluginCommand catches
        every plugin error and returns a structured failure; the host
        and other plugins keep running. (In-process PowerShell cannot
        sandbox malicious code - plugins are trusted code the user
        approved; permissions gate what the HOST will invoke and record,
        they are not an OS sandbox. This is stated, not hidden.)
      * Every plugin invocation and lifecycle change is logged per plugin.
      * Updates: discovery reports exactly what changed (new plugin,
        update, feature, fix, permission change) for accept/defer.
        Installation verifies SHA256 AND code signature (Authenticode
        signer thumbprint from the catalog) before swapping, backs up
        the current plugin, and rolls back on failure.
      * Assistant interface: Invoke-MizoAssistantCommand with structured
        input/output (device specs, performance, suitable games, storage,
        add tool, update plugins). No data leaves the machine; network
        update checks happen only when the caller supplies a catalog URL
        after user approval.

    Target: Windows 11, Windows PowerShell 5.1 and PowerShell 7 on Windows.
.NOTES
    Development branch only. Not installed/merged on the user's device
    (stable v3.1.1) before review and his approval.
#>

Set-StrictMode -Version Latest

$script:MizoKnownPermissions = @(
    'device.read',            # read device specs (WMI/CIM), read-only
    'storage.read',           # read disk/volume info
    'report.export.local',    # write a local report file the user chose
    'files.organize',         # propose/execute organizer actions via Core approvals
    'network.update-check',   # fetch an update catalog/manifest over https
    'assistant.commands'      # expose commands to the assistant interface
)
$script:MizoConsumedPluginApprovals = @{}

function Get-MizoPluginProp {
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

function Get-MizoPluginSha256OfText {
    param([string]$Text)
    $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash($bytes) } finally { $sha.Dispose() }
    return ([BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
}

function Write-MizoPluginLog {
    param([string]$PluginId, [string]$Text, [string]$LogRoot)
    if ([string]::IsNullOrWhiteSpace($LogRoot)) { return }
    try {
        if (-not (Test-Path -LiteralPath $LogRoot)) {
            New-Item -ItemType Directory -Path $LogRoot -Force | Out-Null
        }
        $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $Text
        Add-Content -LiteralPath (Join-Path $LogRoot ($PluginId + '.log')) `
            -Value $line -Encoding UTF8
    } catch { }
}

# ---------------------------------------------------------------------------
# Manifest validation + discovery (tools library)
# ---------------------------------------------------------------------------

function Test-MizoPluginManifest {
    <#
    .SYNOPSIS
        Validates a parsed plugin.json against the schema rules.
        Returns { Valid, Problems[] } - never throws on bad input.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Manifest, [string]$PluginDir)
    $problems = @()
    $id = [string](Get-MizoPluginProp $Manifest 'id' '')
    if ($id -notmatch '^[a-z0-9][a-z0-9-]{1,63}$') {
        $problems += 'id لازم يكون حروف صغيرة وأرقام وشرطات (مثال: device-info).'
    }
    foreach ($field in @('name', 'icon', 'description', 'version', 'category', 'entryModule')) {
        if ([string]::IsNullOrWhiteSpace([string](Get-MizoPluginProp $Manifest $field ''))) {
            $problems += ('حقل ناقص أو فارغ: ' + $field)
        }
    }
    $version = [string](Get-MizoPluginProp $Manifest 'version' '')
    $parsed = $null
    try { $parsed = [version]$version } catch { $problems += ('version مش رقم إصدار صالح: ' + $version) }
    $permissions = @(Get-MizoPluginProp $Manifest 'permissions' @())
    foreach ($perm in $permissions) {
        if ($script:MizoKnownPermissions -notcontains [string]$perm) {
            $problems += ('صلاحية غير معروفة: ' + $perm)
        }
    }
    $commands = @(Get-MizoPluginProp $Manifest 'commands' @())
    if ($commands.Count -eq 0) { $problems += 'لازم أمر واحد على الأقل في commands.' }
    $seenCommands = @{}
    foreach ($cmd in $commands) {
        $cmdId = [string](Get-MizoPluginProp $cmd 'id' '')
        if ($cmdId -notmatch '^[a-z0-9][a-z0-9.-]{1,63}$') {
            $problems += ('معرف أمر غير صالح: ' + $cmdId)
        }
        if ($seenCommands.ContainsKey($cmdId)) { $problems += ('أمر مكرر: ' + $cmdId) }
        $seenCommands[$cmdId] = $true
        if ([string]::IsNullOrWhiteSpace([string](Get-MizoPluginProp $cmd 'entryFunction' ''))) {
            $problems += ('أمر بلا entryFunction: ' + $cmdId)
        }
        foreach ($perm in @(Get-MizoPluginProp $cmd 'requiredPermissions' @())) {
            if ($permissions -notcontains [string]$perm) {
                $problems += ('أمر ' + $cmdId + ' بيطلب صلاحية مش معلنة في permissions: ' + $perm)
            }
        }
    }
    if ($PluginDir) {
        $entry = [string](Get-MizoPluginProp $Manifest 'entryModule' '')
        if ($entry -and -not (Test-Path -LiteralPath (Join-Path $PluginDir $entry))) {
            $problems += ('ملف الدخول مش موجود: ' + $entry)
        }
        $icon = [string](Get-MizoPluginProp $Manifest 'icon' '')
        if ($icon -and -not (Test-Path -LiteralPath (Join-Path $PluginDir $icon))) {
            $problems += ('ملف الأيقونة مش موجود: ' + $icon)
        }
    }
    return [PSCustomObject]@{ Valid = ($problems.Count -eq 0); Problems = $problems }
}

function Get-MizoPluginRegistry {
    param([string]$RegistryPath)
    if ($RegistryPath -and (Test-Path -LiteralPath $RegistryPath)) {
        try {
            $loaded = Get-Content -LiteralPath $RegistryPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($null -eq $loaded.PSObject.Properties['plugins']) {
                $loaded | Add-Member -NotePropertyName 'plugins' -NotePropertyValue ([PSCustomObject]@{})
            }
            return $loaded
        } catch { }
    }
    return [PSCustomObject]@{ plugins = [PSCustomObject]@{} }
}

function Save-MizoPluginRegistry {
    param($Registry, [string]$RegistryPath)
    if ([string]::IsNullOrWhiteSpace($RegistryPath)) { return }
    $dir = Split-Path $RegistryPath -Parent
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $Registry | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $RegistryPath -Encoding UTF8
}

function Get-MizoPluginCatalog {
    <#
    .SYNOPSIS
        Discovers plugins under PluginsRoot (one folder per plugin with
        plugin.json) and merges registry state: Enabled, granted
        permissions, and whether the manifest permissions are fully
        granted. This is what the tools library renders - a new plugin
        folder appears automatically, no UI change needed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        [string]$RegistryPath
    )
    if ([string]::IsNullOrWhiteSpace($RegistryPath)) {
        $RegistryPath = Join-Path $PluginsRoot 'registry.json'
    }
    $registry = Get-MizoPluginRegistry -RegistryPath $RegistryPath
    $catalog = @()
    if (-not (Test-Path -LiteralPath $PluginsRoot)) { return $catalog }
    foreach ($dir in @(Get-ChildItem -LiteralPath $PluginsRoot -Directory -ErrorAction SilentlyContinue)) {
        $manifestFile = Join-Path $dir.FullName 'plugin.json'
        if (-not (Test-Path -LiteralPath $manifestFile)) { continue }
        $manifest = $null; $problems = @()
        try {
            $manifest = Get-Content -LiteralPath $manifestFile -Raw -Encoding UTF8 | ConvertFrom-Json
            $check = Test-MizoPluginManifest -Manifest $manifest -PluginDir $dir.FullName
            $problems = @($check.Problems)
        } catch {
            $problems = @('plugin.json مش مقروء: ' + $_.Exception.Message)
        }
        if ($null -eq $manifest) {
            $catalog += [PSCustomObject]@{
                Id = $dir.Name; Name = $dir.Name; Valid = $false; Problems = $problems
                PluginDir = $dir.FullName; Enabled = $false; PermissionsGranted = $false
                Manifest = $null
            }
            continue
        }
        $id = [string]$manifest.id
        $state = $null
        if ($registry.plugins.PSObject.Properties[$id]) { $state = $registry.plugins.$id }
        $granted = @()
        $enabled = $false
        if ($null -ne $state) {
            $granted = @(Get-MizoPluginProp $state 'grantedPermissions' @())
            $enabled = [bool](Get-MizoPluginProp $state 'enabled' $false)
        }
        $manifestPerms = @($manifest.permissions | ForEach-Object { [string]$_ } | Sort-Object)
        $grantedSorted = @($granted | ForEach-Object { [string]$_ } | Sort-Object)
        $permissionsGranted = (($manifestPerms -join ',') -eq ($grantedSorted -join ',')) -and
            ([string](Get-MizoPluginProp $state 'grantedForVersion' '') -eq [string]$manifest.version)
        $catalog += [PSCustomObject]@{
            Id = $id; Name = [string]$manifest.name; Icon = [string]$manifest.icon
            Description = [string]$manifest.description; Version = [string]$manifest.version
            Category = [string]$manifest.category
            Permissions = $manifestPerms; GrantedPermissions = $grantedSorted
            PermissionsGranted = [bool]$permissionsGranted
            Enabled = [bool]($enabled -and $permissionsGranted -and $problems.Count -eq 0)
            Valid = ($problems.Count -eq 0); Problems = $problems
            PluginDir = $dir.FullName; Manifest = $manifest
            DeferredVersion = [string](Get-MizoPluginProp $state 'deferredVersion' '')
        }
    }
    return @($catalog | Sort-Object Category, Name)
}

# ---------------------------------------------------------------------------
# Permission approval (bound, single-use, short expiry)
# ---------------------------------------------------------------------------

function New-MizoPluginApproval {
    <#
    .SYNOPSIS
        Approval bound to one plugin + version + exact permission set
        (or, with -Purpose 'plugin-remove'/'plugin-update', to that exact
        operation via -Snapshot). Show the user the plugin, its version
        and every permission before creating this.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PluginId,
        [Parameter(Mandatory = $true)][string]$Version,
        [array]$Permissions = @(),
        [string]$Purpose = 'plugin-permissions',
        [string]$Snapshot = '',
        [int]$ExpiresInMinutes = 15
    )
    if ($ExpiresInMinutes -le 0) { $ExpiresInMinutes = 15 }
    if ($ExpiresInMinutes -gt 60) { $ExpiresInMinutes = 60 }
    $sortedPerms = @($Permissions | ForEach-Object { [string]$_ } | Sort-Object)
    $now = Get-Date
    $id = [Guid]::NewGuid().ToString()
    $issuedAt = $now.ToString('yyyy-MM-ddTHH:mm:ss')
    $expiresAt = $now.AddMinutes($ExpiresInMinutes).ToString('yyyy-MM-ddTHH:mm:ss')
    $canonical = 'mizo-plugin-approval-v1' + "`n" + 'id=' + $id + "`n" +
        'purpose=' + $Purpose + "`n" + 'plugin=' + $PluginId + "`n" +
        'version=' + $Version + "`n" + 'permissions=' + ($sortedPerms -join ',') + "`n" +
        'snapshot=' + $Snapshot + "`n" + 'issued=' + $issuedAt + "`n" + 'expires=' + $expiresAt
    return [PSCustomObject]@{
        Id = $id; Purpose = $Purpose; PluginId = $PluginId; Version = $Version
        Permissions = $sortedPerms; Snapshot = $Snapshot
        IssuedAt = $issuedAt; ExpiresAt = $expiresAt
        Fingerprint = (Get-MizoPluginSha256OfText -Text $canonical)
    }
}

function Test-MizoPluginApproval {
    param(
        [Parameter(Mandatory = $true)]$Approval,
        [Parameter(Mandatory = $true)][string]$PluginId,
        [Parameter(Mandatory = $true)][string]$Version,
        [array]$Permissions = @(),
        [string]$Purpose = 'plugin-permissions',
        [string]$Snapshot = ''
    )
    $sortedPerms = @($Permissions | ForEach-Object { [string]$_ } | Sort-Object)
    $canonical = 'mizo-plugin-approval-v1' + "`n" +
        'id=' + [string](Get-MizoPluginProp $Approval 'Id' '') + "`n" +
        'purpose=' + [string](Get-MizoPluginProp $Approval 'Purpose' '') + "`n" +
        'plugin=' + [string](Get-MizoPluginProp $Approval 'PluginId' '') + "`n" +
        'version=' + [string](Get-MizoPluginProp $Approval 'Version' '') + "`n" +
        'permissions=' + (@(Get-MizoPluginProp $Approval 'Permissions' @()) -join ',') + "`n" +
        'snapshot=' + [string](Get-MizoPluginProp $Approval 'Snapshot' '') + "`n" +
        'issued=' + [string](Get-MizoPluginProp $Approval 'IssuedAt' '') + "`n" +
        'expires=' + [string](Get-MizoPluginProp $Approval 'ExpiresAt' '')
    $recomputed = Get-MizoPluginSha256OfText -Text $canonical
    if ($recomputed -ne [string](Get-MizoPluginProp $Approval 'Fingerprint' '')) {
        return [PSCustomObject]@{ Valid = $false; Reason = 'الموافقة نفسها اتعدلت بعد إصدارها.' }
    }
    if ([string]$Approval.PluginId -ne $PluginId -or [string]$Approval.Version -ne $Version -or
        [string]$Approval.Purpose -ne $Purpose -or [string]$Approval.Snapshot -ne $Snapshot -or
        ((@($Approval.Permissions) -join ',') -ne ($sortedPerms -join ','))) {
        return [PSCustomObject]@{ Valid = $false; Reason = 'الموافقة مش مطابقة للإضافة/الإصدار/الصلاحيات دي بالذات.' }
    }
    $expires = [DateTime]::MinValue
    if (-not [DateTime]::TryParse([string]$Approval.ExpiresAt, [ref]$expires) -or (Get-Date) -gt $expires) {
        return [PSCustomObject]@{ Valid = $false; Reason = 'الموافقة انتهت صلاحيتها.' }
    }
    $key = [string]$Approval.Id + '|' + [string]$Approval.Fingerprint
    if ($script:MizoConsumedPluginApprovals.ContainsKey($key)) {
        return [PSCustomObject]@{ Valid = $false; Reason = 'الموافقة دي اتستخدمت قبل كده، وهي لمرة واحدة بس.' }
    }
    return [PSCustomObject]@{ Valid = $true; Reason = 'الموافقة مطابقة.' }
}

function Register-MizoPluginApprovalConsumed {
    param($Approval)
    $key = [string]$Approval.Id + '|' + [string]$Approval.Fingerprint
    $script:MizoConsumedPluginApprovals[$key] = (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss')
}

function Grant-MizoPluginPermissions {
    <#
    .SYNOPSIS
        Records the user's approval of exactly this plugin version's
        permissions and enables the plugin. No approval = no grant.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        [Parameter(Mandatory = $true)][string]$PluginId,
        [Parameter(Mandatory = $true)]$Approval,
        [string]$RegistryPath, [string]$LogRoot
    )
    if ([string]::IsNullOrWhiteSpace($RegistryPath)) { $RegistryPath = Join-Path $PluginsRoot 'registry.json' }
    $plugin = @(Get-MizoPluginCatalog -PluginsRoot $PluginsRoot -RegistryPath $RegistryPath |
        Where-Object { $_.Id -eq $PluginId }) | Select-Object -First 1
    if ($null -eq $plugin) {
        return [PSCustomObject]@{ Success = $false; Error = 'الإضافة مش موجودة: ' + $PluginId }
    }
    if (-not $plugin.Valid) {
        return [PSCustomObject]@{ Success = $false; Error = 'تعريف الإضافة غير صالح: ' + ($plugin.Problems -join '؛ ') }
    }
    $check = Test-MizoPluginApproval -Approval $Approval -PluginId $PluginId `
        -Version $plugin.Version -Permissions $plugin.Permissions
    if (-not $check.Valid) {
        return [PSCustomObject]@{ Success = $false; Error = $check.Reason }
    }
    Register-MizoPluginApprovalConsumed -Approval $Approval
    $registry = Get-MizoPluginRegistry -RegistryPath $RegistryPath
    $entry = [PSCustomObject]@{
        enabled = $true
        grantedPermissions = @($plugin.Permissions)
        grantedForVersion = $plugin.Version
        grantedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        deferredVersion = $plugin.DeferredVersion
    }
    if ($registry.plugins.PSObject.Properties[$PluginId]) {
        $registry.plugins.$PluginId = $entry
    } else {
        $registry.plugins | Add-Member -NotePropertyName $PluginId -NotePropertyValue $entry
    }
    Save-MizoPluginRegistry -Registry $registry -RegistryPath $RegistryPath
    Write-MizoPluginLog -PluginId $PluginId -LogRoot $LogRoot `
        -Text ('PERMISSIONS granted v' + $plugin.Version + ': ' + ($plugin.Permissions -join ','))
    return [PSCustomObject]@{ Success = $true; Error = ''; PluginId = $PluginId; Enabled = $true }
}

function Set-MizoPluginEnabled {
    <#
    .SYNOPSIS
        Disable always works. Enable works only when the manifest's exact
        permissions were already granted for this version.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        [Parameter(Mandatory = $true)][string]$PluginId,
        [Parameter(Mandatory = $true)][bool]$Enabled,
        [string]$RegistryPath, [string]$LogRoot
    )
    if ([string]::IsNullOrWhiteSpace($RegistryPath)) { $RegistryPath = Join-Path $PluginsRoot 'registry.json' }
    $plugin = @(Get-MizoPluginCatalog -PluginsRoot $PluginsRoot -RegistryPath $RegistryPath |
        Where-Object { $_.Id -eq $PluginId }) | Select-Object -First 1
    if ($null -eq $plugin) {
        return [PSCustomObject]@{ Success = $false; Error = 'الإضافة مش موجودة: ' + $PluginId }
    }
    if ($Enabled -and -not $plugin.PermissionsGranted) {
        return [PSCustomObject]@{
            Success = $false
            Error = 'لازم موافقة على صلاحيات الإضافة دي بعينها الأول: ' + ($plugin.Permissions -join '، ')
        }
    }
    $registry = Get-MizoPluginRegistry -RegistryPath $RegistryPath
    if (-not $registry.plugins.PSObject.Properties[$PluginId]) {
        $registry.plugins | Add-Member -NotePropertyName $PluginId -NotePropertyValue ([PSCustomObject]@{
            enabled = $false; grantedPermissions = @(); grantedForVersion = ''; deferredVersion = '' })
    }
    $registry.plugins.$PluginId.enabled = $Enabled
    Save-MizoPluginRegistry -Registry $registry -RegistryPath $RegistryPath
    Write-MizoPluginLog -PluginId $PluginId -LogRoot $LogRoot `
        -Text ('PLUGIN ' + $(if ($Enabled) { 'enabled' } else { 'disabled' }))
    return [PSCustomObject]@{ Success = $true; Error = ''; PluginId = $PluginId; Enabled = $Enabled }
}

function Remove-MizoPlugin {
    <#
    .SYNOPSIS
        Unregisters a plugin. With -RemoveFiles and a bound approval
        (Purpose 'plugin-remove', Snapshot = plugin folder path) the
        folder is sent to the Recycle Bin - never permanently deleted.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        [Parameter(Mandatory = $true)][string]$PluginId,
        [switch]$RemoveFiles,
        $Approval,
        [string]$RegistryPath, [string]$LogRoot
    )
    if ([string]::IsNullOrWhiteSpace($RegistryPath)) { $RegistryPath = Join-Path $PluginsRoot 'registry.json' }
    $plugin = @(Get-MizoPluginCatalog -PluginsRoot $PluginsRoot -RegistryPath $RegistryPath |
        Where-Object { $_.Id -eq $PluginId }) | Select-Object -First 1
    if ($null -eq $plugin) {
        return [PSCustomObject]@{ Success = $false; Error = 'الإضافة مش موجودة: ' + $PluginId }
    }
    if ($RemoveFiles) {
        if ($null -eq $Approval) {
            return [PSCustomObject]@{ Success = $false; Error = 'حذف ملفات الإضافة محتاج موافقة مرتبطة بيها وبمسارها.' }
        }
        $check = Test-MizoPluginApproval -Approval $Approval -PluginId $PluginId `
            -Version $plugin.Version -Permissions $plugin.Permissions `
            -Purpose 'plugin-remove' -Snapshot $plugin.PluginDir
        if (-not $check.Valid) {
            return [PSCustomObject]@{ Success = $false; Error = $check.Reason }
        }
        if ($env:OS -ne 'Windows_NT') {
            return [PSCustomObject]@{ Success = $false; Error = 'إرسال مجلد الإضافة لسلة المحذوفات بيتم على ويندوز بس؛ الملفات زي ما هي.' }
        }
        Register-MizoPluginApprovalConsumed -Approval $Approval
        try {
            Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction Stop
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory(
                $plugin.PluginDir, 'OnlyErrorDialogs', 'SendToRecycleBin')
        } catch {
            return [PSCustomObject]@{ Success = $false; Error = 'معرفتش أبعت مجلد الإضافة للسلة: ' + $_.Exception.Message }
        }
    }
    $registry = Get-MizoPluginRegistry -RegistryPath $RegistryPath
    if ($registry.plugins.PSObject.Properties[$PluginId]) {
        $registry.plugins.PSObject.Properties.Remove($PluginId)
        Save-MizoPluginRegistry -Registry $registry -RegistryPath $RegistryPath
    }
    Write-MizoPluginLog -PluginId $PluginId -LogRoot $LogRoot `
        -Text ('PLUGIN removed (filesRemoved=' + [bool]$RemoveFiles + ')')
    return [PSCustomObject]@{ Success = $true; Error = ''; PluginId = $PluginId; FilesRemoved = [bool]$RemoveFiles }
}

# ---------------------------------------------------------------------------
# Invocation with failure isolation + per-plugin log
# ---------------------------------------------------------------------------

function Invoke-MizoPluginCommand {
    <#
    .SYNOPSIS
        Runs one declared plugin command with structured input/output.
        Checks enabled + granted permissions first; any plugin error is
        caught and returned as { Success=$false, Error } - the host and
        other plugins are unaffected.
    .PARAMETER Arguments
        Hashtable splatted as named parameters to the entry function.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        [Parameter(Mandatory = $true)][string]$PluginId,
        [Parameter(Mandatory = $true)][string]$CommandId,
        [hashtable]$Arguments = @{},
        [string]$RegistryPath, [string]$LogRoot
    )
    $started = Get-Date
    $result = [PSCustomObject]@{
        Success = $false; PluginId = $PluginId; CommandId = $CommandId
        Output = $null; Error = ''; DurationMs = 0
    }
    try {
        if ([string]::IsNullOrWhiteSpace($RegistryPath)) { $RegistryPath = Join-Path $PluginsRoot 'registry.json' }
        $plugin = @(Get-MizoPluginCatalog -PluginsRoot $PluginsRoot -RegistryPath $RegistryPath |
            Where-Object { $_.Id -eq $PluginId }) | Select-Object -First 1
        if ($null -eq $plugin) { throw ('الإضافة مش موجودة: ' + $PluginId) }
        if (-not $plugin.Valid) { throw ('تعريف الإضافة غير صالح: ' + ($plugin.Problems -join '؛ ')) }
        if (-not $plugin.Enabled) {
            throw 'الإضافة معطلة أو صلاحياتها مش ممنوحة بالموافقة المرتبطة.'
        }
        $command = @($plugin.Manifest.commands | Where-Object { $_.id -eq $CommandId }) |
            Select-Object -First 1
        if ($null -eq $command) { throw ('أمر غير معلن في الإضافة: ' + $CommandId) }
        foreach ($perm in @(Get-MizoPluginProp $command 'requiredPermissions' @())) {
            if ($plugin.GrantedPermissions -notcontains [string]$perm) {
                throw ('الصلاحية دي مش ممنوحة للإضافة: ' + $perm)
            }
        }
        $entryPath = Join-Path $plugin.PluginDir ([string]$plugin.Manifest.entryModule)
        Import-Module $entryPath -Force -ErrorAction Stop
        $entryFunction = [string]$command.entryFunction
        if (-not (Get-Command $entryFunction -ErrorAction SilentlyContinue)) {
            throw ('دالة الدخول مش موجودة في وحدة الإضافة: ' + $entryFunction)
        }
        $result.Output = & $entryFunction @Arguments
        $result.Success = $true
    } catch {
        $result.Error = $_.Exception.Message
    }
    $result.DurationMs = [int]((Get-Date) - $started).TotalMilliseconds
    Write-MizoPluginLog -PluginId $PluginId -LogRoot $LogRoot -Text (
        'INVOKE ' + $CommandId + ' success=' + $result.Success +
        ' durationMs=' + $result.DurationMs +
        $(if ($result.Error) { ' error=' + $result.Error } else { '' }))
    return $result
}

# ---------------------------------------------------------------------------
# Updates: discovery, accept/defer, verified install with backup/rollback
# ---------------------------------------------------------------------------

function Test-MizoPluginUpdates {
    <#
    .SYNOPSIS
        Compares installed plugins with an update catalog (object, local
        file, or https URL fetched only when the caller supplies it after
        approval) and reports exactly what changed: new plugin, update,
        feature, fix, permission change. Accept/defer is the user's call
        (Set-MizoPluginUpdateDecision); nothing installs here.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        $Catalog,
        [string]$CatalogPath,
        [string]$CatalogUrl,
        [string]$RegistryPath
    )
    if ($null -eq $Catalog -and -not [string]::IsNullOrWhiteSpace($CatalogPath)) {
        $Catalog = Get-Content -LiteralPath $CatalogPath -Raw -Encoding UTF8 | ConvertFrom-Json
    }
    if ($null -eq $Catalog -and -not [string]::IsNullOrWhiteSpace($CatalogUrl)) {
        if ($CatalogUrl -notlike 'https://*') {
            return [PSCustomObject]@{ Success = $false; Error = 'رابط كتالوج التحديثات لازم يكون https.'; Notifications = @() }
        }
        try {
            [Net.ServicePointManager]::SecurityProtocol =
                [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        } catch { }
        try {
            $Catalog = Invoke-RestMethod -Uri $CatalogUrl -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
        } catch {
            return [PSCustomObject]@{ Success = $false; Error = 'معرفتش أوصل لكتالوج التحديثات: ' + $_.Exception.Message; Notifications = @() }
        }
    }
    if ($null -eq $Catalog) {
        return [PSCustomObject]@{ Success = $false; Error = 'مفيش كتالوج تحديثات معروض للفحص.'; Notifications = @() }
    }
    $installed = @{}
    foreach ($p in @(Get-MizoPluginCatalog -PluginsRoot $PluginsRoot -RegistryPath $RegistryPath)) {
        $installed[$p.Id] = $p
    }
    $notifications = @()
    foreach ($entry in @(Get-MizoPluginProp $Catalog 'plugins' @())) {
        $id = [string](Get-MizoPluginProp $entry 'id' '')
        $remoteVersion = [string](Get-MizoPluginProp $entry 'version' '')
        $changeType = [string](Get-MizoPluginProp $entry 'changeType' 'update')
        $changes = [string](Get-MizoPluginProp $entry 'changes' '')
        $remotePerms = @(@(Get-MizoPluginProp $entry 'permissions' @()) |
            ForEach-Object { [string]$_ } | Sort-Object)
        if (-not $installed.ContainsKey($id)) {
            $notifications += [PSCustomObject]@{
                PluginId = $id; Kind = 'new-plugin'; FromVersion = ''; ToVersion = $remoteVersion
                Changes = $changes; PermissionChanges = $remotePerms
                RequiresNewApproval = $true; Deferred = $false; CatalogEntry = $entry
            }
            continue
        }
        $current = $installed[$id]
        $isNewer = $false
        try { $isNewer = ([version]$remoteVersion -gt [version]$current.Version) } catch { }
        if (-not $isNewer) { continue }
        $addedPerms = @($remotePerms | Where-Object { $current.Permissions -notcontains $_ })
        $removedPerms = @($current.Permissions | Where-Object { $remotePerms -notcontains $_ })
        $permChanges = @()
        foreach ($p in $addedPerms) { $permChanges += ('+ ' + $p) }
        foreach ($p in $removedPerms) { $permChanges += ('- ' + $p) }
        $kind = $changeType
        if ($permChanges.Count -gt 0) { $kind = 'permission-change' }
        elseif ($kind -notin @('feature', 'fix', 'update')) { $kind = 'update' }
        $notifications += [PSCustomObject]@{
            PluginId = $id; Kind = $kind; FromVersion = $current.Version
            ToVersion = $remoteVersion; Changes = $changes
            PermissionChanges = $permChanges
            RequiresNewApproval = ($permChanges.Count -gt 0)
            Deferred = ($current.DeferredVersion -eq $remoteVersion)
            CatalogEntry = $entry
        }
    }
    return [PSCustomObject]@{ Success = $true; Error = ''; Notifications = $notifications }
}

function Set-MizoPluginUpdateDecision {
    <#
    .SYNOPSIS
        Records accept/defer for one plugin update version. Deferring
        hides that exact version's notification; accepting just records
        the decision - installation still needs its bound approval and
        signature/hash verification.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        [Parameter(Mandatory = $true)][string]$PluginId,
        [Parameter(Mandatory = $true)][string]$Version,
        [Parameter(Mandatory = $true)][ValidateSet('Accept', 'Defer')][string]$Decision,
        [string]$RegistryPath, [string]$LogRoot
    )
    if ([string]::IsNullOrWhiteSpace($RegistryPath)) { $RegistryPath = Join-Path $PluginsRoot 'registry.json' }
    $registry = Get-MizoPluginRegistry -RegistryPath $RegistryPath
    if (-not $registry.plugins.PSObject.Properties[$PluginId]) {
        $registry.plugins | Add-Member -NotePropertyName $PluginId -NotePropertyValue ([PSCustomObject]@{
            enabled = $false; grantedPermissions = @(); grantedForVersion = ''; deferredVersion = '' })
    }
    if ($Decision -eq 'Defer') {
        $registry.plugins.$PluginId.deferredVersion = $Version
    } else {
        $registry.plugins.$PluginId.deferredVersion = ''
    }
    Save-MizoPluginRegistry -Registry $registry -RegistryPath $RegistryPath
    Write-MizoPluginLog -PluginId $PluginId -LogRoot $LogRoot `
        -Text ('UPDATE decision=' + $Decision + ' version=' + $Version)
    return [PSCustomObject]@{ Success = $true; PluginId = $PluginId; Version = $Version; Decision = $Decision }
}

function Test-MizoPluginSignature {
    # Authenticode check on the staged entry module: signature must be
    # valid AND the signer thumbprint must match the catalog's.
    param([string]$EntryPath, [string]$ExpectedThumbprint)
    if ([string]::IsNullOrWhiteSpace($ExpectedThumbprint)) {
        return [PSCustomObject]@{ Valid = $false; Reason = 'الكتالوج مش معلن بصمة موقّع، فالتثبيت اترفض.' }
    }
    if (-not (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)) {
        return [PSCustomObject]@{ Valid = $false; Reason = 'فحص التوقيع غير متاح على الجهاز ده، فالتثبيت اترفض.' }
    }
    try {
        $sig = Get-AuthenticodeSignature -FilePath $EntryPath -ErrorAction Stop
        if ($sig.Status -ne 'Valid') {
            return [PSCustomObject]@{ Valid = $false; Reason = 'توقيع الإضافة غير صالح: ' + $sig.Status }
        }
        $thumb = [string]$sig.SignerCertificate.Thumbprint
        if ($thumb.ToLowerInvariant() -ne $ExpectedThumbprint.Replace(' ', '').ToLowerInvariant()) {
            return [PSCustomObject]@{ Valid = $false; Reason = 'الموقّع مش مطابق للي في الكتالوج.' }
        }
        return [PSCustomObject]@{ Valid = $true; Reason = 'التوقيع صالح ومطابق.' }
    } catch {
        return [PSCustomObject]@{ Valid = $false; Reason = 'فحص التوقيع فشل: ' + $_.Exception.Message }
    }
}

function Install-MizoPluginUpdate {
    <#
    .SYNOPSIS
        Installs one plugin package (new or update) after bound approval,
        SHA256 verification and signature verification, with backup of
        the current plugin folder and rollback on failure. A permission
        change leaves the plugin disabled until a NEW permission approval.
    .PARAMETER CatalogEntry
        { id, version, permissions, sha256, signerThumbprint, zipUrl }
    .PARAMETER Approval
        Purpose 'plugin-update', Snapshot = package SHA256, permissions =
        the NEW permission set.
    .PARAMETER LocalZipPath
        Local package instead of downloading (test/offline).
    .PARAMETER SignatureVerifier
        Test hook: scriptblock(entryPath, expectedThumbprint) returning
        { Valid, Reason }. Defaults to Authenticode verification.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        [Parameter(Mandatory = $true)]$CatalogEntry,
        [Parameter(Mandatory = $true)]$Approval,
        [string]$LocalZipPath,
        [scriptblock]$SignatureVerifier,
        [string]$RegistryPath, [string]$LogRoot
    )
    $result = [PSCustomObject]@{
        Success = $false; Stage = 'Refused'; Error = ''
        PluginId = [string](Get-MizoPluginProp $CatalogEntry 'id' '')
        Version = [string](Get-MizoPluginProp $CatalogEntry 'version' '')
        BackupDir = $null; RequiresNewApproval = $false
    }
    if ([string]::IsNullOrWhiteSpace($RegistryPath)) { $RegistryPath = Join-Path $PluginsRoot 'registry.json' }
    $expectedHash = ([string](Get-MizoPluginProp $CatalogEntry 'sha256' '')).Trim().ToLowerInvariant()
    $newPerms = @(@(Get-MizoPluginProp $CatalogEntry 'permissions' @()) |
        ForEach-Object { [string]$_ } | Sort-Object)
    $check = Test-MizoPluginApproval -Approval $Approval -PluginId $result.PluginId `
        -Version $result.Version -Permissions $newPerms -Purpose 'plugin-update' `
        -Snapshot $expectedHash
    if (-not $check.Valid) {
        $result.Error = $check.Reason
        return $result
    }
    if ($expectedHash -notmatch '^[0-9a-f]{64}$') {
        $result.Error = 'بصمة حزمة الإضافة ناقصة أو غلط في الكتالوج.'
        return $result
    }
    $zipUrl = [string](Get-MizoPluginProp $CatalogEntry 'zipUrl' '')
    if ([string]::IsNullOrWhiteSpace($LocalZipPath) -and $zipUrl -notlike 'https://*') {
        $result.Error = 'رابط حزمة الإضافة لازم يكون https.'
        return $result
    }
    Register-MizoPluginApprovalConsumed -Approval $Approval

    $workDir = Join-Path $PluginsRoot '.update-work'
    $stagingDir = Join-Path $workDir ('staging-' + $result.PluginId + '-' + $result.Version)
    $zipPath = Join-Path $workDir ($result.PluginId + '-' + $result.Version + '.zip')
    try {
        if (-not (Test-Path -LiteralPath $workDir)) {
            New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        }
        $result.Stage = 'Download'
        if (-not [string]::IsNullOrWhiteSpace($LocalZipPath)) {
            Copy-Item -LiteralPath $LocalZipPath -Destination $zipPath -Force -ErrorAction Stop
        } else {
            try {
                [Net.ServicePointManager]::SecurityProtocol =
                    [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            } catch { }
            Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
        }
        $result.Stage = 'Verify'
        $actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            $result.Error = 'بصمة الحزمة مش مطابقة للكتالوج، التثبيت وقف والنسخة الحالية زي ما هي.'
            Write-MizoPluginLog -PluginId $result.PluginId -LogRoot $LogRoot -Text 'UPDATE refused: sha256 mismatch'
            return $result
        }
        $result.Stage = 'Extract'
        if (Test-Path -LiteralPath $stagingDir) {
            Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction Stop
        }
        Expand-Archive -LiteralPath $zipPath -DestinationPath $stagingDir -Force -ErrorAction Stop
        # Package may wrap files in one top folder.
        $manifestFile = Join-Path $stagingDir 'plugin.json'
        if (-not (Test-Path -LiteralPath $manifestFile)) {
            $inner = @(Get-ChildItem -LiteralPath $stagingDir -Directory |
                Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'plugin.json') }) |
                Select-Object -First 1
            if ($inner) { $stagingDir = $inner.FullName; $manifestFile = Join-Path $stagingDir 'plugin.json' }
        }
        if (-not (Test-Path -LiteralPath $manifestFile)) {
            $result.Error = 'الحزمة مفيهاش plugin.json.'
            return $result
        }
        $manifest = Get-Content -LiteralPath $manifestFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $manifestCheck = Test-MizoPluginManifest -Manifest $manifest -PluginDir $stagingDir
        if (-not $manifestCheck.Valid) {
            $result.Error = 'تعريف الإضافة في الحزمة غير صالح: ' + ($manifestCheck.Problems -join '؛ ')
            return $result
        }
        if ([string]$manifest.id -ne $result.PluginId -or [string]$manifest.version -ne $result.Version) {
            $result.Error = 'الحزمة مش مطابقة للإضافة/الإصدار المعتمد.'
            return $result
        }
        $manifestPerms = @($manifest.permissions | ForEach-Object { [string]$_ } | Sort-Object)
        if (($manifestPerms -join ',') -ne ($newPerms -join ',')) {
            $result.Error = 'صلاحيات الحزمة مختلفة عن اللي اتعرضت واتوافق عليها.'
            return $result
        }
        $result.Stage = 'Signature'
        $entryPath = Join-Path $stagingDir ([string]$manifest.entryModule)
        $expectedThumb = [string](Get-MizoPluginProp $CatalogEntry 'signerThumbprint' '')
        $sigCheck = if ($SignatureVerifier) {
            & $SignatureVerifier $entryPath $expectedThumb
        } else {
            Test-MizoPluginSignature -EntryPath $entryPath -ExpectedThumbprint $expectedThumb
        }
        if (-not $sigCheck.Valid) {
            $result.Error = 'تحقق التوقيع فشل: ' + $sigCheck.Reason
            Write-MizoPluginLog -PluginId $result.PluginId -LogRoot $LogRoot -Text 'UPDATE refused: signature'
            return $result
        }
        # Backup current plugin, then swap; roll back on any failure.
        $result.Stage = 'Backup'
        $targetDir = Join-Path $PluginsRoot $result.PluginId
        $backupDir = $null
        if (Test-Path -LiteralPath $targetDir) {
            $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
            $backupRoot = Join-Path $PluginsRoot '.backups'
            if (-not (Test-Path -LiteralPath $backupRoot)) {
                New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
            }
            $backupDir = Join-Path $backupRoot ($result.PluginId + '-' + $stamp)
            Copy-Item -LiteralPath $targetDir -Destination $backupDir -Recurse -Force -ErrorAction Stop
            $result.BackupDir = $backupDir
        }
        $result.Stage = 'Swap'
        try {
            if (Test-Path -LiteralPath $targetDir) {
                Remove-Item -LiteralPath $targetDir -Recurse -Force -ErrorAction Stop
            }
            Copy-Item -LiteralPath $stagingDir -Destination $targetDir -Recurse -Force -ErrorAction Stop
            $installedManifest = Get-Content -LiteralPath (Join-Path $targetDir 'plugin.json') `
                -Raw -Encoding UTF8 | ConvertFrom-Json
            if ([string]$installedManifest.version -ne $result.Version) {
                throw 'إصدار الإضافة بعد التبديل مش مطابق.'
            }
        } catch {
            $swapError = $_.Exception.Message
            if ($backupDir -and (Test-Path -LiteralPath $backupDir)) {
                try {
                    if (Test-Path -LiteralPath $targetDir) {
                        Remove-Item -LiteralPath $targetDir -Recurse -Force -ErrorAction Stop
                    }
                    Copy-Item -LiteralPath $backupDir -Destination $targetDir -Recurse -Force -ErrorAction Stop
                    $result.Error = 'التثبيت فشل ورجعت للنسخة اللي قبلها: ' + $swapError
                    Write-MizoPluginLog -PluginId $result.PluginId -LogRoot $LogRoot -Text 'UPDATE rolled back'
                } catch {
                    $result.Error = 'التثبيت والتراجع فشلوا، النسخة الاحتياطية موجودة في: ' + $backupDir
                }
            } else {
                $result.Error = 'التثبيت فشل: ' + $swapError
            }
            return $result
        }
        # Permission change => disabled until a NEW permission approval.
        $registry = Get-MizoPluginRegistry -RegistryPath $RegistryPath
        $state = $null
        if ($registry.plugins.PSObject.Properties[$result.PluginId]) {
            $state = $registry.plugins.$result.PluginId
        }
        $grantedBefore = @()
        if ($null -ne $state) { $grantedBefore = @(Get-MizoPluginProp $state 'grantedPermissions' @()) }
        $permsUnchanged = ((@($grantedBefore | Sort-Object) -join ',') -eq ($newPerms -join ','))
        if ($null -eq $state) {
            $state = [PSCustomObject]@{
                enabled = $false; grantedPermissions = @(); grantedForVersion = ''; deferredVersion = '' }
            $registry.plugins | Add-Member -NotePropertyName $result.PluginId -NotePropertyValue $state
        }
        if ($permsUnchanged -and @($grantedBefore).Count -gt 0) {
            $state.grantedForVersion = $result.Version
            $state.enabled = $true
        } else {
            $state.enabled = $false
            $state.grantedPermissions = @()
            $state.grantedForVersion = ''
            $result.RequiresNewApproval = $true
        }
        $state.deferredVersion = ''
        Save-MizoPluginRegistry -Registry $registry -RegistryPath $RegistryPath
        $result.Stage = 'Installed'
        $result.Success = $true
        Write-MizoPluginLog -PluginId $result.PluginId -LogRoot $LogRoot `
            -Text ('UPDATE installed v' + $result.Version + ' requiresNewApproval=' + $result.RequiresNewApproval)
        return $result
    } catch {
        $result.Error = 'تثبيت الإضافة فشل في مرحلة ' + $result.Stage + ': ' + $_.Exception.Message
        return $result
    }
}

# ---------------------------------------------------------------------------
# Assistant command interface (structured in/out)
# ---------------------------------------------------------------------------

function Get-MizoAssistantCommands {
    <#
    .SYNOPSIS
        The documented assistant commands: id, Arabic phrase, what it does,
        and whether it runs locally now or is a documented proposal.
    #>
    [CmdletBinding()]
    param()
    return @(
        [PSCustomObject]@{ Id = 'device.specs'; Phrase = 'اعرض مواصفات جهازي'
            Description = 'فحص مواصفات الجهاز وعرضها (قراءة فقط)'; Status = 'implemented-local' }
        [PSCustomObject]@{ Id = 'device.performance'; Phrase = 'افحص الأداء'
            Description = 'تحليل أداء مبني على المواصفات: نقاط ضعف وتوصيات'; Status = 'implemented-local' }
        [PSCustomObject]@{ Id = 'device.games'; Phrase = 'الألعاب المناسبة'
            Description = 'فئات البرامج والألعاب المناسبة حسب القراءات'; Status = 'implemented-local' }
        [PSCustomObject]@{ Id = 'storage.scan'; Phrase = 'افحص التخزين'
            Description = 'الأقراص والمساحات والحالة وتوصيات التخزين'; Status = 'implemented-local' }
        [PSCustomObject]@{ Id = 'plugins.add'; Phrase = 'أضف أداة'
            Description = 'عرض مكتبة الأدوات والإضافات المتاحة للإضافة بموافقة على صلاحياتها'
            Status = 'implemented-local (discovery); install needs package + approval' }
        [PSCustomObject]@{ Id = 'plugins.update'; Phrase = 'حدّث الإضافات'
            Description = 'فحص تحديثات الإضافات وعرض ما تغير للقبول/التأجيل'
            Status = 'implemented-local (check); download needs https catalog + approval' }
    )
}

function Invoke-MizoAssistantCommand {
    <#
    .SYNOPSIS
        Executes an assistant command by id or Arabic phrase, returning
        structured output. Device commands run through the device-info
        plugin (enabled + granted permissions required). Nothing is sent
        to the internet.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Command,
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        [hashtable]$Arguments = @{},
        [string]$RegistryPath, [string]$LogRoot
    )
    $known = @(Get-MizoAssistantCommands)
    $match = @($known | Where-Object { $_.Id -eq $Command -or $_.Phrase -eq $Command }) |
        Select-Object -First 1
    if ($null -eq $match) {
        return [PSCustomObject]@{
            Success = $false; CommandId = $Command
            Error = 'أمر مساعد غير معروف. الأوامر الموثقة: ' + (($known | ForEach-Object { $_.Phrase }) -join '، ')
            Output = $null
        }
    }
    $invokeDevice = {
        param([string]$CommandId, [hashtable]$CmdArgs)
        return (Invoke-MizoPluginCommand -PluginsRoot $PluginsRoot -PluginId 'device-info' `
            -CommandId $CommandId -Arguments $CmdArgs -RegistryPath $RegistryPath -LogRoot $LogRoot)
    }
    switch ($match.Id) {
        'device.specs' {
            $r = & $invokeDevice 'device.scan' $Arguments
            return [PSCustomObject]@{ Success = $r.Success; CommandId = $match.Id; Error = $r.Error; Output = $r.Output }
        }
        { $_ -in @('device.performance', 'device.games', 'storage.scan') } {
            $scan = & $invokeDevice 'device.scan' @{}
            if (-not $scan.Success) {
                return [PSCustomObject]@{ Success = $false; CommandId = $match.Id; Error = $scan.Error; Output = $null }
            }
            $analysis = & $invokeDevice 'device.analysis' @{ Info = $scan.Output }
            if (-not $analysis.Success) {
                return [PSCustomObject]@{ Success = $false; CommandId = $match.Id; Error = $analysis.Error; Output = $null }
            }
            $output = switch ($match.Id) {
                'device.performance' {
                    [PSCustomObject]@{
                        Weaknesses = $analysis.Output.Weaknesses
                        Recommendations = $analysis.Output.Recommendations
                        Unknown = $analysis.Output.Unknown
                        Unavailable = $scan.Output.Unavailable
                    }
                }
                'device.games' {
                    [PSCustomObject]@{
                        SuitableFor = $analysis.Output.SuitableFor
                        Gpu = $scan.Output.Gpu; MemoryGB = $scan.Output.Memory.TotalGB
                        Unknown = $analysis.Output.Unknown
                    }
                }
                'storage.scan' {
                    [PSCustomObject]@{
                        Disks = $scan.Output.Disks; Volumes = $scan.Output.Volumes
                        Upgrades = $analysis.Output.Upgrades
                        Unavailable = $scan.Output.Unavailable
                    }
                }
            }
            return [PSCustomObject]@{ Success = $true; CommandId = $match.Id; Error = ''; Output = $output }
        }
        'plugins.add' {
            $catalog = @(Get-MizoPluginCatalog -PluginsRoot $PluginsRoot -RegistryPath $RegistryPath)
            return [PSCustomObject]@{
                Success = $true; CommandId = $match.Id; Error = ''
                Output = [PSCustomObject]@{
                    Tools = $catalog
                    Note = 'إضافة أداة جديدة تتم بحزمة موقعة وبصمة SHA256 وموافقة على صلاحياتها بعينها (Install-MizoPluginUpdate + Grant-MizoPluginPermissions).'
                }
            }
        }
        'plugins.update' {
            $catalogArg = $Arguments['Catalog']
            $catalogPath = [string]$Arguments['CatalogPath']
            $catalogUrl = [string]$Arguments['CatalogUrl']
            $check = Test-MizoPluginUpdates -PluginsRoot $PluginsRoot -Catalog $catalogArg `
                -CatalogPath $catalogPath -CatalogUrl $catalogUrl -RegistryPath $RegistryPath
            return [PSCustomObject]@{
                Success = $check.Success; CommandId = $match.Id; Error = $check.Error
                Output = [PSCustomObject]@{ Notifications = $check.Notifications }
            }
        }
    }
}

Export-ModuleMember -Function @(
    'Test-MizoPluginManifest',
    'Get-MizoPluginCatalog',
    'New-MizoPluginApproval',
    'Grant-MizoPluginPermissions',
    'Set-MizoPluginEnabled',
    'Remove-MizoPlugin',
    'Invoke-MizoPluginCommand',
    'Test-MizoPluginUpdates',
    'Set-MizoPluginUpdateDecision',
    'Install-MizoPluginUpdate',
    'Get-MizoAssistantCommands',
    'Invoke-MizoAssistantCommand'
)
