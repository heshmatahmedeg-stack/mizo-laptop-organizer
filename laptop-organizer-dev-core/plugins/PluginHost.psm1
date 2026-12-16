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
        expiry, single-use). Grants may be PARTIAL: the user can approve a
        subset (e.g. device.read without report.export.local) and the
        plugin then runs only the commands whose permissions are granted.
        Permissions added by an update require a NEW approval for the
        added ones; already-granted ones are preserved, never widened.
      * entryModule, icon and ui.entry must stay INSIDE the plugin folder
        (no absolute paths, no .. escape), and a command's entryFunction
        must be a function EXPORTED BY THAT PLUGIN'S OWN MODULE. Host
        cmdlets and functions from other modules (Remove-Item and kin)
        are refused even if a manifest declares them, so permissions
        actually govern what the host will invoke.
      * Sensitive identifiers and local report export need their own
        bound approval object: IncludeSensitiveIdentifiers in Arguments
        is refused without a 'sensitive-identifiers' approval bound to
        the command, and a report-export command needs a 'report-export'
        approval bound to the exact destination path the user chose
        (plus the sensitive/overwrite flags) - no free-form Path writes.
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

# Host commands a plugin manifest may never name as entryFunction, even if
# the plugin module re-exports a function with that name: invoking them
# through the host would bypass the permission model entirely.
$script:MizoForbiddenEntryFunctions = @(
    'Remove-Item', 'Move-Item', 'Copy-Item', 'Rename-Item', 'New-Item',
    'Set-Item', 'Clear-Item', 'Set-Content', 'Add-Content', 'Clear-Content',
    'Out-File', 'Invoke-Expression', 'Invoke-Command', 'Start-Process',
    'Stop-Process', 'Start-Job', 'Import-Module', 'Remove-Module',
    'Invoke-WebRequest', 'Invoke-RestMethod', 'Set-ExecutionPolicy',
    'Clear-RecycleBin', 'Stop-Computer', 'Restart-Computer'
)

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

function Test-MizoPluginPathInside {
    # Lexical containment: a manifest-relative path (entryModule, icon,
    # ui.entry) must stay inside the plugin folder. Absolute paths, drive
    # or UNC roots, environment variables, alternate data streams and any
    # .. segment that climbs out are refused, on either slash style.
    param([AllowEmptyString()][string]$RelativePath)
    if ([string]::IsNullOrWhiteSpace($RelativePath)) { return $false }
    $rel = $RelativePath.Trim().Trim('"')
    if ($rel -match '%[^%]+%') { return $false }
    if ($rel -match '^[A-Za-z]:') { return $false }
    if ($rel.StartsWith('\\') -or $rel.StartsWith('/') -or $rel.StartsWith('\')) { return $false }
    if ($rel.Contains(':')) { return $false }
    $depth = 0
    foreach ($segment in @($rel -split '[\\/]')) {
        if ($segment -eq '' -or $segment -eq '.') { continue }
        if ($segment -eq '..') {
            $depth--
            if ($depth -lt 0) { return $false }
        } else { $depth++ }
    }
    return ($depth -gt 0)
}

function Resolve-MizoPluginLogRoot {
    # Per-plugin log by DEFAULT: <PluginsRoot>\logs\<plugin-id>.log.
    # Callers may still pass an explicit -LogRoot.
    param([string]$PluginsRoot, [string]$LogRoot)
    if (-not [string]::IsNullOrWhiteSpace($LogRoot)) { return $LogRoot }
    if ([string]::IsNullOrWhiteSpace($PluginsRoot)) { return $LogRoot }
    return (Join-Path $PluginsRoot 'logs')
}

function Get-MizoPluginExportSnapshot {
    <#
    .SYNOPSIS
        The exact string a 'report-export' approval binds to: the
        destination path the user chose (normalised full path) plus
        whether sensitive identifiers and overwriting an existing file
        were approved. Any other path/flag combination is a different
        approval and is refused.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$IncludeSensitiveIdentifiers,
        [switch]$OverwriteExisting
    )
    $full = $Path.Trim().Trim('"')
    try { $full = [IO.Path]::GetFullPath($full) } catch { }
    return ('report-export-v1|path=' + $full.ToLowerInvariant() +
        '|sensitive=' + [int][bool]$IncludeSensitiveIdentifiers +
        '|overwrite=' + [int][bool]$OverwriteExisting)
}

function Get-MizoPluginUpdateSnapshot {
    <#
    .SYNOPSIS
        The exact string a 'plugin-update' approval binds to: package
        SHA256, signer thumbprint, download URL, change type and a hash
        of the exact changes text shown to the user. Changing any of
        them after approval invalidates the approval.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$CatalogEntry)
    $changes = [string](Get-MizoPluginProp $CatalogEntry 'changes' '')
    return ('plugin-update-v2|sha256=' +
        ([string](Get-MizoPluginProp $CatalogEntry 'sha256' '')).Trim().ToLowerInvariant() +
        '|signer=' +
        ([string](Get-MizoPluginProp $CatalogEntry 'signerThumbprint' '')).Replace(' ', '').ToLowerInvariant() +
        '|zipUrl=' + ([string](Get-MizoPluginProp $CatalogEntry 'zipUrl' '')).Trim() +
        '|changeType=' + ([string](Get-MizoPluginProp $CatalogEntry 'changeType' 'update')).Trim().ToLowerInvariant() +
        '|changesSha256=' + (Get-MizoPluginSha256OfText -Text $changes))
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
        $entryFunction = [string](Get-MizoPluginProp $cmd 'entryFunction' '')
        if ([string]::IsNullOrWhiteSpace($entryFunction)) {
            $problems += ('أمر بلا entryFunction: ' + $cmdId)
        } elseif ($entryFunction -notmatch '^[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9][A-Za-z0-9-]*$') {
            $problems += ('entryFunction لازم يكون اسم دالة Verb-Noun: ' + $entryFunction)
        } elseif ($script:MizoForbiddenEntryFunctions -contains $entryFunction) {
            $problems += ('entryFunction ممنوعة (أمر مضيف عام): ' + $entryFunction)
        }
        foreach ($perm in @(Get-MizoPluginProp $cmd 'requiredPermissions' @())) {
            if ($permissions -notcontains [string]$perm) {
                $problems += ('أمر ' + $cmdId + ' بيطلب صلاحية مش معلنة في permissions: ' + $perm)
            }
        }
    }
    # The plugin is a self-contained package: its code, icon and UI live
    # inside its own folder, so removing the folder removes the plugin.
    foreach ($pathField in @('entryModule', 'icon')) {
        $rel = [string](Get-MizoPluginProp $Manifest $pathField '')
        if ($rel -and -not (Test-MizoPluginPathInside -RelativePath $rel)) {
            $problems += ($pathField + ' لازم يفضل جوه مجلد الإضافة (ممنوع مسار مطلق أو .. للخارج): ' + $rel)
        }
    }
    $uiEntry = [string](Get-MizoPluginProp (Get-MizoPluginProp $Manifest 'ui' $null) 'entry' '')
    if ($uiEntry -and -not (Test-MizoPluginPathInside -RelativePath $uiEntry)) {
        $problems += ('ui.entry لازم يفضل جوه مجلد الإضافة: ' + $uiEntry)
    }
    if ($PluginDir) {
        foreach ($pathField in @('entryModule', 'icon')) {
            $rel = [string](Get-MizoPluginProp $Manifest $pathField '')
            if ($rel -and (Test-MizoPluginPathInside -RelativePath $rel) -and
                -not (Test-Path -LiteralPath (Join-Path $PluginDir $rel))) {
                $problems += ('ملف ' + $pathField + ' مش موجود جوه مجلد الإضافة: ' + $rel)
            }
        }
        if ($uiEntry -and (Test-MizoPluginPathInside -RelativePath $uiEntry) -and
            -not (Test-Path -LiteralPath (Join-Path $PluginDir $uiEntry))) {
            $problems += ('ملف ui.entry مش موجود جوه مجلد الإضافة: ' + $uiEntry)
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
        if ($id -ne $dir.Name) {
            $problems += ('id الإضافة لازم يكون اسم مجلدها بالضبط: ' + $id + ' != ' + $dir.Name)
        }
        $manifestPerms = @($manifest.permissions | ForEach-Object { [string]$_ } | Sort-Object)
        $grantedForVersion = ([string](Get-MizoPluginProp $state 'grantedForVersion' '') -eq
            [string]$manifest.version)
        # Only grants for THIS version count, and only permissions the
        # manifest still declares. A partial grant is a real grant: the
        # plugin is enabled for the commands those permissions cover.
        $grantedSorted = @()
        if ($grantedForVersion) {
            $grantedSorted = @($granted | ForEach-Object { [string]$_ } |
                Where-Object { $manifestPerms -contains $_ } | Sort-Object -Unique)
        }
        $missingPerms = @($manifestPerms | Where-Object { $grantedSorted -notcontains $_ })
        $permissionsGranted = ($missingPerms.Count -eq 0)
        $catalog += [PSCustomObject]@{
            Id = $id; Name = [string]$manifest.name; Icon = [string]$manifest.icon
            Description = [string]$manifest.description; Version = [string]$manifest.version
            Category = [string]$manifest.category
            Permissions = $manifestPerms; GrantedPermissions = $grantedSorted
            MissingPermissions = $missingPerms
            PermissionsGranted = [bool]$permissionsGranted
            PartiallyGranted = [bool]($grantedSorted.Count -gt 0 -and -not $permissionsGranted)
            Enabled = [bool]($enabled -and $grantedSorted.Count -gt 0 -and $problems.Count -eq 0)
            RegistryEnabled = [bool]$enabled
            Valid = ($problems.Count -eq 0); Problems = $problems
            PluginDir = $dir.FullName; Manifest = $manifest
            DeferredVersion = [string](Get-MizoPluginProp $state 'deferredVersion' '')
        }
    }
    # Duplicate ids: two folders declaring the same id are BOTH invalid
    # and disabled - the host never guesses which one a command means.
    $idCounts = @{}
    foreach ($entry in $catalog) {
        if ($idCounts.ContainsKey($entry.Id)) { $idCounts[$entry.Id]++ }
        else { $idCounts[$entry.Id] = 1 }
    }
    foreach ($entry in $catalog) {
        if ($idCounts[$entry.Id] -gt 1) {
            $entry.Problems = @($entry.Problems) +
                ('معرف إضافة مكرر في أكثر من مجلد: ' + $entry.Id)
            $entry.Valid = $false
            $entry.Enabled = $false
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
        Records the user's approval of a permission set for this plugin
        version. The approved set may be a PARTIAL subset of the manifest
        permissions (e.g. device.read without report.export.local); only
        the approved permissions are granted, and granting more later
        (same version) adds to the grant. First grant enables the plugin;
        a later grant preserves the user's enabled/disabled choice.
        No approval = no grant.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        [Parameter(Mandatory = $true)][string]$PluginId,
        [Parameter(Mandatory = $true)]$Approval,
        [string]$RegistryPath, [string]$LogRoot
    )
    if ([string]::IsNullOrWhiteSpace($RegistryPath)) { $RegistryPath = Join-Path $PluginsRoot 'registry.json' }
    $LogRoot = Resolve-MizoPluginLogRoot -PluginsRoot $PluginsRoot -LogRoot $LogRoot
    $matches = @(Get-MizoPluginCatalog -PluginsRoot $PluginsRoot -RegistryPath $RegistryPath |
        Where-Object { $_.Id -eq $PluginId })
    if ($matches.Count -eq 0) {
        return [PSCustomObject]@{ Success = $false; Error = 'الإضافة مش موجودة: ' + $PluginId }
    }
    if ($matches.Count -gt 1) {
        return [PSCustomObject]@{ Success = $false; Error = 'معرف إضافة مكرر في أكثر من مجلد: ' + $PluginId }
    }
    $plugin = $matches[0]
    if (-not $plugin.Valid) {
        return [PSCustomObject]@{ Success = $false; Error = 'تعريف الإضافة غير صالح: ' + ($plugin.Problems -join '؛ ') }
    }
    $approvedPerms = @(@(Get-MizoPluginProp $Approval 'Permissions' @()) |
        ForEach-Object { [string]$_ } | Sort-Object -Unique)
    if ($approvedPerms.Count -eq 0) {
        return [PSCustomObject]@{ Success = $false; Error = 'الموافقة مش محددة أي صلاحية للمنح.' }
    }
    $undeclared = @($approvedPerms | Where-Object { $plugin.Permissions -notcontains $_ })
    if ($undeclared.Count -gt 0) {
        return [PSCustomObject]@{
            Success = $false
            Error = 'الموافقة بتمنح صلاحيات مش معلنة في الإضافة: ' + ($undeclared -join '، ')
        }
    }
    $check = Test-MizoPluginApproval -Approval $Approval -PluginId $PluginId `
        -Version $plugin.Version -Permissions $approvedPerms
    if (-not $check.Valid) {
        return [PSCustomObject]@{ Success = $false; Error = $check.Reason }
    }
    Register-MizoPluginApprovalConsumed -Approval $Approval
    $registry = Get-MizoPluginRegistry -RegistryPath $RegistryPath
    $existing = $null
    if ($registry.plugins.PSObject.Properties[$PluginId]) {
        $existing = $registry.plugins.$PluginId
    }
    $grantedNow = $approvedPerms
    $enabledNow = $true
    if ($null -ne $existing -and
        [string](Get-MizoPluginProp $existing 'grantedForVersion' '') -eq $plugin.Version) {
        $grantedNow = @(@(Get-MizoPluginProp $existing 'grantedPermissions' @()) +
            $approvedPerms | ForEach-Object { [string]$_ } |
            Where-Object { $plugin.Permissions -contains $_ } | Sort-Object -Unique)
        # A later grant never re-enables what the user disabled.
        $enabledNow = [bool](Get-MizoPluginProp $existing 'enabled' $false)
    }
    $entry = [PSCustomObject]@{
        enabled = $enabledNow
        grantedPermissions = @($grantedNow)
        grantedForVersion = $plugin.Version
        grantedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        deferredVersion = $plugin.DeferredVersion
    }
    if ($null -ne $existing) {
        $registry.plugins.$PluginId = $entry
    } else {
        $registry.plugins | Add-Member -NotePropertyName $PluginId -NotePropertyValue $entry
    }
    Save-MizoPluginRegistry -Registry $registry -RegistryPath $RegistryPath
    Write-MizoPluginLog -PluginId $PluginId -LogRoot $LogRoot `
        -Text ('PERMISSIONS granted v' + $plugin.Version + ': ' + ($approvedPerms -join ',') +
               ' (total granted: ' + ($grantedNow -join ',') + ')')
    return [PSCustomObject]@{
        Success = $true; Error = ''; PluginId = $PluginId; Enabled = $enabledNow
        GrantedPermissions = @($grantedNow)
        MissingPermissions = @($plugin.Permissions | Where-Object { $grantedNow -notcontains $_ })
    }
}

function Set-MizoPluginEnabled {
    <#
    .SYNOPSIS
        Disable always works. Enable works when at least one permission
        was granted for this version (partial grants enable only the
        commands those permissions cover).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        [Parameter(Mandatory = $true)][string]$PluginId,
        [Parameter(Mandatory = $true)][bool]$Enabled,
        [string]$RegistryPath, [string]$LogRoot
    )
    if ([string]::IsNullOrWhiteSpace($RegistryPath)) { $RegistryPath = Join-Path $PluginsRoot 'registry.json' }
    $LogRoot = Resolve-MizoPluginLogRoot -PluginsRoot $PluginsRoot -LogRoot $LogRoot
    $matches = @(Get-MizoPluginCatalog -PluginsRoot $PluginsRoot -RegistryPath $RegistryPath |
        Where-Object { $_.Id -eq $PluginId })
    if ($matches.Count -eq 0) {
        return [PSCustomObject]@{ Success = $false; Error = 'الإضافة مش موجودة: ' + $PluginId }
    }
    if ($matches.Count -gt 1) {
        return [PSCustomObject]@{ Success = $false; Error = 'معرف إضافة مكرر في أكثر من مجلد: ' + $PluginId }
    }
    $plugin = $matches[0]
    if ($Enabled -and @($plugin.GrantedPermissions).Count -eq 0) {
        return [PSCustomObject]@{
            Success = $false
            Error = 'لازم موافقة على صلاحيات الإضافة دي بعينها الأول (ممكن جزئياً): ' + ($plugin.Permissions -join '، ')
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
    $LogRoot = Resolve-MizoPluginLogRoot -PluginsRoot $PluginsRoot -LogRoot $LogRoot
    $matches = @(Get-MizoPluginCatalog -PluginsRoot $PluginsRoot -RegistryPath $RegistryPath |
        Where-Object { $_.Id -eq $PluginId })
    if ($matches.Count -eq 0) {
        return [PSCustomObject]@{ Success = $false; Error = 'الإضافة مش موجودة: ' + $PluginId }
    }
    if ($matches.Count -gt 1) {
        return [PSCustomObject]@{ Success = $false; Error = 'معرف إضافة مكرر في أكثر من مجلد: ' + $PluginId }
    }
    $plugin = $matches[0]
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
        IncludeSensitiveIdentifiers=$true is refused unless -Approval is
        a bound 'sensitive-identifiers' approval for this command (or a
        'report-export' approval whose snapshot binds sensitive=1).
    .PARAMETER Approval
        Bound approval object (New-MizoPluginApproval) for sensitive
        identifiers and/or local report export. A command requiring
        report.export.local additionally needs Arguments.Path and an
        approval with Purpose 'report-export', Permissions = the
        command's requiredPermissions, and Snapshot =
        Get-MizoPluginExportSnapshot for the exact chosen path/flags.
        Single-use: consumed by the invocation attempt.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        [Parameter(Mandatory = $true)][string]$PluginId,
        [Parameter(Mandatory = $true)][string]$CommandId,
        [hashtable]$Arguments = @{},
        $Approval,
        [string]$RegistryPath, [string]$LogRoot
    )
    $started = Get-Date
    $LogRoot = Resolve-MizoPluginLogRoot -PluginsRoot $PluginsRoot -LogRoot $LogRoot
    $result = [PSCustomObject]@{
        Success = $false; PluginId = $PluginId; CommandId = $CommandId
        Output = $null; Error = ''; DurationMs = 0
    }
    try {
        if ([string]::IsNullOrWhiteSpace($RegistryPath)) { $RegistryPath = Join-Path $PluginsRoot 'registry.json' }
        $LogRoot = Resolve-MizoPluginLogRoot -PluginsRoot $PluginsRoot -LogRoot $LogRoot
        $matches = @(Get-MizoPluginCatalog -PluginsRoot $PluginsRoot -RegistryPath $RegistryPath |
            Where-Object { $_.Id -eq $PluginId })
        if ($matches.Count -eq 0) { throw ('الإضافة مش موجودة: ' + $PluginId) }
        if ($matches.Count -gt 1) { throw ('معرف إضافة مكرر في أكثر من مجلد: ' + $PluginId) }
        $plugin = $matches[0]
        if (-not $plugin.Valid) { throw ('تعريف الإضافة غير صالح: ' + ($plugin.Problems -join '؛ ')) }
        if (-not $plugin.Enabled) {
            throw 'الإضافة معطلة أو صلاحياتها مش ممنوحة بالموافقة المرتبطة.'
        }
        $command = @($plugin.Manifest.commands | Where-Object { $_.id -eq $CommandId }) |
            Select-Object -First 1
        if ($null -eq $command) { throw ('أمر غير معلن في الإضافة: ' + $CommandId) }
        $requiredPerms = @(@(Get-MizoPluginProp $command 'requiredPermissions' @()) |
            ForEach-Object { [string]$_ })
        foreach ($perm in $requiredPerms) {
            if ($plugin.GrantedPermissions -notcontains $perm) {
                throw ('الصلاحية دي مش ممنوحة للإضافة: ' + $perm)
            }
        }
        $invokeArgs = @{}
        foreach ($key in @($Arguments.Keys)) { $invokeArgs[$key] = $Arguments[$key] }
        $truthy = {
            param($Value)
            return ($Value -eq $true -or $Value -eq 1 -or
                ([string]$Value).ToLowerInvariant() -eq 'true')
        }
        $wantsSensitive = ($invokeArgs.ContainsKey('IncludeSensitiveIdentifiers') -and
            (& $truthy $invokeArgs['IncludeSensitiveIdentifiers']))
        $isExport = ($requiredPerms -contains 'report.export.local')
        if ($isExport) {
            $exportPath = [string]$invokeArgs['Path']
            if ([string]::IsNullOrWhiteSpace($exportPath)) {
                throw 'تصدير التقرير محتاج مسار يختاره المستخدم وموافقة مرتبطة بيه بالضبط.'
            }
            if ($null -eq $Approval) {
                throw 'تصدير التقرير محتاج موافقة مرتبطة بالمسار المختار، مش أي Path حر.'
            }
            $snapshot = Get-MizoPluginExportSnapshot -Path $exportPath `
                -IncludeSensitiveIdentifiers:$wantsSensitive `
                -OverwriteExisting:($invokeArgs.ContainsKey('OverwriteExisting') -and
                    (& $truthy $invokeArgs['OverwriteExisting']))
            $check = Test-MizoPluginApproval -Approval $Approval -PluginId $PluginId `
                -Version $plugin.Version -Permissions $requiredPerms `
                -Purpose 'report-export' -Snapshot $snapshot
            if (-not $check.Valid) {
                throw ('موافقة تصدير التقرير مش مطابقة للمسار/الاختيارات دي: ' + $check.Reason)
            }
            Register-MizoPluginApprovalConsumed -Approval $Approval
        } elseif ($wantsSensitive) {
            if ($null -eq $Approval) {
                throw 'المعرفات الحساسة محتاجة موافقة مرتبطة صريحة، ومش بتتمرر من Arguments لوحدها.'
            }
            $check = Test-MizoPluginApproval -Approval $Approval -PluginId $PluginId `
                -Version $plugin.Version -Permissions $requiredPerms `
                -Purpose 'sensitive-identifiers' -Snapshot $CommandId
            if (-not $check.Valid) {
                throw ('موافقة المعرفات الحساسة مش مطابقة للأمر ده: ' + $check.Reason)
            }
            Register-MizoPluginApprovalConsumed -Approval $Approval
        }
        $entryModuleRel = [string]$plugin.Manifest.entryModule
        if (-not (Test-MizoPluginPathInside -RelativePath $entryModuleRel)) {
            throw ('entryModule لازم يفضل جوه مجلد الإضافة: ' + $entryModuleRel)
        }
        $entryPath = [IO.Path]::GetFullPath((Join-Path $plugin.PluginDir $entryModuleRel))
        $entryFunction = [string]$command.entryFunction
        if ($script:MizoForbiddenEntryFunctions -contains $entryFunction) {
            throw ('دالة دخول ممنوعة (أمر مضيف عام): ' + $entryFunction)
        }
        $module = Import-Module $entryPath -Force -PassThru -ErrorAction Stop
        if ($null -eq $module -or
            -not $module.ExportedFunctions.ContainsKey($entryFunction)) {
            throw ('دالة الدخول مش مصدّرة من وحدة الإضافة نفسها: ' + $entryFunction)
        }
        $commandInfo = $module.ExportedFunctions[$entryFunction]
        $modulePath = ''
        try { $modulePath = [IO.Path]::GetFullPath([string]$commandInfo.Module.Path) } catch { }
        if ($modulePath.ToLowerInvariant() -ne $entryPath.ToLowerInvariant()) {
            throw ('دالة الدخول مش من وحدة الإضافة نفسها: ' + $entryFunction)
        }
        $hostCommand = @(Get-Command $entryFunction -All -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandType -in @('Cmdlet', 'Application', 'ExternalScript') })
        if ($hostCommand.Count -gt 0) {
            throw ('دالة الدخول بتصطدم بأمر مضيف عام ومرفوضة: ' + $entryFunction)
        }
        $result.Output = & $commandInfo @invokeArgs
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
    $LogRoot = Resolve-MizoPluginLogRoot -PluginsRoot $PluginsRoot -LogRoot $LogRoot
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
        the current plugin folder and rollback on failure. The user's
        enabled/disabled choice and already-granted permissions are
        preserved; permissions ADDED by the update stay ungranted until
        a NEW permission approval (RequiresNewApproval). Swap/rollback
        never permanently delete: replaced/failed folders are moved to
        .backups, and staging uses a fresh unique folder per attempt.
    .PARAMETER CatalogEntry
        { id, version, permissions, sha256, signerThumbprint, zipUrl,
          changeType, changes }
    .PARAMETER Approval
        Purpose 'plugin-update', permissions = the NEW permission set,
        Snapshot = Get-MizoPluginUpdateSnapshot -CatalogEntry (binds
        package SHA256, signer thumbprint, download URL, change type
        and the exact changes text shown to the user).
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
    $LogRoot = Resolve-MizoPluginLogRoot -PluginsRoot $PluginsRoot -LogRoot $LogRoot
    $expectedHash = ([string](Get-MizoPluginProp $CatalogEntry 'sha256' '')).Trim().ToLowerInvariant()
    $newPerms = @(@(Get-MizoPluginProp $CatalogEntry 'permissions' @()) |
        ForEach-Object { [string]$_ } | Sort-Object)
    if ([string]::IsNullOrWhiteSpace([string](Get-MizoPluginProp $CatalogEntry 'changes' ''))) {
        $result.Error = 'الكتالوج مش موضح إيه اللي اتغير (changes)، فالتثبيت اترفض.'
        return $result
    }
    if ([string]::IsNullOrWhiteSpace(
            [string](Get-MizoPluginProp $CatalogEntry 'signerThumbprint' ''))) {
        $result.Error = 'الكتالوج مش معلن بصمة موقّع، فالتثبيت اترفض.'
        return $result
    }
    $installedMatches = @(Get-MizoPluginCatalog -PluginsRoot $PluginsRoot `
        -RegistryPath $RegistryPath | Where-Object { $_.Id -eq $result.PluginId })
    if ($installedMatches.Count -gt 1) {
        $result.Error = 'معرف إضافة مكرر في أكثر من مجلد: ' + $result.PluginId
        return $result
    }
    $check = Test-MizoPluginApproval -Approval $Approval -PluginId $result.PluginId `
        -Version $result.Version -Permissions $newPerms -Purpose 'plugin-update' `
        -Snapshot (Get-MizoPluginUpdateSnapshot -CatalogEntry $CatalogEntry)
    if (-not $check.Valid) {
        $result.Error = $check.Reason
        return $result
    }
    if ($expectedHash -notmatch '^[0-9a-f]{64}$') {
        $result.Error = 'بصمة حزمة الإضافة ناقصة أو غلط في الكتالوج.'
        return $result
    }
    $zipUrl = [string](Get-MizoPluginProp $CatalogEntry 'zipUrl' '')
    if (-not [string]::IsNullOrWhiteSpace($zipUrl) -and $zipUrl -notlike 'https://*') {
        $result.Error = 'رابط حزمة الإضافة لازم يكون https.'
        return $result
    }
    if ([string]::IsNullOrWhiteSpace($LocalZipPath) -and $zipUrl -notlike 'https://*') {
        $result.Error = 'رابط حزمة الإضافة لازم يكون https.'
        return $result
    }
    Register-MizoPluginApprovalConsumed -Approval $Approval

    $attempt = [Guid]::NewGuid().ToString('N')
    $workDir = Join-Path $PluginsRoot '.update-work'
    $stagingDir = Join-Path $workDir ('staging-' + $result.PluginId + '-' +
        $result.Version + '-' + $attempt)
    $zipPath = Join-Path $workDir ($result.PluginId + '-' + $result.Version +
        '-' + $attempt + '.zip')
    try {
        if (-not (Test-Path -LiteralPath $workDir)) {
            New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        }
        $result.Stage = 'Download'
        if (-not [string]::IsNullOrWhiteSpace($LocalZipPath)) {
            Copy-Item -LiteralPath $LocalZipPath -Destination $zipPath -ErrorAction Stop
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
        # Fresh unique staging per attempt: nothing pre-existing is ever
        # deleted to make room.
        Expand-Archive -LiteralPath $zipPath -DestinationPath $stagingDir -ErrorAction Stop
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
        $backupRoot = Join-Path $PluginsRoot '.backups'
        if (-not (Test-Path -LiteralPath $backupRoot)) {
            New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
        }
        $backupDir = $null
        if (Test-Path -LiteralPath $targetDir) {
            $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
            $backupDir = Join-Path $backupRoot ($result.PluginId + '-' + $stamp + '-' + $attempt)
            Copy-Item -LiteralPath $targetDir -Destination $backupDir -Recurse -ErrorAction Stop
            $result.BackupDir = $backupDir
        }
        $result.Stage = 'Swap'
        try {
            if (Test-Path -LiteralPath $targetDir) {
                # Move the replaced folder aside into .backups - the swap
                # never permanently deletes the previous version.
                $replacedDir = Join-Path $backupRoot ($result.PluginId +
                    '-replaced-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + $attempt)
                Move-Item -LiteralPath $targetDir -Destination $replacedDir -ErrorAction Stop
            }
            Move-Item -LiteralPath $stagingDir -Destination $targetDir -ErrorAction Stop
            $installedManifest = Get-Content -LiteralPath (Join-Path $targetDir 'plugin.json') `
                -Raw -Encoding UTF8 | ConvertFrom-Json
            if ([string]$installedManifest.version -ne $result.Version -or
                [string]$installedManifest.id -ne $result.PluginId) {
                throw 'إضافة/إصدار ما بعد التبديل مش مطابق.'
            }
        } catch {
            $swapError = $_.Exception.Message
            if ($backupDir -and (Test-Path -LiteralPath $backupDir)) {
                try {
                    if (Test-Path -LiteralPath $targetDir) {
                        $failedDir = Join-Path $backupRoot ($result.PluginId +
                            '-failed-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + $attempt)
                        Move-Item -LiteralPath $targetDir -Destination $failedDir -ErrorAction Stop
                    }
                    Copy-Item -LiteralPath $backupDir -Destination $targetDir -Recurse -ErrorAction Stop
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
        # Preserve the user's choices across the update: enabled stays as
        # the user left it (an update NEVER re-enables a disabled plugin),
        # already-granted permissions carry over, permissions the update
        # ADDS stay ungranted until a new approval, and permissions it
        # removes are dropped.
        $registry = Get-MizoPluginRegistry -RegistryPath $RegistryPath
        $state = $null
        if ($registry.plugins.PSObject.Properties[$result.PluginId]) {
            $state = $registry.plugins.$result.PluginId
        }
        $grantedBefore = @()
        $wasEnabled = $false
        if ($null -ne $state) {
            $grantedBefore = @(@(Get-MizoPluginProp $state 'grantedPermissions' @()) |
                ForEach-Object { [string]$_ })
            $wasEnabled = [bool](Get-MizoPluginProp $state 'enabled' $false)
        }
        if ($null -eq $state) {
            $state = [PSCustomObject]@{
                enabled = $false; grantedPermissions = @(); grantedForVersion = ''; deferredVersion = '' }
            $registry.plugins | Add-Member -NotePropertyName $result.PluginId -NotePropertyValue $state
        }
        $keptGrants = @($grantedBefore | Where-Object { $newPerms -contains $_ } |
            Sort-Object -Unique)
        $addedPerms = @($newPerms | Where-Object { $grantedBefore -notcontains $_ })
        $state.grantedPermissions = @($keptGrants)
        $state.grantedForVersion = $result.Version
        $state.enabled = [bool]($wasEnabled -and $keptGrants.Count -gt 0)
        $result.RequiresNewApproval = ($addedPerms.Count -gt 0)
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
        to the internet. Sensitive identifiers are never passed through
        from Arguments alone: IncludeSensitiveIdentifiers requires the
        bound -Approval object (see Invoke-MizoPluginCommand).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Command,
        [Parameter(Mandatory = $true)][string]$PluginsRoot,
        [hashtable]$Arguments = @{},
        $Approval,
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
            -CommandId $CommandId -Arguments $CmdArgs -Approval $Approval `
            -RegistryPath $RegistryPath -LogRoot $LogRoot)
    }
    switch ($match.Id) {
        'device.specs' {
            $wantsSensitive = ($Arguments.ContainsKey('IncludeSensitiveIdentifiers') -and
                ($Arguments['IncludeSensitiveIdentifiers'] -eq $true -or
                 $Arguments['IncludeSensitiveIdentifiers'] -eq 1 -or
                 ([string]$Arguments['IncludeSensitiveIdentifiers']).ToLowerInvariant() -eq 'true'))
            if ($wantsSensitive -and $null -eq $Approval) {
                return [PSCustomObject]@{
                    Success = $false; CommandId = $match.Id
                    Error = 'المعرفات الحساسة محتاجة موافقة مرتبطة صريحة، ومش بتتمرر من Arguments لوحدها.'
                    Output = $null
                }
            }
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
    'Get-MizoPluginExportSnapshot',
    'Get-MizoPluginUpdateSnapshot',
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
