<#
.SYNOPSIS
    MizoDeviceInfo - "My Laptop Info / مواصفات جهازي": read-only device
    specification reader + local rule-based analysis + local PDF report.
.DESCRIPTION
    Standalone module, designed to merge into the organizer program as its
    own section (own icon) and to be reusable by a future Windows Agent /
    HESHmat AI. It reads Windows/WMI/CIM only - the user never types a
    model by hand.

    Safety contract:
      * READ-ONLY. No function writes to the system, changes settings,
        installs drivers, or sends anything anywhere. There is no network
        code in this module at all.
      * Sensitive identifiers (serial numbers, UUID, MAC addresses, disk
        serials) are EXCLUDED by default. They appear only when the caller
        explicitly passes -IncludeSensitiveIdentifiers after the user's
        explicit approval, and public/PDF reports are sanitised unless
        that same explicit approval is given for the report.
      * Anything that could not be read is reported in Unavailable with
        the reason - never guessed.
      * Analysis is local, rule-based, and every finding cites the
        reading it is based on (Evidence). No unsupported claims.

    Target: Windows 11, Windows PowerShell 5.1 and PowerShell 7 on
    Windows. Real WMI/CIM readings require Windows; the transform,
    sanitising, analysis and report formatting are pure functions over a
    data object so they are unit-tested with simulated CIM data.
.NOTES
    Development branch only. Not installed on the user's device (v3.1.1)
    and not wired into the stable program; merging needs review/approval.
#>

Set-StrictMode -Version Latest

$script:MizoDeviceInfoVersion = '0.1.0-dev'
$script:MizoMasked = 'محجوب (محتاج موافقة صريحة)'

function Test-MizoDeviceWindows {
    return ($env:OS -eq 'Windows_NT')
}

function Get-MizoDeviceProp {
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

function ConvertTo-MizoGB {
    param($Bytes)
    if ($null -eq $Bytes) { return $null }
    $value = [double]$Bytes
    if ($value -le 0) { return $null }
    return [Math]::Round($value / 1GB, 2)
}

# ---------------------------------------------------------------------------
# Raw CIM collection (Windows only, read-only, per-section failure isolation)
# ---------------------------------------------------------------------------

function Get-MizoCimData {
    # Returns a hashtable of raw CIM results; each failed section lands in
    # Unavailable with its reason instead of aborting the whole scan.
    $data = @{ Unavailable = @() }
    if (-not (Test-MizoDeviceWindows)) {
        $data.Unavailable += 'قراءات WMI/CIM الفعلية محتاجة ويندوز؛ الجهاز الحالي مش ويندوز.'
        return $data
    }
    $queries = @(
        @{ Key = 'ComputerSystem'; Class = 'Win32_ComputerSystem'; Label = 'الشركة والموديل' }
        @{ Key = 'ComputerSystemProduct'; Class = 'Win32_ComputerSystemProduct'; Label = 'الرقم التعريفي للجهاز' }
        @{ Key = 'Processor'; Class = 'Win32_Processor'; Label = 'المعالج' }
        @{ Key = 'VideoController'; Class = 'Win32_VideoController'; Label = 'كارت الشاشة' }
        @{ Key = 'PhysicalMemory'; Class = 'Win32_PhysicalMemory'; Label = 'شرائح الرام' }
        @{ Key = 'PhysicalMemoryArray'; Class = 'Win32_PhysicalMemoryArray'; Label = 'فتحات الرام' }
        @{ Key = 'DiskDrive'; Class = 'Win32_DiskDrive'; Label = 'الأقراص' }
        @{ Key = 'BaseBoard'; Class = 'Win32_BaseBoard'; Label = 'اللوحة الأم' }
        @{ Key = 'Bios'; Class = 'Win32_BIOS'; Label = 'BIOS' }
        @{ Key = 'DesktopMonitor'; Class = 'Win32_DesktopMonitor'; Label = 'الشاشة' }
        @{ Key = 'Battery'; Class = 'Win32_Battery'; Label = 'البطارية' }
        @{ Key = 'NetworkAdapter'; Class = 'Win32_NetworkAdapter'; Label = 'الشبكة والواي فاي' }
        @{ Key = 'OperatingSystem'; Class = 'Win32_OperatingSystem'; Label = 'ويندوز' }
        @{ Key = 'QuickFix'; Class = 'Win32_QuickFixEngineering'; Label = 'تحديثات ويندوز' }
        @{ Key = 'LogicalDisk'; Class = 'Win32_LogicalDisk'; Label = 'مساحات الأقراص' }
    )
    foreach ($q in $queries) {
        try {
            $data[$q.Key] = @(Get-CimInstance -ClassName $q.Class -ErrorAction Stop)
        } catch {
            $data[$q.Key] = @()
            $data.Unavailable += ($q.Label + ': تعذر القراءة (' + $_.Exception.Message + ')')
        }
    }
    # Storage media type / health (SSD vs HDD) lives in the Storage namespace.
    try {
        $data['PhysicalDisk'] = @(Get-CimInstance -Namespace 'root\Microsoft\Windows\Storage' `
            -ClassName 'MSFT_PhysicalDisk' -ErrorAction Stop)
    } catch {
        $data['PhysicalDisk'] = @()
        $data.Unavailable += ('نوع الأقراص (SSD/HDD) وحالتها: تعذر القراءة (' + $_.Exception.Message + ')')
    }
    # Battery design/full-charge capacity (health) lives in root\wmi.
    foreach ($pair in @(@('BatteryStaticData', 'سعة البطارية التصميمية'),
                        @('BatteryFullChargedCapacity', 'سعة البطارية الحالية الكاملة'))) {
        try {
            $data[$pair[0]] = @(Get-CimInstance -Namespace 'root\wmi' -ClassName $pair[0] -ErrorAction Stop)
        } catch {
            $data[$pair[0]] = @()
            $data.Unavailable += ($pair[1] + ': تعذر القراءة (' + $_.Exception.Message + ')')
        }
    }
    # PnP devices: Bluetooth, USB, and anything with a driver problem.
    try {
        $pnp = @(Get-CimInstance -ClassName 'Win32_PnPEntity' -ErrorAction Stop)
        $data['Bluetooth'] = @($pnp | Where-Object { $_.PNPClass -eq 'Bluetooth' })
        $data['UsbDevices'] = @($pnp | Where-Object { $_.PNPClass -eq 'USB' })
        $data['ProblemDevices'] = @($pnp | Where-Object {
            $null -ne $_.ConfigManagerErrorCode -and $_.ConfigManagerErrorCode -ne 0 })
    } catch {
        $data['Bluetooth'] = @(); $data['UsbDevices'] = @(); $data['ProblemDevices'] = @()
        $data.Unavailable += ('البلوتوث وUSB والتعريفات اللي فيها مشكلات: تعذر القراءة (' + $_.Exception.Message + ')')
    }
    return $data
}

# ---------------------------------------------------------------------------
# Transform raw CIM data into the structured, sanitised info object (pure)
# ---------------------------------------------------------------------------

function ConvertTo-MizoDeviceInfo {
    <#
    .SYNOPSIS
        Builds the structured device-info object from raw CIM data.
    .PARAMETER CimData
        Hashtable from Get-MizoCimData (or simulated data in tests).
    .PARAMETER IncludeSensitiveIdentifiers
        Only with the user's explicit approval: include serial numbers,
        UUID and MAC addresses. Default: excluded/masked.
    .OUTPUTS
        PSCustomObject with System, Cpu, Gpu, Memory, Disks, Motherboard,
        Bios, Display, Battery, Network, Bluetooth, UsbDevices, Windows,
        Drivers, Unavailable, CollectedAt, SensitiveIncluded.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$CimData,
        [switch]$IncludeSensitiveIdentifiers
    )
    $unavailable = @()
    foreach ($u in @(Get-MizoDeviceProp $CimData 'Unavailable' @())) { $unavailable += [string]$u }
    $sensitive = {
        param($Value)
        if ($IncludeSensitiveIdentifiers) { return $Value }
        if ([string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
        return $script:MizoMasked
    }
    $first = {
        param([string]$Key)
        $items = @(Get-MizoDeviceProp $CimData $Key @())
        if ($items.Count -gt 0) { return $items[0] }
        return $null
    }

    $cs = & $first 'ComputerSystem'
    $csp = & $first 'ComputerSystemProduct'
    $system = [PSCustomObject]@{
        Manufacturer = Get-MizoDeviceProp $cs 'Manufacturer'
        Model        = Get-MizoDeviceProp $cs 'Model'
        SystemType   = Get-MizoDeviceProp $cs 'SystemType'
        Identifier   = (& $sensitive (Get-MizoDeviceProp $csp 'UUID'))
        SerialNumber = (& $sensitive (Get-MizoDeviceProp $csp 'IdentifyingNumber'))
    }
    if ($null -eq $cs) { $unavailable += 'الشركة والموديل: لا توجد قراءة.' }

    $cpuRaw = & $first 'Processor'
    $cpu = $null
    if ($null -ne $cpuRaw) {
        $cpu = [PSCustomObject]@{
            Name            = Get-MizoDeviceProp $cpuRaw 'Name'
            Cores           = Get-MizoDeviceProp $cpuRaw 'NumberOfCores'
            LogicalProcessors = Get-MizoDeviceProp $cpuRaw 'NumberOfLogicalProcessors'
            MaxClockMHz     = Get-MizoDeviceProp $cpuRaw 'MaxClockSpeed'
            CurrentClockMHz = Get-MizoDeviceProp $cpuRaw 'CurrentClockSpeed'
        }
    } else { $unavailable += 'المعالج: لا توجد قراءة.' }

    $gpus = @()
    foreach ($g in @(Get-MizoDeviceProp $CimData 'VideoController' @())) {
        $gpus += [PSCustomObject]@{
            Name           = Get-MizoDeviceProp $g 'Name'
            AdapterRamGB   = ConvertTo-MizoGB (Get-MizoDeviceProp $g 'AdapterRAM')
            DriverVersion  = Get-MizoDeviceProp $g 'DriverVersion'
            DriverDate     = [string](Get-MizoDeviceProp $g 'DriverDate' '')
            Resolution     = if ((Get-MizoDeviceProp $g 'CurrentHorizontalResolution') -and
                                 (Get-MizoDeviceProp $g 'CurrentVerticalResolution')) {
                ([string](Get-MizoDeviceProp $g 'CurrentHorizontalResolution') + 'x' +
                 [string](Get-MizoDeviceProp $g 'CurrentVerticalResolution'))
            } else { $null }
            RefreshRateHz  = Get-MizoDeviceProp $g 'CurrentRefreshRate'
        }
    }
    if ($gpus.Count -eq 0) { $unavailable += 'كارت الشاشة: لا توجد قراءة.' }

    $modules = @()
    $totalRam = [long]0
    foreach ($m in @(Get-MizoDeviceProp $CimData 'PhysicalMemory' @())) {
        $capacity = Get-MizoDeviceProp $m 'Capacity'
        if ($capacity) { $totalRam += [long]$capacity }
        $modules += [PSCustomObject]@{
            CapacityGB   = ConvertTo-MizoGB $capacity
            SpeedMHz     = Get-MizoDeviceProp $m 'Speed'
            ConfiguredSpeedMHz = Get-MizoDeviceProp $m 'ConfiguredClockSpeed'
            Manufacturer = Get-MizoDeviceProp $m 'Manufacturer'
            PartNumber   = Get-MizoDeviceProp $m 'PartNumber'
            Slot         = Get-MizoDeviceProp $m 'DeviceLocator'
            SerialNumber = (& $sensitive (Get-MizoDeviceProp $m 'SerialNumber'))
        }
    }
    $memArray = & $first 'PhysicalMemoryArray'
    $memory = [PSCustomObject]@{
        TotalGB     = ConvertTo-MizoGB $totalRam
        Modules     = $modules
        ModuleCount = $modules.Count
        TotalSlots  = Get-MizoDeviceProp $memArray 'MemoryDevices'
        MaxCapacityGB = ConvertTo-MizoGB ((Get-MizoDeviceProp $memArray 'MaxCapacity') * 1KB)
    }
    if ($modules.Count -eq 0) { $unavailable += 'الرام: لا توجد قراءة لشرائح الذاكرة.' }

    $physicalByModel = @{}
    foreach ($pd in @(Get-MizoDeviceProp $CimData 'PhysicalDisk' @())) {
        $friendly = [string](Get-MizoDeviceProp $pd 'FriendlyName' '')
        if ($friendly) { $physicalByModel[$friendly.ToLowerInvariant()] = $pd }
    }
    $disks = @()
    foreach ($d in @(Get-MizoDeviceProp $CimData 'DiskDrive' @())) {
        $model = [string](Get-MizoDeviceProp $d 'Model' '')
        $pd = $null
        foreach ($key in $physicalByModel.Keys) {
            if ($model.ToLowerInvariant().Contains($key) -or $key.Contains($model.ToLowerInvariant())) {
                $pd = $physicalByModel[$key]; break
            }
        }
        $mediaType = $null; $health = $null
        if ($null -ne $pd) {
            # MSFT_PhysicalDisk MediaType: 3=HDD, 4=SSD, 5=SCM; HealthStatus: 0=Healthy,1=Warning,2=Unhealthy
            switch ([int](Get-MizoDeviceProp $pd 'MediaType' 0)) {
                3 { $mediaType = 'HDD' } 4 { $mediaType = 'SSD' } 5 { $mediaType = 'SCM' }
                default { $mediaType = 'غير معروف من القراءة' }
            }
            switch ([int](Get-MizoDeviceProp $pd 'HealthStatus' -1)) {
                0 { $health = 'سليم (Healthy)' } 1 { $health = 'تحذير (Warning)' }
                2 { $health = 'غير سليم (Unhealthy)' } default { $health = $null }
            }
        }
        $disks += [PSCustomObject]@{
            Model        = $model
            MediaType    = $mediaType
            SizeGB       = ConvertTo-MizoGB (Get-MizoDeviceProp $d 'Size')
            Health       = $health
            Status       = Get-MizoDeviceProp $d 'Status'
            SerialNumber = (& $sensitive (Get-MizoDeviceProp $d 'SerialNumber'))
        }
    }
    if ($disks.Count -eq 0) { $unavailable += 'الأقراص: لا توجد قراءة.' }
    elseif (@($disks | Where-Object { $null -eq $_.MediaType }).Count -gt 0) {
        $unavailable += 'نوع بعض الأقراص (SSD/HDD) وحالتها: غير متاح من القراءة.'
    }
    $volumes = @()
    foreach ($v in @(Get-MizoDeviceProp $CimData 'LogicalDisk' @())) {
        if ((Get-MizoDeviceProp $v 'DriveType') -ne 3) { continue }
        $volumes += [PSCustomObject]@{
            Drive    = Get-MizoDeviceProp $v 'DeviceID'
            SizeGB   = ConvertTo-MizoGB (Get-MizoDeviceProp $v 'Size')
            FreeGB   = ConvertTo-MizoGB (Get-MizoDeviceProp $v 'FreeSpace')
        }
    }

    $board = & $first 'BaseBoard'
    $motherboard = [PSCustomObject]@{
        Manufacturer = Get-MizoDeviceProp $board 'Manufacturer'
        Product      = Get-MizoDeviceProp $board 'Product'
        SerialNumber = (& $sensitive (Get-MizoDeviceProp $board 'SerialNumber'))
    }
    if ($null -eq $board) { $unavailable += 'اللوحة الأم: لا توجد قراءة.' }

    $biosRaw = & $first 'Bios'
    $bios = [PSCustomObject]@{
        Manufacturer = Get-MizoDeviceProp $biosRaw 'Manufacturer'
        Version      = Get-MizoDeviceProp $biosRaw 'SMBIOSBIOSVersion'
        ReleaseDate  = [string](Get-MizoDeviceProp $biosRaw 'ReleaseDate' '')
        SerialNumber = (& $sensitive (Get-MizoDeviceProp $biosRaw 'SerialNumber'))
    }
    if ($null -eq $biosRaw) { $unavailable += 'BIOS: لا توجد قراءة.' }

    $displays = @()
    foreach ($g in $gpus) {
        if ($g.Resolution) {
            $displays += [PSCustomObject]@{
                Resolution = $g.Resolution; RefreshRateHz = $g.RefreshRateHz
                Source = 'كارت الشاشة: ' + $g.Name
            }
        }
    }
    foreach ($mon in @(Get-MizoDeviceProp $CimData 'DesktopMonitor' @())) {
        $w = Get-MizoDeviceProp $mon 'ScreenWidth'; $h = Get-MizoDeviceProp $mon 'ScreenHeight'
        if ($w -and $h) {
            $displays += [PSCustomObject]@{
                Resolution = ([string]$w + 'x' + [string]$h); RefreshRateHz = $null
                Source = [string](Get-MizoDeviceProp $mon 'Name' 'شاشة')
            }
        }
    }
    if ($displays.Count -eq 0) { $unavailable += 'الشاشة والدقة ومعدل التحديث: لا توجد قراءة.' }

    $batteryRaw = & $first 'Battery'
    $staticData = & $first 'BatteryStaticData'
    $fullData = & $first 'BatteryFullChargedCapacity'
    $designMwh = Get-MizoDeviceProp $staticData 'DesignedCapacity'
    $fullMwh = Get-MizoDeviceProp $fullData 'FullChargedCapacity'
    $healthPercent = $null
    if ($designMwh -and $fullMwh -and [double]$designMwh -gt 0) {
        $healthPercent = [Math]::Round(100.0 * [double]$fullMwh / [double]$designMwh, 1)
    }
    $battery = [PSCustomObject]@{
        Present            = ($null -ne $batteryRaw)
        Name               = Get-MizoDeviceProp $batteryRaw 'Name'
        ChargePercent      = Get-MizoDeviceProp $batteryRaw 'EstimatedChargeRemaining'
        DesignCapacityMWh  = $designMwh
        FullChargeCapacityMWh = $fullMwh
        HealthPercent      = $healthPercent
    }
    if ($null -eq $batteryRaw) { $unavailable += 'البطارية: لا توجد قراءة (ممكن الجهاز مكتبي أو البطارية غير مقروءة).' }
    elseif ($null -eq $healthPercent) { $unavailable += 'صحة البطارية (السعة التصميمية/الحالية): غير متاحة من القراءة.' }

    $network = @()
    foreach ($n in @(Get-MizoDeviceProp $CimData 'NetworkAdapter' @())) {
        if (-not (Get-MizoDeviceProp $n 'PhysicalAdapter')) { continue }
        $name = [string](Get-MizoDeviceProp $n 'Name' '')
        $kind = 'شبكة سلكية'
        if ($name -match 'Wi-?Fi|Wireless|802\.11') { $kind = 'واي فاي' }
        elseif ($name -match 'Bluetooth') { $kind = 'بلوتوث' }
        $network += [PSCustomObject]@{
            Name = $name; Kind = $kind
            Status = Get-MizoDeviceProp $n 'NetConnectionStatus'
            SpeedMbps = if (Get-MizoDeviceProp $n 'Speed') {
                [Math]::Round([double](Get-MizoDeviceProp $n 'Speed') / 1MB, 0) } else { $null }
            MacAddress = (& $sensitive (Get-MizoDeviceProp $n 'MACAddress'))
        }
    }
    if ($network.Count -eq 0) { $unavailable += 'الشبكة والواي فاي: لا توجد قراءة لمحولات فعلية.' }

    $bluetooth = @()
    foreach ($b in @(Get-MizoDeviceProp $CimData 'Bluetooth' @())) {
        $bluetooth += [PSCustomObject]@{
            Name = Get-MizoDeviceProp $b 'Name'; Status = Get-MizoDeviceProp $b 'Status'
        }
    }
    if ($bluetooth.Count -eq 0) { $unavailable += 'البلوتوث: لم يظهر في القراءة (ممكن غير موجود أو تعريفه غير مثبت).' }

    $usb = @()
    foreach ($u in @(Get-MizoDeviceProp $CimData 'UsbDevices' @())) {
        $usb += [PSCustomObject]@{
            Name = Get-MizoDeviceProp $u 'Name'; Status = Get-MizoDeviceProp $u 'Status'
        }
    }

    $os = & $first 'OperatingSystem'
    $updates = @(Get-MizoDeviceProp $CimData 'QuickFix' @() |
        Sort-Object { [string](Get-MizoDeviceProp $_ 'InstalledOn' '') } -Descending)
    $windows = [PSCustomObject]@{
        Caption     = Get-MizoDeviceProp $os 'Caption'
        Version     = Get-MizoDeviceProp $os 'Version'
        BuildNumber = Get-MizoDeviceProp $os 'BuildNumber'
        Architecture = Get-MizoDeviceProp $os 'OSArchitecture'
        LastUpdate  = if ($updates.Count -gt 0) {
            [PSCustomObject]@{
                Id = Get-MizoDeviceProp $updates[0] 'HotFixID'
                InstalledOn = [string](Get-MizoDeviceProp $updates[0] 'InstalledOn' '')
            } } else { $null }
        UpdateCount = $updates.Count
    }
    if ($null -eq $os) { $unavailable += 'ويندوز: لا توجد قراءة.' }
    if ($updates.Count -eq 0) { $unavailable += 'تحديثات ويندوز المثبتة: لا توجد قراءة.' }

    $problems = @()
    foreach ($pd in @(Get-MizoDeviceProp $CimData 'ProblemDevices' @())) {
        $problems += [PSCustomObject]@{
            Name = Get-MizoDeviceProp $pd 'Name'
            ErrorCode = Get-MizoDeviceProp $pd 'ConfigManagerErrorCode'
            Status = Get-MizoDeviceProp $pd 'Status'
        }
    }
    $drivers = [PSCustomObject]@{
        ProblemDevices = $problems
        ProblemCount   = $problems.Count
        Note = 'الحالة مبنية على أجهزة PnP اللي ويندوز مبلغ عنها بخطأ؛ غياب أجهزة هنا لا يضمن أن كل تعريف بأحدث إصدار.'
    }

    return [PSCustomObject]@{
        System = $system; Cpu = $cpu; Gpu = $gpus; Memory = $memory
        Disks = $disks; Volumes = $volumes; Motherboard = $motherboard
        Bios = $bios; Display = $displays; Battery = $battery
        Network = $network; Bluetooth = $bluetooth; UsbDevices = $usb
        Windows = $windows; Drivers = $drivers
        Unavailable = @($unavailable | Select-Object -Unique)
        CollectedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        SensitiveIncluded = [bool]$IncludeSensitiveIdentifiers
    }
}

function Get-MizoDeviceInfo {
    <#
    .SYNOPSIS
        Scans this device (read-only CIM) and returns structured specs.
        No manual model entry, no network, identifiers masked by default.
    .PARAMETER CimData
        Simulated raw CIM data (tests); skips the real Windows scan.
    .PARAMETER IncludeSensitiveIdentifiers
        Only after the user's explicit approval.
    #>
    [CmdletBinding()]
    param(
        $CimData,
        [switch]$IncludeSensitiveIdentifiers
    )
    if ($null -eq $CimData) { $CimData = Get-MizoCimData }
    return (ConvertTo-MizoDeviceInfo -CimData $CimData `
        -IncludeSensitiveIdentifiers:$IncludeSensitiveIdentifiers)
}

# ---------------------------------------------------------------------------
# Sanitising for public reports
# ---------------------------------------------------------------------------

function Protect-MizoDeviceReportData {
    <#
    .SYNOPSIS
        Deep-copies an info object with every sensitive identifier masked
        (serials, UUID, MAC, identifier fields) and MAC-shaped strings
        scrubbed anywhere. Use before any public/shared report.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Info)
    $json = $Info | ConvertTo-Json -Depth 10
    $copy = $json | ConvertFrom-Json
    $scrub = {
        param($Node)
        if ($null -eq $Node) { return }
        if ($Node -is [System.Array]) {
            foreach ($item in $Node) { & $scrub $item }
            return
        }
        if ($Node.PSObject -and $Node.PSObject.Properties) {
            foreach ($prop in @($Node.PSObject.Properties)) {
                if ($prop.Name -match 'Serial|UUID|MacAddress|Identifier') {
                    if (-not [string]::IsNullOrWhiteSpace([string]$prop.Value)) {
                        $prop.Value = $script:MizoMasked
                    }
                } elseif ($prop.Value -is [string]) {
                    $prop.Value = $prop.Value -replace '([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}', '[MAC محجوب]'
                } else {
                    & $scrub $prop.Value
                }
            }
        }
    }
    & $scrub $copy
    if ($copy.PSObject.Properties['SensitiveIncluded']) { $copy.SensitiveIncluded = $false }
    return $copy
}

# ---------------------------------------------------------------------------
# Local rule-based analysis (every finding cites its evidence)
# ---------------------------------------------------------------------------

function Get-MizoDeviceAnalysis {
    <#
    .SYNOPSIS
        Local analysis from the readings only: strengths, weaknesses,
        suitable programs/games (by category), possible RAM/storage
        upgrades, driver problems, performance recommendations.
        Missing readings produce "cannot judge" notes, not guesses.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)]$Info)
    $strengths = @(); $weaknesses = @(); $recommendations = @()
    $upgrades = @(); $suitable = @(); $unknown = @()
    $add = {
        param($List, [string]$Text, [string]$Evidence)
        return @($List) + [PSCustomObject]@{ Text = $Text; Evidence = $Evidence }
    }

    $ramGB = Get-MizoDeviceProp $Info.Memory 'TotalGB'
    if ($null -eq $ramGB) {
        $unknown += 'الرام: تعذر الحكم لعدم توفر قراءة.'
    } elseif ($ramGB -ge 32) {
        $strengths = & $add $strengths 'رام كبيرة تصلح للشغل الثقيل وتعدد المهام' ('الرام ' + $ramGB + ' جيجا')
    } elseif ($ramGB -ge 16) {
        $strengths = & $add $strengths 'رام مناسبة للشغل اليومي والبرمجة والألعاب المتوسطة' ('الرام ' + $ramGB + ' جيجا')
    } elseif ($ramGB -ge 8) {
        $weaknesses = & $add $weaknesses 'الرام على الحد الأدنى للاستخدام الحديث' ('الرام ' + $ramGB + ' جيجا')
        $recommendations = & $add $recommendations 'ترقية الرام لـ16 جيجا على الأقل هتفرق في السلاسة' ('الرام الحالية ' + $ramGB + ' جيجا')
    } else {
        $weaknesses = & $add $weaknesses 'الرام قليلة وهتسبب بطء مع برامج كتير مفتوحة' ('الرام ' + $ramGB + ' جيجا')
        $recommendations = & $add $recommendations 'ترقية الرام أولوية قبل أي ترقية تانية' ('الرام الحالية ' + $ramGB + ' جيجا')
    }
    $slots = Get-MizoDeviceProp $Info.Memory 'TotalSlots'
    $moduleCount = Get-MizoDeviceProp $Info.Memory 'ModuleCount'
    if ($slots -and $moduleCount -and $moduleCount -lt $slots) {
        $upgrades = & $add $upgrades 'في فتحات رام فاضية، الترقية ممكنة بإضافة شريحة' `
            ('شرائح مركبة ' + $moduleCount + ' من ' + $slots + ' فتحة')
    } elseif ($slots -and $moduleCount -and $moduleCount -ge $slots) {
        $upgrades = & $add $upgrades 'فتحات الرام مليانة، الترقية تكون باستبدال شريحة أكبر' `
            ('شرائح مركبة ' + $moduleCount + ' من ' + $slots + ' فتحة')
    } else {
        $unknown += 'إمكانية ترقية الرام: عدد الفتحات غير مقروء.'
    }

    $disks = @(Get-MizoDeviceProp $Info 'Disks' @())
    $hasSsd = @($disks | Where-Object { $_.MediaType -eq 'SSD' }).Count -gt 0
    $hasHdd = @($disks | Where-Object { $_.MediaType -eq 'HDD' }).Count -gt 0
    if ($disks.Count -eq 0) {
        $unknown += 'التخزين: تعذر الحكم لعدم توفر قراءة.'
    } elseif ($hasSsd) {
        $strengths = & $add $strengths 'في قرص SSD، الإقلاع وفتح البرامج أسرع بكتير من HDD' 'قراءة نوع القرص: SSD'
    } elseif ($hasHdd) {
        $weaknesses = & $add $weaknesses 'التخزين HDD بس، وهو أبطأ جزء في الجهاز غالباً' 'قراءة نوع القرص: HDD'
        $recommendations = & $add $recommendations 'تركيب SSD للنظام أكبر ترقية محسوسة للسرعة' 'لا يوجد SSD في القراءة'
        $upgrades = & $add $upgrades 'ترقية تخزين: إضافة/استبدال بـSSD (التأكد من نوع الفتحة يحتاج فحص الموديل)' 'الأقراص الحالية HDD'
    } else {
        $unknown += 'نوع التخزين (SSD/HDD) غير مقروء، فلا حكم على سرعته.'
    }
    foreach ($disk in $disks) {
        if ($disk.Health -match 'تحذير|غير سليم') {
            $weaknesses = & $add $weaknesses 'قرص حالته الصحية فيها تحذير، اعمل نسخة احتياطية فوراً' `
                ($disk.Model + ': ' + $disk.Health)
        }
    }
    foreach ($vol in @(Get-MizoDeviceProp $Info 'Volumes' @())) {
        if ($vol.SizeGB -and $vol.FreeGB -ne $null -and $vol.SizeGB -gt 0) {
            $freePct = [Math]::Round(100.0 * $vol.FreeGB / $vol.SizeGB, 0)
            if ($freePct -lt 10) {
                $weaknesses = & $add $weaknesses 'مساحة فاضية قليلة على قرص، وده بيبطأ ويندوز والتحديثات' `
                    ($vol.Drive + ' فاضي ' + $vol.FreeGB + ' من ' + $vol.SizeGB + ' جيجا (' + $freePct + '%)')
                $recommendations = & $add $recommendations 'فضّي مساحة أو انقل ملفات كبيرة لقرص تاني' `
                    ($vol.Drive + ' فاضي ' + $freePct + '% بس')
            }
        }
    }

    $cpu = Get-MizoDeviceProp $Info 'Cpu'
    if ($null -eq $cpu) {
        $unknown += 'المعالج: تعذر الحكم لعدم توفر قراءة.'
    } elseif ($cpu.Cores -ge 8) {
        $strengths = & $add $strengths 'معالج بأنوية كتير يناسب الشغل المتوازي والمونتاج' `
            ($cpu.Name + '، ' + $cpu.Cores + ' أنوية')
    } elseif ($cpu.Cores -le 2) {
        $weaknesses = & $add $weaknesses 'المعالج بأنوية قليلة، الشغل الثقيل هيبقى بطيء' `
            ($cpu.Name + '، ' + $cpu.Cores + ' أنوية')
    }

    $gpus = @(Get-MizoDeviceProp $Info 'Gpu' @())
    $maxVram = 0
    foreach ($g in $gpus) { if ($g.AdapterRamGB -and $g.AdapterRamGB -gt $maxVram) { $maxVram = $g.AdapterRamGB } }
    if ($gpus.Count -eq 0) {
        $unknown += 'كارت الشاشة: تعذر الحكم على الألعاب والجرافيك لعدم توفر قراءة.'
    } elseif ($maxVram -ge 8) {
        $strengths = & $add $strengths 'ذاكرة كارت شاشة كبيرة تناسب ألعاباً ثقيلة ومونتاجاً' `
            ('أكبر ذاكرة كارت مقروءة ' + $maxVram + ' جيجا')
    } elseif ($maxVram -le 2) {
        $weaknesses = & $add $weaknesses 'ذاكرة كارت الشاشة صغيرة، الألعاب الثقيلة والمونتاج هيتعبوا' `
            ('أكبر ذاكرة كارت مقروءة ' + $maxVram + ' جيجا')
    }

    $batteryHealth = Get-MizoDeviceProp $Info.Battery 'HealthPercent'
    if ($null -ne $batteryHealth) {
        if ($batteryHealth -ge 80) {
            $strengths = & $add $strengths 'صحة البطارية كويسة' ('السعة الحالية ' + $batteryHealth + '% من التصميمية')
        } elseif ($batteryHealth -lt 60) {
            $weaknesses = & $add $weaknesses 'البطارية ضعفت بشكل واضح' ('السعة الحالية ' + $batteryHealth + '% من التصميمية')
            $recommendations = & $add $recommendations 'فكر في تغيير البطارية لو الاعتماد عليها كبير' `
                ('صحة البطارية ' + $batteryHealth + '%')
        }
    }

    $problemCount = Get-MizoDeviceProp $Info.Drivers 'ProblemCount'
    if ($problemCount -and $problemCount -gt 0) {
        $names = (@($Info.Drivers.ProblemDevices) | ForEach-Object { $_.Name }) -join '، '
        $weaknesses = & $add $weaknesses 'في أجهزة تعريفاتها فيها مشكلات أو ناقصة' `
            ($problemCount + ' جهاز: ' + $names)
        $recommendations = & $add $recommendations 'ثبّت/حدّث تعريفات الأجهزة دي من موقع الشركة المصنعة' $names
    } else {
        $strengths = & $add $strengths 'مفيش أجهزة مبلغ عنها بمشكلات تعريف' 'فحص أجهزة PnP: صفر مشكلات'
    }

    # Suitable use, by category and only from the readings above.
    $suitable = & $add $suitable 'تصفح وشغل مكتبي واجتماعات' 'استخدام أساسي لا يحتاج مواصفات عالية'
    if ($ramGB -and $ramGB -ge 8 -and $hasSsd) {
        $suitable = & $add $suitable 'برمجة وشغل متعدد المهام بشكل مريح' `
            ('رام ' + $ramGB + ' جيجا + SSD')
    }
    if ($ramGB -and $ramGB -ge 16 -and $maxVram -ge 4) {
        $suitable = & $add $suitable 'مونتاج متوسط وألعاب متوسطة بإعدادات معقولة' `
            ('رام ' + $ramGB + ' جيجا، ذاكرة كارت ' + $maxVram + ' جيجا')
    } elseif ($gpus.Count -gt 0) {
        $suitable = & $add $suitable 'ألعاب خفيفة/قديمة ومونتاج خفيف' `
            ('أكبر ذاكرة كارت مقروءة ' + $maxVram + ' جيجا، رام ' + $ramGB + ' جيجا')
    }
    if ($ramGB -and $ramGB -ge 32 -and $maxVram -ge 8 -and $cpu -and $cpu.Cores -ge 8) {
        $suitable = & $add $suitable 'ألعاب ثقيلة ومونتاج ثقيل وشغل ثلاثي الأبعاد' `
            ('رام ' + $ramGB + ' جيجا، ذاكرة كارت ' + $maxVram + ' جيجا، ' + $cpu.Cores + ' أنوية')
    }

    return [PSCustomObject]@{
        Strengths = @($strengths); Weaknesses = @($weaknesses)
        SuitableFor = @($suitable); Upgrades = @($upgrades)
        Recommendations = @($recommendations); Unknown = @($unknown)
        DriverProblems = @($Info.Drivers.ProblemDevices)
    }
}

# ---------------------------------------------------------------------------
# Report text + local PDF (no network, sanitised by default)
# ---------------------------------------------------------------------------

function Format-MizoDeviceReport {
    <#
    .SYNOPSIS
        Arabic plain-text report (UI display and PDF source). Sanitised
        unless -IncludeSensitiveIdentifiers is passed explicitly.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Info,
        $Analysis,
        [switch]$IncludeSensitiveIdentifiers
    )
    if (-not $IncludeSensitiveIdentifiers) { $Info = Protect-MizoDeviceReportData -Info $Info }
    if ($null -eq $Analysis) { $Analysis = Get-MizoDeviceAnalysis -Info $Info }
    $lines = New-Object System.Collections.ArrayList
    $addLine = { param([string]$Text) [void]$lines.Add($Text) }
    $show = {
        param($Value, [string]$Suffix = '')
        if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return 'غير متاح من القراءة' }
        return ([string]$Value + $Suffix)
    }
    & $addLine 'My Laptop Info – مواصفات جهازي'
    & $addLine ('تاريخ الفحص: ' + $Info.CollectedAt)
    & $addLine ''
    & $addLine '== الجهاز =='
    & $addLine ('الشركة: ' + (& $show $Info.System.Manufacturer))
    & $addLine ('الموديل: ' + (& $show $Info.System.Model))
    & $addLine ('النوع: ' + (& $show $Info.System.SystemType))
    if ($IncludeSensitiveIdentifiers) {
        & $addLine ('الرقم التعريفي: ' + (& $show $Info.System.Identifier))
        & $addLine ('الرقم التسلسلي: ' + (& $show $Info.System.SerialNumber))
    }
    & $addLine ''
    & $addLine '== المعالج =='
    if ($Info.Cpu) {
        & $addLine ('المعالج: ' + (& $show $Info.Cpu.Name))
        & $addLine ('الأنوية: ' + (& $show $Info.Cpu.Cores) + ' (خيوط: ' + (& $show $Info.Cpu.LogicalProcessors) + ')')
        & $addLine ('أقصى تردد: ' + (& $show $Info.Cpu.MaxClockMHz ' ميجاهرتز'))
    } else { & $addLine 'تعذر قراءة المعالج.' }
    & $addLine ''
    & $addLine '== كارت الشاشة =='
    foreach ($g in @($Info.Gpu)) {
        & $addLine ('- ' + (& $show $g.Name) + '، ذاكرة: ' + (& $show $g.AdapterRamGB ' جيجا') +
            '، تعريف: ' + (& $show $g.DriverVersion))
    }
    & $addLine ''
    & $addLine '== الرام =='
    & $addLine ('الإجمالي: ' + (& $show $Info.Memory.TotalGB ' جيجا') +
        ' في ' + $Info.Memory.ModuleCount + ' شريحة' +
        $(if ($Info.Memory.TotalSlots) { ' من ' + $Info.Memory.TotalSlots + ' فتحة' } else { '' }))
    foreach ($m in @($Info.Memory.Modules)) {
        & $addLine ('- ' + (& $show $m.CapacityGB ' جيجا') + '، سرعة: ' + (& $show $m.SpeedMHz ' ميجاهرتز') +
            '، مكان: ' + (& $show $m.Slot) + '، ' + (& $show $m.Manufacturer))
    }
    & $addLine ''
    & $addLine '== التخزين =='
    foreach ($d in @($Info.Disks)) {
        & $addLine ('- ' + (& $show $d.Model) + ' (' + (& $show $d.MediaType) + ')، ' +
            (& $show $d.SizeGB ' جيجا') + '، الحالة: ' + (& $show $d.Health))
    }
    foreach ($v in @($Info.Volumes)) {
        & $addLine ('  قرص ' + $v.Drive + ': فاضي ' + (& $show $v.FreeGB ' جيجا') +
            ' من ' + (& $show $v.SizeGB ' جيجا'))
    }
    & $addLine ''
    & $addLine '== اللوحة الأم وBIOS =='
    & $addLine ('اللوحة: ' + (& $show $Info.Motherboard.Manufacturer) + ' ' + (& $show $Info.Motherboard.Product))
    & $addLine ('BIOS: ' + (& $show $Info.Bios.Manufacturer) + ' ' + (& $show $Info.Bios.Version) +
        ' (' + (& $show $Info.Bios.ReleaseDate) + ')')
    & $addLine ''
    & $addLine '== الشاشة =='
    foreach ($d in @($Info.Display)) {
        & $addLine ('- دقة ' + $d.Resolution +
            $(if ($d.RefreshRateHz) { '، معدل تحديث ' + $d.RefreshRateHz + ' هرتز' } else { '' }) +
            ' (' + $d.Source + ')')
    }
    & $addLine ''
    & $addLine '== البطارية =='
    if ($Info.Battery.Present) {
        & $addLine ('الشحن الحالي: ' + (& $show $Info.Battery.ChargePercent '%'))
        & $addLine ('السعة التصميمية: ' + (& $show $Info.Battery.DesignCapacityMWh ' مللي واط/ساعة') +
            '، السعة الكاملة الحالية: ' + (& $show $Info.Battery.FullChargeCapacityMWh ' مللي واط/ساعة') +
            '، الصحة: ' + (& $show $Info.Battery.HealthPercent '%'))
    } else { & $addLine 'لا توجد قراءة بطارية.' }
    & $addLine ''
    & $addLine '== الشبكة والبلوتوث وUSB =='
    foreach ($n in @($Info.Network)) {
        & $addLine ('- ' + $n.Kind + ': ' + $n.Name +
            $(if ($n.SpeedMbps) { '، سرعة رابط ' + $n.SpeedMbps + ' ميجا' } else { '' }))
    }
    foreach ($b in @($Info.Bluetooth)) { & $addLine ('- بلوتوث: ' + $b.Name + ' (' + (& $show $b.Status) + ')') }
    & $addLine ('أجهزة USB ظاهرة في القراءة: ' + @($Info.UsbDevices).Count)
    foreach ($u in @($Info.UsbDevices)) { & $addLine ('  - ' + $u.Name) }
    & $addLine ''
    & $addLine '== ويندوز والتحديثات والتعريفات =='
    & $addLine ('ويندوز: ' + (& $show $Info.Windows.Caption) + '، إصدار ' + (& $show $Info.Windows.Version) +
        '، بناء ' + (& $show $Info.Windows.BuildNumber) + '، ' + (& $show $Info.Windows.Architecture))
    if ($Info.Windows.LastUpdate) {
        & $addLine ('آخر تحديث مثبت في القراءة: ' + $Info.Windows.LastUpdate.Id +
            ' (' + $Info.Windows.LastUpdate.InstalledOn + ')، إجمالي التحديثات المقروءة: ' + $Info.Windows.UpdateCount)
    }
    & $addLine ('أجهزة تعريفاتها فيها مشكلات: ' + $Info.Drivers.ProblemCount)
    foreach ($pd in @($Info.Drivers.ProblemDevices)) {
        & $addLine ('  - ' + $pd.Name + ' (كود خطأ ' + $pd.ErrorCode + ')')
    }
    & $addLine ''
    & $addLine '== تحليل محلي (مبني على القراءات فقط) =='
    $section = {
        param([string]$Title, $Items)
        & $addLine ('-- ' + $Title + ' --')
        if (@($Items).Count -eq 0) { & $addLine 'لا شيء من القراءات الحالية.' }
        foreach ($item in @($Items)) {
            & $addLine ('- ' + $item.Text + ' [الدليل: ' + $item.Evidence + ']')
        }
    }
    & $section 'نقاط قوة' $Analysis.Strengths
    & $section 'نقاط ضعف' $Analysis.Weaknesses
    & $section 'برامج وألعاب مناسبة (فئات)' $Analysis.SuitableFor
    & $section 'ترقيات ممكنة' $Analysis.Upgrades
    & $section 'توصيات أداء' $Analysis.Recommendations
    if (@($Analysis.Unknown).Count -gt 0) {
        & $addLine '-- تعذر الحكم عليه --'
        foreach ($u in @($Analysis.Unknown)) { & $addLine ('- ' + $u) }
    }
    if (@($Info.Unavailable).Count -gt 0) {
        & $addLine ''
        & $addLine '== ما تعذر قراءته (بدون تخمين) =='
        foreach ($u in @($Info.Unavailable)) { & $addLine ('- ' + $u) }
    }
    & $addLine ''
    & $addLine 'تقرير محلي بالكامل: لم يُرسل أي شيء للإنترنت، والمعرفات الحساسة مستبعدة افتراضياً.'
    return @($lines)
}

function New-MizoSimplePdf {
    # Minimal local PDF writer: one JPEG image per page, no dependencies,
    # no network. Returns PDF bytes.
    param([Parameter(Mandatory = $true)][array]$JpegPages)
    $stream = New-Object IO.MemoryStream
    $write = {
        param([string]$Text)
        $bytes = [Text.Encoding]::ASCII.GetBytes($Text)
        $stream.Write($bytes, 0, $bytes.Length)
    }
    $offsets = @{}
    & $write "%PDF-1.4`n"
    $pageCount = $JpegPages.Count
    # Objects: 1=Catalog 2=Pages, then per page: Page, Content, Image
    $kids = @()
    for ($i = 0; $i -lt $pageCount; $i++) { $kids += ((3 + $i * 3).ToString() + ' 0 R') }
    $offsets[1] = $stream.Position
    & $write "1 0 obj`n<< /Type /Catalog /Pages 2 0 R >>`nendobj`n"
    $offsets[2] = $stream.Position
    & $write ('2 0 obj' + "`n<< /Type /Pages /Kids [" + ($kids -join ' ') +
        '] /Count ' + $pageCount + " >>`nendobj`n")
    for ($i = 0; $i -lt $pageCount; $i++) {
        $pageObj = 3 + $i * 3; $contentObj = $pageObj + 1; $imageObj = $pageObj + 2
        $offsets[$pageObj] = $stream.Position
        & $write ($pageObj.ToString() + ' 0 obj' + "`n<< /Type /Page /Parent 2 0 R " +
            '/MediaBox [0 0 595 842] /Resources << /XObject << /Im0 ' + $imageObj +
            ' 0 R >> >> /Contents ' + $contentObj + " 0 R >>`nendobj`n")
        $content = 'q 595 0 0 842 0 0 cm /Im0 Do Q'
        $offsets[$contentObj] = $stream.Position
        & $write ($contentObj.ToString() + ' 0 obj' + "`n<< /Length " + $content.Length +
            " >>`nstream`n" + $content + "`nendstream`nendobj`n")
        $jpeg = [byte[]]$JpegPages[$i]
        $offsets[$imageObj] = $stream.Position
        & $write ($imageObj.ToString() + ' 0 obj' + "`n<< /Type /XObject /Subtype /Image " +
            '/Width 1240 /Height 1754 /ColorSpace /DeviceRGB /BitsPerComponent 8 ' +
            '/Filter /DCTDecode /Length ' + $jpeg.Length + " >>`nstream`n")
        $stream.Write($jpeg, 0, $jpeg.Length)
        & $write "`nendstream`nendobj`n"
    }
    $xrefPos = $stream.Position
    $objectCount = 3 + $pageCount * 3
    & $write ('xref' + "`n0 " + $objectCount + "`n0000000000 65535 f `n")
    for ($n = 1; $n -lt $objectCount; $n++) {
        & $write (('{0:D10} 00000 n ' -f [long]$offsets[$n]) + "`n")
    }
    & $write ('trailer' + "`n<< /Size " + $objectCount + ' /Root 1 0 R >>' +
        "`nstartxref`n" + $xrefPos + "`n%%EOF`n")
    return $stream.ToArray()
}

function Export-MizoDeviceReportPdf {
    <#
    .SYNOPSIS
        Writes the report as a local PDF (rendered pages, Arabic shaped by
        Windows GDI+). No internet. Sanitised unless the user explicitly
        approved including sensitive identifiers in THIS report.
    .PARAMETER Path
        Destination .pdf path.
    .OUTPUTS
        PSCustomObject: Success, Path, Pages, Error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Info,
        $Analysis,
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$IncludeSensitiveIdentifiers
    )
    $result = [PSCustomObject]@{ Success = $false; Path = $Path; Pages = 0; Error = '' }
    if (-not (Test-MizoDeviceWindows)) {
        $result.Error = 'توليد PDF برسوم عربية محتاج ويندوز (System.Drawing). على ويندوز هيشتغل محلياً من غير إنترنت.'
        return $result
    }
    try {
        Add-Type -AssemblyName System.Drawing -ErrorAction Stop
        $lines = @(Format-MizoDeviceReport -Info $Info -Analysis $Analysis `
            -IncludeSensitiveIdentifiers:$IncludeSensitiveIdentifiers)
        $linesPerPage = 52
        $pages = @()
        for ($start = 0; $start -lt $lines.Count; $start += $linesPerPage) {
            $bitmap = New-Object Drawing.Bitmap 1240, 1754
            $graphics = [Drawing.Graphics]::FromImage($bitmap)
            try {
                $graphics.Clear([Drawing.Color]::White)
                $font = New-Object Drawing.Font 'Segoe UI', 24
                $titleFont = New-Object Drawing.Font 'Segoe UI', 34, ([Drawing.FontStyle]::Bold)
                $brush = [Drawing.Brushes]::Black
                $format = New-Object Drawing.StringFormat
                $format.FormatFlags = [Drawing.StringFormatFlags]::DirectionRightToLeft
                $format.Alignment = [Drawing.StringAlignment]::Far
                $y = 60
                $end = [Math]::Min($start + $linesPerPage, $lines.Count)
                for ($i = $start; $i -lt $end; $i++) {
                    $useFont = if ($i -eq 0) { $titleFont } else { $font }
                    $rect = New-Object Drawing.RectangleF 60, $y, 1120, 34
                    $graphics.DrawString([string]$lines[$i], $useFont, $brush, $rect, $format)
                    $y += 32
                }
                $ms = New-Object IO.MemoryStream
                $bitmap.Save($ms, [Drawing.Imaging.ImageFormat]::Jpeg)
                $pages += , $ms.ToArray()
            } finally {
                $graphics.Dispose(); $bitmap.Dispose()
            }
        }
        $pdfBytes = New-MizoSimplePdf -JpegPages $pages
        [IO.File]::WriteAllBytes($Path, $pdfBytes)
        $result.Success = $true
        $result.Pages = $pages.Count
        return $result
    } catch {
        $result.Error = 'توليد PDF فشل: ' + $_.Exception.Message
        return $result
    }
}

Export-ModuleMember -Function @(
    'Get-MizoDeviceInfo',
    'ConvertTo-MizoDeviceInfo',
    'Protect-MizoDeviceReportData',
    'Get-MizoDeviceAnalysis',
    'Format-MizoDeviceReport',
    'Export-MizoDeviceReportPdf'
)
