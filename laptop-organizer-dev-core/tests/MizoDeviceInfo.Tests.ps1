<#
    Pester 5 tests for MizoDeviceInfo (My Laptop Info).
    Run on Windows 11 (Windows PowerShell 5.1 or PowerShell 7):
        Invoke-Pester -Path .\tests\MizoDeviceInfo.Tests.ps1 -Output Detailed

    These tests use SIMULATED CIM data only. Real WMI/CIM readings require
    Windows 11 and have NOT been run in the current development
    environment (no pwsh there); no real-device result is claimed.
#>

BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '..\plugins\device-info\MizoDeviceInfo.psm1'
    Import-Module $modulePath -Force

    function New-FakeCimData {
        return @{
            Unavailable = @()
            ComputerSystem = @([PSCustomObject]@{
                Manufacturer = 'ExampleCorp'; Model = 'ExampleBook 15'; SystemType = 'x64-based PC' })
            ComputerSystemProduct = @([PSCustomObject]@{
                UUID = '11111111-2222-3333-4444-555555555555'; IdentifyingNumber = 'SECRET-SERIAL-123' })
            Processor = @([PSCustomObject]@{
                Name = 'Example CPU 8-Core'; NumberOfCores = 8
                NumberOfLogicalProcessors = 16; MaxClockSpeed = 4200; CurrentClockSpeed = 3600 })
            VideoController = @([PSCustomObject]@{
                Name = 'Example GPU'; AdapterRAM = 8GB; DriverVersion = '31.0.1'
                DriverDate = '20261201000000.000000+000'
                CurrentHorizontalResolution = 1920; CurrentVerticalResolution = 1080
                CurrentRefreshRate = 144 })
            PhysicalMemory = @(
                [PSCustomObject]@{ Capacity = 16GB; Speed = 3200; ConfiguredClockSpeed = 3200
                    Manufacturer = 'ExampleMem'; PartNumber = 'EM-16'; DeviceLocator = 'DIMM 0'
                    SerialNumber = 'RAM-SERIAL-1' }
                [PSCustomObject]@{ Capacity = 16GB; Speed = 3200; ConfiguredClockSpeed = 3200
                    Manufacturer = 'ExampleMem'; PartNumber = 'EM-16'; DeviceLocator = 'DIMM 1'
                    SerialNumber = 'RAM-SERIAL-2' }
            )
            PhysicalMemoryArray = @([PSCustomObject]@{ MemoryDevices = 4; MaxCapacity = 67108864 })
            DiskDrive = @([PSCustomObject]@{
                Model = 'Example NVMe SSD 1TB'; Size = 1TB; Status = 'OK'
                SerialNumber = 'DISK-SERIAL-9' })
            PhysicalDisk = @([PSCustomObject]@{
                FriendlyName = 'Example NVMe SSD 1TB'; MediaType = 4; HealthStatus = 0 })
            LogicalDisk = @([PSCustomObject]@{
                DeviceID = 'C:'; DriveType = 3; Size = 500GB; FreeSpace = 200GB })
            BaseBoard = @([PSCustomObject]@{
                Manufacturer = 'ExampleCorp'; Product = 'EB-Board'; SerialNumber = 'BOARD-SERIAL' })
            Bios = @([PSCustomObject]@{
                Manufacturer = 'ExampleCorp'; SMBIOSBIOSVersion = '1.2.3'
                ReleaseDate = '20260101000000.000000+000'; SerialNumber = 'BIOS-SERIAL' })
            DesktopMonitor = @([PSCustomObject]@{
                Name = 'Example Display'; ScreenWidth = 1920; ScreenHeight = 1080 })
            Battery = @([PSCustomObject]@{ Name = 'Example Battery'; EstimatedChargeRemaining = 87 })
            BatteryStaticData = @([PSCustomObject]@{ DesignedCapacity = 60000 })
            BatteryFullChargedCapacity = @([PSCustomObject]@{ FullChargedCapacity = 54000 })
            NetworkAdapter = @(
                [PSCustomObject]@{ Name = 'Example Wi-Fi 6 Adapter'; PhysicalAdapter = $true
                    NetConnectionStatus = 2; Speed = 1200000000; MACAddress = 'AA:BB:CC:DD:EE:FF' }
                [PSCustomObject]@{ Name = 'Virtual Adapter'; PhysicalAdapter = $false
                    NetConnectionStatus = 2; Speed = 100000000; MACAddress = '11:22:33:44:55:66' }
            )
            Bluetooth = @([PSCustomObject]@{ Name = 'Example Bluetooth'; Status = 'OK' })
            UsbDevices = @([PSCustomObject]@{ Name = 'USB Mouse'; Status = 'OK' })
            OperatingSystem = @([PSCustomObject]@{
                Caption = 'Microsoft Windows 11 Pro'; Version = '10.0.26100'
                BuildNumber = '26100'; OSArchitecture = '64-bit' })
            QuickFix = @([PSCustomObject]@{ HotFixID = 'KB5000001'; InstalledOn = '12/10/2026' })
            ProblemDevices = @()
        }
    }
}

Describe 'ConvertTo-MizoDeviceInfo with simulated CIM data' {
    It 'builds the full structured spec' {
        $info = ConvertTo-MizoDeviceInfo -CimData (New-FakeCimData)
        $info.System.Manufacturer | Should -Be 'ExampleCorp'
        $info.System.Model | Should -Be 'ExampleBook 15'
        $info.Cpu.Cores | Should -Be 8
        $info.Cpu.MaxClockMHz | Should -Be 4200
        $info.Gpu[0].AdapterRamGB | Should -Be 8
        $info.Memory.TotalGB | Should -Be 32
        $info.Memory.ModuleCount | Should -Be 2
        $info.Memory.TotalSlots | Should -Be 4
        $info.Disks[0].MediaType | Should -Be 'SSD'
        $info.Disks[0].Health | Should -BeLike '*سليم*'
        $info.Display[0].Resolution | Should -Be '1920x1080'
        $info.Display[0].RefreshRateHz | Should -Be 144
        $info.Battery.HealthPercent | Should -Be 90
        $info.Network.Count | Should -Be 1
        $info.Network[0].Kind | Should -Be 'واي فاي'
        $info.Bluetooth.Count | Should -Be 1
        $info.UsbDevices.Count | Should -Be 1
        $info.Windows.Caption | Should -BeLike '*Windows 11*'
        $info.Windows.LastUpdate.Id | Should -Be 'KB5000001'
        $info.Drivers.ProblemCount | Should -Be 0
    }
    It 'masks every sensitive identifier by default' {
        $info = ConvertTo-MizoDeviceInfo -CimData (New-FakeCimData)
        $json = $info | ConvertTo-Json -Depth 10
        foreach ($secret in @('SECRET-SERIAL-123', '11111111-2222', 'RAM-SERIAL',
                              'DISK-SERIAL-9', 'BOARD-SERIAL', 'BIOS-SERIAL', 'AA:BB:CC')) {
            $json | Should -Not -BeLike "*$secret*"
        }
        $info.SensitiveIncluded | Should -BeFalse
    }
    It 'includes identifiers only with explicit approval flag' {
        $info = ConvertTo-MizoDeviceInfo -CimData (New-FakeCimData) -IncludeSensitiveIdentifiers
        $info.System.SerialNumber | Should -Be 'SECRET-SERIAL-123'
        $info.Network[0].MacAddress | Should -Be 'AA:BB:CC:DD:EE:FF'
        $info.SensitiveIncluded | Should -BeTrue
    }
    It 'reports unreadable sections instead of guessing' {
        $info = ConvertTo-MizoDeviceInfo -CimData @{ Unavailable = @('البطارية: تعذر القراءة (test)') }
        $info.Cpu | Should -BeNullOrEmpty
        $info.Battery.Present | Should -BeFalse
        ($info.Unavailable -join ' ') | Should -BeLike '*تعذر*'
        ($info.Unavailable -join ' ') | Should -BeLike '*المعالج*'
    }
}

Describe 'Protect-MizoDeviceReportData' {
    It 'scrubs identifiers and MAC-shaped strings from a sensitive object' {
        $info = ConvertTo-MizoDeviceInfo -CimData (New-FakeCimData) -IncludeSensitiveIdentifiers
        $info.System.Model = 'ExampleBook 15 AA:BB:CC:DD:EE:FF'
        $safe = Protect-MizoDeviceReportData -Info $info
        $json = $safe | ConvertTo-Json -Depth 10
        foreach ($secret in @('SECRET-SERIAL-123', 'RAM-SERIAL', 'DISK-SERIAL-9', 'AA:BB:CC')) {
            $json | Should -Not -BeLike "*$secret*"
        }
        $safe.SensitiveIncluded | Should -BeFalse
        # Original object is untouched (deep copy).
        $info.System.SerialNumber | Should -Be 'SECRET-SERIAL-123'
    }
}

Describe 'Get-MizoDeviceAnalysis (rule-based, evidence-cited)' {
    It 'finds strengths and suitable categories for a strong machine' {
        $info = ConvertTo-MizoDeviceInfo -CimData (New-FakeCimData)
        $a = Get-MizoDeviceAnalysis -Info $info
        @($a.Strengths).Count | Should -BeGreaterOrEqual 3
        ($a.SuitableFor.Text -join ' ') | Should -BeLike '*ألعاب ثقيلة*'
        foreach ($f in @($a.Strengths) + @($a.SuitableFor)) {
            $f.Evidence | Should -Not -BeNullOrEmpty
        }
        # Free RAM slots are an upgrade path.
        ($a.Upgrades.Text -join ' ') | Should -BeLike '*فتحات رام فاضية*'
    }
    It 'flags weak RAM, HDD-only storage, low free space and driver problems' {
        $data = New-FakeCimData
        $data.PhysicalMemory = @([PSCustomObject]@{
            Capacity = 4GB; Speed = 2400; ConfiguredClockSpeed = 2400
            Manufacturer = 'ExampleMem'; PartNumber = 'EM-4'; DeviceLocator = 'DIMM 0'
            SerialNumber = 'X' })
        $data.DiskDrive = @([PSCustomObject]@{
            Model = 'Example HDD'; Size = 500GB; Status = 'OK'; SerialNumber = 'Y' })
        $data.PhysicalDisk = @([PSCustomObject]@{
            FriendlyName = 'Example HDD'; MediaType = 3; HealthStatus = 1 })
        $data.LogicalDisk = @([PSCustomObject]@{
            DeviceID = 'C:'; DriveType = 3; Size = 500GB; FreeSpace = 10GB })
        $data.ProblemDevices = @([PSCustomObject]@{
            Name = 'Unknown Device'; ConfigManagerErrorCode = 28; Status = 'Error' })
        $data.BatteryFullChargedCapacity = @([PSCustomObject]@{ FullChargedCapacity = 30000 })
        $info = ConvertTo-MizoDeviceInfo -CimData $data
        $a = Get-MizoDeviceAnalysis -Info $info
        ($a.Weaknesses.Text -join ' ') | Should -BeLike '*الرام قليلة*'
        ($a.Weaknesses.Text -join ' ') | Should -BeLike '*HDD*'
        ($a.Weaknesses.Text -join ' ') | Should -BeLike '*تعريفاتها فيها مشكلات*'
        ($a.Weaknesses.Text -join ' ') | Should -BeLike '*البطارية ضعفت*'
        ($a.Recommendations.Text -join ' ') | Should -BeLike '*SSD*'
        $a.DriverProblems.Count | Should -Be 1
    }
    It 'says cannot-judge when readings are missing' {
        $info = ConvertTo-MizoDeviceInfo -CimData @{ Unavailable = @() }
        $a = Get-MizoDeviceAnalysis -Info $info
        @($a.Unknown).Count | Should -BeGreaterOrEqual 3
        ($a.SuitableFor.Text -join ' ') | Should -Not -BeLike '*ألعاب ثقيلة*'
    }
}

Describe 'Report formatting and PDF structure' {
    It 'formats an Arabic report with no sensitive identifiers by default' {
        $info = ConvertTo-MizoDeviceInfo -CimData (New-FakeCimData) -IncludeSensitiveIdentifiers
        $lines = @(Format-MizoDeviceReport -Info $info)
        $text = $lines -join "`n"
        $text | Should -BeLike '*مواصفات جهازي*'
        $text | Should -BeLike '*ExampleBook 15*'
        $text | Should -BeLike '*نقاط قوة*'
        foreach ($secret in @('SECRET-SERIAL-123', 'DISK-SERIAL-9', 'AA:BB:CC')) {
            $text | Should -Not -BeLike "*$secret*"
        }
    }
    It 'includes identifiers in the report only when explicitly approved' {
        $info = ConvertTo-MizoDeviceInfo -CimData (New-FakeCimData) -IncludeSensitiveIdentifiers
        $text = (@(Format-MizoDeviceReport -Info $info -IncludeSensitiveIdentifiers)) -join "`n"
        $text | Should -BeLike '*SECRET-SERIAL-123*'
    }
    It 'builds a structurally valid local PDF from rendered pages' {
        InModuleScope MizoDeviceInfo {
            # Minimal JPEG marker bytes are enough to test PDF structure;
            # real pages come from System.Drawing rendering on Windows.
            $fakeJpeg = [byte[]](0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10) +
                [Text.Encoding]::ASCII.GetBytes('fake-jpeg-data') + [byte[]](0xFF, 0xD9)
            $pdf = New-MizoSimplePdf -JpegPages @(, $fakeJpeg)
            $head = [Text.Encoding]::ASCII.GetString($pdf[0..7])
            $head | Should -BeLike '%PDF-1.4*'
            $tail = [Text.Encoding]::ASCII.GetString($pdf[($pdf.Length - 20)..($pdf.Length - 1)])
            $tail | Should -BeLike '*%%EOF*'
        }
    }
    It 'Get-MizoDeviceInfo accepts simulated data without touching the machine' {
        $info = Get-MizoDeviceInfo -CimData (New-FakeCimData)
        $info.System.Model | Should -Be 'ExampleBook 15'
        $info.SensitiveIncluded | Should -BeFalse
    }
}

Describe 'Missing readings, AdapterRAM cap, update dates (review 2)' {
    It 'missing readings produce no strength, weakness or suitability claim' {
        $info = ConvertTo-MizoDeviceInfo -CimData @{ Unavailable = @() }
        $a = Get-MizoDeviceAnalysis -Info $info
        @($a.Strengths).Count | Should -Be 0
        @($a.Weaknesses).Count | Should -Be 0
        @($a.SuitableFor).Count | Should -Be 0
        @($a.Unknown).Count | Should -BeGreaterOrEqual 5
        $info.Drivers.ProblemCount | Should -BeNullOrEmpty
    }
    It 'a GPU without a VRAM reading is unknown, not 0GB weakness' {
        $data = New-FakeCimData
        $data.VideoController = @([PSCustomObject]@{
            Name = 'Example GPU'; AdapterRAM = $null; DriverVersion = '1'
            DriverDate = ''; CurrentHorizontalResolution = 1920
            CurrentVerticalResolution = 1080; CurrentRefreshRate = 60 })
        $info = ConvertTo-MizoDeviceInfo -CimData $data
        $info.Gpu[0].AdapterRamGB | Should -BeNullOrEmpty
        $a = Get-MizoDeviceAnalysis -Info $info
        ($a.Weaknesses.Text -join ' ') | Should -Not -BeLike '*ذاكرة كارت الشاشة صغيرة*'
        ($a.Unknown -join ' ') | Should -BeLike '*ذاكرة كارت الشاشة غير مقروءة*'
    }
    It 'declares the AdapterRAM 4GB WMI cap instead of claiming exactly 4GB' {
        $data = New-FakeCimData
        $data.VideoController[0].AdapterRAM = 4294967295
        $info = ConvertTo-MizoDeviceInfo -CimData $data
        $info.Gpu[0].AdapterRamGB | Should -Be 4
        $info.Gpu[0].AdapterRamCapped | Should -BeTrue
        $info.Gpu[0].AdapterRamNote | Should -BeLike '*حد 4 جيجا*'
        $a = Get-MizoDeviceAnalysis -Info $info
        ($a.Weaknesses.Text -join ' ') | Should -Not -BeLike '*ذاكرة كارت الشاشة صغيرة*'
        ($a.Strengths.Text -join ' ') | Should -Not -BeLike '*ذاكرة كارت شاشة كبيرة*'
        ($a.SuitableFor.Text -join ' ') | Should -Not -BeLike '*ألعاب ثقيلة*'
        ($a.Unknown -join ' ') | Should -BeLike '*حد قراءة WMI*'
        $text = (@(Format-MizoDeviceReport -Info $info)) -join "`n"
        $text | Should -BeLike '*على الأقل؛ حد قراءة WMI*'
    }
    It 'missing CPU core count is unknown, not a weakness' {
        $data = New-FakeCimData
        $data.Processor = @([PSCustomObject]@{
            Name = 'Example CPU'; NumberOfCores = $null
            NumberOfLogicalProcessors = $null; MaxClockSpeed = $null
            CurrentClockSpeed = $null })
        $a = Get-MizoDeviceAnalysis -Info (ConvertTo-MizoDeviceInfo -CimData $data)
        ($a.Weaknesses.Text -join ' ') | Should -Not -BeLike '*أنوية قليلة*'
        ($a.Unknown -join ' ') | Should -BeLike '*المعالج*'
    }
    It 'sorts Windows updates by actual date, not text' {
        $data = New-FakeCimData
        $data.QuickFix = @(
            [PSCustomObject]@{ HotFixID = 'KB-SEP'; InstalledOn = '9/1/2026' }
            [PSCustomObject]@{ HotFixID = 'KB-DEC'; InstalledOn = '12/10/2026' }
            [PSCustomObject]@{ HotFixID = 'KB-NOV'; InstalledOn = '20261115000000.000000+000' }
            [PSCustomObject]@{ HotFixID = 'KB-UNKNOWN'; InstalledOn = 'not-a-date' }
        )
        $info = ConvertTo-MizoDeviceInfo -CimData $data
        $info.Windows.LastUpdate.Id | Should -Be 'KB-DEC'
        $info.Windows.LastUpdate.InstalledOnDate | Should -Be '2026-12-10'
        $info.Windows.UpdateCount | Should -Be 4
    }
    It 'wraps long PDF lines to the page width and splits long words' {
        InModuleScope MizoDeviceInfo {
            $measure = { param([string]$Text) return ($Text.Length * 10) }
            $wrapped = @(Split-MizoPdfLine -MaxWidth 100 -Measure $measure `
                -Text 'one two three four five six seven eight nine ten')
            $wrapped.Count | Should -BeGreaterThan 1
            foreach ($line in $wrapped) {
                ($line.Length * 10) | Should -BeLessOrEqual 100
            }
            ($wrapped -join ' ') | Should -Be 'one two three four five six seven eight nine ten'
            $split = @(Split-MizoPdfLine -MaxWidth 50 -Measure $measure `
                -Text 'abcdefghijklmnopqrstuvwxyz')
            $split.Count | Should -BeGreaterThan 1
            foreach ($line in $split) {
                ($line.Length * 10) | Should -BeLessOrEqual 50
            }
            ($split -join '') | Should -Be 'abcdefghijklmnopqrstuvwxyz'
            @(Split-MizoPdfLine -Text '' -MaxWidth 50 -Measure $measure) |
                Should -Be @('')
        }
    }
    It 'PDF export refuses to overwrite an existing file by default' {
        $info = ConvertTo-MizoDeviceInfo -CimData (New-FakeCimData)
        $path = Join-Path $TestDrive 'existing-report.pdf'
        Set-Content -LiteralPath $path -Value 'original' -Encoding UTF8
        $r = Export-MizoDeviceReportPdf -Info $info -Path $path
        $r.Success | Should -BeFalse
        $r.Error | Should -BeLike '*مش هكتب فوقه*'
        (Get-Content -LiteralPath $path -Raw).Trim() | Should -Be 'original'
    }
}
