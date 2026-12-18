<#
.SYNOPSIS
  يبني حزمة MSIX لبرنامج HESHmat AI جاهزة للرفع على Microsoft Store.
  بيشتغل على ويندوز بس (أداة MakeAppx من Windows SDK).

.EXAMPLE
  # بعد حجز الاسم في Partner Center ونسخ قيم Product identity:
  .\build-msix.ps1 -IdentityName "12345HeshmatAhmed.HESHmatAI" `
                   -Publisher "CN=XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX" `
                   -PublisherDisplayName "Heshmat Ahmed"

  الناتج: .\out\HESHmatAI_1.0.1.0_x64.msix  (من غير توقيع — المتجر بيوقّع بنفسه)

.EXAMPLE
  # تجربة محلية قبل الرفع (توقيع ذاتي مؤقت للتثبيت على جهازك بس، مش للمتجر):
  .\build-msix.ps1 -IdentityName "HESHmatAI.Test" -Publisher "CN=HESHmatAI Test" `
                   -PublisherDisplayName "Heshmat Ahmed" -SignForLocalTest
#>
param(
    [string]$IdentityName = "HESHmatAI.HESHmatAI",
    [string]$Publisher = "CN=6CB3B7EC-7EC2-4EE5-9F14-A1D8FE86E2C3",
    [string]$PublisherDisplayName = "HESHmatAI",
    [string]$Version = "1.0.1.0",
    [switch]$SignForLocalTest,
    [switch]$SkipPublish   # استخدم مجلد publish الموجود بدل بناء جديد
)
$ErrorActionPreference = "Stop"
$root    = Split-Path -Parent $PSScriptRoot          # مجلد native
$staging = Join-Path $PSScriptRoot "staging"
$outDir  = Join-Path $PSScriptRoot "out"
$msix    = Join-Path $outDir "HESHmatAI_${Version}_x64.msix"

if ($Version -notmatch '^\d+\.\d+\.\d+\.0$') { throw "الإصدار لازم أربع خانات وآخر خانة صفر، مثال 1.0.0.0" }

# 1) نشر البرنامج (self-contained، مش محتاج .NET على جهاز المستخدم)
if (-not $SkipPublish) {
    Write-Host "بننشر البرنامج..." -ForegroundColor Cyan
    dotnet publish (Join-Path $root "HeshmatAI\HeshmatAI.csproj") -c Release -r win-x64 --self-contained true -o (Join-Path $root "publish")
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish فشل" }
}

# 2) تجهيز مجلد الحزمة
if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
New-Item -ItemType Directory -Force $staging, $outDir | Out-Null
Copy-Item (Join-Path $root "publish\*") $staging -Recurse
# ملفات مش لازم تدخل الحزمة
Remove-Item (Join-Path $staging "*.pdb") -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $staging "createdump.exe") -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $PSScriptRoot "Assets") $staging -Recurse

# 3) المانيفست مع تبديل قيم Partner Center
$manifest = Get-Content (Join-Path $PSScriptRoot "AppxManifest.xml") -Raw -Encoding UTF8
$manifest = $manifest.Replace("__IDENTITY_NAME__", $IdentityName).Replace("HESHmatAI.HESHmatAI", $IdentityName)
$manifest = $manifest.Replace("__PUBLISHER__", $Publisher).Replace("CN=6CB3B7EC-7EC2-4EE5-9F14-A1D8FE86E2C3", $Publisher)
$manifest = $manifest.Replace("__PUBLISHER_DISPLAY_NAME__", $PublisherDisplayName).Replace("<PublisherDisplayName>HESHmatAI</PublisherDisplayName>", "<PublisherDisplayName>$PublisherDisplayName</PublisherDisplayName>")
$manifest = $manifest.Replace("__VERSION__", $Version)
$manifest = [regex]::Replace($manifest, '\bVersion="\d+\.\d+\.\d+\.0"', "Version=`"$Version`"")
if ($manifest -notmatch 'MinVersion="10\.0\.17763\.0"') { throw "MinVersion اتغير بالغلط في المانيفست" }
if ($manifest -match '__[A-Z_]+__') { throw "لسه في قيمة مش متبدلة في المانيفست: $($Matches[0])" }
Set-Content (Join-Path $staging "AppxManifest.xml") $manifest -Encoding UTF8

# 4) أداة MakeAppx من Windows SDK
$makeappx = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\makeappx.exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1
if (-not $makeappx) { throw "مش لاقي MakeAppx — ثبّت Windows SDK من: https://developer.microsoft.com/windows/downloads/windows-sdk/" }

Write-Host "بنعمل الحزمة..." -ForegroundColor Cyan
& $makeappx.FullName pack /d $staging /p $msix /o
if ($LASTEXITCODE -ne 0) { throw "MakeAppx فشل" }

# 5) توقيع ذاتي للتجربة المحلية بس (المتجر بيرفض الحزم الموقعة ذاتياً وبيوقّع هو)
if ($SignForLocalTest) {
    $signtool = Join-Path (Split-Path $makeappx.FullName) "signtool.exe"
    $cert = New-SelfSignedCertificate -Type Custom -Subject $Publisher `
        -KeyUsage DigitalSignature -FriendlyName "HESHmatAI test" `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")
    $pwd = ConvertTo-SecureString "test" -AsPlainText -Force
    Export-PfxCertificate -Cert $cert -FilePath (Join-Path $outDir "test-cert.pfx") -Password $pwd | Out-Null
    & $signtool sign /fd SHA256 /a /f (Join-Path $outDir "test-cert.pfx") /p test $msix
    Write-Host "للتجربة: ثبّت الشهادة test-cert.pfx في Trusted People وبعدين Add-AppxPackage `"$msix`"" -ForegroundColor Yellow
}

Write-Host "تمام ✅ الحزمة جاهزة: $msix" -ForegroundColor Green
Write-Host "ارفعها في Partner Center > Packages. قبل الرفع جرّبها بـ Windows App Certification Kit لو متاح."
