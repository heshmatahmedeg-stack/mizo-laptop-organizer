# Mizo only: builds an update package (flat zip of app\) + manifest.json with its SHA256.
# Usage: powershell -File اصنع-حزمة-تحديث.ps1 -Version 3.1.2 -Notes "إيه الجديد بالعربي" -ZipUrl "https://.../mizo-organizer-3.1.2.zip"
# Before running: put the new program files in ..\app and set ..\app\version.txt to the same version.
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$Notes,
    [string]$ZipUrl = ''
)

function Get-UniqueName([string]$Path) {
    $dir = Split-Path $Path -Parent
    $name = [IO.Path]::GetFileNameWithoutExtension($Path)
    $ext = [IO.Path]::GetExtension($Path)
    $i = 1
    do { $candidate = Join-Path $dir ($name + '-old' + $i + $ext); $i++ } while (Test-Path -LiteralPath $candidate)
    return $candidate
}

$ErrorActionPreference = 'Stop'
$appDir = Join-Path (Split-Path $PSScriptRoot -Parent) 'app'
$outDir = Join-Path $PSScriptRoot 'out'
if (-not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }

$versionFile = Join-Path $appDir 'version.txt'
$appVersion = (Get-Content -LiteralPath $versionFile -Raw -Encoding UTF8).Trim()
if ($appVersion -ne $Version) {
    throw ('app\version.txt فيه ' + $appVersion + ' وانت طالب ' + $Version + '. ظبطهم زي بعض الأول.')
}
foreach ($required in @('mizo-organizer.ps1', 'launcher.ps1', 'open-organizer.vbs', 'config.json')) {
    if (-not (Test-Path -LiteralPath (Join-Path $appDir $required))) {
        throw ('app\' + $required + ' مش موجود.')
    }
}

$zipPath = Join-Path $outDir ('mizo-organizer-' + $Version + '.zip')
if (Test-Path -LiteralPath $zipPath) {
    $old = Get-UniqueName $zipPath
    Move-Item -LiteralPath $zipPath -Destination $old
}
# Flat zip: files at the root, exactly what the updater expects in staging.
Compress-Archive -Path (Join-Path $appDir '*') -DestinationPath $zipPath
$hash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()

if ([string]::IsNullOrWhiteSpace($ZipUrl)) {
    $ZipUrl = 'https://github.com/USERNAME/REPO/releases/download/v' + $Version + '/mizo-organizer-' + $Version + '.zip'
}
$manifest = [ordered]@{
    version = $Version
    zipUrl = $ZipUrl
    sha256 = $hash
    notes = $Notes
    releasedAt = (Get-Date -Format 'yyyy-MM-dd')
}
$manifestPath = Join-Path $outDir 'manifest.json'
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifestPath -Encoding UTF8

Write-Host ('الحزمة جاهزة: ' + $zipPath)
Write-Host ('البصمة SHA256: ' + $hash)
Write-Host ('ملف manifest: ' + $manifestPath)
Write-Host 'الخطوات الجاية: ارفع الـzip في GitHub Release برقم النسخة، واتأكد إن zipUrl في manifest هو رابط التنزيل الحقيقي، وبعدين انشر manifest.json في مكانه الثابت.'

