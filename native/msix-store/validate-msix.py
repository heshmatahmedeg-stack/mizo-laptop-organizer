#!/usr/bin/env python3
"""فحص مستقل لحزمة MSIX قبل الرفع: مانيفست + أصول + ملفات النشر.
تشغيل: python3 validate-msix.py   (من أي مكان)"""
import pathlib, re, sys
import xml.etree.ElementTree as ET
from PIL import Image

HERE = pathlib.Path(__file__).resolve().parent
NATIVE = HERE.parent
ok, bad = [], []
def check(cond, msg): (ok if cond else bad).append(msg)

# المانيفست
raw = (HERE / "AppxManifest.xml").read_text(encoding="utf-8")
root = ET.fromstring(raw)
ns = {"m": "http://schemas.microsoft.com/appx/manifest/foundation/windows10",
      "uap": "http://schemas.microsoft.com/appx/manifest/uap/windows10",
      "rescap": "http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"}
ident = root.find("m:Identity", ns)
check(ident is not None and ident.get("ProcessorArchitecture") == "x64", "Identity x64")
check(ident.get("Name") == "HESHmatAI.HESHmatAI", "Identity Name = HESHmatAI.HESHmatAI (Partner Center)")
check(ident.get("Publisher") == "CN=6CB3B7EC-7EC2-4EE5-9F14-A1D8FE86E2C3", "Publisher CN مطابق Partner Center")
check("<PublisherDisplayName>HESHmatAI</PublisherDisplayName>" in raw, "PublisherDisplayName = HESHmatAI")
check(ident.get("Version") == "1.0.1.0", "Version = 1.0.1.0 (آخر خانة صفر)")
app = root.find(".//m:Application", ns)
check(app.get("Executable") == "HESHmatAI.exe" and app.get("EntryPoint") == "Windows.FullTrustApplication",
      "Application = HESHmatAI.exe FullTrust")
check(root.find(".//rescap:Capability[@Name='runFullTrust']", ns) is not None, "capability runFullTrust")
check(root.find(".//m:Capability[@Name='internetClient']", ns) is not None, "capability internetClient")
langs = [r.get("Language") for r in root.findall(".//m:Resource", ns)]
check("ar-EG" in langs, f"لغة ar-EG موجودة {langs}")
tdf = root.find(".//m:TargetDeviceFamily", ns)
check(tdf.get("Name") == "Windows.Desktop", "TargetDeviceFamily Windows.Desktop")

# كل أصل مذكور في المانيفست موجود فعلاً
for ref in sorted(set(re.findall(r'Assets\\([\w.\-]+\.png)', raw))):
    check((HERE / "Assets" / ref).exists(), f"أصل المانيفست موجود: {ref}")

# أبعاد الأصول المطلوبة
expected = {
 "StoreLogo.png": (50,50), "StoreLogo.scale-200.png": (100,100),
 "Square44x44Logo.png": (44,44), "Square44x44Logo.scale-200.png": (88,88),
 "Square71x71Logo.png": (71,71), "Square150x150Logo.png": (150,150),
 "Square150x150Logo.scale-200.png": (300,300), "Square310x310Logo.png": (310,310),
 "Wide310x150Logo.png": (310,150), "Wide310x150Logo.scale-200.png": (620,300),
 "SplashScreen.png": (620,300), "LockScreenLogo.scale-200.png": (48,48),
}
for n in (16,24,32,48,256):
    expected[f"Square44x44Logo.targetsize-{n}.png"] = (n,n)
    expected[f"Square44x44Logo.targetsize-{n}_altform-unplated.png"] = (n,n)
for name, size in expected.items():
    p = HERE / "Assets" / name
    check(p.exists() and Image.open(p).size == size, f"{name} = {size}")

# ملفات النشر
pub = NATIVE / "publish"
exe = pub / "HESHmatAI.exe"
check(exe.exists() and exe.read_bytes()[:2] == b"MZ", "publish/HESHmatAI.exe موجود (PE)")
for f in ("HESHmatAI.dll", "HESHmatAI.runtimeconfig.json", "coreclr.dll", "PresentationFramework.dll"):
    check((pub / f).exists(), f"publish/{f}")
check(not list(pub.glob("INSTALL*")) and not list(pub.glob("*.ps1")), "مفيش سكربتات تثبيت في publish")

# كود البرنامج: حماية نسخة المتجر من التحديث الذاتي
code = (NATIVE / "HeshmatAI" / "MainWindow.xaml.cs").read_text(encoding="utf-8")
check("WindowsApps" in code and "ms-windows-store://downloadsandupdates" in code,
      "التحديث الذاتي متعطّل في نسخة المتجر (WindowsApps guard)")

# سكربت البناء
ps1 = (HERE / "build-msix.ps1").read_text(encoding="utf-8")
for token in ("makeappx", "pack /d", "HESHmatAI.HESHmatAI", "SignForLocalTest"):
    check(token.lower() in ps1.lower(), f"build-msix.ps1 فيه {token}")

print(f"✅ ناجح: {len(ok)}")
for m in ok: print("  ✓", m)
if bad:
    print(f"❌ فاشل: {len(bad)}")
    for m in bad: print("  ✗", m)
    sys.exit(1)
print("كل الفحوصات عدّت.")
