#!/usr/bin/env python3
"""بناء حزمة MSIX غير موقعة للرفع على Microsoft Store (المتجر يوقّع بنفسه).
بديل محلي عن MakeAppx لما لا يتوفر Windows SDK: يكتب OPC zip مع
AppxBlockMap.xml (SHA256 لكل بلوك 64KB) و[Content_Types].xml.
الاستخدام: python3 pack-msix.py   ->  out/HESHmatAI_1.0.1.0_x64.msix
ملحوظة: البناء الرسمي المفضّل قبل الإرسال النهائي هو build-msix.ps1
(MakeAppx) على ويندوز أو GitHub Actions windows-latest."""
import base64, hashlib, pathlib, sys, zipfile
import xml.etree.ElementTree as ET

HERE = pathlib.Path(__file__).resolve().parent
NATIVE = HERE.parent
PUBLISH = NATIVE / "publish"
OUT = HERE / "out"
VERSION = "1.0.1.0"
MSIX = OUT / f"HESHmatAI_{VERSION}_x64.msix"
BLOCK = 65536

def collect():
    files = {}  # arcname (forward slashes) -> source path
    for p in sorted(PUBLISH.rglob("*")):
        if p.is_file() and p.suffix.lower() != ".pdb" and p.name != "createdump.exe":
            files[p.relative_to(PUBLISH).as_posix()] = p
    for p in sorted((HERE / "Assets").glob("*.png")):
        files[f"Assets/{p.name}"] = p
    files["AppxManifest.xml"] = HERE / "AppxManifest.xml"
    assert "HESHmatAI.exe" in files, "HESHmatAI.exe missing from publish/"
    return files

def content_types(names):
    exts = sorted({pathlib.PurePosixPath(n).suffix.lower().lstrip(".") for n in names} | {"xml"})
    ct = {"xml": "application/xml", "png": "image/png", "exe": "application/x-msdownload",
          "dll": "application/x-msdownload", "json": "application/json"}
    lines = ['<?xml version="1.0" encoding="utf-8"?>',
             '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">']
    for e in exts:
        lines.append(f'  <Default Extension="{e}" ContentType="{ct.get(e, "application/octet-stream")}" />')
    lines.append("</Types>")
    return "\n".join(lines).encode("utf-8")

def blockmap(files, lfh_sizes):
    lines = ['<?xml version="1.0" encoding="utf-8"?>',
             '<BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" HashMethod="http://www.w3.org/2001/04/xmlenc#sha256">']
    for name in sorted(files):
        data = files[name].read_bytes()
        lines.append(f'  <File Name="{name.replace("/", chr(92))}" Size="{len(data)}" LfhSize="{lfh_sizes[name]}">')
        for i in range(0, max(len(data), 1), BLOCK):
            h = base64.b64encode(hashlib.sha256(data[i:i+BLOCK]).digest()).decode()
            lines.append(f'    <Block Hash="{h}" />')
        lines.append("  </File>")
    lines.append("</BlockMap>")
    return "\n".join(lines).encode("utf-8")

def write_zip(path, entries):
    """entries: list of (arcname, bytes). Returns {arcname: local header size}."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 18, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
    # قياس حجم الهيدر المحلي لكل ملف من الملف المكتوب فعلاً
    raw = path.read_bytes()
    sizes, pos = {}, 0
    while raw[pos:pos+4] == b"PK\x03\x04":
        nlen = int.from_bytes(raw[pos+26:pos+28], "little")
        elen = int.from_bytes(raw[pos+28:pos+30], "little")
        csize = int.from_bytes(raw[pos+18:pos+22], "little")
        name = raw[pos+30:pos+30+nlen].decode("utf-8")
        sizes[name] = 30 + nlen + elen
        pos += 30 + nlen + elen + csize
    return sizes

def main():
    files = collect()
    OUT.mkdir(exist_ok=True)
    payload = [(n, files[n].read_bytes()) for n in sorted(files)]
    ct = content_types(files.keys())
    # مرور أول لقياس LfhSize (ثابت مهما تغير محتوى BlockMap لأنه آخر ملف)
    tmp = OUT / "_tmp.msix"
    lfh = write_zip(tmp, payload + [("[Content_Types].xml", ct), ("AppxBlockMap.xml", b"")])
    bm = blockmap(files, lfh)
    write_zip(MSIX, payload + [("[Content_Types].xml", ct), ("AppxBlockMap.xml", bm)])
    tmp.unlink()
    # تحقق ذاتي: إعادة قراءة الحزمة ومطابقة الهاشات
    with zipfile.ZipFile(MSIX) as z:
        assert z.testzip() is None, "zip corrupt"
        root = ET.fromstring(z.read("AppxBlockMap.xml"))
        ns = {"b": "http://schemas.microsoft.com/appx/2010/blockmap"}
        checked = 0
        for f in root.findall("b:File", ns):
            name = f.get("Name").replace("\\", "/")
            data = z.read(name)
            assert len(data) == int(f.get("Size")), name
            blocks = f.findall("b:Block", ns)
            for i, b in enumerate(blocks):
                h = base64.b64encode(hashlib.sha256(data[i*BLOCK:(i+1)*BLOCK]).digest()).decode()
                assert h == b.get("Hash"), f"{name} block {i}"
            checked += 1
        manifest = z.read("AppxManifest.xml").decode("utf-8")
        for token in ("HESHmatAI.HESHmatAI", "CN=6CB3B7EC-7EC2-4EE5-9F14-A1D8FE86E2C3",
                      "<PublisherDisplayName>HESHmatAI</PublisherDisplayName>", 'Version="1.0.1.0"'):
            assert token in manifest, token
    sha = hashlib.sha256(MSIX.read_bytes()).hexdigest()
    print(f"OK {MSIX}  size={MSIX.stat().st_size}  files={checked}  sha256={sha}")

if __name__ == "__main__":
    sys.exit(main())
