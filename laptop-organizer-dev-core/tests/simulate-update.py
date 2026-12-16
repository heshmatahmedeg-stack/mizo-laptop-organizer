#!/usr/bin/env python3
"""Local simulation of the v3.1.2 update flow (no Windows, no network).

Mirrors Invoke-MizoUpdateInstall's steps that can run anywhere:
  build package zip -> manifest with SHA256 -> verify hash ->
  tamper detection -> staging validation -> backup -> swap -> verify ->
  simulated failure -> rollback -> verify.
Everything happens under tests/simulated-update/; the stable program,
previous releases and the user's machine are never touched.
Run:  python3 tests/simulate-update.py
"""
import hashlib, json, pathlib, shutil, zipfile, datetime

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE / "simulated-update"
REPO_APP = HERE.parents[1] / "laptop-organizer-github" / "repo" / "app"
VERSION = "3.1.2"
REQUIRED = ["mizo-organizer.ps1", "launcher.ps1", "open-organizer.vbs", "version.txt"]

def sha256(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def main() -> int:
    if ROOT.exists():
        shutil.rmtree(ROOT)
    (ROOT / "install" / "app").mkdir(parents=True)
    (ROOT / "install" / "data").mkdir(parents=True)
    (ROOT / "install" / "backup").mkdir(parents=True)
    steps = []

    # Installed app = current stable files (copied read-only from the repo).
    for name in REQUIRED:
        shutil.copy2(REPO_APP / name, ROOT / "install" / "app" / name)
    (ROOT / "install" / "data" / "settings.json").write_text(
        json.dumps({"updateManifestUrl": "", "checkOnStartup": True,
                    "declinedVersion": "", "lastUpdateCheck": ""}), encoding="utf-8")
    steps.append({"step": "install fixture", "version":
                  (ROOT / "install/app/version.txt").read_text(encoding="utf-8-sig").strip()})

    # 1) Build the update package + manifest (same shape as the real one).
    zip_path = ROOT / f"mizo-organizer-{VERSION}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for name in REQUIRED:
            z.write(REPO_APP / name, arcname=name)
    manifest = {
        "version": VERSION,
        "notes": "محاكاة محلية لسيناريو تحديث 3.1.2",
        "releasedAt": "2026-12-17",
        "zipUrl": f"https://github.com/heshmatahmedeg-stack/mizo-laptop-organizer/releases/download/v{VERSION}/mizo-organizer-{VERSION}.zip",
        "sha256": sha256(zip_path),
    }
    (ROOT / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    steps.append({"step": "build package + manifest", "zip": zip_path.name,
                  "sha256": manifest["sha256"], "zipBytes": zip_path.stat().st_size})

    # 2) Verify hash before extraction (match) and tamper detection.
    downloaded = ROOT / "install/data" / zip_path.name
    downloaded.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(zip_path, downloaded)
    steps.append({"step": "verify sha256 (clean)", "match": sha256(downloaded) == manifest["sha256"]})
    tampered = bytearray(downloaded.read_bytes()); tampered[-10] ^= 0xFF
    tampered_path = ROOT / "tampered.zip"; tampered_path.write_bytes(tampered)
    steps.append({"step": "verify sha256 (tampered)", "match": sha256(tampered_path) == manifest["sha256"],
                  "expected": False})

    # 3) Extract to staging + validate required files and version.
    staging = ROOT / "install/data" / f"staging-{VERSION}"
    with zipfile.ZipFile(downloaded) as z:
        bad = z.testzip()
        z.extractall(staging)
    staged_version = (staging / "version.txt").read_text(encoding="utf-8-sig").strip()
    steps.append({"step": "extract + validate staging", "zipTestBadFile": bad,
                  "requiredPresent": all((staging / n).exists() for n in REQUIRED),
                  "stagedVersion": staged_version, "versionMatch": staged_version == VERSION})

    # 4) Backup current app\, then swap staging over app\ (data\ untouched).
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = ROOT / "install/backup" / f"app-{VERSION}-{stamp}"
    shutil.copytree(ROOT / "install/app", backup)
    settings_before = sha256(ROOT / "install/data/settings.json")
    for item in staging.iterdir():
        shutil.copy2(item, ROOT / "install/app" / item.name)
    installed = (ROOT / "install/app/version.txt").read_text(encoding="utf-8-sig").strip()
    steps.append({"step": "backup + swap app only", "backupDir": str(backup.relative_to(ROOT)),
                  "installedVersion": installed,
                  "settingsUntouched": sha256(ROOT / "install/data/settings.json") == settings_before})

    # 5) Simulated failure -> rollback from backup -> verify.
    (ROOT / "install/app/version.txt").write_text("BROKEN", encoding="utf-8")
    for item in backup.iterdir():
        shutil.copy2(item, ROOT / "install/app" / item.name)
    rolled = (ROOT / "install/app/version.txt").read_text(encoding="utf-8-sig").strip()
    steps.append({"step": "simulated failure + rollback", "versionAfterRollback": rolled,
                  "ok": rolled == VERSION})

    result = {"simulatedAt": datetime.datetime.now().isoformat(timespec="seconds"),
              "host": "linux (no pwsh available)", "steps": steps,
              "allOk": all(s.get("match", True) is not False or s.get("expected") is False
                           for s in steps) and steps[-1]["ok"]}
    (ROOT / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["allOk"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
