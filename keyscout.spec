# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for KeyScout.

Build on the target OS (PyInstaller does not cross-compile):

    python3 -m pip install -r requirements.txt -r requirements-build.txt
    python3 -m PyInstaller --noconfirm --clean keyscout.spec

Results:
    macOS   dist/KeyScout.app
    Windows dist/KeyScout.exe
    Linux   dist/KeyScout
"""

import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, copy_metadata

ROOT = Path(SPECPATH).resolve()
APP_NAME = "KeyScout"

datas = []
binaries = []
hiddenimports = []

# Streamlit is loaded lazily by the launcher, so PyInstaller cannot discover its
# templates, static files and submodules on its own.
for package in ("streamlit",):
    collected = collect_all(package)
    datas += collected[0]
    binaries += collected[1]
    hiddenimports += collected[2]

# Some packages read their own version at runtime.
for package in (
    "altair",
    "certifi",
    "click",
    "cryptography",
    "keyring",
    "numpy",
    "packaging",
    "pandas",
    "PIL",
    "pyarrow",
    "requests",
    "streamlit",
    "toml",
    "watchdog",
):
    try:
        datas += copy_metadata(package)
    except Exception:
        pass

# KeyScout runs keyvault_app.py from disk, so every local module ships as data too.
for pattern in ("*.py", "*.json", "*.txt"):
    datas += [(str(path), ".") for path in ROOT.glob(pattern)]

for folder in (".streamlit", "data"):
    path = ROOT / folder
    if path.is_dir():
        datas.append((str(path), folder))

hiddenimports += [path.stem for path in ROOT.glob("*.py") if path.name != "launcher.py"]

a = Analysis(
    ["launcher.py"],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name=APP_NAME,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

if sys.platform == "darwin":
    app = BUNDLE(
        exe,
        name=f"{APP_NAME}.app",
        icon=None,
        bundle_identifier="com.savvytech.keyscout",
        info_plist={
            "CFBundleName": APP_NAME,
            "CFBundleDisplayName": APP_NAME,
            "CFBundleShortVersionString": "1.0",
            "NSHighResolutionCapable": True,
        },
    )
