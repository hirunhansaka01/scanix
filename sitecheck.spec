# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the SCANIX terminal application.

Build (one-file, recommended):
    python -m pip install -r requirements-build.txt
    python -m PyInstaller --noconfirm --clean sitecheck.spec

The resulting console executable is dist/scanix.exe. It has no Tk or browser
UI: run it from a terminal, or use the scanix.cmd launcher.
"""
import os
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).resolve()
ONEDIR = os.environ.get("SCANIX_ONEDIR") == "1"

hiddenimports = (
    collect_submodules("core")
    + collect_submodules("modules")
    + ["socks"]
)

datas = [
    (str(ROOT / "README.md"), "."),
]

a = Analysis(
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["unittest", "pydoc", "doctest", "test", "tkinter",
              "customtkinter", "PIL"],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

if ONEDIR:
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="scanix",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        console=True,
        disable_windowed_traceback=False,
        icon=str(ROOT / "assets" / "scanix.ico"),
    )
    coll = COLLECT(
        exe,
        a.binaries,
        a.datas,
        strip=False,
        upx=False,
        name="scanix",
    )
else:
    exe = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.datas,
        [],
        name="scanix",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        console=True,
        disable_windowed_traceback=False,
        icon=str(ROOT / "assets" / "scanix.ico"),
    )
