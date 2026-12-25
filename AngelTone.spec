# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all

# Scapy is pure Python. Avoid initializing the host capture driver during
# PyInstaller 6.22.3's optional Windows DLL search path probing.
from PyInstaller.building import build_main
_find_dependencies = build_main.find_binary_dependencies


def offline_dependencies(binaries, packages, patterns):
    safe = [p for p in packages if p.split(".")[0] != "scapy"]
    return _find_dependencies(binaries, safe, patterns)


build_main.find_binary_dependencies = offline_dependencies
datas = []
binaries = []
hiddenimports = ['scapy.contrib.cdp', 'scapy.contrib.lldp']
tmp_ret = collect_all('customtkinter')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]


a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['requests', 'update_manager', 'updater_engine', 'version_checker'],
    noarchive=False,
    optimize=0,
)
# Exclude Finder metadata from all collected packages.
build_main.find_binary_dependencies = _find_dependencies
a.datas = [entry for entry in a.datas if not entry[0].endswith('.DS_Store')]
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='AngelTone',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['AngelTone.ico'],
    version='version_info.txt',
)
