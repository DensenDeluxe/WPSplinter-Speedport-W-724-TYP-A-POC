"""One-file Windows build for the Speedport W 724V live experiment."""

from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_submodules


project = Path(SPECPATH)
datas = collect_data_files("wifit3")
binaries = []
hiddenimports = collect_submodules("wifit3.chips")

for package in ("libusb_package", "textual", "rich"):
    package_data, package_binaries, package_imports = collect_all(package)
    datas += package_data
    binaries += package_binaries
    hiddenimports += package_imports

# libusb_package resolves its DLL from within its package directory at runtime.
import libusb_package

libusb_dir = Path(libusb_package.__file__).resolve().parent
for library in libusb_dir.glob("libusb-1.0.*"):
    datas.append((str(library), "libusb_package"))

analysis = Analysis(
    [str(project / "tools" / "portable_experiment.py")],
    pathex=[str(project / "tools")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=["pyshark", "pytest", "ruff", "textual_dev", "PIL"],
    noarchive=False,
)
pyz = PYZ(analysis.pure)
exe = EXE(
    pyz,
    analysis.scripts,
    analysis.binaries,
    analysis.datas,
    [],
    name="WPSplinter-W724V",
    icon=str(project / "assets" / "wpsplinter-icon.ico"),
    debug=False,
    strip=False,
    upx=False,
    console=True,
    runtime_tmpdir=None,
)
