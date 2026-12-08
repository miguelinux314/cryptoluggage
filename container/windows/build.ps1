# DRAFT, never run: written without a Windows machine. Builds the Windows program with PyInstaller (which has to run on
# Windows to make a Windows executable): dist\cl\cl.exe (console) and dist\cl\clw.exe (the same program without a
# console window, which `cl tray install` prefers for the login entry).
#
#   powershell -File container\windows\build.ps1
#
# Needs Python 3.10 or later on PATH. The result is one folder (--onedir: starts fast, and antivirus programs flag it
# less often than a --onefile that unpacks itself into %TEMP% at every start). Not signed: Windows SmartScreen warns
# about an unsigned program the first time (see the proposal).
$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location $root

python -m pip install --quiet --upgrade pip
python -m pip install --quiet ".[tray]" pyinstaller
if ($LASTEXITCODE -ne 0) { throw "pip failed" }

$entry = Join-Path $root "container\appimage\cl_entry.py"       # the same entry point as the AppImage's
$common = @(
    "--noconfirm", "--clean", "--onedir",
    "--collect-submodules", "cryptoluggage", "--collect-data", "cryptoluggage",
    "--collect-submodules", "fido2", "--collect-data", "fido2",
    "--collect-submodules", "prompt_toolkit",
    "--collect-submodules", "pystray", "--hidden-import", "PIL.Image",
    "--exclude-module", "gi",
    "--distpath", "dist", "--workpath", "build\pyinstaller"
)
python -m PyInstaller @common --console --name cl $entry
if ($LASTEXITCODE -ne 0) { throw "PyInstaller (cl) failed" }
python -m PyInstaller @common --noconsole --name clw --specpath build\pyinstaller-clw $entry
if ($LASTEXITCODE -ne 0) { throw "PyInstaller (clw) failed" }

# one folder with both programs: the windowed one is only a different launcher over the same libraries
Copy-Item "dist\clw\clw.exe" "dist\cl\clw.exe"
Remove-Item -Recurse -Force "dist\clw"
Get-ChildItem "dist\cl" | Select-Object -First 5 | Format-Table Name, Length
Write-Host "Built dist\cl\cl.exe and dist\cl\clw.exe"
