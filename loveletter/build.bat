@echo off
rem RIPwned - https://t.me/ripwned
rem @imwfso
setlocal
rem locate vcvars64 through vswhere (VS 2017+); override: set VSPATH=<VS install dir>
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not defined VSPATH if exist "%VSWHERE%" for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSPATH=%%i"
if not defined VSPATH if defined VSINSTALLDIR set "VSPATH=%VSINSTALLDIR%"
if not defined VSPATH ( echo vcvars64.bat not found - run from an "x64 Native Tools" prompt or set VSPATH first & exit /b 1 )
call "%VSPATH%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d "%~dp0"
if not exist build mkdir build

rem the dithered picture band is a generated asset (gitignored): bake it from
rem the placeholder portrait before rc.exe needs it.
if not exist res\girl.png (
    echo [asset] baking res\girl.png from res\girl.jpg ...
    python tools\retro_bg.py --width 474 --height 250 --gamma 1.35 --focus-y 0.55 --out res\girl.png
    if errorlevel 1 (
        echo ASSET BAKE FAILED - needs python + pillow + numpy. Run:
        echo    python tools\retro_bg.py --out res\girl.png
        exit /b 1
    )
)

rem keygen UI resources (girl.png RCDATA + heart icon); /MANIFEST:NO keeps the Win98 controls
rc /nologo /fo build\KeygenUi.res src\KeygenUi.rc
if errorlevel 1 (
    echo RC BUILD FAILED
    exit /b 1
)
rem version stamp resource (VERSIONINFO carries LL_VERSION_TAG)
rc /nologo /I src /fo build\Version.res src\Version.rc
if errorlevel 1 (
    echo VERSION RC BUILD FAILED
    exit /b 1
)

rem public edition: the keygen window only - there are no payload modules to link
cl /nologo /std:c++20 /EHsc /O2 /MT /W3 /D_CRT_SECURE_NO_WARNINGS ^
   src\Main.cpp src\Util.cpp src\KeygenUi.cpp build\KeygenUi.res build\Version.res ^
   /Fo:build\ /Fe:build\LoveLetter.exe ^
   /link /SUBSYSTEM:CONSOLE /MANIFEST:NO /MAP:build\LoveLetter.map ^
   user32.lib gdi32.lib ole32.lib windowscodecs.lib advapi32.lib
if errorlevel 1 (
    echo BUILD FAILED
    exit /b 1
)

rem keygen UI alone (question window + toy message boxes, no entry point) - host-safe
if not exist build\uitest mkdir build\uitest
cl /nologo /std:c++20 /EHsc /O2 /MT /W3 /D_CRT_SECURE_NO_WARNINGS ^
   tools\keygen_ui_test.cpp src\KeygenUi.cpp src\Util.cpp build\KeygenUi.res ^
   /Fo:build\uitest\ /Fe:build\keygen_ui_test.exe ^
   /link /SUBSYSTEM:CONSOLE /MANIFEST:NO user32.lib gdi32.lib msimg32.lib ole32.lib windowscodecs.lib advapi32.lib
if errorlevel 1 (
    echo KEYGEN UI TEST BUILD FAILED
    exit /b 1
)
echo PUBLIC EDITION OK: build\LoveLetter.exe (keygen window only - payload branch is subscriber-only)
