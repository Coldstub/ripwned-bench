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

rem Canonical BCrypt probe: does BCryptEncrypt accept an authenticated-mode
rem shape on this host? (Answer as of 2026-12-13: no — see the wiki entry.)
cl /nologo /std:c++20 /EHsc /O2 /MT /W3 /D_CRT_SECURE_NO_WARNINGS ^
   tools\gcm_bcrypt_probe.cpp /Fo:build\ /Fe:build\gcm_bcrypt_probe.exe ^
   /link /SUBSYSTEM:CONSOLE bcrypt.lib
if errorlevel 1 (
    echo GCM PROBE BUILD FAILED
    exit /b 1
)

echo BUILD OK: build\gcm_bcrypt_probe.exe
