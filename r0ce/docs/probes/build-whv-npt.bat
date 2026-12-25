@echo off
rem RIPwned - https://t.me/ripwned
rem @imwfso
rem build-whv-npt.bat - compile the WHV nested-NPT prover with MSVC against the 26100 SDK headers.
rem vcvars64.bat shells out to vswhere.exe; add the Installer dir so it resolves from any shell.
set "PATH=C:\Program Files (x86)\Microsoft Visual Studio\Installer;%PATH%"
rem locate vcvars64 through vswhere (VS 2017+); override: set VSPATH=<VS install dir>
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not defined VSPATH if exist "%VSWHERE%" for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSPATH=%%i"
if not defined VSPATH if defined VSINSTALLDIR set "VSPATH=%VSINSTALLDIR%"
if not defined VSPATH ( echo vcvars64.bat not found - run from an "x64 Native Tools" prompt or set VSPATH first & exit /b 1 )
call "%VSPATH%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
set SDK=C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0
set OUT=%~dp0
cl /nologo /O2 /MT /W3 /D_CRT_SECURE_NO_WARNINGS /I"%SDK%\um" /I"%SDK%\shared" /Fo:"%OUT%whv_npt.obj" /Fe:"%OUT%whv_npt.exe" "%OUT%whv_npt.c"
if errorlevel 1 ( echo BUILD_FAIL & exit /b 1 )
del /q "%OUT%whv_npt.obj" 2>nul
echo BUILD_OK
