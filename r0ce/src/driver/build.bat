@echo off
rem RIPwned - https://t.me/ripwned
rem @imwfso
rem build.bat - r0ce.sys P1 skeleton (WDM, no KMDF).
rem Toolchain: VS 2026 (vcvars64) + WDK 10.0.28000.0 km headers/libs (the only
rem WDK version that ships km\ on this host). Builds x64 to build\driver\r0ce.sys.
setlocal
rem locate vcvars64 through vswhere (VS 2017+); override: set VSPATH=<VS install dir>
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not defined VSPATH if exist "%VSWHERE%" for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSPATH=%%i"
if not defined VSPATH if defined VSINSTALLDIR set "VSPATH=%VSINSTALLDIR%"
if not defined VSPATH ( echo VCVARS_FAIL: vcvars64.bat not found - run from an "x64 Native Tools" prompt or set VSPATH first & exit /b 1 )
set "VCVARS=%VSPATH%\VC\Auxiliary\Build\vcvars64.bat"
call "%VCVARS%" >nul 2>&1
if errorlevel 1 ( echo VCVARS_FAIL & exit /b 1 )

set "WK=C:\Program Files (x86)\Windows Kits\10"
set "KM=%WK%\Include\10.0.28000.0\km"
set "SH=%WK%\Include\10.0.28000.0\shared"
set "KLIB=%WK%\Lib\10.0.28000.0\km\x64"
set "R0=%~dp0"
set "DOCS=%R0%..\..\docs"
set "OUT=%R0%..\..\build\driver"
if not exist "%OUT%" mkdir "%OUT%"

cl /nologo /c /std:c11 /kernel /GS- /GR- /Gm- /Zl /W4 /O2 ^
   /D_AMD64_ /DAMD64 /DWIN64 /D_WIN64 /DNTDDI_VERSION=0x0A00000C /D_WIN32_WINNT=0x0A00 ^
   /I"%R0%include" /I"%KM%" /I"%KM%\crt" /I"%SH%" /I"%DOCS%" ^
   /Fo:"%OUT%\\" "%R0%entry.c" "%R0%guard.c" "%R0%ioctl.c"
if errorlevel 1 ( echo COMPILE_FAIL & exit /b 1 )

link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:GsDriverEntry /NODEFAULTLIB ^
     /OPT:REF /OPT:ICF /IGNORE:4254 /MERGE:.edata=.data /MERGE:.rdata=.data ^
     /OUT:"%OUT%\r0ce.sys" "%OUT%\entry.obj" "%OUT%\guard.obj" "%OUT%\ioctl.obj" ^
     "%KLIB%\ntoskrnl.lib" "%KLIB%\hal.lib" "%KLIB%\bufferoverflowfastfailk.lib" "%KLIB%\wdmsec.lib"
if errorlevel 1 ( echo LINK_FAIL & exit /b 1 )

echo BUILD_OK %OUT%\r0ce.sys
endlocal
