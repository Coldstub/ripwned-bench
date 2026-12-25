@echo off
rem RIPwned - https://t.me/ripwned
rem @imwfso
rem injector lab — EdrSim.dll bench sensor (Peregrine v2 + stomp tells)
rem locate vcvars64 through vswhere (VS 2017+); override: set VSPATH=<VS install dir>
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not defined VSPATH if exist "%VSWHERE%" for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSPATH=%%i"
if not defined VSPATH if defined VSINSTALLDIR set "VSPATH=%VSINSTALLDIR%"
if not defined VSPATH ( echo vcvars64.bat not found - run from an "x64 Native Tools" prompt or set VSPATH first & exit /b 1 )
call "%VSPATH%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d "%~dp0"
if not exist build mkdir build

cl /nologo /std:c++20 /EHsc /O2 /MT /W3 /D_CRT_SECURE_NO_WARNINGS /LD ^
   src\EdrSim.cpp /Fo:build\ /Fe:build\EdrSim.dll ^
   /link /SUBSYSTEM:WINDOWS
if errorlevel 1 (
    echo EDRSIM BUILD FAILED
    exit /b 1
)

rem keep the loveletter bench copy in step with this source
if exist ..\loveletter\build copy /y build\EdrSim.dll ..\loveletter\build\EdrSim.dll >nul
echo EDRSIM OK
