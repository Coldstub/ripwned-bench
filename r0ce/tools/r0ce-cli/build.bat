@echo off
rem RIPwned - https://t.me/ripwned
rem @imwfso
rem build.bat — MSVC path (run from a vcvars64 prompt):
rem   <vs-install>\VC\Auxiliary\Build\vcvars64.bat && build.bat
rem mingw path (no vcvars needed):
rem   gcc -O2 -std=c11 -static -Wall -Wextra -o r0ce-cli.exe r0ce-cli.c
cl /nologo /O2 /W4 /std:c11 r0ce-cli.c /Fe:r0ce-cli.exe
