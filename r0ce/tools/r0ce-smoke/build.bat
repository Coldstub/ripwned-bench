@echo off
rem RIPwned - https://t.me/ripwned
rem @imwfso
rem build.bat — r0ce-smoke (user-mode smoke client, P1 skeleton)
rem mingw path:  gcc -O2 -std=c11 -static -Wall -Wextra -I ..\..\docs -o r0ce-smoke.exe smoke.c
rem MSVC path:   run from a vcvars64 prompt
cl /nologo /O2 /W4 /std:c11 /I ..\..\docs smoke.c /Fe:r0ce-smoke.exe
