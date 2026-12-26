# loveletter — public edition

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

This is the neutered public cut of loveletter: the keygen window, the version stamp, the analysis tools and the detection rules. The payload branch — persistence, keylogger, the C2 channels, credential harvesting, the file grabber, the shellcode loader and the bypass ladder — is **subscriber-only** (https://t.me/ripwned).

## What builds here

```
build.bat
```

produces `build\LoveLetter.exe` (the keygen window; `[No]` answers with a notice) and `build\keygen_ui_test.exe`. `src\Config.h` carries placeholder channel keys — nothing in this tree uses them.

## Tools in this tree

`retro_bg.py` / `make_icon.py` (UI assets), `ja4_calc.py` (TLS fingerprint calculator), `etw_syscall_capture.py` + `etw_syscall_report.py` (ETW syscall tracing and reporting), `syscall_table_dump.py` (static x64 syscall-number table dumper: reads each `Nt*` number from the ntdll stub bytes, cross-checks address order and the `Zw*` twins, and compares against a previous dump or a published table; its hand verification checklist is `syscall_tables/VERIFICATION.md`, with two parked tables beside it, status `unverified`), `gen_gcm_vectors.py` + `gcm_vectors.txt` + `test_gcm_cpp.cpp` (AES-256-GCM test vectors), `gcm_bcrypt_probe.cpp` / `v3_cng_probe.cpp` / `rc4_probe.cpp` (CNG API probes), `mftprobe*.cpp` / `pebprobe.c` (MFT snapshot and PEB probes), `rule_replay.py` (Suricata rule replay), `verify_keygen_pe.py` (PE checks on the built exe).

`VERIFICATION.md` documents how the subscriber edition was verified on the bench VMs; the commands in it refer to that edition.
