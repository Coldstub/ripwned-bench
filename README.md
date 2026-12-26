# ripwned-bench

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

**Public edition — the neutered cut.** This repository is the public face of the RIPwned bench: the write-ups, the measurement tools and the shells. The working core — the syscall bypass ladder, the manual-map injector engine, the C2 channel implementation and the payload modules — is in the **subscriber edition**, sent to RIPwned subscribers as a password-protected archive; the six payload modules themselves (`Keylogger`, `Creds`, `Grabber`, `Loader`, `Persistence`, `Screencap`) ship there as reference editions, and their full implementations stay with the RIPwned bench teams.

**Full source: subscribe at https://t.me/ripwned.**

Released Christmas 2-25. Dedicated to the RIPwned subscribers.

## What is in this edition

| Path | What you get | State |
|---|---|---|
| `loveletter/` | the keygen window (`KeygenUi`), the version stamp, the analysis tools (ETW syscall capture and report, JA4 calculator, AES-GCM vector generation and API probes, MFT and PEB probes), the Suricata rules for the v3 channel, the verification manual, the syscall-number table dumper with its hand verification checklist (`tools/syscall_tables/`) | builds. `[No]` answers with a notice — the payload branch is gated |
| `injector/` | `EdrSim.dll` — the miniature EDR bench sensor (inline hooks, thread-slot table, call-stack checks) and its provenance notes | builds |
| `r0ce/` | the ring-0 lab slice: WDM driver skeleton, offsets guard, PING IOCTL, WHV/NPT probes, bench notes, deploy script | builds (VS 2026 + WDK 10.0.28000.0) |
| `dll-proxy/` | DLL proxy candidate hunter and the side-loading DFIR checklist | runs (Python 3) |
| `wiki/` | eight technique write-ups: the loveletter anti-detection architecture, syscall resolution, sleep masking, call-stack spoofing, the injector, r0ce, the build chain log | read |

## Subscriber edition

| Lab | Gated in the public edition |
|---|---|
| `loveletter/src` | `SyscallKit` (direct / indirect syscall resolution), `Bypass`, `Stomp`, `Spoof` + `SpoofAsm` (call-stack spoofing), `Sprinter` (sleep masking), `V3Crypto` / `Gcm` / `C2` / `Http` / `Upload` (the v3 ECDH channel), `MftSnap`, `TensorLoader`, the full `Main` with the payload branch and its flags |
| `loveletter/src` (reference editions) | `Keylogger`, `Creds`, `Grabber`, `Loader`, `Persistence`, `Screencap` — the mechanism in textbook form, reduced on purpose. The full payload modules are RIPwned bench-internal and are not distributed |
| `loveletter/tools` | `c2_server.py` (the team server), the v3 channel tests and crypto ports, the upload / screenshot shapers, the bypass test harnesses, the tensor encoder, the TLS taps |
| `loveletter/deploy` | the hardened server deploy set (nginx front, systemd unit, decoy site, smoke test, VM checklists) |
| `injector/src` | `Cs2Injector` engine (`Injector`, `Driver`, `Interface`, `SyscallKit` backend), `Payload`, `InternalEsp`, `D3dTarget`, `SyscallTest` |

Every file in both editions carries the watermark `RIPwned - https://t.me/ripwned · @imwfso`.

## Building the public edition

- **loveletter** — `loveletter\build.bat` (MSVC, located through `vswhere`; Python + pillow + numpy bakes the UI backdrop). Produces `build\LoveLetter.exe` (keygen window) and `build\keygen_ui_test.exe`.
- **injector** — `injector\build.bat` → `build\EdrSim.dll`.
- **r0ce** — `r0ce\src\driver\build.bat` (Visual Studio 2026 + WDK 10.0.28000.0, test-signing VM only). `r0ce\tools\deploy\sign-and-load.ps1 -Thumb <sha1>` signs and loads it.
- **dll-proxy** — `python dll-proxy\proxy_hunt.py`.
- Python self-tests: `loveletter\tools\ja4_calc.py --self-test`, `gen_gcm_vectors.py --check`, `syscall_table_dump.py --self-test`.

## What both editions leave out

Engagement infrastructure, per-engagement keys and domains, lab hostnames, addresses and credentials, the lab certificate, the private receiver project, vendored third-party trees and PDBs. The public tree ships a placeholder portrait; the keygen bake works out of the box.

## References

- Windows System Call Tables (NT → 11, x86/x64): https://github.com/j00ru/windows-syscalls — static ground truth for checking syscall resolution.
- Windows NT Syscall tables: https://github.com/hfiref0x/SyscallTables.
- Both published sets are keyed by release name, not build; numbers move inside a release as syscalls are added. `loveletter\tools\syscall_table_dump.py` dumps the table of the ntdll build in hand: `syscall_table_dump.py C:\Windows\System32\ntdll.dll -o table.csv`. `tools/syscall_tables/VERIFICATION.md` is its hand verification checklist: the commands, the expected output captured on two builds, and six annotated figures, so a reader can confirm a table number against the file bytes without the tool.
- `loveletter/tools/etw_syscall_capture.py` is a re-implementation of the GPL-3.0 ETWSyscallConsumer sample (see `NOTICE`).

## License

GPL-3.0 (`LICENSE`). Forks stay open-source under the same license.
