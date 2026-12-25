# r0ce.sys — P1 skeleton slice 1 (device + offsets guard + PING)

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Built 2026-12-16 by deepseek. WDM, no KMDF. Implements the frozen wire
contract in `docs\proto.h` for exactly one path: `IOCTL_R0CE_CTL` → `PING`.
Everything else answers with a well-formed `R0CE_RSP_HDR` carrying the status.
**Not deployed yet** — deployment is gated on the clean baseline snapshot
(`r0ce-P0-baseline`) per the bench plan.

## Files

| file | what |
|---|---|
| `include\stdint.h` | stdint shim (WDK 10.0.28000 km ships none; MSVC's pulls vcruntime) |
| `r0ce.h` | includes ntddk/wdmsec/proto.h/offsets.h; maps `static_assert`→`_Static_assert` for C11 (km assert.h doesn't define the macro) |
| `entry.c` | DriverEntry, `IoCreateDeviceSecure` (\Device\R0CE, SDDL `D:P(A;;GA;;;BA)(A;;GA;;;SY)`), symlink \DosDevices\R0CE, dispatch wiring, unload, guard call |
| `guard.c` | ACS-P1-10 five checks: KUSER NtBuildNumber==26100 · registry UBR==10251 · UniqueProcessId read-back · DTB sanity (PCID low bits masked; bound from CPUID 0x80000008 EAX[7:0], clamped 36..52 else 48) · not-attached (`ApcState.Process == Process`) |
| `ioctl.c` | `IOCTL_R0CE_CTL` (METHOD_BUFFERED) dispatcher, PING, reserved/unknown command statuses |
| `build.bat` | VS 2026 vcvars64 + WDK 10.0.28000 km headers/libs → `build\driver\r0ce.sys` |

## Build (verified)

```
MSYS_NO_PATHCONV=1 cmd /c "<lab>\labs\r0ce\src\driver\build.bat"
```

`cl /std:c11 /kernel /GS- /GR- /Gm- /Zl /W4 /O2 /D_AMD64_ /DAMD64 /DWIN64 /D_WIN64
/DNTDDI_VERSION=0x0A00000C /D_WIN32_WINNT=0x0A00 /I include /I km /I km\crt /I shared /I docs`
then `link /DRIVER /SUBSYSTEM:NATIVE /ENTRY:GsDriverEntry /NODEFAULTLIB /IGNORE:4254
/MERGE:.edata=.data /MERGE:.rdata=.data` against `ntoskrnl.lib hal.lib
bufferoverflowfastfailk.lib wdmsec.lib`. Compiles + links with zero warnings.

Result: `build\driver\r0ce.sys` — 25,088 bytes, x86_64 NT native driver, entry
`GsDriverEntry`, imports **ntoskrnl.exe only** (wdmsec.lib statically absorbs
`WdmlibIoCreateDeviceSecure`). sha256 `bb052daf4b9670416ebac065497b92b09351719de74796f811bd266eac7eb9f6`
(rebuild after the guard CPUID bound — sizes identical to the first cut; hash of the 2026-12-16 lab
build — MSVC stamps a timestamp and PDB GUID, so a rebuild from this tree hashes differently).

## Behaviour

- Guard runs once in `DriverEntry`. A **failed** guard does not fail the load: the
  driver stays loaded and answers `STATUS_NOT_SUPPORTED` (rsp.status) to EVERY command,
  PING included (ACS-P1-10). `DbgPrint` logs `guard=PASS|FAIL cause=1..5 build= ubr=`.
- Status convention (now frozen in `docs\proto.h`, "Status convention" block): any request
  whose header parsed completes the IRP with `STATUS_SUCCESS` and carries the verdict in
  `rsp.status` (NTSTATUS value); only malformed transport (wrong IOCTL code / output < 24
  bytes) fails at IRP level. An input buffer shorter than the header still gets an
  `R0CE_RSP_HDR` with `seq = 0` and `rsp.status = STATUS_INFO_LENGTH_MISMATCH`.
- `PING` → `R0CE_PING_RSP { proto_ver = 1, nt_build = 26100, features = 0 }`
  (features stays 0 until CR3WALK/ACCMON land).
- `0x0040..0x0042`, `0x0060`, `0x00F0/0x00F1` (P2/P3/P5 reservations) → `STATUS_NOT_SUPPORTED`.
  Other unknown ids and P1 commands not in this slice → `STATUS_INVALID_DEVICE_REQUEST`.
- `IOCTL_R0CE_BULK_READ` / `IOCTL_R0CE_BULK_WRITE` IOCTL codes → `STATUS_NOT_SUPPORTED` at IRP level (next slice).

## Smoke client — `tools\r0ce-smoke\r0ce-smoke.exe` (58,357 B, gcc -static, 11 cases)

**Run it elevated** (admin, non-split token). The device SDDL is BA+SY only, so a standard
user or a *split-token* admin gets `open ... FAILED err=5` — that err=5 is the expected
ACS-P1-01 standard-user result, **not** a driver failure. Two different shells, two
different meanings:

```
:: elevated (Administrator, not split token):            -> open ok, 11 cases, exit 0
:: standard user OR non-elevated admin shell (UAC split): -> open FAILED err=5  (expected P1-01 result)
```

Elevated recipe in the VM:

```
sc create r0ce type= kernel binPath= C:\tools\r0ce.sys
sc start r0ce
C:\tools\r0ce-smoke.exe        :: expect RESULT: PASS (11 cases, 0 failed) / exit 0
sc stop r0ce
sc delete r0ce
```

The 11 cases: PING (header + body asserted: `proto_ver==1`, `nt_build==26100`,
`features==0`, `reserved==0`), 7 status-matrix cases (unknown cmd, two reserved ids, a
P1-not-in-slice id, bad magic, bad version, bad body_in — each asserting the exact
`rsp.status`, echoed `seq`, `body_bytes==0`, ret==24), and 3 transport edges: PING with
`out_len==24` → `rsp.status = BUFFER_TOO_SMALL` (header written, body_bytes 0);
`out_len==8` → DeviceIoControl FALSE, `err != 0`, no header; `in_len==8` → `rsp.status =
INFO_LENGTH_MISMATCH`, `seq == 0` (the one case where seq echo is NOT asserted).

Expected `PING` line: `rsp.status=00000000 body=16`, `PING body: proto_ver=1 nt_build=26100
features=00000000`. Host run is only a negative check: `open \\.\R0CE FAILED err=2` (exit 2).

## Signing step (required, in-guest) - the host build is unsigned

`build\driver\r0ce.sys` leaves the host **NotSigned**. `testsigning Yes` only *permits* test-signed
drivers; it does not disable signature enforcement, so `sc start` on the unsigned file fails with
error 577 (ERROR_INVALID_IMAGE_HASH). Per the decision, the signing key never leaves the VM: the
LabDrv cert (`CN=LabDrv Test Signing`, thumbprint `<lab-cert-thumbprint>`,
`LocalMachine\My`, with private key) signs the binary **inside the guest** with the built-in
`Set-AuthenticodeSignature` - no signtool copy, no PFX on the host.

Recipe (elevated guest shell, after the `r0ce-P0-baseline` snapshot exists):

1. Copy `r0ce.sys`, `r0ce-smoke.exe` and `tools\deploy\sign-and-load.ps1` to `C:\tools\`.
2. `powershell -ExecutionPolicy Bypass -File C:\tools\sign-and-load.ps1 -NoLoad -Thumb <sha1 of your test-signing cert>`
   -> `SIGN OK (not loaded)`
   and `after: Valid signer=<lab-cert-thumbprint>...` (signature verified against the guest's Root store).
3. Same command without `-NoLoad` -> `sc create` + `sc start`, then the 11-case smoke in the same
   elevated token, then `sc stop` / `sc delete`. Expected: `RESULT: PASS (11 cases, 0 failed)`, exit 0.

The signature changes the file hash: record the post-signature sha256 the script prints, not the
host build's. A standard-user shell is a separate ACS-P1-01 run (`open FAILED err=5`).

## P1 detection notes (by design, not defects)

`R0CE_POOL_TAG 'EC0R'` and the `DbgPrint "[r0ce]"` prefix are recognizable signatures.
P1 is the detectable-by-design baseline, so both stay for now; they are named targets
under ACS-P3-04 (pool-tag histogram / driver-string scan) when stealth lands.

## Next slice

ATTACH/DETACH/PROC_INFO/MODULES/READ/REGIONS + BULK_READ (OUT_DIRECT) / BULK_WRITE
(IN_DIRECT, IoStatus-only) + backend 3 attach path (`KeStackAttachProcess` directly) —
then the section-handle session table the cookie contract refers to.
