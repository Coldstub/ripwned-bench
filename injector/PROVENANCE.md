# Manual-map injector

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Copied verbatim from the lab's `kernel_r0_injection_lab` loader tree (committed lab revision).
Engine: Injector.cpp / Injector.h / Interface.hpp / Driver.cpp / Driver.h / Pch.*
Front-end: Main.cpp (cs2.exe discovery, --r0/--r3, --thread, --pid)
Payload: Payload.cpp (marker DLL, writes %TEMP%\cs2_inject_payload.txt)
D3dTarget.cpp: test-only D3D11 window target (from lab tests/targets/Target.cpp);
not part of the vcxproj builds.

## Host verification (2026-11-17)

--r3 --thread into notepad.exe: marker written, pid+base logged.
--r3 default (D3D11 Present hook) into D3dTarget.exe: marker written,
vtable restored, success reported.
--r0 paths compile; runtime requires LabDrvFix in the lab VM per the
lab skill (lab-vm-r0-driver-testing).


## InternalEsp.dll (2026-11-17)

src/InternalEsp.cpp — internal ESP payload for manual mapping:
- no CRT (custom /GS- /Zl build, libcmt only for memset/SEH internals),
  imports limited to KERNEL32/USER32/d3d11
- own IDXGISwapChain::Present vtable hook (slot 8) installed from DllMain's
  init thread; same mechanism the lab injector proved
- D3D11 line renderer: embedded fxc-compiled vs/ps 5_0, 8x8 pixel font,
  blend state, per-frame viewport (D3D has no default — omitting this
  silently clips everything)
- IIDs defined locally (from d3d11.h) to avoid dxguid.lib; a wrong
  hand-typed IID silently breaks GetDevice — verify against the SDK header
- ESP logic ported from external-cheat-base esp.cpp: entity walk via
  controller slots 1-64, pawn handles, dormant/team/health filters, view
  matrix W2S, bones at 0x20 stride, box + health bar + skeleton + distance

Build (host-verified):
  cl /c /std:c++20 /EHsc /O2 /GS- /Zl /GR- InternalEsp.cpp
  cl InternalEsp.obj /LD /link /DLL /OUT:InternalEsp.dll d3d11.lib dxgi.lib
     kernel32.lib user32.lib gdi32.lib libcmt.lib

Host verification: manual-mapped into the D3D test target via Cs2Injector
--r3 --thread; Present hook fired, overlay pixels confirmed on screen
(2535 banner pixels) and in the backbuffer via staging-texture readback.
Offsets are cs2-dumper 2026-10-23 (same as external-cheat-base); regenerate
after a CS2 update before VM testing.
Do not diverge from the lab revision unless the lab is retested.

## SyscallKit + EdrSim (2026-11-17)

References: Reference articles A056 (CallGhost), A080 (HellsHall), A058
(Peregrine callstack validation), A072 (MinHook-style interception), and the
S15 series (return-address / call-stack spoofing background).

### SyscallKit.{h,cpp} — syscall engine (CRT-free, x64)
- PEB walk via `__readgsqword(0x60)` (NtCurrentTeb is unreliable here)
- ntdll export ladder, RVA-sorted; **AddressOfNameOrdinals is a WORD array**
  (reading it as DWORD pairs two ordinals into a huge index — hard crash)
- Halo's Gate: SSN from clean RVA-adjacent neighbours when the target stub
  is hooked, validated from both directions
- Direct stub (mov r10,rcx; mov eax,ssn; syscall; ret) and Indirect stub
  (jmp to a syscall;ret gadget inside ntdll — RIP-at-syscall stays in
  ntdll, defeats kernel return-address checks)
- Stub pages must be allocated within ±2GB of ntdll (E9 rel32 range);
  bottom-up allocations are TBs away and the jmp lands in free memory
- Clean bytes: KnownDlls mapping returns STATUS_SECTION_PROTECTION on
  hardened Win11 (SECTION_MAP_READ handle can't map RX image pages) —
  disk-backed read of \Windows\System32\ntdll.dll with RVA→file-offset
  translation is used instead
- Permanent unhook + Perun's Fart (temporary unhook around one call)

### EdrSim.cpp — miniature EDR (normally loaded, CRT ok)
- inline 5-byte E9 hooks on Nt stubs (MinHook-style: E9 -> C detour with
  the exact API signature; detour CALLS the 8-byte trampoline which
  re-executes mov r10,rcx; mov eax,ssn then jmps back into the stub tail)
- **kSave = 8**: Win11 stubs carry instrumentation at offset 8
  (test byte ptr [...], imm8); a 12-byte save cuts it mid-instruction
- a generated push/pop detour without unwind metadata corrupts
  RtlCaptureStackBackTrace (RtlpWalkFrameChain reads garbage) — C detours
  keep the stack walkable
- IAT hook via Import Lookup Table (OriginalFirstThunk — FirstThunk holds
  resolved addresses after the loader ran)
- Peregrine callstack validation: RtlCaptureStackBackTrace per hooked
  call, flag return addresses in unbacked memory
- logging is allocation-free (persistent CreateFileA handle, fixed
  buffers) — fopen inside a hook re-enters the hooked Nt stub

#### v3 sensors (2026-12-12; predicate corrected 2026-12-13)

Added on top of the v2 sensor set, all read out of the same detours:

- **orphan-image cross-view sweep** — a full address-space walk
  (`NtQueryVirtualMemory` with `MemoryBasicInformation`, which is *not*
  one of the hooked stubs, so the sweep is safe to call from anywhere)
  counting committed `MEM_IMAGE` regions whose `AllocationBase` resolves
  to no PEB module list entry. This is the sensor that catches the
  module-stomping donor: classic injection is `MEM_PRIVATE` and invisible
  to it by construction.
- **imgprivate module-context filter** — `imgPrivOrphan` counts a frame
  only when its page is private *and* its `AllocationBase` is an orphan
  image, i.e. the stomped page itself rather than loader noise.
- **freeze tell** — a hook on `NtSetInformationJobObject` class 18
  (`JobObjectFreezeInformation`), armed for the frozen-child rung.

**The `Shared` bit is bit 15, not bit 4.** The imgprivate predicate reads
`VirtualAttributes` from `NtQueryVirtualMemory` class
`MemoryWorkingSetExInformation` and asks "is this page private?". The
layout is `_PSAPI_WORKING_SET_EX_BLOCK` (Windows Kits `um/Psapi.h`):

```
Valid:1 | ShareCount:3 | Win32Protection:11 | Shared:1 | Node:6 | ...
```

so `Shared` is bit 15 and bit 4 is the LOW BIT OF `Win32Protection`.
Testing `0x10` there answers "private" for essentially every resident
image page, which produced a 9-13k frame "noise floor" and a wrong
causal story ("every relocated ntdll page"). The predicate now tests
`Valid && !((attrs >> 15) & 1)`; measured on the bench, an untouched
shared `ntdll .text` page reports `attrs=0x0000004000820F` with
`Shared=1`, and the same page after one write (copy-on-write) reports
`attrs=0x00000005000041` with `Shared=0`.

Re-measured effect on the bench (see
`wiki/techniques/loveletter-chain.md`, "EdrSim v3.1 contrast"): the
phase-delta `d-imgprivate` on the classic path falls from 13168 frames to
0, and on the stomp path from 18127 to 6-7 — every surviving frame on an
orphan-image page. The orphan-image sweep result (0 vs non-zero) is
independent of this predicate and is unchanged.

### SyscallTest.cpp — harness (27 checks, all pass on host)
Matrix: plain call (hooked, logged, not flagged) / direct stub (zero EDR
hits) / indirect stub (zero EDR hits) / Halo's Gate / clean bytes /
permanent unhook / Perun's Fart / unbacked caller FLAGGED by validation.

### Interface.hpp — InterfacesR3Syscall
R3 backend routing alloc/free/protect/read/write through indirect
syscalls (fallback to Win32 when a stub can't be built). Selected with
`Cs2Injector.exe --r3s`; host-verified: manual map + payload DllMain
executed in the D3D target via --r3s --thread.

Build (cl commands mirror the injector build; EdrSim links with its import
lib EdrSim.lib). Binaries in x64\Release: Cs2Injector.exe (now with
--r3s), EdrSim.dll, SyscallTest.exe.

The backup at injector/src_backup_2026-11-17 was the pre-syscall state;
removed after the final matrix passed (git history + PROVENANCE carry the
state).

## APC execution stage (2026-11-17)

`InjectionMethod::Apc` / `--apc` adds a third execution stage next to the
D3D11 Present hook and CreateRemoteThread:

- `InjectorApc::QueueToThreads` (Interface.hpp) enumerates the target with
  `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)` and queues the mapping
  routine on every thread via `OpenThread(THREAD_SET_CONTEXT)`.
- Delivery prefers `QueueUserAPC2(..., QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC)`
  (resolved dynamically; special APCs run without an alertable wait) and
  falls back to `QueueUserAPC` per thread. Host Win10 19045 accepts the
  special flag (export present; 44/44 APCs special, 0 regular in the D3D
  target), despite the SDK docs quoting Windows 11 as the minimum.
- The routine claims `MANUAL_MAPPING_DATA.Status` with
  `_InterlockedCompareExchange(PENDING -> RUNNING)` so concurrent deliveries
  (APC to N threads) never relocate or run DllMain twice.
- A special APC can land on a thread that is inside the loader. In that
  context `LoadLibraryA` fails with ERROR_INVALID_PARAMETER (0x57): measured
  at stage 2 (imports) in 2 of 3 D3D-target runs before the retry logic.
  Node: this is not a pointer/relocation bug; the identical image maps
  reliably via --thread.
- Retry path: the injector keeps a pristine virtual-layout copy of the image
  in the target. Every claimant restores `pbase` from it with `__movsb`, and
  loader failures set the status back to PENDING (max 8 attempts) so the
  next delivered APC retries on a different thread. Failures after TLS /
  DllMain are terminal (side effects must not repeat). Result: 10/10 APC
  injections into D3dTarget, 3/3 into notepad.
- Cleanup contract: queued APCs cannot be cancelled, so the routine page and
  parameter block are intentionally retained after an APC injection
  (late deliveries see COMPLETE/FAILED and return at the claim). The pristine
  copy is freed on success/terminal failure; timeout keeps everything alive.
- `--r0 --apc` is rejected in Main.cpp: the IOCTL surface has no thread
  handles, so the driver path stays Present-hook only.

Build fix along the way: `Cs2Injector.vcxproj` was missing
`src\SyscallKit.cpp` (Interface.hpp includes the syscall backend), so a
direct project build failed with LNK2001 on `syskit::init` / `makeStub`.
The project now lists SyscallKit.cpp and SyscallKit.h.

### EdrSim v4 — thread-state sweep + wake-pattern histogram (2026-12-15)

Added on top of v3.1:

- **thread-state sweep** every 100 ms: `NtGetNextThread` enumeration (not
  Toolhelp — its section mapping collides with the NtMapView hook), PEB
  InLoadOrder module ranges, `SuspendThread` + `GetThreadContext` +
  `RtlVirtualUnwind` stack walk (leaf fallback if no function entry),
  classifying frames as module / orphan-image / private-unbacked. First
  leaf-only cut produced false positives (18 flagged sweeps); proper unwind
  brings clean EXE runs to flagged 0.
- **wake-pattern histogram**: inline hooks on `NtDelayExecution` (index 6)
  and `NtWaitForSingleObject` (index 7) record per-thread wait-call deltas
  into 7 buckets (`<50, 50-150, 150-350, 350-900, 0.9-3s, 3-10s, >10s`).
  The archived v0.5 `Sleep(200)` poll loop lands 16 samples in the 150-350 ms
  bucket; v0.6 single wait has 0 there.
- **load-order finding**: callstack validation inside `NtProtectVirtualMemory`
  / `NtMapViewOfSection` deadlocks WinSock `connect()` (loader locks). New
  export `edrsim_set_validation(int)` disables callstack validation after the
  loader phase while keeping hit counters + v4 sensors; archived payloads use
  env `EDRSIM_NO_VALIDATE=1`.
- **ASLR relay**: if EdrSim.dll is beyond rel32 of ntdll, install a near-ntdll
  `FF 25 00 00 00 00 <abs64>` relay.
- **uninstall**: restore stubs but deliberately keep trampolines/relays and
  `gHooks` entries allocated; WinHTTP worker threads can be inside a detour at
  exit and VirtualFree raced them (observed access violation).
- Exports: `edrsim_v4_sweeps`, `_flagged_sweeps`, `_unbacked_frames`,
  `_orphan_frames`, `_threads_seen`, `_waits`, `_wait_hist(int)`,
  `_delay_calls`, `_waitsingle_calls`, `edrsim_set_validation`.

### v4.1 hardening (2026-12-15)

- **No TLS in hook paths**: both the wait-counters and recursion guard used
  `thread_local`, which crashes when a hook fires during
  `LdrpInitializeThread` before the thread's TLS array exists (dump:
  `EdrSim+0x2de6 mov r9,[rcx+rdx*8]`, `rcx=0`). Replaced with fixed
  interlocked TID-slot tables.
- **No per-call `logf` in NtAllocateVirtualMemory detour** (WinHTTP worker
  threads raced/blocked in the shared log path during v3 connections).
- **Shutdown ordering**: leave hooks patched if the process exits with live
  WinHTTP workers, or restore before CRT teardown; `shutdown()` and
  `uninstall()` both stop the sensor thread first. The hook-time callstack
  validation still cannot run during WinSock `connect()` (loader lock
  deadlock) — beacon-phase validation remains disabled; that boundary is
  documented with every v4 number.
- Archived as `labs/injector/archive/edrsim-v4.1-threadstate/` (tag
  `edrsim-v4.1-threadstate`).

Archived as `labs/injector/archive/edrsim-v4-threadstate/` (tag
`edrsim-v4-threadstate`).

Host verification (2026-11-17, Win10 19045, MSVC 19.51, x64 Release). In this tree
`build_injector.bat` builds `Cs2Injector.exe` and the satellites without the parent
solution; the line below is how the lab's parent solution built the engine:
- `msbuild external-cheat-base.sln /t:Cs2Injector /p:Configuration=Release
  /p:Platform=x64` -> x64\Release\Cs2Injector.exe
- `--r3 --apc` into notepad (3 runs) and D3dTarget (10 runs): marker
  `payload loaded pid=... base=...`, target alive.
- `--r3 --thread`, `--r3` (Present hook), `--r3s --thread`, `--r3s --apc`
  into D3dTarget: marker written, injection succeeded.
- `--r0 --apc`: rejected with the expected message.
