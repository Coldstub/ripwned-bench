# r0ce AC-sim acceptance checklist (P1 / P3)

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

AC-sim = our own detection harness (unsigned test driver + UM prober, runs in
the VM only) that implements what shipped anti-cheats demonstrably do, per the
S20 corpus. A phase passes when every item for that phase is green under the
sim. P1 items assume NO stealth (baseline honesty); P3 items are the stealth
gates. Each item: probe → evidence → pass criterion.

Corpus note: `battleye-hypervisor-detection.html`, `vanguard-research.html`,
`eac_integrity_check_bypass.html` are 0-byte stubs on disk; content recovered
from `anticheat-articles.source.md` (L5680–5771, L801–1109, L3386–3496 resp.).
`uid000222-anti-cheat-detection-vectors/article.md` (793 lines) and
`byovd-protection-is-a-lie-pt2/article.md` are intact.

## Evidence base

- **uid000222 `analysis.h`** — catalog of ~700 API/instruction names tagged
  with the ACs observed using them (EAC/BE/VGK dominate, ~773 lines each;
  5M/VAC/PB/RAC sparser). Surfaces that matter for r0ce: process/thread open &
  create (`OpenProcess`, `NtOpenProcess`, `CreateRemoteThread*`,
  `NtSuspend/ResumeProcess`), memory R/W/query/alloc (`NtRead/WriteVirtualMemory`,
  `VirtualQueryEx`, `NtQueryVirtualMemory`), module & process enumeration
  (`CreateToolhelp32Snapshot`, `EnumProcessModules`, `NtQuerySystemInformation`),
  section mapping (`NtMapViewOfSection`, `NtOpenSection`), thread context & APC
  (`NtGet/SetContextThread`, `NtQueueApcThread`), debug surface
  (`NtSystemDebugControl`, `NtCreateDebugObject`), **IOCTL traffic itself**
  (`NtDeviceIoControlFile`), timing (`Rdtsc/Rdtscp`, `QueryPerformanceCounter`,
  `GetTickCount`), **VMX/CPUID instructions** (`Cpuid`, `Vmcall`, `Vmxon`,
  `Vmread`, `Vmwrite`, `Invept`, `Invvpid`), window/input (`FindWindow`,
  `EnumWindows`, `GetForegroundWindow`, `GetAsyncKeyState`, `NtUserSendInput`),
  registry+file enumeration (`NtOpenKey`, `NtEnumerateKey`, `NtCreateFile`,
  `NtQueryDirectoryFile`), driver service paths (`NtLoadDriver`), and kernel
  primitives (`KeStackAttachProcess/KeUnstackDetachProcess`,
  `ObRegisterCallbacks`, `PsSetCreate*NotifyRoutine`, `MmMapIoSpace`,
  `MmCopyMemory`, `MmProbeAndLockPages`).
- **archie-osu vanguard-research (L801)** — vgk.sys loads at boot and inspects
  every driver loaded after it. Two `HalPrivateDispatchTable` hooks (writable
  .data, not KPP-covered): `+0x400 HalClearLastBranchRecordStack` = SwapContext
  hook (armed via `KiCpuTracingFlags` bit1; old thread in rdi, new in rsi —
  per-context-switch thread inspection); `+0x248 HalCollectPmcCounters` =
  PatchGuard-compliant syscall hook (armed via `PerfGlobalGroupMask = 0x40` →
  `PerfInfoLogSysCallEntry`; handler swaps the return-target on the kernel
  stack). Documented hooked syscall set: `NtAllocateVirtualMemory`,
  `NtFreeVirtualMemory`, `NtMapViewOfSection`, `NtSuspendThread`,
  `NtSuspendProcess`, `NtUserSendInput`, `NtGdiBitBlt`, `NtGdiGetPixel`,
  `NtGdiDdDDIPresent`, `NtGdiDdDDIOutputDuplGetFrameInfo`,
  `NtUserGetWindowDisplayAffinity`.
- **secret.club BE hypervisor detection (L5680)** — `take_time()`:
  THREAD_PRIORITY_TIME_CRITICAL, calibrate TSC over `Sleep(1000)`, then
  0x6694 iterations of rdtsc-bracketed `__cpuid(0)`; normalized value stored
  in `report_table[0x1A8]` and shipped to the server unfiltered. CPUID chosen
  because it is an unconditionally-exiting serializing instruction (~200 cy on
  hardware, up to 10× under an introspection engine). Known defeats: TSC
  offsetting in VMCS, or decrementing TSC on each CPUID exit. Improved variant
  the article recommends: APERF MSR instead of TSC, interrupts disabled,
  single-core affinity, and CPUID-vs-FYL2XP1 IET comparison (catches
  TSC forging).
- **secret.club CVEAC-2020 (L3386)** — EAC driver self-integrity: pool copy of
  its own image; `memcmp` over sections that are readable, non-writable,
  non-paged (skips .rdata and writable sections); checks fired from
  CreateProcess-notify and LoadImage-notify paths; tamper → no AC init / kick
  10–40 s after a .text patch. The copy is locatable by the attacker via
  `ZwQuerySystemInformation(SystemBigPoolInformation = 0x42)` + pool tag.
- **vu.ls BYOVD pt2 (Dormann)** — no admin→kernel security boundary (MSRC
  servicing criteria); a driver counts as "vulnerable" if it exposes kernel
  primitives to *non-admin* UM; Microsoft's reporting-center criteria include
  any driver able to map/read/write arbitrary kernel, physical or device
  memory from UM, incl. port I/O and CPU registers. Default WDM device ACL =
  Everyone full access (dbutil_2_3 / mhyprot2 cases); the accepted fix is
  device ACL restricted to Admins/SYSTEM (mhyprot3). Admin-gating is what
  keeps such drivers off the block list.
- **docs/bench-vm.md (probed live 2026-12-15, probe scripts in docs/probes/)**
  — the acceptance environment: VMware Workstation hw v21 on AMD Ryzen 9
  Zen 4 (Zen 4); nested virt exposes **AMD-V/SVM + NPT, not VT-x/EPT**;
  guest Win11 IoT LTSC **26100.10251**, UEFI, firmware SB **off**, testsigning
  **on**, VBS/HVCI off, `HypervisorPresent=True` before anything of ours
  loads; host builds against WDK **28000 km** headers while offsets.h keys on
  26100.10251 (NtBuildNumber + UBR). Confounders to clear before ANY baseline
  is recorded: VirtualBox 6.0.14 guest additions running inside the guest
  (four third-party kernel drivers polluting module/pool baselines,
  VBoxDrv.sys itself BYOVD-class) and the unexplained `Pikachu Test CA` in
  Root + TrustedPublisher.

## Bench-derived rules (apply to every item)

- All P5 gates are **differential** (r0hv-loaded vs unloaded, same VM) — the
  VMware layer is pre-existing signal we neither add nor can subtract.
- Timing baselines are collected only after a cold boot (2 vCPU; the stale
  suspend state runs the guest on 1 core) and only after the VBox cleanup.
- The APERF-based BE variant and the Intel VMX-instruction row are tracked
  follow-ups requiring a different bench; they are deferred explicitly, never
  silently skipped.

---

## P1 — skeleton driver (no stealth assumed; record the baseline)

- **ACS-P1-01 Device ACL.** Probe: sim (standard user token) `CreateFile` on
  the symlink + WinObjEx64-style security dump of the device object.
  Evidence: BYOVD pt2 (default WDM ACL = Everyone; dbutil/mhyprot2).
  Pass: open denied for non-admin; SDDL is `D:P(A;;GA;;;BA)(A;;GA;;;SY)`.
- **ACS-P1-02 No FILE_ANY_ACCESS primitives.** Probe: static — grep CTL_CODE
  table; dynamic — non-admin calls each code after admin-opened handle dup
  (must fail access check). Evidence: BYOVD pt2 route 1. Pass: every dangerous
  code requires FILE_READ|FILE_WRITE_ACCESS; zero FILE_ANY_ACCESS.
- **ACS-P1-03 No kernel-pointer egress.** Probe: sim captures every response
  buffer r0ce.exe receives, flags any 8-byte field in canonical kernel range
  (≥ 0xFFFF8000`00000000). Evidence: CE anti-patterns (GETPEPROCESS,
  GETMEMORYRANGES leak). Pass: zero hits; targets referenced by opaque cookie
  only (proto.h rule).
- **ACS-P1-04 No dangerous-kernel-primitive surface at all.** Probe: static
  command-table audit. Evidence: BYOVD pt2 / MS reporting-center criteria.
  Pass: release build exposes no physical-memory R/W, no MSR/CRn access, no
  port I/O, no arbitrary kernel VA map — even admin-only. (CE ships all of
  these; we don't.)
- **ACS-P1-05 Zero handles to target + attach-free reads (kernel-side oracle).**
  Three probe windows, run separately.
  (a) Handle silence — sim driver ObRegisterCallbacks pre-op logger on the
  target: zero handle requests naming r0ce.exe in any window.
  Evidence: uid000222 (OpenProcess/NtOpenProcess/RPM/WPM tagged
  EAC/BE/VGK/5M/VAC/PB); BE ob-callbacks article in same corpus dir.
  (b) Read-burst window — READ/BULK_READ backend-0 traffic ONLY; no
  REGIONS-mode0 and no ACC_* calls inside the window (both attach legitimately
  and would poison the measurement).
  Acceptance oracle = **kd breakpoint counters** — PatchGuard is LIVE on this
  bench (testsigning does not touch KPP; an inline patch on any ntoskrnl
  function is a 0x109 CRITICAL_STRUCTURE_CORRUPTION within minutes and would
  be blamed on the sim driver). PG-off exists only under an EfiMirage boot,
  which changes DSE/SB state for every other measurement — kept off the P1
  path. kd's int3 patches are the one modification KPP ignores:
      r $t0=0; r $t1=0
      bp nt!KiStackAttachProcess   "j (@rcx = <target _EPROCESS>) 'r $t0=@$t0+1'; g"
      bp nt!KiAttachProcess        "j (@rcx = <target _EPROCESS>) 'r $t0=@$t0+1'; g"
      bp nt!KiUnstackDetachProcess "r $t1=@$t1+1; g"
  Hook points verified against ref/symbols/ntoskrnl_26100.10251.exe
  (llvm-objdump, 2026-12-15):
    - KeStackAttachProcess (RVA 0x251d50) is a wrapper — rcx passes through
      untouched, call at +0x9 → KiStackAttachProcess (0x27dd50), prologue
      mov rsi,rcx. rcx = target _KPROCESS at the inner entry; the filter is
      sound on both the wrapper path and the direct path.
    - MmQueryVirtualMemory calls KiStackAttachProcess DIRECTLY at RVA
      0x9cc783 (fn+0x573: lea r8,[rsp+0x120] = caller-provided KAPC_STATE,
      xor edx,edx, mov rcx,rdi) — it never passes through the export. A
      counter on exported KeStackAttachProcess reads ZERO during a region
      walk: the exact false pass this item exists to kill. Both inner Ki*
      functions must carry breakpoints; a Ki-only-on-StackAttach setup misses
      CE's KeAttachProcess→KiAttachProcess path.
    - KeAttachProcess (0x483730) confirmed separate: prologue compares
      ApcState.Process (mov r8,[rbx+0xb8] — KTHREAD+0xB8) against the target
      and descends via KiAttachProcess.
    - The KiUnstackDetachProcess bp is UNFILTERED (global detach traffic) —
      $t1 is liveness/sanity for the bp machinery only (expect $t1 >> $t0 on
      a live guest), never pairing arithmetic.
  Mandatory positive control: run the identical window against backend-3
  FIRST — $t0 must equal the request count (proves symbols loaded, rcx
  filter correct, bps firing); then backend-0 — $t0 must be 0. A zero
  without the control run is indistinguishable from a broken oracle.
  Sampling analogue (deployed-AC shape, coarse by construction): per-CPU DPC
  comparing KTHREAD.ApcState.Process (+0xB8) vs KTHREAD.Process (+0x220) —
  ETHREAD.ThreadsProcess does not exist on this build — plus target
  KPROCESS.StackCount (+0x108, volatile _KSTACK_COUNT: read .Value) at
  window open/close. Timer floor is ~1 ms (KeSetTimerEx); sub-ms needs a
  per-CPU spin thread, itself an artifact — the sampler never gates, the kd
  counter verdicts. Offsets from the shared docs/offsets.h (UBR-keyed).
  Pass: control run $t0 == requests; backend-0 run $t0 == 0; StackCount
  delta == 0. CE's KeAttachProcess R/W path (memscan.c) fails by construction.
  Measurement hygiene: every bp hit costs a kdnet round-trip on EVERY
  cross-process attach system-wide — no ACS-P1-08 throughput and no
  ACS-P5-01 timing measurement ever runs with breakpoints armed; P5
  baselines are collected kd DETACHED. kdnet setup (bench-vm.md §5, one
  reboot) therefore precedes the sim driver in build order.
  (c) Region-enumeration window — REGIONS mode0 runs separately; its internal
  attach (ZwQueryVirtualMemory → MmQueryVirtualMemory → KiStackAttachProcess
  directly at RVA 0x9cc783, bypassing the export; one attach per region
  boundary over a full walk) is EXPECTED and logged as the accepted P1
  attach surface, once per scan. Under the kd counters this window doubles
  as a second natural positive control: $t0 ≈ region-boundary count with
  rcx filtered to the target. Recorded P3 work item: mode-2 attach-free
  enumeration via the target's VadRoot RB-tree (_MMVAD nodes are kernel VA,
  readable on any CR3; StartingVpn 0x18/EndingVpn 0x1c/VadFlags 0x30 from
  the staged layouts). When mode2 lands, its acceptance is this probe
  staying green DURING enumeration.
  UM-side note: thread-list snapshots and KernelTime deltas CANNOT distinguish
  backend-0 from backend-3 — KeStackAttachProcess swaps DirectoryTableBase
  and ApcState but never links the thread into the target's ThreadListHead,
  and KPROCESS.StackCount is not UM-visible. UM-only checks are removed from
  this item so they can't produce a false pass.
- **ACS-P1-06 IOCTL channel is visible (accepted, baseline).** Probe: sim
  implements a VGK-style `HalCollectPmcCounters` syscall logger (or in VM:
  simple SSDT-free ETW Microsoft-Windows-Kernel-Audit-API calltrace) and
  records `NtDeviceIoControlFile` with our device handle + IO Control Code.
  Evidence: archie-osu (PerfGlobalGroupMask hook), uid000222
  (NtDeviceIoControlFile tagged). Pass criterion for P1: r0ce functions
  correctly under the logger; the detection itself is RECORDED as the P3
  work item (device hide / renamed per-boot device / mapped-section channel).
  Do not let this silently pass into P3.
- **ACS-P1-07 Region fidelity vs ground truth.** Probe: target walks its own
  address space with VirtualQueryEx; compare against R0CE_CMD_REGIONS mode0
  output over ≥200 regions incl. MEM_IMAGE/MAPPED/PRIVATE and guard pages.
  Evidence: CE's PTE-only GetMemoryRegionData collapses everything to
  NOACCESS/EXECUTE_READ/EXECUTE_READWRITE (memscan.c
  FindFirstDifferentAddress) — too coarse for scan filtering.  Pass: base/size/
  protect/state/type exact match on mode0; mode1 never claims COMMIT where
  mode0 says FREE. Note: mode0 is NOT attach-free — ZwQueryVirtualMemory
  attaches internally per call (see ACS-P1-05(c)); it is a once-per-scan
  accepted cost, never part of the read-burst window.
- **ACS-P1-08 Read/write correctness at edges.** Probe: harness target with
  known layout: committed gaps, 2MiB large pages, region-crossing 1MiB reads,
  decommit race thread. Pass: reads — partial flag + exact body_bytes on
  gaps; writes — partial is IoStatus.Information < requested size (the
  IN_DIRECT write path answers through IoStatus only; no response header
  exists on that path, per the proto.h BULK_WRITE fix); zero
  corruption under race (backend-0 must fault-safe per page, CE IsAddressSafe
  parity but per-PFN); 1MiB single-IRP read ≥ 4× throughput of 64KiB
  buffered reads (measured — this is the reason OUT_DIRECT exists).
- **ACS-P1-09 Access-bit monitor parity.** Probe: target touches a known page
  set (sim plants writes), then r0ce runs ACC_RESET → touch → ACC_ENUM →
  ACC_LIST. Pass: returned R0CE_RANGE[] ⊇ planted pages, no ranges outside
  the target's committed set; adjacent-page grouping verified (CE
  StoreAccessedRanges semantics); ENUM bytes_needed matches LIST output size.
- **ACS-P1-10 Offsets self-check gate.** Probe: none — boot-path assertion.
  Evidence: ultimap2.c hardcodes EPROCESS+0x278/+0x28 DTB offsets (build-
  specific). Pass: driver refuses all commands (STATUS_NOT_SUPPORTED, log
  once) until the shared docs/offsets.h guard passes — KUSER_SHARED_DATA
  build 26100 + UBR 10251, UniqueProcessId read-back ==
  PsGetCurrentProcessId(), not-attached, PTE-base self-reference probe à la
  CE getPageTableBase (MmGetVirtualForPhysical trick), and DTB sanity =
  **DTB != 0 AND (DTB & ~0xFFF) within max physical address — NOT
  page-alignment**: DirectoryTableBase is the raw CR3 including PCID low
  bits. Verified in ntoskrnl_26100.10251: nt!KiStackAttachProcess
  (RVA 0x27dd50) +0x1d6 `mov rdi,[rsi+0x28]`, +0x1ec `test dil,2`,
  +0x217 `mov cr3,rdi` — the value reaches CR3 unmasked and its low bits
  drive the NOFLUSH (bit 63) decision via gs:[0xb000]. A (DTB & 0xFFF)==0
  assert would fail on every PCID-bearing DTB, i.e. on the guard's own host.
- **ACS-P1-11 Startup hygiene.** Probe: sim records driver-load telemetry
  (PsSetLoadImageNotifyRoutine in sim driver + Microsoft-Windows-Kernel-File
  ETW). Evidence: vgk is boot-loaded and inspects every later driver. Pass
  criterion P1: load via test-signing `sc create` works and is RECORDABLE;
  P1 makes no attempt to hide the load (that's P3 ACS-P3-01). Timestamps of
  our load vs sim's notify give the reaction-window budget for P3.

## P3 — stealth gates (all P1 items stay green)

- **ACS-P3-01 Module-list erasure.** Probe: sim walks (a)
  NtQuerySystemInformation(SystemModuleInformation), (b) raw PsLoadedModuleList
  via its own driver, (c) MmUnloadedDrivers, (d) PiDDBCacheTable, (e)
  HalPrivateDispatchTable-style .data scans of ntoskrnl for pointers into our
  image range (the archie-osu scan-for-pointers-into-vgk technique, inverted).
  Pass: r0ce.sys absent from a–d; zero kernel pointers referencing our range
  in ntoskrnl/vgk-sim .data (our callbacks registered → must be unregistered
  or trampoline-free during hide).
- **ACS-P3-02 Device/symlink invisibility.** Probe: NtQueryDirectoryObject on
  \Device and \DosDevices, IoEnumerateDeviceObjectList, ObQueryNameString
  (uid000222-tagged), plus NtOpenSymbolicLinkObject attempts. Pass: no
  fixed-name object; per-boot random suffix or session-scoped link that exists
  only while r0ce.exe holds the handle.
- **ACS-P3-03 Handle stripping + callback survival.** Probe: sim's Ob
  pre-op callback requests PROCESS_VM_READ|PROCESS_QUERY_INFORMATION on
  r0ce.exe → must be stripped (SakDriver protect_filter parity); then sim
  enumerates the Ob callback registration list looking for OUR registration
  (BEDaisy article in corpus: code-cave + IAT-registered callback "you can't
  just yank" — they hide the registration itself). Pass: stripping works AND
  our registration is not discoverable by list walk (patch-out resistant
  registration or hidden entry).
- **ACS-P3-04 Pool invisibility.** Probe: SystemBigPoolInformation(0x42)
  enumeration + pooltag histogram (the exact CVEAC-2020 technique for finding
  EAC's self-copy), repeated during max-rate scanning. Pass: no allocation of
  ours appears with an identifiable tag/size signature; bulk buffers and any
  self-copy use neutral tags shared with common drivers or PTE-hidden
  allocations outside pool accounting.
- **ACS-P3-05 Self-integrity + tamper response.** Probe: sim patches one byte
  of r0ce.sys .text (EAC methodology: they detect within 10–40 s). Pass:
  r0ce.sys self-check (DPC timer memcmp of non-writable sections vs private
  copy, EAC-style) detects ≤30 s, then fails inert: stops servicing, wipes
  session table, unmaps — NO bugcheck (a BSOD is a louder tell than silence).
  Our own copy must satisfy ACS-P3-04.
- **ACS-P3-06 PTE-write footprint.** Probe: sim hashes the target's own
  PML4/PDPT/PT pages for its heap+stack regions every 100ms (Vanguard-style
  guarded-regions thinking). Evidence: backend-0 reads are read-only walks —
  must not dirty anything; BUT ACC_RESET clears PTE.A bits and is itself a
  PTE write. Pass: during read/write bursts, target PTEs bit-identical
  (A-bit churn included → monitor must be OFF during this test); ACC_* is
  opt-in per scan session, rate-limited, and flagged in docs as a detection
  surface; P5 alternative = Intel PT CR3-filtered coverage (CE ultimap2's
  actual mechanism) which touches no target PTE.
- **ACS-P3-07 No attach-state residue.** Probe: after heavy backend-1/3
  fallback use, sim checks target PspEopOfImage / KAPC residue heuristics and
  thread-list diffs (same tooling as ACS-P1-05). Pass: fallback backends
  leave no persistent state; default path stays backend-0.
- **ACS-P3-08 UM surface hygiene.** Probe: sim enumerates windows
  (EnumWindows/FindWindow — VGK hooks NtGdiBitBlt/GetPixel/DdDDIPresent/
  OutputDuplGetFrameInfo/GetWindowDisplayAffinity per archie-osu, i.e. they
  watch the screenshot & capture path), class names, and checks
  WDA_EXCLUDEFROMCAPTURE via NtUserGetWindowDisplayAffinity (hooked by VGK).
  Pass: no window class/title matching cheat-tooling patterns; r0ce UI sets
  WDA_EXCLUDEFROMCAPTURE; no SetWindowsHookEx anywhere in r0ce.exe; input via
  our own window only (GetAsyncKeyState polling globally = uid000222-tagged
  tell, avoid in v1).
- **ACS-P3-09 Loader path (scoped to what EfiMirage actually proves).** Bench
  reality (bench-vm.md §1/§6): VMware UEFI with firmware Secure Boot OFF,
  VBS=0. EfiMirage patches DSE/PatchGuard in the boot chain and EMULATES
  reported SB/VBS/HVCI state — Windows reports SB on while the firmware
  enforces nothing ("change reported state, not firmware validation").
  Probe: boot via EfiMirage with `EfiMirage.cfg` reporting SB=on; load
  r0ce.sys; sim reads the reported-state surface (SecureBootEnabled
  registry/UEFI variable, Confirm-SecureBootUEFI), watches load-image notify,
  and re-runs ACS-P3-01..08 under this boot.
  Pass: driver loads and is fully functional while Windows REPORTS SB on;
  sim's PsSetLoadImageNotifyRoutine sees no event for our driver (EFI-stage
  patch → no DSE path); stealth items stay green under the EfiMirage boot.
  Explicitly out of scope on this bench: real firmware SB enforcement and
  real HVCI CI policy on our image — neither is exercised here. Those need
  physical hardware or a firmware-enforcing VM; until then this item proves
  reported-state coherence and boot-chain compatibility, not survival under
  enforced SB. The criterion is worded that way on purpose.

## P5 gate, frozen now (recorded so the hypervisor phase has acceptance
criteria from day one)

- **ACS-P5-00 SVM/NPT capability gate (precedes every other P5 item; runs
  before r0hv exists).** operator gate 2026-12-15: AMD-V exposure does not imply
  full NPT availability; unsupported capabilities recorded explicitly. The
  probe is unprivileged — CPUID executes at any CPL, so the decode is a UM
  tool (r0ce-cli `cap` mode, tools/r0ce-cli/; same binary collects the
  ACS-P5-01 baseline via `time` mode, zero extra guest changes, no driver):
    CPUID Fn8000_0001:ECX[2] — SVM supported (NOT leaf 1 ECX[2] — that is
                               DTES64; decoding it reads 0 on real AMD, a
                               bug caught by the host ceiling run 2026-12-16)
    CPUID Fn8000_000A:EDX    — bit0 NP, bit1 LbrVirt, bit2 SVML, bit3 NRIPS,
                               bit4 TSCRateMSR, bit5 VMCBClean,
                               bit6 FlushByAsid, bit7 DecodeAssists,
                               bits10–12 pause-filter family (sources
                               conflict — raw EDX authoritative), bit13 AVIC,
                               bit14 RESERVED, bit15 V_VMSAVE_VMLOAD,
                               bit16 vGIF, bit17 GMET, bit18 x2AVIC,
                               bit20 vSpecCtrl, bit25 VNMI. Bit map verified
                               2026-12-16 against AMD OSRR 56255, Fam19h PPR,
                               Linux cpufeatures word 15 and QEMU cpu.h — an
                               earlier draft had vGIF/VNMI/x2AVIC on wrong
                               bits (KVM-shaped recall); raw EDX is the
                               record, labels are conveniences.
  Verdict recorded in bench-vm.md §7: NPT status ∈ {WHV-proven,
  advertised-only, unsupported}. Advertised-only ≠ verified — the first-VMRUN
  failure ladder r0hv is read against (semantics verified 2026-12-15 against
  the VMRUN instruction reference and the SEV-ES NAE exit-code table; an
  earlier draft of this ladder had the consistency-check rung wrong):
    1. EFER.SVME=0 at VMRUN (or VMRUN outside protected mode)
                                 -> #UD (our bug, not platform state)
    2. VMRUN at CPL>0, or VMCB physical address unaligned / above max
                                 -> #GP (host setup bug)
    3. EFER.SVME set before VM_HSAVE_PA programmed
                                 -> #GP(0) (init-order bug)
    4. VMCB consistency-check failure — incl. NP_ENABLE=1 while
       Fn8000_000A:EDX[0]=0, ASID=0, reserved intercept bits
                                 -> NOT an exception: VMRUN returns with no
       world switch, EXITCODE = VMEXIT_INVALID = -1 (0xFFFFFFFFFFFFFFFF).
       Never code this as 0x77 — 0x77 is VMEXIT_PAUSE in the SVM exit-code
       table. The VMCB is in an inconsistent state on this path: dump it,
       do not trust its fields when triaging.
    5. EDX[0]=1 but VMware nesting broken
                                 -> NO defined signature (VMEXIT_ERR vs
       L0-level failure modes are undocumented).
  What each verdict state excludes: WHV-proven kills rung 5 ONLY — rungs 1–4
  (our VMCB encoding and init order) stay owned by r0hv's first boot.
  Advertised-only leaves rungs 4 AND 5 open. Unsupported invalidates the
  SVM-first premise on this bench: P5 halts, recorded explicitly, escalated
  to the operator as a hardware decision — never silently re-planned.
  WHV-proven evidence bar (prover = docs/probes/whv_npt.c, method in
  bench-vm.md §8): the verdict requires the artifact to carry (a) the
  capability snapshot (WHvGetCapability: ExtendedVmExits, ProcessorVendor,
  ProcessorFeatures), (b) per-test ExitReason + Gpa + AccessType +
  GpaUnmapped for ALL four tests, with t3 asserting Gpa==0x3000 &&
  AccessType==WHvMemoryAccessRead and t4 asserting Gpa==0x2000 &&
  AccessType==WHvMemoryAccessExecute (WHV_MEMORY_ACCESS_INFO bitfields
  AccessType:2/GpaUnmapped:1/GvaValid:1 verified at WinHvPlatformDefs.h:
  2985; exit reasons MemoryAccess=0x1, X64IoPortAccess=0x2, X64Halt=0x8
  verified at :2882),  and (c) prior clearance of every defect in
  docs/probes/whv_npt_review.md, and (d) a post-revert `cap` re-run
  byte-identical to the pre-WHV `cap` artifact — ordering is part of the
  method: `cap` MUST run before WHP is enabled, because under the MS
  hypervisor leaf-1 ECX[2]/[5] clear and Fn8000_000A stops reporting SVM
  state, so the identical re-run afterwards is the machine-checked revert
  proof (stronger than VBS=0 alone). Control structure mirrors ACS-P1-05: t1/t2
  are positive controls (data round-trip; t1's xor-eax hygiene makes RAX
  provable from the GPA load alone), t3/t4 are negative controls (fault at
  exact GPA, exact access type). A PASS on ExitReason alone is void — same
  false-pass class this checklist exists to kill. The host negative run
  (exit 3, hypervisor present=0) returns before any partition code and
  proves nothing about the prover: prover validity is established ONLY by
  the guest run's payload evidence. SDK trap on record (verified at
  WinHvPlatformDefs.h:2319): WHvPartitionPropertyCodeProcessorCount =
  0x00001fff on 26100/28000 headers — the legacy 0x1 silently sets the
  wrong property.
  Masked-capability design constraints (bench-vm.md §7 record: TSCRate,
  PauseFilter, vGIF, VNMI, X2AVIC, APERF/ext-PMU): no TSC scaling — the
  ACS-P5-01 IET budget must come from per-exit cycle accounting alone; no
  pause filtering — spin-loop hygiene is intercept-or-ignore; no vGIF —
  CLGI/STGI must intercept (ties to the ACS-P5-02 AMD row); no VNMI. Intel
  row: UNTESTED — no hardware (operator decision 2026-12-15).
- **ACS-P5-01 BE take_time parity (rebased to the nested baseline).** No bare
  metal exists on this bench: the guest's TSC is already virtualized and
  offset by VMware before r0hv loads (bench-vm.md §6). Baseline = take_time()
  distribution from the SAME VM with r0hv unloaded, collected after the cold
  boot that restores 2 vCPUs (the stale Nov-28 suspend leaves the guest on
  1 core — timing distributions differ), ≥10k samples, pinned core,
  THREAD_PRIORITY_TIME_CRITICAL as in the published routine. Sim implements
  the routine verbatim: 0x6694 rdtsc-bracketed CPUID iterations, Sleep(1000)
  calibration. Pass: r0hv-loaded distribution within 3σ of the r0hv-unloaded
  VM baseline. TSC offsetting alone remains insufficient as a design
  constraint (the FYL2XP1-comparison argument holds regardless of bench).
  The improved APERF variant is UNTESTABLE here until guest APERF RDMSR
  availability under VMware nested is probed (on this AMD guest it may #GP or
  read constant) — it is deferred to the bare-metal/Intel bench as a tracked
  P5 follow-up, not dropped.
- **ACS-P5-02 Virtualization-instruction fingerprints — two ISA rows.**
  Intel row (uid000222 tags Cpuid/Vmcall/Vmxon/Vmread/Vmwrite/Invept/Invvpid):
  ring-0 sim times each unconditionally-exiting instruction; on THIS bench the
  row is inert — VMX instructions #UD on AMD, so any timing measures the
  exception path and passes trivially. Run it only on an Intel box.
  AMD row (the one this bench actually exercises): ring-0 sim times
  VMRUN/VMLOAD/VMSAVE and CLGI/STGI (the SVM intercept-exit surface r0hv
  adds a second of), checks EFER.SVME and GIF behavior consistency, and
  CPUID 0x80000001:ECX[2] exposure deltas.
  CPUID leaf 0x1 ECX[31] + 0x40000000 vendor leaf: bit 31 is ALREADY set on
  this guest before we load anything (bench-vm.md §1: HypervisorPresent=True
  — one VMware layer is resident). The test is therefore differential, not
  absolute: r0hv-loaded vs unloaded must not change reported leaf values
  (vendor leaf string, 0x40000001 features) or push CPUID/RDMSR/exit-
  instruction IET outside the nested baseline band. Pass: no fingerprint
  added beyond the pre-existing VMware layer.
- **ACS-P5-03 Contiguous-allocation tell.** CE ultimap2 allocates ToPA +
  trace buffers via MmAllocateContiguousMemorySpecifyCache — large physically
  contiguous blocks are enumerable. Pass: r0hv coverage buffers (if we reuse
  PT) satisfy ACS-P3-04 pool-invisibility too.
- **ACS-P5-04 Execute-hook emulation cost (SVM-shaped).** NPT entries are
  P/W/U/NX — no R-vs-X split, so vt_3's EPT execute-only hook has no direct
  SVM port; an r0hv execute hook on this bench = NX'd NPT entry → NPF VMEXIT
  (EXITINFO1.ID/I=1 separates fetch from data faults) → per-execution
  emulation (temporarily-executable + single-step, or shadow-page swap).
  The NPF exits to r0hv, never surfaces as a guest #PF — the tell is purely
  temporal: every hooked-page execution carries a VMEXIT round-trip the
  guest's IET profile can measure. Probe: sim times identical instruction
  streams on a hooked page vs a clean page, both inside the target. Pass:
  delta keeps the hooked-path distribution inside the ACS-P5-01 nested
  baseline band — otherwise the hook granularity (page vs function, shadow
  vs single-step) is wrong for the target's hot paths and P5 hook design
  iterates until it fits the budget.

## Sim implementation notes

- Sim driver is its own unsigned test-signed module (separate cert from
  r0ce.sys so a wipe of one doesn't hide the other); sim UM prober runs as
  standard user wherever possible (that's the point of ACS-P1-01).
- Every item is automated under `tests/acsim/` with artifact-only oracles
  (JSON verdicts + raw captures, no prose) — same grading discipline as the
  eval ladder (<lab>\eval).
- Item IDs are stable; a phase ships only when `acsim run --phase P1|P3`
  reports all-green with artifacts attached.
- Bench build order (kd-gated items marked): VBox purge + cold boot (2 vCPU)
  + `r0ce-P0-baseline` snapshot → ACS-P5-01 unloaded-timing baseline
  collector (kd DETACHED — pure UM, ships as the first r0ce-cli mode) →
  kdnet (bench-vm.md §5, one reboot; required by the ACS-P1-05(b) oracle) →
  sim driver → r0ce.sys. kd-armed windows are counting-only: no throughput
  (ACS-P1-08) and no timing (ACS-P5-01/04) measurement ever runs with
  breakpoints live.
- Signing flow (operator decision 2026-12-15 — PFX export NO, private key stays
  in the isolated signing environment = the guest): host builds unsigned →
  copy binary to guest → sign IN-GUEST with PowerShell
  `Set-AuthenticodeSignature` (the LabDrv cert, thumbprint <lab-cert-thumbprint>…, is
  already in guest `LocalMachine\My` WITH its private key, and trusted via
  Root + TrustedPublisher — no signtool copy needed, no key ever crosses the
  vmx boundary, host stays keyless) → `sc create`. Applies to the sim driver
  and r0ce.sys/r0hv alike. Every driver install lands AFTER the
  `r0ce-P0-baseline` snapshot, per the no-experimental-driver-before-
  baseline gate.
