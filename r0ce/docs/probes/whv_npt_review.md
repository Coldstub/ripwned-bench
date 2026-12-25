# whv_npt.c review — against Windows Kits 10.0.26100.0 headers (2026-12-15)

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Reviewer: deepseek. No guest access used. File reviewed: `docs\probes\whv_npt.c` (as built 23:43).
Header checks: `C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um\WinHvPlatform.h`,
`WinHvPlatformDefs.h`, `shared\winerror.h`. Docs: WHvSetupPartition / WHvSetPartitionProperty /
WHvRunVirtualProcessor (learn.microsoft.com), QEMU `target/i386/whpx/whpx-all.c` (halt handling).

Line numbers below are **10.0.26100.0** (what `build-whv-npt.bat` pins via `%SDK%`). Verified in
both installed headers on this host — same content, different lines:

| symbol | 26100 | 28000 |
|---|---|---|
| `WHvSetupPartition` (WinHvPlatform.h) | :59 | :59 |
| `GpaAccessFaultExit` (Defs) | :1513 | :1536 |
| `WHvPartitionPropertyCodeProcessorCount` | :2249 | :2319 |
| `WHV_MEMORY_ACCESS_TYPE` Read / Write / Execute | :2485 / :2486 / :2487 | :2555 / :2556 / :2557 |
| exits MemoryAccess / IoPortAccess / X64Halt | :2810 / :2811 / :2816 | :2882 / :2883 / :2888 |
| `WHV_MEMORY_ACCESS_INFO` / `_CONTEXT` | :2913 / :2927 | :2985 / :2999 |

Verdict: **the prover as written cannot produce a valid PASS** — one missing API call makes every run
fail before the L2 starts, one verdict is a false-pass hole, one reuses a halted VP. Three fixes, all small.

## 1. Blocker — `WHvSetupPartition` is never called

`WinHvPlatform.h:59` exports `WHvSetupPartition(WHV_PARTITION_HANDLE)`. Docs: *"A partition needs to be
set up prior to performing any other operation on the partition after it was created, with the
exception of configuring the initial properties of the partition."* / *"sets up the partition, which
causes the actual partition to be created in the hypervisor."*

`whv_npt.c` calls `WHvCreatePartition` → `WHvSetPartitionProperty(ProcessorCount)` → `WHvCreateVirtualProcessor`.
Without setup between the two, `WHvCreateVirtualProcessor` returns `WHV_E_INVALID_PARTITION_CONFIG`
(0x80370304) and `main` goes to `out` with `ok = 0` → "VERDICT overall: FAIL". Not a measurement.

Fix (after all `WHvSetPartitionProperty` calls, before `WHvCreateVirtualProcessor`):

```c
if (!hr("setup partition", pSetup(p))) { ok = 0; goto out; }
```

## 2. False-pass hole — t3/t4 verdicts ignore the exit payload

`run()` prints `gpa=` and `membits=` but the PASS branches only test `ExitReason`. Any MemoryAccess exit
counts as PASS, including a read/write fault at the wrong address or an execute fault where a read
was expected. Header (`WinHvPlatformDefs.h:2913`, `:2483`, `:2930`):

```
WHV_MEMORY_ACCESS_INFO   { AccessType:2 (WHV_MEMORY_ACCESS_TYPE), GpaUnmapped:1, GvaValid:1, ... }
WHvMemoryAccessRead = 0, WHvMemoryAccessWrite = 1, WHvMemoryAccessExecute = 2
WHV_MEMORY_ACCESS_CONTEXT { InstructionByteCount (UINT8), Reserved[3], InstructionBytes[16],
                            AccessInfo, Gpa, Gva }
```

Required assertions (have `run()` hand back the exit context, or check in `main`):

- t3: `ExitReason == MemoryAccess && Gpa == 0x3000 && AccessType == WHvMemoryAccessRead` (optionally
  `GpaUnmapped == 1`). Print `GpaUnmapped`/`GvaValid` with the bits.
- t4: `ExitReason == MemoryAccess && Gpa == 0x2000 && AccessType == WHvMemoryAccessExecute`.
  (The berkan.fr WHP split-hook write-up shows exactly this: a page mapped read-only → an instruction
  fetch exits `WHvRunVpExitReasonMemoryAccess` with access type execute.)

Also: `run()` reads `ctx.MemoryAccess.*` for *every* exit; for X64Halt that is stale union bytes —
guard the print with `if (ctx.ExitReason == WHvRunVpExitReasonMemoryAccess)`.

## 3. Halted VP is reused for t3/t4

t1/t2 ends with `hlt` → `WHvRunVpExitReasonX64Halt` (0x8). The VP stays halted in Hyper-V; QEMU's
WHPX backend keeps `cpu->halted = true` and needs an interrupt to leave HLT ("to get out of HLT we
either have to request an interrupt or manually get it away", whpx-all.c). `setup_regs()` only
rewrites registers; the next `WHvRunVirtualProcessor` on the same VP re-exits X64Halt (t3 reports
"FAIL expected MemoryAccess") or blocks. Either way the run is not evidence.

Fix — pick one:
- cleanest: one partition per test (create → configure → setup → map → create VP → run → delete);
- or `WHvDeleteVirtualProcessor(p, 0)` + `WHvCreateVirtualProcessor(p, 0, 0)` before t3 and before t4;
- or terminate t1 with an IO-port exit (`out dx, al` → `WHvRunVpExitReasonX64IoPortAccess` = 0x2,
  a standard exit) instead of `hlt`, then continue on the same VP.

## 4. Advisory — `ExtendedVmExits.GpaAccessFaultExit`

SDK comment (`WinHvPlatformDefs.h:1513` in 26100, `:1536` in 28000): `GpaAccessFaultExit : 1; // WHvRunVpExitReasonMemoryAccess
supported for second-level page faults`. QEMU and the split-hook PoC receive MemoryAccess exits
without setting it, so it is likely default-on — but the header ties the exit class to the bit.
Before setup: query `WHvGetCapability(WHvCapabilityCodeExtendedVmExits, ...)`, print `AsUINT64`, and
if the bit is advertised set it in `WHvPartitionPropertyCodeExtendedVmExits` as well. If t3/t4 come
back as `UnrecoverableException` instead of MemoryAccess, this property is the first suspect (guest
#PF reflected with IDTR limit 0 → double fault → unrecoverable exit).

## 5. Minor

- `WHV_PARTITION_PROPERTY prop; prop.ProcessorCount = 1;` — zero-init the union (`= {0}`).
- t1's "register round-trip" is not separately observable (the load overwrites RAX). Add
  `xor eax,eax` between the two `mov`s (bytes `31 C0`) so the final RAX can only come from the
  GPA 0x2000 load.
- `hrname()` values checked against `shared\winerror.h` — correct (0x80370300/02/04/05/08/09/10/14).
- Record the capability snapshot in the run output: `WHvCapabilityCodeExtendedVmExits` AsUINT64,
  `WHvCapabilityCodeProcessorVendor`, `WHvCapabilityCodeProcessorFeatures` — so bench-vm.md §8 has a
  machine-readable artifact next to the verdict.
