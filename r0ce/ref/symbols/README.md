# r0ce reference symbols — Windows 11 IoT LTSC 24H2, build 26100.10251

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Source of truth for `offsets.h` (driver + AC-sim share one header). Regenerate on any UBR change.

## Provenance

| Item | Value |
|---|---|
| `ntoskrnl_26100.10251.exe` | copied from the bench VM `C:\Windows\System32\ntoskrnl.exe` (LAB-VM) via scp, 2026-12-15 |
| sha256 | exe `179155e59720732fe7f6fe7ca7e2d2d96c5c0eee57dc545218b6de2401e65f25`, pdb `10fe83ec60e09094096ed1ee77fb851bb3dad0850d4da6144579fdef04039466` (`sha256.txt`) |
| RSDS key (exe) | GUID `21A72870B43DE2BD731DCBDAA3A5643F`, age 1, `ntkrnlmp.pdb` |
| `ntkrnlmp.pdb` | `https://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/21A72870B43DE2BD731DCBDAA3A5643F1/ntkrnlmp.pdb` (HTTP 200, 11.5 MB) |
| PDB stream age | 6 — msdl serves this file for the exe's age-1 key; GUID matches. kd/IDA resolve by the same key; IDA may warn on age, confirm before trusting a mismatch warning |
| Tooling | `llvm-pdbutil dump -publics / -types` (LLVM 23.1.1), `llvm-objdump -d` for call graphs |

Guard cross-check against the live bench VM (2026-12-15, over ssh): `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` → `CurrentBuild` 26100, `DisplayVersion` 24H2, `UBR` 0x280b (10251), `BuildLabEx` `26100.1.amd64fre.ge_release.240331-1435`; `C:\Windows\System32\ntoskrnl.exe` sha256 `179155e5…e65f25` = the staged `ntoskrnl_26100.10251.exe`. The `offsets.h` guard values (`R0CE_OFF_BUILD_NUMBER` 26100, `R0CE_OFF_BUILD_UBR` 10251) are therefore what the driver will actually see on this bench.

## Regenerate

```
python callgraph.py ntoskrnl_26100.10251.exe publics_all.txt <llvm-objdump> KeStackAttachProcess KiStackAttachProcess KiAttachProcess MmQueryVirtualMemory MiCopyVirtualMemory
python layouts.py types_all.txt _KPROCESS _KTHREAD _KAPC_STATE _KSTACK_COUNT _EPROCESS _ETHREAD _MMVAD_SHORT _MMVAD _KPCR _KUSER_SHARED_DATA > layouts_26100.10251.txt
python gen_offsets.py            # -> ../../docs/offsets.h (fails if a curated field moved)
```

`gen_offsets.py` parses `layouts_26100.10251.txt` into `docs\offsets.h` — the single
header both `r0ce.sys` and the AC-sim driver compile against. It hard-fails (exit 1)
when a curated field is absent from the dump, which is the signal that a UBR moved a
layout; never add a fallback. On a UBR change: re-dump layouts for the new build, update
the filename/SPEC, re-run, review the diff, and bump `R0CE_OFF_BUILD_UBR`.

`publics_all.txt` / `types_all.txt` are the raw pdbutil dumps (`llvm-pdbutil dump -publics`, `-types`). The `.exe` and `.pdb` are gitignored; `publics_all.txt` (4 MB) and `types_all.txt` (3.8 MB) stay out of git too.

## Attach path (disassembly + public symbols, 26100.10251)

```
KeStackAttachProcess (0x251d50)  -> KiStackAttachProcess        (0x27dd50)   [exported wrapper, 0x1c bytes]
MmQueryVirtualMemory  (0x9cc210)  -> KiStackAttachProcess        @0x9cc783    [NtQueryVirtualMemory -> MmQueryVirtualMemory]
MiCopyVirtualMemory   (0x9afae0)  -> KeStackAttachProcess        @0x9afc56, @0x9aff54
KeAttachProcess       (0x483730)  -> KiAttachProcess             (0x27f7e0)   [legacy; CE uses this]
KiStackAttachProcess / KiAttachProcess -> HvlSwitchVirtualAddressSpace (0x3cdc00)  [actual CR3 switch]
detach: KeUnstackDetachProcess -> KiUnstackDetachProcess (0x27f240)  [also called directly by MmQueryVirtualMemory / MiCopyVirtualMemory]
```

Consequences:

- A hook/counter on the **exported** `KeStackAttachProcess` misses every `ZwQueryVirtualMemory` attach (it calls `KiStackAttachProcess` directly). A counter on `KiStackAttachProcess` alone misses CE-style `KeAttachProcess`. The oracle needs **both** `nt!KiStackAttachProcess` and `nt!KiAttachProcess`.
- `MmCopyVirtualMemory` attaches internally (via `KeStackAttachProcess`) — backend-1 is visible to the same counter.
- PatchGuard is live on the bench VM (test signing does not disable it). Do not inline-patch these functions; use kernel-debugger breakpoints (PG-exempt) or an EfiMirage PG-off boot.

## Kernel-debugger oracle (kdnet transport, see `docs/bench-vm.md`)

```
r $t0=0; r $t1=0
bp nt!KiStackAttachProcess "j (@rcx = <target _EPROCESS>) 'r $t0=@$t0+1'; g"
bp nt!KiAttachProcess      "j (@rcx = <target _EPROCESS>) 'r $t0=@$t0+1'; g"
bp nt!KiUnstackDetachProcess "r $t1=@$t1+1; g"
; ... run the burst ...
? $t0    ; attaches to the target during the window — must be 0 for backend-0
? $t1    ; detaches — must pair 1:1
bc *
```

`rcx` = target `_KPROCESS` on both entry points — verify at `KeStackAttachProcess+0x9` and `MmQueryVirtualMemory+0x1d3` in IDA before relying on the filter.

## Key offsets (public PDB, 26100.10251) — full dump in `layouts_26100.10251.txt`

| Type | Field | Offset |
|---|---|---|
| `_EPROCESS` (0x840) | `Pcb` / `UniqueProcessId` / `ThreadListHead` / `ActiveThreads` / `VadRoot` / `Token` | 0x000 / 0x1d0 / 0x370 / 0x380 / 0x558 / 0x248 |
| `_KPROCESS` (0x1c8) | `DirectoryTableBase` / `ThreadListHead` / `StackCount` (volatile `_KSTACK_COUNT`, read `.Value`) | 0x028 / 0x030 / 0x108 |
| `_KTHREAD` (0x4c0) | `ApcState` (`+0x20` = `.Process`) / `Process` / `SavedApcState` / `ApcStateIndex` / `Teb` | 0x098 (0x0b8) / 0x220 / 0x258 / 0x24a / 0x0f0 |
| `_ETHREAD` (0x798) | `Tcb` / `Cid` / `ProcessFastRef` (replaces `ThreadsProcess`) | 0x000 / 0x508 / 0x790 |
| `_KAPC_STATE` (0x30) | `ApcListHead` / `Process` / `InProgressFlags` | 0x000 / 0x020 / 0x028 |
| `_MMVAD_SHORT` (0x40) | `StartingVpn` / `EndingVpn` / `StartingVpnHigh` / `EndingVpnHigh` / `PushLock` / `u` (VadFlags) | 0x018 / 0x01c / 0x020 / 0x021 / 0x028 / 0x030 |
| `_KPCR` (0x178) | `CurrentPrcb` | 0x020 |

`ETHREAD.ThreadsProcess` does not exist on this build. Attach predicate: `KTHREAD.ApcState.Process (0xb8) != KTHREAD.Process (0x220)`.

## Files

- `dbgdir.py` — debug-directory parser (debug dir entries print garbage on this image; the RSDS `find` in the session log is what produced the key)
- `callgraph.py` + `callgraph_attach.txt` / `callgraph_attach2.txt` — call targets of the attach path
- `layouts.py` + `layouts_26100.10251.txt` — field offsets (incl. `_KUSER_SHARED_DATA` for the build guard: `NtBuildNumber` 0x260, `KdDebuggerEnabled` 0x2d4)
- `gen_offsets.py` → `../../docs/offsets.h` — generated C header (48 offsets, 10 types; build/UBR keyed; provenance hashes embedded)
- `publics_all.txt`, `types_all.txt` — raw pdbutil dumps
- `pdb-key.txt` — the msdl key
