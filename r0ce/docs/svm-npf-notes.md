# SVM NPF / EXITINFO1 — verified bit table for the P5 execute hook (ACS-P5-04)

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Checked 2026-12-15 against implementations, not memory:

- FreeBSD `sys/amd64/vmm/amd/vmcb.h` — `VMCB_NPF_INFO1_*` block ("APM vol2 Appendix C").
- Linux `arch/x86/include/asm/kvm_host.h` `PFERR_*` and `arch/x86/kvm/svm/svm.c` — KVM feeds
  `exit_info_1` straight into the #PF error-code path (`error_code & PFERR_FETCH_MASK`).
- AMD APM vol 2: SVM exit code **0x400 = NPF**; EXITINFO1 = fault error code,
  EXITINFO2 = faulting guest-physical address. `nRIP` (next RIP) is in the VMCB control
  area when CPUID 0x8000_000A:EDX[3] NRIPS is set.

| bit | FreeBSD name | Linux PFERR name | meaning |
|----:|--------------|------------------|---------|
| 0 | `VMCB_NPF_INFO1_P` | `PFERR_PRESENT_MASK` | nested page present (an NX fault reads P=1) |
| 1 | `VMCB_NPF_INFO1_W` | `PFERR_WRITE_MASK` | access was a write |
| 2 | `VMCB_NPF_INFO1_U` | `PFERR_USER_MASK` | access was user-mode |
| 3 | `VMCB_NPF_INFO1_RSV` | `PFERR_RSVD_MASK` | reserved NPT bits set (broken NPT) |
| 4 | `VMCB_NPF_INFO1_ID` | `PFERR_FETCH_MASK` | **code read / instruction fetch** |
| 32 | `VMCB_NPF_INFO1_GPA` | `PFERR_GUEST_FINAL_MASK` | stage marker (names differ by source; not in the predicate) |
| 33 | `VMCB_NPF_INFO1_GPT` | `PFERR_GUEST_PAGE_MASK` | fault happened during a guest page-table walk |

## r0hv NPF handler predicate (execute hook on an NX'd NPT entry)

```
exitcode == 0x400 (NPF)
EXITINFO1 == P | ID           (P=1, ID=1, W=0, GPT=0, RSVD=0, U don't-care)
    -> hook hit on the page covering EXITINFO2; guest RIP = VMCB state-save RIP.

P=0   (bit 0 clear) -> real not-present NPT hole; NOT a hook hit, do not emulate
W=1   (bit 1)       -> write path (NPT write-protect hook), not the exec hook
GPT=1 (bit 33)      -> fault happened walking guest page tables; never a hook hit
RSVD=1(bit 3)       -> our NPT is inconsistent; log/bugcheck, do not emulate
```

- EXITINFO2 = faulting GPA → selects the hooked page mapping.
- Guest instruction bytes: AMD DecodeAssist puts them (plus length) in the VMCB control
  area for NPF; **probe CPUID 0x8000_000A:EDX[7] in the nested guest first** (also [0] NP,
  [3] NRIPS, [15] V_VMSAVE_VMLOAD, [16] vGIF, [17] GMET — all VMware-nested dependent).
- NPF is a VMEXIT: it never surfaces as a guest #PF, CR2 and the guest #PF handler are
  untouched. The only guest-visible tell is temporal (VMEXIT round-trip cost).

## Emulation tells for the P5 hook design

- AMD has no MTF (that is Intel EPT). Single-step = RFLAGS.TF + VMCB intercept on #DB
  (vector 1). TF is guest-visible to RFLAGS readers: `pushfq` pushes TF=1, `popfq` can
  clear it — decode/skip those in the handler or accept the tell.
- Interrupt/NMI delivery can land at the single-step boundary: re-arm NX before resume.
- Instruction spanning two pages: the fault lands on whichever page is still NX;
  EXITINFO2 tells you which; the other page's fetch may already have completed.
