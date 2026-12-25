# r0ce — ring-0 lab

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

WDM driver work and the probes built around it. Built slice by slice; the
current slice is P1 (device object + offsets guard + PING).

- `src/driver/` — `r0ce.sys`. Build with `build.bat` (VS 2026, WDK 10.0.28000.0,
  x64). The slice spec, smoke procedure and the detectable-by-design list are in
  [`src/driver/README.md`](src/driver/README.md).
- `docs/proto.h` — the frozen IOCTL wire contract. `docs/offsets.h` — kernel
  offsets derived from the target build's symbols; never hard-coded, re-derived
  per build.
- `docs/bench-vm.md` — the test VM runbook (snapshot discipline, nested virt,
  what the guest sees). `docs/ac-sim-checklist.md` — the anti-cheat-simulator
  checklist the driver work is measured against.
- `docs/probes/` — `whv_npt.c` (Windows Hypervisor Platform, nested NPT probe),
  `cpuid.c`, VMware probes and cleanup scripts, and the review notes.
- `docs/svm-npf-notes.md` — SVM/NPT notes from the probes.
- `tools/r0ce-smoke/` — the 11-case smoke client (C, builds with gcc or MSVC).
  `tools/r0ce-cli/` — the IOCTL client. `tools/deploy/sign-and-load.ps1` —
  test-sign and load inside the test VM (`-Thumb` selects your cert;
  `-NoLoad` signs only).
- `ref/symbols/` — Python that walks a PDB (`gen_offsets.py`, `layouts.py`,
  `callgraph.py`, `dbgdir.py`) to derive offsets, layouts and call graphs.
  Bring your own `ntkrnlmp.pdb` from the Microsoft symbol server; see the
  README there.

Deploy only into a test-signing VM snapshot. The P1 driver answers every
command with `STATUS_NOT_SUPPORTED` until its offsets guard passes, and it is
meant to be detected (pool tag, `DbgPrint`) until the detection work that
targets it is done.
