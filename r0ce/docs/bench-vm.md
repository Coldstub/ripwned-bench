# r0ce bench — verified VM + host facts

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Probed live 2026-12-15 from the host (<bench-ip>, VMnet8). Every value below is
tool output, not recall. Re-run `docs\probes\vmprobe.ps1` after any VM change.

## 1. Test VM

| Fact | Value | How verified |
|---|---|---|
| Access | `ssh <vm-user>@<lab-vm-ip>` (password in lab notes). ICMP is firewalled — `ping` is NOT a liveness test; sshd answering is. | `ssh` BatchMode → "Permission denied (…password)" = alive |
| ssh from git-bash | `SSH_ASKPASS_REQUIRE=force SSH_ASKPASS=<script echoing pw> DISPLAY=:0 ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no …` | works |
| Remote commands | `powershell -NoProfile -NonInteractive -EncodedCommand <UTF-16LE b64>`; build the b64 from a `.ps1` file, never inline (registry paths break inline python) | works |
| Guest | `LAB-VM`, Windows 11 IoT Enterprise LTSC 24H2, build **26100.10251**, x64 | `Win32_OperatingSystem`, `UBR` |
| Hypervisor | VMware Workstation, `virtualHW.version = 21`, `firmware = "efi"` | `.vmx` |
| VM files | `<vm-dir>\Windows 11 x64.vmx`; host tools `D:\vm-ware\vmrun.exe`, `D:\vm-ware\vmware.exe` | `Get-Process vmware` |
| vCPU / RAM | vmx: `numvcpus = 2`, `memsize = 4096`. Guest **currently sees 1 core / 1 LP** — it was resumed from a suspend (`.vmss` 2026-11-28); a cold boot restores 2. | `Win32_Processor`, `.vmx` |
| CPU exposed to guest | AMD Ryzen 9 (Zen 4) (host part, Zen 4) | `Win32_Processor.Name` |
| Nested virtualization | `vhv.enable = "TRUE"` in vmx; guest reports `VirtualizationFirmwareEnabled=True`, `SLAT=True`. On an AMD host this exposes **AMD-V/SVM + NPT**, not VT-x/EPT. | `.vmx`, `Win32_Processor` |
| Hypervisor bit in guest | `HypervisorPresent=True` — guest already runs under one hypervisor layer; CPUID.1:ECX[31] is set before we load anything. | `Win32_ComputerSystem` |
| Secure Boot | OFF (`UEFISecureBootEnabled=0`, `Confirm-SecureBootUEFI` → False, no `uefi.secureBoot.enabled` key) | registry + cmdlet |
| Test signing | ON (`bcdedit /enum {current}` → `testsigning Yes`) | bcdedit |
| VBS / HVCI | `VBS=0`, no CI service running, `CIEnforcement=2` | `Win32_DeviceGuard` |
| Defender | AV enabled, real-time on, tamper-protected | `Get-MpComputerStatus` |
| Kernel debugger | **None configured.** `debugtype Local`, no debug port, `Win32_SerialPort` empty, no `kdnet.exe` in guest | `bcdedit /dbgsettings` |
| Existing snapshots | `Windows 11 x64-Snapshot1.vmsn` (2026-10-23). Snapshotting works. | `<vm-dir>\` |
| Tools in guest | `C:\tools\ncat\ncat.exe` present. No SDK/WDK in guest (correct — builds happen on host). | `Test-Path` |
| Network | e1000 `Intel 82574L` = <lab-vm-ip> (VMnet8 NAT). Host side of that network: **<bench-ip>**. | `ipconfig`, guest NIC list |

## 2. Confounders to clean before any baseline is recorded

1. **VirtualBox 6.0.14 guest additions still installed and RUNNING inside the VMware
   guest**: `VBoxDrv`, `VBoxNetAdp`, `VBoxNetLwf`, `VBoxUSBMon` (all `Running`,
   `C:\WINDOWS\system32\DRIVERS\VBox*.sys`) plus a `VirtualBox Host-Only Ethernet
   Adapter` at <host-only-ip>. These add four third-party kernel drivers to every
   module-enumeration and pool-tag baseline, and `VBoxDrv.sys` is itself a known
   BYOVD-class driver. Uninstall from `HKLM\…\Uninstall\Oracle VM VirtualBox 6.0.14`,
   confirm `Get-CimInstance Win32_SystemDriver | ? Name -match '^VBox'` is empty, reboot.
2. **Unknown trusted root**: `Pikachu Test CA RSA` / `Pikachu Public Test Root`
   (C=CN, `testca@certs.us.kg`) sits in the guest's `LocalMachine\Root` **and**
   `TrustedPublisher`. Anything signed by that CA loads as trusted code in this VM.
   Provenance unknown — identify it or remove it before the VM is used for AC-sim.
3. **Stale suspend state** (`Windows 11 x64-bd03b953.vmss`, 2026-11-28). Do a cold
   reboot so the vmx's 2 vCPU apply and bcdedit changes take effect, then take a
   fresh snapshot `r0ce-P0-baseline`.

## 3. Signing path (already in place)

- Guest `LocalMachine\My` holds `CN=LabDrv Test Signing`, thumbprint
  `<lab-cert-thumbprint>`, **private key present**, not after 2031-11-15.
  The same cert is in the guest's `Root` + `TrustedPublisher`.
- No `.pfx` for it exists on the host (searched Desktop / Documents / <lab> /
  <cheat-engine-install>). Signing therefore currently has to happen **inside the VM**, or the
  pfx must be exported once from the VM (password-protected, stored outside git) so the
  host `build.bat` can sign with `signtool /sha1 <lab-cert-thumbprint>… /f <pfx>`.
- Microsoft testing roots (`Microsoft Test Root Authority`, `…Testing Root CA 2010/2017`)
  are also trusted in the guest.

## 4. Host toolchain (verified)

| Item | Value |
|---|---|
| Visual Studio | `<vs-install>` — MSVC toolsets `14.51.36231` (VS 2026, v18) and `14.29.30133`; `VC\Auxiliary\Build\vcvars64.bat` present |
| Windows Kits `Include` | `10.0.26100.0` → `cppwinrt shared ucrt um winrt` only — **no `km`** (SDK without WDK). `10.0.28000.0` → has `km` (WDK). |
| Windows Kits `bin` | `10.0.26100.0` and `10.0.28000.0` (inf2cat, signtool, stampinf) |
| Consequence | `r0ce.sys` compiles against the **28000 km headers**; target OS is 26100.10251. Pin `NTDDI_VERSION`/`_WIN32_WINNT` for behavior macros; do not assume 28000-only exports exist on 26100 (check against a 26100 `ntoskrnl.exe` export list before using anything new). |
| C11 linters | gcc 16.2.0 (MinGW), clang 23.1.1 — `docs/proto.h` passes `-std=c11 -Wall -Wextra -Werror` on both (re-verified today) |
| ntoskrnl PDB | **Staged 2026-12-15 in `ref\symbols\`** (exe copied from the guest, `ntkrnlmp.pdb` pulled from msdl by RSDS key `21A72870B43DE2BD731DCBDAA3A5643F1`, public-PDB layouts for `_KPROCESS/_KTHREAD/_EPROCESS/_ETHREAD/_MMVAD_SHORT/_KPCR` in `layouts_26100.10251.txt`, attach-path call graph in `callgraph_attach*.txt`, provenance in `ref\symbols\README.md`). Regenerate after any cumulative update changes the UBR; key `offsets.h` on `NtBuildNumber` **and** UBR; the driver's startup read-back self-check stays the real gate. |

## 5. Kernel debug transport (to set up, needs one reboot)

Primary — kdnet over VMnet8 (no VM power-off needed, faster):

```bat
:: in the guest (elevated)
bcdedit /debug on
bcdedit /dbgsettings net hostip:<bench-ip> port:50000 key=1.2.3.4
bcdedit /dbgsettings          :: must print exactly hostip <bench-ip>, port 50000, key 1.2.3.4
:: reboot
```

```powershell
# on the host (elevated), once
New-NetFirewallRule -DisplayName "KDNET 50000" -Direction Inbound -Protocol UDP -LocalPort 50000 -Action Allow
windbg -k net:port=50000,key=1.2.3.4      :: or kd.exe from 10.0.28000.0\Debuggers
```

Expected: `Kernel Debugger connection established` within ~30 s of guest boot, `0: kd>` prompt.
If the e1000 NIC is not auto-detected: `bcdedit /set {dbgsettings} busparams 0.3.0` (read the
PCI slot from the `.vmx` `ethernet0.pciSlotNumber`).

Fallback — VMware named-pipe serial (needs the VM powered off to add the port):

```
vmx:  serial0.present = "TRUE"
      serial0.fileType = "pipe"
      serial0.pipe.endPoint = "server"
      serial0.fileName = "\\.\pipe\com_r0ce"
guest: bcdedit /dbgsettings serial debugport:1 baudrate:115200
host:  windbg -k com:pipe,port=\\.\pipe\com_r0ce,resets=0,reconnect
```

Expected: same connection banner; `!irp <addr> 1` header shows `Mdl=` vs `System buffer=` per method.

Snapshot rule: `vmrun -T ws snapshot "<vm-dir>\Windows 11 x64.vmx" r0ce-pre-kd` before the
bcdedit change; restore rather than repair if the guest will not boot with debugging on.

## 6. What this bench can and cannot prove

- **P1–P4 (WDM driver, no hypervisor)**: fully testable here. Testsigning on, SB off,
  VBS off, Defender on — the honest baseline for ACS-P1-11.
- **P5 (ring -1)**: testable **nested**, on **AMD-V/SVM**. `vt_driver_src` is Intel-only
  (24 source files with `__vmx_on`/`__invept`/`__invvpid`, zero `vmrun`/`VMCB`/`vm_hsave`);
  CE's `dbvm/` carries both ISAs (11 Intel files, 8 AMD). The bench cannot exercise
  VT-x/EPT code at all; an Intel host is required for that path.
- **Timing baselines**: the guest already sits under VMware, so its TSC is virtualized
  and offset before `r0hv` loads. "Bare-metal distribution" for ACS-P5-01 does not exist
  on this bench; the only valid baseline is *same VM, r0hv not loaded*, and a true
  bare-metal pass needs a physical machine.
- **Secure Boot path (EfiMirage)**: the VM is UEFI with SB off, so EfiMirage's
  Secure-Boot *state emulation* can be exercised, but the firmware is not enforcing
  anything — a pass proves "runs while Windows reports SB on", not "runs under real SB".

## 7. Nested AMD-V/SVM — what the guest actually has (probed 2026-12-15)

Probe: `docs\probes\cpuid.c` (static MinGW build, copied to the guest's `C:\tools\`, run over
ssh). Raw output: `docs\probes\cpuid_host.txt` (bare metal) and
`docs\probes\cpuid_guest_nested_2026-12-15.txt` (guest). Re-run after any VMX change.

| | Host (bare metal Zen 4) | Guest (nested under VMware) | Consequence for r0hv / P5 |
|---|---|---|---|
| `0x80000001:ECX[2]` SVM | 1 | 1 | nested SVM is live in the guest |
| `0x8000000A:EDX` | `1EBFBCFF` | `000A00ED` | masked subset below |
| NP (bit 0) | 1 | 1 | **advertised, not verified** — CPUID is unprivileged and proves nothing about a nested VMRUN; see §8 |
| NRIPS (bit 3) | 1 | 1 | nRIP saved on VMEXIT |
| FlushByASID (bit 6) | 1 | 1 | ASID flush available |
| DecodeAssist (bit 7) | 1 | 1 | VMCB guest-instruction-bytes valid — NPF handler need not re-fetch |
| VMCBCleanB (bit 5) | 1 | 1 | |
| GMET (bit 17) | 1 | 1 | |
| SSSCheck (bit 19) | 1 | 1 | supervisor shadow-stack restrictions; not used by r0hv |
| LBRV (bit 1) | 1 | **0** | no LBR virtualisation |
| TSCRate (bit 4) | 1 | **0** | no TSC *scaling*; VMCB TSC_OFFSET still exists (offset only) |
| PauseFilter / PauseFilterThreshold (10/12) | 1 | **0** | no pause-loop exiting |
| V_VMSAVE_VMLOAD (15) | 1 | **0** | VMLOAD/VMSAVE only via VMRUN-side state |
| vGIF (16) | 1 | **0** | genuine VMware mask (silicon has it); GIF managed with CLGI/STGI + V_INTR_MASKING |
| X2AVIC (18) / VNMI (25) | 1 | **0** | genuine VMware masks (silicon has both); no x2APIC virtualisation, no virtual NMI |
| `0x8000000A:EBX` NASID | `0x8000` (32768) | **`0x40` (64)** | r0hv has 64 ASIDs to allocate |
| `0x6:ECX[0]` APERF/MPERF | 1 | **0** | APERF variant of ACS-P5-01 is **untestable here** (not deferred) |
| `0x80000020/22` ext PMU | present (`EBX 1E` / `84106`) | **0** | no extended performance counters in the guest |
| `0x80000007:EDX` | `6799` | `0100` | TSC invariant only |
| `0x40000000` hypervisor vendor | — | `VMwareVMware` | VMware hypervisor leaf present |
| `0x40000010` | — | `EAX 0026134E` `EBX 000101D0` | EAX = 2,494,286 kHz = guest TSC rate (matches `MaxClock 2495`); EBX uninterpreted |
| Brand | `AMD Ryzen 9 (Zen 4) with Radeon Graphics` | identical string | brand is passed through — not a detection vector |

Rules that follow: P5 gates are differential against *this* VM with r0hv unloaded; TSC work is
offset-only; single-step is RFLAGS.TF + #DB intercept (no MTF on AMD); execute hooks are NX'd
NPT entries with EXITINFO1.ID set, never EPT execute-only.

Independent cross-check (2026-12-16, post VBox purge, boot 17:10:32, 2 vCPUs, kd NOT attached):
`tools\r0ce-cli\r0ce-cli.exe cap` decodes the same `0x000a00ed` / NASID 64 / NP advertised —
artifact `tools\r0ce-cli\results\guest-prewhv-2026-12-16.txt`. The same run is the unloaded
ACS-P5-01 baseline: `r0ce-cli time 1000 1` → **~1,276–1,336 TSC ticks per `cpuid(0,0)` exit to L0**
over two runs (medians 1,266 and 1,314; ~0.5 µs at the guest's ~2.53 GHz TSC) against ~150
ticks on the bare-metal host — an 8.5–8.9× exit-cost ratio that is the number r0hv's own exit
path is measured against. Run-to-run drift of ~5% between back-to-back runs is the floor for any
"loaded vs unloaded" timing claim.

## 8. Nested NPT verification — WHV prover (built 2026-12-15, run PENDING the operator's approval)

Status 2026-12-16: the operator approved the probe + WHV round trip. VBox purge **complete** after the
17:10 reboot (no product, no service, no driver file, only `Ethernet0`); pre-WHP artifacts taken
(§7 cross-check). Guest restarts work from the bench runtime over ssh. **Snapshot is the
one blocked step**: the vmx is partially encrypted (`vmx.encryptionType = "partial"`,
`encryptedVM.guid` present), so `vmrun` answers "A password is required for this operation" for
`listSnapshots`/`snapshot`/`revertToSnapshot` unless given `-vp <password>`; the VMware GUI
(pid visible in `tasklist`) already holds the VM unlocked. Either the operator supplies the password via
a gitignored file (then every snapshot/revert is scriptable) or takes `r0ce-pre-whv` and later
`r0ce-P0-baseline` in the GUI (VM → Snapshot → Take Snapshot). No WHV step runs before the
safety snapshot exists.

the operator's gate: "Do not assume AMD-V exposure implies full NPT availability." CPUID bit NP=1 only
says VMware advertises the feature. The functional test must exercise an L1 hypervisor using NPT
under VMware, and it must not deploy an experimental driver before the baseline snapshot.

Method: enable the **Windows Hypervisor Platform** feature in the guest (Microsoft's own L1
hypervisor; Windows 11 Client Hyper-V requires SLAT and has no shadow-page-table fallback), then
run `docs\probes\whv_npt.exe` — pure user-mode `WinHvPlatform.dll` calls, no driver:

| Step | Action | Pass means (asserted on the payload, never on the exit reason alone) |
|---|---|---|
| t1/t2 | L2 executes `mov eax, MAGIC; xor eax,eax; mov eax,[GPA 0x2000]; out 0x3F8,al` where the host wrote MAGIC into the mapped backing page | exit = `X64IoPortAccess`, rip = `0x1011`, rax == MAGIC — the L2 load went through a GPA→HPA translation: NPT is in use |
| t3 | L2 executes `mov eax,[GPA 0x3000]` (never mapped) | exit = `MemoryAccess`, `Gpa == 0x3000`, `AccessType == Read` — the nested page tables enforce the partition's GPA map |
| t4 | L2 fetches from a page mapped RW (no execute) | exit = `MemoryAccess`, `Gpa == 0x2000`, `AccessType == Execute` — NPT permissions are honoured |

Each test gets a fresh partition (`WHvCreatePartition` → `ProcessorCount` → `GpaAccessFaultExit` if
advertised → `WHvSetupPartition` → `WHvCreateVirtualProcessor` → five `WHvMapGpaRange` calls), so
no test inherits a previous VP's state. The artifact must also carry the capability snapshot the
prover prints first (`HypervisorPresent`, `ExtendedVmExits`, `ProcessorVendor`, `ProcessorFeatures`);
"WHV-proven" requires all of it — see `whv_npt_review.md` for the defect list this layout closes
(missing `WHvSetupPartition`, payload-blind verdicts, halted-VP reuse).

Build: `MSYS_NO_PATHCONV=1 cmd /c "<lab>\labs\r0ce\docs\probes\build-whv-npt.bat"` (MSVC,
26100 SDK headers; `WHvPartitionPropertyCodeProcessorCount = 0x1fff` on this SDK — the pre-1903
value `0x1` is wrong). Host negative run: `cap HypervisorPresent: value=0` → exit 3 — it returns
before any partition code, so a clean host run is **not** evidence the prover works; only the
guest run's payload is. Exit 0 only when all three tests pass on their assertions.

What it proves: nested NPT works for an L1 hypervisor's own VMCB under this VMware build on this
host — it eliminates the "advertised but nesting broken" rung of the ACS-P5-00 ladder, nothing
else. Rungs 1–4 (#UD, #GP on VMCB address/CPL, #GP(0) on SVME before `VM_HSAVE_PA`,
`VMEXIT_INVALID` = -1 consistency failures) stay owned by r0hv's first boot; note `0x77` is
`VMEXIT_PAUSE`, not the invalid-VMCB code. Recorded verdict is three-state: `WHV-proven` /
`advertised-only` / `unsupported` — and `unsupported` halts P5 and escalates to the operator as a hardware
decision rather than being re-planned silently.

Guest cost and revert: `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -All`
+ one reboot; afterwards `Disable-WindowsOptionalFeature ... -All`, `bcdedit /set hypervisorlaunchtype off`,
reboot, re-verify `HypervisorPresent=True` (that is VMware), VBS=0, HVCI off, Defender RTP on,
then take the clean baseline snapshot **last**. Safety snapshot before enabling. If the operator declines,
NPT records as `advertised-only` and r0hv's first VMRUN inherits that ambiguity by explicit record.
