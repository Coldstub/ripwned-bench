# syscall_table_dump.py — hand verification checklist

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

**Status of the reference numbers in this checklist:** `unverified` — every "expected" line below
was captured by the author on 2026-12-26 on two machines (host Windows 10 19045, VM Windows 11
26100.10251) with `syscall_table_dump.py` 1.0.1. Treat each as a target to compare against, not as
proof. A second engineer who runs §1–§6 on either machine and fills §7 upgrades the two parked
tables in this directory from `unverified` to `verified` (edit `README.md`).

Revision 2026-12-26 (third cut: host_build line, the twenty changed names, the 0x168770 read; earlier: second cut: corrected after an independent review run of §1–§6 on the host —
§1.3 reads the fixed-file-info version the tool reports, §4.1/§4.3 expected blocks are the full
32-byte reads, §4.4's expected line is the VM run, figure 1's caption names the export at +0x20
(`NtQueryEvent`), figure 6's legend carries the VM image's own numbers, and the shared-page address
in §4.3 and figure 3 reads `7FFE0014h`.

Case `LAB-LOVELETTER-C2`. Tool: `labs\loveletter\tools\syscall_table_dump.py` (same file in the
subscriber and public trees, plus two watermark comment lines).

Every item: run the command (host PowerShell or VM cmd, console or ssh), compare with the
**expected** line, and where the item says **Screenshot.** capture the window with the output
visible. On a different Windows build the numbers change and the shape of the output does not —
record the OS build, the ntdll file version and the sha256 from the table header with every run.

Figures: `figures\fig1.png` … `fig6.png` were rendered from the bytes of the two images and from
the captured sessions quoted here (author's generator, 2026-12-26). They explain what to look at;
the evidence is the output of the commands you run. The VM session behind figure 5 is kept beside
it as `figures\fig5_vm_session.txt` (the ssh address is masked).

## 0. Rules

- **0.1** The tool is read-only: it parses a DLL file and writes a CSV or JSON. It never loads the
  image and executes nothing from it, so it needs no snapshot. Anything else you run on the VM
  still follows the lab rule: snapshot before, revert after.
- **0.2** Hash on sight. `Get-FileHash -Algorithm SHA256 <file>` on the host, `certutil -hashfile
  <file> SHA256` on the VM. The table header carries the image hash itself (`# sha256:` line) —
  compare it with the hash you computed by hand (§3.1, §3.2).
- **0.3** Exit codes: `0` ok, `1` bad input (missing file, 32-bit image, junk file, wrong command
  line), `2` analysis error, `3` validation failure (self-check failed, or `--compare` found
  differences). Display: `$LASTEXITCODE` in PowerShell, `echo %ERRORLEVEL%` in cmd, `echo $?` in
  bash — each on its own line, after the command.
- **0.4** Needs Python 3.9 or newer; tested with 3.14.9 (host) and the 3.12.8 embeddable package
  (VM, `C:\tools\py\python.exe`, no installer). Recipe for the embeddable package:
  `loveletter-lab/references/vm-testing.md`.
- **0.5** "Host" below means Windows 10 19045 with ntdll 10.0.19041.6456; "VM" means the malware
  VM, Windows 11 10.0.26100.10251 with ntdll 10.0.26100.10248. Both are lab machines.

## 1. Before you start — inputs

- **1.1** `Get-FileHash -Algorithm SHA256 .\syscall_table_dump.py` → lab copy
  `31AADFA5AC8C233F9B41EB1F301CDE3B962C8C9AFEFA4873EFC13F32C54598A8` (594 lines). The subscriber and
  public copies carry the two watermark lines and hash
  `3801DBD5F9C834739282578C378636EA4C92206F199E3F23AC04D6440B4995D4` (596 lines). Either is fine; a
  third value means the file is not the one this checklist describes.
- **1.2** `python --version` → `Python 3.14.9` on the host; `Python 3.12.8` on the VM.
- **1.3** Host: `Get-FileHash -Algorithm SHA256 C:\Windows\System32\ntdll.dll` →
  `36B1A62E4BF6BF7D68458FFF6E8A33B39F6527EC6A46E55ECDD12CDE83894C8D`. The file version the tool
  reports is the fixed-file-info value; read it the same way:

  ```powershell
  $v = (Get-Item C:\Windows\System32\ntdll.dll).VersionInfo
  '{0}.{1}.{2}.{3}' -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart
  ```

  → `10.0.19041.6456`, the value in the `# file_version:` header line (§3.1). Do **not** use
  `.VersionInfo.FileVersion` on this image: it reads the string table and prints
  `10.0.19041.4842 (WinBuild.160101.0800)` — a different field, not a tampered file. On the 24H2
  image the two fields agree (`10.0.26100.10248`). On your build the values differ; record them.
- **1.4** VM: `certutil -hashfile C:\Windows\System32\ntdll.dll SHA256` →
  `7506e16aad8457c41b51983d98eb7fedf58b3f9a0cf006bc4702d83637adf0e6`; `ver` →
  `Microsoft Windows [Version 10.0.26100.10251]`. **Screenshot.**

## 2. Self-test

- **2.1** Host, from `labs\loveletter\tools`: `python .\syscall_table_dump.py --self-test` →
  `self-test: 14/14 passed`; `$LASTEXITCODE` → `0`. **Screenshot.**
- **2.2** VM, from `C:\tools`: `py\python.exe syscall_table_dump.py --self-test` →
  `self-test: 14/14 passed`. Over ssh the same check is one line:
  `py\python.exe syscall_table_dump.py --self-test && echo SELFTEST_EXIT_0` → the last line printed
  is `SELFTEST_EXIT_0`. **Screenshot.** Figure 5 shows this run with the output annotated.

![Figure 5 — the VM run over ssh, annotated](figures/fig5.png)

## 3. Dump the live image

- **3.1** Host: `python .\syscall_table_dump.py C:\Windows\System32\ntdll.dll -o $env:TEMP\host_ntdll.csv`
  → no table on stdout, `$LASTEXITCODE` → `0`. Then `Get-Content $env:TEMP\host_ntdll.csv -TotalCount 12`:

  ```
  # image: ntdll.dll
  # size: 2029496
  # sha256: 36b1a62e4bf6bf7d68458fff6e8a33b39f6527ec6a46e55ecdd12cde83894c8d
  # pe_timestamp_utc: 2037-05-28T19:24:13+00:00
  # file_version: 10.0.19041.6456
  # host_build: 10.0.19045
  # tool: syscall_table_dump.py 1.0.1
  # python: 3.14.9
  # generated_utc: 2026-12-26T03:42:05+00:00
  # counts: nt=478, zw=473, stub=944, shared=2, order=0, function=5, forwarder=0
  # self_check: ok
  Name,SSN,SSNHex,RVA,Source,Stub
  ```

  The `sha256` line must equal the hash from §1.3 and `self_check: ok` must be present.
  `pe_timestamp_utc` reads 2037 on this image and 1998 on the 24H2 image: Windows 10/11 binaries
  carry reproducible-build stamps, not a clock — neither value means tampering. The
  `generated_utc` line and the Python version differ on your run. **Screenshot.** Figure 4 explains
  every header field.

![Figure 4 — anatomy of a dumped table](figures/fig4.png)

- **3.2** VM: `py\python.exe syscall_table_dump.py C:\Windows\System32\ntdll.dll -o C:\tools\vm_ntdll.csv`,
  then `findstr /b "#" C:\tools\vm_ntdll.csv`:

  ```
  # image: ntdll.dll
  # size: 2575072
  # sha256: 7506e16aad8457c41b51983d98eb7fedf58b3f9a0cf006bc4702d83637adf0e6
  # pe_timestamp_utc: 1998-11-02T06:09:52+00:00
  # file_version: 10.0.26100.10248
  # host_build: 10.0.26100
  # tool: syscall_table_dump.py 1.0.1
  # python: 3.12.8
  # generated_utc: 2026-12-26T03:42:06+00:00
  # counts: nt=495, zw=490, stub=978, shared=2, order=0, function=5, forwarder=0
  # self_check: ok
  ```

  `host_build` is the running system's version as the tool formats it, `major.minor.build`:
  the VM's `ver` prints `10.0.26100.10251`, this line reads `10.0.26100`. `generated_utc` is
  the run's time. Every other line must match yours.

  `sha256` equals the `certutil` value from §1.4; `self_check: ok`. **Screenshot.**

- **3.3** Row counts without `--all`: host `(Get-Content $env:TEMP\host_ntdll.csv | Select-String '^Nt').Count`
  → `478`, `'^Zw'` → `0`; VM, in cmd: `findstr /b "Nt" C:\tools\vm_ntdll.csv | find /c /v ""` → `495`
  (author's run on the VM's cmd, 2026-12-26). With `--all` the host table has `951` rows (478 Nt +
  473 Zw), the VM table `985` (495 + 490). Type the cmd line in a cmd window on the VM: from
  git-bash on the host, `find` resolves to GNU find and the line cannot be proven.
- **3.4** A known row. Host: `Select-String -Path $env:TEMP\host_ntdll.csv -Pattern '^NtCreateFile,'` →

  ```
  NtCreateFile,85,0x0055,0x9e030,stub,4c8bd1b855000000f604250803fe7f0175030f05c3cd2ec3
  ```

  VM: `findstr /b "NtManageWobTicket" C:\tools\vm_ntdll.csv` →

  ```
  NtManageWobTicket,284,0x011c,0x168750,stub,4c8bd1b81c010000f604250803fe7f0175030f05c3cd2ec3
  ```

  **Screenshot.**

## 4. Read the bytes by hand

The point of this phase: confirm by eye that the number in the table is the number in the file.
File offset = export RVA − 0x1000 (section VA) + 0x400 (raw pointer) on the 22H2 host image; on
the 24H2 image the code sections are mapped 1:1, so file offset = RVA there.

One Windows PowerShell 5.1 function serves every item below (`Format-Hex` there has no `-Offset`).
Define it once in the console; it prints the offset, a colon, then `Count` bytes:

```powershell
function Read-Hex([string]$Path, [long]$Offset, [int]$Count) {
    $fs = [IO.File]::OpenRead($Path)
    try {
        [void]$fs.Seek($Offset, 'Begin')
        $b = New-Object byte[] $Count
        $n = $fs.Read($b, 0, $Count)
    }
    finally {
        $fs.Close()
    }
    '{0:x}: {1}' -f $Offset, (($b[0..($n - 1)] | ForEach-Object { $_.ToString('x2') }) -join ' ')
}
```

- **4.1** Host, `NtCreateFile` at file offset `0x9d430` (RVA 0x9e030). Any hex editor (HxD: Ctrl+G,
  hexadecimal, `9D430`) or `Read-Hex C:\Windows\System32\ntdll.dll 0x9d430 48`:

  ```
  9d430: 4c 8b d1 b8 55 00 00 00 f6 04 25 08 03 fe 7f 01 75 03 0f 05 c3 cd 2e c3 0f 1f 84 00 00 00 00 00 4c 8b d1 b8 56 00 00 00 f6 04 25 08 03 fe 7f 01
  ```

  `55 00 00 00` at +4 is the syscall number, little-endian 0x55 = 85 — the SSN in the row of §3.4.
  The next stub starts at +0x20 (`4c 8b d1 b8 56 00 00 00`): that is `NtQueryEvent`, SSN 0x56 = 86,
  one slot higher and one number higher. **Screenshot** of the hex editor or the console. Figure 1
  annotates the same bytes.

![Figure 1 — what a syscall stub looks like on disk](figures/fig1.png)

- **4.2** Address order is the number. `Read-Hex C:\Windows\System32\ntdll.dll 0x9c990 8` →

  ```
  9c990: 4c 8b d1 b8 00 00 00 00
  ```

  and `Read-Hex C:\Windows\System32\ntdll.dll 0x9c9b0 8` →

  ```
  9c9b0: 4c 8b d1 b8 01 00 00 00
  ```

  `NtAccessCheck` (position 0) and the next slot (position 1); the slot stride is `0x20`. On this
  build `ZwAccessCheck` has the same RVA `0x9d590` as `NtAccessCheck` — the Zw exports alias the
  Nt stubs. **Screenshot.** Figure 2 lists the first four slots with their offsets.

![Figure 2 — address order is the syscall number](figures/fig2.png)

- **4.3** An export that is not a stub: `NtQuerySystemTime` at `0x9d4d0`.
  `Read-Hex C:\Windows\System32\ntdll.dll 0x9d4d0 32` →

  ```
  9d4d0: e9 ab 8e fd ff 66 66 66 0f 1f 84 00 00 00 00 00 4c 8b d1 b8 5b 00 00 00 f6 04 25 08 03 fe 7f 01
  ```

  `e9 ab 8e fd ff` is a `jmp rel32`: the next instruction is at RVA 0x9e0d5, and 0xfffd8eab read as
  a signed 32-bit value is −0x27155, so the target is RVA 0x76f80 = file offset `0x76380`.
  `Read-Hex C:\Windows\System32\ntdll.dll 0x76380 32` →

  ```
  76380: 48 8b 04 25 14 00 fe 7f 48 89 01 eb 02 eb 02 33 c0 c3 cc cc cc cc cc cc cc cc cc cc cc cc cc cc
  ```

  `mov rax, [7FFE0014h]` reads `KUSER_SHARED_DATA.SystemTime` (7FFE0000h + 0x14); there is no
  `syscall` and no `int 2Eh`. That is the `shared` source label (two rows on each image). The 11
  bytes after the `jmp` are a prefixed multi-byte NOP, and the next stub starts at +0x10:
  `4c 8b d1 b8 5b 00 00 00` is `NtWaitForMultipleObjects`, SSN 0x5b — its number belongs to that
  export, so a decoder that skips the `jmp` reports the wrong number. **Screenshot.** Figure 3
  annotates both locations.

![Figure 3 — the SharedUserData thunk](figures/fig3.png)

- **4.4** The same check on the VM image (file offset = RVA). In a PowerShell console on the VM
  (Start, `powershell`), define `Read-Hex` as above, then
  `Read-Hex C:\Windows\System32\ntdll.dll 0x168750 32` and
  `Read-Hex C:\Windows\System32\ntdll.dll 0x168770 32` (author's run on the VM, 2026-12-26):

  ```
  168750: 4c 8b d1 b8 1c 01 00 00 f6 04 25 08 03 fe 7f 01 75 03 0f 05 c3 cd 2e c3 0f 1f 84 00 00 00 00 00
  168770: 4c 8b d1 b8 1d 01 00 00 f6 04 25 08 03 fe 7f 01 75 03 0f 05 c3 cd 2e c3 0f 1f 84 00 00 00 00 00
  ```

  `1c 01 00 00` = 0x11c = 284 — the row in §3.4. The next slot, `0x168770`, reads
  `1d 01 00 00` = 0x11d: `NtMapCMFModule` — figure 6 shows why that slot matters.
  **Screenshot.**

## 5. Cross-checks

- **5.1** Host, against the parked table of this image:
  `python .\syscall_table_dump.py C:\Windows\System32\ntdll.dll -o $env:TEMP\fresh.csv --compare .\syscall_tables\ntdll_x64_10.0.19041.6456.csv` →

  ```
  compare: ntdll.dll vs ntdll_x64_10.0.19041.6456.csv (473 / 473 names)
    only in ntdll.dll: 0
    only in ntdll_x64_10.0.19041.6456.csv: 0
    changed: 0
  ```

  `$LASTEXITCODE` → `0`. VM, against the table from §3.2: add `--compare C:\tools\vm_ntdll.csv` to
  the §3.2 command → `compare: ntdll.dll vs vm_ntdll.csv (490 / 490 names)`, `changed: 0`.
  **Screenshot.**

  A VM with no parked table: copy the image to the host
  (`scp <vm-user>@<vm>:C:/Windows/System32/ntdll.dll .`) and dump it there; the rows must be
  identical to the VM run — same bytes, same table, whichever machine reads them.
- **5.2** Against a published table. Host, j00ru `nt.csv`
  (`<reference-library>\windows-kernel-toolkit\sources\internals\j00ru\windows-syscalls\x64\csv\nt.csv`),
  column "Windows 10 (22H2)": add `--ntcsv <path>\nt.csv --column "Windows 10 (22H2)"` to the §3.1
  command →

  ```
  compare: ntdll.dll vs nt.csv (473 / 473 names)
    only in ntdll.dll: 0
    only in nt.csv: 0
    changed: 0
  ```

  `$LASTEXITCODE` → `0`. VM image, column "Windows 11 and Server (11 24H2)" →

  ```
  compare: ntdll.dll vs nt.csv (490 / 489 names)
    only in ntdll.dll: 1 NtManageWobTicket
    only in nt.csv: 0
    changed: 205
      NtMapCMFModule: 0x11d -> 0x11c
      NtMapUserPhysicalPages: 0x11e -> 0x11d
      NtMapViewOfSectionEx: 0x11f -> 0x11e
      NtModifyBootEntry: 0x120 -> 0x11f
      NtModifyDriverEntry: 0x121 -> 0x120
      NtNotifyChangeDirectoryFile: 0x122 -> 0x121
      NtNotifyChangeDirectoryFileEx: 0x123 -> 0x122
      NtNotifyChangeKey: 0x124 -> 0x123
      NtNotifyChangeMultipleKeys: 0x125 -> 0x124
      NtNotifyChangeSession: 0x126 -> 0x125
      NtOpenCpuPartition: 0x127 -> 0x126
      NtOpenEnlistment: 0x128 -> 0x127
      NtOpenEventPair: 0x129 -> 0x128
      NtOpenIoCompletion: 0x12a -> 0x129
      NtOpenJobObject: 0x12b -> 0x12a
      NtOpenKeyEx: 0x12c -> 0x12b
      NtOpenKeyTransacted: 0x12d -> 0x12c
      NtOpenKeyTransactedEx: 0x12e -> 0x12d
      NtOpenKeyedEvent: 0x12f -> 0x12e
      NtOpenMutant: 0x130 -> 0x12f
  ```

  `$LASTEXITCODE` → `3`. That exit code is the expected outcome: the published column predates
  build 26100.10248, which inserted `NtManageWobTicket` at 0x11c and pushed the 205 names behind it
  by one; the report lists the first twenty of them in name order. `changed: 0` on a 26100.10248 image would mean the wrong column or the wrong image.
  **Screenshot.** Figure 6 lays the two tables side by side.

![Figure 6 — release table vs build: the NtManageWobTicket insertion](figures/fig6.png)

- **5.3** **Record the verdict.** When §5.1 and §5.2 have passed on both machines by someone other
  than the author, change the status in `syscall_tables\README.md` from `unverified` to `verified`
  and add the runner, date, OS build and image hash under the table it confirms.

## 6. What a failure looks like

Each item must fail exactly as written; a different message or exit code is a finding.

- **6.1** `python .\syscall_table_dump.py` (no arguments) → the usage text, then
  `syscall_table_dump.py: error: an image is required (or --self-test)`, `$LASTEXITCODE` → `1`.
  (Version 1.0.0 exited 2 here; 1.0.1 changed it to the documented code.)
- **6.2** `python .\syscall_table_dump.py C:\Windows\System32\does_not_exist.dll` →
  `ERROR C:\Windows\System32\does_not_exist.dll: [Errno 2] No such file or directory: 'C:\\Windows\\System32\\does_not_exist.dll'`,
  exit `1`.
- **6.3** `python .\syscall_table_dump.py C:\Windows\SysWOW64\ntdll.dll` →
  `ERROR ntdll.dll: not an AMD64 image (machine=0x14c); x64 ntdll only`, exit `1`. **Screenshot.**
- **6.4** `python .\syscall_table_dump.py .\syscall_tables\README.md` →
  `ERROR README.md: not an MZ image`, exit `1`.
- **6.5** A file that is not a table: `python .\syscall_table_dump.py C:\Windows\System32\ntdll.dll -o $env:TEMP\fresh.csv --compare .\syscall_tables\README.md`
  → `ERROR README.md: not a table written by this tool (Name,SSN columns expected)`, exit `1`.
- **6.6** A flipped byte in a copy of the image (Windows PowerShell 5.1; offsets are for the 22H2
  host image, where `NtCreateFile`'s number sits at file offset `0x9d434`):

  ```powershell
  Copy-Item C:\Windows\System32\ntdll.dll $env:TEMP\tampered.dll
  $b = [IO.File]::ReadAllBytes("$env:TEMP\tampered.dll"); $b[0x9d434] = 0x56
  [IO.File]::WriteAllBytes("$env:TEMP\tampered.dll", $b)
  python .\syscall_table_dump.py $env:TEMP\tampered.dll -o $env:TEMP\tampered.csv
  ```

  → `ERROR self-check: order mismatch: NtCreateFile ssn=0x56 position=0x55`, exit `3`, and
  `Select-String -Path $env:TEMP\tampered.csv -Pattern '^# self_check'` → `# self_check: FAIL`.
  **Screenshot.** Delete the copy afterwards.
- **6.7** A wrong number in a copy of the table:

  ```powershell
  (Get-Content $env:TEMP\host_ntdll.csv) -replace '^NtCreateFile,85,0x0055','NtCreateFile,84,0x0054' | Set-Content $env:TEMP\bad_table.csv
  python .\syscall_table_dump.py C:\Windows\System32\ntdll.dll -o $env:TEMP\fresh.csv --compare $env:TEMP\bad_table.csv
  ```

  →

  ```
  compare: ntdll.dll vs bad_table.csv (473 / 473 names)
    only in ntdll.dll: 0
    only in bad_table.csv: 0
    changed: 1
      NtCreateFile: 0x55 -> 0x54
  ```

  exit `3`. **Screenshot.**

## 7. Evidence to record

| Step | What to record | Pass criterion |
|---|---|---|
| `1.1`–`1.4` | tool hash, image hash, Python version, OS build | values as in this document, or a different build recorded with its own values |
| `2.1`–`2.2` | self-test line and exit code | `self-test: 14/14 passed`, exit `0` |
| `3.1`–`3.4` | header lines `sha256`, `file_version`, `counts`, `self_check`; the row of §3.4 | `self_check: ok`; header hash equals the hand-computed hash; the SSN in the row equals the bytes read in §4 |
| `4.1`–`4.4` | screenshot of the bytes at each offset | bytes as printed here |
| `5.1` | compare report against the parked table | `changed: 0`, exit `0` |
| `5.2` | compare report against the published column | host `changed: 0` exit `0`; VM `changed: 205` exit `3`, `NtManageWobTicket` the only one-sided name |
| `6.1`–`6.7` | message and exit code of each negative case | message and code as printed here |

## 8. What this checklist does not prove

- It proves the tool reads the numbers that are in the image. It does not prove those are the
  numbers the kernel serves on that build — that is a dynamic check (a syscall trace, a breakpoint
  in the debugger) outside this tool's scope.
- It is not an integrity scanner. A hook that keeps the prologue and the number and patches after
  `mov eax, imm32` produces a valid-looking row; `shared` and `function` are labels, not verdicts.
- Published columns are release-keyed and stale for any build that added a syscall since. The
  per-build table is the dumper's output, and that table stays `unverified` until §7 is filled by a
  second engineer.
- The VM run says nothing about detection: the tool is a file parser, and no sensor is involved.

## 9. Figures

| Figure | Shows | Built from |
|---|---|---|
| 1 | `NtCreateFile` stub: byte groups decoded, number tied to the CSV row | host ntdll 10.0.19041.6456, file offset 0x9d430 |
| 2 | the first four slots: address order = number, Zw twins alias | host table, rows 0–3 |
| 3 | `NtQuerySystemTime`: the `jmp` at 0x9d4d0 and the thunk at 0x76380 | host ntdll |
| 4 | every header field of a dumped table | host dump 1.0.1 |
| 5 | the VM session over ssh with the lines that matter | `figures\fig5_vm_session.txt` (session of 2026-12-26, address masked) |
| 6 | `NtManageWobTicket` on 26100.10248 against the published 24H2 column | VM ntdll 10.0.26100.10248, j00ru `nt.csv` |
