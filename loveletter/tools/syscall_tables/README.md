# Syscall tables of the lab builds

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Static x64 syscall-number tables produced by `../syscall_table_dump.py` from the ntdll image
of each lab machine. Case `LAB-LOVELETTER-C2`. Status: `unverified` (produced and cross-checked
on 2026-12-26 by one engineer; a second engineer re-running the commands below upgrades the tag).
The step-by-step run for that second engineer, with the expected output of every command and
annotated figures of the bytes behind the numbers, is `VERIFICATION.md` in this directory.

| File | Image | ntdll file version | Produced on | Rows (Nt*) | Self-check |
|---|---|---|---|---|---|
| `ntdll_x64_10.0.19041.6456.csv` | `C:\Windows\System32\ntdll.dll`, sha256 `36b1a62e4bf6bf7d68458fff6e8a33b39f6527ec6a46e55ecdd12cde83894c8d` | 10.0.19041.6456 | host, Windows 10 19045 (22H2), Python 3.14.9 | 478 (473 numbered, 5 functions) | ok |
| `ntdll_x64_10.0.26100.10248.csv` | `C:\Windows\System32\ntdll.dll` on the malware test VM, sha256 `7506e16aad8457c41b51983d98eb7fedf58b3f9a0cf006bc4702d83637adf0e6` | 10.0.26100.10248 | the VM itself, build 10.0.26100.10251, Python 3.12.8 (embeddable) | 495 (490 numbered, 5 functions) | ok |

## Commands

```
python syscall_table_dump.py --self-test
python syscall_table_dump.py C:\Windows\System32\ntdll.dll -o ntdll_x64_<file version>.csv
python syscall_table_dump.py C:\Windows\System32\ntdll.dll --ntcsv <j00ru x64/csv/nt.csv> --column "Windows 10 (22H2)"
```

The VM has no Python: copy the embeddable package (`python-3.12.8-embed-amd64.zip`) and the tool
to `C:\tools`, extract with `tar -xf`, run `py\python.exe syscall_table_dump.py ...` there.

## What the cross-checks showed

- Same image, two machines: the VM's ntdll dumped on the VM and again on the host gives identical
  rows (495); the header differs only in `host_build`, `python` and `generated_utc`.
- Against the published tables (j00ru/windows-syscalls, `x64/csv/nt.csv`): the 19041 image matches
  the "Windows 10 (22H2)" column on all 473 shared names. The 26100.10248 image matches the
  "Windows 11 and Server (11 24H2)" and "(11 25H2)" columns on the first 284 names, then
  `NtManageWobTicket` holds number `0x11c` - present only in this image - and the 205 names after
  it are one higher. The published columns name releases, not builds; this is why the table is
  dumped from the image in hand.
- `NtQuerySystemTime` / `ZwQuerySystemTime` are a `jmp` to a `KUSER_SHARED_DATA` read and never
  transition; their number (`0x5a` on both images) comes from address order and is labelled `shared`.

The dumper and this directory ship in the subscriber and public editions; there the tables carry two watermark comment lines first, which the dumper skips.
