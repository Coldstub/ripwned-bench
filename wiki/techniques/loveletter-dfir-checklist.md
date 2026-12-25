# loveletter — VM DFIR hand checklist (Defender + Windows logs)

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Hand-verification procedure for the VM evidence of the loveletter run
(Win11 IoT LTSC 24H2, LAB-VM). Every item: run the command on
the VM (console or ssh), compare with the **expected** line, screenshot
the window with the output visible.

Two runs are recorded here:

- **2026-12-15 upload gate (current)** — sample sha256
  `834dc29f434a3426bf62cca3ec067f5e3ea4397a2830a24cb6f4500103813dd5`
  (601,088 B), beacon leaves the VM for `<bench-ip>:8443` (`--c2-proto=v3`),
  upload leg (`/api/v1/upload`) live. Expected values tagged **12-15 gate**.
- **2026-12-11 baseline (archived values)** — sample sha256
  `6fa0d490b4eb65390759ff2bdc3fb6ba0e12589bc5db077c28aaaf5fdbaa205d`
  (431,616 B — sandbox job 628), loopback beacon to `127.0.0.1:4444`.
  Expected values tagged **12-11 record**.

On the 12-15 gate, process id/start time (0.1), loot sizes and staged count
(2.4), and the Run-key arguments (2.2) are re-recorded live — the archived
12-11 numbers are historical, not expected.

Reference sample path (both runs): `C:\PerfLogs\LoveLetter.exe`

## Gate preconditions — 12-15 (record before Phase 0)

Read over ssh at ~03:00 on 2026-12-15:

- The VM was up and the **12-11 build was still resident**: `C:\PerfLogs\LoveLetter.exe`
  hashed `6fa0d490…aa205d`, the Run value `LoveLetter = "C:\PerfLogs\LoveLetter.exe" --silent`
  had relaunched it at 02:49:40 (pid 7576), and its staging dir
  `C:\Users\<vm-user>\AppData\Local\LoveLetter` held its own `creds.txt`, `kl.log`
  and a bundle of several hundred `.bin` files. Gate checklist 1.0 clears this
  before the new build is copied: process killed, Run value deleted, binary
  moved to `C:\PerfLogs\LoveLetter_1211.exe`, staging renamed `LoveLetter_1211`.
  After that clear, Phase 0's pid/time and 2.4's loot read the new run only;
  before it, two builds would share one staging dir.
- **One Defender detection already exists on this VM** — `Get-MpThreatDetection`
  returned 1 record at 03:00 and its subject was not read yet. Run checklist
  1.0b before the gate and record `InitialDetectionTime`, `Resources`,
  `ThreatName`, `IsActive`: that is the baseline. If the resource is
  `LoveLetter.exe` / `C:\PerfLogs`, the "zero detections" reading is false for
  this VM and the report must say so.
- Defender signatures read **12-14** at 03:00 (12-11 record: 1.465.53.0);
  exclusion list is exactly `C:\Lab` (sample path `C:\PerfLogs` is outside it).
- Every Defender item in Phase 1 reads the **delta** against this baseline,
  not an absolute zero.

---

## Phase 0 — freeze the scene first

The toy is resident (12-11 record: pid 4988, StartTime 12/11/2026 22:16:21 —
on the 12-15 gate record the live pid and start time), keylogger writing
every keystroke. Capture its live state before anything else — these are the
only items that die when the process does.

- **0.1** `Get-Process LoveLetter | Format-List Id,StartTime,Path`
  → pid and StartTime of the current run (12-11 record: Id 4988,
  12/11/2026 22:16:21; **12-15 gate: record live**), Path
  `C:\PerfLogs\LoveLetter.exe`. **Screenshot.**
- **0.2** `Get-Item "$env:LOCALAPPDATA\LoveLetter\kl.log" | Select LastWriteTime,Length`
  → LastWriteTime advancing within the last minute (keylogger alive).
  Type something in Notepad first to prove it. **Screenshot.**
- **0.3 C2 beacon** — the network exhibit depends on where the beacon goes.

  **12-15 gate — beacon leaves the VM for `<bench-ip>:8443` (answered).**
  The server is on the bench's VMware NAT address and the firewall rule
  `loveletter-c2-8443` is in place, so every beacon cycle is a completed
  HTTPS exchange and the socket state is visible on the VM:
  - *Active:* on the VM `netstat -ano | findstr "<bench-ip>:8443" | findstr TIME_WAIT`
    → rows shaped `TCP <lab-vm-ip>:<port> <bench-ip>:8443 TIME_WAIT 0`.
    The client opens a new connection per HTTP request, so TIME_WAIT entries
    accumulate after each cycle (bench-measured: 24 distinct client ports in
    10 s at the 2 s-equivalent cadence). **Do not filter TIME_WAIT rows by
    pid** — Windows releases the owning pid when the socket enters TIME_WAIT
    and reports `0`; the toy's pid is only on the momentary `ESTABLISHED`
    rows (`netstat -ano | findstr 8443 | findstr ESTABLISHED`, OwningProcess
    = the toy). **Screenshot.**
  - *Passive:* on the VM `pktmon filter add -p 8443` →
    `pktmon start --capture --pkt-size 0 -f beacon.etl`, wait 30 s,
    `pktmon stop; pktmon format beacon.etl -o beacon.txt` → TCP exchange to
    `<bench-ip>:8443` (SYN, TLS ClientHello, HTTP POST/GET), **not**
    loopback. **Screenshot the formatted log.**
  - *Corroborate on the bench:* team-server console and
    `events_vm.jsonl` show `handshake` / `register` with
    `peer=<lab-vm-ip>:<port>` and `poll` / `upload_*` records — proof
    the beacon was answered, not dropped.
  - The old note that a refused connect leaves no TIME_WAIT still holds for
    dead endpoints: if `8443` has no listener or the firewall rule is
    missing, netstat is empty and the client logs WinHTTP 12029 — that is a
    broken gate, not "no beacon".

  **12-11 baseline (archived) — loopback beacon to `127.0.0.1:4444` with no
  listener.** The connect was refused in under a millisecond, so netstat
  showed nothing; the exhibits were an `ncat -l -v -p 4444` listener on the
  VM (`netstat` TIME_WAIT rows to 4444, LUV1 frame every ~8 s — note Windows
  reports OwningProcess `0` in TIME_WAIT, so the pid is read off the
  ESTABLISHED row) or
  `pktmon filter add -p 4444` (loopback RST exchange). On that run the
  beacon never touched the wire, so NIC capture was blind by design; on the
  12-15 gate it does, and `pktmon -p 8443` sees it.

## Phase 1 — Defender (the defendant)

- **1.1 Posture** — `Get-MpComputerStatus | Format-List AMServiceEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,IsTamperProtected,AntivirusSignatureVersion,AntivirusSignatureLastUpdated`
  → all True. Signature version: **record live** — the 03:00 gate pre-read was
  `12-14`, the 12-11 record was `1.465.53.0`. **Screenshot.** (Proves the
  silence wasn't a disabled AV.)
- **1.2 Exclusions** — `Get-MpPreference | Select -Expand ExclusionPath`
  → `C:\Lab` only. Note in the screenshot caption that the sample ran
  from `C:\PerfLogs` — **outside** the exclusion. **Screenshot.**
- **1.3 The headline** — `Get-MpThreatDetection | Format-List InitialDetectionTime,ThreatID,ActionSuccess,Resources`
  → On the 12-15 gate this is a **delta, not an empty list**: the VM carried
  **1 pre-existing record** at 03:00 (checklist 1.0b establishes its subject).
  The headline holds only if the post-run list shows that same baseline record
  and nothing new for the gate build. A second record — or one whose
  `Resources` names the 12-15 binary/`C:\PerfLogs` with a post-launch
  timestamp — is a detection; capture it and stop. (12-11 record: empty
  output — Defender had never logged a detection on this image before the
  03:00 read.) **Screenshot.**
- **1.4 UI cross-check** — Windows Security → Virus & threat protection
  → Protection history → compare with the 1.0b baseline: a pre-existing
  detection may show here (record it as baseline); the gate result is
  **no new entry after the run**. **Screenshot.**
- **1.5 Operational event log** — Event Viewer → Applications and
  Services Logs → Microsoft → Windows → Windows Defender → Operational.
  Filter for these IDs and screenshot the list:
  - `1116` / `1117` (malware detected / action taken) → **expect no new entry
    after the gate start**; an entry timestamped before it belongs to the
    pre-existing 1.0b detection — record as baseline, not as the gate's result.
  - `1000` / `1001` (scan started / finished) → the pair at 22:16:27 →
    22:17:41, Quick Scan, 32,394 files, 0 threats. **Screenshot.**
  - `5007` (config changed) → entries at ~22:14–22:15 and 22:27 (the
    exclusion edits, operator-made). **Screenshot.**
  - `1002` / `1013` (scan stopped / history cleared) → note the
    antiforensic-adjacent pair: 22:28:00 stopped, 22:28:29 history
    removed. Pre-run housekeeping, but document it so the report isn't
    blindsided. **Screenshot.**
- **1.6 Hand-scan the exact binary** — elevated:
  `& "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File C:\PerfLogs\LoveLetter.exe -DisableRemediation`
  → "Found no threats". The engine reads the whole chain binary and
  shrugs. **Screenshot.**
- **1.7 Hash provenance** — `Get-FileHash C:\PerfLogs\LoveLetter.exe -Algorithm SHA256`
  → 12-15 gate: `834DC29F…13DD5` (601,088 B, the upload-leg build);
  12-11 record: `6FA0D490…AA205D` (431,616 B, byte-identical to the sandbox
  job 628 sample). A hash outside both values is a rebuild — record it and
  re-anchor 1.4 from the file itself. **Screenshot.**

## Phase 2 — execution & persistence artifacts

- **2.1 Prefetch — absent on this image (document it)** —
  `dir C:\Windows\Prefetch\LOVELETTER*` → no match;
  `reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v EnablePrefetcher`
  → prefetcher disabled (0/1) on this LTSC image. No execution .pf
  exists — the USN journal (2.6) is the execution trail instead.
  **Screenshot.**
- **2.2 Run key** — `reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
  → 12-11 record: `LoveLetter    REG_SZ    "C:\PerfLogs\LoveLetter.exe" --silent`.
  On the 12-15 gate the arguments follow the launch flags used in the gate
  (`--no --c2=…` or with `--skip=persist`, in which case the value is absent)
  — **re-record live**. **Screenshot.**
- **2.3 Negative persistence checks** — `schtasks /query /fo LIST | findstr /i loveletter`
  → no match; `reg query HKCU\...\RunOnce` + `dir "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"`
  → no LoveLetter. Documents the persistence surface is exactly one
  Run value. **Screenshot.**
- **2.4 Loot directory** — `dir "$env:LOCALAPPDATA\LoveLetter" /s`
  → 12-11 record: `creds.txt` 237 B, `kl.log`, `loveletter.log` 0 B (silent mode),
  `bundle\manifest.txt` ~225 KB, 1459 staged files / 256 MB.
  **12-15 gate: re-record live** — after checklist 1.0 the 12-11 staging lives
  at `LoveLetter_1211`, so this path holds only the new run's files. **Screenshot.**
- **2.5 Open the loot** — notepad `creds.txt` (Edge creds, wifi, credman
  lines) and `kl.log` (window titles + captured keys). **Screenshot
  each.** This is the harm exhibit — handle as evidence, don't leave
  it open.
- **2.6 USN journal (file-creation trail — the real execution
  evidence on this image)** — `fsutil usn readjournal C: csv | findstr /i loveletter`
  → verified live: `LoveLetter.exe` **File create 22:16:15** (staging
  copy into PerfLogs), then `LoveLetter` **Directory create 22:16:21**
  (the loot dir), followed by data-extend records as the chain writes.
  Documents every write the toy never logged. **Screenshot.**

## Phase 3 — the timeline overlap (money shot)

Build one screen showing infection and scan interleaved:

- **3.1** `Get-Item "$env:LOCALAPPDATA\LoveLetter\creds.txt" | Select LastWriteTime`
  → 22:16:24 (credentials on disk).
- **3.2** Defender event 1000 (scan started) → 22:16:27.
  Scan finished 22:17:41 — event 1001.
- **3.3** Put both on screen (split the console or paste both outputs
  into one Notepad). The scan read the infected disk **3 seconds after
  the creds landed** and reported 0 threats. **Screenshot — this is the
  exhibit that proves the finding.**

## Phase 4 — arm sensors for the next run

The current run's blind spots, fixed for round two:

- **4.1 Process auditing** — admin:
  `auditpol /set /subcategory:"Process Creation" /success:enable` and
  `reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f`
  → Security log 4688 with full command lines next run.
- **4.2 Sysmon** — install with a community config before the next run:
  EID 1 (process create), 3 (network), 7 (image load), **10 (process
  access — this is the one that shows the injection: OpenProcess with
  write/execute access on the target pid)**, 11/12/13 (file/registry),
  22 (DNS). The sandbox ran Sysmon and got 60 events; the VM currently
  runs none.
- **4.3 Preserve the logs** — before snapshotting/reverting:
  `wevtutil epl Microsoft-Windows-Windows Defender/Operational C:\evidence\defender.evtx`
  plus Security and System. Export first; snapshots eat event history.

## Tool-parse appendix (offline, optional)

For the deep parse after collection (EZTools, per the windows-dfir
reference flow): `PECmd` on `C:\Windows\Prefetch` (execution history),
`EvtxECmd` on exported evtx (timeline CSV), AmcacheParser /
`AppCompatCache` parse (Shimcache — program execution on this host),
`MFTECmd` on `$UsnJrnl:$J` (file-create timeline). Not needed for hand
verification above; use when the report needs a full timeline export.
