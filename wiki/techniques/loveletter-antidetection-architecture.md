# loveletter — anti-detection architecture (v0.5 → v0.9)

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Status: **rungs 1–2 built and measured (2026-12-15)** — archive infra +
`loveletter-v0.5-stomp` baseline archived; v0.6 v3 HTTPS channel and EdrSim v4
built and measured (see `loveletter-chain.md` "Rung 2"). Rungs 3–5 (arena
mask, decoy stack, memory-resident deployment) remain proposals.
Related: `loveletter-chain.md` (what exists and what it measured),
`c2-evasion.md` (the v2 wire and the measurement rig).

## 0. Scope

The lab chain has a working payload, a syscall bypass ladder, module stomping
and a v2 wire. What it lacks is everything that makes a *resident* implant
quiet: the C2's network shape, the implant's thread and memory state while it
waits, and the archives that let a sensor version be re-run against a payload
version. Anti-static analysis (packing, polymorphism, string obfuscation) is
explicitly out of scope for this round — capa already names the chain end to
end and no engine has ruled on it; that is a later problem.

Two deployment shapes drive every design choice below:

| Shape | Where the implant lives | What a scanner sees | Mask priority |
|---|---|---|---|
| **EXE** (current) | image-backed, file on disk, HKCU Run | the same bytes on disk and in memory | data at rest, thread state |
| **Memory-resident** (sideslip-style, later) | stomped into a signed DLL's pages, no file | private / orphan-image regions, no disk backing | everything: data, thread state, stack |

The EXE shape is what the bench has measured. The memory-resident shape is
where the sleep-mask literature (Ekko, Zilean, Foliage, Shelter) applies
without caveats — the architecture is designed so one mask module serves both.

## 1. What "conspicuous" means against the current build

Ranked by what a real sensor sees first. Each row names the code that
produces the signal.

| # | Signal | Where | Who sees it | Priority |
|---|---|---|---|---|
| 1 | One TCP connect per beacon to a fixed IP:port, cleartext, bespoke framing | `src/C2.cpp` `beaconProc` — `connect()` every cycle | RITA (connection count + periodicity), Suricata "unknown protocol", any netflow | **1** |
| 2 | Fixed-size registration frame every cycle; result length leaks task type | `sendFrame(T_REGISTER, registration())` each beacon; `runTask` return sizes | payload-size variance per (src, dst, port) | **2** |
| 3 | Static AES key in the image | `src/Config.h` `kC2Key` | a sensor holding the binary holds the channel key | **2** |
| 4 | Beacon thread wakes 5×/s for the process's lifetime | `Sleep(200)` poll loop in `beaconProc` | thread-state heuristics, long ETW thread traces | **3** |
| 5 | Plaintext resident data: keylog buffer, staged creds, session material | `Keylogger.cpp`, `Creds.cpp` buffers | sleep-time memory scan (not built yet — EdrSim v5) | **3** |
| 6 | Thread parked in `NtDelayExecution` on the beacon's own stack | `Sleep(200)` → `NtDelayExecution` | thread-state sensor: wait state + stack walk | **4** (EXE) / **1** (memory-resident) |
| 7 | Capability strings and the C2 host in `.rdata` | `Config.h`, log format strings | capa (static — already named, 62 matches) | out of scope this round |

The honest reading: for the EXE shape, **the network is the conspicuous part,
not the memory.** A sleep mask on an image-backed EXE buys little until the
implant is memory-resident; the mask module is still built now, but it is
aimed at the *data* arena (row 5) and designed to extend to the full image once
the deployment shape changes.

## 2. Transport architecture (v3 channel)

### 2.1 Channel: HTTPS over Schannel, per-beacon requests

Carry the v2 AEAD frames inside HTTP bodies over TLS, using WinHTTP so the
JA4/JA3 is the OS stack's — shared by every Windows process on the host.

```
implant                                          redirector (engagement infra)
  WinHTTP → GET  https://<decoy-domain>/api/v1/tasks?session=<id>
          ← 200, body = v2 frame (AEAD), padded to a size bucket
  WinHTTP → POST https://<decoy-domain>/api/v1/results
          ← 204
```

* **Per-beacon requests, not a long-lived connection.** A long-duration
  low-volume connection is itself a RITA tell; per-beacon HTTPS looks like an
  application polling an API. The v2 design's "one TCP connection per cycle"
  was the right *shape* over the wrong *transport*.
* **Register once, then poll with a session token.** A random 128-bit session
  id travels in a cookie or query parameter — indistinguishable from any
  session token. Kills row 2 (the fixed-size registration every cycle).
* **Result padding to fixed buckets** (512 / 1024 / 2048 / 4096), real length
  inside the AEAD. Kills the task-type size channel.
* **Protocol realism is a build-rung detail with a measurement attached:**
  WinHTTP defaults to HTTP/1.1; a modern decoy site negotiates h2 via ALPN.
  Match the decoy site's protocol and measure the JA4 that results — do not
  assume either is safer.
* **Built (v0.6)**: `POST /api/v1/handshake` (P-256 ECDH hello → pinned
  ECDSA-signed response + 128-bit session token), `POST /api/v1/register`
  once, `GET /api/v1/tasks?session=`, `POST /api/v1/results?session=`.
  Frames are version `0x03` with the v2 AEAD header; plaintext is
  `u32le realLen | body | zero pad` to 512/1024/2048/4096-byte buckets
  (larger bodies in 4096-byte steps). Handshake HTTP bodies are padded to
  the same 546-byte wire size as a 512-byte-bucket AEAD frame (request and
  response) so handshake is not a fixed 83/163-byte signature. WinHTTP
  session/connection/request handles are created and closed per request, so
  the wire model observes one HTTP request per connection; non-loopback hosts
  use WinHTTP AutoProxy, and the UA is the native `Config.h kUserAgent`
  (`WindowsSync/1.0 …`), not a Chrome UA. CNG P-256 ECDH and ECDSA raw-r||s
  were probed against fixed vectors (`tools/v3_cng_probe.cpp`): CNG's
  `BCRYPT_KDF_RAW_SECRET` comes back byte-reversed, corrected before HKDF.
* **Infrastructure follows the transport** (engagement sequencing rule,
  2026-12-13): HTTPS needs domain + VPS + cert on the origin; CDN fronting adds
  a distribution and CDN-egress whitelisting on the origin firewall, and since
  CloudFront's 2018 Host validation only same-distribution fronting works;
  DNS tunneling needs an authoritative NS with TXT support and no certificate
  at all. The v3 client is built transport-agnostic so the DNS rung reuses the
  same framing.

### 2.2 Key negotiation: per-engagement, no symmetric secret in the binary

Today `Config.h` ships a static 256-bit AES key. In v3 the implant embeds only
the **engagement's server public key**; the session key is negotiated at first
contact:

```
implant: ephemeral X25519/P-256 keypair → pubkey + nonce
server:  proves identity (signature over the transcript with its static key),
         returns its ephemeral pubkey
both:    ECDH shared secret → HKDF → per-session AES-256-GCM key
```

* One seized binary reveals a public key (a fingerprint) but no usable secret;
  per-engagement keys mean one seizure burns one engagement, not the tool.
* Server authentication is pinned-public-key inside the implant, not the WebPKI
  chain — a corporate TLS-inspection proxy re-signs the server cert and a
  PKI-trusting implant would follow it into the MITM.
* No client certificates: an mTLS client cert is a revocable fingerprint and
  revocation is operational pain. The session token plus AEAD is the auth.
* Build note: BCrypt GCM failed on this host (`c2-evasion.md`, negative
  result) — that was the GCM mode specifically. CNG ECDH
  (`BCRYPT_ECDH_P256_ALGORITHM`) is a different primitive and must be probed
  the same way before it is trusted; the in-tree `Gcm.cpp` stays as the AEAD.

### 2.3 Profile switch: pentest vs red team

One binary, two postures, selected by build-time config plus the existing
`--skip=` flags:

| Profile | Behaviour | Rationale |
|---|---|---|
| **pentest** | minimal footprint: no persistence by default, C2 optional, evidence gathering emphasised (the proof-of-control artefact is the report's screenshot) | the deliverable is the finding, not the residency |
| **red team** | full chain, v3 channel, sleep mask, long-haul cadence | the deliverable is the detection-gap measurement |

## 3. Resident behaviour — the sleep mask

### 3.1 The wait primitive (fixes rows 4 and 6 together)

Replace the `Sleep(200)` poll loop with one ordinary wait per interval:

```
WaitForSingleObjectEx(gStopEvent, intervalMs, FALSE)
```

* one wakeup per beacon interval instead of 5 Hz for the process's lifetime;
* wakes immediately on `stop()` / the `die` task (they set the event) — the
  responsiveness the 200 ms loop existed for, without the polling;
* the thread's wait is on a synchronization object — the most common thread
  state on any Windows machine. No alertable sleep, no APC tell.

### 3.2 The data arena

Sensitive resident data lives in one dedicated heap arena rather than
scattered module buffers:

| Content | Owner today | Arena member tomorrow |
|---|---|---|
| keylog capture buffer | `Keylogger.cpp` | yes — encrypt between flushes |
| credential staging (pre-exfil) | `Creds.cpp` | yes |
| session key + negotiated material | (new in v3) | yes — the whole point |
| config-derived strings (host, paths) | `Config.h` `.rdata` | no — image-backed, see 3.4 |

**Lease protocol (the engineering problem that bites):** the keylogger has its
own thread and writes continuously. The mask must not encrypt a buffer under a
writer. Each consumer takes a *plaintext lease* on the arena while active;
the mask encrypts only at zero leases:

```
consumer:  lease_acquire() → work → lease_release()
beacon:    wait until leases == 0 → encrypt arena → wait interval → decrypt → release
```

The keylogger's flush cadence (`kKeylogFlushChars` / `kKeylogFlushMs`) already
bounds how long it holds a lease.

### 3.3 Key-holding constructions (three candidates, ranked, each with its mirror)

The property wanted: **no long-lived key sitting in user-readable memory while
the implant sleeps.**

| Construction | Idea | What defeats it | Verdict |
|---|---|---|---|
| **A. Timing-derived key** (Zilean lineage) | key = KDF(clock at sleep, process nonce); reconstructed at wake, never stored | a scanner that also reads the clock can brute the KDF if the nonce is weak; needs the exact Zilean construction validated from source | candidate — build after reading Zilean |
| **B. Key in the kernel-saved thread context** | the 256-bit key is loaded into nonvolatile registers (rbx, rdi, r12–r15) before the wait; during the wait those registers live in the kernel trap frame, unreadable from usermode | a kernel-mode sensor (callbacks, WESP-class) reads the trap frame; a usermode scanner cannot | candidate — strongest against usermode, honest about kernel |
| **C. Per-sleep random key in a freed page** | key page allocated, used, freed before the sleep; re-derived at wake from the same seed | the seed is the key by another name — this is A with extra steps | rejected |

Build order: **B first** (simplest to measure: the EdrSim scan should read
ciphertext and find no key anywhere), **A second** after the Zilean source is
cloned into `<reference-library>` and its derivation lifted with a byte-identical
reimplementation (the bench's algorithm rule: 3+ inputs). The defensive mirror
for both: a *differential* scan — two memory reads N seconds apart, flagging a
region that flips between readable and high-entropy. That sensor is EdrSim
v5's honest test of the mask and is specified so the mask is measured against
the thing that actually catches it, not against a strawman.

### 3.4 Why not encrypt the image

The classic Ekko/CS-kit mask encrypts the beacon's `.text` and flips
protections every cycle. For an image-backed EXE that is a *net loss*:

* `NtProtectVirtualMemory` on the process's **own image** at runtime is
  unusual — legitimate code does not re-protect its `.text` — and the
  RW→RX transition per sleep is the signature that "sleep mask in use"
  detections key on;
* the image bytes are on disk anyway; encrypting them in memory hides nothing
  a disk scan cannot recover.

So: mask the **data arena**, never the image. The arena is ordinary RW heap —
no protection change, no transition tell. The one residual: high-entropy RW
pages are themselves mildly unusual; the differential scan (3.3) is the sensor
that would key on it, and the contrast measures exactly that.

### 3.5 Thread state during sleep — decoy stack (deferred to the memory-resident rung)

For the EXE shape the beacon thread's stack is image-backed and Peregrine-class
checks are structurally blind to it (measured: the stomp contrast). The
Foliage/Ekko-style context pivot — swap to a decoy stack with legitimate frames
before the wait, restore after — matters when the implant's frames are
*unbacked*, i.e. the memory-resident deployment. Design hook: the mask module's
wait entry point is where the pivot slots in, so rung 5 adds it without
touching the channel code.

### 3.6 What shipped (2026-12-21)

`src/Sprinter.h/.cpp` implements the arena mask of 3.3/3.4 as a Sprinter-style
chain: encrypt → wait → decrypt, every step entered from a `CONTEXT` on a fake
stack in private memory, the chain started by a special APC and left through
`NtContinue(&resume)`. The interval is drawn by `src/Cadence.h` **before** the
chain, so a masked sleep is jittered exactly like a plain one — the mask never
fixes the cadence. `--sleep-mask=arena` is the safe mode (no protection
change); `--sleep-mask=image` is the original Sprinter shape and is lab-only,
because any other thread executing image code faults while the image is
encrypted.

Measured, harness (`build\sprinter_test.exe`, 60 KB arena, watcher thread):

```
drawn 1511 ms (band 1200..1800)  elapsed 1516 ms  reported 1511 ms
[PASS] watcher saw ciphertext inside the masked window
[PASS] canary intact after the mask
[PASS] module waited the drawn interval
```

Measured, wire (v3 loopback, `build\upload_test.exe 127.0.0.1:8447 creds 1 25
build/chan/staging pct 20 arena`, base 500 ms, 48 polls):

```
period   : mean 0.52s  min 0.42s  max 0.66s  cv 0.122  regularity 0.878
```

0.878 against the unmasked run's 0.891 — same band, same verdict. The mask
changes what a memory reader sees during the wait; it does not change the
traffic shape, and it does not touch the periodicity verdict.

Two host facts cost a full debug loop and are reproduced by probes in `tools/`:

* `SystemFunction032` takes **CRYPT_BUFFER**-shaped blocks (DWORD Length,
  DWORD MaximumLength, PVOID Buffer). The USHORT `UNICODE_STRING` variant
  faults on the first call — `tools/rc4_probe.cpp`.
* The raw `NtQueueApcThreadEx2` export rejects every argument order this host
  accepts (0xC0000008 with a handle in position 1, 0xC000000D with a flag
  value there). The chain enters through the documented `QueueUserAPC2` —
  `tools/apc_probe.cpp`; the context plumbing is verified on its own by
  `tools/chain_probe.cpp`.

Defensive mirror, unchanged by this rung: the differential scan of 3.3 still
catches the arena (two reads N seconds apart, readable → high-entropy), the
key sits in the module's private scratch page during the window, and the
connect cadence is still visible to anything timing Winsock calls.

## 4. Sensor rungs — EdrSim v4–v6

The bench's method: every offensive rung ships with the sensor that would
catch it, and the contrast is the deliverable.

| Version | New sensing | Proves |
|---|---|---|
| **v4 — thread-state sweep + wire model** | periodic suspend + `GetThreadContext` + stack walk on the target's threads (flag frames outside known modules); wake-pattern histogram from repeated sampling; `c2_measure.py` extended for HTTP shapes; Zeek/Suricata pass on the VM pcap | rung 2: v3 channel reads as ordinary API traffic |
| **v4 — built (2026-12-15)** | 100 ms sweep via `NtGetNextThread` + PEB module ranges + `RtlVirtualUnwind` (ret-leaf fallback); `NtDelayExecution` / `NtWaitForSingleObject` hooks count per-thread wait deltas into 7 buckets; `c2_measure.py` reports HTTP requests/connections/routes/body sizes. **Load-order finding**: WinSock `connect()` calls `NtProtectVirtualMemory`/`NtMapViewOfSection` under loader locks, where the callstack validator deadlocks; `edrsim_set_validation(false)` is called after the loader phase (hits keep counting; v4 sensors active). Legacy payloads use `EDRSIM_NO_VALIDATE=1`. **Boundary:** every beacon-phase v4 number has hook-time callstack validation off (sensor bug for v4.1); sweep `flagged=0` is expected for an image-backed EXE, not evidence of evasion. Zeek/Suricata VM pcap pass not run (no sensor tools on the host). | measured in `loveletter-chain.md` "Rung 2" |
| **v5 — sleep-time memory scan + protection history** | `VirtualQueryEx` walk + read of RW/private regions; entropy score + known-plaintext strings; **differential mode** (two reads, flag readable→high-entropy flips); `NtProtectVirtualMemory` rule for protection changes on the process's own image | rung 3: the arena is unreadable while sleeping, with no protection-cycle tell |
| **v6 — stack discriminator** | stack walk *during* the sleep window specifically; frames-outside-modules verdict at sleep time | rung 4: decoy stack reads as ordinary |
| **ETW kernel syscall witness (built 2026-12-18)** | `SysCallEnter` + the kernel's `StackWalk_Event` for one PID; syscall name resolved from the ntoskrnl PDB, every frame classified against the live module map (`labs/loveletter/tools/etw_syscall_capture.py`, `etw_syscall_report.py`) | the ladder's real visibility: direct stubs show an unbacked leaf, indirect stubs show an implant-direct caller chain, plain Win32 shows neither — measured in `loveletter-chain.md` |

**Kernel witness (2026-12-18).** EdrSim answers "what does a userland hook
see"; the ETW witness answers "what does the kernel see", which is the question
that decides rungs 3–5. It needs no test-signing, no VBS change and no hook:
a system-logger session on the System Syscall provider with stack tracing
enabled for classic event 51. Two rules fall straight out of the measurement —
an unbacked leaf frame, or an implant image directly above an ntdll frame with
no API-layer frame between them — and both are per-event and syscall-agnostic.
The bench rule stands: every offensive rung ships with the sensor that would
catch it, and for the syscall ladder that sensor is now a kernel one.

Load ordering note: EdrSim currently installs after the harvest stages and
before injection (the DPAPI deadlock). The sleep-mask sensors need it resident
during the beacon phase — which is already after injection, so the ordering
works unchanged.

## 5. Repo structure — versioned experiments and archives

Problem: `labs/**/build/` is gitignored, so every EdrSim version to date
(v1, v2, v3, v3.1 and the `EdrSim_prefix_bug.dll` control) exists only as a
loose binary or on the VM. The chain wiki records their contrast tables but not
the binaries that produced them. A sensor that cannot be re-run is a result
that cannot be reproduced.

Proposed layout:

```
labs/loveletter/
  archive/
    MANIFEST.jsonl            # one line per archived build (schema below)
    loveletter-v0.5-stomp/    # LoveLetter.exe + EdrSim.dll + the contrast JSONLs
    loveletter-v0.6-v3chan/
labs/injector/
  archive/                    # same shape; EdrSim versions live here
    edrsim-v3.1/
    edrsim-v4-threadstate/
```

MANIFEST line schema:

```json
{"tag": "loveletter-v0.5-stomp", "commit": "d628f4f", "date": "2026-12-14",
 "artifacts": [{"name": "LoveLetter.exe", "sha256": "...", "size": 431616}],
 "sensor": "edrsim-v3.1", "contrast": "wiki/techniques/loveletter-chain.md#stomp-contrast",
 "note": "stomp + ret-chain; v3.1 corrected imgprivate numbers"}
```

Rules:

* Binaries are **tracked in git** under `archive/` with `.gitattributes`
  marking them `-diff` and `binary`, so a sample hash in a wiki table resolves
  to a real file at a real commit. Sizes are lab-scale (hundreds of KB); a
  dozen versions cost a few MB.
* One **git tag per archived version** (`loveletter-v0.5-stomp`), binding
  source state to binaries. `git tag -l 'loveletter-*'` is the version list.
* `tools/archive_build.py` (to be written, rung 1): takes a build dir + tag +
  note, hashes every artifact, appends the MANIFEST line, copies into
  `archive/<tag>/`, prints the tag command. `--list` prints the manifest as a
  table.
* The binary self-identifies: `--version` prints the tag, and a VERSIONINFO
  resource carries it — the DFIR checklist then keys on the tag, not on a
  filename.
* Historical gap recorded honestly: v1–v3.1 binaries were never archived; the
  current build is archived as the starting point and the wiki's contrast
  tables remain the record for the versions before it.
* **Built (rung 1, 2026-12-15)**: tags `loveletter-v0.5-stomp` (baseline
  `3b00ea44…`, EdrSim v3.1 `ab712897…`), `edrsim-v3.1`,
  `loveletter-v0.6-v3chan`, `edrsim-v4-threadstate`,
  `loveletter-v0.6.1-v3chan`, `edrsim-v4.1-threadstate`;
  `tools/archive_build.py` implements archive + MANIFEST + `--list`;
  `.gitattributes` marks archived binaries `binary -diff`; `--version` /
  VERSIONINFO use `Version.h`.

## 6. Build order

| Rung | Payload change | Sensor | Contrast | Proves |
|---|---|---|---|---|
| 1 | archive infra + `--version` stamp | archive current build + `edrsim-v3.1` | — | **done** — baseline archived, tagged, hashed |
| 2 | v3 channel: HTTPS + ECDH + padding + single wait | EdrSim v4 | v2-TCP vs v3-HTTPS through the wire model + a VM pcap pass | **built** — wire model measured; VM pcap/Zeek/Suricata pass still open |
| 3 | data-arena mask (construction B, then A) | EdrSim v5 | plaintext-sleep vs masked-sleep under the differential scan | resident data unreadable while sleeping, no protection tell |
| 4 | decoy stack / context pivot | EdrSim v6 | real stack vs decoy stack at sleep time | thread state reads as ordinary |
| 5 | memory-resident deployment (sideslip-style stomp) | re-run v4–v6 | EXE vs stomped | the whole stack under the shape where the mask matters |

Adjacent but separate: the **sequence-rule exercise** (chain page, Next moves
item 7) — write the Elastic rule that keys on the chain, prove it fires, evolve
the toy against it. It tests persistence + injection ordering, not the channel,
and stays its own rung.

## 7. Open decisions

1. **Transport before mask?** **Answered yes (operator, 2026-12-14)** — for
   the EXE shape the network is the measured conspicuous surface (section 1,
   rows 1–3); the mask pays off fully at rung 5.
2. **Is the memory-resident deployment in scope for v0.6–v0.7?** It decides
   whether rungs 4–5 are in this plan or the next one. **Still open — pending
   operator decision.**
3. **DNS tunneling: rung 2 or later?** **Answered later (operator)** — HTTPS
   first, the framing is shared, the infra decision (authoritative NS) is
   separate.
4. **Archive binaries tracked in git** (recommended, `-diff`) vs a
   manifest-only archive outside git. **Answered yes, tracked with `-diff`** —
   implemented rung 1.

## 8. Consult before build (standing rule)

Before rung 3 the sleep-mask sources go into `<reference-library>` and get read:
Zilean (trickster0), Ekko (Cracked5pider), Foliage, Shelter (Kudaes — ROP,
no timer/APC), DeathSleep, and the Cobalt Strike `sleepmask-vs` kit already in
`cs-offsec-toolkit`. The key construction (3.3) is chosen after reading, not
before. `A027-edr.md` is the defensive reference for what sees each rung.
