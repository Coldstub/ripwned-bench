# CS 4.5 team server — protocol spec and the C2 evasion ladder

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Status: **unverified** — the protocol below was extracted from the reference
source and has *not* yet been implemented against the reference beacon. No
claim on this page is a runtime observation.

## Why this page exists

The reference beacon has never run.

* `WRITEUP.md` §2, P1 beacon path: *"Runtime NOT-OBSERVED (needs team server +
  settings blob; `src/settings.cpp` contents uninspected)"*.
* `WRITEUP.md` §3, row T-01: the DLL builds and links — 350,720 B, single
  export `?ReflectiveLoader@@YA_KPEAX@Z`, imports KERNEL32/ADVAPI32/WININET/
  WS2_32 — and that row's own limitation says it *"proves linkage only — no
  runtime, no settings inspection"*.

Everything the engagement wants to claim about C2 (cadence, transport,
evasion of the client's product) is a claim about a binary that has never
exchanged a byte with a server. The missing team server is therefore not a
nice-to-have tool; it is the thing that turns the whole C2 track from static
analysis into a test.

This page carries two things:

1. the wire protocol, extracted from the reference source with citations, so
   the server can be written without re-reading the C++;
2. the staged ladder for the C2 evasion work, with what each rung buys, what
   it costs, what to measure, and what the blue team still sees.

Reference material is cited, never copied. Nothing in `<reference-beacon-source>`
executes on the host — the beacon DLL runs only inside a lab VM snapshot
(`<lab>\USER.md`, host rule 2).

---

## 1. Wire protocol

### 1.1 Frame

```
+---------------------------+---------------------------+
| length (u32, big-endian) | payload (length bytes)   |
+---------------------------+---------------------------+
```

The beacon writes `htonl(len)` then the payload (`src/client.cpp:88-92`,
`src/tcp.c:65-66`). Every frame in both directions is length-prefixed; there
is no other framing and no delimiter.

### 1.2 First frame — registration

`client_init()` (`src/client.cpp:43-52`) sends, as the very first frame:

```
agentid (u32) || RSA-encrypted-metadata-blob
```

`bigsession.data` holds the RSA ciphertext, `bigsession.length` its length
(`src/metadata.cpp:170-176`). The agent id is generated locally
(`genagentid()`, `src/metadata.cpp:143-144`) and repeated inside the metadata
blob, so the server learns the id twice — once in clear, once encrypted.

### 1.3 Metadata blob (before RSA)

`agent_init()` (`src/metadata.cpp:128-180`) builds this, in order:

| Offset | Field | Size | Source |
|---|---|---|---|
| 0 | session key | 16 | `rng_get_bytes` — the AES key for every later frame |
| 16 | ANSI codepage | 2 | `GetACP()` |
| 18 | OEM codepage | 2 | `GetOEMCP()` |
| 20 | agent id | 4 | `genagentid()` |
| 24 | PID | 4 | `GetCurrentProcessId()` |
| 28 | port | 2 | 0 in this build (`build_add_short(&b, 0)`) |
| 30 | flags | 1 | `METADATA_FLAG_*` (`src/metadata.cpp:123-126`) — x64 agent / x64 target / admin |
| 31 | OS + host + user + procname + local IP | var | `populate_metadata()` (`src/metadata.cpp:25-121`) |

The blob is length-prefixed with an RSA-protected length
(`build_length_rsa`, `src/build.h:16`) and the whole thing is then RSA
encrypted with the **server's** public key taken from the settings blob
(`SETTING_PUBKEY`).

### 1.4 RSA

`rsa_encrypt_once()` (`src/security.cpp:224-250`):

* RSA-**1024**, PKCS#1 v1.5 (`LTC_LTC_PKCS_1_V1_5`), tomcrypt `rsa_import` of a
  **162-byte** public-key blob;
* the randomiser is the literal 2-byte string `"Zz"` — a fixed PRNG seed, so
  the padding is deterministic and the blob is exactly 128 bytes
  (`bigsession.length = 128`, `src/metadata.cpp:172`).

The server therefore needs the matching **private** key; the 162-byte public
blob goes into the settings. Ciphertext is a fixed 128 bytes.

### 1.5 Key derivation and cipher

`security_init()` (`src/security.cpp:189-213`):

```
bucket = SHA-256(session_key_16)          // 32 bytes
key      = bucket[0  .. 16)                // AES-128
hmac_key = bucket[16 .. 32)                // HMAC-SHA256 key
iv       = "abcdefghijklmnop"              // FIXED, 16 ASCII bytes
```

`KEY_SIZE = 16`, `HMAC_SIZE = 16` (`src/security.h:7,9`).

* **Cipher**: AES-**128**-CBC, tomcrypt `cbc_start`, fixed IV
  (`src/security.cpp:87` decrypt, `:162` encrypt, `:207` init). The IV never
  changes between frames — that is a property of this port, not of Cobalt
  Strike; see "what this gives away" below.
* **MAC**: HMAC-SHA256 over the ciphertext, **truncated to 16 bytes** and
  appended (`src/security.cpp:68,180`). Decrypt verifies the tag before
  decrypting (`src/security.cpp:40-87`).
* `security_encrypt()` is also the response path (`src/callback.cpp:40-61`).

### 1.6 Server → beacon frame

```c
typedef struct { unsigned int type; unsigned int size; } header;  // src/proto.cpp:113-116
```

```
+-------------------------+------------------+------------------+
| type (u32)              | size (u32)       | payload (size B) |
+-------------------------+------------------+------------------+
```

`process_message(type, buffer, length)` dispatches on `type`
(`src/proto.cpp:120+`). Opcodes run `0x01`..`0x66`
(`src/proto.cpp:5-113`): `SPAWN 0x01`, `SHELL 0x02`, `DIE 0x03`,
`SLEEP 0x04`, `CD 0x05`, keylog `0x06`-`0x08`, `INJECT_PID 0x09`,
`UPLOAD 0x0A`, `DOWNLOAD 0x0B`, `EXECUTE 0x0C`, `SPAWN_PROC_X86 0x0D`,
`CONNECT 0x0E`, `SEND 0x0F`, `CLOSE 0x10`, `LISTEN 0x11`,
`INJECT_PING 0x12`, `DOWNLOAD_STOP 0x13`, `CHANNEL_SMB 0x14`, pipe
`0x15`-`0x18`, `GETSYSTEM 0x19`, `BYPASSUAC 0x1A`, token `0x1B`/`0x1C`,
`TIMESTOMP 0x1D`, ... `LSOCKET_BIND_LOCALHOST 0x66`.

The per-command argument layout is read inside each `command_*` in
`src/commands.cpp` and `src/proto.cpp` — the server mirror must match those
readers byte-for-byte.

### 1.7 Settings blob

`settings_init()` (`src/settings.cpp:77+`) parses a blob of records:

```
index (u16) | type (u16) | length (u16) | value
```

* `index <= 0` terminates the blob;
* `type`: `TYPE_NONE 0`, `TYPE_SHORT 1`, `TYPE_INT 2`, `TYPE_PTR 3`;
* `TYPE_SHORT`/`TYPE_INT` carry the value inline; `TYPE_PTR` carries `length`
  bytes of data;
* the parser is fed `myargs` — a 4096-byte template string XORed with `0x2E`
  (`src/settings.cpp:30-32, 95-97`) — so the blob is unmasked before parsing.

Field ids live in `src/beacon.h:33-71`: `SETTING_PROTOCOL 1`, `PORT 2`,
`SLEEPTIME 3`, `MAXGET 4`, `JITTER 5`, `MAXDNS 6`, `PUBKEY 7`, `DOMAINS 8`,
`USERAGENT 9`, `SUBMITURI 10`, `C2_RECOVER 11`, `C2_REQUEST 12`,
`C2_POSTREQ 13`, `PIPENAME 15`, `DNS_IDLE 19`, `DNS_SLEEP 20`,
`C2_VERB_GET 26`, `C2_VERB_POST 27`, `C2_CHUNK_POST 28`, `SPAWNTO_X86 29`,
`SPAWNTO_X64 30`, `CRYPTO_SCHEME 31`, `PROXY_* 32-35`, `WATERMARK_HASH 36`,
`WATERMARK 37`, `CLEANUP 38`, `CFG_CAUTION 39`, `KILLDATE 40`,
`GARGLE_NOOK 41`, `GARGLE_SECTIONS 42`, `PROCINJ_PERMS_I 43`, ...

### 1.8 Server checklist (what "ready" means)

- [ ] RSA-1024 keypair; public blob (162 B) into `SETTING_PUBKEY`, private key
      on the server side only;
- [ ] settings blob generator emitting the §1.7 record format;
- [ ] listener that reads the length-prefixed frames;
- [ ] RSA-1024 PKCS#1 v1.5 decrypt of the 128-byte registration blob;
- [ ] metadata parse (§1.3) → recover the 16-byte session key;
- [ ] `SHA-256(session_key)` → key ‖ hmac_key; AES-128-CBC with the fixed IV;
- [ ] HMAC-SHA256/16 verify-then-decrypt on every inbound frame;
- [ ] encrypt-then-MAC on every outbound frame;
- [ ] command encoder for at least `SLEEP 0x04` and `SHELL 0x02`, matching
      the argument readers in `src/commands.cpp`.

---

## 2. The C2 evasion ladder

Each rung is a separate measurement. A rung that is not measured is a guess.

### Rung 0 — settings blob + RSA keypair (unblocks everything)

*Build*: a Python generator that emits the §1.7 blob with one record per
field, plus an RSA-1024 keypair and its 162-byte public blob.
*Buys*: the beacon can be configured at all.
*Costs*: nothing on the wire.
*Measure*: the beacon's startup log names the settings it parsed
(`settings_init` is reached); no network yet.

### Rung 1 — registration-only team server — **the milestone**

*Build*: accept the connection, read frame 1, RSA-decrypt, parse metadata,
derive the keys, then log and answer nothing.
*Buys*: `WRITEUP.md` §2 P1 stops saying NOT-OBSERVED. This is the point where
the beacon becomes a running process on a VM and every later claim becomes
observable.
*Costs*: none — it sends no commands, so it cannot be mistaken for an
active implant.
*Measure*: the server log prints os/host/user/procname/IP/PID/flags; the
beacon's own log shows the channel coming up; both sides agree on the agent
id.
*Blue-team mirror*: this is the moment a real EDR sees an implant for the
first time — capture what it fires on an empty check-in (a benign
"register-only" implant is the cheapest possible sensor food).

### Rung 2 — command mirror

*Build*: server → beacon frames (§1.6). Start with `SLEEP 0x04` (changes
cadence — observable), then `SHELL 0x02` / `DOWNLOAD 0x0B` (observable
side-effects: a file on disk, a child process).
*Buys*: a live operator loop, and a way to prove the command layer works
before adding transport trickery.
*Measure*: the beacon performs the action; the server logs the frame bytes.
*Blue-team mirror*: every command is an EDR-visible behaviour; the point of
rung 2 is to get that baseline **before** transport evasion, so the later
rungs can be attributed to the transport, not to the command.

### Rung 3 — HTTP(S) transport and request shaping — *malleable C2 #1*

*Build*: the HTTP helpers (`src/channel.h:9-17`: `http_init`, `http_get`,
`http_put`, `http_post_maybe`) and the template engine in `src/profile.cpp`
(`apply()` at `src/profile.cpp:29-210`) driven by `SETTING_C2_REQUEST`,
`SETTING_C2_POSTREQ`, `SETTING_C2_RECOVER`, `SETTING_USERAGENT`,
`SETTING_SUBMITURI`. The server speaks the shaped HTTP, so the shape is
chosen by the *server* and the beacon conforms to it.
*Buys*: the channel stops looking like "a beacon" and starts looking like
traffic to something else — URI, headers, method, and body placement are all
attacker-chosen here.
*Costs*: HTTPS adds a JA4 fingerprint, which is a *new* signature even as the
old one goes away; HTTP-only is loud on its own (no SNI, cleartext, and the
`Host` header is the only identity).
*Measure*: the wire log from the lab rig (`tools/c2_measure.py` in
`labs/loveletter`) plus a packet capture; compare JA3/JA4 and HTTP shape
across runs.
*Blue-team mirror*: proxy logs, TLS termination logs, and JA4 fingerprinting
— the detection moves from "beacon signature" to "fingerprint + cadence +
URI rarity".

### Rung 4 — DNS channel — *malleable C2 #2*

*Build*: `dns_get` / `dns_put` / `dns_checkin` / `dns_get_txt`
(`src/channel.h:25-40`) and `src/dnsb.cpp`; the knobs are
`SETTING_DNS_IDLE 19`, `SETTING_DNS_SLEEP 20`, `SETTING_MAXDNS 6`, and the
`dnsbeacon_*` selectors in `src/dnsb.cpp`.
*Buys*: egress over DNS — the one protocol a data centre almost always
allows, and the one most proxies do not inspect. For a DC engagement this is
often the difference between "no egress" and "a channel".
*Costs*: throughput (TXT records are small and slow), and DNS telemetry is
exactly what a mature DC's resolver logs. DNS-based C2 is the classic
*beaconing-in-plain-sight* channel: it is very visible to anyone who looks
at resolver logs, and invisible to anyone who does not.
*Measure*: label-length entropy, unique-subdomain count per zone, TXT volume,
NXDOMAIN ratio — the four numbers from `AGENTS.md` §11.2.
*Blue-team mirror*: resolver logs, Zeek `dns.log`, `DIG` command auditing.

### Rung 5 — external C2 and pivot — *east-west*

*Build*: `src/beacon_extc2.cpp`, `src/client_smb_extc2.cpp` (SMB), and the
pivot channels `src/pivot.cpp`, `src/link_smb.cpp`, `src/link_tcp.cpp`.
*Buys*: in a data centre, a second compromised host is a better C2 path than
anything crossing the perimeter — and the sensor coverage for east-west SMB
is usually thinner than for internet egress.
*Costs*: SMB is loud in its own way (named pipe creation, service control,
`\\pipe\` traffic), and pivot chains multiply the forensic surface.
*Measure*: pipe creation telemetry, SMB session counts, `COMMAND_CHANNEL_SMB`
traffic.
*Blue-team mirror*: Sysmon 17/18, pipe enumeration, SMB logging.

### Rung 6 — in-memory evasion and cadence

*Build*: the gargle layer (`src/gargle.cpp`, `src/gargleint.h`) — masking the
beacon's own sections in memory and a trampoline used at the socket wait
(`GargleAccept` / `GargleWaitTCP`, `src/client_tcp.cpp:20-21`) — plus the
settings knobs `SLEEPTIME 3`, `JITTER 5`, `MAXGET 4`, `C2_CHUNK_POST 28`.
*Buys*: (a) less to find in a memory scan, (b) a stack that does not show the
beacon's frames, (c) cadence and body-size shaping.
*Costs*: gargle is a mask over the beacon's own image — it is a **tuning**
knob, and it is visible as modified pages to anything that checks section
backing. Cadence shaping is a direct trade against command latency.
*Measure*: the `c2_measure.py` rig scores exactly this — interval statistics
(variance/skew) and payload-size distribution. The lab already has the
contrast measured (see `wiki/techniques/c2-evasion.md`): regularity 0.947
(fixed floor jitter) → 0.136 (exponential jitter), and the static marker
HIT → miss.

### Rung 7 — payload side: the two supplied tools

**`D:\ShellcodePackPro_2.7.3`** — packs shellcode into a PE (stager/stage
production).

**`D:\VMProtect Lite`** — virtualises/protects a binary.

Placement, and the trade the note in the engagement brief is really about:

| | Stager (packed shellcode, small) | Stageless (full stage) |
|---|---|---|
| Size | ~1 KB | ~300 KB |
| Memory | often self-modifying or RWX | RW → RX flip before execute |
| Sensor view | RWX / unprotected page in a fresh process — *anomalous* | RW→RX transition — *also* anomalous, but a common pattern |
| Cost | one extra API call chain, no RWX hygiene | bigger binary, bigger transfer, bigger memory image |
| What it buys | fits in a constrained exploit primitive | no second-stage transfer to observe |

Both are observable; neither is free. The decision is a **detection budget**
question, not a style question:

* if the implant lands in a process that will be memory-scanned within
  seconds, RWX is the loudest thing on the host — prefer the stageless
  RW→RX path even at 300 KB;
* if the implant lands through a size-constrained primitive (a stack pivot, a
  short ROP chain), a stager is the only thing that fits — and then the RWX
  page has to be short-lived, and the *stage* has to arrive over a channel
  that carries the payload instead;
* VMProtect on the final binary is a third axis: it protects the payload's
  static surface, but a protected beacon changes its own fingerprint, and a
  VM-protected image is itself a classification signal for a mature product.

Note for the record: the lab's own AEAD finding is **not** a finding about
this beacon. The CS 4.5 channel crypto is tomcrypt AES-128-CBC + HMAC-SHA256
(`src/security.cpp`), not CNG. BCrypt is used by the *logger payload*
(`payload.cpp`), where the reference repo already records INC-01 ("CNG
mutates pbIV in place, even on size queries"). The lab hit a related and
sharper failure on the same host — `BCryptEncrypt` with
`BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO` returns `STATUS_INVALID_PARAMETER`
(0xC0000008) in every shape, including a decrypt of the published NIST
vector with the correct key (`labs/loveletter/tools/gcm_bcrypt_probe.cpp`,
`wiki/techniques/c2-evasion.md`). Treat BCrypt GCM as unavailable on this
host; treat INC-01 as still open for the payload.

---

## 3. Measurement rig (already built, reuse it)

`labs/loveletter/tools/c2_measure.py` turns a JSONL wire log into:

* beacon period statistics — mean/min/max, coefficient of variation, and a
  `regularity` score (`1 - cv`), the same shape RITA-style scorers use;
* payload-size distribution — min/max/mean/distinct count;
* body entropy (bits/byte) against a floor;
* three verdicts — static signature, entropy floor, periodicity.

It was built against the lab's own LUV1 channel, but it reads a JSONL event
log, so pointing it at the CS 4.5 server's log is a matter of emitting the
same event fields. The model is deliberately a **model**: the engagement's
grading must run against the client's own product telemetry, not against this
rig.

---

## 4. Open questions (uninspected or unverified)

1. `src/settings.cpp` — the `TYPE_PTR` value encoding, and whether
   `SETTING_PUBKEY` is the raw 162-byte blob or a wrapper. *Unknown until
   read end-to-end.*
2. `src/proto.cpp` — the exact argument readers per command. The header is
   `type:u32 | size:u32`; the endianness of `size` is unconfirmed.
3. `src/build.cpp` — `build_length_rsa()`: the RSA-protected length prefix
   format around the metadata blob.
4. `src/dnsb.cpp` — the TXT payload encoding and the `dnsbeacon_*` selectors;
   needed before any DNS channel work.
5. The watermark path (`src/security.cpp:290-390`) — `SETTING_WATERMARK` and
   `SETTING_WATERMARK_HASH` are a licensing check, not encryption, but the
   server has to fill them correctly or the beacon exits
   (`bad_watermark()`, `src/commands.cpp:533`).
6. Whether the reference beacon's `ReflectiveLoader` export needs the
   `lib/` tomcrypt objects linked at a specific layout — the build already
   works, so this is a packaging question for the loader stage, not the C2.

---

## 5. Files

* Reference (read-only): `<reference-beacon-source>` — `src/security.cpp`,
  `src/security.h`, `src/metadata.cpp`, `src/client.cpp`, `src/tcp.c`,
  `src/proto.cpp`, `src/commands.cpp`, `src/settings.cpp`, `src/beacon.h`,
  `src/client_tcp.cpp`, `src/gargle.cpp`, `src/dnsb.cpp`,
  `src/beacon_extc2.cpp`, `src/profile.cpp`, `src/channel.h`.
* Lab (build here): `<lab>\labs\loveletter` — `tools/c2_server.py`
  (team-server pattern), `tools/c2_measure.py` (wire rig),
  `tools/luv_crypto.py` + `src/Gcm.cpp` (AEAD pair),
  `tools/gcm_bcrypt_probe.cpp` (the CNG negative result).
* Tools supplied for the engagement: `D:\ShellcodePackPro_2.7.3`,
  `D:\VMProtect Lite`.
