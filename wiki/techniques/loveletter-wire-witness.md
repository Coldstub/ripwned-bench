# loveletter — wire witness (what the blue team sees)

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Mechanism: the TLS and HTTP fingerprint of the v3 channel and its upload leg,
plus the Suricata rules that key on them. The lab artifact that demonstrates
it is `labs/loveletter/tools/` (three capture tools and one rule replay
harness) and `labs/loveletter/rules/loveletter_v3.rules`.

Status: **verified (host, loopback)** — 2026-12-15. The upload leg was
captured from a real run of the shipped client (`build/upload_test.exe`
against `tools/c2_server.py --https-port`), not projected. One open item: the
rules have been replayed against the capture by the bench harness, not by a
Suricata binary — no Suricata on this host and the analysis VM is
unreachable (see "Gaps" at the bottom).

---

## 1. The two vantages

The v3 channel is HTTPS with the server identity pinned in the application
handshake, not by WebPKI. That splits what a defender can see in two:

| vantage | sees | how |
|---|---|---|
| **tls** | SNI, JA4, JA3, JA4S, certificate, handshake rate | any passive sensor — these live in the clear ClientHello |
| **http** | method, path, query string (the session token), user agent, content length | only where TLS is terminated: the nginx that fronts the team server, a TLS-inspecting middlebox, or a host with Schannel key logging |

A rule that mixes the two is a fiction: a passive sensor never sees the
`http.*` buffers. The ruleset is split accordingly and every rule carries a
`vantage` marker in its metadata.

`tools/tls_terminating_tap.py` implements the second vantage for the bench:
it terminates TLS in front of the real server and relays the v3 bytes
untouched, so the handshake pin still verifies against the real server while
the request line and headers become visible — the same rows nginx would
write to its access log.

## 2. Measured fingerprints

Client stack: WinHTTP on Windows 10 19045 (Schannel). Source of truth is the
captured ClientHello, not the documentation.

| | lab capture (target = IP literal, no SNI) | production shape (target = domain, SNI present) |
|---|---|---|
| JA4 | `t12i190700_d83cc789557e_7af1ed941c26` | `t12d190800_d83cc789557e_7af1ed941c26` |
| JA3 (md5) | `72a589da586844d7f0818ce684948eea` | `a0e9f5d64349fb13191bc781f81f42e1` |
| JA3 (string) | `771,49196-49195-…` | `771,49196-49195-…,0-5-10-11-13-35-23-65281,…` |

The `a` section changes in two places when SNI is present: the `i`→`d` flag
and the extension count (7 → 8, the server_name extension is added). The `b`
and `c` sections are unchanged, because the JA4 specification excludes SNI
and ALPN from the `c` hash. The JA3 digest **does** change, because JA3
hashes the extension list in advertised order and the SNI extension is in it.

**These are stack fingerprints, not application fingerprints.** The FoxIO
corpus contains a Windows-SChannel client (the AWS CLI on Windows, SNI
`discovery.cem.cloud.us`) whose JA4 and JA3 are byte-for-byte identical to
the values above — same cipher list, same advertised extension order, same
hashes. Any Windows program that talks HTTPS through WinHTTP matches. A
JA4-only rule therefore fires on the whole Windows fleet and is worthless as
an alert; it is useful as a **pivot** and as the JA4 half of a composite
rule. The UA (`WindowsSync/1.0`) and the session token are what actually
name this tool.

The SNI-present shape was verified two ways: derived from the captured
ClientHello by inserting the server_name extension at the position Schannel
emits it, and reproduced independently from the upstream corpus flow whose
SNI is a real domain.

## 3. The upload leg's wire shape

Measured on the run in the corpus header (chunk 4087, `src/C2.cpp`):

| frame | body | bucket | wire (HTTP body) |
|---|---|---|---|
| BEGIN | `op:u8｜kind:u8｜size:u64｜sha256[32]｜nameLen:u16｜name` = 53 B | 512 | **546** |
| DATA | `op:u8｜seq:u32｜chunk` = 4092 B | 4096 | **4130** |
| END | `op:u8｜sha256[32]｜chunkCount:u32` = 37 B | 512 | **546** |

Two corrections to the framing as it was first described in the discussion:

1. **The op byte is part of the body.** The DATA body is `op:u8 | seq:u32 |
   chunk` — 5 bytes of header plus the chunk, not 4. With chunk 4087 that
   gives a 4092 B body → 4096 B plaintext → 4130 B frame. The wire size is
   the same 4130 as the plan, but the arithmetic differs, and the chunk is
   4087 rather than 4092 (with 4092 the body is 4097, the padded frame is
   4101, and `chooseBucket` moves it to the 8192 bucket — double the bytes
   on the wire for every frame). The contract in `deploy/upload-channel.md`
   already states this; the capture confirms it. The boundary is projected
   with the server's own `v3_encode_padded` in
   `build/lab/upload_shape_4088.jsonl` (synthetic, regenerated with the
   op-byte-aware generator): chunk 4088 → body 4093 → **8192 bucket → 8226 B
   wire**, exactly double per DATA frame. An earlier 02:27 copy of that file
   predates the op-byte fix and wrongly shows 4130; do not cite it.
2. **Frame sizes are not uniform across a transfer.** The v3 padded
   plaintext is `u32le realLen | body`, so the frame lands on a bucket
   chosen from the *body* length: body ≤ 508 → 546 B on the wire, body
   509-1020 → 1058 B, body ≤ 4092 → 4130 B. The capture carries three
   distinct Content-Length values on `/api/v1/upload`: 4130 (full DATA
   frames, 31 of them), 546 (the 8 BEGIN/END frames plus the single DATA
   frame of a 311-byte file, 9 of them) and 1058 (the DATA frame of the
   908-byte file). "Every DATA frame is exactly 4130 B" holds for the bulk
   of a transfer, not for every frame. Both sizes are in the ruleset.

   The frame accounting is fully determined by the file size and the chunk
   size, so a sensor can predict a transfer's frame-length histogram from
   the file sizes alone:

   | file | size | chunks | frame sizes |
   |---|---|---|---|
   | creds.txt | 908 B | 1 | 1058 |
   | kl.log | 23000 B | 6 | 5 × 4130 + 1 × 4130 |
   | manifest.txt | 311 B | 1 | 546 |
   | 0badf00d.bin | 102175 B | 25 | 25 × 4130 |

   Predicted DATA frames {546: 1, 1058: 1, 4130: 31} + 8 BEGIN/END at 546
   = {546: 9, 1058: 1, 4130: 31}. Measured on the capture: 546 × 9,
   1058 × 1, 4130 × 31. Exact match.

## 4. The detection that needs no decryption

The v3 client opens a **new connection per HTTP request** — measured 11
requests / 11 connections on the beacon-only capture, and the upload leg
carries one POST per frame. So the upload leg is a burst of TLS handshakes
with an identical JA4 to one SNI:

- 8 MiB file at chunk 4087 → 2053 DATA frames → 2053 handshakes.
- The lab run: 41 upload POSTs + 84 polls = 125 handshakes in ~40 s.

That burst is the upload leg's real signature, and it survives TLS
encryption because the JA4 lives in the clear ClientHello. Rule **4200005**
matches it with `threshold: type threshold, track by_src, count 20, seconds
60`. The threshold is a placeholder — it must be retuned against a week of
benign traffic on the target network before it goes live (AGENTS.md 12).

## 5. The rules

`labs/loveletter/rules/loveletter_v3.rules` — 11 rules, SIDs 4200001-4200011,
linted with the bench rule linter (11 checked, 0 issues) and replayed against
the capture by `tools/rule_replay.py` (all 11 FIRED).

| sid | vantage | fires on |
|---|---|---|
| 4200001 | tls | SNI == the engagement domain (substituted at deploy time) |
| 4200002 | tls | JA4 `t12d190800_…` — production shape, Schannel stack |
| 4200003 | tls | JA4 `t12i190700_…` — lab shape, no SNI |
| 4200004 | tls | JA3 `a0e9f5d6…` — production shape |
| 4200005 | tls | ≥20 identical-JA4 handshakes to one source in 60 s — **the upload leg** |
| 4200006 | http | `POST /api/v1/upload?session=<32 hex>` |
| 4200007 | http | 4130 B body to `/api/v1/upload` — full DATA frames |
| 4200008 | http | 546 B body to `/api/v1/upload` — BEGIN/END, and files under 504 B |
| 4200009 | http | UA `WindowsSync/1.0` — lab build only; production rotates it |
| 4200010 | http | `GET /api/v1/tasks?session=<32 hex>` — the poll |
| 4200011 | http | 1058 B body to `/api/v1/upload` — DATA frame of a 504-1020 B file |

The three upload-route frame sizes (4130 / 546 / 1058) are the complete set
for chunk 4087: they are the 4096-, 512- and 1024-byte padding buckets. Any
file size lands in one of them, so the upload route is fully keyed by
length.

The engagement domain never enters the repo. Substitute it at deploy time:

```bash
sed -i "s/c2\.engagement-domain\.invalid/$C2_DOMAIN/g" loveletter_v3.rules
```

## 6. Joining the server's view to the sensor's view

the lab's point about validating the upload rule per session rather
than per host works, and the lab run shows exactly how the join has to be
made.

The server's `peer` field is `IP:port` and the port changes per request —
the client opens a new connection for every frame — so the lab run produced
**240 distinct peer values for one client IP**. A join on `peer` fails; a
join on the IP alone works.

The server also emits a `host` field, which is the value that actually
identifies the session: `BENCH-HOST` in the lab run. That is the
correct key for per-session correlation — the sensor sees a JA4 and a
source address, the server sees a host name, and the two meet on the
connection timestamps and the frame counts.

Concretely, per upload file the server logs `upload_begin` and
`upload_commit` with `name`, `size`, `chunks` and `sha256`, and the client
logs the same four files with the same sizes and chunk counts:

| file | size | chunks | server events |
|---|---|---|---|
| creds.txt | 908 B | 1 | begin + commit |
| kl.log | 23000 B | 6 | begin + commit |
| manifest.txt | 311 B | 1 | begin + commit |
| 0badf00d.bin | 102175 B | 25 | begin + commit |

`chunkCount` in the END frame equals `ceil(size / 4087)`, which the server
checks — so the frame count in the pcap (the number of 4130-byte bodies on
the upload route) is independently checkable against the server's own
record of the file. That is the per-session validation: pcap frame count ==
server `chunks` for the same file, same session, same timestamps.

The `X-Real-IP` handling in the server (`_peer()`) trusts the header only
when the socket peer is loopback — correct, since nginx is the only thing
that can reach 127.0.0.1:8443. In production the `peer` value will be the
real client IP from nginx, and the port will still churn per request.

## 7. Reproducing the captures

Three tools, all in `labs/loveletter/tools/`:

- `tls_tap.py` — transparent TCP relay that writes the client-facing leg as
  a libpcap file and dumps the first client flight. TLS is not terminated,
  so the bytes on the wire are the bytes a sensor sees. (The host has no
  capture driver: `pktmon` fails with "Cannot obtain current state", and
  the analysis VM at <analysis-vm-ip> is unreachable — 100% packet loss.)
- `tls_terminating_tap.py` — the decrypted vantage, logging method, path,
  query, UA and content length per request.
- `ja4_calc.py` — JA3/JA4/JA4S from a pcap or a raw handshake, with
  `--assume-sni` to project the production shape onto a lab ClientHello.
  Self-test asserts the canonical JA4 vector, the JA4S value from the
  upstream corpus, and the ALPN edge cases.
- `rule_replay.py` — evaluates the ruleset against a capture and prints
  FIRED / NOT FIRED per SID with the evidence row.
- `upload_shape.py` — projects the upload-leg wire shape from the server's
  own padding function, for when the route is not up yet.

## 7. Gaps

- **No Suricata binary ran.** The rules were linted with the bench linter
  and replayed by `tools/rule_replay.py`, which implements the keyword subset
  used here (ja4.hash, ja3.hash, tls.sni, http.method, http.uri,
  http.content_len, http.user_agent, http.start, threshold). It is a rule
  *semantics* harness, not an IDS. The first pass on a real sensor should
  be `suricata -r upload_wire.pcap -S loveletter_v3.rules -l eve.json` on a
  box that has Suricata, and the thresholds retuned against benign traffic.
- **The thresholds are placeholders.** 20 handshakes / 60 s was chosen from
  the lab's own upload rate, not from a baseline of real networks.
- **The SNI-present JA4/JA3 are derived, not captured**, because the lab
  targets an IP literal. The derivation is cross-checked against an
  independent corpus flow with a real SNI, and the derivation path is
  asserted in `ja4_calc.py --self-test`. A production capture should replace
  the derived value with a measured one.
- **No certificate or JA4S rule.** The server certificate is per-VPS and
  rotates with Let's Encrypt; the JA4S of the nginx front is stable but
  belongs to the deployment, not to the implant. Both are recorded in the
  finding row when the VPS exists.
- **The kernel sensor path is untested.** `pktmon` and the analysis VM are
  both unavailable on this host, so the pcap came from a relay rather than
  from a NIC. The payload bytes are the real wire bytes; the framing is
  the tap's, not the kernel's.

---

## References

- `labs/loveletter/rules/loveletter_v3.rules` — the ruleset, with the corpus
  header (paths, sha256, request counts).
- `labs/loveletter/tools/{tls_tap,tls_terminating_tap,ja4_calc,rule_replay,upload_shape}.py`
- `wiki/techniques/loveletter-chain.md` — the chain page (rung 2 v3 channel).
- `wiki/techniques/c2-evasion.md` — the wire-model contrast.
- AGENTS.md 4.5 (what counts as a C2 finding), 12 (detection engineering).
- FoxIO-LLC/ja4 — the JA4 specification and the upstream test corpus.
