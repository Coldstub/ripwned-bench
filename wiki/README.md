# wiki

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Lab notes — what was built, what it measured, what burned. Each page is tied to
the artifact that demonstrates it and carries the status of its numbers:
`verified` needs a second reproduction, `unverified` is one clean run, `burned`
means a sensor caught it. Evidence before opinion.

| Page | Subject |
|---|---|
| [`techniques/loveletter-antidetection-architecture.md`](techniques/loveletter-antidetection-architecture.md) | loveletter's bypass ladder from v0.5 to v0.9: stomping, the v3 HTTPS channel, EdrSim v4, and what each rung measured |
| [`techniques/loveletter-chain.md`](techniques/loveletter-chain.md) | The build-by-build chain progression: every artefact, its hash, what changed and why |
| [`techniques/loveletter-wire-witness.md`](techniques/loveletter-wire-witness.md) | The blue-team view of the v3 channel: TLS and HTTP fingerprints, the Suricata rules that key on them, validation per session |
| [`techniques/loveletter-dfir-checklist.md`](techniques/loveletter-dfir-checklist.md) | VM DFIR hand checklist (Defender + Windows logs) with the command and expected evidence for every item |
| [`techniques/c2-evasion.md`](techniques/c2-evasion.md) | Wire framing, cadence and the measurement rig for the C2 evasion ramp |
| [`techniques/c2-teamserver-spec.md`](techniques/c2-teamserver-spec.md) | A team-server protocol spec extracted from reference source, and the evasion ladder drawn from it |
| [`techniques/mft-snapshot.md`](techniques/mft-snapshot.md) | Whole-volume file inventory in one `FSCTL_ENUM_USN_DATA` walk — no directory traversal |
| [`techniques/tensor-shellcode.md`](techniques/tensor-shellcode.md) | Shellcode as a 16-bit float tensor: the static-evasion encoding and the loader that rebuilds it |

External references the bench keeps beside these pages are listed in the
top-level [README](../README.md).
