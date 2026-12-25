# DLL Proxy / Side-Loading — Analysis Checklist

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Built from the Star Telegram case (2026-11-04, Oxygen Forensic Detective crack) and cross-checked against:
`<reference-library>\A064-dll-proxy-framework` (technique + detection surface),
`<reference-library>\DFIR\...\0xlucipher_unified-dfir-skills\hunting\dll-sideloading-hunt` (hunt workflow),
`<reference-library>\DFIR\...\RaniloJohn_claude-blue\Skills\tools\defensive-tool-kape-eztools` (host evidence tooling),
MITRE ATT&CK T1574.001 / T1574.002, hijacklibs.net.

Rule for every step: **never execute the suspect files.** Hash, parse, list. Detonation only inside a VM.

---

## A. Static triage — "is this folder carrying a proxy?"

### A1. Hunt proxies by export-set match

A proxy DLL must keep the original's exports or the host process crashes. That is its one unavoidable static signature.
`proxy_hunt.py` flags a DLL when it (1) sits in an application directory, (2) shares its name with a
`System32` DLL, and (3) exports a superset of the system DLL's exports. It also reports packing.

```bash
python <lab>\labs\dll-proxy\proxy_hunt.py "D:\Oxygen Forensic Detective" --json out.json
```

Read the verdict column:

| verdict | meaning |
|---|---|
| `PROXY (exports all N system functions)` | exports are a superset of the system DLL's — proxy confirmed structurally |
| `partial-overlap (n/m), missing [...]` | forwards most but not all system exports — a proxy generated against a different Windows build; the missing names fingerprint the generator's source DLL |
| `signature=Valid / NotSigned / HashMismatch` | Authenticode of the flagged file. Structural proxies are only hostile when unsigned or hash-mismatched; vendors ship signed app-local copies (`libusb0.dll`, `D3Dcompiler_47.dll`, `DirectML.dll`) that are structurally identical to a proxy |
| `PACKED (code sections zero on disk)` | `.text/.rdata/.data` have raw size 0 — image lives in a packer section |
| `high-entropy carrier [name]` | a non-standard section > 1 MB with entropy > 7.5 (sampled at start / middle / end — a packer's plaintext stub sits at the front) — encrypted payload |
| `sideload-capable (exe in same dir)` | the DLL sits next to an executable that will load it |
| `odd sections [...]` | non-standard section names (packer/crypter) |

Expected on the Oxygen case (verified run, 574 PE files across the product, crack and 7-Zip control trees): all ten `version.dll` copies → `partial-overlap (16/17), missing ['GetFileVersionInfoByHandle']; sideload-capable (exe in same dir); PACKED (code sections zero on disk); high-entropy carrier ['.-k=']; odd sections ['.fptable', '.~yo', '.DCV', '.-k=']; signature=NotSigned`. The signed redists in the same tree come back `PROXY (exports all N system functions); signature=Valid` — same shape, cleared by the signature. The 7-Zip control tree prints nothing.

### A2. Signature — the one-line discriminator

A proxy next to a signed product is unsigned (or carries a cloned signature that fails validation).

```powershell
Get-ChildItem 'D:\Oxygen Forensic Detective' -Recurse -Filter version.dll |
  Get-AuthenticodeSignature | Select-Object Status, StatusMessage, SignerCertificate, Path
```

`NotSigned` or `HashMismatch` on a DLL inside a signed product = side-loading indicator (confidence: medium on its own, high with A1).

### A3. Section table by hand (what the packer hides)

```bash
python - <<'EOF'
import struct, math, collections
d = open(r"E:\...\CRACK\version.dll","rb").read()
e = struct.unpack_from("<I", d, 0x3c)[0]; n = struct.unpack_from("<H", d, e+6)[0]
opt = e+24; optsz = struct.unpack_from("<H", d, e+20)[0]; so = opt+optsz
ep = struct.unpack_from("<I", d, opt+16)[0]
for k in range(n):
    name, vs, va, rs, ro = struct.unpack_from("<8sIIII", d, so+k*40)
    b = d[ro:ro+rs]; c = collections.Counter(b); en = -sum(v/len(b)*math.log2(v/len(b)) for v in c.values()) if b else 0
    print(f"{name.rstrip(chr(0).encode()).decode():10} vsize={vs:>10} raw={rs:>10} entropy={en:.2f}", "<- entry" if va <= ep < va+max(vs,rs) else "")
EOF
```

What each pattern means:

- real code sections with `raw=0` + one high-entropy section → full-image packer (the Star loader: `.-k=` 7.88)
- `.themida*` sections → Themida (the crack's `OxyCheck64.dll`)
- `.vmp0/1/2` → VMProtect (the crack's `GetHWID.exe`)
- standard sections, normal entropy → unpacked proxy, go straight to section C

### A4. Exports and imports — what the loader needs before it decrypts

```bash
dumpbin /exports version.dll      # or: python proxy_hunt.py <dir>  (n_exports column)
dumpbin /imports version.dll      # or read the imports of interest line
```

- 16 exports named `GetFileVersionInfo*`, `VerQueryValue*`, `VerFindFile*`, `VerInstallFile*`, `VerLanguageName*` → it is impersonating `version.dll`.
- A packed loader shows only what its stub needs: typically `LoadLibraryA/W`, `GetProcAddress`, `VirtualAlloc/VirtualProtect`, one `ShellExecute*`. No `WinHttp*`/`URLDownloadToFile*` in the clear means the download API is resolved at runtime after decryption.

---

## B. Host evidence — "did it run, and what did it write?"

Windows 10 has no DLL-load audit by default, so the chain is reconstructed from file timestamps
and execution artifacts. Work in this order:

### B1. Timestamp chain (always available)

```powershell
Get-ChildItem 'D:\Oxygen Forensic Detective' -Recurse -Filter version.dll |
  Select-Object FullName, CreationTime, LastWriteTime
Get-ChildItem 'D:\<victim app dir>' -Filter *.exe | Select-Object Name, CreationTime, LastWriteTime, Length
```

Record: DLL `CreationTime` → payload `CreationTime`. In the Star case: 23:35:18 → 23:37:54 (156 s).
A payload written seconds-to-minutes after a proxy DLL lands is the loader at work.

### B2. USN journal — the file-write ledger

The NTFS change journal on the volume records every create/write with a timestamp. It survives
deletion of the files themselves.

```powershell
# with Eric Zimmerman's MFTECmd (KAPE/EZ tools)
MFTECmd.exe -f 'D:\$Extend\$UsnJrnl:$J' --csv C:\temp\usn --csvf usn.csv
# then filter: paths containing version.dll, Telegram.exe, td-portable, between 23:30 and 23:45 on 2026-11-04
```

Look for the payload path's `FileCreate` + `DataWrite` entries and the proxy DLL's `FileCreate` — same volume,
same window. Reason codes `0x80000000 | 0x2` (FileCreate | DataExtendTruncation) on the payload confirm a fresh write, not an in-place patch.

### B3. Execution artifacts — which binaries actually ran

```powershell
PECmd.exe -f 'C:\Windows\Prefetch\' --csv C:\temp\pf       # needs admin; look for OXYDETECTIVE.EXE-*.pf, GETHWID.EXE-*.pf, KEYGEN/patcher .pf
AmcacheParser.exe -f 'C:\Windows\AppCompat\Programs\Amcache.hve' --csv C:\temp\am   # first-run times per binary
AppCompatCacheParser.exe -f SYSTEM --csv C:\temp\shim                           # Shimcache: path + last-modified, not execution proof on its own
```

Correlate: the host EXE whose Prefetch `.pf` has a run count/timestamp between the DLL's creation and the payload's creation is the process the loader ran in.

### B4. Live / logged module loads (if available)

```powershell
Get-Process <host> -Module | Where-Object { $_.FileName -notlike 'C:\Windows\*' } | Select-Object ModuleName, FileName   # live only
# Sysmon Event ID 7 (ImageLoaded) — if the box had Sysmon with module logging:
#   ImageLoaded ends with \version.dll AND ImageLoaded not starts with C:\Windows\  AND Image is a signed product binary
```

### B5. Framework artefacts

DLLProxyFramework (A064) embeds the original DLL and extracts it to `%TEMP%\proxy_fw\original_<name>.dll`
at load, deleting it on `DLL_PROCESS_DETACH`. Check both temp roots; absence is not an exclusion (clean exit removes it),
presence is a hard link to that framework.

---

## C. IDA — confirming the proxy and reading the loader

### C1. Load and orient (IDA MCP, JSON-RPC at `http://localhost:13337/mcp`)

```json
{"method":"get_metadata"}                                       // base, sha256 — confirm you opened the right file
{"method":"list_strings","params":{"offset":0,"count":200}}     // packed stubs show few strings
```

Exports: `View > Open subviews > Exports` (GUI) — 16 forwarded names confirm the impersonation even when packed.

### C2. Entry point — where the loader begins

The `AddressOfEntryPoint` tells you which section runs first. Packed proxy → entry inside the packer section.

```json
{"method":"decompile_function","params":{"address":"0x<entrypoint_va>"}}
```

A packer stub decompiles to a loop of `VirtualAlloc` / XOR / `VirtualProtect` calls — unreadable logic, clear intent.

### C3. What the unpacked proxy looks like (reference shape)

```c
// DllMain — runs under the loader lock; real work is pushed to a thread
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        HMODULE real = LoadLibraryA("original_version.dll");     // or extract from a resource first
        fp_GetFileVersionInfoA = GetProcAddress(real, "GetFileVersionInfoA");
        fp_GetFileVersionInfoW = GetProcAddress(real, "GetFileVersionInfoW");
        /* ... one per export ... */
        CreateThread(NULL, 0, payload_main, NULL, 0, NULL);        // loader — downloads / runs the next stage
    }
    return TRUE;
}

// one trampoline per export — jmp [fp]; identical to an IAT thunk
void GetFileVersionInfoA(void) { __asm jmp qword ptr [fp_GetFileVersionInfoA]; }
```

In IDA: each export is a 6-byte `jmp qword ptr [rip+X]` into a `.data` function-pointer table;
`get_xrefs_to` on a table entry leads to the `GetProcAddress` loop in `DllMain`; the thread start
routine is the loader. That routine is where the Star loader's download URL lives — after decryption.

### C4. Getting the decrypted image (packed case)

Static analysis ends at the entropy wall. Two ways through, both inside a VM with a snapshot:

1. **Memory dump after load** — run the host EXE, then `pe-sieve.exe /pid <host> /imp 3` or x64dbg+Scylla
   "dump memory". Load the dump in IDA (or run the string scan on it). The export table, the URL, the payload API calls
   are all in the clear there.
2. **Network capture during detonation** — `pktmon` / Wireshark on the VM's adapter. The loader's download is a
   single large GET (the Star payload is 255 MB); the Host header is the distribution URL. In the Star case that URL
   was not recovered statically — the VM run is the open item.

### C5. Verify, don't trust

Every address in the writeup (`<incident-writeup>`) is a GUI jump target.
Confirm: the hook at `sub_1414BE518` ends in `sub_1435D1C78`; the export-loop at `sub_1435D30A4`; the migrate
POST at `sub_1435C0AD0`.

---

## D. Rebuilding the chain (red team lab) — `<lab>\labs\dll-proxy`

Goal: a lab-only reproduction of **proxy DLL → loader thread → second stage**, to validate detection and
document the TTP from the attacker's side. Everything binds to 127.0.0.1, same convention as `labs\loveletter`.

1. **Pick the host DLL.** `version.dll` (what the real chain used) — loaded by name by most GUI apps, 16 exports.
2. **Generate the proxy.** `python generate.py C:\Windows\System32\version.dll --payload --embed --block`
   (DLLProxyFramework, A064) or hand-roll with the `.def` + trampoline pattern in C3.
3. **Payload slot = loader.** `payload.c` does: HTTP GET `http://127.0.0.1:8080/stage2.bin` → write to a
   lab path → `ShellExecuteW` it. Serve `stage2.bin` from `python -m http.server 8080` on the host.
4. **Victim EXE.** Any small signed-looking binary that calls `GetFileVersionInfoW` — `test_host.c` in A064.
5. **Validate the hunt.** Run `proxy_hunt.py` on the build output — must report `PROXY`. Then run it against a
   clean folder — must report nothing. Then detonate in the VM with Sysmon Event 7 on and confirm the B4 query fires.
6. **Document the detection surface** from A064: `%TEMP%\proxy_fw\` drop, `HashMismatch` under `WinVerifyTrust`,
   `jmp [rip+X]` trampolines in non-system DLLs, unsigned DLL loaded by signed EXE.

---

## E. What the public record already holds

| Chain stage | Documented? | Reference |
|---|---|---|
| Crack / keygen lure → DLL sideloading → stealer | yes, routine | ACRStealer via keygen lures (Mallory); OXLoader with fake activators on GitLab (Malwarebytes, 2026-11); AhnLab ASEC 2026-09: 9.2% of infostealer samples used DLL side-loading, top DLLs `python37.dll`, `POWRPROF.dll`, `jli.dll`; HijackLoader via pirated software → Vidar; BoryptGrab via signed WinGUP + trojanized `libcurl.dll` |
| Open-source proxy generators | yes, many | `namazso/dll-proxy-generator`, `Flangvik/SharpDllProxy`, `PatchRequest/DLLProxyFramework`, `mrexodia/perfect-dll-proxy`, `DLLirant`, `Spartacus` |
| `tdata` theft as the payload goal | yes, routine | PupkinStealer (StormKitty lineage); crates.io `sharpnes` (2026-10); npm `MicrosoftSystem64`; Odyssey Stealer |
| **Proxy loader → trojanized Telegram rebuilt from source with the implant compiled in** | **not in any of these references** | the Star case — the victim keeps a "working" client and re-enters password + 2FA into it |

The delivery half is commodity. The payload half is the part worth publishing.
