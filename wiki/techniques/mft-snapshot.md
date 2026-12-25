# MFT snapshot — FSCTL_ENUM_USN_DATA

> **RIPwned - https://t.me/ripwned**
> **@imwfso**

Whole-volume file inventory in one IOCTL walk, no directory traversal.
Lab artifact: `labs/loveletter/src/MftSnap.{h,cpp}` (self-contained pair,
Win32 + STL, C++17 — liftable into any agent).

## Mechanism

`CreateFileW("\\\\.\\C:", GENERIC_READ, ...)` then a single
`DeviceIoControl(FSCTL_ENUM_USN_DATA)` loop. Each call walks a batch of
MFT records; the first 8 bytes of the output buffer are the resume FRN,
followed by a chain of `USN_RECORD`s carrying own FRN, parent FRN, name
and attributes. Paths are reconstructed afterwards by walking parent
chains up to the root directory (record 5).

## Host quirks measured (Win10 19045)

- The 24-byte V0 `MFT_ENUM_DATA` input returns `ERROR_INVALID_PARAMETER`
  (87). `MFT_ENUM_DATA_V1` with `Min/MaxMajorVersion = 2..3` works. The
  module tries V1 first, V0 fallback, and keeps one flavor per walk.
- Records come back as **V3**: `FILE_ID_128` FRNs (16 bytes each), which
  shifts every field. Branch on `MajorVersion`; the name always lives at
  `FileNameOffset`, and `FileNameLength` is in **bytes**
  (÷ `sizeof(WCHAR)` — dividing is not optional, names grow tails).
- An elevated token is required; non-elevated opens fail cleanly and the
  caller reports it.

## Verified result (2026-12-09, host, elevated)

```
[mft] 939867 entries -> C:\Users\...\LoveLetter\mft_snapshot.txt
```

Sample lines (full parent chains resolved):

```
C:\Program Files\dotnet\shared\Microsoft.NETCore.App\8.0.31\System.IO.FileSystem.Primitives.dll  FILE  32
C:\Windows\WinSxS\Manifests\amd64_microsoft-windows-d..optimization-cmdlet_..._.manifest        FILE  32
```

Probes used to isolate the quirks: `labs/loveletter/tools/mftprobe{2,3,4,6,7}.cpp`.

## Detection surface

- Volume handle open on `\\.\C:` (admin-only) — telemetried by most EDRs.
- `FSCTL_ENUM_USN_DATA` itself is a legitimate backup/indexing call
  (Everything, search indexers use it); the volume-open is the louder event.
- No per-file accesses: nothing in the walk touches the monitored file
  APIs — that is the point of the technique.

## Open questions

- Behaviour on NTFS volumes with a deleted USN journal (ENUM does not
  read the journal, but the range validation path is untested there).
- ReFS volumes: no MFT, IOCTL unsupported — fallback would be directory
  walk.
