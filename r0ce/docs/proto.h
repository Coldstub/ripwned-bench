// RIPwned - https://t.me/ripwned
// @imwfso
/* proto.h — r0ce UM<->KM wire protocol, v1 (frozen for P1, extensible to P3)
 * Lang: C11, no Windows headers required (stdint-only structs, CTL_CODE
 *       fallback below). Compiles standalone for lint AND inside r0ce.sys
 *       (WDK 10.0.28000 km, ntddk.h first) / r0ce.exe (windows.h first) —
 *       when a Windows header is already present its real CTL_CODE wins.
 *
 * Grounded in CE DBK sources (<cheat-engine-install>\DBKKernel), digested 2026-12-15:
 *
 * 1. IOPLDispatcher.h/.c: every CE IOCTL is CTL_CODE(FILE_DEVICE_UNKNOWN,
 *    0x0800+n, METHOD_BUFFERED). READMEMORY input is
 *    {UINT64 processid; UINT64 startaddress; WORD bytestoread;} with the read
 *    data echoed back INTO THE SAME SystemBuffer — hard 64KiB cap and a double
 *    copy per read. r0ce splits control vs bulk and uses OUT_DIRECT/IN_DIRECT
 *    with a 1MiB cap (R0CE_BULK_MAX).
 *
 * 2. memscan.c ReadProcessMemory/WriteProcessMemory are KeAttachProcess-based.
 *    CE has NO attach-free path; r0ce backend 0 (CR3/PTE walk, zero target
 *    scheduler state) is the differentiator. Backend is per-request, not global.
 *
 * 3. The "region map that makes first scan fast" is NOT ultimap2. It is the
 *    PTE access-bit monitor: IOCTL_CE_STARTACCESMONITOR ->
 *    markAllPagesAsNeverAccessed() (clears PTE.A over the whole user VA space
 *    via walkPagingLayout), then ENUMACCESSEDMEMORY (returns bytes needed) +
 *    GETACCESSEDMEMORYLIST (fills PRANGE {UINT64 StartAddress; UINT64
 *    EndAddress}[], adjacent accessed pages grouped by StoreAccessedRanges).
 *    R0CE_RANGE below is binary-identical to PRANGE so CE-derived UM scan code
 *    ports 1:1.
 *
 * 4. ultimap2.c is Intel Processor Trace: IA32_RTIT_CTL (0x570) with CR3Filter
 *    + IA32_RTIT_CR3_MATCH (0x572) set from EPROCESS (hardcoded offsets +0x278
 *    user DirectoryTableBase, +0x28 kernel DTB — build-specific, the exact
 *    practice our PDB-derived offsets.h + startup self-check replaces), ToPA
 *    tables over MmAllocateContiguousMemorySpecifyCache, per-CPU setup via
 *    KeInsertQueueDpc, buffers handed to UM as ULTIMAP2DATAEVENT {UINT64
 *    Address; UINT64 Size; UINT64 CpuID}. Reserved here as the P5 coverage
 *    command family (0x00Fx); NOT part of P1/P2 scanning.
 *
 * 5. CE userland scan-file layout (Cheat Engine\memscan.pas, commontypedefs.pas)
 *    that the r0ce UM scanner reproduces so .CT tables and savedscan logic are
 *    reusable:
 *      <scanresultdir>\ADDRESSES.TMP  — found addresses, sizeof(ptruint)=8 each;
 *                                       bit scans: TBitAddress {u64 address; u64 bit};
 *                                       group scans: u64 address + dword[groupdatalen]
 *      <scanresultdir>\MEMORY.TMP     — raw value snapshot, index-aligned with
 *                                       ADDRESSES.TMP (delta/rescan reads it back)
 *      ADDRESSES.UNDO / MEMORY.UNDO   — previous generation kept for undo
 *      ADDRESSES-<tid>.TMP / MEMORY-<tid>.TMP — per-scanner-thread shards,
 *                                       merged+renamed at scan end
 *      First-scan region header: TMemoryRegion {u64 BaseAddress; u64 MemorySize;
 *                                       bool IsChild; ptr startaddress} — the two
 *                                       pointer/bool fields are UM-local; r0ce
 *                                       serializes only {base,size} (R0CE_REGION).
 *
 * 6. Anti-patterns in CE we explicitly do NOT copy:
 *      - returning raw kernel pointers to UM (IOCTL_CE_GETPEPROCESS returns
 *        PEPROCESS; IOCTL_CE_GETMEMORYRANGES returns the kernel VA of
 *        MmGetPhysicalMemoryRanges' output + size). Every r0ce response field
 *        is UM-safe by construction; targets are referenced by opaque cookie.
 *      - exposing physical-memory / MSR / CRn read-write to UM
 *        (IOCTL_CE_READPHYSICALMEMORY, READMSR/WRITEMSR, GETCR0/GETCR4/
 *        SETCR4). That surface is verbatim Microsoft's vulnerable-driver
 *        blocklist criteria (BYOVD pt2, vu.ls) — an AC-sim P1 item. Release
 *        r0ce.sys has NO such commands; debug builds gate them at compile time.
 */

#ifndef R0CE_PROTO_H
#define R0CE_PROTO_H

#include <stdint.h>
#include <assert.h>   /* static_assert macro in C11; keyword in C++ */

/* Pull real CTL_CODE when building against the SDK; fall back to the stable
 * ABI formula for standalone parses (lint, host-side tooling, tests). */
#if defined(_KERNEL_MODE) && !defined(CTL_CODE)
#include <ntddk.h>
#endif
#ifndef CTL_CODE
#ifndef FILE_DEVICE_UNKNOWN
#define FILE_DEVICE_UNKNOWN 0x00000022
#endif
#ifndef FILE_ANY_ACCESS
#define FILE_ANY_ACCESS   0x0000
#define FILE_READ_ACCESS  0x0001
#define FILE_WRITE_ACCESS 0x0002
#endif
#ifndef METHOD_BUFFERED
#define METHOD_BUFFERED   0
#define METHOD_IN_DIRECT  1
#define METHOD_OUT_DIRECT 2
#define METHOD_NEITHER    3
#endif
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#endif

/* ------------------------------------------------------------------ *
 * Transport                                                          *
 * ------------------------------------------------------------------ */

/* Device: \Device\R0CE<boot-suffix>, symlink created only for the session's
 * lifetime (P3: ACS-P3-02). SDDL: "D:P(A;;GA;;;BA)(A;;GA;;;SY)" — admins+SY
 * only (P1: ACS-P1-01). Dangerous IOCTLs carry FILE_READ|FILE_WRITE access
 * requirements; FILE_ANY_ACCESS appears nowhere (ACS-P1-02). */
static const wchar_t R0CE_DEVICE_NAME[] = L"\\Device\\R0CE";
static const wchar_t R0CE_SYMLINK_NAME[] = L"\\DosDevices\\R0CE";
static const wchar_t R0CE_DEVICE_SDDL[] = L"D:P(A;;GA;;;BA)(A;;GA;;;SY)";

enum {
    IOCTL_R0CE_CTL        = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED,   FILE_READ_ACCESS | FILE_WRITE_ACCESS),  /* 0x0022E400 */
    IOCTL_R0CE_BULK_READ  = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_OUT_DIRECT, FILE_READ_ACCESS | FILE_WRITE_ACCESS),  /* 0x0022E406 */
    IOCTL_R0CE_BULK_WRITE = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_IN_DIRECT,  FILE_READ_ACCESS | FILE_WRITE_ACCESS)   /* 0x0022E409 */
};

/* Status convention — FROZEN contract for the CTL and BULK_READ paths.
 * (This lived in a driver comment before; it is wire contract, so it lives
 * here and both sides implement it literally.)
 *
 *   - Any request whose framing parsed (input buffer >= R0CE_REQ_HDR, magic
 *     and version match, body_in == in_len - sizeof(R0CE_REQ_HDR)) completes
 *     the IRP with STATUS_SUCCESS and IoStatus.Information =
 *     sizeof(R0CE_RSP_HDR) + body_bytes; the verdict travels in rsp.status as
 *     an NTSTATUS value (0 = success). UM MUST read rsp.status —
 *     DeviceIoControl returning TRUE does NOT mean the command succeeded.
 *   - An input buffer shorter than R0CE_REQ_HDR still gets a R0CE_RSP_HDR
 *     written (seq = 0 — nothing to echo) with
 *     rsp.status = STATUS_INFO_LENGTH_MISMATCH (0xC0000004).
 *   - IRP-level failure (DeviceIoControl FALSE, GetLastError meaningful, no
 *     valid response header) ONLY for: a wrong IOCTL code, or
 *     OutputBufferLength < sizeof(R0CE_RSP_HDR).
 *   - Per-command verdicts after framing parsed, all carried in rsp.status
 *     (IRP still STATUS_SUCCESS):
 *       STATUS_INVALID_PARAMETER        0xC000000D  bad magic
 *       STATUS_REVISION_MISMATCH        0xC0000059  bad ver
 *       STATUS_INFO_LENGTH_MISMATCH     0xC0000004  body_in != actual / wrong body size
 *       STATUS_BUFFER_TOO_SMALL         0xC0000023  response body does not fit (header written, body_bytes 0)
 *       STATUS_NOT_SUPPORTED            0xC00000BB  reserved-unimplemented id, OR guard not armed
 *       STATUS_INVALID_DEVICE_REQUEST   0xC0000010  unknown / not-in-slice id
 *   - Offsets guard not armed (ACS-P1-10): every command, PING included,
 *     answers rsp.status = STATUS_NOT_SUPPORTED, body_bytes = 0; driver stays loaded.
 *   - BULK_WRITE has NO response header: IoStatus alone (layout below).
 */

/* Deviation from the proposed "1 control + 1 bulk": bulk WRITE gets its own
 * IN_DIRECT code. OUT_DIRECT cannot carry a 1MiB input payload, and stuffing
 * writes into the buffered CTL path would reintroduce CE's 64KiB/double-copy
 * problem for freeze-restore bursts. Small single-shot reads may still use the
 * CTL path (R0CE_CMD_READ) for convenience below 4KiB.
 *
 * IN_DIRECT has NO response buffer: the write is acknowledged through IoStatus
 * alone (Status/Information) — see the buffer-layout block below. Do not add
 * a response header to that path; the I/O manager will not deliver it. */

enum {
    R0CE_MAGIC        = 0x30435230u,   /* '0CR0' little-endian */
    R0CE_PROTO_VER    = 1,
    R0CE_BULK_MAX     = (1u << 20),    /* 1 MiB per bulk IRP */
    R0CE_CTL_READ_MAX = 0x1000u        /* 4 KiB inline read cap on CTL path */
};

/* status fields carry NTSTATUS values as plain uint32_t — ntstatus.h is NOT
 * included so this header stays standalone. */

typedef struct _R0CE_REQ_HDR {
    uint32_t magic;       /* R0CE_MAGIC */
    uint16_t ver;         /* R0CE_PROTO_VER */
    uint16_t cmd;         /* R0CE_CMD_* */
    uint32_t seq;         /* per-handle counter, echoed in response */
    uint32_t body_in;     /* bytes of command body after this header */
    uint32_t body_out;    /* capacity reserved for response body */
    uint32_t flags;       /* R0CE_REQF_* */
} R0CE_REQ_HDR;                          /* 24 bytes */

typedef struct _R0CE_RSP_HDR {
    uint32_t magic;       /* R0CE_MAGIC */
    uint16_t ver;         /* R0CE_PROTO_VER */
    uint16_t reserved;
    uint32_t seq;         /* mirrors request */
    uint32_t status;      /* NTSTATUS; partial success allowed (R0CE_RSPF_PARTIAL) */
    uint32_t body_bytes;  /* response body bytes actually written */
    uint32_t flags;       /* R0CE_RSPF_* */
} R0CE_RSP_HDR;                          /* 24 bytes */

enum {
    R0CE_REQF_NONE       = 0x0000u,
    R0CE_REQF_ALLOW_PART = 0x0001u   /* partial reads OK (default behavior) */
};

enum {
    R0CE_RSPF_PARTIAL    = 0x0001u,   /* body_bytes < requested (gap hit) */
    R0CE_RSPF_BACKEND_FB = 0x0002u   /* requested backend failed, fell back */
};

/* R0CE_RSP_HDR and the R0CE_RSPF_* flags exist on the CTL and BULK_READ
 * paths only. BULK_WRITE has no response buffer at all (see below). */

/* Bulk IRP buffer layout (METHOD_NEITHER is never used in r0ce):
 *
 *   BULK_READ  (IOCTL_R0CE_BULK_READ, METHOD_OUT_DIRECT):
 *     SystemBuffer = R0CE_REQ_HDR + R0CE_BULK_REQ
 *                    (input only — the I/O manager does not copy
 *                    SystemBuffer anywhere for direct methods)
 *     Output MDL   = R0CE_RSP_HDR + raw bytes
 *                    IoStatus.Information = total bytes put in the MDL,
 *                    header included.
 *
 *   BULK_WRITE (IOCTL_R0CE_BULK_WRITE, METHOD_IN_DIRECT):
 *     SystemBuffer = R0CE_REQ_HDR + R0CE_BULK_REQ
 *                    input only. IRP_BUFFERED_IO is set for METHOD_BUFFERED
 *                    only, so the system buffer is NEVER copied back to the
 *                    caller on IN_DIRECT — the driver must not write a
 *                    response header there (it would go nowhere).
 *     Input MDL    = raw bytes to write (locked IoReadAccess; the driver
 *                    reads it via MmGetSystemAddressForMdlSafe)
 *     Response     = IoStatus ONLY:
 *                      Status      = STATUS_SUCCESS (0x00000000), or
 *                                    STATUS_PARTIAL_COPY (0x8000000D) when
 *                                    Information < requested size
 *                      Information = bytes actually written
 *                    No R0CE_RSP_HDR, no R0CE_RSPF_* flags, nothing to
 *                    parse on this path. Both statuses are NT_SUCCESS, so
 *                    UM reads the byte count from lpBytesReturned and does
 *                    not treat a warning as failure.
 *
 *   UM caller shape for BULK_WRITE (DeviceIoControl):
 *     lpInBuffer      = R0CE_REQ_HDR + R0CE_BULK_REQ   -> SystemBuffer
 *     lpOutBuffer     = the payload bytes to WRITE     -> becomes the MDL
 *     nOutBufferSize  = payload length. The payload is passed as the
 *                       "output" parameter because lpOutBuffer is what the
 *                       I/O manager turns into the MDL of a direct-method
 *                       IOCTL; lpInBuffer only ever reaches SystemBuffer.
 *     lpBytesReturned = Information = bytes written; partial when
 *                       lpBytesReturned < nOutBufferSize.
 *     Header checks: req.cmd == R0CE_CMD_BULK_WRITE, req.body_in ==
 *     sizeof(R0CE_BULK_REQ); req.body_out is ignored on this path. */

/* ------------------------------------------------------------------ *
 * Commands                                                           *
 * ------------------------------------------------------------------ */

/* P1 */
enum {
    R0CE_CMD_PING        = 0x0001u,  /* in: none. out: R0CE_PING_RSP */
    R0CE_CMD_ATTACH      = 0x0002u,  /* in: R0CE_ATTACH_REQ. out: R0CE_ATTACH_RSP */
    R0CE_CMD_DETACH      = 0x0003u,  /* in: R0CE_COOKIE_REQ. out: none */
    R0CE_CMD_PROC_INFO   = 0x0004u,  /* in: R0CE_COOKIE_REQ. out: R0CE_PROC_INFO_RSP */
    R0CE_CMD_MODULES     = 0x0005u,  /* in: R0CE_MODULES_REQ. out: count + R0CE_MODULE[] */
    R0CE_CMD_READ        = 0x0006u,  /* in: R0CE_READ_REQ. out: raw bytes (<= R0CE_CTL_READ_MAX) */
    R0CE_CMD_REGIONS     = 0x0007u,  /* in: R0CE_REGIONS_REQ. out: R0CE_REGIONS_RSP + R0CE_REGION[] */
    /* P1 access-bit monitor (CE STARTACCESMONITOR / ENUMACCESSEDMEMORY / GETACCESSEDMEMORYLIST) */
    R0CE_CMD_ACC_RESET   = 0x0008u,  /* in: R0CE_COOKIE_REQ — clear PTE.A over user VA space */
    R0CE_CMD_ACC_ENUM    = 0x0009u,  /* in: R0CE_COOKIE_REQ. out: R0CE_ACC_ENUM_RSP (bytes needed) */
    R0CE_CMD_ACC_LIST    = 0x000Au,  /* in: R0CE_ACC_LIST_REQ. out: R0CE_RANGE[] */
    /* bulk (own IOCTL codes, cmd still validated in header) */
    R0CE_CMD_BULK_READ   = 0x000Bu,  /* body: R0CE_BULK_REQ */
    R0CE_CMD_BULK_WRITE  = 0x000Cu,  /* body: R0CE_BULK_REQ */
    /* P2 (reserved, shapes frozen later) */
    R0CE_CMD_FREEZE_SET  = 0x0040u,
    R0CE_CMD_FREEZE_CLR  = 0x0041u,
    R0CE_CMD_FREEZE_LIST = 0x0042u,
    /* P3 stealth (reserved) */
    R0CE_CMD_STEALTH     = 0x0060u,
    /* P5 hypervisor bridge (reserved; Intel PT coverage lands in this family) */
    R0CE_CMD_HV_PROBE    = 0x00F0u,
    R0CE_CMD_HV_COVERAGE = 0x00F1u
};

/* ------------------------------------------------------------------ *
 * Memory backends — per request, never a global mode                   *
 * ------------------------------------------------------------------ */
enum {
    R0CE_BACKEND_CR3WALK = 0u,  /* default: PML4->PTE from target DTB, map
                                 * target PFN through scratch PTE. Never
                                 * touches target scheduler/APC state. */
    R0CE_BACKEND_MMCOPY  = 1u,  /* MmCopyVirtualMemory (compat/fallback) —
                                 * internally attaches via KeStackAttachProcess,
                                 * so the KiStackAttachProcess oracle counts it */
    R0CE_BACKEND_MDL     = 2u,  /* IoAllocateMdl + MmProbeAndLockPages path */
    R0CE_BACKEND_ATTACH  = 3u   /* KeStackAttachProcess + KeUnstackDetachProcess
                                 * called DIRECTLY — never KeAttachProcess — so
                                 * the single KiStackAttachProcess oracle covers
                                 * both backend-1 and backend-3 (ACS-P1-05b).
                                 * CE parity, last resort only. */
};

/* ------------------------------------------------------------------ *
 * Bodies                                                               *
 * ------------------------------------------------------------------ */

typedef struct _R0CE_COOKIE_REQ {
    uint64_t cookie;
} R0CE_COOKIE_REQ;

typedef struct _R0CE_PING_RSP {
    uint32_t proto_ver;
    uint32_t nt_build;        /* driver's validated NtBuildNumber */
    uint32_t features;        /* R0CE_FEAT_* bitmask */
    uint32_t reserved;
} R0CE_PING_RSP;

enum {
    R0CE_FEAT_CR3WALK = 0x0001u,
    R0CE_FEAT_ACCMON  = 0x0002u,
    R0CE_FEAT_STEALTH = 0x0004u,  /* P3 */
    R0CE_FEAT_HV      = 0x0008u   /* P5 */
};

typedef struct _R0CE_ATTACH_REQ {
    uint32_t pid;
    uint32_t backend_pref;    /* R0CE_BACKEND_* default for this target */
    uint64_t reserved;
} R0CE_ATTACH_REQ;

typedef struct _R0CE_ATTACH_RSP {
    uint64_t cookie;          /* opaque. NOT a kernel pointer — index into the
                               * session table XORed with a per-boot random.
                               * PEPROCESS never crosses the boundary
                               * (contrast CE IOCTL_CE_GETPEPROCESS). */
    uint32_t backend_effective;
    uint32_t is_wow64;
} R0CE_ATTACH_RSP;

typedef struct _R0CE_PROC_INFO_RSP {
    uint64_t image_base;      /* target main module base (user VA — safe) */
    uint32_t session_id;
    uint32_t protect;         /* EPROCESS ProtectionLevel (PPL state, read-only info) */
    uint32_t is_debugged;
    uint32_t name_len;        /* bytes, UTF-16 */
    uint8_t  image_name[64];  /* sanitized copy, no EPROCESS/PEB/kernel VAs */
} R0CE_PROC_INFO_RSP;

typedef struct _R0CE_MODULES_REQ {
    uint64_t cookie;
    uint32_t start_index;
    uint32_t max_count;
} R0CE_MODULES_REQ;

typedef struct _R0CE_MODULE {
    uint64_t base;            /* user-space module bases only in v1 */
    uint32_t size;
    uint32_t name_len;
    uint8_t  name[64];        /* UTF-16, truncated */
} R0CE_MODULE;

typedef struct _R0CE_READ_REQ {
    uint64_t cookie;
    uint64_t address;         /* target VA */
    uint32_t size;            /* <= R0CE_CTL_READ_MAX on CTL path */
    uint8_t  backend;         /* R0CE_BACKEND_* */
    uint8_t  reserved[3];
} R0CE_READ_REQ;

typedef struct _R0CE_BULK_REQ {
    uint64_t cookie;
    uint64_t address;         /* target VA, any alignment */
    uint32_t size;            /* 1 .. R0CE_BULK_MAX */
    uint8_t  backend;
    uint8_t  reserved0;
    uint16_t reserved1;
    uint64_t reserved2;       /* P2: scatter/gather element+stride */
} R0CE_BULK_REQ;

typedef struct _R0CE_REGIONS_REQ {
    uint64_t cookie;
    uint64_t start;           /* walk from this VA */
    uint32_t max_entries;
    uint32_t mode;            /* 0 = ZwQueryVirtualMemory via kernel handle:
                               *     full MBI fidelity (State/Protect/Type).
                               * 1 = PTE walk (attach-free, coarse: present +
                               *     RW only, CE GetMemoryRegionData parity). */
} R0CE_REGIONS_REQ;

typedef struct _R0CE_REGIONS_RSP {
    uint32_t count;
    uint32_t reserved;
    uint64_t next_address;    /* 0 when enumeration finished */
} R0CE_REGIONS_RSP;

typedef struct _R0CE_REGION {
    uint64_t base;
    uint64_t size;
    uint32_t protect;         /* PAGE_* (winnt). mode1: only PAGE_NOACCESS /
                               * PAGE_READONLY / PAGE_READWRITE granularity —
                               * PTE has no execute-vs-data distinction below
                               * the NX bit; CE collapses to EXECUTE_READ(WRITE). */
    uint32_t state;           /* MEM_COMMIT / MEM_FREE / MEM_RESERVE (mode0) */
    uint32_t type;            /* MEM_IMAGE / MEM_MAPPED / MEM_PRIVATE (mode0) */
    uint32_t source;          /* 0 = MBI, 1 = PTE-walk */
} R0CE_REGION;

/* Access-bit monitor — CE-binary-compatible range record.
 * memscan.h PRANGE is {UINT64 StartAddress; UINT64 EndAddress;} (inclusive
 * end). StoreAccessedRanges groups runs of A=1 pages; enumAllAccessedPages
 * returns total bytes needed before the list call. Same three-step flow:
 * ACC_RESET -> ACC_ENUM -> ACC_LIST. */
typedef struct _R0CE_RANGE {
    uint64_t start;
    uint64_t end;             /* inclusive */
} R0CE_RANGE;

typedef struct _R0CE_ACC_ENUM_RSP {
    uint32_t range_count;
    uint32_t bytes_needed;    /* range_count * sizeof(R0CE_RANGE) */
} R0CE_ACC_ENUM_RSP;

typedef struct _R0CE_ACC_LIST_REQ {
    uint64_t cookie;
    uint32_t max_bytes;
    uint32_t reserved;
} R0CE_ACC_LIST_REQ;

/* RESERVED — P3 opt-in kernel-resident freeze; shape NOT frozen, and nothing
 * in P1/P2 emits or accepts this record.
 *
 * CE's freeze is user-mode: a timer thread in the CE process writes through
 * the driver, and DBKKernel has no kernel-resident freeze at all. r0ce P2
 * mirrors that — the UM scanner owns the address list and pushes values via
 * BULK_WRITE (R0CE_CMD_FREEZE_SET/CLR/LIST are UM-side bookkeeping, not
 * kernel list mutations). A kernel DPC rewriting N addresses on a fixed
 * cadence is a periodic writer in the target with a PTE A/D footprint
 * (ACS-P3-06 territory) and keeps running if UM dies, so kernel-side freeze
 * only lands in P3 behind an explicit opt-in with jitter. The 88-byte
 * placeholder is kept solely so the R0CE_CMD_FREEZE_* reservations stay
 * compile-checked; re-shaping it does not bump R0CE_PROTO_VER. */
typedef struct _R0CE_FREEZE_ENTRY {
    uint64_t cookie;
    uint64_t address;
    uint32_t size;            /* 1..64 */
    uint32_t flags;           /* bit0 = frozen active */
    uint8_t  value[64];
} R0CE_FREEZE_ENTRY;

/* ------------------------------------------------------------------ *
 * Compile-time layout checks (both sides)                            *
 * ------------------------------------------------------------------ */
static_assert(sizeof(R0CE_REQ_HDR)      == 24, "req hdr");
static_assert(sizeof(R0CE_RSP_HDR)      == 24, "rsp hdr");
static_assert(sizeof(R0CE_RANGE)        == 16, "must match CE PRANGE");
static_assert(sizeof(R0CE_REGION)       == 32, "region");
static_assert(sizeof(R0CE_BULK_REQ)     == 32, "bulk req");
static_assert(sizeof(R0CE_READ_REQ)     == 24, "read req");
static_assert(sizeof(R0CE_ACC_ENUM_RSP) ==  8, "acc enum");
static_assert(sizeof(R0CE_FREEZE_ENTRY) == 88, "freeze entry");

/* Spot-check the frozen IOCTL encodings (FILE_DEVICE_UNKNOWN, access 3):
 * CTL        = 0x22<<16 | 3<<14 | 0x900<<2 | METHOD_BUFFERED(0)   = 0x0022E400
 * BULK_READ  = 0x22<<16 | 3<<14 | 0x901<<2 | METHOD_OUT_DIRECT(2) = 0x0022E406
 * BULK_WRITE = 0x22<<16 | 3<<14 | 0x902<<2 | METHOD_IN_DIRECT(1)  = 0x0022E409 */
static_assert(IOCTL_R0CE_CTL        == 0x0022E400u, "ctl code");
static_assert(IOCTL_R0CE_BULK_READ  == 0x0022E406u, "bulk read code");
static_assert(IOCTL_R0CE_BULK_WRITE == 0x0022E409u, "bulk write code");

#endif /* R0CE_PROTO_H */
