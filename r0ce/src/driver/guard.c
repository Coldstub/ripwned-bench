// RIPwned - https://t.me/ripwned
// @imwfso
/* guard.c — ACS-P1-10 five-check offsets self-check (docs/offsets.h header
 * comment). Any failure leaves g_r0ce_guard_ok = 0 and every command (PING
 * included) answers STATUS_NOT_SUPPORTED; the driver still loads and unloads
 * cleanly. Never crash on a mismatch. */
#include "r0ce.h"
#include <intrin.h>          /* __cpuid (km\crt\intrin.h) for the phys-bits bound */

int   g_r0ce_guard_ok = 0;
ULONG g_r0ce_build = 0;
ULONG g_r0ce_ubr = 0;
ULONG g_r0ce_guard_cause = 0;

/* HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\UBR (RTL_REGISTRY_WINDOWS_NT
 * = \Registry\Machine\SOFTWARE\Microsoft\Windows NT). PASSIVE only. */
static ULONG R0ceReadUbr(VOID)
{
    ULONG ubr = 0;
    RTL_QUERY_REGISTRY_TABLE tbl[2];

    RtlZeroMemory(tbl, sizeof(tbl));
    tbl[0].Flags = RTL_QUERY_REGISTRY_DIRECT;
    tbl[0].Name = L"UBR";
    tbl[0].EntryContext = &ubr;
    tbl[0].DefaultType = REG_DWORD;
    tbl[0].DefaultLength = sizeof(ULONG);
    tbl[0].DefaultData = &ubr;

    if (!NT_SUCCESS(RtlQueryRegistryValues(RTL_REGISTRY_WINDOWS_NT, L"CurrentVersion",
                                           tbl, NULL, NULL)))
        return 0;
    return ubr;
}

NTSTATUS R0ceRunGuard(VOID)
{
    ULONG build, ubr;
    PEPROCESS cur;
    PETHREAD th;
    HANDLE pid_self, upid;
    ULONG_PTR dtb;
    PVOID apc_proc, kth_proc;

    g_r0ce_guard_ok = 0;
    g_r0ce_guard_cause = 0;

    /* 1. KUSER_SHARED_DATA.NtBuildNumber == 26100 */
    build = *(volatile ULONG *)(R0CE_KUSER_SHARED_DATA_KVA +
                                R0CE_KUSER_SHARED_DATA_NT_BUILD_NUMBER);
    g_r0ce_build = build;
    if (build != (ULONG)R0CE_OFF_BUILD_NUMBER) { g_r0ce_guard_cause = 1; return STATUS_REVISION_MISMATCH; }

    /* 2. registry UBR == 10251 (different UBR = recompile, do not arm) */
    ubr = R0ceReadUbr();
    g_r0ce_ubr = ubr;
    if (ubr != (ULONG)R0CE_OFF_BUILD_UBR) { g_r0ce_guard_cause = 2; return STATUS_REVISION_MISMATCH; }

    /* 3. read-back: UniqueProcessId == PsGetCurrentProcessId() */
    cur = PsGetCurrentProcess();
    pid_self = PsGetCurrentProcessId();
    upid = *(PHANDLE)((PUCHAR)cur + R0CE_EPROCESS_UNIQUE_PROCESS_ID);
    if (upid != pid_self) { g_r0ce_guard_cause = 3; return STATUS_INVALID_PARAMETER; }

    /* 4. DTB sanity: non-zero, inside the CPU's max-physical-address bound.
     *    Low 12 bits may carry a PCID (verified: KiStackAttachProcess loads
     *    KPROCESS.DirectoryTableBase straight into CR3) -> mask ~0xFFF.
     *    Bound from CPUID 0x80000008 EAX[7:0] (max physical bits); clamp to
     *    48 when the leaf is absent/implausible so a masked leaf can't fail
     *    the guard spuriously. */
    {
        int regs[4];
        ULONG phys_bits = 48;

        __cpuid(regs, 0x80000000);
        if ((unsigned)regs[0] >= 0x80000008u) {
            __cpuid(regs, 0x80000008);
            phys_bits = (ULONG)(regs[0] & 0xFF);
            if (phys_bits < 36 || phys_bits > 52)
                phys_bits = 48;
        }

        dtb = *(PULONG_PTR)((PUCHAR)cur + R0CE_EPROCESS_PCB +
                            R0CE_KPROCESS_DIRECTORY_TABLE_BASE);
        if (dtb == 0 || (dtb & ~(ULONG_PTR)0xFFF) == 0 ||
            (dtb & ~(ULONG_PTR)0xFFF) >= (1ULL << phys_bits)) {
            g_r0ce_guard_cause = 4;
            return STATUS_INVALID_PARAMETER;
        }
    }

    /* 5. not attached at check time: KTHREAD.ApcState.Process == KTHREAD.Process */
    th = PsGetCurrentThread();
    apc_proc = *(PVOID *)((PUCHAR)th + R0CE_KTHREAD_APC_STATE + R0CE_KAPC_STATE_PROCESS);
    kth_proc = *(PVOID *)((PUCHAR)th + R0CE_KTHREAD_PROCESS);
    if (apc_proc != kth_proc) { g_r0ce_guard_cause = 5; return STATUS_INVALID_PARAMETER; }

    g_r0ce_guard_ok = 1;
    return STATUS_SUCCESS;
}
