// RIPwned - https://t.me/ripwned
// @imwfso
/* whv_npt.c — prove nested NPT works under VMware by running a tiny L2 through the
 * Windows Hypervisor Platform (Hyper-V as L1). No kernel driver: everything is user-mode
 * WHV calls. Windows 11 Client Hyper-V requires SLAT (no shadow-PPT fallback), so a
 * partition that executes and an unmapped GPA that faults are both NPT-in-use evidence.
 *
 * Build (host, git-bash):  MSYS_NO_PATHCONV=1 cmd /c "E:\...\docs\probes\build-whv-npt.bat"
 * Run inside the guest with the HypervisorPlatform feature enabled.
 * Exit 0 only when every test passes ON ITS PAYLOAD (ExitReason + Gpa + AccessType), not on
 * the exit reason alone. A host run (no Hyper-V) exits 3 before any partition code runs and
 * is NOT evidence the prover works.
 *
 * Against Windows Kits 10.0.26100.0 headers (reviewed in whv_npt_review.md):
 *   - WHvSetupPartition must run after the initial properties and before any virtual processor.
 *   - WHvPartitionPropertyCodeProcessorCount = 0x1fff on this SDK (pre-1903 value 0x1 is wrong).
 *   - Each test uses a fresh partition so no test inherits a prior VP's state.
 *   - Positive controls end in an IO-port exit (not HLT), so no test depends on HLT semantics.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <WinHvPlatform.h>

enum {
    GPA_CODE  = 0x1000u,
    GPA_CODE2 = 0x2000u,
    GPA_DATA  = 0x3000u,
    GPA_HOLE  = 0x4000u,   /* deliberately unmapped */
    GPA_GDT   = 0x5000u,
    GPA_STACK = 0x7000u,
    MAGIC     = 0x600D600Du,
    IO_PORT   = 0x3F8u
};

typedef HRESULT (WINAPI *FnCreatePartition)(WHV_PARTITION_HANDLE *);
typedef HRESULT (WINAPI *FnSetupPartition)(WHV_PARTITION_HANDLE);
typedef HRESULT (WINAPI *FnSetPartitionProperty)(WHV_PARTITION_HANDLE, WHV_PARTITION_PROPERTY_CODE, const VOID *, UINT32);
typedef HRESULT (WINAPI *FnMapGpaRange)(WHV_PARTITION_HANDLE, VOID *, WHV_GUEST_PHYSICAL_ADDRESS, UINT64, WHV_MAP_GPA_RANGE_FLAGS);
typedef HRESULT (WINAPI *FnCreateVirtualProcessor)(WHV_PARTITION_HANDLE, UINT32, UINT32);
typedef HRESULT (WINAPI *FnSetVirtualProcessorRegisters)(WHV_PARTITION_HANDLE, UINT32, const WHV_REGISTER_VALUE *, const WHV_REGISTER_NAME *, UINT32);
typedef HRESULT (WINAPI *FnGetVirtualProcessorRegisters)(WHV_PARTITION_HANDLE, UINT32, const WHV_REGISTER_NAME *, UINT32, WHV_REGISTER_VALUE *);
typedef HRESULT (WINAPI *FnRunVirtualProcessor)(WHV_PARTITION_HANDLE, UINT32, WHV_RUN_VP_EXIT_CONTEXT *, UINT32);
typedef HRESULT (WINAPI *FnDeletePartition)(WHV_PARTITION_HANDLE);
typedef HRESULT (WINAPI *FnGetCapability)(WHV_CAPABILITY_CODE, VOID *, UINT32, UINT32 *);

static FnCreatePartition pCreatePartition; static FnSetupPartition pSetup; static FnSetPartitionProperty pSetProp;
static FnMapGpaRange pMap; static FnCreateVirtualProcessor pCreateVp; static FnSetVirtualProcessorRegisters pSetRegs;
static FnGetVirtualProcessorRegisters pGetRegs; static FnRunVirtualProcessor pRun; static FnDeletePartition pDelete;
static FnGetCapability pGetCap;

static const char *hrname(HRESULT hr) {
    switch ((uint32_t)hr) {
    case 0x80370300: return "WHV_E_UNKNOWN_CAPABILITY";
    case 0x80370302: return "WHV_E_UNKNOWN_PROPERTY";
    case 0x80370303: return "WHV_E_UNSUPPORTED_HYPERVISOR_CONFIG";
    case 0x80370304: return "WHV_E_INVALID_PARTITION_CONFIG";
    case 0x80370305: return "WHV_E_GPA_RANGE_NOT_FOUND";
    case 0x80370308: return "WHV_E_INVALID_VP_STATE";
    case 0x80370309: return "WHV_E_INVALID_VP_REGISTER_NAME";
    case 0x80370310: return "WHV_E_UNSUPPORTED_PROCESSOR_CONFIG";
    case 0x80370314: return "WHV_E_HYPERVISOR_NOT_INSTALLED";
    case 0x80370316: return "WHV_E_OPERATION_FAILED";
    default: return NULL;
    }
}
static int hr(const char *what, HRESULT r) {
    const char *n = hrname(r);
    printf("%-28s hr=0x%08X%s%s\n", what, (uint32_t)r, n ? " " : "", n ? n : "");
    return SUCCEEDED(r);
}
static const char *exitname(WHV_RUN_VP_EXIT_REASON r) {
    switch (r) {
    case WHvRunVpExitReasonNone: return "None";
    case WHvRunVpExitReasonMemoryAccess: return "MemoryAccess";
    case WHvRunVpExitReasonX64IoPortAccess: return "X64IoPortAccess";
    case WHvRunVpExitReasonUnrecoverableException: return "UnrecoverableException";
    case WHvRunVpExitReasonInvalidVpRegisterValue: return "InvalidVpRegisterValue";
    case WHvRunVpExitReasonUnsupportedFeature: return "UnsupportedFeature";
    case WHvRunVpExitReasonX64Halt: return "X64Halt";
    case WHvRunVpExitReasonCanceled: return "Canceled";
    default: return "?";
    }
}
static const char *regname(WHV_REGISTER_NAME n) {
    switch (n) {
    case WHvX64RegisterCs: return "Cs"; case WHvX64RegisterDs: return "Ds"; case WHvX64RegisterEs: return "Es";
    case WHvX64RegisterFs: return "Fs"; case WHvX64RegisterGs: return "Gs"; case WHvX64RegisterSs: return "Ss";
    case WHvX64RegisterGdtr: return "Gdtr"; case WHvX64RegisterIdtr: return "Idtr";
    case WHvX64RegisterCr0: return "Cr0"; case WHvX64RegisterCr3: return "Cr3"; case WHvX64RegisterCr4: return "Cr4";
    case WHvX64RegisterEfer: return "Efer"; case WHvX64RegisterRflags: return "Rflags";
    case WHvX64RegisterRip: return "Rip"; case WHvX64RegisterRsp: return "Rsp"; case WHvX64RegisterRax: return "Rax";
    default: return "?";
    }
}

/* 32-bit protected mode, no paging: CR0=PE, flat segments, GDT in guest memory. */
static WHV_X64_SEGMENT_REGISTER seg(UINT16 sel, BOOL code) {
    WHV_X64_SEGMENT_REGISTER s; memset(&s, 0, sizeof s);
    s.Selector = sel; s.Base = 0; s.Limit = 0xFFFFFu;
    /* VMCB-style attribute word: type | S(0x10) | P(0x80) | D/B(0x4000) | G(0x8000) */
    s.Attributes = code ? 0xC09B : 0xC093;   /* code RX accessed / data RW accessed, 32-bit, 4K granularity */
    return s;
}
static WHV_REGISTER_NAME g_names[15]; static WHV_REGISTER_VALUE g_vals[15]; static int g_n;
static void put(WHV_REGISTER_NAME n, WHV_REGISTER_VALUE v) { g_names[g_n] = n; g_vals[g_n] = v; g_n++; }
static void setup_regs(WHV_PARTITION_HANDLE p, UINT32 rip, UINT32 rdx) {
    WHV_REGISTER_VALUE v; g_n = 0;
    memset(&v, 0, sizeof v); v.Segment = seg(0x08, TRUE); put(WHvX64RegisterCs, v);
    memset(&v, 0, sizeof v); v.Segment = seg(0x10, FALSE); put(WHvX64RegisterDs, v);
    memset(&v, 0, sizeof v); v.Segment = seg(0x10, FALSE); put(WHvX64RegisterEs, v);
    memset(&v, 0, sizeof v); v.Segment = seg(0x10, FALSE); put(WHvX64RegisterFs, v);
    memset(&v, 0, sizeof v); v.Segment = seg(0x10, FALSE); put(WHvX64RegisterGs, v);
    memset(&v, 0, sizeof v); v.Segment = seg(0x10, FALSE); put(WHvX64RegisterSs, v);
    memset(&v, 0, sizeof v); v.Table.Base = GPA_GDT; v.Table.Limit = 0x17; put(WHvX64RegisterGdtr, v);
    memset(&v, 0, sizeof v); v.Table.Base = 0; v.Table.Limit = 0; put(WHvX64RegisterIdtr, v);
    memset(&v, 0, sizeof v); v.Reg64 = 0x1; put(WHvX64RegisterCr0, v);
    memset(&v, 0, sizeof v); v.Reg64 = 0; put(WHvX64RegisterCr3, v);
    memset(&v, 0, sizeof v); v.Reg64 = 0; put(WHvX64RegisterCr4, v);
    memset(&v, 0, sizeof v); v.Reg64 = 0; put(WHvX64RegisterEfer, v);
    memset(&v, 0, sizeof v); v.Reg64 = 0x2; put(WHvX64RegisterRflags, v);
    memset(&v, 0, sizeof v); v.Reg64 = rip; put(WHvX64RegisterRip, v);
    memset(&v, 0, sizeof v); v.Reg64 = GPA_STACK + 0xFF0; put(WHvX64RegisterRsp, v);
    memset(&v, 0, sizeof v); v.Reg64 = 0; put(WHvX64RegisterRax, v);
    memset(&v, 0, sizeof v); v.Reg64 = rdx; put(WHvX64RegisterRdx, v);
    if (!hr("set regs", pSetRegs(p, 0, g_vals, g_names, g_n)))
        for (int i = 0; i < g_n; i++) { if (!hr("  probe reg", pSetRegs(p, 0, &g_vals[i], &g_names[i], 1))) printf("    ^ register %s\n", regname(g_names[i])); }
}
static uint64_t getreg(WHV_PARTITION_HANDLE p, WHV_REGISTER_NAME n) {
    WHV_REGISTER_VALUE v; memset(&v, 0, sizeof v);
    pGetRegs(p, 0, &n, 1, &v);
    return v.Reg64;
}

/* Guest memory backing: host allocations mapped into GPA space — the NPT path. */
static uint8_t g_code[0x1000], g_code2[0x1000], g_data[0x1000], g_stack[0x1000], g_gdt[0x1000];
static BOOL g_gpa_fault_exit_advertised = FALSE;

/* create + configure + map; NULL on failure. Caller deletes. */
static WHV_PARTITION_HANDLE make_partition(void) {
    WHV_PARTITION_HANDLE p = NULL;
    if (!hr("create partition", pCreatePartition(&p))) return NULL;
    WHV_PARTITION_PROPERTY prop; memset(&prop, 0, sizeof prop);
    prop.ProcessorCount = 1;
    if (!hr("set ProcessorCount", pSetProp(p, WHvPartitionPropertyCodeProcessorCount, &prop, sizeof prop))) goto fail;
    if (g_gpa_fault_exit_advertised) {
        memset(&prop, 0, sizeof prop);
        prop.ExtendedVmExits.GpaAccessFaultExit = 1;
        if (!hr("set GpaAccessFaultExit", pSetProp(p, WHvPartitionPropertyCodeExtendedVmExits, &prop, sizeof prop))) goto fail;
    }
    /* required: setup after initial properties, before any virtual processor */
    if (!hr("setup partition", pSetup(p))) goto fail;
    if (!hr("create VP", pCreateVp(p, 0, 0))) goto fail;
    if (!hr("map code RWX", pMap(p, g_code, GPA_CODE, 0x1000, WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute))) goto fail;
    if (!hr("map code2 RWX", pMap(p, g_code2, GPA_CODE2, 0x1000, WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute))) goto fail;
    if (!hr("map data RW", pMap(p, g_data, GPA_DATA, 0x1000, WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite))) goto fail;
    if (!hr("map stack RW", pMap(p, g_stack, GPA_STACK, 0x1000, WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite))) goto fail;
    if (!hr("map gdt R", pMap(p, g_gdt, GPA_GDT, 0x1000, WHvMapGpaRangeFlagRead))) goto fail;
    return p;
fail:
    hr("delete partition", pDelete(p));
    return NULL;
}

/* run once and print the payload; returns the exit context */
static WHV_RUN_VP_EXIT_CONTEXT run(WHV_PARTITION_HANDLE p, const char *tag, int *ok) {
    WHV_RUN_VP_EXIT_CONTEXT ctx; memset(&ctx, 0, sizeof ctx);
    HRESULT r = pRun(p, 0, &ctx, sizeof ctx);
    if (!SUCCEEDED(r)) { hr(tag, r); *ok = 0; return ctx; }
    uint64_t rip = getreg(p, WHvX64RegisterRip), rax = getreg(p, WHvX64RegisterRax);
    printf("%-28s exit=%s(0x%X) rip=0x%llx rax=0x%llx", tag, exitname(ctx.ExitReason), ctx.ExitReason,
           (unsigned long long)rip, (unsigned long long)rax);
    if (ctx.ExitReason == WHvRunVpExitReasonMemoryAccess) {
        /* payload only exists for this exit class */
        printf(" gpa=0x%llx gva=0x%llx accessType=%u(%s) gpaUnmapped=%u gvaValid=%u inst=",
               (unsigned long long)ctx.MemoryAccess.Gpa, (unsigned long long)ctx.MemoryAccess.Gva,
               ctx.MemoryAccess.AccessInfo.AccessType,
               ctx.MemoryAccess.AccessInfo.AccessType == WHvMemoryAccessRead ? "Read" :
               ctx.MemoryAccess.AccessInfo.AccessType == WHvMemoryAccessWrite ? "Write" :
               ctx.MemoryAccess.AccessInfo.AccessType == WHvMemoryAccessExecute ? "Execute" : "?",
               ctx.MemoryAccess.AccessInfo.GpaUnmapped, ctx.MemoryAccess.AccessInfo.GvaValid);
        for (int i = 0; i < ctx.MemoryAccess.InstructionByteCount && i < 16; i++) printf("%02X ", ctx.MemoryAccess.InstructionBytes[i]);
    }
    putchar('\n');
    return ctx;
}

int main(void) {
    HMODULE h = LoadLibraryA("WinHvPlatform.dll");
    if (!h) { printf("VERDICT load: FAIL WinHvPlatform.dll not present (HypervisorPlatform feature not enabled) err=%lu\n", GetLastError()); return 2; }
    pCreatePartition = (FnCreatePartition)GetProcAddress(h, "WHvCreatePartition");
    pSetup = (FnSetupPartition)GetProcAddress(h, "WHvSetupPartition");
    pSetProp = (FnSetPartitionProperty)GetProcAddress(h, "WHvSetPartitionProperty");
    pMap = (FnMapGpaRange)GetProcAddress(h, "WHvMapGpaRange");
    pCreateVp = (FnCreateVirtualProcessor)GetProcAddress(h, "WHvCreateVirtualProcessor");
    pSetRegs = (FnSetVirtualProcessorRegisters)GetProcAddress(h, "WHvSetVirtualProcessorRegisters");
    pGetRegs = (FnGetVirtualProcessorRegisters)GetProcAddress(h, "WHvGetVirtualProcessorRegisters");
    pRun = (FnRunVirtualProcessor)GetProcAddress(h, "WHvRunVirtualProcessor");
    pDelete = (FnDeletePartition)GetProcAddress(h, "WHvDeletePartition");
    pGetCap = (FnGetCapability)GetProcAddress(h, "WHvGetCapability");
    if (!pCreatePartition || !pSetup || !pSetProp || !pMap || !pCreateVp || !pSetRegs || !pGetRegs || !pRun || !pDelete || !pGetCap) {
        printf("VERDICT load: FAIL missing exports\n"); FreeLibrary(h); return 2; }

    /* --- capability snapshot: part of the artifact, required for a WHV-proven verdict --- */
    BOOL hv = FALSE; UINT32 written = 0;
    HRESULT r = pGetCap(WHvCapabilityCodeHypervisorPresent, &hv, sizeof hv, &written);
    printf("cap HypervisorPresent: hr=0x%08X value=%d\n", (uint32_t)r, hv);
    if (!hv) { printf("VERDICT overall: FAIL hypervisor not running (hypervisorlaunchtype Off?)\n"); FreeLibrary(h); return 3; }
    WHV_EXTENDED_VM_EXITS ext; memset(&ext, 0, sizeof ext); written = 0;
    r = pGetCap(WHvCapabilityCodeExtendedVmExits, &ext, sizeof ext, &written);
    g_gpa_fault_exit_advertised = SUCCEEDED(r) && ext.GpaAccessFaultExit;
    printf("cap ExtendedVmExits: hr=0x%08X raw=0x%016llx GpaAccessFaultExit=%u%s\n", (uint32_t)r, *(unsigned long long *)&ext,
           (unsigned)ext.GpaAccessFaultExit, g_gpa_fault_exit_advertised ? " (will request)" : " (not advertised; MemoryAccess assumed default-on)");
    WHV_PROCESSOR_VENDOR vendor = (WHV_PROCESSOR_VENDOR)0x5555; written = 0;
    r = pGetCap(WHvCapabilityCodeProcessorVendor, &vendor, sizeof vendor, &written);
    printf("cap ProcessorVendor: hr=0x%08X value=%u (0=AMD 1=Intel)\n", (uint32_t)r, (unsigned)vendor);
    WHV_PROCESSOR_FEATURES feat; memset(&feat, 0, sizeof feat); written = 0;
    r = pGetCap(WHvCapabilityCodeProcessorFeatures, &feat, sizeof feat, &written);
    printf("cap ProcessorFeatures: hr=0x%08X raw=0x%016llx\n", (uint32_t)r, *(unsigned long long *)&feat);

    /* guest code */
    memset(g_code, 0xF4, sizeof g_code); memset(g_code2, 0xF4, sizeof g_code2); memset(g_stack, 0, sizeof g_stack);
    const uint8_t c1[] = { 0xB8, 0x0D, 0x60, 0x0D, 0x60,           /* 00: mov eax, MAGIC            */
                           0x31, 0xC0,                             /* 05: xor eax, eax              */
                           0xA1, 0x00, 0x20, 0x00, 0x00,           /* 07: mov eax, [0x2000]         */
                           0x66, 0xBA, 0xF8, 0x03,                 /* 0C: mov dx, 0x3F8             */
                           0xEE,                                   /* 10: out dx, al   -> IO exit   */
                           0xF4 };                                 /* 11: hlt         (never reached) */
    const uint8_t c2[] = { 0xA1, 0x00, 0x30, 0x00, 0x00, 0xF4 };  /* mov eax,[0x3000]; hlt */
    memcpy(g_code, c1, sizeof c1); memcpy(g_code2, c2, sizeof c2);
    *(uint32_t *)g_data = MAGIC;
    uint64_t *g = (uint64_t *)g_gdt; g[0] = 0; g[1] = 0x00CF9B000000FFFFULL; g[2] = 0x00CF93000000FFFFULL; g[3] = 0;

    int ok = 1;
    /* t1/t2 positive control: register write, zero, load through NPT-mapped page, IO exit */
    {
        WHV_PARTITION_HANDLE p = make_partition(); if (!p) { ok = 0; }
        else {
            setup_regs(p, GPA_CODE, 0);
            int tok = 1; WHV_RUN_VP_EXIT_CONTEXT c = run(p, "t1/t2 run", &tok);
            uint64_t rax = getreg(p, WHvX64RegisterRax), rip = getreg(p, WHvX64RegisterRip);
            int pass = tok && c.ExitReason == WHvRunVpExitReasonX64IoPortAccess && rip == GPA_CODE + 0x11 && rax == MAGIC;
            printf("VERDICT t1/t2 NPT-mapped read: %s (need exit=X64IoPortAccess rip=0x%x rax=0x%x)\n", pass ? "PASS" : "FAIL", GPA_CODE + 0x11, MAGIC);
            if (!pass) ok = 0;
            hr("delete partition", pDelete(p));
        }
    }
    /* t3 negative control: unmapped GPA must fault as a READ at exactly 0x3000 */
    {
        WHV_PARTITION_HANDLE p = make_partition(); if (!p) { ok = 0; }
        else {
            setup_regs(p, GPA_CODE2, 0);
            int tok = 1; WHV_RUN_VP_EXIT_CONTEXT c = run(p, "t3 run (hole)", &tok);
            int pass = tok && c.ExitReason == WHvRunVpExitReasonMemoryAccess && c.MemoryAccess.Gpa == GPA_HOLE
                       && c.MemoryAccess.AccessInfo.AccessType == WHvMemoryAccessRead;
            printf("VERDICT t3 unmapped-GPA read fault: %s (need exit=MemoryAccess gpa=0x%x accessType=Read(%u))\n", pass ? "PASS" : "FAIL", GPA_HOLE, (unsigned)WHvMemoryAccessRead);
            if (!pass) ok = 0;
            hr("delete partition", pDelete(p));
        }
    }
    /* t4 negative control: instruction fetch from RW-only page must fault as EXECUTE at 0x2000 */
    {
        WHV_PARTITION_HANDLE p = make_partition(); if (!p) { ok = 0; }
        else {
            setup_regs(p, GPA_DATA, 0);
            int tok = 1; WHV_RUN_VP_EXIT_CONTEXT c = run(p, "t4 run (NX page)", &tok);
            int pass = tok && c.ExitReason == WHvRunVpExitReasonMemoryAccess && c.MemoryAccess.Gpa == GPA_DATA
                       && c.MemoryAccess.AccessInfo.AccessType == WHvMemoryAccessExecute;
            printf("VERDICT t4 execute-on-RW fault: %s (need exit=MemoryAccess gpa=0x%x accessType=Execute(%u))\n", pass ? "PASS" : "FAIL", GPA_DATA, (unsigned)WHvMemoryAccessExecute);
            if (!pass) ok = 0;
            hr("delete partition", pDelete(p));
        }
    }
    printf("VERDICT overall: %s\n", ok ? "PASS nested NPT in use" : "FAIL");
    FreeLibrary(h);
    return ok ? 0 : 1;
}
