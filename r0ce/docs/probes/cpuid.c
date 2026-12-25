// RIPwned - https://t.me/ripwned
// @imwfso
/* cpuid.c — dump CPUID leaves relevant to AMD-V/SVM (nested) planning.
 * Build (host, git-bash):  gcc -O2 -static -o cpuid.exe cpuid.c
 * Run:  cpuid.exe   -> one line per (leaf, subleaf). Decoded SVM feature bits on stderr summary.
 * Reference: AMD APM vol.3 E.4.29 / App. E ("SVM CPUID features", leaf 8000_000Ah), Intel SDM Table 3-17 (hypervisor leaf 40000000h). */
#include <cpuid.h>
#include <stdio.h>
#include <stdint.h>

static const struct { uint32_t leaf, sub; const char *name; } leaves[] = {
    {0x00000000, 0, "max basic"},
    {0x00000001, 0, "version: ECX[31]=hypervisor"},
    {0x00000007, 0, "struct ext"},
    {0x00000006, 0, "thermal/PMU: ECX[0]=APERFMPERF (AMD: ECX[2]=mperf? see APM)"},
    {0x0000000A, 0, "PMU (Intel-style arch counters)"},
    {0x00000015, 0, "TSC/crystal ratio"},
    {0x00000016, 0, "proc base freq"},
    {0x40000000, 0, "hypervisor vendor"},
    {0x40000010, 0, "hypervisor tsc/freq (vmware/kvm)"},
    {0x40000011, 0, "hypervisor"},
    {0x40000012, 0, "hypervisor"},
    {0x80000000, 0, "max extended"},
    {0x80000001, 0, "ext flags: ECX[2]=SVM ECX[15]=EXTAPIC"},
    {0x80000002, 0, "brand 0"},
    {0x80000003, 0, "brand 1"},
    {0x80000004, 0, "brand 2"},
    {0x80000008, 0, "addr sizes"},
    {0x80000007, 0, "APM: EDX[8]=TscInvariant EDX[27]..."},
    {0x8000000A, 0, "SVM rev/ASIDs/features"},
    {0x8000000B, 0, "topo"},
    {0x8000001A, 0, "perf/tsc"},
    {0x8000001B, 0, "IBS"},
    {0x8000001D, 0, "cache topo"},
    {0x8000001E, 0, "topo"},
    {0x80000020, 0, "perf counter ext"},
    {0x80000021, 0, "ext feat 2"},
    {0x80000022, 0, "perf ext core"},
    {0x80000023, 0, "perf ext"},
    {0x80000026, 0, "ext feat 3"},
    {0x80000027, 0, "ext feat"},
};

int main(void) {
    unsigned a, b, c, d;
    unsigned maxb;
    if (__get_cpuid_count(0, 0, &a, &b, &c, &d)) maxb = a; else maxb = 0;
    __cpuid(0x80000000, a, b, c, d);
    unsigned maxe = a;
    char brand[49] = {0};
    for (unsigned i = 0; i < 3; i++) {
        __cpuid_count(0x80000002 + i, 0, a, b, c, d);
        unsigned int r[4] = {a, b, c, d};
        for (int j = 0; j < 4; j++) for (int k = 0; k < 4; k++) brand[i * 16 + j * 4 + k] = (char)(r[j] >> (8 * k));
    }
    printf("brand=%s\n", brand);
    for (unsigned i = 0; i < sizeof leaves / sizeof leaves[0]; i++) {
        uint32_t L = leaves[i].leaf;
        if ((L < 0x40000000 && L > maxb) || (L >= 0x80000000 && L > maxe)) { printf("leaf=%08X sub=0 SKIP(max)\n", L); continue; }
        if (L == 0x0000000D || L == 0x0000000F || L == 0x8000001D) continue; /* subleaf-indexed; not needed */
        __cpuid_count(L, leaves[i].sub, a, b, c, d);
        printf("leaf=%08X sub=%u eax=%08X ebx=%08X ecx=%08X edx=%08X ; %s\n", L, leaves[i].sub, a, b, c, d, leaves[i].name);
    }
    if (__get_cpuid(0x80000001, &a, &b, &c, &d)) {
        unsigned svm = (c >> 2) & 1;
        __cpuid(0x80000000, a, b, c, d);
        unsigned maxleaf = a;
        unsigned np = 0, nrips = 0, da = 0, vvmsave = 0, vgif = 0, gmet = 0, pf = 0, pft = 0, tscr = 0, fba = 0, x2avic = 0, vnmi = 0;
        if (maxleaf >= 0x8000000A) {
            __cpuid(0x8000000A, a, b, c, d);
            np = d & 1; nrips = (d >> 3) & 1; tscr = (d >> 4) & 1; fba = (d >> 6) & 1; da = (d >> 7) & 1;
            pf = (d >> 10) & 1; pft = (d >> 12) & 1; vvmsave = (d >> 15) & 1; vgif = (d >> 16) & 1; gmet = (d >> 17) & 1;
            x2avic = (d >> 18) & 1; vnmi = (d >> 25) & 1;
        }
        fprintf(stderr, "SUMMARY svm=%u NP=%u NRIPS=%u TSCRate=%u FlushByASID=%u DecodeAssist=%u PauseFilter=%u PauseFilterThreshold=%u V_VMSAVE_VMLOAD=%u vGIF=%u GMET=%u X2AVIC=%u VNMI=%u\n",
                svm, np, nrips, tscr, fba, da, pf, pft, vvmsave, vgif, gmet, x2avic, vnmi);
    }
    return 0;
}
