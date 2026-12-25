// RIPwned - https://t.me/ripwned
// @imwfso
/* r0ce-cli.c — C11, Windows (mingw gcc or MSVC cl), no dependencies.
 * First mode of the r0ce userland CLI. Two subcommands:
 *
 *   r0ce-cli cap            ACS-P5-00 capability decode. Unprivileged:
 *                           CPUID executes at any CPL, no driver involved.
 *                           Emits SVM/VMX capability state as human lines
 *                           plus one machine-readable JSON line (the artifact
 *                           bench-vm.md §7 rows are written from).
 *   r0ce-cli time [N] [pin] ACS-P5-01 baseline collector. BE take_time()
 *                           shape: Sleep(1000) TSC calibration once, then N
 *                           samples of 0x6694 rdtsc-bracketed CPUID(0)
 *                           iterations at THREAD_PRIORITY_TIME_CRITICAL,
 *                           optional core pin. Prints raw-cycle and
 *                           normalized (raw/calib) distributions + JSON.
 *
 * ORDERING RULE (guest): `cap` MUST run before Windows Hypervisor Platform
 * is enabled — under the MS hypervisor leaf 1 ECX[2]/[5] clear and
 * Fn8000_000A stops reporting SVM state; re-run after revert and require
 * byte-identical output as the machine-checked revert proof (ACS-P5-00).
 *
 * Build (mingw):  gcc -O2 -std=c11 -static -o r0ce-cli.exe r0ce-cli.c
 * Build (MSVC):   cl /O2 /W4 /std:c11 r0ce-cli.c /Fe:r0ce-cli.exe
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include <time.h>

#ifdef _MSC_VER
#include <intrin.h>
static void cpuid_ex(int out[4], unsigned leaf, unsigned sub)
{
    __cpuidex(out, (int)leaf, (int)sub);
}
#else
#include <x86intrin.h>   /* __rdtsc */
#include <cpuid.h>       /* __cpuid_count */
static void cpuid_ex(int out[4], unsigned leaf, unsigned sub)
{
    unsigned a, b, c, d;
    __cpuid_count(leaf, sub, a, b, c, d);
    out[0] = (int)a; out[1] = (int)b; out[2] = (int)c; out[3] = (int)d;
}
#endif

/* SVM Fn8000_000A:EDX feature names. Bit map verified 2026-12-16 against
 * AMD OSRR 56255 (Fam 17h: bit14 Reserved, bit16 vGIF), Fam 19h PPR
 * (bit17 GMET, bit20 GuestSpecCtrl), Linux cpufeatures.h word 15
 * (x2AVIC=18, V_SPEC_CTRL=20, VNMI=25), QEMU cpu.h (VGIF=1<<16).
 * An earlier table here (KVM-shaped recall: vGIF=14, VNMI=16, x2AVIC=19)
 * was WRONG — caught by the guest/host raw-word diff. Bits not vouched
 * for by at least two sources print as raw "bitN"; the raw EDX hex is
 * always emitted and is the authoritative record. */
static const struct { unsigned bit; const char *name; } svm_edx[] = {
    {  0, "NP" },            /* nested paging — the ACS-P5-00 headline bit */
    {  1, "LbrVirt" },
    {  2, "SVML" },
    {  3, "NRIPS" },
    {  4, "TSCRateMSR" },
    {  5, "VMCBClean" },
    {  6, "FlushByAsid" },
    {  7, "DecodeAssists" },
    /* bits 10-12: pause-filter family — FreeBSD says 10/11, QEMU says
     * PFTHRESHOLD=12; left unnamed rather than pick a side. */
    { 13, "AVIC" },
    /* bit 14: RESERVED — not vGIF. */
    { 15, "V_VMSAVE_VMLOAD" },
    { 16, "vGIF" },
    { 17, "GMET" },          /* Guest Mode Execute Trap (Fam19h PPR) */
    { 18, "x2AVIC" },
    /* bit 19: unnamed — the lab reads it as SSSCheck per APM; no
     * second source yet, so it prints raw. */
    { 20, "vSpecCtrl" },
    /* bit 21: unnamed (HostMceOverride per the lab, pending source). */
    { 25, "VNMI" },
};

static void brand_string(char out[49])
{
    int r[4];
    unsigned i;
    memset(out, 0, 49);
    for (i = 0; i < 3; i++) {
        cpuid_ex(r, 0x80000002u + i, 0);
        memcpy(out + i * 16, r, 16);
    }
    out[48] = 0;
}

static int mode_cap(void)
{
    int r[4];
    unsigned maxext, i;
    char brand[49];
    int hv_present, svm = 0, vmx = 0;
    unsigned svm_rev = 0, nasid = 0, sedx = 0;

    cpuid_ex(r, 1, 0);
    hv_present = (r[2] >> 31) & 1;
    vmx        = (r[2] >> 5) & 1;
    /* SVM lives at Fn8000_0001:ECX[2], NOT leaf 1 ECX[2] (that is DTES64).
     * Decoding the wrong leaf reads 0 on real AMD hardware — caught by the
     * host ceiling run 2026-12-16. */
    {
        int r2[4];
        cpuid_ex(r2, 0x80000001u, 0);
        svm = (r2[2] >> 2) & 1;
    }

    brand_string(brand);

    cpuid_ex(r, 0x80000000u, 0);
    maxext = (unsigned)r[0];

    printf("cpu            : %s\n", brand[0] ? brand : "(unknown)");
    printf("hv_present     : %d\n", hv_present);
    if (hv_present) {
        char vendor[13];
        cpuid_ex(r, 0x40000000u, 0);
        memcpy(vendor, &r[1], 12);
        vendor[12] = 0;
        printf("hv_vendor      : %s\n", vendor);
    }
    printf("vmx_leaf1_ecx5 : %d\n", vmx);
    printf("svm_8x01_ecx2  : %d\n", svm);
    printf("max_ext_leaf   : 0x%08x\n", maxext);

    if (maxext >= 0x8000000Au) {
        int feat_names[64] = {0};
        int nfeat = 0;
        cpuid_ex(r, 0x8000000Au, 0);
        svm_rev = (unsigned)r[0];
        nasid   = (unsigned)r[1];
        sedx    = (unsigned)r[3];
        printf("svm_rev        : %u\n", svm_rev);
        printf("svm_nasid      : %u\n", nasid);
        printf("svm_edx_raw    : 0x%08x\n", sedx);
        printf("svm_features   :");
        for (i = 0; i < sizeof(svm_edx) / sizeof(svm_edx[0]); i++) {
            if (sedx & (1u << svm_edx[i].bit)) {
                printf(" %s", svm_edx[i].name);
                feat_names[nfeat++] = (int)i;
            }
        }
        /* unnamed set bits, so masked-vs-absent is never ambiguous */
        for (i = 0; i < 32; i++) {
            unsigned known = 0, j;
            if (!(sedx & (1u << i))) continue;
            for (j = 0; j < sizeof(svm_edx) / sizeof(svm_edx[0]); j++)
                if (svm_edx[j].bit == i) known = 1;
            if (!known) printf(" bit%u", i);
        }
        printf("\n");
        printf("NP_verdict     : %s\n", (sedx & 1u) ? "advertised" : "absent");
        /* JSON artifact — one line, machine-readable */
        printf("JSON {\"mode\":\"cap\",\"brand\":\"%s\",\"hv_present\":%d,"
               "\"vmx\":%d,\"svm\":%d,\"svm_rev\":%u,\"nasid\":%u,"
               "\"svm_edx\":\"0x%08x\",\"NP\":%d,\"ts\":%ld}\n",
               brand, hv_present, vmx, svm, svm_rev, nasid, sedx,
               (sedx & 1u) ? 1 : 0, (long)time(NULL));
        (void)feat_names; (void)nfeat;
    } else {
        printf("svm_leaf       : UNAVAILABLE (max ext leaf < 0x8000000A — "
               "typical on Intel or under a hypervisor that hides it)\n");
        printf("JSON {\"mode\":\"cap\",\"brand\":\"%s\",\"hv_present\":%d,"
               "\"vmx\":%d,\"svm\":%d,\"svm_leaf\":false,\"ts\":%ld}\n",
               brand, hv_present, vmx, svm, (long)time(NULL));
    }
    /* Exit codes: 0 = decode produced a verdict; 2 = no SVM leaf at all. */
    return (maxext >= 0x8000000Au) ? 0 : 2;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int mode_time(int argc, char **argv)
{
    static const uint32_t ITER = 0x6694u;          /* BE's iteration count */
    int n = (argc > 2) ? atoi(argv[2]) : 1000;
    int pin = (argc > 3) ? atoi(argv[3]) : -1;
    uint64_t *raw, calib, t1, t2;
    double *norm, mean = 0, sd = 0, nmean = 0, nsd = 0;
    int r[4], i;

    if (n < 1) n = 1;
    raw  = (uint64_t *)malloc(sizeof(uint64_t) * (size_t)n);
    norm = (double *)malloc(sizeof(double) * (size_t)n);
    if (!raw || !norm) { free(raw); free(norm); fprintf(stderr, "oom\n"); return 1; }

    if (pin >= 0)
        SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1 << pin);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);

    /* Calibration once (BE: Sleep(1000) reference; per-sample calibration
     * would add N seconds of sleep for no distribution benefit). */
    t1 = __rdtsc();
    Sleep(1000);
    t2 = __rdtsc();
    calib = t2 - t1;

    for (i = 0; i < n; i++) {
        t1 = __rdtsc();
        {
            uint32_t k;
            for (k = 0; k < ITER; k++)
                cpuid_ex(r, 0, 0);
        }
        t2 = __rdtsc();
        raw[i] = t2 - t1;
        norm[i] = (double)raw[i] / (double)calib;
    }

    for (i = 0; i < n; i++) { mean += (double)raw[i]; nmean += norm[i]; }
    mean /= n; nmean /= n;
    for (i = 0; i < n; i++) {
        double d = (double)raw[i] - mean, nd = norm[i] - nmean;
        sd += d * d; nsd += nd * nd;
    }
    sd = sqrt(sd / n); nsd = sqrt(nsd / n);

    qsort(raw, (size_t)n, sizeof(uint64_t), cmp_u64);
    printf("samples        : %d\n", n);
    printf("pin            : %d\n", pin);
    printf("calib_1s_ticks : %llu\n", (unsigned long long)calib);
    printf("raw_min        : %llu\n", (unsigned long long)raw[0]);
    printf("raw_max        : %llu\n", (unsigned long long)raw[n - 1]);
    printf("raw_median     : %llu\n", (unsigned long long)raw[n / 2]);
    printf("raw_mean       : %.1f\n", mean);
    printf("raw_sd         : %.1f\n", sd);
    printf("norm_mean      : %.9f\n", nmean);
    printf("norm_sd        : %.9f\n", nsd);
    printf("per_exit_mean  : %.1f\n", mean / (double)ITER);
    printf("per_exit_median: %.1f\n", (double)raw[n / 2] / (double)ITER);
    printf("JSON {\"mode\":\"time\",\"n\":%d,\"pin\":%d,\"calib\":%llu,"
           "\"min\":%llu,\"max\":%llu,\"median\":%llu,\"mean\":%.1f,"
           "\"sd\":%.1f,\"norm_mean\":%.9f,\"norm_sd\":%.9f,"
           "\"per_exit_mean\":%.1f,\"per_exit_median\":%.1f,\"ts\":%ld}\n",
           n, pin, (unsigned long long)calib,
           (unsigned long long)raw[0], (unsigned long long)raw[n - 1],
           (unsigned long long)raw[n / 2], mean, sd, nmean, nsd,
           mean / (double)ITER, (double)raw[n / 2] / (double)ITER,
           (long)time(NULL));
    free(raw); free(norm);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "cap") == 0)  return mode_cap();
    if (argc > 1 && strcmp(argv[1], "time") == 0) return mode_time(argc, argv);
    fprintf(stderr,
        "usage: r0ce-cli cap | r0ce-cli time [N] [pin]\n"
        "  cap   — ACS-P5-00 unprivileged capability decode (run BEFORE\n"
        "          enabling Windows Hypervisor Platform; re-run after\n"
        "          revert, require identical output)\n"
        "  time  — ACS-P5-01 BE take_time baseline, N samples (default\n"
        "          1000), optional core pin. Collect kd-DETACHED.\n");
    return 64;
}
