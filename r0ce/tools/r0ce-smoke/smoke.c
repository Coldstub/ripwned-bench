// RIPwned - https://t.me/ripwned
// @imwfso
/* r0ce-smoke — user-mode smoke client for the r0ce.sys P1 skeleton.
 * Build (mingw):  gcc -std=c11 -O2 -static -Wall -Wextra -I docs -o r0ce-smoke.exe smoke.c
 * Build (MSVC):   cl /nologo /O2 /W4 /std:c11 /I docs smoke.c
 * Usage: r0ce-smoke.exe [\\.\R0CE]
 *
 * Run ELEVATED (admin, non-split token): the device SDDL is BA+SY only, so a
 * standard user or a split-token admin gets ERROR_ACCESS_DENIED (err=5) on
 * open. That err=5 IS the expected ACS-P1-01 standard-user result — it is
 * not a driver failure.
 *
 * 11 cases: PING (+ body asserted), 7 status-matrix cases, 3 transport edges.
 * Exit 0 only if every observed status matches; exit 2 when the device cannot
 * be opened. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "proto.h"

static const uint32_t ST_NOT_SUPPORTED_        = 0xC00000BBu;
static const uint32_t ST_INVALID_DEVICE_REQ_   = 0xC0000010u;
static const uint32_t ST_INVALID_PARAMETER_    = 0xC000000Du;
static const uint32_t ST_REVISION_MISMATCH_    = 0xC0000059u;
static const uint32_t ST_INFO_LENGTH_MISMATCH_ = 0xC0000004u;
static const uint32_t ST_BUFFER_TOO_SMALL_     = 0xC0000023u;

/* Target build for the PING body assertion — keep in step with docs/offsets.h. */
static const uint32_t R0CE_EXPECT_BUILD        = 26100u;

static HANDLE g_dev;

static unsigned do_ctl(const void *in, unsigned in_len, void *out, unsigned out_len,
                       int *ok, unsigned long *err)
{
    DWORD ret = 0;
    BOOL r = DeviceIoControl(g_dev, IOCTL_R0CE_CTL, (LPVOID)in, in_len, out, out_len, &ret, NULL);
    *ok = r != FALSE;
    *err = r ? 0UL : GetLastError();
    return (unsigned)ret;
}

static void mkreq(R0CE_REQ_HDR *r, unsigned cmd, unsigned seq)
{
    memset(r, 0, sizeof *r);
    r->magic = R0CE_MAGIC;
    r->ver = R0CE_PROTO_VER;
    r->cmd = (uint16_t)cmd;
    r->seq = seq;
}

int main(int argc, char **argv)
{
    const char *dev = argc > 1 ? argv[1] : "\\\\.\\R0CE";
    unsigned char out[sizeof(R0CE_RSP_HDR) + 128];
    R0CE_REQ_HDR req;
    R0CE_RSP_HDR *rsp;
    unsigned ret; int ok; unsigned long err;
    int fails = 0, cases = 0;
    DWORD seq = 0;

    g_dev = CreateFileA(dev, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (g_dev == INVALID_HANDLE_VALUE) {
        printf("open %s FAILED err=%lu%s\n", dev, GetLastError(),
               GetLastError() == ERROR_ACCESS_DENIED ? "  (elevation? SDDL is BA+SY only)" : "");
        return 2;
    }
    printf("open %s ok\n", dev);

    /* 1. PING — header AND body asserted. */
    mkreq(&req, R0CE_CMD_PING, ++seq);
    memset(out, 0xAA, sizeof out);
    ret = do_ctl(&req, sizeof req, out, sizeof out, &ok, &err);
    rsp = (R0CE_RSP_HDR *)out;
    printf("PING  ok=%d err=%lu ret=%u magic=%08x ver=%u seq=%u status=%08x body=%u flags=%x\n",
           ok, err, ret, rsp->magic, rsp->ver, rsp->seq, rsp->status, rsp->body_bytes, rsp->flags);
    cases++;
    if (!ok || rsp->magic != R0CE_MAGIC || rsp->status != 0 ||
        rsp->body_bytes != sizeof(R0CE_PING_RSP) ||
        ret != sizeof(R0CE_RSP_HDR) + sizeof(R0CE_PING_RSP)) {
        fails++;
        printf("  FAIL: bad PING response\n");
    } else {
        R0CE_PING_RSP p;
        memcpy(&p, out + sizeof(R0CE_RSP_HDR), sizeof p);
        printf("PING  body: proto_ver=%u nt_build=%u features=%08x\n", p.proto_ver, p.nt_build, p.features);
        if (p.proto_ver != R0CE_PROTO_VER || p.nt_build != R0CE_EXPECT_BUILD ||
            p.features != 0u || p.reserved != 0u) {
            fails++;
            printf("  FAIL: PING body (want proto=%u build=%u features=0)\n",
                   R0CE_PROTO_VER, R0CE_EXPECT_BUILD);
        }
    }

    /* 2. error-status matrix: all must come back as a well-formed RSP header
     *    with the expected rsp.status (IRP itself completes STATUS_SUCCESS). */
    {
        struct { const char *name; unsigned cmd; unsigned bad_magic; unsigned bad_ver;
                 uint32_t body_in; uint32_t expect_status; } t[] = {
            { "UNKNOWN_CMD",       0x7777u,               0, 0, 0, ST_INVALID_DEVICE_REQ_ },
            { "RESERVED_STEALTH",  0x0060u,               0, 0, 0, ST_NOT_SUPPORTED_ },
            { "RESERVED_HV_PROBE", 0x00F0u,               0, 0, 0, ST_NOT_SUPPORTED_ },
            { "P1_NOT_IN_SLICE",   0x0002u /* ATTACH */,  0, 0, 0, ST_INVALID_DEVICE_REQ_ },
            { "BAD_MAGIC",         R0CE_CMD_PING,         1, 0, 0, ST_INVALID_PARAMETER_ },
            { "BAD_VERSION",       R0CE_CMD_PING,         0, 1, 0, ST_REVISION_MISMATCH_ },
            { "BAD_BODY_IN",       R0CE_CMD_PING,         0, 0, 8, ST_INFO_LENGTH_MISMATCH_ },
        };
        unsigned i;
        for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
            mkreq(&req, t[i].cmd, ++seq);
            if (t[i].bad_magic) req.magic ^= 1u;
            if (t[i].bad_ver) req.ver = (uint16_t)(R0CE_PROTO_VER + 1);
            req.body_in = t[i].body_in;
            memset(out, 0xAA, sizeof out);
            ret = do_ctl(&req, sizeof req, out, sizeof out, &ok, &err);
            rsp = (R0CE_RSP_HDR *)out;
            printf("%-18s ok=%d ret=%2u status=%08x (want %08x) echo_seq=%u\n",
                   t[i].name, ok, ret, rsp->status, t[i].expect_status, rsp->seq);
            cases++;
            if (!ok || rsp->magic != R0CE_MAGIC || rsp->status != t[i].expect_status ||
                rsp->seq != seq || rsp->body_bytes != 0 || ret != sizeof(R0CE_RSP_HDR)) {
                fails++;
                printf("  FAIL: %s\n", t[i].name);
            }
        }
    }

    /* 3. transport edges: output exactly header-sized, output smaller than the
     *    header (IRP-level failure), input shorter than the header. */
    {
        /* 3a. PING with out_len == sizeof header: header written, body does not fit. */
        mkreq(&req, R0CE_CMD_PING, ++seq);
        memset(out, 0xAA, sizeof out);
        ret = do_ctl(&req, sizeof req, out, sizeof(R0CE_RSP_HDR), &ok, &err);
        rsp = (R0CE_RSP_HDR *)out;
        printf("PING OUT=24        ok=%d ret=%2u status=%08x (want %08x) body=%u\n",
               ok, ret, rsp->status, ST_BUFFER_TOO_SMALL_, rsp->body_bytes);
        cases++;
        if (!ok || ret != sizeof(R0CE_RSP_HDR) || rsp->status != ST_BUFFER_TOO_SMALL_ ||
            rsp->body_bytes != 0 || rsp->seq != seq || rsp->magic != R0CE_MAGIC) {
            fails++;
            printf("  FAIL: out=24\n");
        }

        /* 3b. PING with out_len = 8 (< header): IRP-level failure, no valid header. */
        mkreq(&req, R0CE_CMD_PING, ++seq);
        {
            unsigned char tiny8[8];
            memset(tiny8, 0xAA, sizeof tiny8);
            ret = do_ctl(&req, sizeof req, tiny8, sizeof tiny8, &ok, &err);
            printf("PING OUT=8         ioctl_ok=%d err=%lu ret=%u (want FALSE, err!=0)\n", ok, err, ret);
            cases++;
            if (ok || err == 0) {
                fails++;
                printf("  FAIL: out=8 should fail at IRP level\n");
            }
        }

        /* 3c. input shorter than the header (in_len = 8): RSP header IS written,
         *     rsp.status = INFO_LENGTH_MISMATCH, seq = 0 (nothing to echo — the
         *     one case where seq echo must NOT be asserted). */
        {
            unsigned char shortin[8];
            memset(shortin, 0x55, sizeof shortin);
            memset(out, 0xAA, sizeof out);
            ret = do_ctl(shortin, sizeof shortin, out, sizeof out, &ok, &err);
            rsp = (R0CE_RSP_HDR *)out;
            printf("IN=8               ok=%d ret=%2u status=%08x (want %08x) seq=%u body=%u\n",
                   ok, ret, rsp->status, ST_INFO_LENGTH_MISMATCH_, rsp->seq, rsp->body_bytes);
            cases++;
            if (!ok || ret != sizeof(R0CE_RSP_HDR) || rsp->status != ST_INFO_LENGTH_MISMATCH_ ||
                rsp->seq != 0 || rsp->body_bytes != 0 || rsp->magic != R0CE_MAGIC) {
                fails++;
                printf("  FAIL: in=8\n");
            }
        }
    }

    CloseHandle(g_dev);
    printf("RESULT: %s (%d cases, %d failed)\n", fails ? "FAIL" : "PASS", cases, fails);
    return fails ? 1 : 0;
}
