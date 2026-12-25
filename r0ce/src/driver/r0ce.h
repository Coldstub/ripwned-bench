// RIPwned - https://t.me/ripwned
// @imwfso
/* r0ce.h — internal driver header. P1 skeleton (WDM, no KMDF).
 * Wire contract: docs/proto.h · guard table: docs/offsets.h */
#pragma once

#include <ntddk.h>
#include <wdmsec.h>          /* IoCreateDeviceSecure -> wdmsec.lib */

/* proto.h is C11: MSVC in /std:c11 knows _Static_assert, and the WDK km
 * assert.h does not define the C11 static_assert macro. Map it before the
 * include. */
#if !defined(__cplusplus) && !defined(static_assert)
#define static_assert _Static_assert
#endif

#include "proto.h"
#include "offsets.h"

enum { R0CE_POOL_TAG = 'EC0R' };   /* 'R0CE' */

/* Features the P1 skeleton can honestly advertise in R0CE_PING_RSP.features.
 * R0CE_FEAT_CR3WALK / R0CE_FEAT_ACCMON flip on when those commands land. */
enum { R0CE_P1_FEATURES = 0u };

extern int   g_r0ce_guard_ok;   /* 1 = five-check offsets guard passed at load */
extern ULONG g_r0ce_build;      /* KUSER_SHARED_DATA.NtBuildNumber as read      */
extern ULONG g_r0ce_ubr;        /* HKLM\...\CurrentVersion\UBR as read          */
extern ULONG g_r0ce_guard_cause;/* 0 ok, else which step failed (1..5)          */

NTSTATUS R0ceRunGuard(VOID);

NTSTATUS R0ceDispatchCreateClose(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp);
NTSTATUS R0ceDispatchCtl(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp);
VOID     R0ceUnload(_In_ PDRIVER_OBJECT DriverObject);
