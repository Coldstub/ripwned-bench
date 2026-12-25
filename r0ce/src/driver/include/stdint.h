// RIPwned - https://t.me/ripwned
// @imwfso
/* stdint.h shim — the WDK 10.0.28000 km headers ship no stdint.h; the MSVC
 * CRT ones pull vcruntime.h, which is not kernel-clean. docs/proto.h needs the
 * stdint types only. This shim sits ahead of the CRT include path. */
#ifndef R0CE_STDINT_SHIM_H
#define R0CE_STDINT_SHIM_H

typedef signed char         int8_t;
typedef unsigned char       uint8_t;
typedef short               int16_t;
typedef unsigned short      uint16_t;
typedef int                 int32_t;
typedef unsigned int        uint32_t;
typedef long long           int64_t;
typedef unsigned long long  uint64_t;

typedef long long           intptr_t;
typedef unsigned long long  uintptr_t;
typedef unsigned long long  uintmax_t;

#endif /* R0CE_STDINT_SHIM_H */
