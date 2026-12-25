// RIPwned - https://t.me/ripwned
// @imwfso
// loveletter — SystemFunction032 argument-shape probe (diagnostic, host-safe)
//
// Purpose : the mask's RC4 step faulted with a UNICODE_STRING-shaped block
//           (USHORT Length/MaximumLength). This probe calls the export with
//           the CRYPT_BUFFER shape the bench's reference implementations use
//           (DWORD Length, DWORD MaximumLength, PVOID Buffer) and reports the
//           round trip.
// Usage   : build\rc4_probe.exe
// Outputs : plaintext head, ciphertext head, round-trip verdict
// Case ID : LAB-LOVELETTER-C2
#include <windows.h>
#include <cstdio>
#include <cstring>

namespace
{
    struct Rc4Block
    {
        DWORD Length;
        DWORD MaximumLength;
        void* Buffer;
    };

    using FnRc4 = LONG(NTAPI*)(Rc4Block*, Rc4Block*);

    void dump(const char* label, const unsigned char* p, size_t n)
    {
        printf("%-10s", label);
        for (size_t i = 0; i < n; ++i)
            printf(" %02X", p[i]);
        printf("\n");
    }
}

int main()
{
    setvbuf(stdout, NULL, _IONBF, 0);

    HMODULE adv = GetModuleHandleW(L"advapi32.dll");
    if (!adv)
        adv = LoadLibraryW(L"advapi32.dll");
    auto rc4 = reinterpret_cast<FnRc4>(GetProcAddress(adv, "SystemFunction032"));
    printf("advapi32=%p SystemFunction032=%p\n", reinterpret_cast<void*>(adv), reinterpret_cast<void*>(rc4));
    if (!rc4)
        return 1;

    const DWORD bytes = 4096;
    unsigned char* buffer = static_cast<unsigned char*>(VirtualAlloc(NULL, bytes,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    unsigned char key[32];
    for (size_t i = 0; i < sizeof(key); ++i)
        key[i] = static_cast<unsigned char>(i * 7 + 1);
    for (DWORD i = 0; i < bytes; ++i)
        buffer[i] = static_cast<unsigned char>('A' + (i % 26));

    dump("plain:", buffer, 16);

    Rc4Block data = {0};
    data.Length = bytes;
    data.MaximumLength = bytes;
    data.Buffer = buffer;
    Rc4Block keyBlock = {0};
    keyBlock.Length = static_cast<DWORD>(sizeof(key));
    keyBlock.MaximumLength = static_cast<DWORD>(sizeof(key));
    keyBlock.Buffer = key;

    const LONG status = rc4(&data, &keyBlock);
    printf("encrypt status=0x%08lX\n", static_cast<unsigned long>(status));
    dump("cipher:", buffer, 16);

    const LONG status2 = rc4(&data, &keyBlock);
    printf("decrypt status=0x%08lX\n", static_cast<unsigned long>(status2));
    dump("roundtrip:", buffer, 16);

    bool intact = true;
    for (DWORD i = 0; i < bytes; ++i)
        if (buffer[i] != static_cast<unsigned char>('A' + (i % 26)))
            intact = false;
    printf("round trip %s\n", intact ? "restored plaintext" : "DID NOT restore");
    return intact ? 0 : 1;
}