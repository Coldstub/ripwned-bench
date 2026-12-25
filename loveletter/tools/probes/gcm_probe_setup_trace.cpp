// RIPwned - https://t.me/ripwned
// @imwfso
// BCrypt setup trace — prints the NTSTATUS of every setup step.
//
// Purpose : every BCryptEncrypt/BCryptDecrypt call on this host returns
//          STATUS_INVALID_PARAMETER (0xC0000008), including plain AES with an
//          explicit IV, while the credential module decrypts Edge master keys
//          with the same API. This probe prints each step's status so the
//          break is located rather than assumed.
// Usage   : build_gcm_probe.bat && build\gcm_probe4.exe
// Outputs : one line per API call.
#include <windows.h>
#include <bcrypt.h>
#include <cstdio>
#include <cstring>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace
{
    void status(const char* what, NTSTATUS st)
    {
        printf("%-42s status=0x%08lX %s\n", what, static_cast<unsigned long>(st),
            st == 0 ? "OK" : (st == STATUS_INVALID_PARAMETER ? "INVALID_PARAMETER" : "FAIL"));
    }
}

int main()
{
    constexpr unsigned char kKey32[32] = {
        0x4B, 0x9E, 0x27, 0xD1, 0x58, 0xA3, 0x0C, 0xF6,
        0x71, 0xBD, 0x3A, 0xE5, 0x8C, 0x44, 0x92, 0x1F,
        0x6E, 0xD0, 0x35, 0xB8, 0xC2, 0x7A, 0x59, 0xE3,
        0x14, 0x8D, 0xF0, 0x62, 0x3B, 0x9C, 0x47, 0xA5 };

    printf("--- open AES provider ---\n");
    BCRYPT_ALG_HANDLE alg = NULL;
    status("BCryptOpenAlgorithmProvider", BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0));
    if (!alg)
        return 1;

    DWORD objLen = 0, cb = 0;
    status("BCryptGetProperty OBJECT_LENGTH",
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cb, 0));
    printf("   objectLength=%u cb=%u\n", objLen, cb);

    DWORD keyBytes = 0, cb2 = 0;
    status("BCryptGetProperty KEY_LENGTH",
        BCryptGetProperty(alg, BCRYPT_KEY_LENGTH, reinterpret_cast<PUCHAR>(&keyBytes), sizeof(keyBytes), &cb2, 0));
    printf("   keyLength(16|24|32 flag)=%u\n", keyBytes);

    DWORD blockBytes = 0, cb3 = 0;
    status("BCryptGetProperty BLOCK_LENGTH",
        BCryptGetProperty(alg, BCRYPT_BLOCK_LENGTH, reinterpret_cast<PUCHAR>(&blockBytes), sizeof(blockBytes), &cb3, 0));
    printf("   blockLength=%u\n", blockBytes);

    printf("--- chaining mode ---\n");
    status("BCryptSetProperty CHAINING_MODE=ECB",
        BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_ECB)), sizeof(BCRYPT_CHAIN_MODE_ECB), 0));

    printf("--- generate key ---\n");
    std::vector<unsigned char> keyObj(objLen ? objLen : 1);
    BCRYPT_KEY_HANDLE key = NULL;
    status("BCryptGenerateSymmetricKey(32)",
        BCryptGenerateSymmetricKey(alg, &key, keyObj.data(), objLen,
            const_cast<PUCHAR>(kKey32), sizeof(kKey32), 0));
    if (!key)
    {
        BCryptCloseAlgorithmProvider(alg, 0);
        return 1;
    }

    printf("--- encrypt variants ---\n");
    const unsigned char pt[] = { 'h','e','l','l','o' };
    ULONG ptLen = sizeof(pt);

    {
        std::vector<unsigned char> out(ptLen);
        ULONG outLen = 0;
        status("ECB encrypt no padding info",
            BCryptEncrypt(key, const_cast<PUCHAR>(pt), ptLen, NULL, NULL, 0,
                out.data(), static_cast<ULONG>(out.size()), &outLen, 0));
        printf("   outLen=%lu\n", outLen);
    }
    {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO pi;
        BCRYPT_INIT_AUTH_MODE_INFO(pi);
        std::vector<unsigned char> out(ptLen + 16);
        ULONG outLen = 0;
        status("ECB encrypt with auth-mode struct",
            BCryptEncrypt(key, const_cast<PUCHAR>(pt), ptLen, &pi, NULL, 0,
                out.data(), static_cast<ULONG>(out.size()), &outLen, 0));
        printf("   outLen=%lu\n", outLen);
    }
    {
        // AES-CBC with the IV passed through BCryptEncrypt's pbIV parameter
        status("BCryptSetProperty CHAINING_MODE=CBC",
            BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_CBC)), sizeof(BCRYPT_CHAIN_MODE_CBC), 0));
        BCRYPT_KEY_HANDLE key2 = NULL;
        std::vector<unsigned char> keyObj2(objLen ? objLen : 1);
        status("BCryptGenerateSymmetricKey(32) again",
            BCryptGenerateSymmetricKey(alg, &key2, keyObj2.data(), objLen,
                const_cast<PUCHAR>(kKey32), sizeof(kKey32), 0));
        if (key2)
        {
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO pi;
            BCRYPT_INIT_AUTH_MODE_INFO(pi);
            unsigned char iv[16] = {0};
            std::vector<unsigned char> out(ptLen + 16);
            ULONG outLen = 0;
            status("CBC encrypt pbIV=16",
                BCryptEncrypt(key2, const_cast<PUCHAR>(pt), ptLen, &pi, iv, sizeof(iv),
                    out.data(), static_cast<ULONG>(out.size()), &outLen, 0));
            printf("   outLen=%lu\n", outLen);
            BCryptDestroyKey(key2);
        }
    }
    {
        status("BCryptSetProperty CHAINING_MODE=GCM",
            BCryptSetProperty(alg, BCRYPT_CHAINING_MODE,
                reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)), sizeof(BCRYPT_CHAIN_MODE_GCM), 0));
        BCRYPT_KEY_HANDLE key3 = NULL;
        std::vector<unsigned char> keyObj3(objLen ? objLen : 1);
        status("BCryptGenerateSymmetricKey(32) again",
            BCryptGenerateSymmetricKey(alg, &key3, keyObj3.data(), objLen,
                const_cast<PUCHAR>(kKey32), sizeof(kKey32), 0));
        if (key3)
        {
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO pi;
            BCRYPT_INIT_AUTH_MODE_INFO(pi);
            unsigned char nonce[12] = {0};
            pi.pbNonce = nonce;
            pi.cbNonce = sizeof(nonce);
            std::vector<unsigned char> out(ptLen + 16);
            ULONG outLen = 0;
            status("GCM encrypt tag=NULL cbTag=16",
                BCryptEncrypt(key3, const_cast<PUCHAR>(pt), ptLen, &pi, NULL, 0,
                    out.data(), static_cast<ULONG>(out.size()), &outLen, 0));
            printf("   outLen=%lu\n", outLen);
            BCryptDestroyKey(key3);
        }
    }

    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    return 0;
}