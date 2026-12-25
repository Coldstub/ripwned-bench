// RIPwned - https://t.me/ripwned
// @imwfso
// BCrypt AES-256-GCM encryption shape probe — finds the variant BCrypt accepts.
//
// Purpose : BCryptEncrypt with BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO returned
//          STATUS_INVALID_PARAMETER (0xC0000008) for the tag handling used in
//          src/C2.cpp. Rather than guess, run every documented shape and print
//          the NTSTATUS for each.
// Usage   : build_gcm_probe.bat && build\gcm_probe.exe
// Outputs : one line per variant: variant name, NTSTATUS, ciphertext length,
//           tag length. Exit 0 when at least one variant succeeds.
#include <windows.h>
#include <bcrypt.h>
#include <cstdio>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace
{
    constexpr unsigned char kKey[32] = {
        0x4B, 0x9E, 0x27, 0xD1, 0x58, 0xA3, 0x0C, 0xF6,
        0x71, 0xBD, 0x3A, 0xE5, 0x8C, 0x44, 0x92, 0x1F,
        0x6E, 0xD0, 0x35, 0xB8, 0xC2, 0x7A, 0x59, 0xE3,
        0x14, 0x8D, 0xF0, 0x62, 0x3B, 0x9C, 0x47, 0xA5 };

    bool openKey(BCRYPT_KEY_HANDLE* key, BCRYPT_ALG_HANDLE* alg)
    {
        DWORD objLen = 0, cb = 0;
        std::vector<unsigned char> keyObj;
        if (BCryptOpenAlgorithmProvider(alg, BCRYPT_AES_ALGORITHM, NULL, 0) != 0)
            return false;
        if (BCryptSetProperty(*alg, BCRYPT_CHAINING_MODE,
                reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)), sizeof(BCRYPT_CHAIN_MODE_GCM), 0) != 0)
            goto fail;
        BCryptGetProperty(*alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cb, 0);
        keyObj.resize(objLen);
        if (BCryptGenerateSymmetricKey(*alg, key, keyObj.data(), objLen,
                const_cast<PUCHAR>(kKey), sizeof(kKey), 0) != 0)
            goto fail;
        return true;
    fail:
        // manual release on every exit path
        BCryptCloseAlgorithmProvider(*alg, 0);
        *alg = NULL;
        return false;
    }

    // variant flags: tagSeparate, tagAppended (pbTag=NULL), outputExtra
    void run(const char* name, BCRYPT_KEY_HANDLE key, const unsigned char* pt, ULONG ptLen,
             const unsigned char* aad, ULONG aadLen, bool tagSeparate, bool tagNull,
             bool outputExtra)
    {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
        BCRYPT_INIT_AUTH_MODE_INFO(auth);
        unsigned char nonce[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
        unsigned char tag[16] = {0};
        auth.pbNonce = nonce;
        auth.cbNonce = 12;
        auth.pbAuthData = const_cast<PUCHAR>(aad);
        auth.cbAuthData = aadLen;
        if (tagNull)
        {
            auth.pbTag = NULL;
            auth.cbTag = 0;
        }
        else
        {
            auth.pbTag = tag;
            auth.cbTag = 16;
        }

        ULONG outSize = ptLen + (outputExtra ? 16u : 0u);
        std::vector<unsigned char> out(outSize ? outSize : 1);
        ULONG outLen = 0;
        const NTSTATUS st = BCryptEncrypt(key, const_cast<PUCHAR>(pt), ptLen, &auth, NULL, 0,
            out.data(), outSize, &outLen, 0);
        printf("%-28s status=0x%08lX outLen=%lu tagSeparate=%d tagNull=%d outExtra=%d\n",
            name, static_cast<unsigned long>(st), outLen, tagSeparate, tagNull, outputExtra);

        if (st == 0 && tagSeparate)
        {
            // decrypt with the separate tag to prove the shape round trips
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO dauth;
            BCRYPT_INIT_AUTH_MODE_INFO(dauth);
            unsigned char dnonce[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
            dauth.pbNonce = dnonce;
            dauth.cbNonce = 12;
            dauth.pbAuthData = const_cast<PUCHAR>(aad);
            dauth.cbAuthData = aadLen;
            dauth.pbTag = tag;
            dauth.cbTag = 16;
            std::vector<unsigned char> plain(ptLen ? ptLen : 1);
            ULONG plainLen = 0;
            const NTSTATUS dst = BCryptDecrypt(key, out.data(), outLen, &dauth, NULL, 0,
                plain.data(), ptLen, &plainLen, 0);
            printf("%-28s   decrypt status=0x%08lX plainLen=%lu match=%d\n", "",
                static_cast<unsigned long>(dst), plainLen,
                dst == 0 && plainLen == ptLen && memcmp(plain.data(), pt, ptLen) == 0);
        }
        if (st == 0 && tagNull && outputExtra)
        {
            // the tag should sit in the last 16 bytes of the output
            printf("%-28s   trailing tag=%02x%02x%02x%02x\n", "",
                out[outLen - 16], out[outLen - 15], out[outLen - 14], out[outLen - 13]);
        }
    }
}

int main()
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    if (!openKey(&key, &alg))
    {
        printf("key setup failed\n");
        return 1;
    }

    const unsigned char pt[] = { 'h','e','l','l','o',' ','b','e','a','c','o','n' };
    const unsigned char aad[] = { 0x02, 0x01, 0x0C, 0x00, 0x00, 0x00 };

    run("A tag-separate out=ptLen", key, pt, sizeof(pt), aad, sizeof(aad), true, false, false);
    run("B tag-null out=ptLen+16", key, pt, sizeof(pt), aad, sizeof(aad), false, true, true);
    run("C tag-null out=ptLen", key, pt, sizeof(pt), aad, sizeof(aad), false, true, false);
    run("D tag-separate out=ptLen+16", key, pt, sizeof(pt), aad, sizeof(aad), true, false, true);

    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);
    return 0;
}