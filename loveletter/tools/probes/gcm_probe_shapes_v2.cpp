// RIPwned - https://t.me/ripwned
// @imwfso
// BCrypt AES-256-GCM encryption shape probe — isolates the failing field.
//
// Purpose : BCryptEncrypt with BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO returns
//          STATUS_INVALID_PARAMETER (0xC0000008) for every tag shape tried in
//          gcm_probe.cpp, while BCryptDecrypt with a separate pbTag works
//          (the credential module decrypts Edge master keys with that shape).
//          This probe walks the field combinations one at a time so the
//          offending field is named by the run instead of guessed.
// Usage   : build_gcm_probe.bat && build\gcm_probe2.exe
// Outputs : one line per case; the first shape that returns 0 is printed with
//           a decrypt round-trip proof.
#include <windows.h>
#include <bcrypt.h>
#include <cstdio>
#include <cstring>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace
{
    constexpr unsigned char kKey[32] = {
        0x4B, 0x9E, 0x27, 0xD1, 0x58, 0xA3, 0x0C, 0xF6,
        0x71, 0xBD, 0x3A, 0xE5, 0x8C, 0x44, 0x92, 0x1F,
        0x6E, 0xD0, 0x35, 0xB8, 0xC2, 0x7A, 0x59, 0xE3,
        0x14, 0x8D, 0xF0, 0x62, 0x3B, 0x9C, 0x47, 0xA5 };

    bool openKey(BCRYPT_ALG_HANDLE* alg, BCRYPT_KEY_HANDLE* key, bool gcm)
    {
        DWORD objLen = 0, cb = 0;
        std::vector<unsigned char> keyObj;
        if (BCryptOpenAlgorithmProvider(alg, BCRYPT_AES_ALGORITHM, NULL, 0) != 0)
            return false;
        if (gcm && BCryptSetProperty(*alg, BCRYPT_CHAINING_MODE,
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

    void closeKey(BCRYPT_ALG_HANDLE* alg, BCRYPT_KEY_HANDLE* key)
    {
        if (*key) { BCryptDestroyKey(*key); *key = NULL; }
        if (*alg) { BCryptCloseAlgorithmProvider(*alg, 0); *alg = NULL; }
    }
}

int main()
{
    printf("sizeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO) = %zu\n",
        sizeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO));

    const unsigned char pt[] = { 'h','e','l','l','o',' ','b','e','a','c','o','n' };
    const unsigned char aad[] = { 0x02, 0x01, 0x0C, 0x00, 0x00, 0x00 };
    const ULONG ptLen = sizeof(pt);

    // ---- 1. sanity: plain AES-256, default chaining mode ---------------
    {
        BCRYPT_ALG_HANDLE alg = NULL;
        BCRYPT_KEY_HANDLE key = NULL;
        if (!openKey(&alg, &key, false))
        {
            printf("AES no-chaining-mode: key setup failed\n");
            return 1;
        }
        std::vector<unsigned char> out(ptLen);
        ULONG outLen = 0;
        const NTSTATUS st = BCryptEncrypt(key, const_cast<PUCHAR>(pt), ptLen, NULL, NULL, 0,
            out.data(), static_cast<ULONG>(out.size()), &outLen, 0);
        printf("AES no-chaining-mode                status=0x%08lX outLen=%lu\n",
            static_cast<unsigned long>(st), outLen);
        closeKey(&alg, &key);
    }

    // ---- 2. GCM field walk ----------------------------------------------
    struct Case
    {
        const char* name;
        bool useAad;
        int tagMode;        // 0 = pbTag=buf cbTag=16, 1 = pbTag=NULL cbTag=16,
                           // 2 = pbTag=NULL cbTag=0
        bool outExtra;      // output buffer ptLen + 16
    };
    constexpr Case cases[] = {
        { "GCM aad  tag=buf  cb=16 out=ptLen",    true,  0, false },
        { "GCM aad  tag=buf  cb=16 out=ptLen+16",  true,  0, true  },
        { "GCM aad  tag=NULL cb=16 out=ptLen+16", true,  1, true  },
        { "GCM aad  tag=NULL cb=16 out=ptLen",    true,  1, false },
        { "GCM aad  tag=NULL cb=0  out=ptLen+16", true,  2, true  },
        { "GCM aad  tag=NULL cb=0  out=ptLen",    true,  2, false },
        { "GCM no-aad tag=buf  cb=16 out=ptLen",   false, 0, false },
        { "GCM no-aad tag=buf  cb=16 out=ptLen+16",false, 0, true  },
        { "GCM no-aad tag=NULL cb=16 out=ptLen+16",false,1, true  },
        { "GCM no-aad tag=NULL cb=16 out=ptLen",  false, 1, false },
        { "GCM no-aad tag=NULL cb=0  out=ptLen+16",false,2, true  },
        { "GCM no-aad tag=NULL cb=0  out=ptLen",  false, 2, false },
    };

    int winner = -1;
    unsigned char winnerTag[16] = {0};
    std::vector<unsigned char> winnerOut;
    bool winnerTagAppended = false;

    for (int i = 0; i < static_cast<int>(sizeof(cases) / sizeof(cases[0])); ++i)
    {
        const Case& c = cases[i];
        BCRYPT_ALG_HANDLE alg = NULL;
        BCRYPT_KEY_HANDLE key = NULL;
        if (!openKey(&alg, &key, true))
        {
            printf("GCM: key setup failed\n");
            return 1;
        }
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
        BCRYPT_INIT_AUTH_MODE_INFO(auth);
        unsigned char nonce[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
        unsigned char tag[16] = {0};
        auth.pbNonce = nonce;
        auth.cbNonce = 12;
        if (c.useAad)
        {
            auth.pbAuthData = const_cast<PUCHAR>(aad);
            auth.cbAuthData = sizeof(aad);
        }
        if (c.tagMode == 0)
        {
            auth.pbTag = tag;
            auth.cbTag = 16;
        }
        else if (c.tagMode == 1)
        {
            auth.pbTag = NULL;
            auth.cbTag = 16;
        }
        else
        {
            auth.pbTag = NULL;
            auth.cbTag = 0;
        }

        const ULONG outSize = ptLen + (c.outExtra ? 16u : 0u);
        std::vector<unsigned char> out(outSize ? outSize : 1);
        ULONG outLen = 0;
        const NTSTATUS st = BCryptEncrypt(key, const_cast<PUCHAR>(pt), ptLen, &auth, NULL, 0,
            out.data(), outSize, &outLen, 0);
        printf("%-38s status=0x%08lX outLen=%lu\n", c.name, static_cast<unsigned long>(st), outLen);
        if (st == 0 && winner < 0)
        {
            winner = i;
            winnerOut = out;
            if (c.tagMode == 0)
            {
                memcpy(winnerTag, tag, 16);
                winnerTagAppended = false;
            }
            else if (c.outExtra && outLen >= 16)
            {
                memcpy(winnerTag, out.data() + outLen - 16, 16);
                winnerTagAppended = true;
            }
        }
        closeKey(&alg, &key);
    }

    if (winner < 0)
    {
        printf("\nno GCM encrypt shape succeeded — fall back to another AEAD\n");
        return 1;
    }

    // ---- 3. round-trip proof for the winning shape -----------------------
    printf("\nwinning shape: %s\n", cases[winner].name);
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    openKey(&alg, &key, true);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO dauth;
    BCRYPT_INIT_AUTH_MODE_INFO(dauth);
    unsigned char dnonce[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
    dauth.pbNonce = dnonce;
    dauth.cbNonce = 12;
    if (cases[winner].useAad)
    {
        dauth.pbAuthData = const_cast<PUCHAR>(aad);
        dauth.cbAuthData = sizeof(aad);
    }
    dauth.pbTag = winnerTag;
    dauth.cbTag = 16;
    const ULONG ctLen = winnerTagAppended ? static_cast<ULONG>(winnerOut.size()) - 16
                                          : static_cast<ULONG>(winnerOut.size());
    std::vector<unsigned char> plain(ptLen ? ptLen : 1);
    ULONG plainLen = 0;
    const NTSTATUS dst = BCryptDecrypt(key, winnerOut.data(), ctLen, &dauth, NULL, 0,
        plain.data(), ptLen, &plainLen, 0);
    printf("decrypt status=0x%08lX plainLen=%lu match=%d\n",
        static_cast<unsigned long>(dst), plainLen,
        dst == 0 && plainLen == ptLen && memcmp(plain.data(), pt, ptLen) == 0);
    closeKey(&alg, &key);
    return 0;
}