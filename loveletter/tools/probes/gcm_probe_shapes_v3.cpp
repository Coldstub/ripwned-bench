// RIPwned - https://t.me/ripwned
// @imwfso
// BCryptEncrypt capability probe — does BCryptEncrypt work at all on this box,
// and which authenticated-mode shape does it accept?
//
// Purpose : every BCryptEncrypt call in the C2 client returns
//          STATUS_INVALID_PARAMETER (0xC0000008), while BCryptDecrypt with the
//          same key handle and chaining mode works (the credential module
//          decrypts Edge master keys). This probe separates "BCryptEncrypt is
//          unhappy in general" from "the GCM tag shape is wrong" by testing:
//            - ECB-ish default chaining mode (no padding info)
//            - CBC with an explicit IV
//            - GCM with every tag/AAD/nonce arrangement
//            - a BCryptDecrypt of a known NIST vector to prove the handle works
// Usage   : build_gcm_probe.bat && build\gcm_probe3.exe
// Outputs : one line per case; summary line at the end.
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

    // NIST SP 800-38D AES-256 case 14: key=0^256, iv=0^96, pt=0^128
    constexpr unsigned char kNistCt[16] = {
        0xCE, 0xA7, 0x40, 0x3D, 0x4D, 0x60, 0x6B, 0x6E,
        0x07, 0x4E, 0xC5, 0xD3, 0xBA, 0xF3, 0x9D, 0x18 };
    constexpr unsigned char kNistTag[16] = {
        0xD0, 0xD1, 0xC8, 0xA7, 0x99, 0x96, 0xBF, 0x02,
        0x65, 0xB9, 0x8B, 0x5D, 0x48, 0xAB, 0x91, 0x9A };

    struct Handles
    {
        BCRYPT_ALG_HANDLE alg;
        BCRYPT_KEY_HANDLE key;
    };

    bool openKey(Handles* h, const wchar_t* chainingMode)
    {
        DWORD objLen = 0, cb = 0;
        std::vector<unsigned char> keyObj;
        if (BCryptOpenAlgorithmProvider(&h->alg, BCRYPT_AES_ALGORITHM, NULL, 0) != 0)
            return false;
        if (chainingMode)
        {
            if (BCryptSetProperty(h->alg, BCRYPT_CHAINING_MODE,
                    reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(chainingMode)),
                    static_cast<ULONG>(wcslen(chainingMode) + 1) * sizeof(wchar_t), 0) != 0)
                goto fail;
        }
        if (BCryptGetProperty(h->alg, BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cb, 0) != 0 || objLen == 0)
            goto fail;
        keyObj.resize(objLen);
        if (BCryptGenerateSymmetricKey(h->alg, &h->key, keyObj.data(), objLen,
                const_cast<PUCHAR>(kKey), sizeof(kKey), 0) != 0)
            goto fail;
        return true;
    fail:
        // manual release on every exit path
        BCryptCloseAlgorithmProvider(h->alg, 0);
        h->alg = NULL;
        return false;
    }

    void closeKey(Handles* h)
    {
        if (h->key) { BCryptDestroyKey(h->key); h->key = NULL; }
        if (h->alg) { BCryptCloseAlgorithmProvider(h->alg, 0); h->alg = NULL; }
    }

    void hexdump(const char* label, const unsigned char* p, size_t n)
    {
        printf("%s", label);
        for (size_t i = 0; i < n && i < 16; ++i)
            printf("%02x", p[i]);
        printf("\n");
    }
}

int main()
{
    const unsigned char pt[] = { 'h','e','l','l','o',' ','b','e','a','c','o','n' };
    const ULONG ptLen = sizeof(pt);
    const unsigned char aad[] = { 0x02, 0x01, 0x0C, 0x00, 0x00, 0x00 };

    // ---- 1. does the handle decrypt a known NIST GCM vector? ------------
    {
        Handles h = {0};
        if (!openKey(&h, BCRYPT_CHAIN_MODE_GCM))
        {
            printf("GCM key setup failed\n");
            return 1;
        }
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
        BCRYPT_INIT_AUTH_MODE_INFO(auth);
        unsigned char nonce[12] = {0};
        unsigned char tag[16] = {0};
        memcpy(tag, kNistTag, 16);
        auth.pbNonce = nonce;
        auth.cbNonce = 12;
        auth.pbTag = tag;
        auth.cbTag = 16;
        std::vector<unsigned char> plain(ptLen);
        ULONG plainLen = 0;
        const NTSTATUS st = BCryptDecrypt(h.key, const_cast<PUCHAR>(kNistCt), sizeof(kNistCt),
            &auth, NULL, 0, plain.data(), ptLen, &plainLen, 0);
        printf("decrypt NIST-256-GCM-case14   status=0x%08lX plainLen=%lu zeros=%d\n",
            static_cast<unsigned long>(st), plainLen,
            st == 0 && plainLen == 16 && plain[0] == 0 && plain[15] == 0);
        closeKey(&h);
    }

    // ---- 2. plain encrypt, no auth mode (default CBC, IV via pbIV) -----
    {
        Handles h = {0};
        if (!openKey(&h, NULL))
        {
            printf("default-mode key setup failed\n");
            return 1;
        }
        unsigned char iv[16] = {0};
        std::vector<unsigned char> out(ptLen + 16);
        ULONG outLen = 0;
        const NTSTATUS st = BCryptEncrypt(h.key, const_cast<PUCHAR>(pt), ptLen, NULL,
            iv, sizeof(iv), out.data(), static_cast<ULONG>(out.size()), &outLen, 0);
        printf("encrypt default-mode + pbIV   status=0x%08lX outLen=%lu\n",
            static_cast<unsigned long>(st), outLen);
        closeKey(&h);
    }

    // ---- 3. plain encrypt, default mode, no IV ------------------------
    {
        Handles h = {0};
        openKey(&h, NULL);
        std::vector<unsigned char> out(ptLen + 16);
        ULONG outLen = 0;
        const NTSTATUS st = BCryptEncrypt(h.key, const_cast<PUCHAR>(pt), ptLen, NULL,
            NULL, 0, out.data(), static_cast<ULONG>(out.size()), &outLen, 0);
        printf("encrypt default-mode no IV     status=0x%08lX outLen=%lu\n",
            static_cast<unsigned long>(st), outLen);
        closeKey(&h);
    }

    // ---- 4. GCM shapes --------------------------------------------------
    struct GcmCase
    {
        const char* name;
        int nonceLen;      // 12 or 16
        int tagMode;       // 0 = pbTag buf cbTag=16, 1 = pbTag NULL cbTag=0
        bool useAad;
        bool setCbAad;
        bool outExtra;
    };
    constexpr GcmCase cases[] = {
        { "GCM n12 tag=buf  cb=16 aad    out=ptLen",    12, 0, true,  false, false },
        { "GCM n12 tag=buf  cb=16 aad+cbAad out=ptLen",12, 0, true,  true,  false },
        { "GCM n12 tag=NULL cb=0  aad    out=ptLen+16", 12, 1, true,  false, true  },
        { "GCM n12 tag=NULL cb=0  no-aad out=ptLen+16", 12, 1, false, false, true  },
        { "GCM n12 tag=buf  cb=16 no-aad out=ptLen",    12, 0, false, false, false },
        { "GCM n12 tag=buf  cb=16 no-aad out=ptLen+16", 12, 0, false, false, true  },
        { "GCM n16 tag=buf  cb=16 no-aad out=ptLen+16", 16, 0, false, false, true  },
        { "GCM n16 tag=NULL cb=0  no-aad out=ptLen+16", 16, 1, false, false, true  },
    };

    for (const GcmCase& c : cases)
    {
        Handles h = {0};
        if (!openKey(&h, BCRYPT_CHAIN_MODE_GCM))
        {
            printf("GCM key setup failed\n");
            return 1;
        }
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
        BCRYPT_INIT_AUTH_MODE_INFO(auth);
        unsigned char nonce[16] = {0};
        unsigned char tag[16] = {0};
        auth.pbNonce = nonce;
        auth.cbNonce = static_cast<ULONG>(c.nonceLen);
        if (c.useAad)
        {
            auth.pbAuthData = const_cast<PUCHAR>(aad);
            auth.cbAuthData = sizeof(aad);
        }
        if (c.setCbAad)
            auth.cbAAD = sizeof(aad);
        if (c.tagMode == 0)
        {
            auth.pbTag = tag;
            auth.cbTag = 16;
        }
        const ULONG outSize = ptLen + (c.outExtra ? 16u : 0u);
        std::vector<unsigned char> out(outSize ? outSize : 1);
        ULONG outLen = 0;
        const NTSTATUS st = BCryptEncrypt(h.key, const_cast<PUCHAR>(pt), ptLen, &auth, NULL, 0,
            out.data(), outSize, &outLen, 0);
        printf("%-42s status=0x%08lX outLen=%lu\n", c.name, static_cast<unsigned long>(st), outLen);
        if (st == 0)
        {
            hexdump("    ct  ", out.data(), outLen);
            if (c.tagMode == 0)
                hexdump("    tag ", tag, 16);
            else if (outLen >= 16)
                hexdump("    tail", out.data() + outLen - 16, 16);
        }
        closeKey(&h);
    }

    return 0;
}