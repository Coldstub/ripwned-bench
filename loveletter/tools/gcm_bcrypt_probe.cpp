// RIPwned - https://t.me/ripwned
// @imwfso
// BCrypt AES-256-GCM probe v5 — corrected vectors, aligned input.
//
// Purpose : probes v1-v4 used a 5-byte plaintext (not a block multiple) and,
//          in v3, the wrong key for the NIST vector. Windows BCrypt rejects a
//          non-block-aligned input for the modes that need it, so those runs
//          proved nothing. This probe uses a 16-byte plaintext and the real
//          NIST case-14 key (all zeros) and prints every status.
//
// Usage   : build_gcm_probe.bat && build\gcm_probe5.exe
// Outputs : one line per case; decrypt of the NIST vector is the anchor.
#include <windows.h>
#include <bcrypt.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#pragma comment(lib, "bcrypt.lib")

namespace
{
    constexpr unsigned char kZeroKey[32] = { 0 };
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

    bool openKey(Handles* h, const unsigned char* keyBytes, ULONG keyLen)
    {
        if (BCryptOpenAlgorithmProvider(&h->alg, BCRYPT_AES_ALGORITHM, NULL, 0) != 0)
            return false;
        if (BCryptSetProperty(h->alg, BCRYPT_CHAINING_MODE,
                reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)), sizeof(BCRYPT_CHAIN_MODE_GCM), 0) != 0)
            return false;
        DWORD objLen = 0, cb = 0;
        if (BCryptGetProperty(h->alg, BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cb, 0) != 0)
            return false;
        unsigned char* keyObj = static_cast<unsigned char*>(malloc(objLen));
        if (!keyObj)
            return false;
        memset(keyObj, 0, objLen);
        if (BCryptGenerateSymmetricKey(h->alg, &h->key, keyObj, objLen,
                const_cast<PUCHAR>(keyBytes), keyLen, 0) != 0)
        {
            free(keyObj);   // manual release on every path
            return false;
        }
        free(keyObj);       // manual release on every path
        return true;
    }

    void closeKey(Handles* h)
    {
        if (h->key) { BCryptDestroyKey(h->key); h->key = NULL; }
        if (h->alg) { BCryptCloseAlgorithmProvider(h->alg, 0); h->alg = NULL; }
    }
}

int main()
{
    const unsigned char pt[16] = {
        '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f' };
    constexpr ULONG ptLen = sizeof(pt);

    // ---- 1. decrypt the NIST case-14 vector with the zero key ----------
    {
        Handles h = {0};
        if (!openKey(&h, kZeroKey, sizeof(kZeroKey)))
        {
            printf("key setup failed\n");
            return 1;
        }
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
        BCRYPT_INIT_AUTH_MODE_INFO(auth);
        unsigned char nonce[12] = {0};
        unsigned char tag[16];
        memcpy(tag, kNistTag, 16);
        auth.pbNonce = nonce;
        auth.cbNonce = 12;
        auth.pbTag = tag;
        auth.cbTag = 16;
        unsigned char* plain = static_cast<unsigned char*>(malloc(ptLen));
        if (!plain)
        {
            closeKey(&h);
            return 1;
        }
        memset(plain, 0, ptLen);
        ULONG plainLen = 0;
        const NTSTATUS st = BCryptDecrypt(h.key, const_cast<PUCHAR>(kNistCt), sizeof(kNistCt),
            &auth, NULL, 0, plain, ptLen, &plainLen, 0);
        printf("decrypt NIST-256-GCM-14 (zero key) status=0x%08lX plainLen=%lu ascii=%d\n",
            static_cast<unsigned long>(st), plainLen,
            st == 0 && plainLen == 16 && plain[0] == 0 && plain[15] == 0);
        free(plain);
        closeKey(&h);
    }

    // ---- 2. encrypt shapes with a 16-byte plaintext --------------------
    struct Shape
    {
        const char* name;
        int tagMode;      // 0 = pbTag=buf cbTag=16, 1 = pbTag=NULL cbTag=16,
                          // 2 = pbTag=NULL cbTag=0
        bool useAad;
        bool outExtra;
    };
    constexpr Shape shapes[] = {
        { "tag=buf  cb=16 aad    out=ptLen",    0, true,  false },
        { "tag=buf  cb=16 aad    out=ptLen+16", 0, true,  true  },
        { "tag=NULL cb=16 aad    out=ptLen+16", 1, true,  true  },
        { "tag=NULL cb=16 aad    out=ptLen",    1, true,  false },
        { "tag=NULL cb=0  aad    out=ptLen+16", 2, true,  true  },
        { "tag=buf  cb=16 no-aad out=ptLen",    0, false, false },
        { "tag=buf  cb=16 no-aad out=ptLen+16", 0, false, true  },
        { "tag=NULL cb=16 no-aad out=ptLen+16", 1, false, true  },
        { "tag=NULL cb=0  no-aad out=ptLen+16", 2, false, true  },
    };

    for (const Shape& s : shapes)
    {
        Handles h = {0};
        if (!openKey(&h, kZeroKey, sizeof(kZeroKey)))
        {
            printf("key setup failed\n");
            return 1;
        }
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
        BCRYPT_INIT_AUTH_MODE_INFO(auth);
        unsigned char nonce[12] = {0};
        unsigned char tag[16] = {0};
        unsigned char aad[6] = { 0x02, 0x01, 0x10, 0x00, 0x00, 0x00 };
        auth.pbNonce = nonce;
        auth.cbNonce = 12;
        if (s.useAad)
        {
            auth.pbAuthData = aad;
            auth.cbAuthData = sizeof(aad);
        }
        if (s.tagMode == 0)
        {
            auth.pbTag = tag;
            auth.cbTag = 16;
        }
        else if (s.tagMode == 1)
        {
            auth.pbTag = NULL;
            auth.cbTag = 16;
        }

        const ULONG outSize = ptLen + (s.outExtra ? 16u : 0u);
        unsigned char* out = static_cast<unsigned char*>(malloc(outSize));
        if (!out)
        {
            closeKey(&h);
            return 1;
        }
        memset(out, 0, outSize);
        ULONG outLen = 0;
        const NTSTATUS st = BCryptEncrypt(h.key, const_cast<PUCHAR>(pt), ptLen, &auth, NULL, 0,
            out, outSize, &outLen, 0);
        printf("%-38s status=0x%08lX outLen=%lu", s.name, static_cast<unsigned long>(st), outLen);
        if (st == 0)
        {
            printf("  ct=");
            for (ULONG i = 0; i < outLen && i < 16; ++i)
                printf("%02x", out[i]);
            if (s.tagMode == 0)
            {
                printf(" tag=");
                for (int i = 0; i < 16; ++i)
                    printf("%02x", tag[i]);
            }
            else if (outLen >= 16)
            {
                printf(" tail=");
                for (ULONG i = outLen - 16; i < outLen; ++i)
                    printf("%02x", out[i]);
            }
        }
        printf("\n");
        free(out);
        closeKey(&h);
    }

    return 0;
}