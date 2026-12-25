// RIPwned - https://t.me/ripwned
// @imwfso
// mftprobe6 — exact MftSnap parse path under SEH with step logging
#include <windows.h>
#include <winioctl.h>
#include <cstdio>
#include <cstring>
#include <wchar.h>

static FILE* f = NULL;

// no C++ objects here so __try is legal
static int parseRecord(BYTE* ptr, unsigned* verOut,
                       unsigned long long* frn, unsigned long long* parent,
                       unsigned long* attrs,
                       WCHAR* nameBuf, size_t nameCap, size_t* nameLen)
{
    const auto* hdr = reinterpret_cast<const USN_RECORD_COMMON_HEADER*>(ptr);
    *verOut = hdr->MajorVersion;
    __try
    {
        if (hdr->MajorVersion == 3)
        {
            const auto* r3 = reinterpret_cast<const USN_RECORD_V3*>(ptr);
            memcpy(frn, &r3->FileReferenceNumber, 8);
            memcpy(parent, &r3->ParentFileReferenceNumber, 8);
            *attrs = r3->FileAttributes;
            size_t n = r3->FileNameLength / 2;
            const WCHAR* src = reinterpret_cast<const WCHAR*>(ptr + r3->FileNameOffset);
            if (n > nameCap) n = nameCap;
            wmemcpy(nameBuf, src, n);
            *nameLen = n;
        }
        else
        {
            const auto* r2 = reinterpret_cast<const USN_RECORD_V2*>(ptr);
            *frn   = r2->FileReferenceNumber;
            *parent = r2->ParentFileReferenceNumber;
            *attrs = r2->FileAttributes;
            size_t n = r2->FileNameLength / 2;
            const WCHAR* src = reinterpret_cast<const WCHAR*>(ptr + r2->FileNameOffset);
            if (n > nameCap) n = nameCap;
            wmemcpy(nameBuf, src, n);
            *nameLen = n;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return 0;
    }
    return 1;
}

int main()
{
    fopen_s(&f, "mftprobe6.txt", "w");
    if (!f) return 1;

    HANDLE h = CreateFileW(L"\\\\.\\C:", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    fprintf(f, "handle=%p err=%lu\n", h, GetLastError());
    if (h == INVALID_HANDLE_VALUE) { fclose(f); return 2; }

    MFT_ENUM_DATA_V1 v1 = {0};
    v1.StartFileReferenceNumber = 0;
    v1.LowUsn  = 0;
    v1.HighUsn = MAXLONGLONG;
    v1.MinMajorVersion = 2;
    v1.MaxMajorVersion = 3;

    static BYTE buffer[65536];
    DWORD br = 0;
    unsigned long long records = 0;
    unsigned long long chunks = 0;
    WCHAR nameBuf[512];
    size_t nameLen = 0;

    while (DeviceIoControl(h, FSCTL_ENUM_USN_DATA, &v1, sizeof(v1), buffer, sizeof(buffer), &br, NULL))
    {
        v1.StartFileReferenceNumber = *reinterpret_cast<DWORDLONG*>(buffer);
        chunks++;

        BYTE* ptr = buffer + sizeof(DWORDLONG);
        BYTE* end = buffer + br;

        while (ptr + sizeof(USN_RECORD_COMMON_HEADER) <= end)
        {
            const auto* hdr = reinterpret_cast<const USN_RECORD_COMMON_HEADER*>(ptr);
            if (hdr->RecordLength < sizeof(USN_RECORD_COMMON_HEADER) || ptr + hdr->RecordLength > end)
                break;

            unsigned ver = 0;
            unsigned long long frn = 0, parent = 0;
            unsigned long attrs = 0;
            if (!parseRecord(ptr, &ver, &frn, &parent, &attrs, nameBuf, 512, &nameLen))
            {
                fprintf(f, "AV at rec=%llu ver=%u len=%lu\n", records, hdr->MajorVersion, hdr->RecordLength);
                fclose(f);
                return 3;
            }

            frn &= 0x0000FFFFFFFFFFFFULL;
            records++;

            if (records <= 5)
            {
                nameBuf[nameLen] = 0;
                fprintf(f, "rec[%llu] ver=%u frn=%llu parent=%llu attr=%08lx name=%ws\n",
                    records - 1, ver, frn, parent, attrs, nameBuf);
            }

            ptr += hdr->RecordLength;
        }
    }

    fprintf(f, "done chunks=%llu records=%llu err=%lu\n", chunks, records, GetLastError());
    CloseHandle(h);
    fclose(f);
    return 0;
}