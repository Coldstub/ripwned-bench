// RIPwned - https://t.me/ripwned
// @imwfso
// mftprobe7 — full map build like the toy's snapshot path
#include <windows.h>
#include <winioctl.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>

struct FrnEntry
{
    std::wstring name;
    unsigned long long parentFrn;
    unsigned long long frn;
    unsigned long attributes;
    bool isDirectory;
};

int main()
{
    FILE* f = NULL;
    fopen_s(&f, "mftprobe7.txt", "w");
    if (!f) return 1;

    HANDLE h = CreateFileW(L"\\\\.\\C:", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { fprintf(f, "open err=%lu\n", GetLastError()); fclose(f); return 2; }

    MFT_ENUM_DATA_V1 v1 = {0};
    v1.StartFileReferenceNumber = 0;
    v1.LowUsn  = 0;
    v1.HighUsn = MAXLONGLONG;
    v1.MinMajorVersion = 2;
    v1.MaxMajorVersion = 3;

    std::unordered_map<unsigned long long, FrnEntry> map;
    static BYTE buffer[65536];
    DWORD br = 0;
    unsigned long long records = 0;

    while (DeviceIoControl(h, FSCTL_ENUM_USN_DATA, &v1, sizeof(v1), buffer, sizeof(buffer), &br, NULL))
    {
        v1.StartFileReferenceNumber = *reinterpret_cast<DWORDLONG*>(buffer);
        BYTE* ptr = buffer + sizeof(DWORDLONG);
        BYTE* end = buffer + br;

        while (ptr + sizeof(USN_RECORD_COMMON_HEADER) <= end)
        {
            const auto* hdr = reinterpret_cast<const USN_RECORD_COMMON_HEADER*>(ptr);
            if (hdr->RecordLength < sizeof(USN_RECORD_COMMON_HEADER) || ptr + hdr->RecordLength > end)
                break;

            FrnEntry e;
            e.parentFrn = 0;
            e.frn = 0;
            e.attributes = 0;
            e.isDirectory = false;
            if (hdr->MajorVersion == 3)
            {
                const auto* r3 = reinterpret_cast<const USN_RECORD_V3*>(ptr);
                memcpy(&e.frn, &r3->FileReferenceNumber, 8);
                memcpy(&e.parentFrn, &r3->ParentFileReferenceNumber, 8);
                e.attributes = r3->FileAttributes;
                e.name.assign(reinterpret_cast<const WCHAR*>(ptr + r3->FileNameOffset), r3->FileNameLength / 2);
            }
            else
            {
                const auto* r2 = reinterpret_cast<const USN_RECORD_V2*>(ptr);
                e.frn        = r2->FileReferenceNumber;
                e.parentFrn  = r2->ParentFileReferenceNumber;
                e.attributes = r2->FileAttributes;
                e.name.assign(reinterpret_cast<const WCHAR*>(ptr + r2->FileNameOffset), r2->FileNameLength / 2);
            }
            e.frn &= 0x0000FFFFFFFFFFFFULL;
            e.isDirectory = (e.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            map[e.frn] = std::move(e);
            records++;

            if (records % 200000 == 0)
            {
                fprintf(f, "records=%llu map=%zu\n", records, map.size());
                fflush(f);
            }

            ptr += hdr->RecordLength;
        }
    }

    fprintf(f, "done records=%llu map=%zu err=%lu\n", records, map.size(), GetLastError());
    CloseHandle(h);
    fclose(f);
    return 0;
}