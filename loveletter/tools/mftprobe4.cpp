// RIPwned - https://t.me/ripwned
// @imwfso
// mftprobe4 — inspect USN_RECORD layout from a live V1 walk
#include <windows.h>
#include <winioctl.h>
#include <cstdio>

int main()
{
    FILE* f = NULL;
    fopen_s(&f, "mftprobe4.txt", "w");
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

    static BYTE buffer[65536];
    DWORD br = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_ENUM_USN_DATA, &v1, sizeof(v1), buffer, sizeof(buffer), &br, NULL);
    fprintf(f, "ioctl ok=%d err=%lu bytes=%lu\n", ok, ok ? 0 : GetLastError(), br);
    if (!ok) { fclose(f); return 3; }

    DWORDLONG next = *reinterpret_cast<DWORDLONG*>(buffer);
    fprintf(f, "nextFRN=%llu (0x%llx)\n", next, next);

    BYTE* ptr = buffer + 8;
    BYTE* end = buffer + br;
    int shown = 0;
    int total = 0;
    while (ptr + sizeof(USN_RECORD) <= end && shown < 5)
    {
        const auto* rec = reinterpret_cast<const USN_RECORD*>(ptr);
        fprintf(f, "rec[%d] len=%lu maj=%u min=%u frn=%llu parent=%llu nameLen=%u nameOff=%u",
            total, rec->RecordLength, rec->MajorVersion, rec->MinorVersion,
            static_cast<unsigned long long>(rec->FileReferenceNumber),
            static_cast<unsigned long long>(rec->ParentFileReferenceNumber),
            rec->FileNameLength, rec->FileNameOffset);

        // name at base + FileNameOffset, length in characters
        if (rec->FileNameOffset + rec->FileNameLength <= rec->RecordLength)
        {
            const WCHAR* name = reinterpret_cast<const WCHAR*>(ptr + rec->FileNameOffset);
            fprintf(f, " name=");
            for (unsigned k = 0; k < rec->FileNameLength / 2 && k < 40; ++k)
                fputwc(name[k], f);
        }
        fprintf(f, "\n");

        if (rec->RecordLength == 0) break;
        ptr += rec->RecordLength;
        total++;
        shown++;
    }
    fprintf(f, "parsed=%d\n", total);

    CloseHandle(h);
    fclose(f);
    return 0;
}