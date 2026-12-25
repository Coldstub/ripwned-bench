// RIPwned - https://t.me/ripwned
// @imwfso
// mftprobe3 — USN journal state vs ENUM_USN_DATA
#include <windows.h>
#include <winioctl.h>
#include <cstdio>

int main()
{
    FILE* f = NULL;
    fopen_s(&f, "mftprobe3.txt", "w");
    if (!f) return 1;

    HANDLE h = CreateFileW(L"\\\\.\\C:", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    fprintf(f, "handle=%p err=%lu\n", h, GetLastError());
    if (h == INVALID_HANDLE_VALUE) { fclose(f); return 2; }

    // journal state
    USN_JOURNAL_DATA_V0 jd = {0};
    DWORD br = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, NULL, 0, &jd, sizeof(jd), &br, NULL);
    fprintf(f, "QUERY_USN_JOURNAL -> ok=%d err=%lu", ok, ok ? 0 : GetLastError());
    if (ok)
        fprintf(f, " FirstUsn=%lld NextUsn=%lld MaxSize=%llu",
            static_cast<long long>(jd.FirstUsn), static_cast<long long>(jd.NextUsn), static_cast<unsigned long long>(jd.MaximumSize));
    fprintf(f, "\n");

    if (ok)
    {
        // ENUM with the journal's actual range
        MFT_ENUM_DATA med = {0};
        med.StartFileReferenceNumber = 0;
        med.LowUsn  = jd.FirstUsn;
        med.HighUsn = jd.NextUsn;
        static BYTE buffer[65536];
        br = 0;
        ok = DeviceIoControl(h, FSCTL_ENUM_USN_DATA, &med, sizeof(med), buffer, sizeof(buffer), &br, NULL);
        fprintf(f, "ENUM journal-range -> ok=%d err=%lu bytes=%lu", ok, ok ? 0 : GetLastError(), br);
        if (ok && br >= 16)
            fprintf(f, " nextFRN=%llu recLen=%lu", *reinterpret_cast<DWORDLONG*>(buffer), *reinterpret_cast<DWORD*>(buffer + 8));
        fprintf(f, "\n");
    }

    // also: enumerate with StartFileReferenceNumber = journal's first... no. Try V1 explicit versions 2..3
    MFT_ENUM_DATA_V1 v1 = {0};
    v1.StartFileReferenceNumber = 0;
    v1.LowUsn = 0;
    v1.HighUsn = MAXLONGLONG;
    v1.MinMajorVersion = 2;
    v1.MaxMajorVersion = 3;
    static BYTE buffer2[65536];
    br = 0;
    ok = DeviceIoControl(h, FSCTL_ENUM_USN_DATA, &v1, sizeof(v1), buffer2, sizeof(buffer2), &br, NULL);
    fprintf(f, "ENUM V1 2..3 -> ok=%d err=%lu bytes=%lu\n", ok, ok ? 0 : GetLastError(), br);

    CloseHandle(h);
    fclose(f);
    return 0;
}