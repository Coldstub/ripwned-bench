// RIPwned - https://t.me/ripwned
// @imwfso
// mftprobe2 — variant matrix for FSCTL_ENUM_USN_DATA err 87
#include <windows.h>
#include <winioctl.h>
#include <cstdio>

static void tryVariant(FILE* f, HANDLE h, const char* tag,
                       DWORDLONG startFrn, LONGLONG low, LONGLONG high)
{
    MFT_ENUM_DATA med = {0};
    med.StartFileReferenceNumber = startFrn;
    med.LowUsn  = low;
    med.HighUsn = high;

    static BYTE buffer[65536];
    DWORD bytesReturned = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_ENUM_USN_DATA,
        &med, sizeof(med), buffer, sizeof(buffer), &bytesReturned, NULL);
    fprintf(f, "%-24s -> ok=%d err=%-3lu bytes=%lu", tag, ok, ok ? 0 : GetLastError(), bytesReturned);
    if (ok && bytesReturned >= 16)
        fprintf(f, " nextFRN=%llu recLen=%lu", *reinterpret_cast<DWORDLONG*>(buffer), *reinterpret_cast<DWORD*>(buffer + 8));
    fprintf(f, "\n");
}

int main()
{
    FILE* f = NULL;
    fopen_s(&f, "mftprobe2.txt", "w");
    if (!f) return 1;

    HANDLE h = CreateFileW(L"\\\\.\\C:", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    fprintf(f, "handle=%p err=%lu\n", h, GetLastError());
    if (h == INVALID_HANDLE_VALUE) { fclose(f); return 2; }

    tryVariant(f, h, "0/MAXLONGLONG", 0, 0, MAXLONGLONG);
    tryVariant(f, h, "0/0",           0, 0, 0);
    tryVariant(f, h, "0/-1",          0, 0, -1);
    tryVariant(f, h, "1/MAXLONGLONG", 1, 0, MAXLONGLONG);
    tryVariant(f, h, "5/MAXLONGLONG", 5, 0, MAXLONGLONG);

    // V1 input (MinMajorVersion/MaxMajorVersion)
    MFT_ENUM_DATA_V1 v1 = {0};
    v1.StartFileReferenceNumber = 0;
    v1.LowUsn = 0;
    v1.HighUsn = MAXLONGLONG;
    v1.MinMajorVersion = 0;
    v1.MaxMajorVersion = 0;
    static BYTE buffer[65536];
    DWORD bytesReturned = 0;
    SetLastError(0);
    BOOL ok = DeviceIoControl(h, FSCTL_ENUM_USN_DATA,
        &v1, sizeof(v1), buffer, sizeof(buffer), &bytesReturned, NULL);
    fprintf(f, "%-24s -> ok=%d err=%lu bytes=%lu\n", "V1 0..0", ok, ok ? 0 : GetLastError(), bytesReturned);

    // smaller output buffer
    SetLastError(0);
    MFT_ENUM_DATA med = {0};
    static BYTE smallBuf[4096];
    ok = DeviceIoControl(h, FSCTL_ENUM_USN_DATA,
        &med, sizeof(med), smallBuf, sizeof(smallBuf), &bytesReturned, NULL);
    fprintf(f, "%-24s -> ok=%d err=%lu bytes=%lu\n", "4K buffer", ok, ok ? 0 : GetLastError(), bytesReturned);

    CloseHandle(h);
    fclose(f);
    return 0;
}