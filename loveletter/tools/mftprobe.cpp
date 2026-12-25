// RIPwned - https://t.me/ripwned
// @imwfso
// mftprobe — diagnose the FSCTL_ENUM_USN_DATA path step by step
#include <windows.h>
#include <winioctl.h>
#include <cstdio>

int main()
{
    FILE* f = NULL;
    fopen_s(&f, "mftprobe.txt", "w");
    if (!f) return 1;

    fprintf(f, "probe start\n");

    HANDLE h = CreateFileW(L"\\\\.\\C:", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    fprintf(f, "CreateFileW -> %p err=%lu\n", h, GetLastError());
    if (h == INVALID_HANDLE_VALUE) { fclose(f); return 2; }

    MFT_ENUM_DATA med = {0};
    med.StartFileReferenceNumber = 0;
    med.LowUsn  = 0;
    med.HighUsn = MAXLONGLONG;

    static BYTE buffer[65536];
    DWORD bytesReturned = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_ENUM_USN_DATA,
        &med, sizeof(med), buffer, sizeof(buffer), &bytesReturned, NULL);
    fprintf(f, "DeviceIoControl -> %d err=%lu bytes=%lu\n", ok, GetLastError(), bytesReturned);
    if (ok && bytesReturned >= 8)
    {
        DWORDLONG next = *reinterpret_cast<DWORDLONG*>(buffer);
        fprintf(f, "nextFRN=%llu firstRecordLen=%lu\n", next, *reinterpret_cast<DWORD*>(buffer + 8));
    }

    // control: the volume-data IOCTL (usually allowed with the same handle)
    NTFS_VOLUME_DATA_BUFFER vd = {0};
    DWORD vdBytes = 0;
    BOOL ok2 = DeviceIoControl(h, FSCTL_GET_NTFS_VOLUME_DATA,
        NULL, 0, &vd, sizeof(vd), &vdBytes, NULL);
    fprintf(f, "GET_NTFS_VOLUME_DATA -> %d err=%lu\n", ok2, GetLastError());

    CloseHandle(h);
    fclose(f);
    return 0;
}