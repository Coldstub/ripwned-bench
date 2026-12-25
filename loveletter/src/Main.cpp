// RIPwned - https://t.me/ripwned
// @imwfso
// loveletter — public edition entry point
//
// This tree carries the keygen window only. The payload branch — persistence,
// keylogger, the C2 channels (LUV1 / LUV2 / v3), credential harvesting, the
// file grabber, the shellcode loader and the bypass ladder (direct syscalls,
// indirect syscalls, driver) — ships in the RIPwned subscriber edition:
// https://t.me/ripwned
//
// Flags kept:  --yes  clean exit, no window      --no  skip the window (scripted runs)
//               --version  print the build tag
#include <windows.h>
#include <cstdio>
#include <cstring>
#include "KeygenUi.h"
#include "Util.h"
#include "Version.h"

int main(int argc, char** argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    util::initLogging();
    bool showWindow = true;
    for (int i = 1; i < argc; ++i)
    {
        if (!strcmp(argv[i], "--yes"))
        {
            return 0;   // yes: she stays. nothing happens.
        }
        if (!strcmp(argv[i], "--no"))
        {
            showWindow = false;
        }
        else if (!strcmp(argv[i], "--version"))
        {
            printf("%s\n", LL_VERSION_TAG);
            return 0;
        }
    }
    bool fromWindow = showWindow && kg::ask();   // [No] = true; [Yes] / close = false
    if (showWindow && !fromWindow)
    {
        return 0;
    }
    util::logf("public edition: the payload branch ships in the RIPwned subscriber edition");
    util::logf("%s  %s", "RIPwned - https://t.me/ripwned", "@imwfso");
    if (fromWindow)
    {
        MessageBoxA(NULL,
            "This is the public edition of loveletter.\n\n"
            "The payload branch - bypass ladder, syscall kit, C2 channel, loader -\n"
            "ships in the RIPwned subscriber edition.\n\n"
            "RIPwned - https://t.me/ripwned\n@imwfso",
            "loveletter - public edition", MB_OK | MB_ICONINFORMATION);
    }
    return 0;
}
