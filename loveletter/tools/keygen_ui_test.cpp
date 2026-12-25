// RIPwned - https://t.me/ripwned
// @imwfso
// keygen_ui_test.cpp - drives the keygen UI on its own (no payload modules linked)
//
//   keygen_ui_test                    show the window, print  choice: yes | no
//   keygen_ui_test --preview out.bmp  paint one frame to a 32-bit BMP and exit
//
// Built by build.bat. Safe on the host: it is the question window and nothing else.
// (The Generate / About boxes open from the window's own buttons.)
#include <cstdio>
#include <cstring>

#include "../src/KeygenUi.h"

int main(int argc, char** argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--preview"))
    {
        wchar_t path[1024] = {0};
        size_t n = 0;
        for (; argv[2][n] && n < 1023; n++) path[n] = static_cast<unsigned char>(argv[2][n]);
        path[n] = 0;
        const bool ok = kg::renderPreview(path);
        wprintf(L"preview %ls : %ls\n", path, ok ? L"ok" : L"failed");
        return ok ? 0 : 1;
    }
    const bool no = kg::ask();
    printf("choice: %s\n", no ? "no" : "yes");
    return no ? 3 : 0;
}