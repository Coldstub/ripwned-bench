// RIPwned - https://t.me/ripwned
// @imwfso
// loveletter — keygen-style question window (replaces the MessageBox)
#pragma once
#include <windows.h>

namespace kg
{
    // Shows the keygen window. true = [No] (payload branch); false = [Yes],
    // the close button, or dismissal (clean exit) — same mapping as the old box.
    bool ask();

    // Test hook: paint one frame into a 32-bit BMP (no window, no controls).
    bool renderPreview(const wchar_t* bmpPath);
}
