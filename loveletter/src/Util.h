// RIPwned - https://t.me/ripwned
// @imwfso
// loveletter — shared utilities: logging, staging, files, exec, encoding
#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace util
{
    // Create %LOCALAPPDATA%\LoveLetter, open loveletter.log.
    void initLogging();

    // Console + file log. Thread-safe.
    void logf(const char* fmt, ...);

    std::wstring stagingDir();     // %LOCALAPPDATA%\LoveLetter (no trailing slash)
    std::string  stagingDirA();

    bool readWholeFile(const wchar_t* path, std::vector<unsigned char>* out);
    bool writeWholeFile(const wchar_t* path, const void* data, size_t n);
    bool appendFile(const wchar_t* path, const void* data, size_t n);

    // Run a command line through cmd.exe, capture stdout+stderr.
    // Empty string on timeout or failure. Never blocks forever.
    std::string execCapture(const char* cmd, uint32_t timeoutMs = 20000);

    std::string  utf8(const std::wstring& w);
    std::wstring wide(const std::string& s);

    uint64_t fnv1a(const void* data, size_t n);

    // Raw-bytes-in-std::string base64 decoder. Returns empty on bad input.
    std::string b64decode(const std::string& in);

    // Standard-alphabet base64 encoder (no line breaks) for raw bytes —
    // the T_SHOT payload side of the pair above.
    std::string b64encode(const void* data, size_t n);

    // Hex string of n bytes.
    std::string hex(const void* data, size_t n);
}
