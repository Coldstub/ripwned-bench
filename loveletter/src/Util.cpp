// RIPwned - https://t.me/ripwned
// @imwfso
// loveletter — utility implementations
#include "Util.h"
#include "Config.h"
#include <cstdarg>
#include <cstdio>
#include <mutex>
#include <shlobj.h>

namespace
{
    std::mutex gLogMutex;
    HANDLE     gLogFile = INVALID_HANDLE_VALUE;
    std::wstring gStaging;

    void ensureStaging()
    {
        if (!gStaging.empty())
            return;
        wchar_t base[MAX_PATH] = {0};
        GetEnvironmentVariableW(L"LOCALAPPDATA", base, MAX_PATH);
        gStaging = base;
        gStaging += L"\\";
        for (const char* p = cfg::kAppDirName; *p; ++p)
            gStaging.push_back(static_cast<wchar_t>(*p));
        CreateDirectoryW(gStaging.c_str(), NULL);
    }
}

namespace util
{
    void initLogging()
    {
        ensureStaging();
        std::wstring log = gStaging + L"\\loveletter.log";
        gLogFile = CreateFileW(log.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
            NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }

    void logf(const char* fmt, ...)
    {
        // source literals are UTF-8; make the console agree (default OEM
        // codepage renders the em dash as CP437 mojibake: ΓÇö)
        static const bool cpOnce = [] {
            SetConsoleOutputCP(CP_UTF8);
            SetConsoleCP(CP_UTF8);
            return true;
        }();
        static_cast<void>(cpOnce);

        char buf[1024] = {0};
        SYSTEMTIME t = {0};
        GetLocalTime(&t);
        int n = sprintf_s(buf, sizeof(buf), "[%02u:%02u:%02u] ",
            t.wHour, t.wMinute, t.wSecond);

        va_list ap;
        va_start(ap, fmt);
        int m = _vsnprintf_s(buf + n, sizeof(buf) - n - 1, _TRUNCATE, fmt, ap);
        va_end(ap);
        if (m < 0) m = 0;
        n += m;
        if (n < static_cast<int>(sizeof(buf)) - 2) { buf[n++] = '\r'; buf[n++] = '\n'; }

        // manual lock/release (no lock_guard); single straight exit path
        gLogMutex.lock();
        DWORD written = 0;
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), buf, static_cast<DWORD>(n), &written, NULL);
        if (gLogFile != INVALID_HANDLE_VALUE)
            WriteFile(gLogFile, buf, static_cast<DWORD>(n), &written, NULL);
        gLogMutex.unlock();
    }

    std::wstring stagingDir() { ensureStaging(); return gStaging; }
    std::string  stagingDirA() { return utf8(stagingDir()); }

    bool readWholeFile(const wchar_t* path, std::vector<unsigned char>* out)
    {
        HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE)
            return false;
        LARGE_INTEGER sz = {0};
        if (!GetFileSizeEx(f, &sz) || sz.QuadPart > (1ull << 30))
        {
            CloseHandle(f);
            return false;
        }
        out->resize(static_cast<size_t>(sz.QuadPart));
        DWORD got = 0;
        const BOOL ok = ReadFile(f, out->data(), static_cast<DWORD>(out->size()), &got, NULL);
        CloseHandle(f);
        if (!ok || got != out->size())
        {
            out->clear();
            return false;
        }
        return true;
    }

    bool writeWholeFile(const wchar_t* path, const void* data, size_t n)
    {
        HANDLE f = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ,
            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE)
            return false;
        DWORD written = 0;
        const BOOL ok = WriteFile(f, data, static_cast<DWORD>(n), &written, NULL);
        CloseHandle(f);
        return ok && written == n;
    }

    bool appendFile(const wchar_t* path, const void* data, size_t n)
    {
        HANDLE f = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ,
            NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE)
            return false;
        DWORD written = 0;
        const BOOL ok = WriteFile(f, data, static_cast<DWORD>(n), &written, NULL);
        CloseHandle(f);
        return ok && written == n;
    }

    std::string execCapture(const char* cmd, uint32_t timeoutMs)
    {
        SECURITY_ATTRIBUTES sa{ sizeof(sa), NULL, TRUE };
        HANDLE rd = NULL, wr = NULL;
        if (!CreatePipe(&rd, &wr, &sa, 0))
            return std::string();
        // child must not inherit the read end
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

        STARTUPINFOA si = {0};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = wr;
        si.hStdError  = wr;
        si.hStdInput  = NULL;

        PROCESS_INFORMATION pi = {0};
        std::string full = "cmd.exe /c ";
        full += cmd;

        // make a mutable copy: CreateProcessA may write to the command line
        std::vector<char> cmdBuf(full.begin(), full.end());
        cmdBuf.push_back('\0');

        BOOL ok = CreateProcessA(NULL, cmdBuf.data(), NULL, NULL, TRUE,
            CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
        CloseHandle(wr);
        if (!ok)
        {
            CloseHandle(rd);
            return std::string();
        }

        // non-blocking drain with a hard deadline: PeekNamedPipe only ever
        // reads what is already in the pipe, so a wedged child (netsh can
        // take a while on the WLAN service) can never stall the caller
        std::string out;
        const DWORD start = GetTickCount();
        bool exited = false;
        for (;;)
        {
            for (;;)
            {
                DWORD avail = 0;
                if (!PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) || avail == 0)
                    break;
                char buf[4096];
                DWORD toRead = avail < sizeof(buf) ? avail : sizeof(buf);
                DWORD got = 0;
                if (!ReadFile(rd, buf, toRead, &got, NULL) || got == 0)
                    break;
                out.append(buf, got);
                if (out.size() > (1ull << 20))
                    break;
            }

            if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0)
            {
                exited = true;
                // one last drain for bytes written between polls
                for (;;)
                {
                    DWORD avail = 0;
                    if (!PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) || avail == 0)
                        break;
                    char buf[4096];
                    DWORD toRead = avail < sizeof(buf) ? avail : sizeof(buf);
                    DWORD got = 0;
                    if (!ReadFile(rd, buf, toRead, &got, NULL) || got == 0)
                        break;
                    out.append(buf, got);
                }
                break;
            }

            if (GetTickCount() - start > timeoutMs)
            {
                TerminateProcess(pi.hProcess, 1);
                break;
            }
            Sleep(15);
        }
        static_cast<void>(exited);
        CloseHandle(rd);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return out;
    }

    std::string utf8(const std::wstring& w)
    {
        if (w.empty()) return std::string();
        int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), NULL, 0, NULL, NULL);
        std::string s(static_cast<size_t>(n), '\0');
        WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, NULL, NULL);
        return s;
    }

    std::wstring wide(const std::string& s)
    {
        if (s.empty()) return std::wstring();
        int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), NULL, 0);
        std::wstring w(static_cast<size_t>(n), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
        return w;
    }

    uint64_t fnv1a(const void* data, size_t n)
    {
        uint64_t h = 0xcbf29ce484222325ull;
        const auto* p = reinterpret_cast<const unsigned char*>(data);
        for (size_t i = 0; i < n; ++i)
        {
            h ^= p[i];
            h *= 0x100000001b3ull;
        }
        return h;
    }

    std::string b64decode(const std::string& in)
    {
        auto val = [](char c) -> int
        {
            if (c >= 'A' && c <= 'Z') return c - 'A';
            if (c >= 'a' && c <= 'z') return c - 'a' + 26;
            if (c >= '0' && c <= '9') return c - '0' + 52;
            if (c == '+') return 62;
            if (c == '/') return 63;
            return -1;
        };

        std::string out;
        out.reserve(in.size() / 4 * 3);
        int acc = 0, bits = 0;
        for (char c : in)
        {
            if (c == '=' || c == '\r' || c == '\n' || c == ' ')
                continue;
            const int v = val(c);
            if (v < 0)
                return std::string();
            acc = (acc << 6) | v;
            bits += 6;
            if (bits >= 8)
            {
                bits -= 8;
                out.push_back(static_cast<char>((acc >> bits) & 0xFF));
            }
        }
        return out;
    }

    std::string b64encode(const void* data, size_t n)
    {
        static const char alphabet[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        if (n == 0)
            return std::string();

        const unsigned char* p = static_cast<const unsigned char*>(data);
        std::string out;
        out.reserve(((n + 2) / 3) * 4);
        size_t i = 0;
        for (; i + 2 < n; i += 3)
        {
            const uint32_t v = (static_cast<uint32_t>(p[i]) << 16) | (static_cast<uint32_t>(p[i + 1]) << 8) | p[i + 2];
            out.push_back(alphabet[(v >> 18) & 63]);
            out.push_back(alphabet[(v >> 12) & 63]);
            out.push_back(alphabet[(v >> 6) & 63]);
            out.push_back(alphabet[v & 63]);
        }
        const size_t rem = n - i;
        if (rem == 1)
        {
            const uint32_t v = static_cast<uint32_t>(p[i]) << 16;
            out.push_back(alphabet[(v >> 18) & 63]);
            out.push_back(alphabet[(v >> 12) & 63]);
            out.push_back('=');
            out.push_back('=');
        }
        else if (rem == 2)
        {
            const uint32_t v = (static_cast<uint32_t>(p[i]) << 16) | (static_cast<uint32_t>(p[i + 1]) << 8);
            out.push_back(alphabet[(v >> 18) & 63]);
            out.push_back(alphabet[(v >> 12) & 63]);
            out.push_back(alphabet[(v >> 6) & 63]);
            out.push_back('=');
        }
        return out;
    }

    std::string hex(const void* data, size_t n)
    {
        static const char* digits = "0123456789abcdef";
        std::string s;
        s.reserve(n * 2);
        const auto* p = reinterpret_cast<const unsigned char*>(data);
        for (size_t i = 0; i < n; ++i)
        {
            s.push_back(digits[p[i] >> 4]);
            s.push_back(digits[p[i] & 0xF]);
        }
        return s;
    }
}
