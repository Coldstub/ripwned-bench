// RIPwned - https://t.me/ripwned
// @imwfso
// EdrSim — miniature EDR for host-side verification of syscall bypasses.
//
// Detection surface (ref. A056 inline-hook bypass, A070 IAT/EAT,
// A058 Peregrine callstack validation, A027 EDR overview):
//   * inline hooks on ntdll Nt* stubs — 5-byte jmp into our detour
//   * IAT hook on a kernel32 import of the host — pointer swap
//   * Peregrine-style callstack validation on every hooked call:
//     RtlCaptureStackBackTrace, flag return addresses in unbacked memory
//
// Detour semantics: log + validate, then forward through the ORIGINAL
// clean stub bytes (saved before patching), re-executed at the detour's
// tail — the classic trampoline. The trampoline is 16 saved bytes +
// a jump back into the stub past the patch; original stubs are exactly
// 4C 8B D1 B8 xx xx 00 00 0F 05 C3 ... so 16 bytes is a safe window
// that ends on an instruction boundary for all Nt stubs (worst case the
// jmp-back lands mid-instruction; avoided by re-executing only the
// patched first 12 bytes and jumping to stub+12 where the tail is
// 0F 05 C3 or 0F 05 ... alignment held by every stock stub).
//
// All events append to %TEMP%\cs2_edrsim.log. CRT allowed (normal load).
#include <windows.h>
#include <winternl.h>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>
#include <tlhelp32.h>
#include <atomic>

namespace edrsim
{
    // Bytes re-executed by the trampoline. 8 = exactly "mov r10,rcx" (3)
    // + "mov eax,ssn" (5) on every Win10/11 ntdll build; the patch zone is
    // bytes 0-4 (E9 rel32) with 0x90 padding at 5-7, so original code
    // resumes instruction-aligned at 8. Saving 12 would cut the
    // instrumentation Win11 stubs place at offset 8 mid-instruction
    // (test byte ptr [...], imm8) and crash on re-execution.
    constexpr size_t kSave = 8;

    struct Hook
    {
        const char*   api;
        void*         stub;       // ntdll export address
        unsigned char original[kSave];   // saved stub head
        void*         trampoline;
        void*         relay;       // near-ntdll abs jump if detour is out of rel32
        int           hits;
        int           flagged;
        int           imgprivate;       // frames in private copies of image pages
        int           imgprivOrphan;    // v3: ...whose AllocationBase is an orphan image
        int           userctx;          // v3: calls with frames in the EXE / orphan images
        int           orphans;          // v3: mapviews that created orphan image views
    };

    static std::mutex gMutex;
    static std::vector<Hook> gHooks;
    static std::atomic<bool> gValidate = true;
    static char gLogPath[MAX_PATH] = {0};
    // persistent log handle: opened once at install, flushed per line.
    // fopen inside the detour would allocate and re-enter the hooked
    // Nt stubs — the classic hook-infrastructure recursion trap.
    static HANDLE gLogFile = INVALID_HANDLE_VALUE;

    static void logf(const char* fmt, ...)
    {
        if (gLogFile == INVALID_HANDLE_VALUE)
            return;
        char buf[512] = {0};
        SYSTEMTIME t = {0};
        GetLocalTime(&t);
        int n = sprintf_s(buf, sizeof(buf), "[%02u:%02u:%02u.%03u] ",
            t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
        if (n <= 0)
            return;
        va_list ap;
        va_start(ap, fmt);
        int m = _vsnprintf_s(buf + n, sizeof(buf) - n - 1, _TRUNCATE, fmt, ap);
        va_end(ap);
        if (m < 0)
            m = 0;
        n += m;
        if (n < static_cast<int>(sizeof(buf)) - 2)
        {
            buf[n++] = '\r';
            buf[n++] = '\n';
        }
        DWORD written = 0;
        WriteFile(gLogFile, buf, n, &written, NULL);
    }

    // ---- Peregrine-style callstack validation ----
    //
    // v2 (2026-12-12): frame backing is resolved with
    // NtQueryVirtualMemory(MemoryBasicInformation) instead of the loaded
    // module list. A stomped SEC_IMAGE view never enters the loader's
    // module list, so module-range matching cannot see image-backed
    // execution at all — it would keep reporting the frames as unbacked
    // even when they live in a signed DLL's pages.
    //
    // Verdict per frame:
    //   MEM_PRIVATE, committed          -> UNBACKED (flagged)
    //   MEM_IMAGE, private working copy -> IMG-PRIVATE (stomping tell: the
    //      write turned the page into a private copy; Shared bit is clear)
    //   MEM_IMAGE, shared               -> IMG (backed, clean)

    typedef NTSTATUS(NTAPI* NtQueryVirtualMemoryFn)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
    static NtQueryVirtualMemoryFn gNtQVM = NULL;

    // MEMORY_WORKING_SET_EX_INFORMATION (class MemoryWorkingSetExInformation)
    struct MWSX { PVOID VirtualAddress; ULONG_PTR VirtualAttributes; };
    // VirtualAttributes bit layout (Windows Kits 10.0.26100 um/Psapi.h,
    // _PSAPI_WORKING_SET_EX_BLOCK):
    //   Valid:1 | ShareCount:3 | Win32Protection:11 | Shared:1 | Node:6 | ...
    // Shared is bit 15. Bit 4 is the LOW BIT OF Win32Protection, not Shared —
    // testing 0x10 there counts essentially every resident image page as
    // private. Measured on this host: untouched ntdll .text (shared) gives
    // attrs=0x0000004000820F -> Valid=1 ShareCount=7 Win32Prot=0x20 Shared=1;
    // after one write (copy-on-write) attrs=0x00000005000041 -> Shared=0.
    static constexpr ULONG_PTR kWsValid  = 0x0001;
    static constexpr ULONG_PTR kWsShared = 0x8000;   // bit 15

    // ---- v3: orphan-image primitive ----
    //
    // A MEM_IMAGE allocation whose AllocationBase is not in the PEB loader
    // lists is an image the loader never loaded: manual mapping or a
    // module-stomping donor view (NtCreateSection + NtMapViewOfSection
    // never touches LdrLoadDll). This is the usermode cross-view analogue
    // of the kernel ProcessLoadImage context a wesp-class sensor gets for
    // free — and it catches our own stomp donor.

    // x64 LDR_DATA_TABLE_ENTRY: InLoadOrderLinks is the first member and
    // DllBase sits at +0x30; walk the PEB's InLoadOrderModuleList raw
    // (winternl.h's PEB_LDR_DATA only declares the InMemoryOrder list).
    static bool isModuleBase(void* allocBase)
    {
        if (!allocBase)
            return false;
        const PEB* peb = NtCurrentTeb()->ProcessEnvironmentBlock;
        if (!peb || !peb->Ldr)
            return false;
        LIST_ENTRY* head = reinterpret_cast<LIST_ENTRY*>(reinterpret_cast<unsigned char*>(peb->Ldr) + 0x10);
        for (LIST_ENTRY* e = head->Flink; e != head && e; e = e->Flink)
        {
            if (*reinterpret_cast<void**>(reinterpret_cast<unsigned char*>(e) + 0x30) == allocBase)
                return true;
            if (e->Flink == head)
                break;
        }
        return false;
    }

    // same test against ANOTHER process's loader lists — the target's PEB
    // via NtQueryInformationProcess + ReadProcessMemory. Any failure (no
    // query rights, torn walk) reads as "not orphan": never false-flag.
    static bool isModuleBaseRemote(HANDLE proc, void* allocBase)
    {
        typedef LONG(NTAPI* NtQIPFn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        static NtQIPFn gNtQIP = NULL;
        if (!gNtQIP)
            gNtQIP = reinterpret_cast<NtQIPFn>(GetProcAddress(GetModuleHandleA("ntdll.dll"),
                "NtQueryInformationProcess"));
        PROCESS_BASIC_INFORMATION pbi = {0};
        if (!gNtQIP || gNtQIP(proc, 0, &pbi, sizeof(pbi), NULL) != 0 || !pbi.PebBaseAddress)
            return true;
        SIZE_T n = 0;
        PVOID ldr = NULL;
        if (!ReadProcessMemory(proc, reinterpret_cast<const unsigned char*>(pbi.PebBaseAddress) + 0x18,
                &ldr, sizeof(ldr), &n) || n != sizeof(ldr) || !ldr)
            return true;
        // PEB_LDR_DATA: InLoadOrderModuleList head at +0x10
        const unsigned char* headRemote = reinterpret_cast<const unsigned char*>(ldr) + 0x10;
        LIST_ENTRY e = {0};
        if (!ReadProcessMemory(proc, headRemote, &e, sizeof(e), &n) || n != sizeof(e))
            return true;
        for (int i = 0; i < 128; ++i)
        {
            if (!e.Flink || reinterpret_cast<const unsigned char*>(e.Flink) == headRemote)
                break;
            void* dllBase = NULL;
            if (!ReadProcessMemory(proc, reinterpret_cast<const unsigned char*>(e.Flink) + 0x30,
                    &dllBase, sizeof(dllBase), &n) || n != sizeof(dllBase))
                return true;
            if (dllBase == allocBase)
                return true;
            LIST_ENTRY next = {0};
            if (!ReadProcessMemory(proc, e.Flink, &next, sizeof(next), &n) || n != sizeof(next))
                return true;
            e = next;
        }
        return false;
    }

    // verdict cache: the PEB walk is per-frame otherwise. A base that was
    // an orphan stays one for the process lifetime (a loader module can
    // never land on an already-mapped view's base).
    static bool isOrphanImage(void* allocBase)
    {
        struct CacheEntry { void* base; bool orphan; };
        static CacheEntry cache[32] = {0};
        static int nextSlot = 0;
        if (!allocBase)
            return false;
        for (const auto& c : cache)
            if (c.base == allocBase)
                return c.orphan;
        const bool orphan = !isModuleBase(allocBase);
        cache[nextSlot].base = allocBase;
        cache[nextSlot].orphan = orphan;
        nextSlot = (nextSlot + 1) % 32;
        return orphan;
    }

    // full address-space sweep: committed MEM_IMAGE regions whose
    // AllocationBase is an orphan. Read-only (NtQueryVirtualMemory is not
    // one of our hooked stubs), safe to call from anywhere.
    static int gOrphanViews = 0;
    static int sweepOrphans()
    {
        SYSTEM_INFO si = {0};
        GetSystemInfo(&si);
        unsigned char* p = reinterpret_cast<unsigned char*>(si.lpMinimumApplicationAddress);
        int views = 0;
        while (p < reinterpret_cast<unsigned char*>(si.lpMaximumApplicationAddress))
        {
            MEMORY_BASIC_INFORMATION mbi = {0};
            if (!gNtQVM || gNtQVM(GetCurrentProcess(), p, 0, &mbi, sizeof(mbi), NULL) != 0)
                break;
            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE
                && isOrphanImage(mbi.AllocationBase))
            {
                ++views;
                logf("ORPHAN-IMG base=%p alloc=%p protect=0x%lX size=0x%llX",
                    p, mbi.AllocationBase, static_cast<unsigned long>(mbi.Protect),
                    static_cast<unsigned long long>(mbi.RegionSize));
            }
            if (!mbi.RegionSize)
                break;
            p += mbi.RegionSize;
        }
        gOrphanViews = views;
        return views;
    }

    // per-call frame counts: exeFrames = return addresses inside the main
    // EXE or an orphan image (user context); imgPrivOrphan = IMG-PRIVATE
    // frames whose AllocationBase is an orphan image.
    static bool callstackCheck(const char* api, int* outImgPriv,
                               int* outUserCtx = NULL, int* outImgPrivOrphan = NULL,
                               bool emit = true)
    {
        void* frames[32] = {0};
        const USHORT n = RtlCaptureStackBackTrace(1, 32, frames, NULL);
        bool flagged = false;
        int imgPriv = 0;
        int userCtx = 0;
        int imgPrivOrphan = 0;
        // main EXE range for the caller-context rule (resolved once)
        static uintptr_t exeBase = 0, exeEnd = 0;
        if (!exeBase)
        {
            const HMODULE exe = GetModuleHandleA(NULL);
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(exe);
            if (dos && dos->e_magic == IMAGE_DOS_SIGNATURE)
            {
                const auto* nh = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
                    reinterpret_cast<const unsigned char*>(exe) + dos->e_lfanew);
                exeBase = reinterpret_cast<uintptr_t>(exe);
                exeEnd = exeBase + nh->OptionalHeader.SizeOfImage;
            }
        }
        char line[512] = {0};
        int o = sprintf_s(line, sizeof(line), "%s tid=%lu", api,
            static_cast<unsigned long>(GetCurrentThreadId()));
        if (o < 0)
            o = 0;
        for (USHORT i = 0; i < n && o < static_cast<int>(sizeof(line)) - 80; ++i)
        {
            const uintptr_t ra = reinterpret_cast<uintptr_t>(frames[i]);
            const bool inExe = ra >= exeBase && ra < exeEnd;
            MEMORY_BASIC_INFORMATION mbi = {0};
            NTSTATUS st = static_cast<NTSTATUS>(-1);
            if (gNtQVM)
                st = gNtQVM(GetCurrentProcess(), reinterpret_cast<PVOID>(ra), 0 /*MemoryBasicInformation*/,
                            &mbi, sizeof(mbi), NULL);
            if (st == 0 && mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE)
            {
                flagged = true;
                if (inExe)
                    ++userCtx;
                o += sprintf_s(line + o, sizeof(line) - o, " [%u]=UNBACKED(0x%llX)",
                    i, static_cast<unsigned long long>(ra));
            }
            else if (st == 0 && mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE)
            {
                const bool orphan = isOrphanImage(mbi.AllocationBase);
                if (orphan || inExe)
                    ++userCtx;
                // is the page still the shared image page, or a private copy?
                MWSX ws = {0};
                ws.VirtualAddress = reinterpret_cast<PVOID>(ra);
                SIZE_T ret = 0;
                if (gNtQVM && gNtQVM(GetCurrentProcess(), reinterpret_cast<PVOID>(ra),
                        4 /*MemoryWorkingSetExInformation*/, &ws, sizeof(ws), &ret) == 0
                    && (ws.VirtualAttributes & kWsValid)
                    && !(ws.VirtualAttributes & kWsShared))
                {
                    ++imgPriv;
                    if (orphan)
                        ++imgPrivOrphan;
                    o += sprintf_s(line + o, sizeof(line) - o, " [%u]=IMG-PRIVATE(0x%llX)%s",
                        i, static_cast<unsigned long long>(ra), orphan ? "/ORPHAN" : "");
                }
                else
                    o += sprintf_s(line + o, sizeof(line) - o, " [%u]=IMG%s", i,
                        orphan ? "/ORPHAN" : "");
            }
            else
            {
                o += sprintf_s(line + o, sizeof(line) - o, " [%u]=0x%llX",
                    i, static_cast<unsigned long long>(ra));
            }
        }
        if (o > 0 && o < static_cast<int>(sizeof(line)) - 40)
            sprintf_s(line + o, sizeof(line) - o, " => %s userctx=%d",
                flagged ? "FLAGGED" : "ok", userCtx);
        if (emit)
            logf("%s", line);
        if (outImgPriv)
            *outImgPriv = imgPriv;
        if (outUserCtx)
            *outUserCtx = userCtx;
        if (outImgPrivOrphan)
            *outImgPrivOrphan = imgPrivOrphan;
        return flagged;
    }

    // ---- inline hook machinery ----
    //
    // Architecture (direct patch, MinHook-style):
    //   ntdll stub:  E9 rel32 -> C detour (system DLLs sit within +/-2GB
    //                of ntdll on this OS layout; range-checked at install)
    //   C detour:    exact API signature; logs + validates, then CALLS the
    //                trampoline as a normal function
    //   trampoline:  re-executes the original kSave stub bytes, then
    //                jmp stub+kSave — the original stub tail (syscall; ret)
    //                RETURNS INTO the C detour, which returns to the
    //                original caller
    //
    // The stack only ever contains real C frames: a generated push/pop
    // detour without unwind metadata corrupts RtlCaptureStackBackTrace
    // walks (RtlpWalkFrameChain reads garbage return addresses).

    // Allocate an RWX page within +/-2GB of ntdll so a 5-byte E9 rel32
    // patch on an ntdll stub can reach it. Bottom-up allocations land tens
    // of TB away — rel32 truncates and the jmp lands in free memory.
    static void* allocNearNtdll(size_t size)
    {
        SYSTEM_INFO si = {0};
        GetSystemInfo(&si);
        const uintptr_t granularity = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000;
        const uintptr_t anchor = reinterpret_cast<uintptr_t>(GetModuleHandleA("ntdll.dll"));
        for (uintptr_t delta = granularity; delta <= 0x7F000000ULL; delta += granularity)
        {
            for (int direction = 0; direction < 2; ++direction)
            {
                const uintptr_t hint = direction == 0
                    ? anchor + delta
                    : anchor - delta;
                if (hint < reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress) ||
                    hint + size > reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress))
                    continue;
                void* p = VirtualAlloc(reinterpret_cast<void*>(hint), size,
                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (p)
                    return p;
            }
        }
        return NULL;
    }

    static void* makeTrampoline(Hook* h)
    {
        unsigned char* mem = reinterpret_cast<unsigned char*>(allocNearNtdll(64));
        if (!mem)
            return NULL;
        memcpy(mem, h->original, kSave);
        // jmp rel32 -> stub + kSave (resume the original stub tail)
        mem[kSave] = 0xE9;
        const int64_t rel = reinterpret_cast<int64_t>(reinterpret_cast<unsigned char*>(h->stub) + kSave) -
            reinterpret_cast<int64_t>(mem + kSave + 5);
        *reinterpret_cast<int32_t*>(mem + kSave + 1) = static_cast<int32_t>(rel);
        DWORD old = 0;
        VirtualProtect(mem, 64, PAGE_EXECUTE_READ, &old);
        return mem;
    }

    // record + validate; re-entrant calls (our own logging I/O) forward
    // silently to keep the hook functional
    // Recursion guard without TLS: hooks can fire during thread startup
    // before the TEB's TLS array exists (same constraint as the wait slots).
    static constexpr int kGuardSlots = 64;
    static LONG gGuardTid[kGuardSlots] = {0};

    static int enterHookGuard()
    {
        const LONG tid = static_cast<LONG>(GetCurrentThreadId());
        for (int i = 0; i < kGuardSlots; ++i)
        {
            const LONG cur = gGuardTid[i];
            if (cur == tid)
                return -1;   // re-entrant call on this thread
            if (cur == 0 && InterlockedCompareExchange(&gGuardTid[i], tid, 0) == 0)
                return i;
        }
        return -2;           // table full: fail safe, skip validation
    }

    static void leaveHookGuard(int slot)
    {
        if (slot >= 0)
            InterlockedExchange(&gGuardTid[slot], 0);
    }

    static void recordAndValidate(const char* api, bool emit = true)
    {
        if (gLogFile == INVALID_HANDLE_VALUE)
            return;
        const int guard = enterHookGuard();
        if (guard < 0)
            return;
        for (auto& h : gHooks)
        {
            if (strcmp(h.api, api) == 0)
            {
                ++h.hits;
                if (!gValidate.load())
                {
                    leaveHookGuard(guard);
                    return;
                }
                int imgPriv = 0, userCtx = 0, imgPrivOrphan = 0;
                if (callstackCheck(api, &imgPriv, &userCtx, &imgPrivOrphan, emit))
                    ++h.flagged;
                h.imgprivate += imgPriv;
                h.imgprivOrphan += imgPrivOrphan;
                if (userCtx)
                    ++h.userctx;
                break;
            }
        }
        leaveHookGuard(guard);
    }

    // ---- the four C detours (exact ntdll signatures) ----

    static LONG NTAPI detourNtAllocateVirtualMemory(
        HANDLE process, PVOID* base, ULONG_PTR zeroBits,
        PSIZE_T size, ULONG allocType, ULONG protect)
    {
        recordAndValidate("NtAllocateVirtualMemory");
        const auto tramp = reinterpret_cast<LONG(NTAPI*)(
            HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG)>(gHooks[0].trampoline);
        return tramp(process, base, zeroBits, size, allocType, protect);
    }

    static LONG NTAPI detourNtProtectVirtualMemory(
        HANDLE process, PVOID* base, PSIZE_T size,
        ULONG newProtect, PULONG oldProtect)
    {
        // No logf here: loader/winsock can call NtProtectVirtualMemory while
        // holding a lock the logging path needs (observed: connect() hangs
        // with per-call logging). Validation counters are kept.
        recordAndValidate("NtProtectVirtualMemory", false);
        const auto tramp = reinterpret_cast<LONG(NTAPI*)(
            HANDLE, PVOID*, PSIZE_T, ULONG, PULONG)>(gHooks[1].trampoline);
        return tramp(process, base, size, newProtect, oldProtect);
    }

    static LONG NTAPI detourNtWriteVirtualMemory(
        HANDLE process, PVOID base, LPCVOID buffer,
        SIZE_T size, PSIZE_T written)
    {
        recordAndValidate("NtWriteVirtualMemory");
        const auto tramp = reinterpret_cast<LONG(NTAPI*)(
            HANDLE, PVOID, LPCVOID, SIZE_T, PSIZE_T)>(gHooks[2].trampoline);
        return tramp(process, base, buffer, size, written);
    }

    static LONG NTAPI detourNtOpenProcess(
        PHANDLE handle, ACCESS_MASK access, void* attributes, void* clientId)
    {
        recordAndValidate("NtOpenProcess");
        const auto tramp = reinterpret_cast<LONG(NTAPI*)(
            PHANDLE, ACCESS_MASK, void*, void*)>(gHooks[3].trampoline);
        return tramp(handle, access, attributes, clientId);
    }

    static NTSTATUS NTAPI detourNtMapViewOfSection(HANDLE section, HANDLE process,
        PVOID* base, ULONG_PTR zeroBits, SIZE_T commitSize, PLARGE_INTEGER sectionOffset,
        PSIZE_T viewSize, DWORD inheritDisposition, DWORD allocationType, DWORD win32Protect)
    {
        // the "remaining tell" sensor: mapping a view of a system DLL is
        // invisible to the four injection hooks, but this is the call an
        // EDR's kernel telemetry keys on for module stomping
        recordAndValidate("NtMapViewOfSection", false);
        const auto tramp = reinterpret_cast<NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T,
            PLARGE_INTEGER, PSIZE_T, DWORD, DWORD, DWORD)>(gHooks[4].trampoline);
        const NTSTATUS st = tramp(section, process, base, zeroBits, commitSize, sectionOffset,
            viewSize, inheritDisposition, allocationType, win32Protect);
        // v3 cross-view: did this call create an image view the loader
        // never loaded? Own process: direct PEB walk. Remote: the target's
        // PEB via ReadProcessMemory (needs query rights on the handle).
        if (st == 0 && base && *base && gNtQVM)
        {
            MEMORY_BASIC_INFORMATION mbi = {0};
            const bool self = (process == reinterpret_cast<HANDLE>(-1)); // NtCurrentProcess pseudo-handle
            const HANDLE qp = self ? GetCurrentProcess() : process;
            if (gNtQVM(qp, *base, 0, &mbi, sizeof(mbi), NULL) == 0
                && mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE)
            {
                const bool orphan = self
                    ? isOrphanImage(mbi.AllocationBase)
                    : !isModuleBaseRemote(process, mbi.AllocationBase);
                if (orphan)
                {
                    ++gHooks[4].orphans;
                    // Logging is deferred: this hook runs under loader/winsock
                    // locks where the sync log path can deadlock. The sweep
                    // prints the orphan footprint later from the summary.
                }
            }
        }
        return st;
    }

    // ---- v4: thread-state sweep + wake-pattern histogram -----------------
    //
    // The v3 channel replaces the 5 Hz Sleep(200) poll loop with one ordinary
    // wait per interval. v4 measures both halves:
    //   * periodic suspend + GetThreadContext + RtlVirtualUnwind stack walk
    //     on every thread except the sensor's own; a return address whose
    //     backing is not a loader module is UNBACKED (MEM_PRIVATE) or
    //     ORPHAN-IMAGE (MEM_IMAGE not in the module list);
    //   * wake-pattern histogram from hooks on NtDelayExecution /
    //     NtWaitForSingleObject (one entry per wait, delta per thread) —
    //     the 200 ms poll cluster lands in bucket 150-350 ms, the single
    //     WaitForSingleObjectEx interval in a higher bucket.
    static std::atomic<int> gV4Sweeps = 0;
    static std::atomic<int> gV4FlaggedSweeps = 0;
    static std::atomic<int> gV4UnbackedFrames = 0;
    static std::atomic<int> gV4OrphanFrames = 0;
    static std::atomic<int> gV4ThreadsSeen = 0;
    static std::atomic<int> gV4WaitTotal = 0;
    static std::atomic<int> gV4DelayCalls = 0;
    static std::atomic<int> gV4WaitSingleCalls = 0;
    static std::atomic<int> gV4WaitHist[7];
    static std::atomic<DWORD> gV4SensorTid = 0;
    static DWORD gV4InstallTid = 0;
    static HANDLE gV4Thread = NULL;
    static std::atomic<bool> gV4Stop = false;

    static int waitBucket(DWORD deltaMs)
    {
        if (deltaMs < 50) return 0;
        if (deltaMs < 150) return 1;
        if (deltaMs < 350) return 2;    // old Sleep(200) poll cluster
        if (deltaMs < 900) return 3;
        if (deltaMs < 3000) return 4;
        if (deltaMs < 10000) return 5;
        return 6;
    }

    // No thread_local / CRT TLS here: the wait hooks can fire during
    // LdrpInitializeThread before a new thread's TLS array exists (measured
    // crash: gs:[58h] null in detourNtDelayExecution during thread start).
    // Fixed interlocked slot table keyed by TID instead.
    static constexpr int kWaitSlots = 128;
    static LONG gWaitSlotTid[kWaitSlots] = {0};
    static LONG gWaitSlotTick[kWaitSlots] = {0};

    static void recordWaitCall()
    {
        const DWORD tid = GetCurrentThreadId();
        if (tid == gV4SensorTid.load())
            return;
        int slot = -1;
        const LONG ltid = static_cast<LONG>(tid);
        for (int i = 0; i < kWaitSlots; ++i)
        {
            const LONG cur = InterlockedCompareExchange(&gWaitSlotTid[i], ltid, 0);
            if (cur == 0 || cur == ltid)
            {
                slot = i;
                break;
            }
        }
        if (slot < 0)
            slot = static_cast<int>(tid % kWaitSlots);
        const DWORD now = GetTickCount();
        const LONG prev = InterlockedExchange(&gWaitSlotTick[slot], static_cast<LONG>(now));
        if (prev)
            gV4WaitHist[waitBucket(now - static_cast<DWORD>(prev))].fetch_add(1);
        gV4WaitTotal.fetch_add(1);
    }

    struct V4Mod { uintptr_t base; uintptr_t end; };

    static std::vector<V4Mod> buildModuleRanges()
    {
        // PEB InLoadOrderModuleList walk (no Toolhelp snapshot: Toolhelp maps
        // a section via NtMapViewOfSection, which our own hook then logs and
        // can collide with a suspended thread's loader lock).
        std::vector<V4Mod> out;
        const PEB* peb = NtCurrentTeb()->ProcessEnvironmentBlock;
        if (!peb || !peb->Ldr)
            return out;
        LIST_ENTRY* head = reinterpret_cast<LIST_ENTRY*>(reinterpret_cast<unsigned char*>(peb->Ldr) + 0x10);
        for (LIST_ENTRY* e = head->Flink; e && e != head; e = e->Flink)
        {
            const uintptr_t base = reinterpret_cast<uintptr_t>(*reinterpret_cast<void**>(reinterpret_cast<unsigned char*>(e) + 0x30));
            const ULONG size = *reinterpret_cast<ULONG*>(reinterpret_cast<unsigned char*>(e) + 0x40);
            if (base && size)
            {
                V4Mod m = {0};
                m.base = base;
                m.end = base + size;
                out.push_back(m);
            }
            if (e->Flink == head)
                break;
        }
        return out;
    }

    // 0 module, 1 orphan image, 2 unbacked private, 3 other
    static int classifyFrame(uintptr_t addr, const std::vector<V4Mod>& mods)
    {
        for (const auto& m : mods)
            if (addr >= m.base && addr < m.end)
                return 0;
        if (!gNtQVM)
            return 3;
        MEMORY_BASIC_INFORMATION mbi = {0};
        if (gNtQVM(GetCurrentProcess(), reinterpret_cast<PVOID>(addr), 0, &mbi, sizeof(mbi), NULL) != 0
            || mbi.State != MEM_COMMIT)
            return 3;
        if (mbi.Type == MEM_IMAGE)
            return 1;
        if (mbi.Type == MEM_PRIVATE)
            return 2;
        return 3;
    }

    static bool readQword(uintptr_t addr, DWORD64* out)
    {
        SIZE_T got = 0;
        return ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(addr), out,
            sizeof(*out), &got) && got == sizeof(*out);
    }

    struct V4ThreadStat
    {
        DWORD tid;
        int unbacked;
        int orphan;
    };

    static void sweepOneThread(HANDLE h, DWORD tid, const std::vector<V4Mod>& mods,
                                bool* anyViolation)
    {
        if (!h)
            return;
        if (SuspendThread(h) == static_cast<DWORD>(-1))
            return;
        CONTEXT ctx = {0};
        ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        int unbacked = 0, orphan = 0, frames = 0;
        if (GetThreadContext(h, &ctx))
        {
            static void* lookupFn = NULL;
            static void* unwindFn = NULL;
            static bool resolved = false;
            if (!resolved)
            {
                resolved = true;
                HMODULE k32 = GetModuleHandleA("kernel32.dll");
                HMODULE nt = GetModuleHandleA("ntdll.dll");
                lookupFn = reinterpret_cast<void*>(GetProcAddress(k32, "RtlLookupFunctionEntry"));
                if (!lookupFn)
                    lookupFn = reinterpret_cast<void*>(GetProcAddress(nt, "RtlLookupFunctionEntry"));
                unwindFn = reinterpret_cast<void*>(GetProcAddress(k32, "RtlVirtualUnwind"));
                if (!unwindFn)
                    unwindFn = reinterpret_cast<void*>(GetProcAddress(nt, "RtlVirtualUnwind"));
            }
            using FnLookup = void* (NTAPI*)(DWORD64, PDWORD64, PVOID);
            using FnUnwind = PVOID (NTAPI*)(DWORD, DWORD64, DWORD64, void*,
                PCONTEXT, PVOID*, PDWORD64, PVOID);
            DWORD64 rip = ctx.Rip;
            DWORD64 rsp = ctx.Rsp;
            for (int i = 0; i < 40 && rip; ++i)
            {
                ++frames;
                const int cls = classifyFrame(static_cast<uintptr_t>(rip), mods);
                if (cls == 1)
                    ++orphan;
                else if (cls == 2)
                    ++unbacked;
                const DWORD64 prevRip = rip;
                const DWORD64 prevRsp = rsp;
                DWORD64 imageBase = 0;
                void* rf = lookupFn
                    ? (reinterpret_cast<FnLookup>(lookupFn))(rip, &imageBase, NULL)
                    : NULL;
                if (rf && unwindFn)
                {
                    PVOID handlerData = NULL;
                    DWORD64 establisher = 0;
                    (reinterpret_cast<FnUnwind>(unwindFn))(0, imageBase, rip, rf, &ctx,
                        &handlerData, &establisher, NULL);
                    rip = ctx.Rip;
                    rsp = ctx.Rsp;
                }
                else
                {
                    DWORD64 ret = 0;
                    if (!readQword(static_cast<uintptr_t>(rsp), &ret))
                        break;
                    rsp += 8;
                    rip = ret;
                }
                if (rip == prevRip && rsp == prevRsp)
                    break;
            }
        }
        ResumeThread(h);
        if (unbacked || orphan)
        {
            *anyViolation = true;
            gV4UnbackedFrames.fetch_add(unbacked);
            gV4OrphanFrames.fetch_add(orphan);
            logf("V4 THREAD tid=%lu frames=%d unbacked=%d orphan=%d",
                static_cast<unsigned long>(tid), frames, unbacked, orphan);
        }
    }

    typedef LONG(NTAPI* NtGetNextThreadFn)(HANDLE, HANDLE, ACCESS_MASK,
        ULONG, ULONG, PHANDLE);

    static void v4SensorLoop()
    {
        gV4SensorTid.store(GetCurrentThreadId());
        std::vector<V4Mod> mods;
        int modAge = 0;
        DWORD seen[256] = {0};
        int seenCount = 0;
        NtGetNextThreadFn nextThread = reinterpret_cast<NtGetNextThreadFn>(GetProcAddress(
            GetModuleHandleA("ntdll.dll"), "NtGetNextThread"));
        while (!gV4Stop.load())
        {
            if (modAge-- <= 0)
            {
                mods = buildModuleRanges();
                modAge = 10;    // refresh ~1 s at 100 ms cadence
            }
            bool anyViolation = false;
            const DWORD myTid = GetCurrentThreadId();
            if (nextThread)
            {
                HANDLE cursor = NULL;
                for (;;)
                {
                    HANDLE next = NULL;
                    const LONG st = nextThread(GetCurrentProcess(), cursor,
                        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                        THREAD_QUERY_INFORMATION, 0, 0, &next);
                    if (cursor)
                    {
                        CloseHandle(cursor);
                        cursor = NULL;
                    }
                    if (st < 0 || !next)
                        break;
                    cursor = next;
                    const DWORD tid = GetThreadId(cursor);
                    if (!tid || tid == myTid || tid == gV4InstallTid)
                        continue;
                    bool known = false;
                    for (int i = 0; i < seenCount; ++i)
                        if (seen[i] == tid) { known = true; break; }
                    if (!known && seenCount < 256)
                    {
                        seen[seenCount++] = tid;
                        gV4ThreadsSeen.fetch_add(1);
                    }
                    sweepOneThread(cursor, tid, mods, &anyViolation);
                }
            }
            gV4Sweeps.fetch_add(1);
            if (anyViolation)
                gV4FlaggedSweeps.fetch_add(1);
            Sleep(100);
        }
        logf("V4 SENSOR stop sweeps=%d flagged=%d unbacked=%d orphan=%d waits=%d hist=%d,%d,%d,%d,%d,%d,%d",
            gV4Sweeps.load(), gV4FlaggedSweeps.load(), gV4UnbackedFrames.load(),
            gV4OrphanFrames.load(), gV4WaitTotal.load(),
            gV4WaitHist[0].load(), gV4WaitHist[1].load(), gV4WaitHist[2].load(),
            gV4WaitHist[3].load(), gV4WaitHist[4].load(), gV4WaitHist[5].load(),
            gV4WaitHist[6].load());
    }

    static NTSTATUS NTAPI detourNtDelayExecution(BOOLEAN alertable, PLARGE_INTEGER delay)
    {
        gV4DelayCalls.fetch_add(1);
        recordWaitCall();
        const auto tramp = reinterpret_cast<LONG(NTAPI*)(BOOLEAN, PLARGE_INTEGER)>(gHooks[6].trampoline);
        return tramp(alertable, delay);
    }

    static NTSTATUS NTAPI detourNtWaitForSingleObject(HANDLE handle, BOOLEAN alertable,
                                                      PLARGE_INTEGER timeout)
    {
        gV4WaitSingleCalls.fetch_add(1);
        recordWaitCall();
        const auto tramp = reinterpret_cast<LONG(NTAPI*)(HANDLE, BOOLEAN, PLARGE_INTEGER)>(gHooks[7].trampoline);
        return tramp(handle, alertable, timeout);
    }

    // ---- v3: freeze tell (Early Cryo Bird) ----
    //
    // JobObjectFreezeInformation is information class 18; a normal process
    // never issues it. Sensor for the frozen-child rung (Next moves #6):
    // logs + counts only — the call itself is the tell, no stack walk.
    static int gFreeze18 = 0;
    static NTSTATUS NTAPI detourNtSetInformationJobObject(
        HANDLE job, ULONG jobInformationClass, PVOID jobInformation, ULONG jobInformationLength)
    {
        if (jobInformationClass == 18)
        {
            ++gFreeze18;
            logf("FREEZE-18 job=%p info=%p len=%lu",
                job, jobInformation, static_cast<unsigned long>(jobInformationLength));
        }
        const auto tramp = reinterpret_cast<NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG)>(gHooks[5].trampoline);
        return tramp(job, jobInformationClass, jobInformation, jobInformationLength);
    }

    // install: patch the stub with E9 -> relay -> C detour
    static bool installInline(const char* api, int idx, void* cDetour)
    {
        const HMODULE nt = GetModuleHandleA("ntdll.dll");
        void* stub = reinterpret_cast<void*>(GetProcAddress(nt, api));
        if (!stub)
        {
            logf("HOOK %s: export not found", api);
            return false;
        }
        Hook h = {0};
        h.api = api;
        h.stub = stub;
        memcpy(h.original, stub, kSave);

        h.trampoline = makeTrampoline(&h);
        if (!h.trampoline)
        {
            logf("HOOK %s: trampoline alloc failed", api);
            return false;
        }

        // keep gHooks index-aligned with the detours' hardcoded lookups
        while (static_cast<int>(gHooks.size()) <= idx)
        {
            Hook empty = {0};
            gHooks.push_back(empty);
        }
        gHooks[idx] = h;

        DWORD old = 0;
        if (!VirtualProtect(stub, kSave, PAGE_EXECUTE_READWRITE, &old))
        {
            logf("HOOK %s: VirtualProtect failed %lu", api, GetLastError());
            return false;
        }
        unsigned char* p = reinterpret_cast<unsigned char*>(stub);
        // The C detour normally sits within +/-2GB of ntdll, but ASLR can
        // place EdrSim.dll further away. Fall back to a near-ntdll relay:
        //   FF 25 00 00 00 00 <abs64>   (jmp qword ptr [rip+0])
        int64_t rel = reinterpret_cast<int64_t>(cDetour) - reinterpret_cast<int64_t>(p + 5);
        if (rel > 0x7FFFFFFFLL || rel < -0x80000000LL)
        {
            unsigned char* relay = reinterpret_cast<unsigned char*>(allocNearNtdll(32));
            if (!relay)
            {
                VirtualProtect(stub, kSave, old, &old);
                logf("HOOK %s: detour out of rel32 range (%lld), relay alloc failed",
                    api, static_cast<long long>(rel));
                return false;
            }
            relay[0] = 0xFF;
            relay[1] = 0x25;
            *reinterpret_cast<int32_t*>(relay + 2) = 0;
            const void* target = cDetour;
            memcpy(relay + 6, &target, sizeof(target));
            DWORD oldRelay = 0;
            VirtualProtect(relay, 32, PAGE_EXECUTE_READ, &oldRelay);
            h.relay = relay;
            gHooks[idx] = h;
            rel = reinterpret_cast<int64_t>(relay) - reinterpret_cast<int64_t>(p + 5);
            logf("HOOK %s: relay=%p cDetour=%p rel=%lld",
                api, relay, cDetour, static_cast<long long>(rel));
        }
        // Patch the stub only after all setup/logging: while p[0] == 0xE9
        // the rest of the rel32 must already be valid.
        p[0] = 0xE9;
        *reinterpret_cast<int32_t*>(p + 1) = static_cast<int32_t>(rel);
        for (size_t i = 5; i < kSave; ++i)
            p[i] = 0x90;
        VirtualProtect(stub, kSave, old, &old);

        logf("HOOK installed %s stub=0x%llX trampoline=0x%llX detour=0x%llX", api,
            static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(stub)),
            static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(gHooks[idx].trampoline)),
            static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(cDetour)));
        return true;
    }

    // ---- IAT hook (kernel32 import of the host exe) ----
    struct IatHook
    {
        void** slot;
        void*  original;
        const char* api;
    };
    static std::vector<IatHook> gIat;

    static BOOL WINAPI iatIsDebuggerPresent()
    {
        // log + validate, then forward to the real function resolved via
        // GetProcAddress (the replaced IAT slot is bypassed)
        int iatImgPriv = 0;
        callstackCheck("IAT:IsDebuggerPresent", &iatImgPriv);
        static const auto real = reinterpret_cast<BOOL(WINAPI*)()>(
            GetProcAddress(GetModuleHandleA("kernel32.dll"), "IsDebuggerPresent"));
        return real ? real() : FALSE;
    }

    static bool installIatHook(const char* moduleName, const char* importName, void* detour)
    {
        const HMODULE exe = GetModuleHandleA(NULL);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(exe);
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(reinterpret_cast<const unsigned char*>(exe) + dos->e_lfanew);
        const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (!dir.VirtualAddress)
            return false;
        const auto* imp = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
            reinterpret_cast<const unsigned char*>(exe) + dir.VirtualAddress);
        for (; imp->Name; ++imp)
        {
            const char* mod = reinterpret_cast<const char*>(reinterpret_cast<const unsigned char*>(exe) + imp->Name);
            if (_strnicmp(mod, moduleName, strlen(moduleName)) != 0)
                continue;
            // Walk the Import Lookup Table (OriginalFirstThunk): names stay
            // intact there. FirstThunk (the IAT) holds RESOLVED addresses
            // after the loader ran — reading them as RVAs is a wild pointer.
            if (!imp->OriginalFirstThunk)
                continue;
            auto* ilt = reinterpret_cast<const IMAGE_THUNK_DATA64*>(reinterpret_cast<const unsigned char*>(exe) + imp->OriginalFirstThunk);
            auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(
                const_cast<unsigned char*>(reinterpret_cast<const unsigned char*>(exe) + imp->FirstThunk));
            for (size_t k = 0; ilt[k].u1.AddressOfData; ++k)
            {
                if (IMAGE_SNAP_BY_ORDINAL64(ilt[k].u1.AddressOfData))
                    continue;
                const auto* byName = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
                    reinterpret_cast<const unsigned char*>(exe) + ilt[k].u1.AddressOfData);
                if (strcmp(byName->Name, importName) != 0)
                    continue;
                void** slot = reinterpret_cast<void**>(&iat[k].u1.Function);
                IatHook h = {0};
                h.slot = slot;
                h.original = *slot;
                h.api = importName;
                gIat.push_back(h);
                DWORD old = 0;
                VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old);
                *slot = detour;
                VirtualProtect(slot, sizeof(void*), old, &old);
                logf("IAT hook installed %s!%s slot=0x%llX", moduleName, importName,
                    static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(slot)));
                return true;
            }
        }
        logf("IAT hook %s!%s: import not found", moduleName, importName);
        return false;
    }

    // ---- public API ----

    bool install()
    {
        char tmp[MAX_PATH] = {0};
        GetTempPathA(MAX_PATH, tmp);
        strcat_s(gLogPath, tmp);
        strcat_s(gLogPath, "cs2_edrsim.log");
        DeleteFileA(gLogPath);
        gLogFile = CreateFileA(gLogPath, GENERIC_WRITE, FILE_SHARE_READ,
            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        logf("=== EdrSim start pid=%lu ===", GetCurrentProcessId());
        // Debug/contrast harness switch: archived payloads that predate
        // edrsim_set_validation still need to reach the beacon phase.
        char noVal[8] = {0};
        if (GetEnvironmentVariableA("EDRSIM_NO_VALIDATE", noVal, sizeof(noVal))
            && noVal[0] == '1')
        {
            gValidate.store(false);
            logf("VALIDATE disabled by EDRSIM_NO_VALIDATE=1");
        }
        gNtQVM = reinterpret_cast<NtQueryVirtualMemoryFn>(GetProcAddress(
            GetModuleHandleA("ntdll.dll"), "NtQueryVirtualMemory"));

        // IAT hook FIRST, on an inert import: hooking VirtualProtect would
        // drag our own detour machinery through the hook (self-inflicted
        // recursion during installation). IsDebuggerPresent is imported by
        // the harness, never called by EdrSim itself.
        // (The IAT-detection surface is still exercised: the hook swaps the
        // import slot and validates callstacks when the host calls it.)
        installIatHook("kernel32.dll", "IsDebuggerPresent", reinterpret_cast<void*>(&iatIsDebuggerPresent));

        // the four stubs the injector/kit actually exercise (indices are
        // hardcoded in the detours' trampoline lookups)
        installInline("NtAllocateVirtualMemory", 0, reinterpret_cast<void*>(&detourNtAllocateVirtualMemory));
        installInline("NtProtectVirtualMemory", 1, reinterpret_cast<void*>(&detourNtProtectVirtualMemory));
        installInline("NtWriteVirtualMemory", 2, reinterpret_cast<void*>(&detourNtWriteVirtualMemory));
        installInline("NtOpenProcess", 3, reinterpret_cast<void*>(&detourNtOpenProcess));
        // the module-stomping tell sensor goes in last: anything that
        // maps a view of a system DLL after this point shows up here
        installInline("NtMapViewOfSection", 4, reinterpret_cast<void*>(&detourNtMapViewOfSection));
        // v3: freeze tell (index 5) + orphan-primitive self-check — the EXE
        // and ntdll are loader-loaded, so both MUST read "module"; an
        // "ORPHAN" here means the PEB walk is broken and every orphan
        // number below is garbage.
        installInline("NtSetInformationJobObject", 5, reinterpret_cast<void*>(&detourNtSetInformationJobObject));
        // v4: wait-primitive counters for the wake-pattern histogram
        gV4WaitTotal.store(0);
        gV4DelayCalls.store(0);
        gV4WaitSingleCalls.store(0);
        for (auto& b : gV4WaitHist)
            b.store(0);
        installInline("NtDelayExecution", 6, reinterpret_cast<void*>(&detourNtDelayExecution));
        installInline("NtWaitForSingleObject", 7, reinterpret_cast<void*>(&detourNtWaitForSingleObject));
        gV4Stop.store(false);
        gV4InstallTid = GetCurrentThreadId();
        gV4Thread = CreateThread(NULL, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(v4SensorLoop),
            NULL, 0, NULL);
        logf("V4 SENSOR started (thread-state sweep 100 ms + wake histogram)");
        logf("SELF-CHECK orphan-primitive: exe=%s ntdll=%s (both must read \"module\")",
            isOrphanImage(GetModuleHandleA(NULL)) ? "ORPHAN" : "module",
            isOrphanImage(GetModuleHandleA("ntdll.dll")) ? "ORPHAN" : "module");
        return true;
    }

    static void stopSensorThread()
    {
        if (gV4Thread)
        {
            gV4Stop.store(true);
            WaitForSingleObject(gV4Thread, 3000);
            CloseHandle(gV4Thread);
            gV4Thread = NULL;
        }
    }

    void shutdown()
    {
        // Process-exit path: stop our sensor thread but leave hooks resident.
        // Restoring stubs while WinHTTP/Schannel worker threads are alive
        // races the 8-byte patch; the process is tearing down immediately.
        stopSensorThread();
        logf("=== EdrSim stop (process exit; hooks left resident) ===");
    }

    void uninstall()
    {
        stopSensorThread();
        // manual lock/unlock: no RAII guard; single exit path below
        gMutex.lock();
        for (auto& h : gHooks)
        {
            if (!h.stub || !h.trampoline)
                continue;
            DWORD old = 0;
            if (VirtualProtect(h.stub, kSave, PAGE_EXECUTE_READWRITE, &old))
            {
                memcpy(h.stub, h.original, kSave);
                VirtualProtect(h.stub, kSave, old, &old);
            }
            // Deliberately keep trampolines/relays and gHooks entries alive:
            // WinHTTP and other components leave worker threads that can be
            // inside a detour when uninstall() restores the stub; freeing
            // here races with those threads (observed as an access violation
            // at process exit on the v3 HTTPS path). The process is about to
            // exit; the few KB are reclaimed with it.
        }
        for (auto& h : gIat)
        {
            DWORD old = 0;
            if (h.slot && VirtualProtect(h.slot, sizeof(void*), PAGE_READWRITE, &old))
            {
                *h.slot = h.original;
                VirtualProtect(h.slot, sizeof(void*), old, &old);
            }
        }
        logf("=== EdrSim stop ===");
        gMutex.unlock();
    }

    int hookHits(const char* api)
    {
        for (const auto& h : gHooks)
            if (strcmp(h.api, api) == 0)
                return h.hits;
        return -1;
    }

    int hookFlagged(const char* api)
    {
        for (const auto& h : gHooks)
            if (strcmp(h.api, api) == 0)
                return h.flagged;
        return -1;
    }

    int hookImgprivate(const char* api)
    {
        for (const auto& h : gHooks)
            if (strcmp(h.api, api) == 0)
                return h.imgprivate;
        return -1;
    }

    int hookUserctx(const char* api)
    {
        for (const auto& h : gHooks)
            if (strcmp(h.api, api) == 0)
                return h.userctx;
        return -1;
    }

    int hookOrphans(const char* api)
    {
        for (const auto& h : gHooks)
            if (strcmp(h.api, api) == 0)
                return h.orphans;
        return -1;
    }

    int hookImgprivOrphan(const char* api)
    {
        for (const auto& h : gHooks)
            if (strcmp(h.api, api) == 0)
                return h.imgprivOrphan;
        return -1;
    }

    int freeze18() { return gFreeze18; }

    const char* logPath() { return gLogPath; }
}

// ---- C export plane for the test harness ----
extern "C" __declspec(dllexport) bool __cdecl edrsim_install()
{
    return edrsim::install();
}

extern "C" __declspec(dllexport) void __cdecl edrsim_uninstall()
{
    edrsim::uninstall();
}

extern "C" __declspec(dllexport) int __cdecl edrsim_hook_hits(const char* api)
{
    return edrsim::hookHits(api);
}

extern "C" __declspec(dllexport) int __cdecl edrsim_hook_flagged(const char* api)
{
    return edrsim::hookFlagged(api);
}

extern "C" __declspec(dllexport) int __cdecl edrsim_hook_imgprivate(const char* api)
{
    return edrsim::hookImgprivate(api);
}

extern "C" __declspec(dllexport) int __cdecl edrsim_hook_userctx(const char* api)
{
    return edrsim::hookUserctx(api);
}

extern "C" __declspec(dllexport) int __cdecl edrsim_hook_orphans(const char* api)
{
    return edrsim::hookOrphans(api);
}

extern "C" __declspec(dllexport) int __cdecl edrsim_hook_imgpriv_orphan(const char* api)
{
    return edrsim::hookImgprivOrphan(api);
}

// full address-space sweep; returns the current orphan-image view count
extern "C" __declspec(dllexport) int __cdecl edrsim_scan_orphans()
{
    return edrsim::sweepOrphans();
}

extern "C" __declspec(dllexport) int __cdecl edrsim_freeze18()
{
    return edrsim::freeze18();
}

extern "C" __declspec(dllexport) const char* __cdecl edrsim_log_path()
{
    return edrsim::logPath();
}

extern "C" __declspec(dllexport) int __cdecl edrsim_v4_sweeps()
{
    return edrsim::gV4Sweeps.load();
}

extern "C" __declspec(dllexport) int __cdecl edrsim_v4_flagged_sweeps()
{
    return edrsim::gV4FlaggedSweeps.load();
}

extern "C" __declspec(dllexport) int __cdecl edrsim_v4_unbacked_frames()
{
    return edrsim::gV4UnbackedFrames.load();
}

extern "C" __declspec(dllexport) int __cdecl edrsim_v4_orphan_frames()
{
    return edrsim::gV4OrphanFrames.load();
}

extern "C" __declspec(dllexport) int __cdecl edrsim_v4_threads_seen()
{
    return edrsim::gV4ThreadsSeen.load();
}

extern "C" __declspec(dllexport) int __cdecl edrsim_v4_waits()
{
    return edrsim::gV4WaitTotal.load();
}

extern "C" __declspec(dllexport) int __cdecl edrsim_v4_wait_hist(int bucket)
{
    if (bucket < 0 || bucket > 6)
        return -1;
    return edrsim::gV4WaitHist[bucket].load();
}

extern "C" __declspec(dllexport) int __cdecl edrsim_v4_delay_calls()
{
    return edrsim::gV4DelayCalls.load();
}

extern "C" __declspec(dllexport) int __cdecl edrsim_v4_waitsingle_calls()
{
    return edrsim::gV4WaitSingleCalls.load();
}

extern "C" __declspec(dllexport) void __cdecl edrsim_set_validation(int enable)
{
    edrsim::gValidate.store(enable != 0);
}

extern "C" __declspec(dllexport) void __cdecl edrsim_shutdown()
{
    edrsim::shutdown();
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(h);
    return TRUE;
}