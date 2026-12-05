// DS4_SAMPLE=1 (Windows): a sampling profiler for the device threads' step bodies, without administrator rights.  A
// thread suspends each registered device thread every ~1 ms while it is inside a step body (capture or launches),
// walks its user-mode stack (a thread in a system call shows the call's stub - win32u / ntdll - on top), and every
// 20,000 samples writes the most frequent leaf functions, engine call sites and 4-frame stacks to DS4_SAMPLE_OUT
// (default C:\Maya\nsys\ds4_samples.txt).
#ifdef _WIN32
#include <dbghelp.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>
#pragma comment(lib, "dbghelp.lib")
#include <array>
#include <atomic>
#include <thread>
#include <unordered_map>
namespace ds4_sampler {
constexpr int kFrames = 16;
constexpr int kThreads = 8;
constexpr size_t kCap = 20000;
struct Slot {
    HANDLE h = nullptr;
    std::atomic<int> active{0};
};
inline Slot slots[kThreads];
inline std::atomic<int> nslots{0};
inline std::array<DWORD64, kFrames>* buf = nullptr;
inline unsigned char* tag = nullptr;   // (each sample's slot: the serve thread's apart from the device threads')
inline std::atomic<int> serve_slot{-1};
inline size_t nbuf = 0;
inline bool on() {
    static const bool v = [] {
        const char* e = std::getenv("MAYA_DS4_SAMPLE");
        if (e == nullptr) e = std::getenv("DS4_SAMPLE");
        return e != nullptr && std::atoi(e) != 0;
    }();
    return v;
}
inline std::string sym(HANDLE proc, DWORD64 a) {
    alignas(SYMBOL_INFO) char b[sizeof(SYMBOL_INFO) + 512] = {};
    auto* si = (SYMBOL_INFO*) b;
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen = 511;
    DWORD64 off = 0;
    std::string name;
    if (SymFromAddr(proc, a, &off, si)) name = si->Name;
    else {
        char tmp[32];
        std::snprintf(tmp, sizeof tmp, "0x%llx", (unsigned long long) a);
        name = tmp;
    }
    IMAGEHLP_MODULE64 mi{};
    mi.SizeOfStruct = sizeof mi;
    if (SymGetModuleInfo64(proc, a, &mi)) name = std::string(mi.ModuleName) + "!" + name;
    IMAGEHLP_LINE64 ln{};
    ln.SizeOfStruct = sizeof ln;
    DWORD disp = 0;
    if (SymGetLineFromAddr64(proc, a, &disp, &ln)) {
        const char* f = std::strrchr(ln.FileName, '\\');
        name += std::string(" (") + (f ? f + 1 : ln.FileName) + ":" + std::to_string(ln.LineNumber) + ")";
    }
    return name;
}
inline void report_part(FILE* fo, bool serve, int round);
inline void report() {
    static int round = 0;
    const char* out = std::getenv("DS4_SAMPLE_OUT");
    FILE* fo = std::fopen(out ? out : "C:\\Maya\\nsys\\ds4_samples.txt", "a");
    if (fo == nullptr) return;
    ++round;
    report_part(fo, false, round);
    if (serve_slot.load() >= 0) report_part(fo, true, round);
    std::fclose(fo);
}
inline void report_part(FILE* fo, bool serve, int round) {
    HANDLE proc = GetCurrentProcess();
    static bool init = false;
    if (!init) {
        SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES);
        SymInitialize(proc, nullptr, TRUE);
        init = true;
    }
    std::unordered_map<DWORD64, std::string> names;
    auto nm = [&](DWORD64 a) -> const std::string& {
        auto it = names.find(a);
        if (it == names.end()) it = names.emplace(a, sym(proc, a)).first;
        return it->second;
    };
    std::unordered_map<std::string, size_t> leaf, site, stack4, incl;
    HMODULE self = GetModuleHandleW(nullptr);
    MODULEINFO dummy{};
    (void) dummy;
    char exe[MAX_PATH] = {};
    GetModuleFileNameA(self, exe, MAX_PATH);
    const DWORD64 base = (DWORD64) self;
    IMAGEHLP_MODULE64 me{};
    me.SizeOfStruct = sizeof me;
    SymGetModuleInfo64(proc, base, &me);
    const DWORD64 end = base + me.ImageSize;
    size_t taken = 0;
    for (size_t i = 0; i < nbuf; ++i) {
        const auto& f = buf[i];
        if (f[0] == 0 || ((int) tag[i] == serve_slot.load()) != serve) continue;
        ++taken;
        // leaf function (no line: group by function)
        std::string l = nm(f[0]);
        const auto p = l.find(" (");
        leaf[p == std::string::npos ? l : l.substr(0, p)]++;
        // the first frame inside the engine's own image: the engine line that led here
        for (int k = 0; k < kFrames && f[k] != 0; ++k)
            if (f[k] >= base && f[k] < end) {
                {
                    alignas(SYMBOL_INFO) char sb[sizeof(SYMBOL_INFO) + 256] = {};
                    auto* si = (SYMBOL_INFO*) sb;
                    si->SizeOfStruct = sizeof(SYMBOL_INFO);
                    si->MaxNameLen = 255;
                    DWORD64 off = 0;
                    char tag[64];
                    std::snprintf(tag, sizeof tag, " +0x%llx rva 0x%llx", (unsigned long long) (SymFromAddr(proc, f[k], &off, si) ? off : 0),
                                  (unsigned long long) (f[k] - base));
                    site[nm(f[k]) + tag]++;
                }
                break;
            }
        std::string s4;
        for (int k = 0; k < 4 && f[k] != 0; ++k) {
            std::string x = nm(f[k]);
            const auto q = x.find(" (");
            s4 += (k ? " <- " : "") + (q == std::string::npos ? x : x.substr(0, q));
        }
        stack4[s4]++;
        std::unordered_map<std::string, int> seen;
        for (int k = 0; k < kFrames && f[k] != 0; ++k) {
            std::string x = nm(f[k]);
            const auto q = x.find(" (");
            x = q == std::string::npos ? x : x.substr(0, q);
            if (seen.emplace(x, 1).second) incl[x]++;
        }
    }
    if (taken == 0) return;
    auto top = [&](const char* title, std::unordered_map<std::string, size_t>& m, int n) {
        std::vector<std::pair<size_t, std::string>> v;
        for (auto& [k, c] : m) v.emplace_back(c, k);
        std::sort(v.rbegin(), v.rend());
        std::fprintf(fo, "-- %s\n", title);
        for (int i = 0; i < n && i < (int) v.size(); ++i)
            std::fprintf(fo, "%6.2f%%  %s\n", 100.0 * (double) v[(size_t) i].first / (double) taken, v[(size_t) i].second.c_str());
    };
    std::fprintf(fo, "==== round %d: %zu samples of the %s\n", round, taken,
                 serve ? "serve thread in a decode round (drafts, step, verdicts)" : "device threads inside a step body");
    top("leaf functions (self)", leaf, 30);
    top("inclusive (any frame)", incl, 40);
    top("engine call site (first frame in maya-ds4.exe)", site, 40);
    top("top 4 frames", stack4, 30);
}
inline void loop() {
    HANDLE tmr = CreateWaitableTimerExW(nullptr, nullptr, 0x00000002 /*HIGH_RESOLUTION*/, TIMER_ALL_ACCESS);
    for (;;) {
        if (tmr != nullptr) {
            LARGE_INTEGER due;
            due.QuadPart = -10000;   // 1 ms
            SetWaitableTimer(tmr, &due, 0, nullptr, nullptr, FALSE);
            WaitForSingleObject(tmr, INFINITE);
        } else Sleep(1);
        const int n = nslots.load(std::memory_order_acquire);
        for (int i = 0; i < n; ++i) {
            Slot& sl = slots[i];
            if (!sl.active.load(std::memory_order_acquire) || nbuf >= kCap) continue;
            if (SuspendThread(sl.h) == (DWORD) -1) continue;
            CONTEXT c{};
            c.ContextFlags = CONTEXT_FULL;
            auto& f = buf[nbuf];
            f.fill(0);
            bool keep = false;
            if (GetThreadContext(sl.h, &c) && sl.active.load(std::memory_order_acquire)) {
                keep = true;
                for (int k = 0; k < kFrames && c.Rip != 0; ++k) {
                    f[(size_t) k] = c.Rip;
                    DWORD64 ib = 0;
                    PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(c.Rip, &ib, nullptr);
                    if (rf == nullptr) {   // a leaf function: the return address is at RSP
                        c.Rip = *(DWORD64*) c.Rsp;
                        c.Rsp += 8;
                    } else {
                        void* hd = nullptr;
                        DWORD64 ef = 0;
                        RtlVirtualUnwind(UNW_FLAG_NHANDLER, ib, c.Rip, rf, &c, &hd, &ef, nullptr);
                    }
                }
            }
            ResumeThread(sl.h);
            if (keep) tag[nbuf] = (unsigned char) i;
            if (keep && ++nbuf >= kCap) {
                report();
                nbuf = 0;
            }
        }
    }
}
// the calling thread as a sampled device thread; its index (registered once per thread)
inline int self_slot() {
    thread_local int idx = -1;
    if (idx >= 0) return idx;
    static std::once_flag once;
    std::call_once(once, [] {
        buf = new std::array<DWORD64, kFrames>[kCap];
        tag = new unsigned char[kCap];
        std::thread(loop).detach();
    });
    const int i = nslots.load();
    if (i >= kThreads) return -1;
    HANDLE h = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &h,
                         THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, 0))
        return -1;
    slots[i].h = h;
    nslots.store(i + 1, std::memory_order_release);
    idx = i;
    return idx;
}
struct Active {
    int i = -1;
    Active() {
        if (on() && (i = self_slot()) >= 0) slots[i].active.store(1, std::memory_order_release);
    }
    ~Active() {
        if (i >= 0) slots[i].active.store(0, std::memory_order_release);
    }
};
}  // namespace ds4_sampler
#endif
