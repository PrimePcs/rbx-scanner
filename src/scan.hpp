// language: C++17, header, target: Windows 11 x64
// *pattern scan + rip-relative resolve; reads a remote module into a local buffer first*
#pragma once
#include "common.hpp"
#include <cstring>

namespace rbx::scan {

// signature uses 0xCC as wildcard — matches the convention in common exploit code
struct Sig {
    std::string name;        // short id: "task_sched_step"
    std::string description; // human text
    std::vector<uint8_t> bytes;
    // rip_rel: if non-negative, byte offset within the match at which a 4-byte disp32 lives;
    //          resolver returns (match_va + rip_rel + 4 + disp32)
    // follow:  if non-negative, byte offset of the match returned directly (match_va + follow)
    int rip_rel = -1;
    int follow  = -1;
};

struct Hit {
    std::string sig_name;
    uint64_t    match_va;     // address in remote process
    uint64_t    resolved_va;  // after rip_rel / follow / fallback = match_va
};

inline std::vector<uint8_t> read_module_image(HANDLE proc, uint64_t base, uint64_t size) {
    std::vector<uint8_t> buf(size, 0);
    // walk VirtualQueryEx and copy only readable regions — avoids crash on PAGE_NOACCESS
    for (uint64_t p = 0; p < size; ) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(proc, (LPCVOID)(base + p), &mbi, sizeof(mbi))) break;
        uint64_t rel = (uint64_t)mbi.BaseAddress - base;
        uint64_t rsz = mbi.RegionSize;
        if (rel + rsz > size) rsz = size - rel;

        bool readable = (mbi.State == MEM_COMMIT) &&
                        !(mbi.Protect & PAGE_NOACCESS) &&
                        !(mbi.Protect & PAGE_GUARD);
        if (readable) {
            SIZE_T got = 0;
            ReadProcessMemory(proc, (LPCVOID)(base + rel), buf.data() + rel, (SIZE_T)rsz, &got);
        }
        p = rel + rsz;
    }
    return buf;
}

inline bool match_at(const uint8_t* b, size_t left, const std::vector<uint8_t>& sig) {
    if (left < sig.size()) return false;
    for (size_t i = 0; i < sig.size(); ++i) {
        if (sig[i] == 0xCC) continue;
        if (b[i] != sig[i]) return false;
    }
    return true;
}

inline std::optional<Hit> find_first(const std::vector<uint8_t>& image, uint64_t base, const Sig& sig) {
    const uint8_t* b = image.data();
    size_t n = image.size();
    if (sig.bytes.size() > n) return std::nullopt;
    for (size_t i = 0; i + sig.bytes.size() <= n; ++i) {
        if (!match_at(b + i, n - i, sig.bytes)) continue;
        Hit h;
        h.sig_name = sig.name;
        h.match_va = base + i;
        if (sig.rip_rel >= 0) {
            int32_t disp = *reinterpret_cast<const int32_t*>(b + i + sig.rip_rel);
            h.resolved_va = h.match_va + sig.rip_rel + 4 + disp;
        } else if (sig.follow >= 0) {
            h.resolved_va = h.match_va + sig.follow;
        } else {
            h.resolved_va = h.match_va;
        }
        return h;
    }
    return std::nullopt;
}

inline std::vector<Hit> find_all(const std::vector<uint8_t>& image, uint64_t base,
                                 const Sig& sig, size_t limit = 0) {
    std::vector<Hit> out;
    const uint8_t* b = image.data();
    size_t n = image.size();
    if (sig.bytes.size() > n) return out;
    for (size_t i = 0; i + sig.bytes.size() <= n; ++i) {
        if (!match_at(b + i, n - i, sig.bytes)) continue;
        Hit h;
        h.sig_name = sig.name;
        h.match_va = base + i;
        if (sig.rip_rel >= 0) {
            int32_t disp = *reinterpret_cast<const int32_t*>(b + i + sig.rip_rel);
            h.resolved_va = h.match_va + sig.rip_rel + 4 + disp;
        } else if (sig.follow >= 0) {
            h.resolved_va = h.match_va + sig.follow;
        } else {
            h.resolved_va = h.match_va;
        }
        out.push_back(h);
        if (limit && out.size() >= limit) break;
    }
    return out;
}

} // namespace rbx::scan
