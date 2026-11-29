// language: C++17, header, target: Windows 11 x64
// *tiny shared helpers for the scanner*
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include <optional>
#include <filesystem>

namespace rbx {

inline std::wstring from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring out(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n);
    return out;
}

inline std::string to_utf8(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string out(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n, nullptr, nullptr);
    return out;
}

inline std::string hex(uint64_t v) {
    char buf[32]; _snprintf_s(buf, sizeof(buf), "0x%llx", (unsigned long long)v);
    return buf;
}

struct ProcEntry {
    DWORD pid;
    std::wstring name;
};

inline std::vector<ProcEntry> find_processes(const std::wstring& name_substr) {
    std::vector<ProcEntry> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{ sizeof(pe) };
    if (Process32FirstW(snap, &pe)) {
        do {
            std::wstring n = pe.szExeFile;
            for (auto& c : n) c = (wchar_t)towlower(c);
            std::wstring want = name_substr;
            for (auto& c : want) c = (wchar_t)towlower(c);
            if (n.find(want) != std::wstring::npos) {
                out.push_back({ pe.th32ProcessID, pe.szExeFile });
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

inline HANDLE open_target(DWORD pid, bool write = false) {
    DWORD rights = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ;
    if (write) rights |= PROCESS_VM_WRITE | PROCESS_VM_OPERATION;
    return OpenProcess(rights, FALSE, pid);
}

struct RemoteModule {
    std::wstring name;
    uint64_t base;
    uint64_t size;
    std::wstring path;
};

inline std::vector<RemoteModule> enum_modules(HANDLE proc) {
    std::vector<RemoteModule> out;
    HMODULE mods[1024];
    DWORD cb = 0;
    if (!EnumProcessModulesEx(proc, mods, sizeof(mods), &cb, LIST_MODULES_ALL)) return out;
    size_t n = cb / sizeof(HMODULE);
    for (size_t i = 0; i < n; ++i) {
        MODULEINFO mi{};
        if (!GetModuleInformation(proc, mods[i], &mi, sizeof(mi))) continue;
        wchar_t path[MAX_PATH] = {};
        GetModuleFileNameExW(proc, mods[i], path, MAX_PATH);
        wchar_t name[MAX_PATH] = {};
        GetModuleBaseNameW(proc, mods[i], name, MAX_PATH);
        out.push_back({
            name,
            reinterpret_cast<uint64_t>(mi.lpBaseOfDll),
            (uint64_t)mi.SizeOfImage,
            path,
        });
    }
    return out;
}

// read a block from remote memory; may be partial on protected pages
inline bool read_mem(HANDLE proc, uint64_t addr, void* out, size_t len, size_t* got = nullptr) {
    SIZE_T n = 0;
    BOOL ok = ReadProcessMemory(proc, (LPCVOID)addr, out, len, &n);
    if (got) *got = n;
    return ok && n == len;
}

} // namespace rbx
