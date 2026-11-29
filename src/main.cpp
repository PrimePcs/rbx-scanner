// language: C++17, file: main.cpp, target: Windows 11 x64
// *external read-only Roblox memory scanner + offset extractor*
// *does not inject, hook, write, or allocate in the target — ReadProcessMemory only*
#include "common.hpp"
#include "scan.hpp"
#include "sigs.hpp"
#include <algorithm>
#include <chrono>
#include <fstream>
#include <thread>

using namespace rbx;

// ---- subcommands -----------------------------------------------------------
static int cmd_list(int, char**) {
    auto procs = find_processes(L"RobloxPlayerBeta");
    if (procs.empty()) {
        printf("no RobloxPlayerBeta processes\n");
        return 1;
    }
    for (auto& p : procs) printf("pid=%lu  %ls\n", p.pid, p.name.c_str());
    return 0;
}

static DWORD pick_pid_from_argv(int argc, char** argv) {
    for (int i = 0; i < argc - 1; ++i) {
        if (!strcmp(argv[i], "--pid")) return (DWORD)strtoul(argv[i+1], nullptr, 10);
    }
    auto procs = find_processes(L"RobloxPlayerBeta");
    if (procs.size() == 1) return procs[0].pid;
    if (procs.empty())      { printf("no RobloxPlayerBeta running\n"); return 0; }
    printf("multiple RobloxPlayerBeta processes:\n");
    for (auto& p : procs) printf("  pid=%lu\n", p.pid);
    printf("pass --pid <N>\n");
    return 0;
}

static std::string pick_arg(int argc, char** argv, const char* flag, const char* dflt = "") {
    for (int i = 0; i < argc - 1; ++i) if (!strcmp(argv[i], flag)) return argv[i+1];
    return dflt;
}

static int cmd_modules(int argc, char** argv) {
    DWORD pid = pick_pid_from_argv(argc, argv);
    if (!pid) return 1;
    HANDLE h = open_target(pid);
    if (!h) { printf("open fail: %lu\n", GetLastError()); return 2; }

    auto mods = enum_modules(h);
    printf("pid=%lu  modules=%zu\n", pid, mods.size());
    for (auto& m : mods) {
        printf("  %016llx-%016llx  (%6.1f MB)  %ls\n",
               (unsigned long long)m.base,
               (unsigned long long)(m.base + m.size),
               m.size / (1024.0 * 1024.0),
               m.name.c_str());
    }
    CloseHandle(h);
    return 0;
}

static int cmd_regions(int argc, char** argv) {
    DWORD pid = pick_pid_from_argv(argc, argv);
    if (!pid) return 1;
    HANDLE h = open_target(pid);
    if (!h) { printf("open fail: %lu\n", GetLastError()); return 2; }

    uint64_t total = 0, committed = 0, rx = 0, rwx = 0;
    MEMORY_BASIC_INFORMATION mbi{};
    uint64_t addr = 0;
    size_t counted = 0;
    while (VirtualQueryEx(h, (LPCVOID)addr, &mbi, sizeof(mbi))) {
        total += mbi.RegionSize;
        if (mbi.State == MEM_COMMIT) {
            committed += mbi.RegionSize;
            if (mbi.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) {
                rx += mbi.RegionSize;
                if (mbi.Protect & (PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) rwx += mbi.RegionSize;
            }
            counted++;
        }
        auto next = (uint64_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
    printf("pid=%lu  committed=%.1f MB  executable=%.1f MB  of which RWX=%.1f MB  regions=%zu\n",
           pid, committed/1048576.0, rx/1048576.0, rwx/1048576.0, counted);
    CloseHandle(h);
    return 0;
}

static int cmd_dump(int argc, char** argv) {
    DWORD pid = pick_pid_from_argv(argc, argv);
    if (!pid) return 1;
    std::string out_dir = pick_arg(argc, argv, "--out", "dump");
    std::string module_name = pick_arg(argc, argv, "--module", "RobloxPlayerBeta");

    HANDLE h = open_target(pid);
    if (!h) { printf("open fail: %lu\n", GetLastError()); return 2; }

    std::filesystem::create_directories(out_dir);

    auto mods = enum_modules(h);
    const RemoteModule* target = nullptr;
    auto want = from_utf8(module_name);
    std::transform(want.begin(), want.end(), want.begin(), ::towlower);
    for (auto& m : mods) {
        std::wstring n = m.name;
        std::transform(n.begin(), n.end(), n.begin(), ::towlower);
        if (n.find(want) != std::wstring::npos) { target = &m; break; }
    }
    if (!target) { printf("module %s not found\n", module_name.c_str()); CloseHandle(h); return 3; }

    printf("dumping %ls  base=%llx  size=%llu\n",
           target->name.c_str(),
           (unsigned long long)target->base,
           (unsigned long long)target->size);

    auto image = scan::read_module_image(h, target->base, target->size);
    size_t non_zero = 0; for (auto b : image) if (b) { non_zero++; }
    printf("  read %zu bytes, %zu non-zero (%.1f%% coverage)\n",
           image.size(), non_zero, 100.0 * non_zero / image.size());

    auto path = out_dir + "/" + to_utf8(target->name) + ".bin";
    std::ofstream f(path, std::ios::binary);
    f.write(reinterpret_cast<const char*>(image.data()), image.size());
    f.close();
    printf("  wrote %s\n", path.c_str());

    CloseHandle(h);
    return 0;
}

static int cmd_scan(int argc, char** argv) {
    DWORD pid = pick_pid_from_argv(argc, argv);
    if (!pid) return 1;
    std::string out_json = pick_arg(argc, argv, "--out", "offsets.json");
    std::string module_name = pick_arg(argc, argv, "--module", "RobloxPlayerBeta");

    HANDLE h = open_target(pid);
    if (!h) { printf("open fail: %lu\n", GetLastError()); return 2; }

    auto mods = enum_modules(h);
    const RemoteModule* target = nullptr;
    auto want = from_utf8(module_name);
    std::transform(want.begin(), want.end(), want.begin(), ::towlower);
    for (auto& m : mods) {
        std::wstring n = m.name;
        std::transform(n.begin(), n.end(), n.begin(), ::towlower);
        if (n.find(want) != std::wstring::npos) { target = &m; break; }
    }
    if (!target) { printf("module %s not found\n", module_name.c_str()); CloseHandle(h); return 3; }

    auto image = scan::read_module_image(h, target->base, target->size);

    auto library = sigs::library();
    printf("scanning %ls (%llu bytes) for %zu signatures\n",
           target->name.c_str(),
           (unsigned long long)image.size(),
           library.size());

    std::ofstream f(out_json);
    f << "{\n";
    f << "  \"pid\": " << pid << ",\n";
    f << "  \"module\": \"" << to_utf8(target->name) << "\",\n";
    f << "  \"base\": \"" << hex(target->base) << "\",\n";
    f << "  \"size\": " << target->size << ",\n";
    f << "  \"results\": {\n";

    size_t hits = 0;
    for (size_t i = 0; i < library.size(); ++i) {
        const auto& sig = library[i];
        auto res = scan::find_first(image, target->base, sig);
        if (!res) {
            printf("  [--] %-28s  no match\n", sig.name.c_str());
            f << "    \"" << sig.name << "\": null";
        } else {
            uint64_t match_rva = res->match_va - target->base;
            uint64_t resolved_rva = res->resolved_va - target->base;
            printf("  [OK] %-28s  match=+%08llx  resolved=+%08llx\n",
                   sig.name.c_str(),
                   (unsigned long long)match_rva,
                   (unsigned long long)resolved_rva);
            hits++;
            f << "    \"" << sig.name << "\": {";
            f << " \"match_va\": \""    << hex(res->match_va)    << "\",";
            f << " \"match_rva\": \""   << hex(match_rva)        << "\",";
            f << " \"resolved_va\": \"" << hex(res->resolved_va) << "\",";
            f << " \"resolved_rva\": \""<< hex(resolved_rva)     << "\",";
            f << " \"desc\": \""        << sig.description       << "\" }";
        }
        if (i + 1 < library.size()) f << ",";
        f << "\n";
    }

    f << "  },\n";
    f << "  \"summary\": { \"hits\": " << hits << ", \"total\": " << library.size() << " }\n";
    f << "}\n";
    f.close();

    printf("wrote %s  (%zu / %zu hits)\n", out_json.c_str(), hits, library.size());
    CloseHandle(h);
    return 0;
}

static int cmd_watch(int argc, char** argv) {
    // re-scan every N seconds, report when new sigs resolve (useful: Hyperion lazily decrypts)
    DWORD pid = pick_pid_from_argv(argc, argv);
    if (!pid) return 1;
    int secs = atoi(pick_arg(argc, argv, "--interval", "5").c_str());
    std::string out_json = pick_arg(argc, argv, "--out", "offsets.json");
    std::string module_name = pick_arg(argc, argv, "--module", "RobloxPlayerBeta");
    int limit = atoi(pick_arg(argc, argv, "--rounds", "60").c_str());

    std::vector<int> fake_args_i = {};
    for (int round = 0; round < limit; ++round) {
        printf("--- round %d/%d ---\n", round + 1, limit);
        char* fake_argv[8] = { argv[0], (char*)"--pid", (char*)std::to_string(pid).c_str(),
                               (char*)"--out", (char*)out_json.c_str(),
                               (char*)"--module", (char*)module_name.c_str(), nullptr };
        cmd_scan(7, fake_argv);
        if (round + 1 < limit) std::this_thread::sleep_for(std::chrono::seconds(secs));
    }
    return 0;
}

// ---- entry -----------------------------------------------------------------
static void usage() {
    printf("rbx-scanner — read-only Roblox memory scanner\n\n");
    printf("usage: rbx-scanner <command> [options]\n\n");
    printf("commands:\n");
    printf("  list                                    list RobloxPlayerBeta PIDs\n");
    printf("  modules  [--pid N]                      enumerate modules in target\n");
    printf("  regions  [--pid N]                      summarize memory layout\n");
    printf("  dump     [--pid N] [--module NAME] [--out DIR]\n");
    printf("                                          dump module to <DIR>/<module>.bin\n");
    printf("  scan     [--pid N] [--module NAME] [--out offsets.json]\n");
    printf("                                          run signature library, emit json\n");
    printf("  watch    [--pid N] [--interval S] [--rounds N] [--out offsets.json]\n");
    printf("                                          re-scan loop (catches lazy decryption)\n\n");
    printf("--pid may be omitted when only one RobloxPlayerBeta is running.\n");
    printf("this tool ONLY reads memory. no injection, no writes.\n");
}

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);
    if (argc < 2) { usage(); return 1; }
    std::string cmd = argv[1];
    char** rest = argv + 1;
    int    restc = argc - 1;
    if (cmd == "list")       return cmd_list(restc, rest);
    if (cmd == "modules")    return cmd_modules(restc, rest);
    if (cmd == "regions")    return cmd_regions(restc, rest);
    if (cmd == "dump")       return cmd_dump(restc, rest);
    if (cmd == "scan")       return cmd_scan(restc, rest);
    if (cmd == "watch")      return cmd_watch(restc, rest);
    if (cmd == "-h" || cmd == "--help" || cmd == "help") { usage(); return 0; }
    printf("unknown command: %s\n", cmd.c_str());
    usage();
    return 1;
}
