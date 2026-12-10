#include <windows.h>
#include <tlhelp32.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <string>
#include <vector>

#include "demo_protocol.h"

namespace fs = std::filesystem;

namespace {

struct Options {
    DWORD pid = 0;
    fs::path dll;
    std::wstring shared_memory;
    DWORD unload_after_ms = 0;
};

void PrintUsage() {
    std::fwprintf(stderr,
        L"Usage: demo_injector.exe --pid <pid> --dll <probe_demo.dll> "
        L"--shm <mapping> [--unload-after-ms <milliseconds>]\n");
}

bool ParseRequiredUnsigned(const wchar_t* text, DWORD* value) {
    if (!text || !*text || !value) return false;
    wchar_t* end = nullptr;
    const unsigned long parsed = std::wcstoul(text, &end, 10);
    if (!end || *end != L'\0' || parsed == 0) return false;
    *value = static_cast<DWORD>(parsed);
    return true;
}

bool ParseOptions(int argc, wchar_t** argv, Options* options) {
    if (!options) return false;
    for (int i = 1; i < argc; ++i) {
        const std::wstring arg = argv[i];
        if (arg == L"--pid" && i + 1 < argc) {
            if (!ParseRequiredUnsigned(argv[++i], &options->pid)) return false;
        } else if (arg == L"--dll" && i + 1 < argc) {
            options->dll = argv[++i];
        } else if (arg == L"--shm" && i + 1 < argc) {
            options->shared_memory = argv[++i];
        } else if (arg == L"--unload-after-ms" && i + 1 < argc) {
            wchar_t* end = nullptr;
            const unsigned long parsed = std::wcstoul(argv[++i], &end, 10);
            if (!end || *end != L'\0') return false;
            options->unload_after_ms = static_cast<DWORD>(parsed);
        } else {
            return false;
        }
    }
    return options->pid != 0 && !options->dll.empty() && !options->shared_memory.empty();
}

fs::path ExecutablePath() {
    std::vector<wchar_t> buffer(32768);
    const DWORD length = GetModuleFileNameW(nullptr, buffer.data(),
                                           static_cast<DWORD>(buffer.size()));
    return length ? fs::path(std::wstring(buffer.data(), length)) : fs::path{};
}

fs::path TargetPath(DWORD pid) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return {};
    std::vector<wchar_t> buffer(32768);
    DWORD length = static_cast<DWORD>(buffer.size());
    const BOOL ok = QueryFullProcessImageNameW(process, 0, buffer.data(), &length);
    CloseHandle(process);
    return ok ? fs::path(std::wstring(buffer.data(), length)) : fs::path{};
}

bool SamePath(const fs::path& left, const fs::path& right) {
    return _wcsicmp(left.lexically_normal().c_str(), right.lexically_normal().c_str()) == 0;
}

// Hard safety boundary: this binary cannot target arbitrary programs. Both the
// target and probe must have the expected names and live next to this injector.
bool ValidateDemoOnly(const Options& options, fs::path* canonical_dll) {
    std::error_code error;
    const fs::path injector = fs::weakly_canonical(ExecutablePath(), error);
    if (error || injector.empty()) return false;

    const fs::path target = fs::weakly_canonical(TargetPath(options.pid), error);
    if (error || target.empty()) return false;

    const fs::path dll = fs::weakly_canonical(options.dll, error);
    if (error || dll.empty() || !fs::is_regular_file(dll, error)) return false;

    if (_wcsicmp(target.filename().c_str(), L"demo_target.exe") != 0 ||
        _wcsicmp(dll.filename().c_str(), L"probe_demo.dll") != 0 ||
        !SamePath(target.parent_path(), injector.parent_path()) ||
        !SamePath(dll.parent_path(), injector.parent_path())) {
        std::fwprintf(stderr,
            L"[demo_injector] rejected: only same-directory demo_target.exe and "
            L"probe_demo.dll are allowed\n");
        return false;
    }

    *canonical_dll = dll;
    return true;
}

std::uintptr_t FindRemoteModule(DWORD pid, const wchar_t* module_name) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;

    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    std::uintptr_t result = 0;
    if (Module32FirstW(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szModule, module_name) == 0) {
                result = reinterpret_cast<std::uintptr_t>(entry.modBaseAddr);
                break;
            }
        } while (Module32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return result;
}

std::uintptr_t RemoteKernel32Procedure(DWORD pid, const char* procedure) {
    HMODULE local_kernel32 = GetModuleHandleW(L"kernel32.dll");
    const std::uintptr_t remote_kernel32 = FindRemoteModule(pid, L"kernel32.dll");
    FARPROC local_procedure = local_kernel32 ? GetProcAddress(local_kernel32, procedure) : nullptr;
    if (!local_kernel32 || !remote_kernel32 || !local_procedure) return 0;
    const auto offset = reinterpret_cast<std::uintptr_t>(local_procedure) -
                        reinterpret_cast<std::uintptr_t>(local_kernel32);
    return remote_kernel32 + offset;
}

bool RunRemoteThread(HANDLE process, std::uintptr_t start, void* parameter,
                     DWORD timeout_ms = 5000) {
    if (!start) return false;
    HANDLE thread = CreateRemoteThread(process, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(start), parameter, 0, nullptr);
    if (!thread) return false;
    const DWORD wait = WaitForSingleObject(thread, timeout_ms);
    CloseHandle(thread);
    return wait == WAIT_OBJECT_0;
}

bool LoadProbe(HANDLE process, DWORD pid, const fs::path& dll) {
    const std::wstring dll_text = dll.wstring();
    const SIZE_T bytes = (dll_text.size() + 1) * sizeof(wchar_t);
    void* remote_text = VirtualAllocEx(process, nullptr, bytes,
                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_text) return false;

    SIZE_T written = 0;
    const bool copied = WriteProcessMemory(process, remote_text, dll_text.c_str(),
                                           bytes, &written) && written == bytes;
    const std::uintptr_t load_library = RemoteKernel32Procedure(pid, "LoadLibraryW");
    const bool loaded = copied && RunRemoteThread(process, load_library, remote_text);
    VirtualFreeEx(process, remote_text, 0, MEM_RELEASE);
    return loaded && FindRemoteModule(pid, L"probe_demo.dll") != 0;
}

std::uintptr_t RemoteProbeExport(DWORD pid, const fs::path& dll, const char* export_name) {
    HMODULE local_probe = LoadLibraryExW(dll.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!local_probe) return 0;
    FARPROC local_export = GetProcAddress(local_probe, export_name);
    const std::uintptr_t remote_probe = FindRemoteModule(pid, L"probe_demo.dll");
    const std::uintptr_t result = local_export && remote_probe
        ? remote_probe + (reinterpret_cast<std::uintptr_t>(local_export) -
                          reinterpret_cast<std::uintptr_t>(local_probe))
        : 0;
    FreeLibrary(local_probe);
    return result;
}

bool StopAndUnloadProbe(HANDLE process, DWORD pid, const fs::path& dll) {
    const std::uintptr_t remote_probe = FindRemoteModule(pid, L"probe_demo.dll");
    if (!remote_probe) return false;

    const std::uintptr_t stop_probe = RemoteProbeExport(pid, dll, "StopProbe");
    if (!RunRemoteThread(process, stop_probe, nullptr)) return false;

    const std::uintptr_t free_library = RemoteKernel32Procedure(pid, "FreeLibrary");
    return RunRemoteThread(process, free_library, reinterpret_cast<void*>(remote_probe));
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    Options options;
    if (!ParseOptions(argc, argv, &options)) {
        PrintUsage();
        return 2;
    }

    fs::path dll;
    if (!ValidateDemoOnly(options, &dll)) return 3;

    wchar_t config_name[96]{};
    wchar_t ready_name[96]{};
    BuildDemoConfigName(options.pid, config_name, _countof(config_name));
    BuildDemoReadyEventName(options.pid, ready_name, _countof(ready_name));

    HANDLE config_mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
                                                0, sizeof(DemoProbeConfig), config_name);
    if (!config_mapping) return 4;
    auto* config = static_cast<DemoProbeConfig*>(
        MapViewOfFile(config_mapping, FILE_MAP_WRITE, 0, 0, sizeof(DemoProbeConfig)));
    if (!config) {
        CloseHandle(config_mapping);
        return 4;
    }
    std::memset(config, 0, sizeof(*config));
    config->magic = kDemoConfigMagic;
    config->version = kDemoConfigVersion;
    wcsncpy_s(config->result_mapping, options.shared_memory.c_str(), _TRUNCATE);

    HANDLE ready_event = CreateEventW(nullptr, TRUE, FALSE, ready_name);
    HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                 PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                                 FALSE, options.pid);
    if (!ready_event || !process) {
        if (ready_event) CloseHandle(ready_event);
        if (process) CloseHandle(process);
        UnmapViewOfFile(config);
        CloseHandle(config_mapping);
        return 5;
    }

    const bool loaded = LoadProbe(process, options.pid, dll);
    const bool ready = loaded && WaitForSingleObject(ready_event, 5000) == WAIT_OBJECT_0;
    std::printf("[demo_injector] probe %s\n", ready ? "ready" : "failed");

    UnmapViewOfFile(config);
    CloseHandle(config_mapping);
    CloseHandle(ready_event);

    bool unloaded = true;
    if (ready && options.unload_after_ms > 0) {
        Sleep(options.unload_after_ms);
        unloaded = StopAndUnloadProbe(process, options.pid, dll);
        std::printf("[demo_injector] probe %s\n", unloaded ? "unloaded" : "unload failed");
    }

    CloseHandle(process);
    return ready && unloaded ? 0 : 1;
}
