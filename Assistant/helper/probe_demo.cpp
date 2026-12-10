#include <windows.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>

#include "demo_protocol.h"

namespace {

using DemoCryptoFn = void(__cdecl*)(const char*, const unsigned char*, std::uint32_t);

DemoCryptoFn g_original_open_database = nullptr;
DemoCryptoFn g_original_decrypt_file = nullptr;
HANDLE g_result_mapping = nullptr;
void* g_result_view = nullptr;
bool g_hooks_installed = false;
std::wstring g_result_mapping_name;

// The demo target is built together with this probe. Its two exported boundary
// functions deliberately start with seven bytes of position-independent x64
// instructions. This small hook is therefore intentionally limited to that
// controlled executable; it is not a general-purpose process hooker.
constexpr SIZE_T kPatchSize = 7;
constexpr SIZE_T kRelaySize = 12;
constexpr SIZE_T kTrampolineSize = kPatchSize + kRelaySize;

struct DemoHook {
    void* target = nullptr;
    void* detour = nullptr;
    unsigned char* relay = nullptr;
    unsigned char* trampoline = nullptr;
    std::array<unsigned char, kPatchSize> original{};
    bool enabled = false;
};

DemoHook g_open_database_hook;
DemoHook g_decrypt_file_hook;

void WriteAbsoluteJump(unsigned char* destination, const void* target) {
    // mov rax, imm64; jmp rax
    destination[0] = 0x48;
    destination[1] = 0xB8;
    const auto address = reinterpret_cast<std::uintptr_t>(target);
    std::memcpy(destination + 2, &address, sizeof(address));
    destination[10] = 0xFF;
    destination[11] = 0xE0;
}

unsigned char* AllocateNear(const void* target, SIZE_T bytes) {
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const auto granularity = static_cast<std::uintptr_t>(info.dwAllocationGranularity);
    const auto origin = reinterpret_cast<std::uintptr_t>(target);
    const auto lower = origin > 0x7FFF0000ULL ? origin - 0x7FFF0000ULL : 0;
    const auto upper = origin < (std::numeric_limits<std::uintptr_t>::max)() - 0x7FFF0000ULL
        ? origin + 0x7FFF0000ULL
        : (std::numeric_limits<std::uintptr_t>::max)();

    for (std::uintptr_t distance = 0; distance <= 0x7FFF0000ULL; distance += granularity) {
        const std::uintptr_t candidates[] = {
            (origin >= distance) ? (origin - distance) & ~(granularity - 1) : 0,
            (origin <= (std::numeric_limits<std::uintptr_t>::max)() - distance)
                ? (origin + distance) & ~(granularity - 1)
                : 0,
        };
        for (const auto candidate : candidates) {
            if (candidate < lower || candidate > upper) continue;
            if (void* memory = VirtualAlloc(reinterpret_cast<void*>(candidate), bytes,
                                            MEM_RESERVE | MEM_COMMIT,
                                            PAGE_EXECUTE_READWRITE)) {
                return static_cast<unsigned char*>(memory);
            }
        }
    }
    return nullptr;
}

bool EnableDemoHook(DemoHook& hook, void* target, void* detour, void** original) {
    hook.target = target;
    hook.detour = detour;
    hook.relay = AllocateNear(target, kRelaySize + kTrampolineSize);
    if (!hook.relay) return false;
    hook.trampoline = hook.relay + kRelaySize;

    std::memcpy(hook.original.data(), target, kPatchSize);
    WriteAbsoluteJump(hook.relay, detour);
    std::memcpy(hook.trampoline, hook.original.data(), kPatchSize);
    WriteAbsoluteJump(hook.trampoline + kPatchSize,
                      static_cast<unsigned char*>(target) + kPatchSize);
    FlushInstructionCache(GetCurrentProcess(), hook.relay,
                          kRelaySize + kTrampolineSize);

    const auto delta = reinterpret_cast<std::intptr_t>(hook.relay) -
                       (reinterpret_cast<std::intptr_t>(target) + 5);
    if (delta < (std::numeric_limits<std::int32_t>::min)() ||
        delta > (std::numeric_limits<std::int32_t>::max)()) {
        VirtualFree(hook.relay, 0, MEM_RELEASE);
        hook.relay = nullptr;
        hook.trampoline = nullptr;
        return false;
    }

    DWORD old_protection = 0;
    if (!VirtualProtect(target, kPatchSize, PAGE_EXECUTE_READWRITE, &old_protection)) {
        VirtualFree(hook.relay, 0, MEM_RELEASE);
        hook.relay = nullptr;
        hook.trampoline = nullptr;
        return false;
    }
    auto* patch = static_cast<unsigned char*>(target);
    patch[0] = 0xE9;
    const auto relative = static_cast<std::int32_t>(delta);
    std::memcpy(patch + 1, &relative, sizeof(relative));
    patch[5] = 0x90;
    patch[6] = 0x90;
    FlushInstructionCache(GetCurrentProcess(), target, kPatchSize);
    DWORD ignored = 0;
    VirtualProtect(target, kPatchSize, old_protection, &ignored);

    *original = hook.trampoline;
    hook.enabled = true;
    return true;
}

void DisableDemoHook(DemoHook& hook) {
    if (hook.enabled && hook.target) {
        DWORD old_protection = 0;
        if (VirtualProtect(hook.target, kPatchSize, PAGE_EXECUTE_READWRITE,
                           &old_protection)) {
            std::memcpy(hook.target, hook.original.data(), kPatchSize);
            FlushInstructionCache(GetCurrentProcess(), hook.target, kPatchSize);
            DWORD ignored = 0;
            VirtualProtect(hook.target, kPatchSize, old_protection, &ignored);
        }
        hook.enabled = false;
    }
    if (hook.relay) {
        VirtualFree(hook.relay, 0, MEM_RELEASE);
        hook.relay = nullptr;
        hook.trampoline = nullptr;
    }
}

std::string BytesToHex(const unsigned char* bytes, std::uint32_t length) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string result;
    if (!bytes || length == 0) return result;
    result.resize(static_cast<size_t>(length) * 2);
    for (std::uint32_t i = 0; i < length; ++i) {
        result[i * 2] = kHex[(bytes[i] >> 4) & 0x0F];
        result[i * 2 + 1] = kHex[bytes[i] & 0x0F];
    }
    return result;
}

// key_helper.py expects four little-endian length bytes followed by UTF-8 text.
// Keep the mapping open until StopProbe so Python has time to read the result.
bool WriteDatabaseKeyToSharedMemory(const std::string& key_hex) {
    if (g_result_mapping_name.empty() || key_hex.empty()) return false;

    if (!g_result_mapping) {
        g_result_mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
                                              0, static_cast<DWORD>(kDemoSharedMemorySize),
                                              g_result_mapping_name.c_str());
        if (!g_result_mapping) return false;
        g_result_view = MapViewOfFile(g_result_mapping, FILE_MAP_WRITE, 0, 0,
                                     kDemoSharedMemorySize);
        if (!g_result_view) {
            CloseHandle(g_result_mapping);
            g_result_mapping = nullptr;
            return false;
        }
    }

    const DWORD length = static_cast<DWORD>(
        (std::min)(key_hex.size(), kDemoSharedMemorySize - sizeof(DWORD)));
    std::memset(g_result_view, 0, kDemoSharedMemorySize);
    std::memcpy(g_result_view, &length, sizeof(length));
    std::memcpy(static_cast<unsigned char*>(g_result_view) + sizeof(length),
                key_hex.data(), length);
    FlushViewOfFile(g_result_view, kDemoSharedMemorySize);
    return true;
}

std::wstring ReadResultMappingName() {
    wchar_t config_name[96]{};
    BuildDemoConfigName(GetCurrentProcessId(), config_name, _countof(config_name));

    HANDLE mapping = OpenFileMappingW(FILE_MAP_READ, FALSE, config_name);
    if (!mapping) return {};

    const auto* config = static_cast<const DemoProbeConfig*>(
        MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, sizeof(DemoProbeConfig)));
    if (!config) {
        CloseHandle(mapping);
        return {};
    }

    std::wstring result;
    if (config->magic == kDemoConfigMagic && config->version == kDemoConfigVersion &&
        config->result_mapping[0] != L'\0') {
        result.assign(config->result_mapping,
                      wcsnlen_s(config->result_mapping, kDemoSharedMemoryNameChars));
    }

    UnmapViewOfFile(config);
    CloseHandle(mapping);
    return result;
}

void SignalReady() {
    wchar_t event_name[96]{};
    BuildDemoReadyEventName(GetCurrentProcessId(), event_name, _countof(event_name));
    HANDLE event_handle = OpenEventW(EVENT_MODIFY_STATE, FALSE, event_name);
    if (event_handle) {
        SetEvent(event_handle);
        CloseHandle(event_handle);
    }
}

void __cdecl HookedOpenDatabase(const char* database_name,
                                const unsigned char* key,
                                std::uint32_t key_length) {
    const std::string key_hex = BytesToHex(key, key_length);
    std::printf("[probe_demo] database=%s key=%s\n",
                database_name ? database_name : "<null>", key_hex.c_str());
    std::fflush(stdout);
    WriteDatabaseKeyToSharedMemory(key_hex);
    g_original_open_database(database_name, key, key_length);
}

void __cdecl HookedDecryptFile(const char* relative_path,
                               const unsigned char* key,
                               std::uint32_t key_length) {
    const std::string key_hex = BytesToHex(key, key_length);
    std::printf("[probe_demo] file=%s key=%s\n",
                relative_path ? relative_path : "<null>", key_hex.c_str());
    std::fflush(stdout);
    g_original_decrypt_file(relative_path, key, key_length);
}

bool InstallHooks() {
    g_result_mapping_name = ReadResultMappingName();
    if (g_result_mapping_name.empty()) return false;

    HMODULE target = GetModuleHandleW(nullptr);
    if (!target) return false;

    void* open_database = reinterpret_cast<void*>(GetProcAddress(target, "DemoOpenDatabase"));
    void* decrypt_file = reinterpret_cast<void*>(GetProcAddress(target, "DemoDecryptFile"));
    if (!open_database || !decrypt_file) return false;

    if (!EnableDemoHook(g_open_database_hook, open_database,
                        reinterpret_cast<void*>(&HookedOpenDatabase),
                        reinterpret_cast<void**>(&g_original_open_database)) ||
        !EnableDemoHook(g_decrypt_file_hook, decrypt_file,
                        reinterpret_cast<void*>(&HookedDecryptFile),
                        reinterpret_cast<void**>(&g_original_decrypt_file))) {
        DisableDemoHook(g_decrypt_file_hook);
        DisableDemoHook(g_open_database_hook);
        return false;
    }

    g_hooks_installed = true;
    return true;
}

void RemoveHooks() {
    if (g_hooks_installed) {
        DisableDemoHook(g_decrypt_file_hook);
        DisableDemoHook(g_open_database_hook);
        g_hooks_installed = false;
    }
    if (g_result_view) {
        UnmapViewOfFile(g_result_view);
        g_result_view = nullptr;
    }
    if (g_result_mapping) {
        CloseHandle(g_result_mapping);
        g_result_mapping = nullptr;
    }
}

DWORD WINAPI ProbeWorker(void*) {
    const bool installed = InstallHooks();
    std::printf("[probe_demo] hooks %s\n", installed ? "installed" : "failed");
    std::fflush(stdout);
    SignalReady();
    return installed ? 0 : 1;
}

}  // namespace

// The injector calls this export before FreeLibrary. Removing hooks outside
// DllMain avoids changing executable code while the Windows loader lock is held.
extern "C" __declspec(dllexport) DWORD WINAPI StopProbe(void*) {
    RemoveHooks();
    std::puts("[probe_demo] hooks removed");
    std::fflush(stdout);
    return 0;
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        HANDLE thread = CreateThread(nullptr, 0, ProbeWorker, nullptr, 0, nullptr);
        if (thread) CloseHandle(thread);
    }
    return TRUE;
}
