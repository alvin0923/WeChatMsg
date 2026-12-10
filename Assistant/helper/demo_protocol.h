#pragma once

#include <windows.h>

// Shared contract between the demo injector and the injected probe.
// This demo is intentionally limited to demo_target.exe.
constexpr DWORD kDemoConfigMagic = 0x4B484457;  // "WDHK"
constexpr DWORD kDemoConfigVersion = 1;
constexpr size_t kDemoSharedMemorySize = 256;
constexpr size_t kDemoSharedMemoryNameChars = 192;

struct DemoProbeConfig {
    DWORD magic;
    DWORD version;
    wchar_t result_mapping[kDemoSharedMemoryNameChars];
};

inline void BuildDemoConfigName(DWORD pid, wchar_t* buffer, size_t count) {
    swprintf_s(buffer, count, L"Local\\DemoProbeConfig_%lu", pid);
}

inline void BuildDemoReadyEventName(DWORD pid, wchar_t* buffer, size_t count) {
    swprintf_s(buffer, count, L"Local\\DemoProbeReady_%lu", pid);
}
