#include <windows.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>

namespace {

std::atomic_bool g_running{true};

BOOL WINAPI OnConsoleSignal(DWORD signal) {
    if (signal == CTRL_C_EVENT || signal == CTRL_BREAK_EVENT || signal == CTRL_CLOSE_EVENT) {
        g_running = false;
        return TRUE;
    }
    return FALSE;
}

void PrintPrefix(const char* label, const char* subject, std::uint32_t key_length) {
    std::printf("[demo_target] %-16s subject=%s key_bytes=%u\n", label, subject, key_length);
    std::fflush(stdout);
}

}  // namespace

// These exported functions model the boundary where an application passes a
// database key or per-file key into its own crypto subsystem.
extern "C" __declspec(dllexport) __declspec(noinline)
void __cdecl DemoOpenDatabase(const char* database_name,
                              const unsigned char* key,
                              std::uint32_t key_length) {
    volatile unsigned char first_byte = (key && key_length) ? key[0] : 0;
    (void)first_byte;
    PrintPrefix("open database", database_name ? database_name : "<null>", key_length);
}

extern "C" __declspec(dllexport) __declspec(noinline)
void __cdecl DemoDecryptFile(const char* relative_path,
                             const unsigned char* key,
                             std::uint32_t key_length) {
    volatile unsigned char first_byte = (key && key_length) ? key[0] : 0;
    (void)first_byte;
    PrintPrefix("decrypt file", relative_path ? relative_path : "<null>", key_length);
}

int main() {
    SetConsoleCtrlHandler(OnConsoleSignal, TRUE);

    const std::array<unsigned char, 32> database_key = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
    };
    const std::array<unsigned char, 32> file_key = {
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
        0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
        0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
        0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
    };

    std::printf("[demo_target] pid=%lu\n", GetCurrentProcessId());
    std::printf("[demo_target] waiting for probe; press Ctrl+C to stop\n");

    unsigned iteration = 0;
    while (g_running) {
        DemoOpenDatabase("demo_message.db", database_key.data(),
                         static_cast<std::uint32_t>(database_key.size()));
        DemoDecryptFile(iteration % 2 == 0 ? "image/demo.jpg" : "file/demo.pdf",
                        file_key.data(), static_cast<std::uint32_t>(file_key.size()));
        ++iteration;
        Sleep(1000);
    }

    std::puts("[demo_target] stopped");
    return 0;
}
