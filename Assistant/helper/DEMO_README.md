# Safe in-process Hook demo

This demo connects `key_helper.py` to a self-contained injected probe, but the injector
is hard-limited to the same-directory `demo_target.exe`. It does not target WeChat
or inspect any third-party process.

## Components

- `demo_target.exe`: calls two exported demo crypto-boundary functions once a second.
- `probe_demo.dll`: hooks those functions, prints both test keys, and writes the
  database key to the mapping consumed by `key_helper.py`.
- `demo_injector.exe`: validates names and paths, injects the probe, and optionally
  calls `StopProbe` before unloading it.

## Build

```powershell
powershell -ExecutionPolicy Bypass -File .\helper\build_demo.ps1
```

The build is self-contained and does not download third-party dependencies.

## Run

Terminal 1:

```powershell
.\helper\bin\demo_target.exe
```

Copy the PID printed by the target. Then run in terminal 2:

```powershell
python .\helper\key_helper.py `
  --pids <PID> `
  --injector .\helper\bin\demo_injector.exe `
  --dll .\helper\bin\probe_demo.dll `
  --shm Local\WeChatKeyHook_Demo `
  --skip-verify `
  --wait-sec 8
```

Expected Python output:

```text
101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
```

The target console also prints the captured file key beginning with `a0a1...`.

## Demonstrate unloading

```powershell
.\helper\bin\demo_injector.exe `
  --pid <PID> `
  --dll .\helper\bin\probe_demo.dll `
  --shm Local\WeChatKeyHook_Demo `
  --unload-after-ms 5000
```

After `hooks removed` / `probe unloaded`, `demo_target.exe` continues running but
no longer prints probe-captured keys.
