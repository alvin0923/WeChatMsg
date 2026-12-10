$ErrorActionPreference = "Stop"

$vswhere = "C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path -LiteralPath $vswhere)) {
    throw "vswhere.exe not found. Install Visual Studio Build Tools with C++ support."
}

$vsRoot = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsRoot) {
    throw "Visual Studio C++ Build Tools not found."
}

$vcvars = Join-Path $vsRoot "VC\Auxiliary\Build\vcvars64.bat"
$cmake = Join-Path $vsRoot "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
$source = $PSScriptRoot
$build = Join-Path $source "build"
$output = Join-Path $source "bin"

New-Item -ItemType Directory -Path $build -Force | Out-Null
New-Item -ItemType Directory -Path $output -Force | Out-Null

$command = 'call "{0}" && "{1}" -S "{2}" -B "{3}" -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS_DEBUG="/Z7 /Ob0 /Od /RTC1" -DCMAKE_CXX_FLAGS_DEBUG="/Z7 /Ob0 /Od /RTC1" -DCMAKE_RUNTIME_OUTPUT_DIRECTORY="{4}" -DCMAKE_LIBRARY_OUTPUT_DIRECTORY="{4}" && "{1}" --build "{3}"' -f $vcvars, $cmake, $source, $build, $output
& $env:ComSpec /d /c $command
if ($LASTEXITCODE -ne 0) {
    throw "Build failed with exit code $LASTEXITCODE"
}

Write-Host "Built demo files in $output"
