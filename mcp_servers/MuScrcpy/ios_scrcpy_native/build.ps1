# Windows PowerShell build script for cross-platform native ios-scrcpy.exe (SDL2 + FFmpeg)
# Supports MSYS2 (ucrt64/mingw64) or MSVC + vcpkg (set VCPKG_ROOT or FFMPEG_ROOT).
$ErrorActionPreference = "Stop"

$Dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BuildDir = Join-Path $Dir "build"

$CmakeArgs = @("-S", $Dir, "-B", $BuildDir, "-DCMAKE_BUILD_TYPE=Release")
if ($env:VCPKG_ROOT) {
    $Toolchain = Join-Path $env:VCPKG_ROOT "scripts\buildsystems\vcpkg.cmake"
    if (Test-Path $Toolchain) {
        $CmakeArgs += "-DCMAKE_TOOLCHAIN_FILE=$Toolchain"
    }
}

cmake @CmakeArgs
cmake --build $BuildDir --config Release

$Cand1 = Join-Path $BuildDir "Release\ios-scrcpy.exe"
$Cand2 = Join-Path $BuildDir "ios-scrcpy.exe"
if (Test-Path $Cand1) {
    Write-Host "[OK] Built -> $Cand1"
} elseif (Test-Path $Cand2) {
    Write-Host "[OK] Built -> $Cand2"
} else {
    throw "Build succeeded but ios-scrcpy.exe not found under $BuildDir"
}
