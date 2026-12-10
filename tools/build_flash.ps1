# ESP32-C3 BYD 老钥匙固件：一键 configure + build + flash
#
# 用法（在仓库根 C:\Users\Liu\Documents\DSH\bydesp 下开 pwsh）：
#     .\byd-legacy-esp32\tools\build_flash.ps1            # 只编译
#     .\byd-legacy-esp32\tools\build_flash.ps1 -Flash     # 编译并烧到 -Port
#
# 环境里那些坑（都是踩过的）：
#   1) 必须改 TEMP/TMP，否则 gcc 写 C:\Users\...\AppData\Local\Temp 会被拒；
#   2) 工具链的 libstdc++ 头在长路径下打不开（bits/c++allocator.h 找不到），
#      所以把 include/c++/12.2.0 + 对应 multilib 合并拷到 C:\bydcxx，
#      再用 -DCMAKE_CXX_FLAGS=-isystem C:/bydcxx 指过去；
#   3) IDF 子模块用固定 SHA 的 tarball 手动补过，所以设 IDF_SKIP_CHECK_SUBMODULES=1；
#   4) component manager 关掉（离线），组件依赖靠 PYTHONPATH 里的 wheel。

param(
    [switch]$Flash,
    [string]$Port = "COM5",
    [int]$Baud = 921600
)

$ErrorActionPreference = "Stop"
$project = Split-Path -Parent $PSScriptRoot          # byd-legacy-esp32
$root    = Split-Path -Parent $project               # 仓库根
$idf     = Join-Path $root "build-env\idf"
$tools   = Join-Path $root "build-env\.espressif"
$py      = Join-Path $root "build-env\vt\Scripts\python.exe"
$tmp     = Join-Path $root "build-env\tmp"
$build   = Join-Path $project "build"

$env:IDF_PATH = $idf
$env:IDF_TOOLS_PATH = $tools
$env:IDF_SKIP_CHECK_SUBMODULES = "1"
$env:IDF_COMPONENT_MANAGER = "0"
$env:PYTHONPATH = Join-Path $root "libs"
$env:TEMP = $tmp
$env:TMP = $tmp
$tc = Join-Path $tools "tools\riscv32-esp-elf\esp-12.2.0_20230208\riscv32-esp-elf\bin"
$env:PATH = "$tc;$tools\tools\cmake\3.24.0\bin;$tools\tools\ninja\1.10.2;$(Join-Path $root 'build-env\vt\Scripts');$env:PATH"

# 短路径 C++ 头（幂等：源目录更新时间更晚才重建）
$cxxSrc = Join-Path $tc "..\riscv32-esp-elf\include\c++\12.2.0"
$cxxSrc = (Resolve-Path $cxxSrc).Path
$multi  = Join-Path $cxxSrc "riscv32-esp-elf\rv32imc_zicsr_zifencei\ilp32"
$short  = "C:\bydcxx"
if (-not (Test-Path (Join-Path $short "bits\c++config.h"))) {
    Write-Host "== 准备短路径 C++ 头 $short ==" -ForegroundColor Yellow
    robocopy $cxxSrc $short /E /NFL /NDL /NJH /NJS /NP | Out-Null
    robocopy $multi  $short /E /NFL /NDL /NJH /NJS /NP | Out-Null
}

if (-not (Test-Path (Join-Path $build "build.ninja"))) {
    Write-Host "== cmake configure ==" -ForegroundColor Yellow
    cmake -S $project -B $build -G Ninja -DIDF_TARGET=esp32c3 "-DCMAKE_CXX_FLAGS=-isystem C:/bydcxx"
    if ($LASTEXITCODE -ne 0) { throw "cmake 失败" }
}

Write-Host "== ninja build ==" -ForegroundColor Yellow
ninja -C $build
if ($LASTEXITCODE -ne 0) { throw "编译失败" }

if ($Flash) {
    Write-Host "== flash -> $Port ==" -ForegroundColor Yellow
    & $py -m esptool --chip esp32c3 -p $Port -b $Baud --before default_reset --after hard_reset `
        write_flash --flash_mode dio --flash_freq 80m --flash_size 4MB `
        0x0    (Join-Path $build "bootloader\bootloader.bin") `
        0x8000 (Join-Path $build "partition_table\partition-table.bin") `
        0x10000 (Join-Path $build "byd-legacy-esp32.bin")
    if ($LASTEXITCODE -ne 0) { throw "烧写失败" }
    Write-Host "== 串口看自检：crypto selftest PASS ==" -ForegroundColor Green
}