# 从车上回来、插上 USB 后跑这一条：把离机期间的捕获全部拉回来并解出握手帧。
#   powershell -ExecutionPolicy Bypass -File tools\pull_capture.ps1
# 产物：
#   capture/app.log        手机端 logcat（App 自己的 版本帧/KA帧 hex 行）
#   capture/bugreport.zip  含 /data/misc/bluetooth/logs/btsnooz_hci.log
#   capture/frames.txt     extract_frames.py 解出的空口帧
param(
    [string]$OutDir = "capture"
)

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
New-Item -ItemType Directory -Force $OutDir | Out-Null

adb wait-for-device
"== 1/4 拉 App 端 logcat =="
adb pull /sdcard/bydcap/app.log "$OutDir/app.log"

"== 2/4 拉 HCI 抓包（bugreport，约 1 分钟）=="
Push-Location $OutDir
adb bugreport bugreport.zip
Pop-Location

"== 3/4 解空口帧 =="
python "$PSScriptRoot\extract_frames.py" "$OutDir/bugreport.zip" --dir tx --all |
    Tee-Object -FilePath "$OutDir/frames.txt"

"== 4/4 App 日志里的握手帧 =="
$pat = "版本帧|KA 帧|唤醒|认证通过|认证失败|isUserInfoAuthPass|直连"
Select-String -Path "$OutDir\app.log" -Pattern $pat -Encoding UTF8 |
    ForEach-Object { $_.Line } |
    Tee-Object -FilePath "$OutDir/app_frames.txt"

"`n完成：$OutDir\frames.txt（空口） / $OutDir\app_frames.txt（App 日志）"