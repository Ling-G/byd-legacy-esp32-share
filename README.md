# 在 ESP32 上跑 BYD「Legacy（老钥匙）」蓝牙协议

> 对应仓库：[CodeWithQingZ/byd-ble-key](https://github.com/CodeWithQingZ/byd-ble-key)（官方 App 逆向快照，Kotlin + 原厂 so）
> 本目录：可以直接 `idf.py build` 的 ESP-IDF 工程骨架 + 协议落地说明。

---

## 0. 先对齐概念：这里的 "legacy" 不是经典蓝牙

仓库里的 **legacy = 老钥匙协议族**（老车主钥匙），和 **DK = 新钥匙（数字钥匙）** 相对：

| | 老钥匙 legacy | 新钥匙 DK |
|---|---|---|
| 凭据 | `uid11`（车主手机号 11 位） + `pwd14`（云端蓝牙密码前 14 字节） | `dk`（数字钥匙串，白盒解密 + 会话随机数） |
| 身份证明 | 控制帧里带 `CRC32(uid11‖pwd14)` | SHA256(dk‖carRnd‖appRnd) 派生的会话密钥 |
| 空口 | **BLE 1M legacy 广播** + 一条 GATT 连接 | 同样 BLE，但要走 `setBluetoothVersion(过渡协议)` |
| 握手 | 唤醒×2 → 版本 → KA → 用户ID → 口令 | 唤醒 → AppRnd → 认证帧 |

所以：

- **不需要经典蓝牙（BR/EDR）**。ESP32 原版的 Classic 部分在这里一点用没有；
- **不需要 ESP32-S3/C3 以外的特殊能力**，纯 BLE central 就够（ESP32-C3/S3/C6 都行，NimBLE）；
- 你要做的不是"发广播"，而是**像手机一样去连车机**（车机是 peripheral，你是 central）。很多人第一步就走反了：拿 ESP32 做成 peripheral 广播"我是钥匙"，车机根本不会理。

---

## 1. 空口事实表（抓包/源码双向核对过的）

| 项 | 值 |
|---|---|
| 广播 | 1M legacy（31B 广播包，非扩展广播） |
| 服务 UUID | `42594420-4155-544F-E0A9-E50E24DCCA9E`（老车机还有 `00003008-0000-1000-8000-00805F9B34FB` 兜底） |
| 上行特征 | `42590002-4155-544F-E0A9-E50E24DCCA9E`（Write / WriteNoRsp） |
| 下行特征 | `42590003-4155-544F-E0A9-E50E24DCCA9E`（Notify，需写 `2902 = 0x0001` 订阅） |
| 帧长 | 固定 **20 字节** |
| 帧结构 | `5B B5` + 15B payload + `CRC8/ATM` + `F5 FA` |
| 下行帧结构 | `A5 5A` 或 `5B 5B` + 15B payload + `CRC8` + `F5 FA` |
| 写类型 | `WRITE_TYPE_NO_RESPONSE`，帧间 **40ms**（车机不保证 ATT 回调） |
| 连接数 | **一台车机只允许一条 GATT 连接**（手机 App 连着时 ESP32 连不上） |
| 配对 | 不配对、不绑定，认证在应用层 |

CRC 参数（和仓库 `LegacyBleFrames.crc8/crc32` 完全一致）：

- `CRC8`: poly `0x07`, init `0x00`, 无反射，覆盖帧前 16 字节 → 帧 `[17]`
- `CRC32`: IEEE 802.3 (`0xEDB88320` 反射, init/xorout `0xFFFFFFFF`)，大端放进帧

自检向量（代码里可以直接断言）：`crc8("123456789", 9) == 0xF4`、`crc32("123456789") == 0xCBF43926`。

---

## 2. 老钥匙握手时序（对齐 `BleAuthSession.kt` 3.26.26 的实测节奏）

```
唤醒帧  ──200ms──▶ 唤醒帧 ──200ms──▶ 版本帧
   ▲ 应答(类型码) ──60ms──▶ KA 帧
   ▲ 应答(g2/verify) ──60ms──▶ 用户ID帧(uid11) ──60ms──▶ 口令帧(pwd14)
   ▲ 应答 type=0x21 且 isUserInfoAuthPass==1  ⇒ 认证通过
```

- 每条「应答 → 下一帧」都要等，**不能连发**；连发会让车机状态机错位，之后就一个字节都不回（仓库 3.20.71 踩过：同一步发两份 → 车机只认第一份 → 之后彻底失联）；
- 版本帧没应答 ≈ 唤醒没叫醒。先查 `200ms` 间隔，再查这条连接是不是"复用"了别人刚连过的（车机会话还没复位）。
- 单帧超时原厂值 3000ms（随机数 2000ms）。

---

## 3. 握手帧：唤醒帧已确定，版本/KA 两帧要现场抄一次

**唤醒帧已经是确定字节（已写进工程，不用抄）：**

```
5a a5 d5 00 00 f5 fa        ← 7 字节，无载荷、无 CRC
```

依据是仓库两处**独立**记录：`BydBleSignClient.kt:172`（`createWakeUpFrame() -> 5aa5d50000f5fa (7B)`）与
`WatchBleCrypto.kt:16`（`wake : 5a a5 d5 00 00 f5 fa （7B，无载荷无 CRC）`）。头是 `5a a5` 不是 `a5 5a`
—— `a5 5a` 是车机回包方向，搞反就一条都不通。

**版本帧 / KA 帧**仍由原厂 `libJniBtLib.so` 生成，仓库里没有字节。跑一次 App 连车机后，logcat 里就有：

```
I/BleAuthSession: 版本帧 len=.. hex=....
I/BleAuthSession: KA 帧  len=.. hex=....
```

（长度可能是 7B 短帧，也可能 20B；工程按 `sizeof` 发，别自己写死 20。）

**抓帧的两条路（都验证过）**

A. App 自己的日志（最省事，本机已装 3.26.171）：

```bash
adb logcat -d | findstr "版本帧"     # 或 grep
```

B. HCI 抓包（MIUI 无 root 也能用）：`adb bugreport bugreport.zip` →
bugreport 里带 `/data/misc/bluetooth/logs/btsnooz_hci.log`（本机实测有此文件，1744 条记录），然后：

```bash
python tools/extract_frames.py bugreport.zip --dir tx        # 手机→车机
python tools/extract_frames.py bugreport.zip --dir rx --all  # 车机→手机 + 7B 短帧
```

脚本直接吃 zip，自动识别 btsnoop 的 16/24 字节记录头，按 ATT Write/Notify 拆帧并校验 `crc8`。

---

## 4. 设备侧凭据怎么来

| 变量 | 取值 | 坑 |
|---|---|---|
| `BYD_UID11` | 车机认的**车主手机号前 11 位** | 授权账号常见失败点：云端给的 `empowerMobile`/`shared_bt_phone` 才是车机认的那个号；拿 `superId` 前 11 位去握手，车机恒回 `code=40` |
| `BYD_PWD14_HEX` | 云端 `blueToothPassword` 前 14 字节（28 hex） | 兜底才是 `md5(登录密码)[0:14]`；注意长度必须 ≥14 字节 |

`uid11` 的取值链（仓库 `LegacyBleFrames.uidCandidates()` 口径，失败要换候选重试）：
`shared_bt_phone` → 扫码抓到的号码候选 → 登录账号手机号 →（都没有才退化）`superId` 前 11 位。

---

## 5. 编译 / 跑

```bash
idf.py set-target esp32c3          # 或 esp32s3 / esp32c6
idf.py menuconfig                  # 确认 sdkconfig.defaults 已生效
idf.py build flash monitor
```

关键 Kconfig（已写进 `sdkconfig.defaults`）：

- `CONFIG_BT_NIMBLE_ENABLED=y`、`CONFIG_BT_NIMBLE_ROLE_CENTRAL=y`
- **`CONFIG_BT_NIMBLE_EXT_ADV=n`** —— 车机发的是 1M legacy 广播，开着扩展扫描会出现"一条都扫不到"
- `CONFIG_BT_NIMBLE_SECURITY_ENABLE=n` —— 空口不配对
- `CONFIG_BT_NIMBLE_MAX_CONNECTIONS=1`

工程结构：

```
byd-legacy-esp32/
├── main/
│   ├── main.c            # NimBLE central：扫描→连接→发现→订阅→握手→查询
│   ├── byd_frames.c/.h   # CRC8/CRC32、四类帧构造、收帧器、控制帧钩子
│   ├── frame_profile.h   # ★ 凭据 + 三个常量帧 + 时序 + 车控码（只改这里）
│   └── byd.h
├── tools/extract_frames.py
└── sdkconfig.defaults
```

---

## 6. 三个验收里程碑（别跳）

**M1 链路通**：日志里出现 `BYD 服务 handle ..`、`SEND val=`、`RECV val=`、`CCCD handle=`、`订阅 rc=0`。
→ 不通先查：车机 MAC 填没填（BLE 地址低字节在前）；手机 App 是不是正连着车（抢连接）；`EXT_ADV` 有没有关。

**M2 握手通**：版本帧、KA 帧都有 `<< 车机 ...` 回包，口令帧后收到 `type=0x21`。
→ 版本帧无应答 = 唤醒问题；`0x21` 里出现 `0x28`（code=40）= 凭据不被这台车认（换 uid 候选 / 重新扫码授权）。

**M3 身份通**：发一条明文 `0xE7` 车况查询帧，收到 `0x3D` 车况帧。
这条帧 `5B B5 E7 01 cntHi cntLo 00*8 | CRC32(uid11‖pwd14) | F5 FA` 是**不需要会话密钥**的，
所以它是"我的凭据到底对不对"的最干净的判据 —— 通了就说明 uid/pwd/链路全对，可进入 M4。

---

## 7. M4：控车帧这里有一道硬墙（必须先知道）

仓库里对这件事有实机结论（`LegacyBleFrames.ctrlFrameCrc` 注释 + `BleDirectSession.buildCtrlFrame`）：

> 老钥匙控制帧必须用**原厂加密帧** `createCtrlCmdFrameWithUserInfo(cmd, uid11, pwdHex)`；
> 软件版明文 `CRC32` 帧（`5B B5 E5 ...`）**车机实测零响应**，只能当"不发崩"的保底。

也就是说：**纯 ESP32 固件，握手能过、车况能查，但用明文帧按锁车键，车不会动。** 三条现实路线：

**路线 1（推荐，工程量最大但一次到位）：把那个函数逆出来**
样本就在仓库里：`app/src/main/jniLibs/arm64-v8a/libJniBtLib.so`（680160 B，md5 `4557131f60c59ca2ca901f3111279e1e`）。
注意这份 so 被处理过：`.dynsym` 已剥（`dynamic` 只剩 NEEDED/SONAME）、也没 RELA，
所以别指望 `nm`/`readelf` 出符号，得按字符串定位：

1. `strings` 找 `createCtrlCmdFrameWithUserInfo`，Ghidra 里 XREF 到引用它的代码/静态 `JNINativeMethod` 表；
2. 入参就是 `(cmd, "手机号", "pwd14 的 hex 字符串")` —— 全是**确定性输入，没有会话随机数**；
   同一 (cmd,uid,pwd) 多次调用输出一致（仓库日志里同一条指令帧字节稳定），这对逆向非常友好；
3. 拿到算法后在 ESP32 侧用 mbedTLS（IDF 自带）实现，挂到本工程的 `bpf_set_ctrl_provider()` 上，
   `bpf_ctrl()` 就自动换成加密帧 —— 上层 `byd_send_cmd()` 不用改一行。

**路线 2（半天能验证想法）：抓包回放**
App 里每条控车都会把整帧打进日志（`控车 cmd=0x.. 帧=<40 hex>`）。把你需要的锁车/解锁帧抓下来，
填成一张 `cmd → 20B` 的表挂在 `bpf_set_ctrl_provider()` 里发出去。
能不能成取决于车机**是否校验帧内计数器**（明文帧里 `[4..5]` 是 seq）—— 先试，回执 `A5 5A 24 E5 <cmd> 01` 就是成了。
这只能验证"这条路通不通"，不适合量产（一台车一份表）。

**路线 3：手机在环**
ESP32 只管"人到车边"（BLE 扫描/接近判断/RSSI），真正控车交给手机 App。
适合当过渡：至少你的硬件能可靠判断"钥匙在不在车边"，控车仍走官方链路。

> 顺便一句：**新钥匙 DK 路线也不是捷径** —— 它要 `setBluetoothVersion(过渡协议)` + SHA256 派生会话密钥 + AES-CBC 封帧
> （仓库 `WatchBleCrypto.build5bb5` 里有这套，`IV = carRnd8‖appRnd8`，密文单块 AES-128-CBC，帧 `5B B5‖密文‖F5 FA`）。
> 想走 DK 就在 ESP32 上照 `WatchBleCrypto.kt` 复刻，签名/密钥材料同样要 `dk`。

---

## 8. 坑清单（每一条都是仓库里踩出来的）

1. **一台车机一条连接**。ESP32 调试时先把手机 App 的蓝牙直连关掉，否则永远连不上/连上秒断。
2. **写完帧要等**。`WRITE_NO_RSP` 不给回调，40ms 是安全余量；连写会被 `mDeviceBusy` 丢帧。
3. **别重发同一步**。同一步发两份 → 车机只认第一份 → 后续完全无应答（比"慢"难查得多）。
4. **唤醒必须两条 + 200ms**。只发一条 / 间隔 50ms，版本帧大概率零应答。
5. **版本帧无应答就先断开重连**，不要在同一条连接上重跑（仓库 3.24.15 的结论）。
6. **uid 要轮换**。`code=40` 不代表链路坏，代表这个 uid 车机不认；换候选，别急着改协议。
7. **MTU 别乱抬**。20B 帧在默认 MTU 23 下刚好一片，抬 MTU 反而可能让车机分片行为变化。
8. **广播过滤**。`EXT_ADV=n` + 1M PHY；不要用 `passive=1`（部分车机只回可连接广播，主动扫描更稳）。
9. **供电**。ESP32-C3 射频峰值 ~350mA，USB 线差会表现为"连上就断（reason=0x08/0x3E）"。
10. **凭据是钥匙**。`uid11 + pwd14` 落到 flash 里就等于把车钥匙放进口袋，别打进公共仓库、别用明文串口打印。

---

## 9. 和仓库代码的对应关系

| 仓库（Kotlin） | 本工程（C） |
|---|---|
| `LegacyBleFrames.crc8 / crc32 / userIdFrame / pwdFrame / ctrlFrameCrc` | `byd_frames.c` 同名函数 |
| `BleFrameAssembler` | `bpf_asm_feed()` |
| `BleAuthSession`（老钥匙分支） | `byd_auth()` |
| `BleDirectSession`（UUID / CCCD / 写帧 / 回执解析） | `main.c` 的 GAP+GATT 回调 |
| `BleDirectSession.buildCtrlFrame`（legacy 分支） | `bpf_ctrl()` + `bpf_set_ctrl_provider()` |
| `BydBleSignClient.pickChannels` | `on_chr()` 里的 UUID 比对 |

---

## 10. 实机进度（2026-12-09 晚，Xiaomi 14 / houji）

已在手机上完成的动作（可直接复现）：

1. `adb shell svc bluetooth enable` 打开蓝牙；
2. 用仓库源码**编出了 App 并装进手机**（`com.qinl.car.pub` v3.26.171，见 §11）；
3. 启动后 `BleScanService` 常驻扫描正常：`未认车 → 常驻省电档扫描（BALANCED）`，
   日志里逐条打 `未识别设备广播 mac=… name=… uuids=… raw=…`；
4. 21:31~21:34 四轮扫描里**没有任何一条 BYD 广播**（没有 `42594420-…` 服务 UUID、
   没有名字含 `BYD`/`BLE3`、没有厂商 ID 命中）→ 说明此刻**车机不在 BLE 范围内**；
5. `adb bugreport` 里确实带 `FS/data/misc/bluetooth/logs/btsnooz_hci.log`（137 KB / 1744 条记录），
   `tools/extract_frames.py` 已能吃这个 zip：当前 `ACL=0`，因为一次连接都没发生过。

⇒ 剩下的只差「车在蓝牙范围内」这一件事：把车停在手机 10 米内（或先解锁车门让车机模块醒过来），
再让 App 连一次，`版本帧`/`KA 帧` 就会出现在 logcat / btsnoop 里。

## 11. 在手机上装这个 App（本次实际用的命令）

```bash
# 1) 编译（JDK17 + Gradle 8.10 + Android SDK platform-34 / build-tools 34）
gradle -p app-src --no-daemon :app:assembleRelease
# 2) 对齐 + 签名（release 未签名产物 + 自建 keystore）
zipalign -f -p 4 app-release-unsigned.apk qinl-aligned.apk
apksigner sign --ks byd-debug.jks --ks-pass pass:android --key-pass pass:android \
               --ks-key-alias byd --out qinl.apk qinl-aligned.apk
# 3) 装机
adb install -r qinl.apk
adb shell am start -n com.qinl.car.pub/.MainActivity
```

> 手机上 MIUI 会把这类自签 App 当"风险应用"，首启可能弹「应用信息 / 耗电策略」页，
> 按返回键即可回到 App 主界面。

### 10.1 离机（去车旁、USB 断开）期间的抓法

USB 一拔 adb 就没了，所以捕获必须**在手机上自己跑**。已布置好两条独立通道：

1. **App 自己的日志**：`logcat --uid <AppUid> -f /sdcard/bydcap/app.log -r 4096 -n 4`
   以 `nohup ... &` 起在设备上（父进程已是 init，拔线不死）。
   握手时 `BleAuthSession` 会打出 `版本帧 len/hex`、`KA 帧 len/hex`。
2. **HCI 抓包**：MIUI 的 snoop 一直在写 `/data/misc/bluetooth/logs/btsnooz_hci.log`，
   回来插上线跑一次 `adb bugreport` 就能把它整份取出来（shell 读不到，dumpstate 是 root）。

回来一条命令收口：

```powershell
powershell -ExecutionPolicy Bypass -File tools\pull_capture.ps1
```

它会拉 `app.log` + 跑 bugreport + 解帧，产出 `capture/frames.txt`（空口 20B/7B 帧）
和 `capture/app_frames.txt`（App 日志里的握手帧 hex）。

---

## 12. ★ 2026-12-09 实机定案：这条链路全是加密帧（本文档前面第 3 节的说法作废）

真车连上、认证通过、解锁+锁车都成功之后，从 App 诊断包里拿到的**实际帧**是：

```
唤醒①/②  7B   5a a5 d5 00 00 f5 fa
版本帧   20B  5a a5 d1 01 4a ec 29 cd ba ab f2 fb e3 46 7c c2 54 c5 f5 fa
KA 帧    20B  5a a5 d0 58 a3 a7 d1 5a 25 4f 2d 5d 05 3b 21 ff ff 86 f5 fa
用户ID   20B  5b b5 22 b6 f4 54 53 7e aa 9e 90 36 e1 09 bb 22 36 91 f5 fa
口令帧   20B  5b b5 a2 af 12 47 f7 bf f5 cb a0 cb ce e2 d0 cd 0e 9a f5 fa
解锁     20B  5b b5 b4 b1 be 01 b5 36 6d 0f d8 31 d1 bf b8 a7 1f 61 f5 fa
锁车     20B  5b b5 3b 1f 41 97 8f 30 39 60 f6 c5 e0 ff d1 1a f0 9f f5 fa
```

三条硬结论（每条都有 CRC 反推/回执为证，细节见 `capture/2026-12-09/frames.md`）：

1. **20B 帧 = `5a a5`/`5b b5` + 16B 密文 + `f5 fa`**，`[17]` 是密文字节、**不是** crc8
   （对每条帧算 crc8(frame[0:16]) 与 crc8(frame[2:17]) 都对不上）。
2. 所以 `LegacyBleFrames.kt` 那套「明文 `5B B5 E1/E2/E5` + CRC32」**不是车上实际跑的东西**
   —— 它是"密文帧解密后的样子"。本文档第 3、4 节的明文帧做法在这台车上走不通。
3. 版本帧 / KA 帧在 `g2` 之前就发出 ⇒ 它们用**静态密钥**（源头只能是 `pwd14`）；
   KA 应答给了 `g2=17178`，`setSocG2(g2)` 之后切到**会话密钥**加密用户ID/口令/控车帧。

对 ESP32 的直接影响：

| 环节 | 状态 |
|---|---|
| 唤醒帧 | ✅ 明文确定字节，可直接发 |
| 版本帧 / KA 帧 | ⚠ 已有**一次实机样本**（已填进 `frame_profile.h`），但静态密钥是否每车/每版相同未验证 |
| 用户ID / 口令 / 控车 | ⚠ 会话密钥（`g2` 参与）加密，纯软件构造不出来 |

剩下三条路（按性价比排）：

1. **回放验证**：把上面两条控车帧原样反复发，看车机回不回 `A5 5A 24 E5 cmd 01`。
   回 ⇒ counter 不被校验，控车可以先靠"回放表"顶着（每台车抓一次）。
2. **再连一次做对比**：比对同一台车第二次握手的版本帧/KA 帧/用户ID 帧。
   逐字节相同 ⇒ 静态密钥、帧可复用；不同 ⇒ 必须逆算法。
3. **逆 `libJniBtLib.so`**：`setSocG2` + `createUserIdFrame/createPwdFrame/createCtrlCmdFrameWithUserInfo`
   就是密钥派生 + AES（`.dynsym`/`.rela` 被剥，JNI 走 `RegisterNatives`，按字符串 XREF 定位）。

另外记两条现场经验，省得再踩：

- MIUI 的 HCI 抓包只落 **15 字节截断**（`snoop_logger_filtering=true`，shell 改不动），
  拿不到帧体；真正的帧要从 **App「导出诊断包」** 里取（设置页最下方，标题/内容都填才放开按钮，
  存到 `/sdcard/Download/<标题>-<时间>.zip`）。
- 手机没登录也能连上并认证 —— 这台车认的是 App 内置/已存的钥匙材料；诊断包不含凭据（prefs 是
  android-crypto 加密的，`run-as` 读出来也只是密文）。

---

## 13. 选了路线 3（逆 so）：进展与结论（2026-12-09 22:32）

详细笔记见 [`re/findings.md`](re/findings.md)，工具在 [`re/find_symbols.py`](re/find_symbols.py)、
免 root 自脱壳工具在 [`tools/android/ProbeActivity.java`](tools/android/ProbeActivity.java)。

一句话结论：**符号表已经全部找回来（1468 个），但代码段是壳（加密），静态反汇编解不出指令。**

- ELF 头被搅过：section 表是 4 条假的，`PT_DYNAMIC` 指向假表（只有 NEEDED/SONAME）。
  真表在 `0xa2ef0`：`DT_SYMTAB=0x2910`、`DT_STRTAB=0xb2f8`、`DT_HASH=0x1f0`、`DT_JMPREL=0x22db0`。
- 按真表解析出 1468 个符号，`createUserIdFrame(0x3fbb4)`、`createPwdFrame(0x3f694)`、
  `setSocG2(0x27390)`、`createCtrlCmdFrameWithUserInfo` 全都在。
- 但整份文件 `ret` 指令 **0 条**、函数序言 0 条、没有一页 ARM64 合法率 >55% ⇒ 代码是密文。
- 库内自带 `AES_128/192/256`、`doCMacAes128`、`doAes128cbc`、`sha256_transform`、`pwdMd5_2Array`
  ⇒ 算法族确定是 **AES-128 + CMAC + SHA256/MD5**，只是密钥派生看不到。

已经能跑的自脱壳工具（免 root）：`ProbeActivity` 先 `System.loadLibrary` + 真调一次
`createWakeUpFrame()`（实测返回 7 字节，函数体确实执行了），再遍历 `/proc/self/maps` dump
可读段并按三重特征筛"像这个库"的段。实测 dump 到的 655360 字节库镜像仍是密文（`ret=0`）
⇒ 壳是按需解密/反调试，下一步要差分 dump 或 hook `mprotect`。

**推荐的下一步不是继续硬啃壳，而是黑盒 oracle**：把 `ProbeActivity` 补成可传参调用
`setSocG2 / createUserIdFrame / createPwdFrame / createCtrlCmdFrameWithUserInfo` 的预言机，
用 adb 喂任意 `uid / pwd / g2 / cmd`，拿回 hex；再离线用
`AES(key=MD5(pwd), IV=0)`、`AES(key=SHA256(pwd‖g2)[0:16])`、`AES-CBC(IV=g2)` 等假设比对。
命中即可在 ESP32 上用 mbedTLS 复刻，完全不用读懂壳件。

---

## 13. 2026-12-10：协议解析闭环（原生 so 反汇编 + 实机自检）

### 13.1 KA 应答里的 g2 —— 偏移定案，不用再猜

`BtJniUtils.parseG2` = `_Z7parseG2Phm` @ `0x3ef28`（libJniBtLib.so，ARM64）：

```
if (!p) return -1;                       // "parseG2 recvDataInfo == NULL"
if (p[0] != 0x20) return -1;             // 类型码必须是 KA 应答 0x20
*(uint16*)(p+1) = 0;                     // 原生会先清零 p[1..2]
if (len < 5) return -1;
g2 = (p[3] << 8) | p[4];                 // ★ 大端 16 位，偏移 3..4
if (g2 == 0) return 0;                   // 原生判非法
return g2;
```

`parseVerifyCode` = `_Z15parseVerifyCodePhm`：`verify = BE32(p[5..8])`；
`payload[9]` 是 status，`BleAuthSession` 只要 `0` 或 `0xFF`，其它直接判失败。

实机日志对照（capture/2026-12-09/diag.txt:1154）：

```
· KA 应答 g2=17178 verify=84457640 len=16
```

→ 17178 = 0x431A，说明车机回的 16B payload 是**明文**（不是用 g2 自己加密的，
否则 parseG2 不可能读出常数），加密只在手机→车机方向。

### 13.2 车机应答类型码（原生 getBtResponseCode* 常量）

| 函数 | 值 | 含义 |
|---|---|---|
| `getBtResponseCodeKA` | `0x20` | KA 应答（带 g2 / verify） |
| `getBtResponseCodeVersion` | `0x22` | 版本应答，`parseVersion` 要求 `payload[1] == 1` |
| `getBtResponseCodeBtKeyUserInfo` | `0x21` | 用户鉴权应答 |
| `getBtReqCodePwdCheck` | `0xE2` | 鉴权应答的 ctrl（`parseRespCtrlCodeResult` = `payload[1]`） |
| `parseUserAuthResult` | — | 通过判据看 `payload[2]`（日志里打的就是 `recvDataInfo[2]`） |
| `getBtResponseCodeCtrlCmd` | `0x24` | 控车应答 |

### 13.3 广播过滤（不滤就会连错设备）

车机广播 raw（仓库注释里的实测值）：

```
02 01 06 | 11 06 9ECA DC24 0EE5 A9E0 4F54 5541 2044 5942 | 07 FF D3 54 DA 57 FA AD
                └ 128b UUID 42594420-4155-544F-E0A9-E50E24DCCA9E（空中是小端）        └ 厂商数据 6B = 车身身份
```

ESP32 侧 `adv_is_byd()` 只认三种标记：上面这 16 字节 UUID、16 位 `0x3008`（新车机
`00003008-427D-…`）、名字里含 `BYD`。实测未过滤时板子会去连第一个路过的设备
（24:E8:CE:… 之类），连上必然找不到服务，然后进死循环。

### 13.4 板端自检通过

`byd_crypto_selftest()` 现在在 `app_main()` 里上电就跑，串口输出：

```
I (373) byd: crypto selftest PASS（uid/pwd/ctrl 全向量一致）
```

四条向量（pwd / uid / ctrl#1 / ctrl#2）与 App 内黑盒 oracle 逐字节相同；
同一套算法在 PC 上再用 `re/verify_algo.py` 跑一遍也能复现，
所以「种子 / TEA / CRC / 组帧」这条链不用再回 App 验证。

### 13.5 还差的只有车那一步

1. 板子放到车里（或车通电、钥匙在感应区），串口会打出 `命中 车机 xx:xx:… adv=…`；
2. 唤醒①→② → 版本帧（等 0x22，ver=1）→ KA 帧（等 0x20，读 g2）→ uid 帧 → pwd 帧（等 0x21，`ctrl=0xE2` 且 `payload[2]==1`）；
3. pwd 帧通过后自动发 0xE7 车况查询，回 0x3D 就是老钥匙链路全通；
4. 再往下 `byd_send_cmd(0x05)` 之类就是控车（加密控车帧，counter 从 1 自增）。

⚠ 版本帧 / KA 帧眼下用的是 2026-12-09 抓到的常量，里面那 13B/nonce 是否跟车机
每次会话都不同还没验证；如果车机对老常量不应答，就只能在车里重抓一次
（`adb logcat | grep -E "版本帧|KA 帧"`）再填 `frame_profile.h`。

## 14. 一键编译 / 烧写

```powershell
# 仓库根 C:\Users\Liu\Documents\DSH\bydesp 下：
powershell -NoProfile -ExecutionPolicy Bypass -File byd-legacy-esp32\tools\build_flash.ps1 -Flash -Port COM5
```

脚本把踩过的坑都封进去了：TEMP/TMP 重定向、短路径 C++ 头 `C:\bydcxx`
（工具链原始长路径下 `bits/c++allocator.h` 打不开）、`IDF_SKIP_CHECK_SUBMODULES=1`、
关 component manager、riscv32/cmake/ninja 路径。

烧完串口第一行就该是：

```
I (373) byd: crypto selftest PASS（uid/pwd/ctrl 全向量一致）
```

## 15. 两个开关

| 宏 | 位置 | 作用 |
|---|---|---|
| `BYD_ADV_DUMP` | `main/main.c` 顶部 | 1 = 把空口每条广播都打日志（找车/确认车机广播时开，装车后置 0 省日志） |
| `BYD_G2_OVERRIDE` | `main/frame_profile.h` | 0 = 从 KA 应答解析 g2；已知 g2 时可写死排障 |

## 16. 板载 WebUI（车里没电脑时唯一的操作入口）

板子自己开 WiFi 热点，手机连上就能看状态、读日志、点控车。

| 项 | 值 |
|---|---|
| SSID | `BYD-KEY-XXXX`（XXXX = AP MAC 后 2 字节，本次板子是 `BYD-KEY-A555`） |
| 密码 | `bydkey1234` |
| 地址 | `http://192.168.4.1/`（Android/iOS 会自动弹强制门户，直接进控制台） |

### 用法

1. 手机 WiFi 里连 `BYD-KEY-xxxx`；
2. 系统提示「此网络无互联网」→ 选**保持连接/继续使用**（板子没有外网，就是要它断网）；
3. 浏览器会自动弹控制台；没弹就手输 `192.168.4.1`。

### 页面能做什么

- 状态：链路状态机（SCAN/CONNECT/DISCOVER/AUTH/READY/FAIL）、车机 MAC、RSSI、g2、seed、
  服务/特征 handle、TX/RX 计数、空闲堆、最近一帧回包、失败原因；
- 控车：解锁 `05` / 锁车 `07` / 空调开 `06` / 空调关 `08` / 后备箱 `1A` / 车况 `E7`
  （只有 READY 才受理，未 READY 会弹提示）；
- 链路：断开重扫（任何阶段都能打断，等待应答期间也能打断）；
- 凭据：运行时改 `uid11` / `pwd14`（28 hex）/ `g2` 手动覆盖，改完不用重新烧固件；
- 日志：和串口同一份，48 行环形缓冲，1 秒增量拉取。

### HTTP 接口（也能用 curl / 脚本打）

```
GET  /                 内嵌页面
GET  /api/status       状态 JSON
GET  /api/log?from=N   增量日志 {"next":M,"lines":[...]}
POST /api/scan         断开重扫
POST /api/cmd?c=05     控车（c 是十六进制命令码，E7 = 车况查询）
GET  /api/config?uid=..&pwd=..&g2=..   凭据/g2（pwd 为 28 个 hex 字符）
GET  /*                其余路径 → 302 首页（强制门户用）
```

### 上线时串口会看到什么

```
I (625) webui: AP 已启动
W (635) webui: WiFi 热点已开：SSID=BYD-KEY-A555 密码=bydkey1234 → http://192.168.4.1/
I (645) webui: httpd 就绪：8 条路由
I (5895) webui: 自测 GET /api/status → 227 字节: {"state":1,"stateName":"SCAN",...}
I (5925) webui: 自测 GET /api/log → 1892 字节: {...}
I (6145) webui: 自测 POST /api/scan → {"ok":true,"msg":"3 秒内重来"}
W (...) webui: 手机连上热点 5a:cf:f6:ff:8d:fe
```

自测是板子**自己请求自己**（lwip 回环，不占射频），所以即使现场没有手机/电脑，
看串口这一行就知道 httpd + 全部接口是活的。

### 为什么扫描参数被改小了（重要）

C3 只有一根 2.4G 天线，BLE 和 WiFi 是硬抢空口：
- 原来的扫描 60ms/30ms（50% 占空比）会把 AP 的 beacon 挤掉 —— 实测手机连得上热点，
  但**扫描发现不到 AP**（电脑 `netsh wlan show networks` 里根本没有 `BYD-KEY-*`）；
- 现在 `itvl=0x0A00 / window=0x0010`（1.28s/10ms，≈0.8%），热点立刻可见、能连上，
  代价是发现车机慢几秒（车机广播间隔未知，重复扫总能命中）。

配网/看页面时若嫌 BLE 抢空口，就让板子停在 READY 或 IDLE（READY 后不再扫描）。
连接建立后 BLE 用 30~50ms 连接间隔，WiFi 偶尔卡一下是正常的。

### 相关开关（`main/webui.c` 顶部）

| 宏 | 默认 | 作用 |
|---|---|---|
| `WEBUI_SSID_PREFIX` | `BYD-KEY` | 热点名前缀 |
| `WEBUI_PASS` | `bydkey1234` | 热点密码（至少 8 位） |
| `WEBUI_SELFTEST` | 1 | 启动后自测一遍并把结果打串口；确认没问题可置 0 |

⚠ 凭据/g2 都只在 RAM，断电就回到 `frame_profile.h` 里的编译期默认值。

### 分区表也跟着变了

WebUI + WiFi + httpd 一起编进去，固件从 0.8MB 涨到 **1.14MB**，原来的 1MB `factory`
分区放不下，所以改成自带分区表 `partitions.csv`（4MB flash → app 3MB）：
`ninja` 报 `app partition is too small` 就是这一处，改完记得 `write_flash` 时带
`--flash_size 4MB`（`tools/build_flash.ps1` 已经写死）。

### 车上取证：一键导出日志

日志页上有 **「导出日志文件（发我看这个）」** 按钮 → `GET /api/log.txt`，
浏览器直接存成 `byd-log.txt`（120 行环形缓冲，纯文本）。

凭据（`uid11` / `pwd14`）和 `g2` 覆盖值现在存 **NVS**（`nvs` 分区，namespace `byd`）：
WebUI 里改一次，板子来回插拔/断电都还在；要恢复头文件默认值就重新烧一次固件
（`write_flash` 不会擦 nvs；要擦用 `esptool erase_region 0x9000 0x6000`）。
⚠ NVS 里是明文凭据，板子等于钥匙，别外借。

## 17. 本车凭据（2026-12-10 从 App 里读出来）

`EncryptedSharedPreferences`（AES256-SIV/GCM + Android Keystore）没法从 xml 直接解，
日志也只打 `pwd=28字符`。取法：给 `ProbeActivity` 加 `op=creds` 分支 →
gradle `assembleRelease` → `apksigner`（`byd-debug.jks` / `pass:android` / 别名 `byd`）→
`adb install -r`（覆盖安装，prefs 不丢）→

```
adb shell am start -n com.qinl.car.pub/.ProbeActivity --es op creds
adb logcat -d -s BYDORACLE:V
```

读出：

| 项 | 值 |
|---|---|
| `ble_watch_pwd`（pwd14） | `18A363CA8CB15D5708C348656673` |
| `ble_watch_phone`（uid11） | `13586340306` |
| 车机真身 MAC | `F0:5E:CD:43:71:51` |
| 车代际 / 家族 | `3` / `legacy`（老钥匙） |
| VIN | `LGXC74C41N0012196`（宋PLUS DM-i） |

⚠ 这等于实体钥匙，别外传。

## 18. 关键结论：真机帧不是只用 f(g2)

拿真凭据 + `g2=17178` 算出来的口令帧，和真机 `diag.txt` 里抓到的不一样：

```
我们算 5bb5508b2d5d1a0f40af5d4f0ae0825ddaaaf5fa
真机   5bb5a2af1247f7bff5cba0cbcee2d0cd0e9af5fa   ✗
```

⇒ native 的 `createKaFrame` 除了 g2 还掺了会话随机量，KA 之后种子的**前 12 字节**
被改写成会话密钥；我之前的 oracle 只做了 `setSocG2`（没走 KA），所以才一直是常数。
**自造的 uid/pwd 帧在实车上必然对不上，除非把 `createKaFrame` 逆完。**

### 应急通道：重放

`frame_profile.h` 里存了 2026-12-09 同一轮的 `KA / uid / pwd` 三条帧；
`byd_auth()` 失败后自动 `byd_replay_auth()` 原样重发。同一轮帧在车机侧自洽，
若车机没有时效/重放保护就能过认证（控车仍需正常种子）。

### 还要做的

1. 逆 `_Z13createKaFrameiiiPhm` / `_Z21createKaFrameWithAuthiiihPhm` +
   `_ZN7KaUtils8transFunEtPh` + `createRandomNum` / `quickPowerMod`（13B 公钥 = DH 模幂）；
2. 把会话密钥派生接进 `byd_crypto.c`，`byd_seed_from_g2` 之外再加一层
   `byd_seed_after_ka(ka_frame, g2)`；
3. 之后控车帧才有意义。

## 19. 实车实测结论（2026-12-10 04:0x，宋PLUS DM-i）

导出的 WebUI 日志（`Download/DLManager/byd-log.txt`）关键段：

```
命中 F0:5E:CD:43:71:51 rssi=-71 adv=31B ...        ← 真身匹配成功
连接中 rc=0
BYD 服务 handle 26..65535
SEND val=28 props=0x0c / RECV val=31 props=0x10 / CCCD handle=32
>> 版本帧 5aa5d1014aec... rc=0
<< 车机 type=22 01 → 版本应答 ver=1                 ← 版本帧有效
>> KA帧   5aa5d058a3a7... rc=0
<< 车机 type=20 00 00 14 → KA 应答 g2=5349 verify=0508B8A8
E 口令帧后没有 0x21 鉴权应答
```

### 19.1 为什么重放必败（实测数据）

同一条 KA 帧连发三次，车机回的 g2 分别是 **5349 / 4856 / 5722**——每次都不一样。
说明车机在 KA 时用**自己随机生成的私钥**算共享密钥，所以 12-09 那批旧帧的密钥永远对不上，
车机解不开口令帧、自然不回 0x21。**重放通道在真车上不成立**，可以删掉这条念想。

### 19.2 版本帧 / KA 帧是明文 + CRC8（重要）

```
crc8(帧[0:2] + 块[0:15]) == 帧[17]     ← 12-09 的 KA 帧实测 = 0x86 ✓
```

`KaUtils::transFun` 只是把 16 位写成 2 字节大端（不是加密），
所以这两类帧既能读也能自己造。

`_Z13createKaFrameiiiPhm`（0x3ec88）结构：

```
buf[0..1]=5A A5  buf[2]=D0
buf[3],[4]    = 随机
buf[5..6]     = 参数1（16 位大端）
buf[7],[8]    = 随机
buf[9..10]    = 参数2
buf[11],[12]  = 随机
buf[13..14]   = 参数3
buf[15..16]   = FF FF
buf[17]=CRC8  buf[18..19]=F5 FA
```

12-09 那条解出来是 `参数1=0xA7D1 参数2=0x4F2D 参数3=0x3B21`，每次调用三个参数都变
（私钥随机）→ 是 DH 的三个 16 位数（p/g/P 的某种安排）。

### 19.3 DH 参数就在 .data 里

| 符号 | 模块内偏移 | 大小 |
|---|---|---|
| `mP1` | 0xb4650 | 4 |
| `mP2` | 0xb4654 | 4 |
| `mR`（私钥随机数） | 0xb4658 | 4 |
| `mG1` | 0xb465c | 4 |
| `mK1` | 0xb4660 | 4 |
| `mG2`（车机 g2） | 0xb4664 | 4 |
| `mKeys` | 0xb4668 | 16 |
| `sessionKey` | 0xb468c | 16 |

so 从 `base.apk` 直接 mmap（不再是 rwxp/base.apk 那种映射），运行时基址需要按
"段起址 − 段 offset"算；`lib_base_guess()` 已按 mP1/mP2 落 16 位范围做候选判定，
但当前 5 个候选都没命中 —— 说明偏移或段布局还要再校正（下一步）。

### 19.4 下一步（唯一路径）

1. 拿到 `mP1/mP2/mG1`（常数）+ `mR`（每次随机）→ 自己生成 KA 帧和 `K = g2^mR mod P`；
2. 反汇编 `setSocG2`（符号表这次只恢复 1226 条，之前是 1468，需要修 find_symbols 的哈希解析）
   得到 `K → sessionKey(16B)` 的派生；
3. `byd_crypto.c` 里把 `byd_seed_from_g2()` 换成 `byd_seed_from_ka(私钥, g2)`；
4. 之后 uid/pwd/控车帧才能全部自造。

在 1-3 完成之前，板子只能做到「连上、认出车、拿到 g2」这一步。

## 20. 绕过 DH：`g2 → 帧` 查表（2026-12-10 04:3x）

### 20.1 为什么不能算，只能查

- 真机 KA 之后，`sessionKey` 的**全部 16 字节**都由会话密钥派生，不是 `[常量×3, f(g2)]`；
- 用 12-09 的两条真机帧（已知 uid11/pwd14 明文）暴力 65536 个 K，一个都不命中
  → `seed = f(K)` 这条路彻底否掉；
- `setSocG2` 的符号被 strip，`mP1/mP2/mR` 那组全局在实机里全是 0（是 OBD/DK 路径用的），
  运行时也读不到种子（内存里搜 `69 22 DE 36` 全模块未命中，种子是临时算出来的）。

⇒ 既然算不出来，就让 App 把答案算好写进一张表。板子只发**同一条 KA 帧**，
拿车机回的 g2 去查表，完全不需要知道 sessionKey 是怎么来的。

### 20.2 表怎么来

```bash
adb shell am start -n com.qinl.car.pub/.ProbeActivity --es op gentable
# → /sdcard/Android/data/com.qinl.car.pub/files/bydtab.bin
adb pull /sdcard/Android/data/com.qinl.car.pub/files/bydtab.bin
```

一次 `createKaFrame()` 固定私钥 a（实测同一进程首个 KA 帧永远相同——`rand()` 没播种），
然后对 0..65535 每个 g2 生成 uid/pwd 帧，**耗时 558ms**，产出 **2,097,216 字节**：

```
0x00  "BYDTAB1"      7B
0x08  KA 帧          20B   ← 板子必须原样发这一条
0x1C  uid11          11B
0x28  pwd14          14B
0x40  65536 × 32B    [pwd 块 16B][uid 块 16B]（已去掉帧头 5B B5 与尾 F5 FA）
```

### 20.3 分区与固件

```
partitions.csv:
  factory  app   0x10000  0x140000   (1.25MB，固件 1.19MB)
  bydtab   data  0x150000 0x210000   (2.06MB，表)
```

`byd_table.c` 读分区头校验魔数、`byd_auth()` 从表里取 g2 对应的两块，
用 `wrap_block()` 补 `5B B5 … F5 FA` 直接发。串口自检（对 g2=5349）：

```
I bydtab: 查表就绪：分区 bydtab @0x150000 大小 2162688，KA=5aa5d03b…
I byd:    用表里的凭据 uid=13586340306 pwd=…6673
I byd:    表自检 g2=5349 uid=5bb575f49670d586aeca9978918847981a36f5fa
                        pwd=5bb57d1406199bcd1b1879665c372f1886f3f5fa
```

与 `bydtab.bin` 里 g2=5349 的记录完全一致 ⇒ 查表链路正确。

### 20.4 待验证 / 风险

1. **车机对固定 KA 帧有长期重放保护吗？** 实测同一条 KA 帧连发三次都应答（g2 各异），
   但"隔天再用"没测过；若有保护，就得重跑 `gentable`（表随私钥 a 一起换）；
2. **控车帧还不行**：`createCtrlCmdFrameWithUserInfo` 依赖 `counter`（会话内自增），
   维度是 (g2 × counter × cmd)，表放不下，仍需公式；
3. 认证若通过，`0xE7` 车况查询是明文帧，应该直接可用。

## 21. 真破解：KA 之后的种子结构（2026-12-10 11:0x，实车全通）

### 21.1 结论

```
seed(16B) = [ w0(g2), W1, W2, A3(g2) ]
              ↑256KB表  ↑只随KA私钥  ↑仿射(16条基向量)
```

- **W1 / W2**：同一把 KA 私钥恒定（`rand()` 未播种，同进程首个 KA 帧永远相同）；
- **A3(g2)**：纯仿射，基向量就是 CRC32 表的行（`0x77073096, 0xEE0E612C, …`），
  21 个采样点（含随机抽查）全部验证通过；
- **w0(g2)**：非线性，只能存表（65536 × 4B = 256KB）。

**离线铁证**：用 `/tmp/bydseed.bin` 复现真车那条口令块
`g2=24373 → seed 2c1a84cc e6dda1e8 91061b25 4797492a → 块 f8eb9cda98cdc710adb38cbd1e5cce47`
与车上日志**逐字节一致**。

### 21.2 怎么挖出来的

内存里种子是**固定地址的 16 字节**，但值随 g2 变、搜不到。
于是改成**验证式扫描**：把每个 16 字节窗口当种子代入 `transform16`，
用已知明文/密文比对 —— 命中即真种子（不依赖种子具体值）。
Java 侧实现在 `ProbeActivity.huntSeed()/scanSeedAddr()`，
`setSocG2(g)` 后立刻扫，每次约 2 秒（300MB 上限）。

### 21.3 表格式（BYDSEED1，262272 字节）

```
0x00 "BYDSEED1"  8B
0x08 KA 帧       20B   ← 板子必须原样发这一条（W1/W2 与它绑定）
0x1C W1  LE32 / 0x20 W2 LE32 / 0x24 C3 LE32
0x28 basis[16]   LE32 × 16
0x80 w0[65536]   LE32
```

生成：`adb shell am start -n com.qinl.car.pub/.ProbeActivity --es op gentable2`
（约 1.2 秒）→ `adb pull /sdcard/Android/data/com.qinl.car.pub/files/bydseed.bin`
烧写：`esptool write_flash 0x150000 bydseed.bin`（分区 `bydtab`，2.06MB 够放）

### 21.4 实车结果（2026-12-10 11:08，宋PLUS DM-i）

```
W (95226) 鉴权应答 ctrl=e2 pass=1 → PASS 老钥匙认证通过
I (106266) 控车回执 cmd=05 result=01 → 成功     解锁
I (124486) 控车回执 cmd=07 result=01 → 成功     锁车
I (130226) 控车回执 cmd=05 result=01 → 成功     解锁
I (146526) 控车回执 cmd=06 result=01 → 成功     空调开
I (154266) 控车回执 cmd=08 result=01 → 成功     空调关
I (161526) 控车回执 cmd=1a result=01 → 成功     后备箱
```

**六个命令全部被车机接受** ⇒ 老钥匙蓝牙控车已完整复刻。

### 21.5 遗留：车况查询（0xE7）

真帧由 `BtJniUtils.createVehicleStatusInquiryFrame(byte)` 生成，20B 且**是加密的**
（`5bb5 939e5f6b…f5fa`，op 不同密文不同）。

已经排除：
- 不是 session seed（`seed(17178)` 代入解不出，回加密自检通过说明逆变换本身没错）；
- 不是 so 里的 16 字节常量（117627 个候选窗口全扫过）；
- 明文形态也不是 `E7 01 00 xx 00…crc8` 的简单排列。

⇒ 用的是**另一把运行时密钥**，需要继续逆向 `createVehicleStatusInquiryFrame`
（符号已被 strip，得靠引用扫描 + 内存验证定位）。
控车不受影响。

## 22. 车况查询（0xE7）为什么做不了 —— 实测结论

### 22.1 真帧是从哪来的

```kotlin
// BleDirectSession.kt:3145
val op = BtJniUtils.getOperationTypeCarConditionInquiry()   // = 1
val fr = BtJniUtils.createVehicleStatusInquiryFrame(op)     // 20B，加密
```

我们原先手搓的 `bpf_inquiry()`（明文 `E7 01 00 seq … crc32`）**根本不是这个格式**，
所以车上三次都被车机忽略。

### 22.2 三个硬约束（全部实测）

1. **加密**：同一 g2 下 `op=0..3` 密文完全不同 ⇒ 是分组密码（transform16 那一套）。
2. **独立密钥**：用 session seed 解不出来；把 seed 的 4 个字做 24 种排列 × 大小端都不行；
   so 的 rw 段（40KB）和 rodata/text（640KB）逐 4 字节扫过，没有一把能解出 `E7 01` 的钥匙。
3. **进程级自增计数器**：同一 g2 连续调用，密文分别是
   `00031815…` / `b7d79be0…` / `b83a6b4f…`，**每次都变**；
   只有「进程里第一次调用」固定为 `00031815…`。

### 22.3 为什么查表也救不了

查表要求「同一 g2 → 固定帧」。但 counter 是进程内单调递增的，
App 生成 65536 条表的过程中 counter 已经跑到 6 万多，
板子那边无论怎么发都对不上那一次的 counter。

试图找重置点也失败：`setBluetoothVersion(3)` 之后库里所有 create* 全部返回 `null`
（它把内部状态标志打成错误态），`createAppRndFrame/createVersionFrame/createKaFrame/createWakeUpFrame`
都恢复不了。

### 22.4 要拿到它需要什么

- **有 root 的手机 + Frida**：hook `createVehicleStatusInquiryFrame`，直接读 counter 全局和 key；
- 或者对 so 做更深的反汇编：`createVehicleStatusInquiryFrame` 的符号被 strip，
  只能靠「引用 `Java_..._createVehicleStatusInquiryFrame` 字符串的代码」去定位
  （字符串在 `0xca3b`，是完整 JNI 名，说明函数仍按命名约定编译，只是没进 dynsym）。

### 22.5 现状

WebUI 里的「车况查询」按钮已置灰标注「暂不可用」。
**控车（05/07/06/08/1A）不受影响，全部 result=01。**
