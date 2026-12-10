# ESP32 复刻 BYD「老钥匙（Legacy）」BLE 控车

板子（ESP32-C3）自己完成扫描 → 连接 → 认证 → 控车，不需要手机 App。
协议由原厂 `libJniBtLib.so` 反汇编 + 实车对拍还原。

## 1. 状态

| 项目 | 结果 |
|---|---|
| 握手认证（0x21 应答 `pass=1`） | 实车通过 |
| 控车 `05` 解锁 / `07` 锁车 | 实车 `result=01` |
| 控车 `06` 空调开 / `08` 空调关 | 实车 `result=01` |
| 控车 `1A` 后备箱 | 实车 `result=01` |
| 车况查询 `E7` | 未打通，原因见第 10 节 |

测试车：宋 PLUS DM-i。凭据由 App 的 `EncryptedSharedPreferences` 读出（见第 8 节）。

---

## 2. 空口

| 项 | 值 |
|---|---|
| 广播 | BLE 1M legacy，20B 帧，`5A A5` / `5B B5` 开头 |
| 角色 | 手机（板子）做 central |
| 服务 | `42594420-4155-544F-E0A9-E50E24DCCA9E` |
| 写特征 | `42590002` |
| 通知特征 | `42590003`（CCCD `2902`） |
| 帧头方向 | 手机→车机 `5B B5` / 车机→手机 `A5 5A` |

广播过滤必须按车机 MAC 匹配，否则会连到广播附近的其他 BYD 设备。

---

## 3. 握手时序

```
唤醒①  →200ms→ 唤醒② →200ms→ 版本帧 →60ms→ KA 帧 →60ms→ 用户ID帧 →60ms→ 口令帧
```

每步等应答，超时 3s（原厂值）。相邻 ATT 写间隔 40ms。

应答类型码：

| 码 | 含义 |
|---|---|
| `0x20` | 版本应答 |
| `0x22` | KA 应答（含 g2 / verify） |
| `0x21` | 用户信息鉴权应答（`pass=1` 即过） |
| `0x24` | 控车应答（`payload[1]=E5`、`[2]=cmd`、`[3]=result`） |
| `0x3D` | 车况状态帧 |

---

## 4. 帧格式

```
20 字节 = 2B 头(5A A5 / 5B B5) + 16B 块 + F5 FA
唤醒帧例外：7 字节 5A A5 D5 00 00 F5 FA
```

**CRC8**：poly `0x07`，覆盖 **17 字节** = `frame[0..2]`（含 2B 头 + 类型字节）+ `block[0..15]`，
结果放在 `frame[17]`。

**加密**：所有 `5B B5` 帧必须加密后再发；明文帧车机直接忽略。

**两个例外**：版本帧、KA 帧是**明文 + CRC8**，内容可读（DH 参数就在里面）。

---

## 5. 加密（transform16）

```
v0 = ~BE(block[0:4])
v1 = ~BE(block[4:8])
(v0,v1) = TEA4(v0, v1, key)          // 4 轮，delta 0x9E3779B9
w0 = v0 ^ BE(block[8:12])
w1 = v1 ^ BE(block[12:16])
(w0,w1) = TEA4(w0, w1, key)
out = BE(v0) || BE(v1) || BE(w0) || BE(w1)
```

`key` = 16 字节会话种子。三个明文块（uid / pwd / ctrl）都是 `type + payload + crc` 再走 transform16。

> 注意：4 轮 TEA 的密钥无法从明密文反推（MITM 约 2^64），所以种子只能"取"不能"算"。

---

## 6. 种子（核心）

```
seed(16B) = [ w0(g2), W1, W2, A3(g2) ]
              ↑查表    ↑随私钥恒定  ↑GF(2) 仿射
```

- **W1 / W2**：对同一把 KA 私钥恒定。App 的 `rand()` 未播种，同进程首个 KA 帧固定，
  所以私钥实际是常量 —— 换车或重装 App 才会变。
- **A3(g2)**：纯仿射，16 条基向量（`basis[0] = 0x77073096`，就是 CRC32 表的首项）。
  任意 g2 的 A3 都能用基向量 XOR 出来。
- **w0(g2)**：非线性，只能存表（65536 × 4B = 256KB）。

### 怎么把种子"取"出来

种子在内存里是固定地址的 16 字节，但值随 g2 变、直接搜不到。做法是**验证式扫描**：
把内存里每个 16 字节窗口当 key 代入 `transform16()`，用已知明文/密文比对，
命中即为真种子。这招不依赖种子具体值，比找符号或搜常量可靠。

### 表格式 `BYDSEED1`

| 偏移 | 内容 |
|---|---|
| `0x00` | magic `BYDSEED1`（8B） |
| `0x08` | KA 帧（20B，必须原样发出，W1/W2 与它绑定） |
| `0x1C` | `W1` LE32 |
| `0x20` | `W2` LE32 |
| `0x24` | `C3` LE32 |
| `0x28` | `basis[16]` LE32 |
| `0x80` | `w0[65536]` LE32 |

总大小 262272 字节，烧到分区 `bydtab`（`0x150000`）。

### 生成

```bash
adb shell am start -n com.qinl.car.pub/.ProbeActivity --es op gentable2
adb pull /sdcard/Android/data/com.qinl.car.pub/files/bydseed.bin
python -m esptool --chip esp32c3 -p COM5 -b 921600 write_flash 0x150000 bydseed.bin
```

---

## 7. 固件

| 分区 | 偏移 | 大小 |
|---|---|---|
| nvs | `0x9000` | `0x6000` |
| phy_init | `0xf000` | `0x1000` |
| factory | `0x10000` | `0x140000` |
| bydtab | `0x150000` | `0x210000`（放种子表） |

```bash
ninja -C build
python -m esptool --chip esp32c3 -p COM5 -b 921600 write_flash 0x10000 build/byd-legacy-esp32.bin
```

`partitions.csv` 必须是**纯 ASCII** —— `parttool` 用系统 locale 读 CSV，中文编码会直接崩。

开机自检应看到三条：

```
I byd: crypto selftest PASS
I bydtab: 种子表就绪 @0x150000
I byd: 种子表自检 g2=... seed=... pwd 帧=...
```

---

## 8. 凭据

改 `main/frame_profile.h` 一处即可：

```c
#define BYD_UID11      "手机号前 11 位"
#define BYD_PWD14_HEX  "blueToothPassword 前 14 字节(28 hex)"
```

来源：App 的 `EncryptedSharedPreferences` 里 `ble_watch_phone` / `ble_watch_pwd`。
没有 root 时，装一个 debuggable 包 + 一个读 prefs 的小 Activity 就能拿到。

> `uid` 不是 superId / identifier 切片 —— 那一路上车机恒回 `code=40`。

版本帧 / KA 帧也要填真值（`main/frame_profile.h` 的两个数组），抓法：
App 连一次车，`adb logcat | grep -E "版本帧|KA 帧"`，按字节抄。
运行时真正发的是种子表里那条 KA 帧，所以 `BYD_FRAME_KA` 只在没有表时才有意义。

---

## 9. 板载 WebUI

车里没电脑时唯一操作入口。板子开软 AP：

| 项 | 值 |
|---|---|
| SSID / 密码 | 见 `main/webui.c` 顶部（默认值**必须改**） |
| 地址 | `http://192.168.4.1/` |

| 接口 | 作用 |
|---|---|
| `GET /` | 控制页面（解锁/锁车/空调/后备箱 + 状态 + 日志） |
| `GET /cmd?c=05` | 发控车命令（`05/07/06/08/1A`） |
| `GET /status` | JSON 状态（车机、RSSI、认证、g2、TX/RX） |
| `GET /log` | 最近 120 行日志 |
| `GET /export` | 导出日志到手机 |

**BLE 扫描参数必须放宽**（`itvl 0x0A00 / window 0x0010`）：板子同时开 AP 时射频被分时，
用默认参数会扫不到车机。

日志里开机噪声（wifi/NimBLE/boot）不写进 NVS 尾巴，否则车上那次会话记录会被冲掉。

---

## 10. 车况查询（0xE7）为什么没打通

真帧由 `BtJniUtils.createVehicleStatusInquiryFrame(byte)` 生成，20B 且加密。三个硬约束：

1. **独立密钥**：session seed 解不出；seed 四个字的 24 种排列 × 大小端都不行；
   so 的 rw 段（40KB）和 rodata/text（640KB）逐 4 字节扫完，没有一把能解出 `E7 01`。
2. **进程级自增计数器**：同一 g2 连续调用，密文每次都变；只有"进程里第一次调用"固定。
3. 因此**查表也不成立** —— App 生成 65536 条表的过程中计数器已经跑远，板子对不上。

想找计数器重置点也失败：`setBluetoothVersion(3)` 之后库里所有 `create*` 全返回 `null`，
`createAppRndFrame/createVersionFrame/createKaFrame/createWakeUpFrame` 都恢复不了。

要拿到它需要 **root 手机 + Frida**（hook 那个函数直接读 counter 和 key），
或在 so 里顺着 `Java_..._createVehicleStatusInquiryFrame` 字符串的引用手工追。
**不影响控车。**

---

## 11. 坑清单

1. 车机只接受**一条** BLE 连接 —— 上车前把 App 强制停止。
2. 明文 `5B B5` 帧车机不理会，必须加密；反过来版本/KA 帧必须是明文 + CRC8。
3. CRC8 覆盖 **17 字节**（含 2B 头），不是 16；少了头两个字节全错。
4. `5B B5` / `A5 5A` 方向别搞反。
5. 控车帧带自增 seq，重发老帧会被当重放丢掉。
6. `partitions.csv` 必须纯 ASCII。
7. 板子开 AP 后 BLE 扫描参数要放宽，否则扫不到车机。
8. 分区改大后 `sdkconfig` 的 app 分区大小要同步，不然烧写报容量不足。
9. 种子表与 KA 帧绑定：换了 KA 帧（换车/重装 App）必须重新生成表，否则认证一直 `pass=0`。

---

## 12. 复现清单

1. 反编译 App，拿到 `libJniBtLib.so`；
2. 用 `re/` 里脚本定符号（`find_symbols.py` / `scan_refs2.py`）、拆算法（`transform.py` / `verify_algo.py`）；
3. 装 debugbable 包，跑 `ProbeActivity` 的 `gentable2` 生成 `bydseed.bin`；
4. 填 `frame_profile.h` 的 uid/pwd；
5. `ninja` + `esptool write_flash 0x10000` 和 `0x150000`；
6. 上车：车通电挂 P 挡、App 强制停止、板子上电、手机连板子 AP。
