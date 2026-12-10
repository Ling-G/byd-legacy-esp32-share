// 凭据与协议常量 —— 全部只改这一个文件就能装车。
// ⚠ uid11 / pwd14 是这台车认的钥匙凭据，等同实体钥匙，别外传。
#pragma once
#include <stdint.h>
#include "byd_frames.h"

/* ── 1. 凭据 ─────────────────────────────────────────────────────────────── */
// uid11 = 车机认的「车主手机号」前 11 位（官方 pickUid11 口径）。
// ⚠ 不是 superId / identifier 切片：仓库实测那一路车机恒回 code=40。
// 本车真值来自 App 的 ble_watch_phone（2026-12-10 从 EncryptedSharedPreferences 读出）
#define BYD_UID11   "13800138000"

// pwd14 = 云端下发的 blueToothPassword 前 14 字节（hex，28 个字符）。
// 本车真值来自 App 的 ble_watch_pwd（同一把，设备级固定）
#define BYD_PWD14_HEX  "0123456789ABCDEF0123456789AB"

/* ── 2. 协议常量帧 ─────────────────────────────────────────────────────────
   唤醒帧已经是确定字节：`5a a5 d5 00 00 f5 fa`（7B，无载荷无 CRC）。

   版本帧 / KA 帧由原厂 so 生成，仓库里没有字节；跑一次 App（本机已装 3.26.171）
   连上车机后，logcat 里会出现：
       I/BleAuthSession: 版本帧 len=.. hex=....
       I/BleAuthSession: KA 帧 len=.. hex=....
   把 hex 按字节填进下面两个数组（长度按实际来，可能 7B 短帧也可能 20B）。
   ⚠ 头是 5a a5 / 5b b5（手机→车机）；车机回包才是 a5 5a，别搞反。 */
static const uint8_t BYD_FRAME_WAKE[] = {0x5a, 0xa5, 0xd5, 0x00, 0x00, 0xf5, 0xfa};

/* ⚠ 分享版已脱敏：下面三条帧的载荷置零，必须填你自己的。
   抓法：把 App 连上车机一次，logcat 里 grep "版本帧"/"KA 帧"，按字节抄进来。
   注：正常运行时 BYD_FRAME_KA 用不到 —— 固件发的是 bydseed.bin 头 0x08 那条
   （KA 帧必须和种子表里的 W1/W2 绑定，否则认证过不了）。 */
static const uint8_t BYD_FRAME_VERSION[] = {
    0x5a,0xa5,0xd1,0x01,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xf5,0xfa
};
static const uint8_t BYD_FRAME_KA[] = {
    0x5a,0xa5,0xd0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xf5,0xfa
};

/* ── 3. 重放认证（应急通道） ────────────────────────────────────────────
   真机 KA 之后种子的前 12 字节会被会话密钥改写（真机口令帧用 f(g2) 解不出来，
   说明 native 的 createKaFrame 还掺了会话随机量）。在把 createKaFrame 逆完之前，
   先用 2026-12-09 那次完整会话抓到的三条帧原样重放 —— 同一轮的 KA/uid/pwd 是自洽的，
   车机若没有重放保护就能直接过认证。顺序：KA → 60ms → uid → 60ms → pwd。 */
static const uint8_t BYD_REPLAY_KA[] = {
    /* ⚠ 分享版已脱敏（原为 2026-12-09 实机会话抓到的真实 KA 帧） */
    0x5a,0xa5,0xd0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xf5,0xfa
};
static const uint8_t BYD_REPLAY_UID[] = {
    0x5b,0xb5,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xf5,0xfa
};
static const uint8_t BYD_REPLAY_PWD[] = {
    0x5b,0xb5,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xf5,0xfa
};

/* ── 4. 时序（对齐仓库 BleAuthSession 3.26.26 的实测节奏） ──────────────── */
#define BYD_GAP_MS            60    /* 应答 → 下一帧 */
#define BYD_WAKE_GAP_MS       200   /* 唤醒① → ② */
#define BYD_WAKE_TO_VER_MS    200   /* 唤醒② → 版本帧 */
#define BYD_VER_TO_KA_MS      60    /* 版本应答 → KA */
#define BYD_KA_TO_UID_MS      60    /* KA 应答 → 用户ID */
#define BYD_UID_TO_PWD_MS     60    /* 用户ID → 口令帧 */
#define BYD_STEP_TIMEOUT_MS   3000  /* 单帧应答超时（原厂值） */
#define BYD_WRITE_GAP_MS      40    /* 相邻 ATT 写间隔（NO_RESPONSE 不保证回调） */

/* ── 5. 车控码（raw cmd） ──────────────────────────────────────────────── */
#define BYD_CMD_UNLOCK        0x05
#define BYD_CMD_LOCK          0x07
#define BYD_CMD_AC_ON         0x06
#define BYD_CMD_AC_OFF        0x08
#define BYD_CMD_ENGINE_START  0x02
#define BYD_CMD_ENGINE_OFF    0x09
#define BYD_CMD_TRUNK_OPEN    0x1A
#define BYD_CMD_WINDOW_UP     0x0B

/* 车机应答类型码（仓库实测口径） */
#define BYD_RSP_CTRL_CMD      0x24   /* 控车应答：payload[1]=0xE5 [2]=cmd [3]=result */
#define BYD_RSP_CONDITION     0x3D   /* 车况状态帧 */
#define BYD_RSP_USER_INFO     0x21   /* 老钥匙用户鉴权应答（Pwd 帧之后） */
/* 联调：已知 g2 时可直接写死（0 = 从 KA 应答解析） */
#define BYD_G2_OVERRIDE 0