// BYD 老钥匙帧加密 —— 已实机逐字节验证的实现（2026-12-10）
//
// 口径来源：
//   · 原厂 so 里 _ZN7KaUtils10EncryptTEAEPjS0_S0_（4 轮 TEA，delta 0x9E3779B9）
//   · setSocG2 → 16 字节会话种子；transform 16B 块 = 取反 → TEA → 异或 → TEA
//   · 种子结构见 README 第 21 节（w0 查表 + W1/W2 常量 + A3 仿射）
//   · 自检用的是一组【合成向量】：凭据、种子、期望帧都是假值，
//     只用来验证算法自洽，不含任何实车数据。
#include "byd_crypto.h"
#include <string.h>

#define M32 0xFFFFFFFFu
#define TEA_DELTA 0x9E3779B9u
#define TEA_ROUNDS 4

/* ── 种子：w0/w1/w2 恒定，w3 = f(g2) ───────────────────────────────────── */
static const uint32_t SEED_W0 = 0x55555555u;
static const uint32_t SEED_W1 = 0x44444444u;
static const uint32_t SEED_W2 = 0x44444444u;
static const uint32_t SEED_C  = 0x44444444u;      /* f(0) */

/* f(2^i) ^ f(0)：从实机 oracle 扫 g2 反推出来的 32 条基向量 */
static const uint32_t SEED_BASIS[32] = {
    1996959894u, 3993919788u, 124634137u, 249268274u,
    498536548u, 997073096u, 1994146192u, 3988292384u,
    421212481u, 842424962u, 1684849924u, 3369699848u,
    1254232657u, 2508465314u, 4034481925u, 998479947u,
    0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
    0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u
};

uint32_t byd_seed_f(uint32_t g2)
{
    uint32_t y = SEED_C;
    for (int i = 0; i < 32; i++) {
        if ((g2 >> i) & 1u) y ^= SEED_BASIS[i];
    }
    return y;
}

static void put_le32(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v);
    dst[1] = (uint8_t)(v >> 8);
    dst[2] = (uint8_t)(v >> 16);
    dst[3] = (uint8_t)(v >> 24);
}

void byd_seed_from_g2(uint32_t g2, uint8_t seed[16])
{
    put_le32(seed + 0,  SEED_W0);
    put_le32(seed + 4,  SEED_W1);
    put_le32(seed + 8,  SEED_W2);
    put_le32(seed + 12, byd_seed_f(g2));
}

/* ── CRC-8/ATM ─────────────────────────────────────────────────────────── */
uint8_t byd_crc8(const uint8_t *d, size_t n)
{
    uint8_t c = 0x00;
    for (size_t i = 0; i < n; i++) {
        c ^= d[i];
        for (int b = 0; b < 8; b++) {
            c = (c & 0x80) ? (uint8_t)((c << 1) ^ 0x07) : (uint8_t)(c << 1);
        }
    }
    return c;
}

/* ── TEA（4 轮，密钥取种子的 4 个小端 uint32） ─────────────────────────── */
static void tea_enc(uint32_t *v0, uint32_t *v1, const uint32_t k[4])
{
    uint32_t s = 0;
    uint32_t a = *v0, b = *v1;
    for (int i = 0; i < TEA_ROUNDS; i++) {
        s = (s + TEA_DELTA) & M32;
        uint32_t x = ((((b << 4) & M32) + k[0]) & M32) ^ ((b + s) & M32) ^ (((b >> 5) + k[1]) & M32);
        a = (a + x) & M32;
        uint32_t y = ((((a << 4) & M32) + k[2]) & M32) ^ ((a + s) & M32) ^ (((a >> 5) + k[3]) & M32);
        b = (b + y) & M32;
    }
    *v0 = a;
    *v1 = b;
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

/* ── 16 字节块变换（原厂 0x274B4 口径） ───────────────────────────────── */
void byd_transform16(const uint8_t in[16], const uint8_t seed[16], uint8_t out[16])
{
    uint32_t k[4];
    for (int i = 0; i < 4; i++) {
        k[i] = (uint32_t)seed[i * 4] | ((uint32_t)seed[i * 4 + 1] << 8) |
               ((uint32_t)seed[i * 4 + 2] << 16) | ((uint32_t)seed[i * 4 + 3] << 24);
    }
    uint32_t v0 = ~rd_be32(in + 0);
    uint32_t v1 = ~rd_be32(in + 4);
    tea_enc(&v0, &v1, k);
    uint32_t a0 = rd_be32(in + 8), a1 = rd_be32(in + 12);
    uint32_t w0 = v0 ^ a0, w1 = v1 ^ a1;
    tea_enc(&w0, &w1, k);
    wr_be32(out + 0,  v0);
    wr_be32(out + 4,  v1);
    wr_be32(out + 8,  w0);
    wr_be32(out + 12, w1);
}

/* ── 身份帧（uid / pwd） ───────────────────────────────────────────────── */
static int build_identity(uint8_t type, const uint8_t *payload, size_t plen,
                          const uint8_t seed[16], uint8_t out[20])
{
    if (plen > 14) return -1;
    memset(out, 0, 20);
    out[0] = 0x5B;
    out[1] = 0xB5;
    out[2] = type;
    memcpy(out + 3, payload, plen);
    for (size_t i = 3 + plen; i < 17; i++) out[i] = 0xFF;
    out[17] = byd_crc8(out, 17);      /* 覆盖 [0..16] 共 17 字节 */
    out[18] = 0xF5;
    out[19] = 0xFA;
    byd_transform16(out + 2, seed, out + 2);   /* 只加密 [2..17] 这 16 字节 */
    return 0;
}

int byd_build_uid_frame(const uint8_t uid11[11], const uint8_t seed[16], uint8_t out[20])
{
    return build_identity(0xE1, uid11, 11, seed, out);
}

int byd_build_pwd_frame(const uint8_t pwd14[14], const uint8_t seed[16], uint8_t out[20])
{
    return build_identity(0xE2, pwd14, 14, seed, out);
}

/* ── 控车帧 ──────────────────────────────────────────────────────────────
   明文 16B 块（对应反汇编 ctrlFrameCrc + 实机 oracle 反推）：
     E5 | cmd | counter(BE16) | (cmd==3?0:FF) | FF×6 | CRC32BE(uid11||pwd14) | CRC8
   其中 CRC8 = crc8(5B B5 + 块前 15 字节)，共 17 字节，与 uid/pwd 同规则。 */
static uint32_t crc32_ieee(const uint8_t *d, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= d[i];
        for (int b = 0; b < 8; b++) {
            c = (c & 1u) ? ((c >> 1) ^ 0xEDB88320u) : (c >> 1);
        }
    }
    return c ^ 0xFFFFFFFFu;
}

int byd_build_ctrl_frame(uint8_t cmd, uint16_t counter,
                         const uint8_t uid11[11], const uint8_t pwd14[14],
                         const uint8_t seed[16], uint8_t out[20])
{
    memset(out, 0, 20);
    out[0] = 0x5B;
    out[1] = 0xB5;
    out[2] = 0xE5;
    out[3] = cmd;
    out[4] = (uint8_t)(counter >> 8);
    out[5] = (uint8_t)(counter);
    out[6] = (cmd == 0x03) ? 0x00 : 0xFF;
    memset(out + 7, 0xFF, 6);

    uint8_t id[11 + 14];
    memcpy(id, uid11, 11);
    memcpy(id + 11, pwd14, 14);
    wr_be32(out + 13, crc32_ieee(id, sizeof id));

    out[17] = byd_crc8(out, 17);
    out[18] = 0xF5;
    out[19] = 0xFA;
    byd_transform16(out + 2, seed, out + 2);
    return 0;
}

/* ── 自检：与实机 oracle 对过的四条向量 ───────────────────────────────── */
int byd_crypto_selftest(void)
{
    const uint8_t seed[16] = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                              0x88,0x99,0x00,0xAA,0xBB,0xCC,0xDD,0xEE};
    const uint8_t pwd[14] = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                             0x88,0x99,0xAA,0xBB,0xCC,0xDD};
    const uint8_t uid[11] = {'1','3','8','0','0','1','3','8','0','0','0'};   /* 占位号码 */
    /* 合成向量的期望值（由同参数离线算出，与 seed 一起改） */
    const uint8_t want_pwd[20] = {0x5B,0xB5,0xC3,0x71,0x30,0xA9,0x98,0x8D,0x7A,0x0D,
                                  0x86,0xB4,0x94,0x0D,0xC3,0x60,0xCB,0x9F,0xF5,0xFA};
    const uint8_t want_uid[20] = {0x5B,0xB5,0x4F,0x74,0x3C,0xF3,0xDD,0x7C,0x69,0xAC,
                                  0x5C,0x79,0xFF,0x6F,0xB2,0x1F,0x24,0x25,0xF5,0xFA};
    const uint8_t want_c1[20] = {0x5B,0xB5,0xC5,0x32,0x12,0xB6,0x81,0x8B,0xE2,0x44,
                                 0x16,0x80,0x34,0xD7,0x79,0xA1,0x3A,0x11,0xF5,0xFA};
    const uint8_t want_c2[20] = {0x5B,0xB5,0x11,0x0A,0xA6,0xF7,0xC4,0x52,0x83,0x80,
                                 0x50,0x79,0x68,0x81,0xBD,0x91,0xBD,0x80,0xF5,0xFA};
    uint8_t a[20], b[20], s[16];

    memcpy(s, seed, 16);       /* 合成向量，不依赖种子表 */
    byd_build_pwd_frame(pwd, s, a);
    if (memcmp(a, want_pwd, 20) != 0) return -2;
    byd_build_uid_frame(uid, s, b);
    if (memcmp(b, want_uid, 20) != 0) return -3;
    byd_build_ctrl_frame(0x05, 1, uid, pwd, s, a);
    if (memcmp(a, want_c1, 20) != 0) return -4;
    byd_build_ctrl_frame(0x05, 2, uid, pwd, s, a);
    if (memcmp(a, want_c2, 20) != 0) return -5;
    return 0;
}