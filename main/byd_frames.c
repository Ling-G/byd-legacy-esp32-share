#include "byd_frames.h"
#include <string.h>

/* ── CRC-8/ATM : poly 0x07, init 0x00, 无反射 ───────────────────────────── */
uint8_t bpf_crc8(const uint8_t *data, size_t n)
{
    uint8_t c = 0x00;
    for (size_t i = 0; i < n; i++) {
        c ^= data[i];
        for (int b = 0; b < 8; b++) {
            c = (c & 0x80) ? (uint8_t)((c << 1) ^ 0x07) : (uint8_t)(c << 1);
        }
    }
    return c;
}

/* ── CRC-32/IEEE : poly 0xEDB88320 反射，init/xorout 0xFFFFFFFF ─────────── */
uint32_t bpf_crc32(const uint8_t *data, size_t n)
{
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

static void put_frame(uint8_t out[BPF_FRAME_LEN])
{
    out[0] = 0x5B;
    out[1] = 0xB5;
    out[18] = 0xF5;
    out[19] = 0xFA;
}

bool bpf_frame_shape_ok(const uint8_t *fr, size_t len)
{
    if (len < 4) return false;
    if (!((fr[0] == 0x5B && fr[1] == 0xB5) || (fr[0] == 0x5A && fr[1] == 0xA5))) return false;
    if (fr[len - 2] != 0xF5 || fr[len - 1] != 0xFA) return false;
    /* ⚠ 2026-12-09 实机抓帧定案：20B 帧是 `头2 + 16B 密文 + f5fa`，[17] 是密文字节，
       不是 crc8（每条抓包帧都对不上 crc8）。所以这里不再校验 crc8。 */
    return len == BPF_FRAME_LEN || len == BPF_WAKE_LEN;
}

void bpf_userid(uint8_t out[BPF_FRAME_LEN], const char uid11[BPF_UID_LEN + 1])
{
    memset(out, 0, BPF_FRAME_LEN);
    put_frame(out);
    out[2] = 0xE1;
    memcpy(&out[3], uid11, BPF_UID_LEN);   /* 手机号 11 位 ASCII */
    out[14] = 0xFF;
    out[15] = 0xFF;
    out[16] = 0xFF;
    out[17] = bpf_crc8(out, 17);
}

void bpf_pwd(uint8_t out[BPF_FRAME_LEN], const uint8_t pwd14[BPF_PWD_LEN])
{
    memset(out, 0, BPF_FRAME_LEN);
    put_frame(out);
    out[2] = 0xE2;
    memcpy(&out[3], pwd14, BPF_PWD_LEN);
    out[17] = bpf_crc8(out, 17);
}

static void crc32be(uint8_t *dst, const char uid11[BPF_UID_LEN + 1],
                    const uint8_t pwd14[BPF_PWD_LEN])
{
    uint8_t id[BPF_UID_LEN + BPF_PWD_LEN];
    memcpy(id, uid11, BPF_UID_LEN);
    memcpy(id + BPF_UID_LEN, pwd14, BPF_PWD_LEN);
    uint32_t c = bpf_crc32(id, sizeof id);
    dst[0] = (uint8_t)(c >> 24);
    dst[1] = (uint8_t)(c >> 16);
    dst[2] = (uint8_t)(c >> 8);
    dst[3] = (uint8_t)(c);
}

void bpf_ctrl_plain(uint8_t out[BPF_FRAME_LEN], uint8_t cmd, uint16_t seq,
                    const char uid11[BPF_UID_LEN + 1],
                    const uint8_t pwd14[BPF_PWD_LEN])
{
    memset(out, 0, BPF_FRAME_LEN);
    put_frame(out);
    out[2] = 0xE5;
    out[3] = cmd;
    out[4] = (uint8_t)(seq >> 8);
    out[5] = (uint8_t)seq;
    out[6] = (cmd == 0x03) ? 0x00 : 0xFF;
    memset(&out[7], 0xFF, 6);
    /* [13..16] = CRC32(uid11||pwd14) 大端 —— 车机靠它认身份 */
    crc32be(&out[13], uid11, pwd14);
    out[17] = bpf_crc8(out, 17);   /* 与 byd_crypto 的加密帧同口径：17 字节 */
}

void bpf_inquiry(uint8_t out[BPF_FRAME_LEN], uint16_t cnt,
                 const char uid11[BPF_UID_LEN + 1],
                 const uint8_t pwd14[BPF_PWD_LEN])
{
    memset(out, 0, BPF_FRAME_LEN);
    put_frame(out);
    out[2] = 0xE7;                    /* 车况查询请求 */
    out[3] = 0x01;                    /* operationType = 1 */
    out[4] = (uint8_t)(cnt >> 8);
    out[5] = (uint8_t)(cnt);
    /* [6..13] 全 0 */
    crc32be(&out[14], uid11, pwd14);  /* 覆盖 [14..17]，本帧没有 crc8 位置 */
}

/* ── 收帧器 ─────────────────────────────────────────────────────────────── */
void bpf_asm_reset(bpf_asm_t *a)
{
    a->len = 0;
}

static int extract_one(const uint8_t *buf, size_t size, size_t from,
                       uint8_t out[BPF_FRAME_LEN], size_t *next)
{
    for (size_t i = from; i + BPF_FRAME_LEN <= size; i++) {
        uint16_t h = (uint16_t)((buf[i] << 8) | buf[i + 1]);
        if (h != 0xA55A && h != 0xB55B) continue;
        uint16_t t = (uint16_t)((buf[i + 18] << 8) | buf[i + 19]);
        if (t != 0xF5FA) continue;
        uint8_t c = bpf_crc8(buf + i, 17);
        if (c != buf[i + 17]) continue;
        memcpy(out, buf + i, BPF_FRAME_LEN);
        *next = i + BPF_FRAME_LEN;
        return 1;
    }
    return 0;
}

int bpf_asm_feed(bpf_asm_t *a, const uint8_t *chunk, size_t n,
                 void (*cb)(const uint8_t frame[BPF_FRAME_LEN], void *arg), void *arg)
{
    if (a->len + n > sizeof a->buf) a->len = 0;
    if (n > sizeof a->buf) n = sizeof a->buf;
    memcpy(&a->buf[a->len], chunk, n);
    a->len += n;

    int got = 0;
    size_t i = 0;
    uint8_t fr[BPF_FRAME_LEN];
    size_t next;
    while (extract_one(a->buf, a->len, i, fr, &next)) {
        i = next;
        got++;
        if (cb) cb(fr, arg);
    }
    if (i > 0) {
        memmove(a->buf, a->buf + i, a->len - i);
        a->len -= i;
    }
    if (a->len > 48) {                 /* 防止垃圾流撑爆缓冲 */
        memmove(a->buf, a->buf + a->len - 20, 20);
        a->len = 20;
    }
    return got;
}

static bpf_ctrl_provider_t s_ctrl_provider;

void bpf_set_ctrl_provider(bpf_ctrl_provider_t fn)
{
    s_ctrl_provider = fn;
}

bool bpf_ctrl(uint8_t out[BPF_FRAME_LEN], uint8_t cmd, uint16_t seq,
              const char uid11[BPF_UID_LEN + 1],
              const uint8_t pwd14[BPF_PWD_LEN])
{
    if (s_ctrl_provider) {
        return s_ctrl_provider(cmd, seq, uid11, pwd14, out);
    }
    bpf_ctrl_plain(out, cmd, seq, uid11, pwd14);
    return true;
}