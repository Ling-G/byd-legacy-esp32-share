// 种子表（bydtab 分区，BYDSEED1 格式，由 App 的 ProbeActivity --es op gentable2 生成）
//
// 破解出来的结构（实车验证过：用本表复现的真车口令帧逐字节一致）：
//     seed(16B) = [ w0(g2), W1, W2, A3(g2) ]
//   - W1 / W2：只跟 KA 私钥有关，同一把私钥恒定 → 必须发头里那条 KA 帧
//   - A3(g2)：仿射函数，用 16 条基向量现算（等价于 f(g2)，基于 CRC32 表）
//   - w0(g2)：非线性，表里存了 65536 个 32 位（256KB）
//
// 表格式：
//   0x00 "BYDSEED1"（8B）
//   0x08 KA 帧 20B（板子必须原样发这一条）
//   0x1C W1   LE32
//   0x20 W2   LE32
//   0x24 C3   LE32   （A3 的常数项）
//   0x28 basis[16] LE32（A3 的基向量）
//   0x80 w0[65536] LE32
#pragma once
#include <stdint.h>
#include <stdbool.h>

#define BYD_TAB_HEAD_LEN 0x80
#define BYD_TAB_W0_OFF   0x80

typedef struct {
    uint8_t  ka[20];
    uint32_t w1, w2, c3;
    uint32_t basis[16];
} byd_tab_head_t;

bool byd_table_init(byd_tab_head_t *out);

/* 用表算 g2 对应的 16 字节种子（就是 transform16 的 key） */
bool byd_seed_for_g2(uint16_t g2, uint8_t seed[16]);