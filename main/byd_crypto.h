/* g2 → 16 字节会话种子（[0x55555555, 0x44444444, 0x44444444, f(g2)]，小端）。
   已与实机 oracle 逐字节对过（2026-12-10）。 */
#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void byd_seed_from_g2(uint32_t g2, uint8_t seed[16]);
uint32_t byd_seed_f(uint32_t g2);

/* 标准 CRC8（poly 0x07, init 0） */
uint8_t byd_crc8(const uint8_t *d, size_t n);

/* 16 字节明文块 → 16 字节密文块（TEA×2 + 取反 + 异或，逐字节对齐原厂） */
void byd_transform16(const uint8_t in[16], const uint8_t seed[16], uint8_t out[16]);

/* 老钥匙用户ID/口令帧：
     out = 5B B5 TYPE | uid11/pwd14 + 填充 | F5 FA
   帧长 20；out[17] = CRC8(out[0..16])，然后对 out[2..17] 做 transform。
   uid: TYPE=0xE1，载荷 11 字节，补 FF FF FF
   pwd: TYPE=0xE2，载荷 14 字节
   返回 0 成功。 */
int byd_build_uid_frame(const uint8_t uid11[11], const uint8_t seed[16], uint8_t out[20]);
int byd_build_pwd_frame(const uint8_t pwd14[14], const uint8_t seed[16], uint8_t out[20]);

/* 控车帧（加密）：cmd 见 frame_profile.h，counter 从 1 起自增 */
int byd_build_ctrl_frame(uint8_t cmd, uint16_t counter,
                         const uint8_t uid11[11], const uint8_t pwd14[14],
                         const uint8_t seed[16], uint8_t out[20]);

/* 自检：与实机 oracle 对过的 4 条向量，返回 0 全过 */
int byd_crypto_selftest(void);

#ifdef __cplusplus
}
#endif