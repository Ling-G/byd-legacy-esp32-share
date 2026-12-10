// BYD 老钥匙（legacy）帧工具 —— 纯软件实现，逐字节对齐仓库里 BleAuthSession / BydBleSignClient 的实测口径
//
// 帧形：20B = 头 2B(5A A5 / 5B B5) + 16B 块 + 尾 2B(F5 FA)
//       唤醒帧是 7B 短帧：5A A5 D5 00 00 F5 FA
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BPF_FRAME_LEN 20
#define BPF_WAKE_LEN  7
#define BPF_UID_LEN   11
#define BPF_PWD_LEN   14

/* CRC-8/ATM：poly 0x07、init 0x00、无反射 */
uint8_t bpf_crc8(const uint8_t *data, size_t n);
/* CRC-32/IEEE：poly 0xEDB88320 反射、init/xorout 0xFFFFFFFF */
uint32_t bpf_crc32(const uint8_t *data, size_t n);

/* 帧外形自检：头是 5A A5/5B B5、尾是 F5 FA、长度 20 或 7 */
bool bpf_frame_shape_ok(const uint8_t *fr, size_t len);

/* 明文帧（不带加密）：调试/回退用 */
void bpf_userid(uint8_t out[BPF_FRAME_LEN], const char uid11[BPF_UID_LEN + 1]);
void bpf_pwd(uint8_t out[BPF_FRAME_LEN], const uint8_t pwd14[BPF_PWD_LEN]);
void bpf_ctrl_plain(uint8_t out[BPF_FRAME_LEN], uint8_t cmd, uint16_t seq,
                    const char uid11[BPF_UID_LEN + 1],
                    const uint8_t pwd14[BPF_PWD_LEN]);
void bpf_inquiry(uint8_t out[BPF_FRAME_LEN], uint16_t cnt,
                 const char uid11[BPF_UID_LEN + 1],
                 const uint8_t pwd14[BPF_PWD_LEN]);

/* 控车帧生成钩子：装了 provider 就交给它（加密帧），没装就走明文帧 */
typedef bool (*bpf_ctrl_provider_t)(uint8_t cmd, uint16_t seq,
                                    const char uid11[BPF_UID_LEN + 1],
                                    const uint8_t pwd14[BPF_PWD_LEN],
                                    uint8_t out[BPF_FRAME_LEN]);
void bpf_set_ctrl_provider(bpf_ctrl_provider_t fn);
bool bpf_ctrl(uint8_t out[BPF_FRAME_LEN], uint8_t cmd, uint16_t seq,
              const char uid11[BPF_UID_LEN + 1],
              const uint8_t pwd14[BPF_PWD_LEN]);

/* 收帧器：BLE notify 可能分片，喂进来拼成完整 20B 帧再回调 */
typedef struct {
    uint8_t buf[96];
    size_t  len;
} bpf_asm_t;

void bpf_asm_reset(bpf_asm_t *a);
int  bpf_asm_feed(bpf_asm_t *a, const uint8_t *chunk, size_t n,
                  void (*cb)(const uint8_t frame[BPF_FRAME_LEN], void *arg), void *arg);

#ifdef __cplusplus
}
#endif
