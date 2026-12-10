// 板子上「WebUI ↔ BLE 任务」之间唯一的接口层。
// 状态是只读快照，命令走队列（BLE 栈回调线程里不能阻塞，只能在 byd_task 里执行）。
#pragma once
#include <stdint.h>
#include <stdbool.h>

#define APP_CAR_MAC_LEN 18
#define APP_ERR_LEN     72

enum app_state {
    APP_ST_IDLE = 0,
    APP_ST_SCAN,        /* 正在扫广播 */
    APP_ST_CONNECT,     /* 已命中车机，建连中 */
    APP_ST_DISCOVER,    /* 服务/特征/CCCD */
    APP_ST_AUTH,        /* 老钥匙握手 */
    APP_ST_READY,       /* 认证通过，可发控车命令 */
    APP_ST_FAIL         /* 本轮失败，等重试 */
};

struct app_status {
    uint8_t  state;
    uint16_t conn;
    uint16_t svc_start, svc_end, send_val, recv_val;
    uint32_t g2;
    uint8_t  seed[16];
    uint8_t  auth_ok;
    uint8_t  has_last;
    uint8_t  last_type;
    uint8_t  last_payload[15];
    uint32_t tx, rx;
    int8_t   rssi;
    uint8_t  g2_override;
    char     car_mac[APP_CAR_MAC_LEN];
    char     err[APP_ERR_LEN];
    uint32_t uptime_s;
    uint32_t heap_free;
};

/* 读当前状态（任何任务都能调） */
void app_status_get(struct app_status *out);
const char *app_state_name(uint8_t st);

/* 命令：WebUI → byd_task */
bool app_post_ctrl(uint8_t cmd);     /* 只有 READY 才受理 */
bool app_post_rescan(void);          /* 断开重来 */
bool app_set_creds(const char *uid11, const char *pwd_hex);
void app_set_g2_override(uint32_t g2);   /* 0 = 取消覆盖 */
uint32_t app_get_g2_override(void);