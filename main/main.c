// BYD 老钥匙（legacy）B 协议 · ESP32 参考实现（BLE central）
//
// 链路事实（依据仓库 BleDirectSession / BydBleSignClient / BleAuthSession 的实测口径）：
//   · 车机是 BLE 外设，手机或 ESP32 是 central；空口是 1M legacy 广播（31B 广播包）
//   · 服务 42594420-4155-544F-E0A9-E50E24DCCA9E（新车机兜底 00003008-...）
//   · 上行 42590002-...（Write / WriteNoRsp），下行 42590003-...（Notify + 2902）
//   · 帧固定 20B：5B B5 头 + 15B payload + crc8 + F5 FA
//   · 一台车机只允许一条 GATT 连接 —— 手机 App 连着时 ESP32 连不上，反之亦然
//
// 本文件覆盖 M1（链路）/ M2（老钥匙握手）/ M3（0xE7 车况查询验证）。
// M4（控车）见 README：明文 CRC32 控制帧车机零响应，必须换原厂加密帧。

#include <string.h>
#include <stdio.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_system.h"
#include "nvs_flash.h"

#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "host/ble_uuid.h"
#include "host/ble_gap.h"
#include "host/ble_gatt.h"
#include "services/gap/ble_svc_gap.h"

#include "byd_frames.h"
#include "byd_crypto.h"
#include "byd.h"
#include "app.h"
#include "webui.h"
#include "byd_table.h"
#include "frame_profile.h"

static const char *TAG = "byd";

/* 由 byd_crypto.c 提供：与实机 oracle 对过的自检（返回 0 表示逐字节一致） */
extern int byd_crypto_selftest(void);

/* 1 = 把空口上每一条广播都打日志（找车机广播内容时开，装车后关） */
#ifndef BYD_ADV_DUMP
#define BYD_ADV_DUMP 1
#endif

/* 车机应答的帧类型码（原生 getBtResponseCode* 常量，反汇编确认） */
#define BYD_RSP_KA       0x20   /* getBtResponseCodeKA      → 带 g2 */
#define BYD_RSP_VERSION  0x22   /* getBtResponseCodeVersion → payload[1]=版本，要 1 */

/* 目标车机 MAC —— BLE 地址是「低字节在前」，手机里显示 40:1F:... 就要反过来填。
   全 0 表示「连第一个扫到的设备」（调试用，不安全）。 */
static const uint8_t BYD_CAR_MAC[6] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

/* 128 位 UUID 在 NimBLE 里按「小端字节序」写 = 标准 16 字节反过来 */
static const ble_uuid128_t UUID_SVC_BYD = BLE_UUID128_INIT(
    0x9e, 0xca, 0xdc, 0x24, 0x0e, 0xe5, 0xa9, 0xe0,
    0x4f, 0x54, 0x55, 0x41, 0x20, 0x44, 0x59, 0x42);   /* 42594420-4155-544F-E0A9-E50E24DCCA9E */
static const ble_uuid128_t UUID_CHR_SEND = BLE_UUID128_INIT(
    0x9e, 0xca, 0xdc, 0x24, 0x0e, 0xe5, 0xa9, 0xe0,
    0x4f, 0x54, 0x55, 0x41, 0x02, 0x00, 0x59, 0x42);   /* 42590002-... */
static const ble_uuid128_t UUID_CHR_RECV = BLE_UUID128_INIT(
    0x9e, 0xca, 0xdc, 0x24, 0x0e, 0xe5, 0xa9, 0xe0,
    0x4f, 0x54, 0x55, 0x41, 0x03, 0x00, 0x59, 0x42);   /* 42590003-... */
static const ble_uuid16_t UUID_CCCD = BLE_UUID16_INIT(0x2902);

/* ── 事件队列 ───────────────────────────────────────────────────────── */
enum { EV_CONNECTED, EV_DISCONNECTED, EV_SVC_END, EV_CHR_END, EV_DSC, EV_DSC_END };

struct ev {
    uint8_t  kind;
    int      status;
    uint16_t handle;
};

struct frmsg { uint8_t p[15]; };

static QueueHandle_t s_evq;      /* 链路事件 */
static QueueHandle_t s_frq;      /* 车机下行帧（15B payload） */
static SemaphoreHandle_t s_sync_done;

static uint16_t s_conn = BLE_HS_CONN_HANDLE_NONE;
static uint16_t s_svc_start, s_svc_end;
static uint16_t s_send_val, s_recv_val;
static uint8_t  s_own_addr_type;
static bpf_asm_t s_asm;
static uint8_t  s_uid[BPF_UID_LEN + 1];
static uint8_t  s_pwd[BPF_PWD_LEN];
static uint16_t s_seq = 1;
static uint32_t s_g2 = 0;          /* 车机 KA 应答里的 g2 */
static uint8_t  s_seed[16];        /* seed = f(g2)，见 byd_crypto.c */

/* ── WebUI 侧要的状态快照 + 命令通道 ───────────────────────────────────── */
static volatile uint8_t s_state = APP_ST_IDLE;
static uint8_t  s_auth_ok;
static uint8_t  s_has_last, s_last_type, s_last_p[15];
static uint32_t s_tx, s_rx;
static int8_t   s_rssi = -127;
static char     s_car_mac[APP_CAR_MAC_LEN];
static char     s_err[APP_ERR_LEN];
static uint32_t s_g2_override;

/* g2 → 帧 查表（bydtab 分区）。有表就用表，没表退回 f(g2) 的老路。 */
static bool s_tab_ok;
static byd_tab_head_t s_tab;

enum app_cmd_kind { APP_CMD_CTRL = 1, APP_CMD_RESCAN };
struct app_cmd { uint8_t kind, arg; };
static QueueHandle_t s_cmdq;

static int hex2bin(const char *hex, uint8_t *out, size_t want);   /* 定义在下面 */

/* ── 凭据/g2 存 NVS（断电不丢，WebUI 改一次就够） ─────────────────────── */
#define APP_NVS_NS "byd"

static void app_cfg_save(void)
{
    nvs_handle_t h;
    if (nvs_open(APP_NVS_NS, NVS_READWRITE, &h) != ESP_OK) return;
    uint8_t blob[BPF_UID_LEN + BPF_PWD_LEN];
    memcpy(blob, s_uid, BPF_UID_LEN);
    memcpy(blob + BPF_UID_LEN, s_pwd, BPF_PWD_LEN);
    nvs_set_blob(h, "creds", blob, sizeof blob);
    nvs_set_u32(h, "g2ovr", s_g2_override);
    nvs_commit(h);
    nvs_close(h);
}

static void app_cfg_load(void)
{
    nvs_handle_t h;
    if (nvs_open(APP_NVS_NS, NVS_READONLY, &h) != ESP_OK) return;

    uint8_t blob[BPF_UID_LEN + BPF_PWD_LEN];
    size_t len = sizeof blob;
    if (nvs_get_blob(h, "creds", blob, &len) == ESP_OK && len == sizeof blob) {
        memcpy(s_uid, blob, BPF_UID_LEN);
        s_uid[BPF_UID_LEN] = 0;
        memcpy(s_pwd, blob + BPF_UID_LEN, BPF_PWD_LEN);
        ESP_LOGI(TAG, "NVS 载入凭据 uid=%s pwd=…（末 4 位 %02X%02X%02X%02X）",
                 (const char *)s_uid, s_pwd[10], s_pwd[11], s_pwd[12], s_pwd[13]);
    }
    uint32_t g = 0;
    if (nvs_get_u32(h, "g2ovr", &g) == ESP_OK) {
        s_g2_override = g;
        if (g) ESP_LOGW(TAG, "NVS 载入 g2 覆盖=%lu", (unsigned long)g);
    }
    nvs_close(h);
}

static const char *STATE_NAME[] = {
    "IDLE", "SCAN", "CONNECT", "DISCOVER", "AUTH", "READY", "FAIL"
};

const char *app_state_name(uint8_t st)
{
    return (st < sizeof STATE_NAME / sizeof STATE_NAME[0]) ? STATE_NAME[st] : "?";
}

static void set_state(uint8_t st, const char *err)
{
    s_state = st;
    if (err) {
        snprintf(s_err, sizeof s_err, "%s", err);
    } else if (st != APP_ST_FAIL) {
        s_err[0] = 0;
    }
}

void app_status_get(struct app_status *o)
{
    memset(o, 0, sizeof *o);
    o->state = s_state;
    o->conn = s_conn;
    o->svc_start = s_svc_start;
    o->svc_end = s_svc_end;
    o->send_val = s_send_val;
    o->recv_val = s_recv_val;
    o->g2 = s_g2;
    memcpy(o->seed, s_seed, sizeof o->seed);
    o->auth_ok = s_auth_ok;
    o->has_last = s_has_last;
    o->last_type = s_last_type;
    memcpy(o->last_payload, s_last_p, sizeof o->last_payload);
    o->tx = s_tx;
    o->rx = s_rx;
    o->rssi = s_rssi;
    o->g2_override = s_g2_override ? 1 : 0;
    snprintf(o->car_mac, sizeof o->car_mac, "%s", s_car_mac);
    snprintf(o->err, sizeof o->err, "%s", s_err);
    o->uptime_s = (uint32_t)(esp_timer_get_time() / 1000000);
    o->heap_free = (uint32_t)esp_get_free_heap_size();
}

bool app_post_ctrl(uint8_t cmd)
{
    if (s_state != APP_ST_READY || !s_cmdq) return false;
    struct app_cmd c = { .kind = APP_CMD_CTRL, .arg = cmd };
    return xQueueSend(s_cmdq, &c, 0) == pdTRUE;
}

bool app_post_rescan(void)
{
    if (!s_cmdq) return false;
    struct app_cmd c = { .kind = APP_CMD_RESCAN, .arg = 0 };
    return xQueueSend(s_cmdq, &c, 0) == pdTRUE;
}

bool app_set_creds(const char *uid11, const char *pwd_hex)
{
    if (uid11 && strlen(uid11) >= BPF_UID_LEN) {
        memcpy(s_uid, uid11, BPF_UID_LEN);
        s_uid[BPF_UID_LEN] = 0;
    }
    if (pwd_hex) {
        if (hex2bin(pwd_hex, s_pwd, BPF_PWD_LEN) != 0) return false;
    }
    /* 凭据变了，上一轮的 seed/认证结论作废 */
    s_auth_ok = 0;
    app_cfg_save();          /* 存 NVS：来回插拔/断电后不用重填 */
    return true;
}

void app_set_g2_override(uint32_t g2) { s_g2_override = g2; app_cfg_save(); }
uint32_t app_get_g2_override(void)    { return s_g2_override; }

static void push_ev(uint8_t kind, int status, uint16_t handle)
{
    struct ev e = { .kind = kind, .status = status, .handle = handle };
    if (s_evq) xQueueSend(s_evq, &e, 0);
}

static void hexstr(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++) sprintf(out + i * 2, "%02x", b[i]);
    out[n * 2] = 0;
}

static int hex2bin(const char *hex, uint8_t *out, size_t want)
{
    if (strlen(hex) < want * 2) return -1;
    for (size_t i = 0; i < want; i++) {
        unsigned v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static bool uuid_is(const ble_uuid_any_t *any, const ble_uuid_t *want)
{
    return ble_uuid_cmp((const ble_uuid_t *)any, want) == 0;
}

/* ── 收帧：notify 分片 → 20B 整帧 → payload 入队 ─────────────────────── */
static void on_payload(const uint8_t frame[BPF_FRAME_LEN], void *arg)
{
    struct frmsg m;
    memcpy(m.p, &frame[2], sizeof m.p);
    s_rx++;
    s_last_type = m.p[0];
    memcpy(s_last_p, m.p, sizeof s_last_p);
    s_has_last = 1;
    xQueueSend(s_frq, &m, 0);
}

static int gap_event(struct ble_gap_event *ev, void *arg);

/* 本车"真身"：App 里 ble_target_mac = AA:BB:CC:DD:EE:FF（云端登记，非 BLE 随机地址）。
   车机广播的厂商数据 AD(0xFF) = companyId(2B) + 4B 身份，拼起来正是这 6 字节。
   附近若有别的 BYD 设备/车，只靠 UUID 会连错，所以：只要广播里带厂商数据，就必须匹配真身。 */
static const uint8_t BYD_IDENTITY[6] = {0xF0, 0x5E, 0xCD, 0x43, 0x71, 0x51};

/* 返回 1=厂商数据匹配真身，0=有厂商数据但不匹配，-1=没有厂商数据 */
static int adv_identity(const uint8_t *d, uint8_t len, char *hexout, size_t hexcap)
{
    int ret = -1;
    uint8_t i = 0;
    if (hexout && hexcap) hexout[0] = 0;
    while (i + 1 < len) {
        uint8_t l = d[i];
        if (l == 0 || i + 1 + l > len) break;
        if (d[i + 1] == 0xFF && l >= 7) {
            const uint8_t *v = d + i + 2;
            ret = (memcmp(v, BYD_IDENTITY, 6) == 0) ? 1 : 0;
            if (hexout && hexcap) {
                size_t n = (l - 1) < (hexcap / 2) ? (size_t)(l - 1) : (hexcap / 2 - 1);
                hexstr(v, n, hexout);
            }
            break;
        }
        i = (uint8_t)(i + 1 + l);
    }
    return ret;
}
static const uint8_t BYD_ADV_UUID[16] = {
    0x9E, 0xCA, 0xDC, 0x24, 0x0E, 0xE5, 0xA9, 0xE0,
    0x4F, 0x54, 0x55, 0x41, 0x20, 0x44, 0x59, 0x42
};

/* 只连「真的是车机」的广播：老服务 UUID / 新车机 0x3008 / 名字含 BYD。
   不这么过滤，ESP32 会连上第一个路过的 BLE 设备（实测会连到无关设备然后死循环）。 */
static bool adv_is_byd(const uint8_t *d, uint8_t len)
{
    uint8_t i = 0;
    while (i + 1 < len) {
        uint8_t l = d[i];
        if (l == 0 || i + 1 + l > len) break;
        uint8_t type = d[i + 1];
        const uint8_t *v = d + i + 2;
        uint8_t vl = (uint8_t)(l - 1);
        if (type == 0x06 || type == 0x07) {                 /* 128b UUID 列表 */
            for (uint8_t k = 0; k + 16 <= vl; k += 16) {
                if (memcmp(v + k, BYD_ADV_UUID, 16) == 0) return true;
            }
        } else if (type == 0x02 || type == 0x03) {          /* 16b UUID 列表 */
            for (uint8_t k = 0; k + 2 <= vl; k += 2) {
                if (v[k] == 0x08 && v[k + 1] == 0x30) return true;   /* 0x3008 */
            }
        } else if (type == 0x08 || type == 0x09) {          /* 短/长名字 */
            for (uint8_t k = 0; k + 3 <= vl; k++) {
                if ((v[k] | 0x20) == 'b' && (v[k + 1] | 0x20) == 'y' && (v[k + 2] | 0x20) == 'd')
                    return true;
            }
        }
        i = (uint8_t)(i + 1 + l);
    }
    return false;
}

static void start_scan(void)
{
    if (s_conn != BLE_HS_CONN_HANDLE_NONE) return;   /* 已连上就别再开扫 */
    struct ble_gap_disc_params p = {0};
    /* ⚠ C3 只有一根 2.4G 天线，BLE 和 WiFi 硬抢空口：原来 60ms/30ms（50% 占空比）
       会把 AP 的 beacon 挤掉，手机连得上但电脑/手机侧经常扫不到。改成 1.28s/10ms
       （≈0.8%），发现车机慢几秒，但 WiFi 稳。 */
    p.itvl = 0x0A00;
    p.window = 0x0010;
    p.filter_policy = 0;
    p.passive = 0;
    p.filter_duplicates = 1;
    int rc = ble_gap_disc(s_own_addr_type, BLE_HS_FOREVER, &p, gap_event, NULL);
    if (rc && rc != BLE_HS_EBUSY) ESP_LOGE(TAG, "ble_gap_disc rc=%d", rc);
}

static int gap_event(struct ble_gap_event *ev, void *arg)
{
    switch (ev->type) {
    case BLE_GAP_EVENT_DISC: {
        const struct ble_gap_disc_desc *d = &ev->disc;
        bool ok = true;
        if (BYD_CAR_MAC[0] | BYD_CAR_MAC[1] | BYD_CAR_MAC[2]) {
            ok = memcmp(d->addr.val, BYD_CAR_MAC, 6) == 0;
        } else {
            bool byd = adv_is_byd(d->data, d->length_data);   /* 广播里带 BYD 标记 */
            char mfr[40] = {0};
            int id = adv_identity(d->data, d->length_data, mfr, sizeof mfr);

            /* 带厂商数据就必须匹配本车真身；不带才退回只看 UUID */
            if (id == 1)      ok = true;
            else if (id == 0) ok = false;
            else              ok = byd;
#if BYD_ADV_DUMP
            {   /* 诊断：把空口上每一条广播都打出来，用来确认车机的真实广播内容 */
                char hh[2 * 62 + 1] = {0};
                uint8_t nn = d->length_data > 62 ? 62 : d->length_data;
                hexstr(d->data, nn, hh);
                ESP_LOGW(TAG, "%s %02X:%02X:%02X:%02X:%02X:%02X rssi=%d adv=%dB mfr=%s %s",
                         ok ? "命中" : "非车机",
                         d->addr.val[5], d->addr.val[4], d->addr.val[3],
                         d->addr.val[2], d->addr.val[1], d->addr.val[0],
                         d->rssi, d->length_data, mfr[0] ? mfr : "-", hh);
            }
#endif
        }
        if (!ok) return 0;
        {
            char h[2 * 62 + 1] = {0};
            uint8_t n = d->length_data > 62 ? 62 : d->length_data;
            hexstr(d->data, n, h);
            ESP_LOGI(TAG, "车机 %02X:%02X:%02X:%02X:%02X:%02X rssi=%d adv=%dB %s",
                     d->addr.val[5], d->addr.val[4], d->addr.val[3],
                     d->addr.val[2], d->addr.val[1], d->addr.val[0],
                     d->rssi, d->length_data, h);
            /* 车机 MAC 按「手机里看到的大端」显示，同时留着给 UI */
            snprintf(s_car_mac, sizeof s_car_mac, "%02X:%02X:%02X:%02X:%02X:%02X",
                     d->addr.val[5], d->addr.val[4], d->addr.val[3],
                     d->addr.val[2], d->addr.val[1], d->addr.val[0]);
            s_rssi = d->rssi;
        }
        set_state(APP_ST_CONNECT, NULL);
        ble_gap_disc_cancel();
        struct ble_gap_conn_params cp = {0};
        cp.scan_itvl = 0x0060;
        cp.scan_window = 0x0030;
        cp.itvl_min = BLE_GAP_INITIAL_CONN_ITVL_MIN;
        cp.itvl_max = BLE_GAP_INITIAL_CONN_ITVL_MAX;
        cp.latency = 0;
        cp.supervision_timeout = 0x0C80;
        int rc = ble_gap_connect(s_own_addr_type, &d->addr, 15000, &cp, gap_event, NULL);
        ESP_LOGI(TAG, "连接中 rc=%d", rc);
        return 0;
    }
    case BLE_GAP_EVENT_CONNECT:
        if (ev->connect.status == 0) {
            s_conn = ev->connect.conn_handle;
            set_state(APP_ST_DISCOVER, NULL);
            push_ev(EV_CONNECTED, 0, s_conn);
        } else {
            ESP_LOGE(TAG, "连接失败 status=%d", ev->connect.status);
            set_state(APP_ST_FAIL, "连接失败");
            push_ev(EV_CONNECTED, ev->connect.status, 0);
            vTaskDelay(pdMS_TO_TICKS(500));
            set_state(APP_ST_SCAN, NULL);
            start_scan();
        }
        return 0;
    case BLE_GAP_EVENT_DISCONNECT:
        ESP_LOGW(TAG, "断开 reason=0x%x", ev->disconnect.reason);
        s_conn = BLE_HS_CONN_HANDLE_NONE;
        s_auth_ok = 0;
        if (s_state == APP_ST_READY || s_state > APP_ST_IDLE) set_state(APP_ST_FAIL, "链路断开");
        push_ev(EV_DISCONNECTED, ev->disconnect.reason, 0);
        return 0;
    case BLE_GAP_EVENT_NOTIFY_RX: {
        uint8_t buf[64];
        uint16_t len = OS_MBUF_PKTLEN(ev->notify_rx.om);
        if (len > sizeof buf) len = sizeof buf;
        os_mbuf_copydata(ev->notify_rx.om, 0, len, buf);
        bpf_asm_feed(&s_asm, buf, len, on_payload, NULL);
        return 0;
    }
    case BLE_GAP_EVENT_MTU:
        ESP_LOGI(TAG, "MTU=%d", ev->mtu.value);
        return 0;
    default:
        return 0;
    }
}

/* ── GATT 发现 ─────────────────────────────────────────────────────── */
static int on_svc(uint16_t conn, const struct ble_gatt_error *err,
                  const struct ble_gatt_svc *svc, void *arg)
{
    if (err->status == BLE_HS_EDONE) {
        push_ev(EV_SVC_END, s_svc_start ? 0 : BLE_HS_ENOENT, 0);
        return 0;
    }
    if (err->status) { push_ev(EV_SVC_END, err->status, 0); return 0; }
    if (svc) {
        s_svc_start = svc->start_handle;
        s_svc_end = svc->end_handle;
        ESP_LOGI(TAG, "BYD 服务 handle %d..%d", s_svc_start, s_svc_end);
    }
    return 0;
}

static int on_chr(uint16_t conn, const struct ble_gatt_error *err,
                  const struct ble_gatt_chr *chr, void *arg)
{
    if (err->status == BLE_HS_EDONE) { push_ev(EV_CHR_END, 0, 0); return 0; }
    if (err->status) { push_ev(EV_CHR_END, err->status, 0); return 0; }
    if (!chr) return 0;
    if (uuid_is(&chr->uuid.u, &UUID_CHR_SEND.u)) {
        s_send_val = chr->val_handle;
        ESP_LOGI(TAG, "SEND val=%d props=0x%02x", s_send_val, chr->properties);
    } else if (uuid_is(&chr->uuid.u, &UUID_CHR_RECV.u)) {
        s_recv_val = chr->val_handle;
        ESP_LOGI(TAG, "RECV val=%d props=0x%02x", s_recv_val, chr->properties);
    }
    return 0;
}

static int on_dsc(uint16_t conn, const struct ble_gatt_error *err,
                  uint16_t chr_val, const struct ble_gatt_dsc *dsc, void *arg)
{
    if (err->status == BLE_HS_EDONE) { push_ev(EV_DSC_END, 0, 0); return 0; }
    if (!err->status && dsc && uuid_is(&dsc->uuid.u, &UUID_CCCD.u)) {
        ESP_LOGI(TAG, "CCCD handle=%d", dsc->handle);
        push_ev(EV_DSC, 0, dsc->handle);
    }
    return 0;
}

/* ── 写帧：帧长按实际长度（唤醒帧 7B，其余 20B），NO_RESPONSE，帧间 40ms ── */
static int write_frame(const uint8_t *fr, size_t len, const char *what)
{
    if (s_conn == BLE_HS_CONN_HANDLE_NONE || !s_send_val) return -1;
    char h[2 * BPF_FRAME_LEN + 1];
    hexstr(fr, len, h);
    int rc = ble_gattc_write_no_rsp_flat(s_conn, s_send_val, fr, (uint16_t)len);
    ESP_LOGI(TAG, ">> %-8s %s rc=%d", what, h, rc);
    if (rc == 0) { s_tx++; vTaskDelay(pdMS_TO_TICKS(BYD_WRITE_GAP_MS)); }
    return rc;
}

/* 等一帧 payload[0]==type（type==0xFF 表示任意帧）；期间顺带收 WebUI 的重扫请求 */
static bool wait_frame(uint8_t type, uint32_t timeout_ms, uint8_t out[15])
{
    struct frmsg m;
    TickType_t deadline = xTaskGetTickCount() + pdMS_TO_TICKS(timeout_ms);
    for (;;) {
        struct app_cmd c;
        if (s_cmdq && xQueueReceive(s_cmdq, &c, 0) == pdTRUE && c.kind == APP_CMD_RESCAN) {
            ESP_LOGW(TAG, "WebUI 请求重扫（等待应答期间）");
            return false;
        }
        TickType_t now = xTaskGetTickCount();
        if (now >= deadline) return false;
        TickType_t wait = deadline - now;
        if (wait > pdMS_TO_TICKS(200)) wait = pdMS_TO_TICKS(200);
        if (xQueueReceive(s_frq, &m, wait) != pdTRUE) continue;
        ESP_LOGI(TAG, "<< 车机 type=%02x %02x %02x %02x", m.p[0], m.p[1], m.p[2], m.p[3]);
        if (type == 0xFF || m.p[0] == type) {
            if (out) memcpy(out, m.p, 15);
            return true;
        }
    }
}

/* 用查表里的 16B 块拼一条 20B 帧（块已经包含类型/载荷/CRC，且已加密） */
static void wrap_block(const uint8_t blk[16], uint8_t out[BPF_FRAME_LEN])
{
    out[0] = 0x5B;
    out[1] = 0xB5;
    memcpy(out + 2, blk, 16);
    out[18] = 0xF5;
    out[19] = 0xFA;
}

/* ── 老钥匙握手 ───────────────────────────────────────────────────────
   唤醒① →200ms→ 唤醒② →200ms→ 版本帧 →[应答] →60ms→ KA 帧 →[应答]
   →60ms→ 用户ID帧 →60ms→ 口令帧 →[应答 0x21]                        */
static bool byd_auth(void)
{
    if (!bpf_frame_shape_ok(BYD_FRAME_WAKE, sizeof BYD_FRAME_WAKE) ||
        !bpf_frame_shape_ok(BYD_FRAME_VERSION, sizeof BYD_FRAME_VERSION) ||
        !bpf_frame_shape_ok(BYD_FRAME_KA, sizeof BYD_FRAME_KA)) {
        ESP_LOGE(TAG, "frame_profile.h 的版本/KA 帧还没填（README「抄两帧」）");
        return false;
    }
    uint8_t fr[BPF_FRAME_LEN];
    uint8_t pl[15];

    bpf_asm_reset(&s_asm);
    write_frame(BYD_FRAME_WAKE, sizeof BYD_FRAME_WAKE, "唤醒1");
    vTaskDelay(pdMS_TO_TICKS(BYD_WAKE_GAP_MS));
    write_frame(BYD_FRAME_WAKE, sizeof BYD_FRAME_WAKE, "唤醒2");
    vTaskDelay(pdMS_TO_TICKS(BYD_WAKE_TO_VER_MS));

    write_frame(BYD_FRAME_VERSION, sizeof BYD_FRAME_VERSION, "版本帧");
    if (!wait_frame(BYD_RSP_VERSION, BYD_STEP_TIMEOUT_MS, pl)) {
        ESP_LOGE(TAG, "版本帧无应答（等 0x22）：唤醒没叫醒（查 200ms 间隔、是否复用了别人的连接）");
        return false;
    }
    ESP_LOGI(TAG, "版本应答 ver=%u（原生 parseVersion 要求 =1）", pl[1]);
    vTaskDelay(pdMS_TO_TICKS(BYD_VER_TO_KA_MS));

    write_frame(s_tab_ok ? s_tab.ka : BYD_FRAME_KA, BPF_FRAME_LEN,
                s_tab_ok ? "KA帧(表)" : "KA帧");
    if (!wait_frame(BYD_RSP_KA, BYD_STEP_TIMEOUT_MS, pl)) {
        ESP_LOGE(TAG, "KA 帧无应答（等 0x20）");
        return false;
    }
    /* 原生 parseG2（0x3ef28）反汇编口径，逐字节对齐：
         payload[0] 必须是 0x20；g2 = payload[3] << 8 | payload[4]（大端 16 位）
         parseVerifyCode：verify = BE32(payload[5..8])；payload[9] = status（0 或 0xFF）
       实机日志对照：KA 应答 g2=17178 verify=XXXXXXXX len=16 */
    {
        uint16_t g2 = (uint16_t)(((uint16_t)pl[3] << 8) | pl[4]);
        uint32_t verify = ((uint32_t)pl[5] << 24) | ((uint32_t)pl[6] << 16) |
                          ((uint32_t)pl[7] << 8) | pl[8];
        uint8_t status = pl[9];
        ESP_LOGW(TAG, "KA 应答 g2=%u(0x%04X) verify=%08X status=%02x",
                 g2, g2, (unsigned)verify, status);
        if (g2 == 0) {
            ESP_LOGE(TAG, "KA 应答 g2=0 —— 原生 parseG2 判非法，握手到此为止");
            return false;
        }
        if (status != 0 && status != 0xFF) {
            ESP_LOGE(TAG, "KA 应答 status[9]=0x%02x 非 0/0xFF，车机拒绝", status);
            return false;
        }
        s_g2 = g2;
        if (s_g2_override) {
            ESP_LOGW(TAG, "WebUI/编译期 g2 覆盖：%u → 用 %u（应答里是 %u）",
                     (unsigned)s_g2_override, (unsigned)s_g2_override, (unsigned)g2);
            s_g2 = s_g2_override;
        }
    }
    ESP_LOGI(TAG, "使用 g2=%u → seed 就绪", (unsigned)s_g2);
    vTaskDelay(pdMS_TO_TICKS(BYD_KA_TO_UID_MS));

    /* 老钥匙身份帧：seed 从种子表算（KA 私钥 + g2），任意帧都能自造 */
    if (s_tab_ok && byd_seed_for_g2((uint16_t)s_g2, s_seed)) {
        byd_build_uid_frame(s_uid, s_seed, fr);
        write_frame(fr, sizeof fr, "用户ID帧");
        vTaskDelay(pdMS_TO_TICKS(BYD_UID_TO_PWD_MS));
        byd_build_pwd_frame(s_pwd, s_seed, fr);
        write_frame(fr, sizeof fr, "口令帧");
    } else {
        ESP_LOGW(TAG, "没有种子表，退回 f(g2)（实车会失败）");
        byd_seed_from_g2(s_g2, s_seed);
        byd_build_uid_frame(s_uid, s_seed, fr);
        write_frame(fr, sizeof fr, "用户ID帧");
        vTaskDelay(pdMS_TO_TICKS(BYD_UID_TO_PWD_MS));
        byd_build_pwd_frame(s_pwd, s_seed, fr);
        write_frame(fr, sizeof fr, "口令帧");
    }
    if (!wait_frame(BYD_RSP_USER_INFO, BYD_STEP_TIMEOUT_MS, pl)) {
        if (s_tab_ok) ESP_LOGE(TAG, "表帧后没有 0x21 鉴权应答");
        else          ESP_LOGE(TAG, "口令帧后没有 0x21 鉴权应答");
        return false;
    }
    /* 判据走原生口径：parseRespCtrlCodeResult(payload)==payload[1] 要等于 PwdCheck(0xE2)；
       isUserInfoAuthPass 看 payload[2]（parseUserAuthResult 里打的就是 recvDataInfo[2]）。 */
    {
        bool ctrl_ok = (pl[1] == 0xE2);
        bool pass = (pl[2] == 0x01);
        ESP_LOGW(TAG, "鉴权应答 ctrl=%02x pass=%u → %s", pl[1], pass,
                 (ctrl_ok && pass) ? "PASS 老钥匙认证通过" : "未通过（核 uid11/pwd14）");
        return ctrl_ok && pass;
    }
}

/* ── 命令发送（WebUI 的控车入口） ─────────────────────────────────────── */
bool byd_send_cmd(uint8_t cmd)
{
    uint8_t fr[BPF_FRAME_LEN];
    uint8_t pl[15];

    /* 0xE7 是车况查询，走 inquiry 帧，不是普通控车帧 */
    if (cmd == 0xE7) {
        bpf_inquiry(fr, s_seq++, (const char *)s_uid, s_pwd);
        write_frame(fr, sizeof fr, "车况查询");
        if (wait_frame(BYD_RSP_CONDITION, BYD_STEP_TIMEOUT_MS, NULL)) {
            ESP_LOGI(TAG, "0x3D 车况回包 —— 链路活着");
            return true;
        }
        ESP_LOGW(TAG, "没等到 0x3D：uid11/pwd14 或这轮会话有问题");
        return false;
    }

    byd_build_ctrl_frame(cmd, s_seq++, s_uid, s_pwd, s_seed, fr);
    if (write_frame(fr, sizeof fr, "控车帧") != 0) return false;
    if (!wait_frame(BYD_RSP_CTRL_CMD, 3000, pl)) {
        ESP_LOGW(TAG, "控车无回执（帧没被车机接受）");
        return false;
    }
    bool ok = (pl[1] == 0xE5) && (pl[2] == cmd) && (pl[3] == 0x01);
    ESP_LOGI(TAG, "控车回执 cmd=%02x result=%02x → %s", pl[2], pl[3], ok ? "成功" : "失败");
    return ok;
}

/* ── 重放认证：normal 流程失败时的应急通道 ──────────────────────────────
   真机 KA 之后 native 会把种子前 12 字节改写成会话密钥（用 f(g2) 解不出真机口令帧，
   2026-12-10 验证过），所以在 createKaFrame 逆完之前，先原样重放 12-09 那一轮的
   KA/uid/pwd 三条帧：同一轮的帧在车机侧是自洽的，没重放保护就可能直接过认证。 */
static bool byd_replay_auth(void)
{
    uint8_t pl[15];
    ESP_LOGW(TAG, "改走重放认证（12-09 同一轮 KA/uid/pwd 原样重发）");
    bpf_asm_reset(&s_asm);

    write_frame(BYD_REPLAY_KA, sizeof BYD_REPLAY_KA, "重放KA");
    if (!wait_frame(BYD_RSP_KA, BYD_STEP_TIMEOUT_MS, pl)) {
        ESP_LOGE(TAG, "重放 KA 无应答：车机有时效/重放保护，或版本帧那步没叫醒");
        return false;
    }
    ESP_LOGW(TAG, "重放 KA 应答 g2=%u status=%02x（这条不用，帧已自带会话密钥）",
             (unsigned)(((uint16_t)pl[3] << 8) | pl[4]), pl[9]);
    vTaskDelay(pdMS_TO_TICKS(BYD_KA_TO_UID_MS));

    write_frame(BYD_REPLAY_UID, sizeof BYD_REPLAY_UID, "重放uid");
    vTaskDelay(pdMS_TO_TICKS(BYD_UID_TO_PWD_MS));
    write_frame(BYD_REPLAY_PWD, sizeof BYD_REPLAY_PWD, "重放pwd");

    if (!wait_frame(BYD_RSP_USER_INFO, BYD_STEP_TIMEOUT_MS, pl)) {
        ESP_LOGE(TAG, "重放后没有 0x21 鉴权应答");
        return false;
    }
    bool ok = (pl[1] == 0xE2) && (pl[2] == 0x01);
    ESP_LOGW(TAG, "重放鉴权应答 ctrl=%02x pass=%u → %s", pl[1], pl[2],
             ok ? "PASS（会话可重放，认证已过）" : "未通过（车机拒了这批旧帧）");
    return ok;
}

/* ── 主流程 ─────────────────────────────────────────────────────────── */
static void byd_task(void *arg)
{
    struct ev e;

    /* 等 host 同步（扫描必须在同步之后） */
    if (xSemaphoreTake(s_sync_done, pdMS_TO_TICKS(20000)) != pdTRUE) {
        ESP_LOGE(TAG, "NimBLE 未同步");
        vTaskDelete(NULL);
        return;
    }

retry:
    /* 清掉上一轮残留：handle、订阅、事件队列 */
    s_svc_start = s_svc_end = 0;
    s_send_val = s_recv_val = 0;
    s_auth_ok = 0;
    if (s_conn != BLE_HS_CONN_HANDLE_NONE) {
        ble_gap_terminate(s_conn, 0x13);
        vTaskDelay(pdMS_TO_TICKS(300));
    }
    while (xQueueReceive(s_evq, &e, 0) == pdTRUE) { }
    {   /* 丢掉上一轮积压的 WebUI 命令 */
        struct app_cmd drop;
        while (s_cmdq && xQueueReceive(s_cmdq, &drop, 0) == pdTRUE) { }
    }

    /* M1-1 扫描 → 连接 */
    set_state(APP_ST_SCAN, NULL);
    start_scan();
    if (xQueueReceive(s_evq, &e, pdMS_TO_TICKS(60000)) != pdTRUE ||
        e.kind != EV_CONNECTED || e.status) {
        set_state(APP_ST_FAIL, "没连上车机（60s 内没扫到带 BYD 标记的广播）");
        ESP_LOGE(TAG, "没连上车机");
        goto done;
    }

    /* M1-2 服务发现 */
    set_state(APP_ST_DISCOVER, NULL);
    if (ble_gattc_disc_svc_by_uuid(s_conn, &UUID_SVC_BYD.u, on_svc, NULL)) {
        set_state(APP_ST_FAIL, "服务发现发起失败");
        goto done;
    }
    if (xQueueReceive(s_evq, &e, pdMS_TO_TICKS(10000)) != pdTRUE ||
        e.kind != EV_SVC_END || e.status || !s_svc_start) {
        set_state(APP_ST_FAIL, "没有 42594420 服务");
        ESP_LOGE(TAG, "服务发现未完成 status=%d handle=%d —— 这台可能不是老钥匙车机（试 00003008 那套）",
                 e.status, s_svc_start);
        goto done;
    }

    /* M1-3 特征发现（按 128 位 UUID 认 send/recv） */
    if (ble_gattc_disc_all_chrs(s_conn, s_svc_start, s_svc_end, on_chr, NULL)) {
        set_state(APP_ST_FAIL, "特征发现发起失败");
        goto done;
    }
    if (xQueueReceive(s_evq, &e, pdMS_TO_TICKS(10000)) != pdTRUE || e.kind != EV_CHR_END) {
        set_state(APP_ST_FAIL, "特征发现超时");
        ESP_LOGE(TAG, "特征发现未完成");
        goto done;
    }
    if (!s_send_val || !s_recv_val) {
        set_state(APP_ST_FAIL, "缺 42590002/42590003");
        ESP_LOGE(TAG, "缺 42590002/42590003 —— 老车机可能要试 00003008 那套服务");
        goto done;
    }

    /* M1-4 订阅下行：找到 2902，写 0x0001 */
    uint16_t cccd = 0;
    ble_gattc_disc_all_dscs(s_conn, s_recv_val, s_svc_end, on_dsc, NULL);
    for (;;) {
        if (xQueueReceive(s_evq, &e, pdMS_TO_TICKS(10000)) != pdTRUE) {
            set_state(APP_ST_FAIL, "描述符发现超时");
            ESP_LOGE(TAG, "描述符超时");
            goto done;
        }
        if (e.kind == EV_DSC) cccd = e.handle;
        if (e.kind == EV_DSC_END) break;
    }
    if (!cccd) { set_state(APP_ST_FAIL, "RECV 没有 2902"); ESP_LOGE(TAG, "RECV 没有 2902"); goto done; }
    {
        const uint8_t on[2] = {0x01, 0x00};
        ESP_LOGI(TAG, "订阅 rc=%d", ble_gattc_write_flat(s_conn, cccd, on, sizeof on, NULL, NULL));
        vTaskDelay(pdMS_TO_TICKS(200));
    }

    /* M2 老钥匙握手 */
    set_state(APP_ST_AUTH, NULL);
    if (!byd_auth()) {
        /* 自造帧的种子模型还没覆盖 KA 之后的会话密钥，先试重放 */
        ESP_LOGW(TAG, "自造帧握手失败，转重放通道再试一次");
        if (!byd_replay_auth()) {
            set_state(APP_ST_FAIL, "握手失败（自造帧 + 重放都没过，看日志）");
            goto done;
        }
        ESP_LOGW(TAG, "重放通道通过：本次认证可用，控车仍需正常种子");
    }
    s_auth_ok = 1;

    /* M3 明文 0xE7 车况查询：回 0x3D 就说明「身份 + 链路」都通了 */
    uint8_t fr[BPF_FRAME_LEN];
    bpf_inquiry(fr, s_seq++, (const char *)s_uid, s_pwd);
    write_frame(fr, sizeof fr, "车况查询");
    if (wait_frame(BYD_RSP_CONDITION, BYD_STEP_TIMEOUT_MS, NULL)) {
        ESP_LOGI(TAG, "OK 0x3D 车况回包 —— 老钥匙链路已实通");
    } else {
        ESP_LOGW(TAG, "没等到 0x3D：先核对 uid11/pwd14 是否与这台车一致");
    }

    set_state(APP_ST_READY, NULL);
    ESP_LOGI(TAG, "READY：WebUI 可发控车命令");
    goto park;

done:
    ESP_LOGW(TAG, "本轮失败，3s 后重扫");
    vTaskDelay(pdMS_TO_TICKS(3000));
    goto retry;

park:
    /* READY 之后：等 WebUI 命令 + 盯断线 */
    for (;;) {
        struct app_cmd c;
        if (s_cmdq && xQueueReceive(s_cmdq, &c, pdMS_TO_TICKS(1000)) == pdTRUE) {
            if (c.kind == APP_CMD_RESCAN) {
                ESP_LOGW(TAG, "WebUI 请求重扫");
                goto retry;
            }
            if (c.kind == APP_CMD_CTRL) {
                bool ok = byd_send_cmd(c.arg);
                (void)ok;
            }
            continue;
        }
        if (s_conn == BLE_HS_CONN_HANDLE_NONE) {
            set_state(APP_ST_FAIL, "链路已断");
            ESP_LOGW(TAG, "READY 态掉线，重来");
            goto retry;
        }
    }
}

/* ── NimBLE 启动 ───────────────────────────────────────────────────── */
static void on_sync(void)
{
    int rc = ble_hs_util_ensure_addr(0);
    if (rc == 0) rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    if (rc) { ESP_LOGE(TAG, "地址初始化 rc=%d", rc); return; }
    ESP_LOGI(TAG, "同步完成 own_addr_type=%d", s_own_addr_type);
    xSemaphoreGive(s_sync_done);
}

static void on_reset(int reason)
{
    ESP_LOGW(TAG, "host reset reason=%d", reason);
}

static void host_task(void *param)
{
    nimble_port_run();
    nimble_port_freertos_deinit();
}

void app_main(void)
{
    /* 先装日志钩子：连 WiFi / BLE 之前的所有日志也能在 WebUI 里看到 */
    webui_log_init();

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }

    if (hex2bin(BYD_PWD14_HEX, s_pwd, BPF_PWD_LEN) != 0) {
        ESP_LOGE(TAG, "BYD_PWD14_HEX 不是 28 个 hex 字符");
    }
    memcpy(s_uid, BYD_UID11, BPF_UID_LEN);
    s_uid[BPF_UID_LEN] = 0;
#if BYD_G2_OVERRIDE
    s_g2_override = BYD_G2_OVERRIDE;      /* 编译期写死的 g2，WebUI 里还能改 */
#endif
    app_cfg_load();                      /* NVS 里的 uid/pwd/g2 覆盖优先于头文件默认值 */
    snprintf(s_car_mac, sizeof s_car_mac, "--");

    s_evq = xQueueCreate(16, sizeof(struct ev));
    s_frq = xQueueCreate(16, sizeof(struct frmsg));
    s_cmdq = xQueueCreate(8, sizeof(struct app_cmd));
    s_sync_done = xSemaphoreCreateBinary();

    /* 上电先跑一遍算法自检（seed / CRC8 / TEA / uid / pwd / ctrl 逐字节对齐实机 oracle） */
    {
        int rc = byd_crypto_selftest();
        if (rc == 0) ESP_LOGI(TAG, "crypto selftest PASS（uid/pwd/ctrl 全向量一致）");
        else ESP_LOGE(TAG, "crypto selftest FAIL code=%d —— 先别连车，算法不对", rc);
    }

    /* 种子表（bydtab 分区，BYDSEED1）：用表头那条 KA 帧 + 表里的 w0，就能算任意 g2 的 seed */
    s_tab_ok = byd_table_init(&s_tab);
    if (s_tab_ok) {
        ESP_LOGI(TAG, "凭据来自编译期 uid=%s pwd=…%02X%02X", (const char *)s_uid,
                 s_pwd[12], s_pwd[13]);

        /* 查表自检：把 g2=5349 的两条帧打出来，和 PC 上算的对比就知道种子表对不对 */
        uint8_t pb[16], ub[16], f1[BPF_FRAME_LEN], f2[BPF_FRAME_LEN];
        if (byd_seed_for_g2(5349, pb)) {
            char hs[33];
            for (int i = 0; i < 16; i++) sprintf(hs + i * 2, "%02x", pb[i]);
            ESP_LOGI(TAG, "种子表自检 g2=5349 seed=%s", hs);
            byd_build_pwd_frame(s_pwd, pb, f2);
            char h2[41];
            for (int i = 0; i < 20; i++) sprintf(h2 + i * 2, "%02x", f2[i]);
            ESP_LOGI(TAG, "            pwd 帧=%s", h2);
            (void)f1; (void)ub;
        }
    }

    /* WiFi 热点 + WebUI 先起（车里没电脑，这是唯一操作入口） */
    webui_start();

    ESP_ERROR_CHECK(nimble_port_init());
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    ble_svc_gap_init();
    ble_svc_gap_device_name_set("byd-key");

    nimble_port_freertos_init(host_task);
    xTaskCreate(byd_task, "byd", 4096, NULL, 6, NULL);
}
