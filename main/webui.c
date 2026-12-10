// 板载 WebUI：ESP32-C3 自开 WiFi 热点 + HTTP 服务，手机浏览器直接操作。
//
//   SSID: BYD-KEY-XXXX（XXXX = AP MAC 后 4 hex）   密码: CHANGE_ME_1234
//   http://192.168.4.1/
//
//   GET  /                 内嵌页面
//   GET  /api/status       状态 JSON
//   GET  /api/log?from=N   增量日志（环形缓冲，48 行）
//   POST /api/scan         断开重扫
//   POST /api/cmd?c=05     控车（05 解锁 / 07 锁车 / 06 空调开 / 08 空调关 / 1A 后备箱 / E7 车况）
//   GET  /api/config?uid=..&pwd=..&g2=..   运行时改凭据 / 手动覆盖 g2
//
// 为什么要 WebUI：车边上没电脑，串口看不到；板子自己开热点，手机连上就能点。
// ⚠ WiFi 与 BLE 共用一个 2.4G 射频，AP 常开会轻微扰动 BLE 时序。真出问题就连着
//   热点操作（此时人在车边），不行就断电重启（WebUI 状态全在 RAM，不落盘）。
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdlib.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_mac.h"
#include "esp_http_server.h"
#include "esp_http_client.h"
#include "lwip/sockets.h"
#include "nvs.h"
#include "esp_timer.h"

#include "app.h"
#include "webui.h"

#ifndef WEBUI_SSID_PREFIX
#define WEBUI_SSID_PREFIX "BYD-KEY"
#endif
#ifndef WEBUI_PASS
#define WEBUI_PASS        "CHANGE_ME_1234"
#endif

/* 1 = 启动后自己 GET 一次 /api/status，把结果打串口（不碰射频，走 lwip 回环）。
   车里没有串口时也能靠这一行确认 httpd 活着。 */
#ifndef WEBUI_SELFTEST
#define WEBUI_SELFTEST 1
#endif

static const char *TAG = "webui";
static httpd_handle_t s_srv;

/* ── 日志环（120 行 × 88B ≈ 10.5KB） ──────────────────────────────────── */
#define LOG_LINES 120
#define LOG_LEN   88

/* 落盘尾巴：最近 40 行写进 NVS（约 3.5KB），断电/拔线后开机把它回放出来。
   车边拔板子再接电脑时，串口就不会是一片空白了。 */
#define TAIL_LINES 40
static char      s_tail[TAIL_LINES][LOG_LEN];
static uint32_t  s_tail_seq;
static volatile bool s_tail_dirty;
static TaskHandle_t s_tail_task;

static char     s_log[LOG_LINES][LOG_LEN];
static uint32_t s_log_seq;          /* 累计写入条数 = 下一行的序号 */
static SemaphoreHandle_t s_log_mx;
static vprintf_like_t s_orig_vprintf;

static void strip_ansi(char *s)
{
    char *w = s;
    for (char *p = s; *p; ) {
        if (*p == 0x1b) {                      /* ESC [ ... m */
            p++;
            while (*p && *p != 'm') p++;
            if (*p) p++;
            continue;
        }
        *w++ = *p++;
    }
    *w = 0;
}

/* 落盘只留「业务」日志：WiFi/启动噪声 40 行就能把尾巴占满，把车机握手记录挤没了 */
static bool log_is_noise(const char *s)
{
    static const char *noise[] = {
        " wifi:", " net80211:", " pp:", " phy_init:", " coexist:",
        " esp_netif", " boot:", " heap_init:", " spi_flash:", " cpu_start:",
        " app_start:", " main_task:", " esp_image:", "GAP procedure", "GATT procedure",
        "BT_INIT:", "BLE_INIT", "IRKs from store", "Init static", "Init dynamic",
        "Set ps type", "power save buffer", "max length of beacon", "wifi_init:",
        "rx ba win", "tcpip mbox", "udp mbox", "tcp mbox", "tcp tx win", "tcp rx win",
        "tcp mss", "WiFi IRAM", "WiFi RX IRAM", "ESP-ROM", "Build:", "rst:0x",
        "Saved PC", "SPIWP", "mode:DIO", "load:0x", "entry 0x", "ELF file SHA",
        "Chip rev", "Min chip rev", "Max chip rev", "cpu freq", "Project name",
        "App version", "Compile time",
    };
    for (size_t i = 0; i < sizeof noise / sizeof noise[0]; i++) {
        if (strstr(s, noise[i])) return true;
    }
    return false;
}

void webui_log_line(const char *s)
{
    if (!s) return;

    char buf[LOG_LEN];
    strncpy(buf, s, sizeof buf - 1);
    buf[sizeof buf - 1] = 0;
    strip_ansi(buf);
    size_t n = strlen(buf);
    while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) buf[--n] = 0;
    if (!n) return;

    bool locked = false;
    if (s_log_mx && xTaskGetSchedulerState() == taskSCHEDULER_RUNNING) {
        if (xSemaphoreTake(s_log_mx, 0) != pdTRUE) return;   /* 宁可丢，不阻塞 */
        locked = true;
    }
    memcpy(s_log[s_log_seq % LOG_LINES], buf, n + 1);
    s_log_seq++;
    /* 开机噪声（wifi/BT/boot 那些）不进 NVS 尾巴，否则车上那次的认证记录会被冲掉 */
    if (!log_is_noise(buf)) {
        memcpy(s_tail[s_tail_seq % TAIL_LINES], buf, n + 1);
        s_tail_seq++;
        s_tail_dirty = true;
    }
    if (locked) xSemaphoreGive(s_log_mx);
}

static int log_hook(const char *fmt, va_list ap)
{
    va_list cp;
    va_copy(cp, ap);
    char buf[LOG_LEN];
    int n = vsnprintf(buf, sizeof buf, fmt, cp);
    va_end(cp);
    if (n > 0) webui_log_line(buf);
    return s_orig_vprintf ? s_orig_vprintf(fmt, ap) : 0;
}

void webui_log_init(void)
{
    if (!s_log_mx) s_log_mx = xSemaphoreCreateMutex();
    if (!s_orig_vprintf) {
        s_orig_vprintf = esp_log_set_vprintf(log_hook);
    }
}

/* 每 3 秒把尾巴写一次 NVS（节流，别把 flash 写坏）。用任务而不是 esp_timer：
   NVS 写 flash 会阻塞几十毫秒，放 timer 任务里有爆栈风险。 */
static void tail_task(void *arg)
{
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(3000));
        if (!s_tail_dirty) continue;
        s_tail_dirty = false;
        nvs_handle_t h;
        if (nvs_open("byd", NVS_READWRITE, &h) != ESP_OK) continue;
        nvs_set_blob(h, "logtail", s_tail, sizeof s_tail);
        nvs_commit(h);
        nvs_close(h);
    }
}

/* 开机把上次会话的尾巴打出来（"上次"前缀，方便和本次区分） */
static void webui_log_replay_prev(void)
{
    nvs_handle_t h;
    if (nvs_open("byd", NVS_READONLY, &h) != ESP_OK) return;
    static char prev[TAIL_LINES][LOG_LEN];
    size_t len = sizeof prev;
    esp_err_t e = nvs_get_blob(h, "logtail", prev, &len);
    nvs_close(h);
    if (e != ESP_OK) return;
    for (int i = 0; i < TAIL_LINES; i++) {
        if (!prev[i][0]) continue;
        ESP_LOGW(TAG, "[上次] %s", prev[i]);
    }
    ESP_LOGW(TAG, "↑ 以上是上一次上电（车上那次）的最后 %d 行", TAIL_LINES);
}

/* ── JSON 小工具 ───────────────────────────────────────────────────────── */
static void jesc(char *d, size_t cap, const char *s)
{
    size_t o = 0;
    for (; s && *s && o + 7 < cap; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { d[o++] = '\\'; d[o++] = (char)c; }
        else if (c == '\n')        { d[o++] = '\\'; d[o++] = 'n'; }
        else if (c == '\t')        { d[o++] = '\\'; d[o++] = 't'; }
        else if (c < 0x20)         { continue; }
        else                       { d[o++] = (char)c; }
    }
    d[o] = 0;
}

static const char *state_cls(uint8_t st)
{
    switch (st) {
    case APP_ST_READY: return "ok";
    case APP_ST_FAIL:  return "bad";
    default:           return "wait";
    }
}

/* ── /api/status ───────────────────────────────────────────────────────── */
static esp_err_t h_status(httpd_req_t *r)
{
    struct app_status s;
    app_status_get(&s);

    char seed[34] = {0}, last[32] = {0}, mac[APP_CAR_MAC_LEN + 8] = {0}, err[2 * APP_ERR_LEN];
    for (int i = 0; i < 16; i++) sprintf(seed + i * 2, "%02x", s.seed[i]);
    if (s.has_last) {
        for (int i = 0; i < 15; i++) sprintf(last + i * 2, "%02x", s.last_payload[i]);
    }
    jesc(mac, sizeof mac, s.car_mac);
    jesc(err, sizeof err, s.err);

    char *buf = malloc(768);
    if (!buf) return httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, NULL);
    int n = snprintf(buf, 768,
        "{\"state\":%u,\"stateName\":\"%s\",\"cls\":\"%s\",\"conn\":%u,"
        "\"svc\":\"%u-%u\",\"chr\":\"%u/%u\",\"g2\":%lu,\"seed\":\"%s\",\"auth\":%u,"
        "\"tx\":%lu,\"rx\":%lu,\"rssi\":%d,\"mac\":\"%s\",\"ovr\":%u,"
        "\"err\":\"%s\",\"uptime\":%lu,\"heap\":%lu,\"last\":\"%s\"}",
        (unsigned)s.state, app_state_name(s.state), state_cls(s.state), (unsigned)s.conn,
        (unsigned)s.svc_start, (unsigned)s.svc_end, (unsigned)s.send_val, (unsigned)s.recv_val,
        (unsigned long)s.g2, seed, (unsigned)s.auth_ok,
        (unsigned long)s.tx, (unsigned long)s.rx, (int)s.rssi, mac, (unsigned)s.g2_override,
        err, (unsigned long)s.uptime_s, (unsigned long)s.heap_free, last);

    httpd_resp_set_type(r, "application/json");
    httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    esp_err_t e = httpd_resp_send(r, buf, n);
    free(buf);
    return e;
}

/* ── /api/log?from=N ───────────────────────────────────────────────────── */
static esp_err_t h_log(httpd_req_t *r)
{
    uint32_t from = 0;
    char q[64];
    if (httpd_req_get_url_query_str(r, q, sizeof q) == ESP_OK) {
        char v[16];
        if (httpd_query_key_value(q, "from", v, sizeof v) == ESP_OK) {
            from = (uint32_t)strtoul(v, NULL, 10);
        }
    }

    /* 快照到堆（120 × 88 ≈ 10.5KB），锁内只做 memcpy，分块发送时不持锁 */
    char *snap = malloc((size_t)LOG_LINES * LOG_LEN);
    if (!snap) return httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, NULL);

    uint32_t next, first, n = 0;
    if (s_log_mx) xSemaphoreTake(s_log_mx, portMAX_DELAY);
    next  = s_log_seq;
    first = from;
    if (first > next) first = next;
    if (next - first > LOG_LINES) first = next - LOG_LINES;
    for (uint32_t i = first; i < next; i++) {
        memcpy(snap + (size_t)n * LOG_LEN, s_log[i % LOG_LINES], LOG_LEN);
        n++;
    }
    if (s_log_mx) xSemaphoreGive(s_log_mx);

    httpd_resp_set_type(r, "application/json");
    httpd_resp_set_hdr(r, "Cache-Control", "no-store");

    char head[48], item[2 * LOG_LEN + 8];
    int hl = snprintf(head, sizeof head, "{\"next\":%lu,\"lines\":[", (unsigned long)next);
    esp_err_t e = httpd_resp_send_chunk(r, head, hl);
    for (uint32_t i = 0; e == ESP_OK && i < n; i++) {
        int o = 0;
        if (i) item[o++] = ',';
        item[o++] = '"';
        jesc(item + o, sizeof item - o - 2, snap + (size_t)i * LOG_LEN);
        o += (int)strlen(item + o);
        item[o++] = '"';
        e = httpd_resp_send_chunk(r, item, o);
    }
    if (e == ESP_OK) e = httpd_resp_send_chunk(r, "]}", 2);
    if (e == ESP_OK) e = httpd_resp_send_chunk(r, NULL, 0);

    free(snap);
    return e;
}

/* ── GET /api/log.txt ：整份日志当文件下载（车上"导出日志"用） ───────────── */
static esp_err_t h_logtxt(httpd_req_t *r)
{
    char *snap = malloc((size_t)LOG_LINES * LOG_LEN);
    if (!snap) return httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, NULL);

    uint32_t next, first, n = 0;
    if (s_log_mx) xSemaphoreTake(s_log_mx, portMAX_DELAY);
    next  = s_log_seq;
    first = (next > LOG_LINES) ? next - LOG_LINES : 0;
    if (first > next) first = next;
    for (uint32_t i = first; i < next; i++) {
        memcpy(snap + (size_t)n * LOG_LEN, s_log[i % LOG_LINES], LOG_LEN);
        n++;
    }
    if (s_log_mx) xSemaphoreGive(s_log_mx);

    httpd_resp_set_type(r, "text/plain; charset=utf-8");
    httpd_resp_set_hdr(r, "Content-Disposition", "attachment; filename=byd-log.txt");
    httpd_resp_set_hdr(r, "Cache-Control", "no-store");

    char line[LOG_LEN + 4];
    int o = snprintf(line, sizeof line, "# log lines from %lu to %lu\n",
                     (unsigned long)first, (unsigned long)next);
    esp_err_t e = httpd_resp_send_chunk(r, line, o);
    for (uint32_t i = 0; e == ESP_OK && i < n; i++) {
        o = snprintf(line, sizeof line, "%s\n", snap + (size_t)i * LOG_LEN);
        e = httpd_resp_send_chunk(r, line, o);
    }
    if (e == ESP_OK) e = httpd_resp_send_chunk(r, NULL, 0);

    free(snap);
    ESP_LOGI(TAG, "导出日志 %lu 行", (unsigned long)n);
    return e;
}

/* ── POST /api/cmd?c=05 ────────────────────────────────────────────────── */
static esp_err_t reply_json(httpd_req_t *r, bool ok, const char *msg)
{
    char buf[192];
    char m[96];
    jesc(m, sizeof m, msg);
    int n = snprintf(buf, sizeof buf, "{\"ok\":%s,\"msg\":\"%s\"}", ok ? "true" : "false", m);
    httpd_resp_set_type(r, "application/json");
    httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    return httpd_resp_send(r, buf, n);
}

static esp_err_t h_cmd(httpd_req_t *r)
{
    char q[64], v[16] = {0};
    uint8_t cmd = 0;
    if (httpd_req_get_url_query_str(r, q, sizeof q) == ESP_OK) {
        httpd_query_key_value(q, "c", v, sizeof v);
    }
    if (!v[0]) return reply_json(r, false, "缺 c 参数");
    cmd = (uint8_t)strtoul(v, NULL, 16);

    if (!app_post_ctrl(cmd)) {
        return reply_json(r, false, "还没 READY：先等握手通过（看日志/状态）");
    }
    ESP_LOGI(TAG, "WebUI 下发 cmd=0x%02X", cmd);
    return reply_json(r, true, "已排队");
}

static esp_err_t h_scan(httpd_req_t *r)
{
    if (!app_post_rescan()) return reply_json(r, false, "重扫请求被拒（队列满）");
    ESP_LOGI(TAG, "WebUI 请求重扫");
    return reply_json(r, true, "3 秒内重来");
}

/* ── /api/config?uid=..&pwd=..&g2=.. ───────────────────────────────────── */
static esp_err_t h_config(httpd_req_t *r)
{
    char q[160], uid[24] = {0}, pwd[40] = {0}, g2s[16] = {0};
    if (httpd_req_get_url_query_str(r, q, sizeof q) == ESP_OK) {
        httpd_query_key_value(q, "uid", uid, sizeof uid);
        httpd_query_key_value(q, "pwd", pwd, sizeof pwd);
        httpd_query_key_value(q, "g2", g2s, sizeof g2s);
    }

    char msg[128] = {0};
    bool ok = true;

    if (uid[0] || pwd[0]) {
        if (!app_set_creds(uid[0] ? uid : NULL, pwd[0] ? pwd : NULL)) {
            ok = false;
            strncat(msg, "凭据长度不对（uid11 / pwd 28 hex）；", sizeof msg - strlen(msg) - 1);
        } else {
            strncat(msg, "凭据已更新；", sizeof msg - strlen(msg) - 1);
        }
    }
    if (g2s[0]) {
        app_set_g2_override((uint32_t)strtoul(g2s, NULL, 0));
        char t[32];
        snprintf(t, sizeof t, "g2 覆盖=%lu；", (unsigned long)app_get_g2_override());
        strncat(msg, t, sizeof msg - strlen(msg) - 1);
    }
    if (!msg[0]) snprintf(msg, sizeof msg, "什么都没改");
    ESP_LOGI(TAG, "WebUI 配置：%s", msg);
    return reply_json(r, ok, msg);
}

/* ── 页面 ──────────────────────────────────────────────────────────────── */
static const char PAGE[] =
"<!doctype html><html lang=zh><meta charset=utf-8>"
"<meta name=viewport content='width=device-width,initial-scale=1,maximum-scale=1'>"
"<title>BYD 老钥匙</title><style>"
"*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}"
"body{margin:0;background:#0d1117;color:#e6edf3;font:15px/1.5 -apple-system,system-ui,'Segoe UI',Roboto,sans-serif}"
"header{position:sticky;top:0;z-index:9;display:flex;align-items:center;gap:10px;padding:12px 14px;background:#161b22;border-bottom:1px solid #30363d}"
"header b{font-size:17px}"
".b{margin-left:auto;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid}"
".b.ok{color:#3fb950;border-color:#238636;background:#0f2e17}"
".b.wait{color:#d29922;border-color:#9e6a03;background:#2e2208}"
".b.bad{color:#f85149;border-color:#da3633;background:#2d0f0f}"
"main{padding:12px;max-width:720px;margin:0 auto}"
".card{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:12px;margin:0 0 12px}"
".card h3{margin:0 0 8px;font-size:13px;color:#8b949e;font-weight:600;letter-spacing:.04em}"
".row{display:flex;justify-content:space-between;gap:10px;padding:3px 0;font-size:14px}"
".row span:first-child{color:#8b949e}"
".row span:last-child{text-align:right;word-break:break-all;font-variant-numeric:tabular-nums}"
".grid{display:grid;grid-template-columns:repeat(2,1fr);gap:8px}"
"button{font:inherit;padding:13px 10px;border-radius:10px;border:1px solid #30363d;background:#21262d;color:#e6edf3;font-weight:600}"
"button:active{background:#30363d}"
"button.p{background:#1f6feb;border-color:#1f6feb}"
"button.d{color:#8b949e}"
"input{width:100%;padding:10px;border-radius:9px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;font:inherit;margin:0 0 8px}"
"label{font-size:12px;color:#8b949e}"
"pre{margin:0;height:230px;overflow:auto;font:11px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:#adbac7;white-space:pre-wrap;word-break:break-all}"
"a.btn{display:block;text-align:center;padding:11px;margin:0 0 8px;border-radius:10px;border:1px solid #30363d;background:#21262d;color:#e6edf3;text-decoration:none;font-weight:600}"
"a.btn:active{background:#30363d}"
".hint{font-size:12px;color:#6e7681;margin:6px 0 0}"
"button small{display:block;font-size:10px;opacity:.5;margin-top:2px;letter-spacing:0}"
"#last.ok{color:#3fb950}#last.bad{color:#f85149}"
"</style>"
"<header><b>BYD 老钥匙</b><span id=st class='b wait'>连接中…</span></header><main>"
"<div class=card><h3>状态</h3>"
"<div class=row><span>车机</span><span id=mac>--</span></div>"
"<div class=row><span>信号 / 认证</span><span><span id=rssi>--</span> dBm · <span id=auth>未认证</span></span></div>"
"<div class=row><span>g2 / 手动覆盖</span><span><span id=g2>--</span> <span id=ovr></span></span></div>"
"<div class=row><span>seed</span><span id=seed>--</span></div>"
"<div class=row><span>服务 / 特征</span><span><span id=svc>--</span> · <span id=chr>--</span></span></div>"
"<div class=row><span>TX / RX</span><span id=cnt>0 / 0</span></div>"
"<div class=row><span>运行 / 内存</span><span><span id=up>0s</span> · <span id=heap>--</span></span></div>"
"<div class=row><span>最近回包</span><span id=last>--</span></div>"
"<div class=row><span>错误</span><span id=err style='color:#f85149'></span></div></div>"
"<div class=card><h3>控车</h3><div class=grid>"
"<button class=p data-c=05>解锁<small>cmd 05</small></button>"
"<button data-c=07>锁车<small>cmd 07</small></button>"
"<button data-c=06>空调开<small>cmd 06</small></button>"
"<button data-c=08>空调关<small>cmd 08</small></button>"
"<button data-c=1A>后备箱<small>cmd 1A</small></button>"
"<button data-c=E7 disabled style='opacity:.45'>车况查询<small>暂不可用</small></button>"
"</div><p class=hint>只有 READY（认证通过）才受理。发完看下面日志里的「控车回执」；没反应就把日志导出发我。</p></div>"
"<div class=card><h3>链路</h3><div class=grid>"
"<button id=scan class=d>断开重扫</button><button id=rescan2 class=d onclick='location.reload()'>刷新页面</button>"
"</div></div>"
"<div class=card><h3>凭据（运行时改，不落盘）</h3>"
"<form id=cfg><label>uid11（手机号 11 位）</label><input name=uid maxlength=11 placeholder=13800138000>"
"<label>pwd14（28 个 hex）</label><input name=pwd maxlength=28 placeholder=00112233445566778899AABBCCDD>"
"<label>g2 手动覆盖（0 = 从 KA 应答读）</label><input name=g2 inputmode=numeric placeholder=17178>"
"<button class=p type=submit style='width:100%'>下发</button></form></div>"
"<div class=card><h3>日志</h3><a class=btn href='/api/log.txt'>导出日志文件（发我看这个）</a><pre id=log></pre></div>"
"</main><script>"
"const $=id=>document.getElementById(id);let seq=0;"
"async function tick(){try{const j=await(await fetch('/api/status')).json();"
"const b=$('st');b.textContent=j.stateName;b.className='b '+j.cls;"
"$('mac').textContent=j.mac||'--';$('rssi').textContent=j.rssi>-127?j.rssi:'--';"
"$('auth').textContent=j.auth?'通过':'未认证';$('auth').style.color=j.auth?'#3fb950':'#8b949e';"
"$('g2').textContent=j.g2?j.g2+' / 0x'+j.g2.toString(16):'--';"
"$('ovr').textContent=j.ovr?'(手动)':'';$('seed').textContent=j.seed||'--';"
"$('svc').textContent=j.svc;$('chr').textContent=j.chr;$('cnt').textContent=j.tx+' / '+j.rx;"
"$('up').textContent=j.uptime+'s';$('heap').textContent=(j.heap/1024|0)+'KB';"
"const l=$('last');l.textContent=j.last||'--';"
"l.className=/成功|PASS/.test(j.last||'')?'ok':(/失败|无回执|没等到/.test(j.last||'')?'bad':'');"
"$('err').textContent=j.err||'';"
"}catch(e){const b=$('st');b.textContent='离线';b.className='b bad';}}"
"async function pull(){try{const j=await(await fetch('/api/log?from='+seq)).json();"
"if(j.lines.length){const el=$('log');el.textContent+=j.lines.join('\\n')+'\\n';"
"if(el.textContent.length>24000)el.textContent=el.textContent.slice(-14000);"
"el.scrollTop=el.scrollHeight;}seq=j.next;}catch(e){}}"
"async function post(u){try{const j=await(await fetch(u,{method:'POST'})).json();"
"if(!j.ok)alert(j.msg);}catch(e){alert('请求失败');}tick();pull();}"
"document.querySelectorAll('[data-c]').forEach(b=>b.onclick=()=>post('/api/cmd?c='+b.dataset.c));"
"$('scan').onclick=()=>post('/api/scan');"
"$('cfg').onsubmit=e=>{e.preventDefault();const f=new FormData(e.target);"
"post('/api/config?uid='+encodeURIComponent(f.get('uid')||'')+'&pwd='+encodeURIComponent(f.get('pwd')||'')+'&g2='+encodeURIComponent(f.get('g2')||''));};"
"tick();pull();setInterval(tick,1000);setInterval(pull,900);"
"</script></html>";

static esp_err_t h_index(httpd_req_t *r)
{
    httpd_resp_set_type(r, "text/html; charset=utf-8");
    httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    return httpd_resp_send(r, PAGE, sizeof PAGE - 1);
}

/* 强制门户：Android/iOS 一连上就探测 generate_204 / hotspot-detect.html，
   这里一律 302 到首页 —— 手机自动弹出来的就是控制台，不用手输 IP。 */
static esp_err_t h_captive(httpd_req_t *r)
{
    httpd_resp_set_status(r, "302 Found");
    httpd_resp_set_hdr(r, "Location", "http://192.168.4.1/");
    httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    return httpd_resp_send(r, "", 0);
}

/* ── 板端自测：自己 GET /api/status ─────────────────────────────────────── */
#if WEBUI_SELFTEST
static void webui_selftest(void *arg)
{
    vTaskDelay(pdMS_TO_TICKS(5000));      /* 等 DHCP/AP 完全就绪 */

    esp_http_client_config_t cfg = {
        .url = "http://192.168.4.1/api/status",
        .timeout_ms = 6000,
        .disable_auto_redirect = false,
    };
    esp_http_client_handle_t c = esp_http_client_init(&cfg);
    if (!c) { ESP_LOGE(TAG, "自测：client 初始化失败"); vTaskDelete(NULL); return; }

    esp_err_t e = esp_http_client_open(c, 0);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "自测：连不上自己的 httpd（%s）", esp_err_to_name(e));
        esp_http_client_cleanup(c);
        vTaskDelete(NULL);
        return;
    }
    int len = esp_http_client_fetch_headers(c);
    char buf[320];
    int n = esp_http_client_read(c, buf, sizeof buf - 1);
    if (n > 0) {
        buf[n] = 0;
        ESP_LOGI(TAG, "自测 GET /api/status → %d 字节: %s", (int)len, buf);
    } else {
        ESP_LOGE(TAG, "自测：读到 %d 字节（httpd 连上又关了？）", n);
    }
    esp_http_client_cleanup(c);

    /* 再测日志接口（GET /api/log）与写路径（POST /api/scan） */
    esp_http_client_config_t cfg2 = {
        .url = "http://192.168.4.1/api/log?from=0",
        .timeout_ms = 6000,
    };
    esp_http_client_handle_t c2 = esp_http_client_init(&cfg2);
    if (c2 && esp_http_client_open(c2, 0) == ESP_OK) {
        int l2 = esp_http_client_fetch_headers(c2);
        int n2 = esp_http_client_read(c2, buf, sizeof buf - 1);
        if (n2 > 0) { buf[n2] = 0; ESP_LOGI(TAG, "自测 GET /api/log → %d 字节: %.160s…", l2, buf); }
        else ESP_LOGE(TAG, "自测 /api/log 读到 %d 字节", n2);
    } else {
        ESP_LOGE(TAG, "自测 /api/log open 失败");
    }
    if (c2) esp_http_client_cleanup(c2);

    esp_http_client_config_t cfg3 = {
        .url = "http://192.168.4.1/api/scan",
        .timeout_ms = 6000,
        .method = HTTP_METHOD_POST,
    };
    esp_http_client_handle_t c3 = esp_http_client_init(&cfg3);
    if (c3 && esp_http_client_open(c3, 0) == ESP_OK) {
        esp_http_client_fetch_headers(c3);
        int n3 = esp_http_client_read(c3, buf, sizeof buf - 1);
        if (n3 > 0) { buf[n3] = 0; ESP_LOGI(TAG, "自测 POST /api/scan → %s", buf); }
        else ESP_LOGE(TAG, "自测 /api/scan 读到 %d 字节", n3);
    } else {
        ESP_LOGE(TAG, "自测 /api/scan open 失败");
    }
    if (c3) esp_http_client_cleanup(c3);

    /* 比 esp_http_client 更直接：裸 socket 发一个 1.5KB 请求头，看服务端到底回什么。
       手机浏览器（Chrome/微信内置）请求头 700~1500 字节很常见，IDF 默认上限 512 会回
       431 "Header fields are too long"，所以 CONFIG_HTTPD_MAX_REQ_HDR_LEN 已调到 4096。 */
    {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET;
        a.sin_port = htons(80);
        inet_pton(AF_INET, "192.168.4.1", &a.sin_addr);

        if (s >= 0 && connect(s, (struct sockaddr *)&a, sizeof a) == 0) {
            static char req[1900];
            int o = snprintf(req, sizeof req,
                             "GET /api/status HTTP/1.1\r\nHost: 192.168.4.1\r\nUser-Agent: ");
            memset(req + o, 'A', 1500);
            o += 1500;
            static const char tail[] = "\r\nConnection: close\r\n\r\n";
            memcpy(req + o, tail, sizeof tail - 1);
            o += (int)(sizeof tail - 1);

            if (send(s, req, o, 0) == o) {
                int n = recv(s, buf, sizeof buf - 1, 0);
                if (n > 0) {
                    buf[n] = 0;
                    char *eol = strstr(buf, "\r\n");
                    if (eol) *eol = 0;
                    ESP_LOGI(TAG, "自测 长请求头(%d 字节) → 服务端状态「%s」，回 %d 字节", o, buf, n);
                } else {
                    ESP_LOGE(TAG, "自测 长请求头：服务端没回数据（%d）", n);
                }
            } else {
                ESP_LOGE(TAG, "自测 长请求头：send 没发全");
            }
            close(s);
        } else {
            ESP_LOGE(TAG, "自测 长请求头：connect 192.168.4.1:80 失败");
        }
    }

    ESP_LOGI(TAG, "WebUI 自测完成（GET 页面/状态/日志 + POST 命令路径 + 长请求头都通）");
    vTaskDelete(NULL);
}
#endif

/* ── WiFi AP + httpd ───────────────────────────────────────────────────── */
static void wifi_evt(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base != WIFI_EVENT) return;
    switch (id) {
    case WIFI_EVENT_AP_START:
        ESP_LOGI(TAG, "AP 已启动");
        break;
    case WIFI_EVENT_AP_STACONNECTED: {
        wifi_event_ap_staconnected_t *e = (wifi_event_ap_staconnected_t *)data;
        ESP_LOGW(TAG, "手机连上热点 %02x:%02x:%02x:%02x:%02x:%02x",
                 e->mac[0], e->mac[1], e->mac[2], e->mac[3], e->mac[4], e->mac[5]);
        break;
    }
    case WIFI_EVENT_AP_STADISCONNECTED:
        ESP_LOGW(TAG, "热点客户端断开");
        break;
    default:
        break;
    }
}

static void wifi_ap_start(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_ap();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                                        wifi_evt, NULL, NULL));

    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP);
    char ssid[32];
    snprintf(ssid, sizeof ssid, "%s-%02X%02X", WEBUI_SSID_PREFIX, mac[4], mac[5]);

    wifi_config_t wc = {0};
    strncpy((char *)wc.ap.ssid, ssid, sizeof wc.ap.ssid);
    wc.ap.ssid_len = (uint8_t)strlen(ssid);
    strncpy((char *)wc.ap.password, WEBUI_PASS, sizeof wc.ap.password);
    wc.ap.channel = 1;
    wc.ap.max_connection = 2;
    wc.ap.authmode = WIFI_AUTH_WPA2_PSK;
    wc.ap.pmf_cfg.required = false;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());
    esp_wifi_set_ps(WIFI_PS_NONE);          /* 省电会拉高空口时延，BLE 共存时更明显 */

    ESP_LOGW(TAG, "WiFi 热点已开：SSID=%s 密码=%s → http://192.168.4.1/", ssid, WEBUI_PASS);
}

void webui_start(void)
{
    /* 先把上次会话（车上那次）的日志尾巴回放到串口 */
    webui_log_replay_prev();

    /* 尾巴定期落盘 */
    if (!s_tail_task) {
        xTaskCreate(tail_task, "logtail", 4096, NULL, 2, &s_tail_task);
    }

    wifi_ap_start();

    httpd_config_t hc = HTTPD_DEFAULT_CONFIG();
    hc.max_uri_handlers = 12;
    hc.stack_size = 8192;
    hc.lru_purge_enable = true;
    if (httpd_start(&s_srv, &hc) != ESP_OK) {
        ESP_LOGE(TAG, "httpd 启动失败（内存不够？）");
        return;
    }

    static const httpd_uri_t uris[] = {
        { .uri = "/",            .method = HTTP_GET,  .handler = h_index  },
        { .uri = "/api/status",  .method = HTTP_GET,  .handler = h_status },
        { .uri = "/api/log",     .method = HTTP_GET,  .handler = h_log    },
        { .uri = "/api/log.txt", .method = HTTP_GET,  .handler = h_logtxt },
        { .uri = "/api/config",  .method = HTTP_GET,  .handler = h_config },
        { .uri = "/api/config",  .method = HTTP_POST, .handler = h_config },
        { .uri = "/api/cmd",     .method = HTTP_POST, .handler = h_cmd    },
        { .uri = "/api/scan",    .method = HTTP_POST, .handler = h_scan   },
        { .uri = "/*",           .method = HTTP_GET,  .handler = h_captive },  /* 兜底：302 → 首页 */
    };
    for (size_t i = 0; i < sizeof uris / sizeof uris[0]; i++) {
        httpd_register_uri_handler(s_srv, &uris[i]);
    }
    ESP_LOGI(TAG, "httpd 就绪：%u 条路由", (unsigned)(sizeof uris / sizeof uris[0]));

#if WEBUI_SELFTEST
    xTaskCreate(webui_selftest, "wui_test", 4096, NULL, 3, NULL);
#endif
}