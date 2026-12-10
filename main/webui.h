// 板载 WebUI：ESP32-C3 自己开 WiFi 热点 + HTTP 服务，手机浏览器直接操作。
// 车里没法把板子连电脑时，这条是唯一入口。
#pragma once
#include <stddef.h>

/* 尽早调用（app_main 一进来就调）：建日志环 + 装 esp_log 的 vprintf 钩子 */
void webui_log_init(void);

/* 日志镜像：给 vprintf 钩子用；任何任务/中断上下文都能调，拿不到锁就丢 */
void webui_log_line(const char *s);

/* WiFi AP + httpd 起来（要 nvs_flash_init 之后调） */
void webui_start(void);