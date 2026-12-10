/* 发一条车控命令（cmd 见 frame_profile.h 的 BYD_CMD_*）。
   返回 true 表示车机回了 0x24 且 result=1。 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

bool byd_send_cmd(uint8_t cmd);

#ifdef __cplusplus
}
#endif