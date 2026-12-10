#include "byd_table.h"

#include <string.h>
#include "esp_log.h"
#include "esp_partition.h"

static const char *TAG = "bydtab";

static const esp_partition_t *s_part;
static byd_tab_head_t s_head;
static bool s_ready;

bool byd_table_init(byd_tab_head_t *out)
{
    s_ready = false;
    s_part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, 0x40, "bydtab");
    if (!s_part) {
        ESP_LOGW(TAG, "没有 bydtab 分区（还没烧种子表）");
        return false;
    }

    uint8_t head[BYD_TAB_HEAD_LEN];
    if (esp_partition_read(s_part, 0, head, sizeof head) != ESP_OK) {
        ESP_LOGE(TAG, "读表头失败");
        return false;
    }
    static const char magic[8] = { 'B','Y','D','S','E','E','D','1' };
    if (memcmp(head, magic, 8) != 0) {
        ESP_LOGE(TAG, "表魔数不对：%c%c%c%c（分区里不是 BYDSEED1）", head[0], head[1], head[2], head[3]);
        return false;
    }
    memcpy(s_head.ka, head + 8, 20);
    memcpy(&s_head.w1, head + 0x1C, 4);
    memcpy(&s_head.w2, head + 0x20, 4);
    memcpy(&s_head.c3, head + 0x24, 4);
    memcpy(s_head.basis, head + 0x28, sizeof s_head.basis);

    s_ready = true;
    if (out) *out = s_head;
    ESP_LOGI(TAG, "种子表就绪 @0x%x：W1=%08X W2=%08X C3=%08X basis0=%08X",
             (unsigned)s_part->address, (unsigned)s_head.w1, (unsigned)s_head.w2,
             (unsigned)s_head.c3, (unsigned)s_head.basis[0]);
    return true;
}

bool byd_seed_for_g2(uint16_t g2, uint8_t seed[16])
{
    if (!s_ready) return false;

    uint8_t w0b[4];
    if (esp_partition_read(s_part, BYD_TAB_W0_OFF + (size_t)g2 * 4, w0b, 4) != ESP_OK) {
        ESP_LOGE(TAG, "读 w0[%u] 失败", (unsigned)g2);
        return false;
    }
    uint32_t w0 = (uint32_t)w0b[0] | ((uint32_t)w0b[1] << 8) |
                  ((uint32_t)w0b[2] << 16) | ((uint32_t)w0b[3] << 24);

    uint32_t a3 = s_head.c3;
    for (int i = 0; i < 16; i++) {
        if ((g2 >> i) & 1) a3 ^= s_head.basis[i];
    }

    uint32_t v[4] = { w0, s_head.w1, s_head.w2, a3 };
    for (int i = 0; i < 4; i++) {
        seed[i * 4]     = (uint8_t)(v[i]);
        seed[i * 4 + 1] = (uint8_t)(v[i] >> 8);
        seed[i * 4 + 2] = (uint8_t)(v[i] >> 16);
        seed[i * 4 + 3] = (uint8_t)(v[i] >> 24);
    }
    return true;
}