idf_component_register(
    SRCS "main.c" "byd_frames.c" "byd_crypto.c" "byd_table.c" "webui.c"
    INCLUDE_DIRS "."
    REQUIRES bt nvs_flash esp_timer esp_wifi esp_netif esp_http_server esp_http_client esp_event esp_partition
)