#ifndef BYEDPI_FFI_H
#define BYEDPI_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*ByedpiPacketCallback)(void *ctx, const uint8_t *data, size_t len, int proto);

int byedpi_start(const char *config_json);
int byedpi_ios_start(const char *config_json, ByedpiPacketCallback write_cb, void *ctx);
int byedpi_ios_push_packet(const uint8_t *data, size_t len);
int byedpi_stop(void);
int byedpi_is_running(void);
char *byedpi_stats_json(void);
char *byedpi_diagnostics_json(const char *config_json);
void byedpi_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* BYEDPI_FFI_H */
