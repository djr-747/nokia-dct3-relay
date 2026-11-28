#ifndef GSM_LINK_RELAY_CAPTURE_H
#define GSM_LINK_RELAY_CAPTURE_H
#include <stdint.h>
#include <stdio.h>
#include "relay/gsm_link_relay_media.h"

/* All storage and I/O belong to the relay daemon. No emulator is involved. */
#define GSM_LINK_CAPTURE_RECORD_BYTES 160u
typedef struct GsmLinkRelayCapture {
    FILE *file;
    char first[33], second[33];
    uint64_t bytes, max_bytes, duration_ms, started_ms, records, filtered;
    unsigned started, limited, failed;
} GsmLinkRelayCapture;
int gsm_link_relay_capture_open(GsmLinkRelayCapture *, const char *path,
    const char *pair, uint64_t max_bytes, uint64_t duration_ms);
void gsm_link_relay_capture_observe(void *, const struct GsmLinkRelay *,
    int, unsigned, const uint8_t *, unsigned, uint64_t);
void gsm_link_relay_capture_close(GsmLinkRelayCapture *);
#endif
