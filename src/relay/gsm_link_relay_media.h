/* Opt-in relay transport observation; never a routing/protocol input. */
#ifndef GSM_LINK_RELAY_MEDIA_H
#define GSM_LINK_RELAY_MEDIA_H
#include <stdint.h>
struct GsmLinkRelay;
enum GsmLinkRelayMediaStage {
    GSM_LINK_RELAY_MEDIA_RX = 1, /* authenticated, accepted by relay */
    GSM_LINK_RELAY_MEDIA_TX = 2, /* handed to QUIC, not a remote receipt */
    GSM_LINK_RELAY_MEDIA_DROP = 3 /* destination transport not ready */
};
typedef void (*GsmLinkRelayMediaObserver)(void *, const struct GsmLinkRelay *,
    int connection, unsigned stage, const uint8_t *, unsigned, uint64_t now_ms);
#endif
