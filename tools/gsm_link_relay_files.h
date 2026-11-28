#ifndef GSM_LINK_RELAY_FILES_H
#define GSM_LINK_RELAY_FILES_H
#include "relay/gsm_link_relay.h"
int gsm_link_relay_file_load(const char *path, GsmLinkRelayConfig *cfg, uint64_t *generation);
int gsm_link_relay_file_status(const char *path, const GsmLinkRelay *relay, uint64_t generation);
#endif
