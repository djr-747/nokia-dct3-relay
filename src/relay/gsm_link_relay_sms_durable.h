/* Native relay binding: authenticated protocol -> nonblocking durable store.
 * One network owner calls all methods. No machine state enters this object. */
#ifndef GSM_LINK_RELAY_SMS_DURABLE_H
#define GSM_LINK_RELAY_SMS_DURABLE_H
#include "relay/gsm_link_relay.h"
#include "net/gsm_link_storage.h"

typedef struct GsmLinkRelaySmsPending {
    unsigned state; /* 0 free, 1 storage in flight, 2 reply retained */
    int connection;
    uint64_t job, transport, session, machine;
    GsmLinkWireType request;
    char device_id[129], op_id[33], attempt_id[33];
    GsmLinkWireMsg reply;
} GsmLinkRelaySmsPending;

typedef struct GsmLinkRelaySmsDurable {
    GsmLinkStorage storage;
    GsmLinkRelaySmsPending pending[GSM_LINK_STORAGE_CREDITS];
    uint64_t maintenance_job, last_maintenance_ms;
} GsmLinkRelaySmsDurable;

int gsm_link_relay_sms_durable_start(GsmLinkRelaySmsDurable *, const GsmLinkStorageConfig *);
void gsm_link_relay_sms_durable_stop(GsmLinkRelaySmsDurable *);
GsmLinkRelaySmsService gsm_link_relay_sms_durable_service(GsmLinkRelaySmsDurable *);
void gsm_link_relay_sms_durable_poll(GsmLinkRelaySmsDurable *, GsmLinkRelay *);
#endif
