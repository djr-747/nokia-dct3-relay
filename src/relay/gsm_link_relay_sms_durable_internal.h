#ifndef GSM_LINK_RELAY_SMS_DURABLE_INTERNAL_H
#define GSM_LINK_RELAY_SMS_DURABLE_INTERNAL_H
#include "relay/gsm_link_relay_sms_durable.h"
void gsm_link_relay_sms_durable_reply(GsmLinkRelay *, GsmLinkRelaySmsPending *, const GsmLinkStorageReply *);
void gsm_link_relay_sms_durable_error(GsmLinkRelaySmsPending *, GsmLinkWireCode, int);
#endif
