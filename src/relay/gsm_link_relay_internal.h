/* Component-private relay seams; no machine/DSP dependencies. */
#ifndef GSM_LINK_RELAY_INTERNAL_H
#define GSM_LINK_RELAY_INTERNAL_H
#include "relay/gsm_link_relay.h"
#include "gsm/l3/gsm_sms.h"
int gsm_link_relay_i_stage_record(GsmLinkRelay *, int, const GsmLinkWireMsg *);
int gsm_link_relay_i_stage_stream(GsmLinkRelay *, int, unsigned, const GsmLinkWireMsg *);
int gsm_link_relay_i_sms_type(GsmLinkWireType);
int gsm_link_relay_i_error_stream(GsmLinkRelay *, int, unsigned, const GsmLinkWireMsg *, GsmLinkWireCode);
int gsm_link_relay_i_dispatch_record(GsmLinkRelay *, int, const GsmLinkWireMsg *, unsigned, uint64_t);
void gsm_link_relay_i_drain(GsmLinkRelay *, int, unsigned);
void gsm_link_relay_i_base_msg(GsmLinkRelay *, GsmLinkWireMsg *, GsmLinkWireType, const char *, uint64_t);
int gsm_link_relay_i_send_error_retry(GsmLinkRelay *, int, const char *, int, GsmLinkWireCode, int);
int gsm_link_relay_i_send_error(GsmLinkRelay *, int, const char *, int, GsmLinkWireCode);
void gsm_link_relay_sms_volatile_dispatch(GsmLinkRelay *, int, const GsmLinkWireMsg *, uint64_t);
void gsm_link_relay_sms_volatile_poll(GsmLinkRelay *, uint64_t);
int gsm_link_relay_sms_digits(const GsmSmsSubmit *, char *, unsigned);
uint64_t gsm_link_relay_sms_validity(uint8_t);
int gsm_link_relay_sms_deliver(const uint8_t *, unsigned, const char *, uint64_t, uint8_t *, unsigned, unsigned *);
int gsm_link_relay_sms_status_report(unsigned, const uint8_t *, unsigned,
    uint64_t, uint64_t, unsigned, uint8_t *, unsigned, unsigned *);
#endif
