/* Reliable stream ownership and bounded per-stream admission. */
#include "relay/gsm_link_relay_internal.h"
#include <string.h>

static int live(const GsmLinkRelay *r, int h, unsigned stream)
{
    return r && h >= 0 && h < (int)GSM_LINK_RELAY_MAX_CONNS &&
        r->conns[h].used && (stream == 0u || stream == 4u);
}

int gsm_link_relay_i_sms_type(GsmLinkWireType type)
{
    return type == GSM_LINK_WIRE_SMS_SUBMIT || type == GSM_LINK_WIRE_SMS_ACCEPTED ||
        type == GSM_LINK_WIRE_SMS_FETCH || type == GSM_LINK_WIRE_SMS_RESULT ||
        type == GSM_LINK_WIRE_SMS_QUERY || type == GSM_LINK_WIRE_SMS_MEMORY_AVAILABLE;
}

int gsm_link_relay_i_stage_stream(GsmLinkRelay *r, int h, unsigned stream,
                                  const GsmLinkWireMsg *msg)
{
    uint8_t tmp[GSM_LINK_WIRE_MAX_RECORD + 4u], *buf;
    unsigned n, *len, cap;
    if (!live(r,h,stream)) return 0;
    n = gsm_link_wire_build(msg,tmp,sizeof tmp);
    if (!n) return 0;
    buf = stream ? r->conns[h].sms_out_buf : r->conns[h].out_buf;
    len = stream ? &r->conns[h].sms_out_len : &r->conns[h].out_len;
    cap = stream ? sizeof r->conns[h].sms_out_buf : sizeof r->conns[h].out_buf;
    if (n > cap-*len) { r->counters.backpressure++; return 0; }
    memcpy(buf+*len,tmp,n); *len += n; r->counters.tx_records++;
    return 1;
}

int gsm_link_relay_i_stage_record(GsmLinkRelay *r, int h, const GsmLinkWireMsg *msg)
{
    unsigned stream = !r->config.volatile_sms_fixture && gsm_link_relay_i_sms_type(msg->type) ? 4u : 0u;
    return gsm_link_relay_i_stage_stream(r,h,stream,msg);
}

int gsm_link_relay_i_error_stream(GsmLinkRelay *r, int h, unsigned stream,
                                  const GsmLinkWireMsg *request, GsmLinkWireCode code)
{
    GsmLinkWireMsg reply;
    gsm_link_relay_i_base_msg(r,&reply,GSM_LINK_WIRE_ERROR,
        request->has_op_id ? request->op_id : NULL,r->conns[h].session_generation);
    reply.machine_epoch = r->conns[h].machine_epoch;
    reply.body.error.has_op_id = request->has_op_id;
    reply.body.error.code = code;
    return gsm_link_relay_i_stage_stream(r,h,stream,&reply);
}

void gsm_link_relay_i_drain(GsmLinkRelay *r, int h, unsigned stream)
{
    uint8_t *buf; unsigned *len;
    if (!live(r,h,stream)) return;
    buf = stream ? r->conns[h].sms_in_buf : r->conns[h].in_buf;
    len = stream ? &r->conns[h].sms_in_len : &r->conns[h].in_len;
    for (unsigned i=0;i<8u && *len>=4u;++i) {
        GsmLinkWireMsg message;
        uint32_t n = ((uint32_t)buf[0]<<24)|((uint32_t)buf[1]<<16)|((uint32_t)buf[2]<<8)|buf[3];
        if (!n || n>GSM_LINK_WIRE_MAX_RECORD) {
            *len=0u; r->counters.rx_malformed_dropped++; return;
        }
        if (*len<n+4u) return;
        if (gsm_link_wire_parse(buf,n+4u,&message)) {
            if (!gsm_link_relay_i_dispatch_record(r,h,&message,stream,r->now_ms)) return;
            r->counters.rx_records++;
        } else r->counters.rx_malformed_dropped++;
        memmove(buf,buf+n+4u,*len-n-4u); *len-=n+4u;
    }
}

unsigned gsm_link_relay_stream_capacity(const GsmLinkRelay *r, int h, unsigned stream)
{
    if (!live(r,h,stream)) return 0u;
    return stream ? sizeof r->conns[h].sms_in_buf-r->conns[h].sms_in_len :
        sizeof r->conns[h].in_buf-r->conns[h].in_len;
}

int gsm_link_relay_inject_stream(GsmLinkRelay *r, int h, unsigned stream,
                                 const uint8_t *bytes, unsigned count)
{
    uint8_t *buf; unsigned *len;
    if (!bytes || !count || count>gsm_link_relay_stream_capacity(r,h,stream)) return 0;
    buf = stream ? r->conns[h].sms_in_buf : r->conns[h].in_buf;
    len = stream ? &r->conns[h].sms_in_len : &r->conns[h].in_len;
    memcpy(buf+*len,bytes,count); *len+=count;
    gsm_link_relay_i_drain(r,h,stream);
    return 1;
}

void gsm_link_relay_inject(GsmLinkRelay *r, int h, const uint8_t *bytes, unsigned count)
{
    (void)gsm_link_relay_inject_stream(r,h,0u,bytes,count);
}

unsigned gsm_link_relay_peek_stream(const GsmLinkRelay *r, int h, unsigned stream,
                                   const uint8_t **bytes)
{
    if (!bytes || !live(r,h,stream)) return 0u;
    *bytes = stream ? r->conns[h].sms_out_buf : r->conns[h].out_buf;
    return stream ? r->conns[h].sms_out_len : r->conns[h].out_len;
}

int gsm_link_relay_consume_stream(GsmLinkRelay *r, int h, unsigned stream, unsigned count)
{
    uint8_t *buf; unsigned *len;
    if (!live(r,h,stream)) return 0;
    buf = stream ? r->conns[h].sms_out_buf : r->conns[h].out_buf;
    len = stream ? &r->conns[h].sms_out_len : &r->conns[h].out_len;
    if (count>*len) return 0;
    memmove(buf,buf+count,*len-count); *len-=count;
    return 1;
}

unsigned gsm_link_relay_take(GsmLinkRelay *r, int h, uint8_t *out, unsigned cap)
{
    const uint8_t *bytes;
    unsigned n = gsm_link_relay_peek_stream(r,h,0u,&bytes);
    if (!n || !out || !cap) return 0u;
    if (n>cap) n=cap;
    memcpy(out,bytes,n);
    (void)gsm_link_relay_consume_stream(r,h,0u,n);
    return n;
}
