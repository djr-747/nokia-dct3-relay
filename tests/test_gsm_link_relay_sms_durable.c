#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "net/gsm_link_crypto.h"
#include "gsm/l3/gsm_sms.h"
#include "relay/gsm_link_relay.h"
#include "relay/gsm_link_relay_sms_durable.h"
#include "test_gsm_link_relay_fixture.h"

static const char operation[]="00000000000000000000000000000001";
static const char fetch_op[]="00000000000000000000000000000002";

static uint64_t millis(void)
{
    struct timespec ts; assert(!clock_gettime(CLOCK_MONOTONIC,&ts));
    return (uint64_t)ts.tv_sec*1000u+(uint64_t)ts.tv_nsec/1000000u;
}

static void start(Rx *fx, GsmLinkRelaySmsDurable *d, const char *db, int reverse)
{
    GsmLinkStorageConfig storage={0}; uint64_t until=millis()+5000u;
    rx_init(fx);
    if (reverse) {
        GsmLinkRelayCredential swap=fx->cfg.creds[0];
        fx->cfg.creds[0]=fx->cfg.creds[1]; fx->cfg.creds[1]=swap;
        memcpy(fx->secrets[0],fx->cfg.creds[0].device_secret,32u);
        memcpy(fx->secrets[1],fx->cfg.creds[1].device_secret,32u);
        fx->cfg.first_generation=100u;
    }
    storage.worker_path="tools/gsm_link_storage_worker.py"; storage.database_path=db;
    assert(!gsm_link_relay_sms_durable_start(d,&storage));
    fx->cfg.volatile_sms_fixture=0;
    fx->cfg.sms_service=gsm_link_relay_sms_durable_service(d);
    gsm_link_relay_init(&fx->r,&fx->cfg);
    while (!d->storage.ready && !d->storage.failed && millis()<until) {
        gsm_link_relay_sms_durable_poll(d,&fx->r); usleep(1000u);
    }
    assert(d->storage.ready && !d->storage.failed);
}

static void tick(Rx *fx, GsmLinkRelaySmsDurable *d)
{
    gsm_link_relay_poll(&fx->r,++fx->now_ms);
    gsm_link_relay_sms_durable_poll(d,&fx->r);
}

static GsmLinkWireMsg wait_reply(Rx *fx, GsmLinkRelaySmsDurable *d, int h)
{
    GsmLinkWireMsg reply; uint64_t until=millis()+5000u;
    while (!rx_take_stream(fx,h,4u,&reply)) {
        assert(millis()<until); tick(fx,d); usleep(1000u);
    }
    return reply;
}

static void sms_send(Rx *fx, int h, const GsmLinkWireMsg *message)
{
    uint8_t bytes[GSM_LINK_WIRE_MAX_RECORD+4u];
    unsigned n=gsm_link_wire_build(message,bytes,sizeof bytes);
    assert(n && gsm_link_relay_inject_stream(&fx->r,h,4u,bytes,n));
}

static void submit_kind(Rx *fx, int h, int device, const char *op, int report)
{
    /* Concatenated UCS2 segment. The relay must preserve UDH and code units. */
    GsmSmsSubmit sms={0}; uint8_t tpdu[320]; size_t n=0u; GsmLinkWireMsg m;
    const uint8_t udh[]={5,0,3,0x42,2,1}, content[]={0x03,0xa9,0x4e,0x2d};
    sms.first_octet=(uint8_t)(0x51u | (report ? 0x20u : 0u)); sms.message_ref=7u;
    sms.da_digits=6u; sms.da_toa=0x81u; sms.da_len=3u;
    sms.da[0]=0x07u; sms.da[1]=0u; sms.da[2]=0x20u;
    sms.dcs=8u; sms.validity_period=0u; /* Five minutes, shorter than 72 h. */
    sms.udh_len=sizeof udh; memcpy(sms.udh,udh,sizeof udh);
    sms.ud_len=sizeof content; memcpy(sms.ud,content,sizeof content);
    assert(gsm_sms_submit_encode(&sms,tpdu,sizeof tpdu,&n)==GSM_SMS_OK);
    rx_msg_base(&m,GSM_LINK_WIRE_SMS_SUBMIT,op,fx->session[device]);
    assert(gsm_link_wire_base64_encode(tpdu,n,m.body.sms_submit.tpdu_b64,sizeof m.body.sms_submit.tpdu_b64)>0);
    sms_send(fx,h,&m);
}

static void submit(Rx *fx,int h,int device,const char *op)
{
    submit_kind(fx,h,device,op,0);
}

static GsmLinkWireMsg fetch(Rx *fx, GsmLinkRelaySmsDurable *d, int h, int device)
{
    GsmLinkWireMsg m;
    rx_msg_base(&m,GSM_LINK_WIRE_SMS_FETCH,fetch_op,fx->session[device]);
    m.body.sms_fetch.cursor=INT64_MAX; /* Cannot strand an earlier unacked record. */
    sms_send(fx,h,&m); return wait_reply(fx,d,h);
}

static GsmLinkWireMsg report_outcome(Rx *fx, GsmLinkRelaySmsDurable *d, int h, int device,
                              const GsmLinkWireMsg *delivery, GsmLinkWireSmsOutcome outcome, unsigned cause)
{
    GsmLinkWireMsg m;
    rx_msg_base(&m,GSM_LINK_WIRE_SMS_RESULT,delivery->op_id,fx->session[device]);
    m.body.sms_result.outcome=outcome;
    if (cause) { m.body.sms_result.has_rp_cause=1; m.body.sms_result.rp_cause=cause; }
    m.body.sms_result.has_attempt=1;
    strcpy(m.body.sms_result.attempt_id,delivery->body.sms_result.attempt_id);
    sms_send(fx,h,&m); return wait_reply(fx,d,h);
}

static GsmLinkWireMsg report(Rx *fx, GsmLinkRelaySmsDurable *d, int h, int device,
                              const GsmLinkWireMsg *delivery)
{
    return report_outcome(fx,d,h,device,delivery,GSM_LINK_WIRE_SMS_HANDSET_ACKED,0u);
}

static void query(Rx *fx, int h, int device, const char *op)
{
    GsmLinkWireMsg m; rx_msg_base(&m,GSM_LINK_WIRE_SMS_QUERY,op,fx->session[device]);
    sms_send(fx,h,&m);
}

static void durable_roundtrip(const char *db)
{
    Rx fx; GsmLinkRelaySmsDurable d={0}; GsmLinkWireMsg reply, delivery, again;
    uint8_t raw[320]; GsmSmsDeliver decoded; int a,b,n;
    start(&fx,&d,db,0); a=gsm_link_relay_connect(&fx.r); rx_auth_ok(&fx,a,0);
    assert(fx.r.conns[a].services_granted & GSM_LINK_WIRE_CAP_SMS);
    submit(&fx,a,0,operation);
    assert(!rx_take_stream(&fx,a,4u,&reply)); /* No reply before worker commit. */
    reply=wait_reply(&fx,&d,a); assert(reply.type==GSM_LINK_WIRE_SMS_ACCEPTED);
    assert(!strcmp(reply.op_id,operation));
    submit(&fx,a,0,operation); reply=wait_reply(&fx,&d,a);
    assert(reply.type==GSM_LINK_WIRE_SMS_ACCEPTED);
    gsm_link_relay_sms_durable_stop(&d); gsm_link_relay_shutdown(&fx.r);

    /* Server process restart and reordered directory slots: same immutable B. */
    start(&fx,&d,db,1); b=gsm_link_relay_connect(&fx.r); rx_auth_ok(&fx,b,0);
    delivery=fetch(&fx,&d,b,0);
    assert(delivery.type==GSM_LINK_WIRE_SMS_RESULT && delivery.body.sms_result.has_tpdu);
    assert(delivery.body.sms_result.has_attempt && delivery.body.sms_result.has_expires);
    n=gsm_link_wire_base64_decode(delivery.body.sms_result.tpdu_b64,raw,sizeof raw); assert(n>0);
    assert(gsm_sms_deliver_decode(raw,(unsigned)n,&decoded)==GSM_SMS_OK);
    assert(decoded.dcs==8u && decoded.udh_len==6u && decoded.udh[3]==0x42u);
    assert(decoded.ud_len==4u && decoded.ud[0]==3u && decoded.ud[1]==0xa9u);
    assert(decoded.oa_digits==6u && decoded.oa[2]==0x10u); /* Authenticated A. */
    usleep(1100000u);
    again=fetch(&fx,&d,b,0);
    assert(!strcmp(delivery.op_id,again.op_id));
    assert(!strcmp(delivery.body.sms_result.attempt_id,again.body.sms_result.attempt_id));
    assert(!strcmp(delivery.body.sms_result.tpdu_b64,again.body.sms_result.tpdu_b64)); /* Stable SCTS. */
    assert(delivery.body.sms_result.expires_utc_ms==again.body.sms_result.expires_utc_ms);
    a=gsm_link_relay_connect(&fx.r); rx_auth_ok(&fx,a,1);
    query(&fx,a,1,operation); reply=wait_reply(&fx,&d,a);
    assert(reply.body.sms_result.outcome==GSM_LINK_WIRE_SMS_DELIVERING);
    reply=report(&fx,&d,b,0,&delivery);
    assert(reply.type==GSM_LINK_WIRE_SMS_RESULT && reply.body.sms_result.confirmed);
    assert(reply.body.sms_result.outcome==GSM_LINK_WIRE_SMS_HANDSET_ACKED);
    assert(!strcmp(reply.body.sms_result.attempt_id,delivery.body.sms_result.attempt_id));
    reply=report(&fx,&d,b,0,&delivery); assert(reply.body.sms_result.confirmed); /* Replay. */
    gsm_link_relay_sms_durable_stop(&d); gsm_link_relay_shutdown(&fx.r);
    start(&fx,&d,db,0); a=gsm_link_relay_connect(&fx.r); rx_auth_ok(&fx,a,0);
    b=gsm_link_relay_connect(&fx.r); rx_auth_ok(&fx,b,1);
    query(&fx,a,0,operation); reply=wait_reply(&fx,&d,a);
    assert(reply.body.sms_result.outcome==GSM_LINK_WIRE_SMS_HANDSET_ACKED);
    reply=fetch(&fx,&d,b,1); assert(!reply.body.sms_result.has_tpdu);
    gsm_link_relay_sms_durable_stop(&d); gsm_link_relay_shutdown(&fx.r);
    puts("durable relay: offline acceptance, directory reorder, stable Unicode/UDH/SCTS, durable result replay");
}

static GsmLinkWireMsg memory_notice(Rx *fx,GsmLinkRelaySmsDurable *d,int h,int device,const char *op)
{
    GsmLinkWireMsg m; rx_msg_base(&m,GSM_LINK_WIRE_SMS_MEMORY_AVAILABLE,op,fx->session[device]);
    sms_send(fx,h,&m); return wait_reply(fx,d,h);
}

static void memory_notice_durability(const char *db)
{
    Rx fx; GsmLinkRelaySmsDurable d={0}; GsmLinkWireMsg reply,delivery,retry,m;
    const char *notice="eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    int a,b;
    start(&fx,&d,db,0); a=gsm_link_relay_connect(&fx.r); b=gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx,a,0); rx_auth_ok(&fx,b,1);
    submit(&fx,a,0,operation); reply=wait_reply(&fx,&d,a); assert(reply.type==GSM_LINK_WIRE_SMS_ACCEPTED);
    delivery=fetch(&fx,&d,b,1); assert(delivery.body.sms_result.has_tpdu);
    reply=report_outcome(&fx,&d,b,1,&delivery,GSM_LINK_WIRE_SMS_FAILED,22u);
    assert(reply.body.sms_result.confirmed && reply.body.sms_result.outcome==GSM_LINK_WIRE_SMS_WAITING);
    reply=fetch(&fx,&d,b,1); assert(!reply.body.sms_result.has_tpdu);
    reply=memory_notice(&fx,&d,a,0,notice); assert(reply.type==GSM_LINK_WIRE_SMS_ACCEPTED);
    reply=fetch(&fx,&d,b,1); assert(!reply.body.sms_result.has_tpdu); /* Authenticated A cannot unblock B. */
    assert(!kill(d.storage.child,SIGSTOP));
    rx_msg_base(&m,GSM_LINK_WIRE_SMS_MEMORY_AVAILABLE,notice,fx.session[1]); sms_send(&fx,b,&m);
    for (unsigned i=0;i<20u;++i) tick(&fx,&d);
    assert(!rx_take_stream(&fx,b,4u,&reply)); /* Never acknowledge before durable worker commit. */
    assert(!kill(d.storage.child,SIGCONT));
    reply=wait_reply(&fx,&d,b); assert(reply.type==GSM_LINK_WIRE_SMS_ACCEPTED && !strcmp(reply.op_id,notice));
    gsm_link_relay_sms_durable_stop(&d); gsm_link_relay_shutdown(&fx.r);
    start(&fx,&d,db,0); a=gsm_link_relay_connect(&fx.r); b=gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx,a,0); rx_auth_ok(&fx,b,1);
    retry=fetch(&fx,&d,b,1);
    assert(retry.body.sms_result.has_tpdu && !strcmp(retry.op_id,delivery.op_id) &&
        strcmp(retry.body.sms_result.attempt_id,delivery.body.sms_result.attempt_id));
    assert(!strcmp(retry.body.sms_result.tpdu_b64,delivery.body.sms_result.tpdu_b64) &&
        retry.body.sms_result.expires_utc_ms==delivery.body.sms_result.expires_utc_ms);
    reply=report_outcome(&fx,&d,b,1,&retry,GSM_LINK_WIRE_SMS_FAILED,22u);
    assert(reply.body.sms_result.outcome==GSM_LINK_WIRE_SMS_WAITING);
    reply=memory_notice(&fx,&d,b,1,notice); assert(reply.type==GSM_LINK_WIRE_SMS_ACCEPTED);
    reply=fetch(&fx,&d,b,1); assert(!reply.body.sms_result.has_tpdu); /* Replay cannot undo the later failure. */
    reply=memory_notice(&fx,&d,b,1,"ffffffffffffffffffffffffffffffff"); assert(reply.type==GSM_LINK_WIRE_SMS_ACCEPTED);
    delivery=fetch(&fx,&d,b,1); assert(delivery.body.sms_result.has_tpdu);
    reply=report(&fx,&d,b,1,&delivery); assert(reply.body.sms_result.outcome==GSM_LINK_WIRE_SMS_HANDSET_ACKED);
    gsm_link_relay_sms_durable_stop(&d); gsm_link_relay_shutdown(&fx.r);
    puts("durable relay: memory notice is recipient-fenced, commit-gated, restart-safe, and cannot replay over a later RP22");
}

static void requested_report_roundtrip(const char *db)
{
    Rx fx; GsmLinkRelaySmsDurable d={0}; GsmLinkWireMsg reply,delivery,status_delivery,replay;
    uint8_t raw[320],scts[7]; int n,a,b; GsmSmsDeliver decoded; GsmSmsStatusReport status;
    start(&fx,&d,db,0); a=gsm_link_relay_connect(&fx.r); b=gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx,a,0); rx_auth_ok(&fx,b,1);
    submit_kind(&fx,a,0,operation,1); reply=wait_reply(&fx,&d,a);
    assert(reply.type==GSM_LINK_WIRE_SMS_ACCEPTED);
    reply=fetch(&fx,&d,a,0); assert(!reply.body.sms_result.has_tpdu); /* Acceptance is not delivery. */
    delivery=fetch(&fx,&d,b,1);
    n=gsm_link_wire_base64_decode(delivery.body.sms_result.tpdu_b64,raw,sizeof raw);
    assert(n>0 && gsm_sms_deliver_decode(raw,(unsigned)n,&decoded)==GSM_SMS_OK);
    assert(decoded.first_octet & 0x20u); memcpy(scts,decoded.scts,sizeof scts);
    reply=fetch(&fx,&d,a,0); assert(!reply.body.sms_result.has_tpdu); /* Fetch is not delivery. */
    usleep(1100000u);
    reply=report(&fx,&d,b,1,&delivery); assert(reply.body.sms_result.outcome==GSM_LINK_WIRE_SMS_HANDSET_ACKED);
    gsm_link_relay_sms_durable_stop(&d); gsm_link_relay_shutdown(&fx.r);
    start(&fx,&d,db,1); a=gsm_link_relay_connect(&fx.r); b=gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx,a,1); rx_auth_ok(&fx,b,0); /* Directory slots reversed; A still owns its report. */
    status_delivery=fetch(&fx,&d,a,1);
    n=gsm_link_wire_base64_decode(status_delivery.body.sms_result.tpdu_b64,raw,sizeof raw);
    assert(n>0 && gsm_sms_status_report_decode(raw,(unsigned)n,&status)==GSM_SMS_OK);
    assert(status.message_ref==7u && status.status==0u && status.ra_digits==6u && status.ra_toa==0x81u);
    assert(!memcmp(status.ra,(uint8_t[]){7,0,0x20},3u) && !memcmp(status.scts,scts,7u));
    assert(memcmp(status.scts,status.discharge,7u));
    replay=fetch(&fx,&d,a,1);
    assert(!strcmp(status_delivery.op_id,replay.op_id) &&
        !strcmp(status_delivery.body.sms_result.attempt_id,replay.body.sms_result.attempt_id) &&
        !strcmp(status_delivery.body.sms_result.tpdu_b64,replay.body.sms_result.tpdu_b64));
    reply=report_outcome(&fx,&d,a,1,&status_delivery,GSM_LINK_WIRE_SMS_HANDSET_ACKED,0u);
    assert(reply.body.sms_result.confirmed && reply.body.sms_result.outcome==GSM_LINK_WIRE_SMS_HANDSET_ACKED);
    reply=fetch(&fx,&d,a,1); assert(!reply.body.sms_result.has_tpdu); /* No report-of-report. */
    reply=fetch(&fx,&d,b,0); assert(!reply.body.sms_result.has_tpdu);
    query(&fx,a,1,operation); reply=wait_reply(&fx,&d,a);
    assert(reply.body.sms_result.outcome==GSM_LINK_WIRE_SMS_HANDSET_ACKED);
    gsm_link_relay_sms_durable_stop(&d); gsm_link_relay_shutdown(&fx.r);
    puts("durable relay: requested report follows recipient RP result, original MR/RA/SCTS, stable bytes, restart/reorder, own receipt and no recursion");
}

static void backpressure_and_fencing(const char *db)
{
    Rx fx; GsmLinkRelaySmsDurable d={0}; GsmLinkWireMsg reply,m;
    int a,b,reused; uint64_t until;
    start(&fx,&d,db,0); a=gsm_link_relay_connect(&fx.r); b=gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx,a,0); rx_auth_ok(&fx,b,1);
    assert(!kill(d.storage.child,SIGSTOP));
    submit(&fx,a,0,"00000000000000000000000000000011");
    for (unsigned i=0;i<100u;++i) tick(&fx,&d);
    assert(!rx_take_stream(&fx,a,4u,&reply));
    /* Control admission and paging continue while SQLite is stopped. */
    rx_msg_base(&m,GSM_LINK_WIRE_CALL_ORIGINATE,fetch_op,fx.session[0]);
    strcpy(m.body.originate.destination,"700002"); rx_send(&fx,a,&m);
    assert(rx_take(&fx,b,&reply) && reply.type==GSM_LINK_WIRE_PAGE);
    /* Retain a committed acceptance under SMS-only egress pressure. */
    fx.r.conns[a].sms_out_len=sizeof fx.r.conns[a].sms_out_buf;
    assert(!kill(d.storage.child,SIGCONT)); until=millis()+5000u;
    while (d.pending[0].state!=2u) { assert(millis()<until); tick(&fx,&d); usleep(1000u); }
    assert(d.pending[0].reply.type==GSM_LINK_WIRE_SMS_ACCEPTED);
    for (unsigned i=0;i<20u;++i) tick(&fx,&d);
    assert(d.pending[0].state==2u);
    fx.r.conns[a].sms_out_len=0u; tick(&fx,&d);
    assert(rx_take_stream(&fx,a,4u,&reply) && reply.type==GSM_LINK_WIRE_SMS_ACCEPTED);
    assert(!rx_take_stream(&fx,a,4u,&reply));

    /* A committed fact survives a closed/reused connection; its old reply
     * cannot be delivered into the replacement transport/session. */
    submit(&fx,a,0,"00000000000000000000000000000012");
    gsm_link_relay_close(&fx.r,a); reused=gsm_link_relay_connect(&fx.r); assert(reused==a);
    rx_auth_ok(&fx,reused,0);
    until=millis()+5000u;
    while (d.pending[0].state) { assert(millis()<until); tick(&fx,&d); usleep(1000u); }
    assert(!rx_take_stream(&fx,reused,4u,&reply));
    query(&fx,reused,0,"00000000000000000000000000000012"); reply=wait_reply(&fx,&d,reused);
    assert(reply.type==GSM_LINK_WIRE_SMS_RESULT && reply.body.sms_result.outcome==GSM_LINK_WIRE_SMS_WAITING);
    /* Machine re-registration is a separate fence even on the same socket. */
    submit(&fx,reused,0,"00000000000000000000000000000013");
    rx_msg_base(&m,GSM_LINK_WIRE_REGISTER,fetch_op,fx.session[0]);
    m.machine_epoch=m.body.reg.machine_epoch=6u;
    m.body.reg.services=GSM_LINK_WIRE_CAP_VOICE|GSM_LINK_WIRE_CAP_SMS;
    rx_send(&fx,reused,&m); assert(rx_take(&fx,reused,&reply) && reply.type==GSM_LINK_WIRE_REGISTERED);
    until=millis()+5000u;
    while (d.pending[0].state) { assert(millis()<until); tick(&fx,&d); usleep(1000u); }
    assert(!rx_take_stream(&fx,reused,4u,&reply));
    gsm_link_relay_sms_durable_stop(&d); gsm_link_relay_shutdown(&fx.r);
    puts("durable relay: stalled disk preserves voice, retained acceptance, transport/session/machine fencing");
}

static void stream_and_capability_bounds(void)
{
    Rx fx; GsmLinkWireMsg m,reply; int h; uint8_t bytes[5000]; unsigned n;
    rx_init(&fx); fx.cfg.volatile_sms_fixture=0; gsm_link_relay_init(&fx.r,&fx.cfg);
    h=gsm_link_relay_connect(&fx.r); rx_auth_ok(&fx,h,0);
    assert(!(fx.r.conns[h].capabilities_granted & GSM_LINK_WIRE_CAP_SMS));
    assert(!(fx.r.conns[h].services_granted & GSM_LINK_WIRE_CAP_SMS));
    rx_msg_base(&m,GSM_LINK_WIRE_SMS_FETCH,fetch_op,fx.session[0]);
    sms_send(&fx,h,&m); assert(rx_take_stream(&fx,h,4u,&reply));
    assert(reply.type==GSM_LINK_WIRE_ERROR && reply.body.error.code==GSM_LINK_WIRE_UNSUPPORTED);
    n=gsm_link_wire_build(&m,bytes,sizeof bytes); rx_send_raw(&fx,h,bytes,n);
    assert(rx_take(&fx,h,&reply) && reply.body.error.code==GSM_LINK_WIRE_PROTOCOL_ERROR);
    assert(!gsm_link_relay_inject_stream(&fx.r,h,8u,bytes,n));
    gsm_link_relay_shutdown(&fx.r);
    puts("durable relay: no ephemeral production SMS, service intersection and stream separation");
}

static void full_credits_and_worker_failure(const char *db)
{
    Rx fx; GsmLinkRelaySmsDurable d={0}; GsmLinkWireMsg reply;
    char op[33]; int a; unsigned admitted, received=0u; uint64_t until;
    uint8_t extra[5000]={0};
    start(&fx,&d,db,0); a=gsm_link_relay_connect(&fx.r); rx_auth_ok(&fx,a,0);
    assert(!kill(d.storage.child,SIGSTOP));
    for (unsigned i=0;i<GSM_LINK_STORAGE_CREDITS+1u;++i) {
        snprintf(op,sizeof op,"%032x",i+100u); submit(&fx,a,0,op);
    }
    admitted=0u;
    for (unsigned i=0;i<GSM_LINK_STORAGE_CREDITS;++i) admitted+=d.pending[i].state==1u;
    assert(admitted==GSM_LINK_STORAGE_CREDITS && fx.r.conns[a].sms_in_len>=4u);
    admitted=fx.r.conns[a].sms_in_len;
    assert(!gsm_link_relay_inject_stream(&fx.r,a,4u,extra,
        gsm_link_relay_stream_capacity(&fx.r,a,4u)+1u));
    assert(fx.r.conns[a].sms_in_len==admitted); /* Full reliable input is retained. */
    assert(!kill(d.storage.child,SIGCONT)); until=millis()+5000u;
    while (received<GSM_LINK_STORAGE_CREDITS+1u) {
        assert(millis()<until); tick(&fx,&d);
        while (rx_take_stream(&fx,a,4u,&reply)) {
            assert(reply.type==GSM_LINK_WIRE_SMS_ACCEPTED); received++;
        }
        usleep(1000u);
    }
    assert(!fx.r.conns[a].sms_in_len && fx.r.counters.sms_accepted==received);
    /* Killing the worker before it receives the next request produces only a
     * retryable failure. Reopening/replaying uses the same durable operation. */
    assert(!kill(d.storage.child,SIGSTOP));
    submit(&fx,a,0,"000000000000000000000000000000ff");
    assert(!kill(d.storage.child,SIGKILL));
    reply=wait_reply(&fx,&d,a);
    assert(reply.type==GSM_LINK_WIRE_ERROR && reply.body.error.retry);
    assert(fx.r.counters.sms_accepted==received);
    gsm_link_relay_sms_durable_stop(&d); gsm_link_relay_shutdown(&fx.r);
    start(&fx,&d,db,0); a=gsm_link_relay_connect(&fx.r); rx_auth_ok(&fx,a,0);
    submit(&fx,a,0,"000000000000000000000000000000ff"); reply=wait_reply(&fx,&d,a);
    assert(reply.type==GSM_LINK_WIRE_SMS_ACCEPTED);
    gsm_link_relay_sms_durable_stop(&d); gsm_link_relay_shutdown(&fx.r);
    puts("durable relay: full credits retain input; worker death cannot invent acceptance");
}

static void cleanup(const char *directory)
{
    DIR *dir=opendir(directory); struct dirent *entry; char path[1024]; assert(dir);
    while ((entry=readdir(dir))) {
        if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
        snprintf(path,sizeof path,"%s/%s",directory,entry->d_name); assert(!unlink(path));
    }
    assert(!closedir(dir)); assert(!rmdir(directory));
}

int main(void)
{
    char directory[]="/tmp/dct3-relay-sms-XXXXXX", db[512], pressure[512], credits[512], memory[512], reports[512];
    assert(mkdtemp(directory)); snprintf(db,sizeof db,"%s/sms.sqlite",directory);
    snprintf(pressure,sizeof pressure,"%s/pressure.sqlite",directory);
    snprintf(credits,sizeof credits,"%s/credits.sqlite",directory);
    snprintf(memory,sizeof memory,"%s/memory.sqlite",directory);
    snprintf(reports,sizeof reports,"%s/reports.sqlite",directory);
    durable_roundtrip(db); backpressure_and_fencing(pressure); stream_and_capability_bounds();
    full_credits_and_worker_failure(credits);
    memory_notice_durability(memory);
    requested_report_roundtrip(reports);
    cleanup(directory); puts("durable relay: ALL CHECKS PASSED"); return 0;
}
