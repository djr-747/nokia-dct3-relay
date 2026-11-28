#include "relay/gsm_link_relay_sms_durable_internal.h"
#include "relay/gsm_link_relay_internal.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static int available(void *ctx)
{
    GsmLinkRelaySmsDurable *d=ctx;
    return d && d->storage.ready && !d->storage.failed;
}

static int identity(const char *s)
{
    unsigned n=0u;
    for (; n<129u && s[n]; ++n)
        if (!((s[n]>='a' && s[n]<='z') || (s[n]>='A' && s[n]<='Z') ||
              (s[n]>='0' && s[n]<='9') || s[n]=='_' || s[n]=='-')) return 0;
    return n>0u && n<129u;
}

static int route(const GsmLinkRelay *r, const char *extension)
{
    for (unsigned i=0u;i<r->config.cred_count && i<GSM_LINK_RELAY_MAX_DEVICES;++i)
        if ((r->credential_active & (1u<<i)) &&
            !strcmp(r->config.creds[i].extension,extension)) return (int)i;
    return -1;
}

static const char *result_name(GsmLinkWireSmsOutcome outcome)
{
    switch (outcome) {
    case GSM_LINK_WIRE_SMS_HANDSET_ACKED: return "handset-acked";
    case GSM_LINK_WIRE_SMS_FAILED: return "failed";
    case GSM_LINK_WIRE_SMS_DEFERRED: return "deferred";
    case GSM_LINK_WIRE_SMS_UNCERTAIN: return "uncertain";
    default: return NULL;
    }
}

static int submit_args(GsmLinkRelay *r, int device, const GsmLinkWireMsg *m,
                         char *args, unsigned capacity)
{
    uint8_t raw[GSM_LINK_WIRE_SMS_TPDU_MAX]; GsmSmsSubmit submit;
    char extension[33], target[132]; uint64_t ttl=GSM_LINK_RELAY_SMS_TTL_DEFAULT_MS;
    unsigned daily=GSM_LINK_RELAY_SMS_DAILY_DEFAULT;
    int recipient, n=gsm_link_wire_base64_decode(m->body.sms_submit.tpdu_b64,raw,sizeof raw);
    if (n<=0 || gsm_sms_submit_decode(raw,(unsigned)n,&submit)!=GSM_SMS_OK ||
        !gsm_link_relay_sms_digits(&submit,extension,sizeof extension)) return -1;
    recipient=route(r,extension);
    if (recipient>=0) {
        if (!identity(r->config.creds[recipient].device_id)) return -1;
        snprintf(target,sizeof target,"\"%s\"",r->config.creds[recipient].device_id);
    } else strcpy(target,"null"); /* A known operation can still replay after revocation. */
    if (r->config.sms_ttl_max_ms && r->config.sms_ttl_max_ms<ttl) ttl=r->config.sms_ttl_max_ms;
    if (r->config.sms_daily_max && r->config.sms_daily_max<daily) daily=r->config.sms_daily_max;
    if ((submit.first_octet & 0x18u)==0x10u) {
        uint64_t validity=gsm_link_relay_sms_validity(submit.validity_period);
        if (validity<ttl) ttl=validity;
    }
    return snprintf(args,capacity,"{\"sender\":\"%s\",\"recipient\":%s,"
        "\"sender_extension\":\"%s\",\"recipient_extension\":\"%s\","
        "\"op_id\":\"%s\",\"tpdu_base64\":\"%s\",\"validity_ms\":%" PRIu64 ",\"daily_max\":%u}",
        r->config.creds[device].device_id,target,r->config.creds[device].extension,
        extension,m->op_id,m->body.sms_submit.tpdu_b64,ttl,daily);
}

static int request(void *ctx, GsmLinkRelay *r, int h, const GsmLinkWireMsg *m)
{
    GsmLinkRelaySmsDurable *d=ctx; GsmLinkRelaySmsPending *p=NULL;
    char args[2048]; const char *method=NULL; int n=-1, admission, device=r->conns[h].device;
    if (!d || device<0 || (unsigned)device>=r->config.cred_count) return 0;
    for (unsigned i=0;i<GSM_LINK_STORAGE_CREDITS;++i)
        if (!d->pending[i].state) { p=&d->pending[i]; break; }
    if (!p) return 0; /* No side effects before reliable admission. */
    memset(p,0,sizeof *p); p->connection=h; p->request=m->type;
    p->transport=r->conns[h].transport_generation;
    p->session=r->conns[h].session_generation; p->machine=r->conns[h].machine_epoch;
    memcpy(p->device_id,r->config.creds[device].device_id,sizeof p->device_id);
    memcpy(p->op_id,m->op_id,sizeof p->op_id);
    if (!identity(p->device_id)) {
        gsm_link_relay_sms_durable_error(p,GSM_LINK_WIRE_PROTOCOL_ERROR,0); return 1;
    }
    switch (m->type) {
    case GSM_LINK_WIRE_SMS_SUBMIT:
        method="submit"; n=submit_args(r,device,m,args,sizeof args); break;
    case GSM_LINK_WIRE_SMS_FETCH:
        if (m->body.sms_fetch.cursor>INT64_MAX) break;
        method="fetch";
        n=snprintf(args,sizeof args,"{\"recipient\":\"%s\",\"lease_owner\":\"%016" PRIx64 "%016" PRIx64
            "\",\"cursor\":%" PRIu64 "}",p->device_id,p->session,p->machine,m->body.sms_fetch.cursor);
        break;
    case GSM_LINK_WIRE_SMS_RESULT: {
        const char *outcome=result_name(m->body.sms_result.outcome);
        unsigned cause=m->body.sms_result.has_rp_cause ? m->body.sms_result.rp_cause : 0u;
        if (!outcome || !m->body.sms_result.has_attempt || m->body.sms_result.has_tpdu ||
            m->body.sms_result.has_cursor || m->body.sms_result.has_expires ||
            m->body.sms_result.has_remaining || m->body.sms_result.has_fetch ||
            m->body.sms_result.confirmed || cause>127u ||
            (m->body.sms_result.outcome==GSM_LINK_WIRE_SMS_HANDSET_ACKED && cause)) break;
        memcpy(p->attempt_id,m->body.sms_result.attempt_id,sizeof p->attempt_id);
        method="result";
        n=snprintf(args,sizeof args,"{\"recipient\":\"%s\",\"message_id\":\"%s\","
            "\"attempt_id\":\"%s\",\"outcome\":\"%s\",\"rp_cause\":%u}",
            p->device_id,p->op_id,p->attempt_id,outcome,cause);
        break;
    }
    case GSM_LINK_WIRE_SMS_QUERY:
        method="query";
        n=snprintf(args,sizeof args,"{\"sender\":\"%s\",\"op_id\":\"%s\"}",p->device_id,p->op_id);
        break;
    case GSM_LINK_WIRE_SMS_MEMORY_AVAILABLE: {
        unsigned daily=r->config.sms_daily_max;
        if (!daily || daily>GSM_LINK_RELAY_SMS_DAILY_DEFAULT) daily=GSM_LINK_RELAY_SMS_DAILY_DEFAULT;
        method="memory_available";
        n=snprintf(args,sizeof args,"{\"recipient\":\"%s\",\"op_id\":\"%s\",\"daily_max\":%u}",
            p->device_id,p->op_id,daily);
        break;
    }
    default: break;
    }
    if (!method || n<0 || (unsigned)n>=sizeof args) {
        r->counters.sms_rejected++;
        gsm_link_relay_sms_durable_error(p,GSM_LINK_WIRE_PROTOCOL_ERROR,0); return 1;
    }
    if (!available(d)) {
        gsm_link_relay_sms_durable_error(p,GSM_LINK_WIRE_TEMPORARY_FAILURE,1); return 1;
    }
    admission=gsm_link_storage_request(&d->storage,method,args,(unsigned)n,&p->job);
    if (!admission) { memset(p,0,sizeof *p); return 0; }
    if (admission<0) gsm_link_relay_sms_durable_error(p,GSM_LINK_WIRE_TEMPORARY_FAILURE,1);
    else p->state=1u;
    return 1;
}

int gsm_link_relay_sms_durable_start(GsmLinkRelaySmsDurable *d, const GsmLinkStorageConfig *cfg)
{
    if (!d || !cfg || cfg->client) return -1;
    return gsm_link_storage_start(&d->storage,cfg);
}

void gsm_link_relay_sms_durable_stop(GsmLinkRelaySmsDurable *d)
{
    if (!d) return;
    gsm_link_storage_stop(&d->storage); memset(d,0,sizeof *d);
}

GsmLinkRelaySmsService gsm_link_relay_sms_durable_service(GsmLinkRelaySmsDurable *d)
{
    GsmLinkRelaySmsService service={d,available,request}; return service;
}

static int same_session(const GsmLinkRelay *r, const GsmLinkRelaySmsPending *p)
{
    int h=p->connection, device;
    if (h<0 || h>=(int)GSM_LINK_RELAY_MAX_CONNS || !r->conns[h].used ||
        !r->conns[h].registered || r->conns[h].transport_generation!=p->transport ||
        r->conns[h].session_generation!=p->session || r->conns[h].machine_epoch!=p->machine ||
        !(r->conns[h].services_granted & GSM_LINK_WIRE_CAP_SMS)) return 0;
    device=r->conns[h].device;
    return device>=0 && (unsigned)device<r->config.cred_count &&
        (r->credential_active & (1u<<(unsigned)device)) &&
        !strcmp(r->config.creds[device].device_id,p->device_id);
}

void gsm_link_relay_sms_durable_poll(GsmLinkRelaySmsDurable *d, GsmLinkRelay *r)
{
    GsmLinkStorageReply reply;
    if (!d || !r) return;
    gsm_link_storage_poll(&d->storage);
    for (unsigned i=0;i<8u && gsm_link_storage_take(&d->storage,&reply);++i) {
        if (reply.id==d->maintenance_job) { d->maintenance_job=0u; continue; }
        for (unsigned j=0;j<GSM_LINK_STORAGE_CREDITS;++j) {
            GsmLinkRelaySmsPending *p=&d->pending[j];
            if (p->state==1u && p->job==reply.id) { gsm_link_relay_sms_durable_reply(r,p,&reply); break; }
        }
    }
    for (unsigned i=0;i<GSM_LINK_STORAGE_CREDITS;++i) {
        GsmLinkRelaySmsPending *p=&d->pending[i];
        if (p->state!=2u) continue;
        if (!same_session(r,p) || gsm_link_relay_i_stage_stream(r,p->connection,4u,&p->reply))
            memset(p,0,sizeof *p);
    }
    if (available(d) && !d->maintenance_job &&
        r->now_ms-d->last_maintenance_ms>=60000u &&
        gsm_link_storage_request(&d->storage,"maintain","{}",2u,&d->maintenance_job)==1)
        d->last_maintenance_ms=r->now_ms;
}
