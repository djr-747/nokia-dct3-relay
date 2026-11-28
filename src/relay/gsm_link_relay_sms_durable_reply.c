/* Storage replies become protocol facts only after correlated durable success. */
#include "relay/gsm_link_relay_sms_durable_internal.h"
#include "relay/gsm_link_relay_internal.h"
#include <string.h>

static int field(const char *json, const char *key, char *out, unsigned cap, unsigned want)
{
    unsigned type;
    return gsm_link_storage_json_get(json,(unsigned)strlen(json),key,out,cap,&type)==1 && type==want;
}

static int number(const char *json, const char *key, uint64_t *out)
{
    char text[24]; uint64_t value=0u;
    if (!field(json,key,text,sizeof text,GSM_LINK_STORAGE_PRIMITIVE) || !text[0]) return 0;
    for (unsigned i=0;text[i];++i) {
        unsigned digit=(unsigned)(text[i]-'0');
        if (digit>9u || value>(UINT64_MAX-digit)/10u) return 0;
        value=value*10u+digit;
    }
    *out=value; return 1;
}

static int hex32(const char *s)
{
    if (strlen(s)!=32u) return 0;
    for (unsigned i=0;i<32u;++i)
        if (!((s[i]>='0' && s[i]<='9') || (s[i]>='a' && s[i]<='f'))) return 0;
    return 1;
}

static GsmLinkWireSmsOutcome outcome(const char *s)
{
    if (!strcmp(s,"waiting")) return GSM_LINK_WIRE_SMS_WAITING;
    if (!strcmp(s,"delivering")) return GSM_LINK_WIRE_SMS_DELIVERING;
    if (!strcmp(s,"handset-acked")) return GSM_LINK_WIRE_SMS_HANDSET_ACKED;
    if (!strcmp(s,"failed")) return GSM_LINK_WIRE_SMS_FAILED;
    if (!strcmp(s,"expired")) return GSM_LINK_WIRE_SMS_EXPIRED;
    if (!strcmp(s,"uncertain")) return GSM_LINK_WIRE_SMS_UNCERTAIN;
    return GSM_LINK_WIRE_SMS_UNKNOWN;
}

static void base(GsmLinkRelaySmsPending *p, GsmLinkWireType type)
{
    memset(&p->reply,0,sizeof p->reply); p->reply.type=type;
    p->reply.has_op_id=1; memcpy(p->reply.op_id,p->op_id,sizeof p->op_id);
    p->reply.session_generation=p->session; p->reply.machine_epoch=p->machine;
    p->state=2u;
}

void gsm_link_relay_sms_durable_error(GsmLinkRelaySmsPending *p, GsmLinkWireCode code, int retry)
{
    base(p,GSM_LINK_WIRE_ERROR); p->reply.body.error.has_op_id=1;
    p->reply.body.error.code=code; p->reply.body.error.retry=retry;
}

static int storage_error(GsmLinkRelaySmsPending *p, const char *json)
{
    char code[40], retry[8]; GsmLinkWireCode wire=GSM_LINK_WIRE_TEMPORARY_FAILURE;
    int again=1;
    if (!field(json,"code",code,sizeof code,GSM_LINK_STORAGE_STRING) ||
        !field(json,"retryable",retry,sizeof retry,GSM_LINK_STORAGE_PRIMITIVE)) return 0;
    if (!strcmp(retry,"false")) again=0;
    else if (strcmp(retry,"true")) return 0;
    if (!strcmp(code,"protocol-error")) wire=GSM_LINK_WIRE_PROTOCOL_ERROR;
    else if (!strcmp(code,"unavailable")) wire=GSM_LINK_WIRE_UNAVAILABLE;
    else if (!strcmp(code,"stale-generation")) wire=GSM_LINK_WIRE_STALE_GENERATION;
    else if (!strcmp(code,"rate-limited")) wire=GSM_LINK_WIRE_RATE_LIMITED;
    gsm_link_relay_sms_durable_error(p,wire,again); return 1;
}

static int record_reply(GsmLinkRelay *r, GsmLinkRelaySmsPending *p, const char *json)
{
    char message[33], owner[129], operation[33], state[32], attempt[33], kind[20];
    int sender=p->request==GSM_LINK_WIRE_SMS_SUBMIT || p->request==GSM_LINK_WIRE_SMS_QUERY;
    uint64_t cause;
    GsmLinkWireSmsOutcome result;
    if (p->request==GSM_LINK_WIRE_SMS_MEMORY_AVAILABLE) {
        if (!field(json,"recipient",owner,sizeof owner,GSM_LINK_STORAGE_STRING) || strcmp(owner,p->device_id) ||
            !field(json,"op_id",operation,sizeof operation,GSM_LINK_STORAGE_STRING) || strcmp(operation,p->op_id) ||
            !field(json,"state",state,sizeof state,GSM_LINK_STORAGE_STRING) || strcmp(state,"accepted")) return 0;
        /* This confirms a durable service operation, never SMS delivery. */
        base(p,GSM_LINK_WIRE_SMS_ACCEPTED); return 1;
    }
    if (!field(json,"message_id",message,sizeof message,GSM_LINK_STORAGE_STRING) || !hex32(message) ||
        !field(json,sender?"sender":"recipient",owner,sizeof owner,GSM_LINK_STORAGE_STRING) ||
        strcmp(owner,p->device_id) ||
        !field(json,"op_id",operation,sizeof operation,GSM_LINK_STORAGE_STRING) || !hex32(operation) ||
        (sender && strcmp(operation,p->op_id)) ||
        !field(json,"state",state,sizeof state,GSM_LINK_STORAGE_STRING) ||
        !(result=outcome(state)) ||
        !field(json,"kind",kind,sizeof kind,GSM_LINK_STORAGE_STRING) ||
        (strcmp(kind,"submit") && strcmp(kind,"status-report")) ||
        (sender && strcmp(kind,"submit"))) return 0;
    if (p->request==GSM_LINK_WIRE_SMS_SUBMIT) {
        base(p,GSM_LINK_WIRE_SMS_ACCEPTED); r->counters.sms_accepted++; return 1;
    }
    if (p->request==GSM_LINK_WIRE_SMS_QUERY) {
        base(p,GSM_LINK_WIRE_SMS_RESULT); p->reply.body.sms_result.outcome=result; return 1;
    }
    if (!field(json,"attempt_id",attempt,sizeof attempt,GSM_LINK_STORAGE_STRING) || !hex32(attempt)) return 0;
    if (p->request==GSM_LINK_WIRE_SMS_RESULT) {
        if (strcmp(message,p->op_id) || strcmp(attempt,p->attempt_id) ||
            !number(json,"rp_cause",&cause) || cause>127u) return 0;
        base(p,GSM_LINK_WIRE_SMS_RESULT);
        p->reply.body.sms_result.outcome=result;
        p->reply.body.sms_result.has_attempt=p->reply.body.sms_result.confirmed=1;
        memcpy(p->reply.body.sms_result.attempt_id,attempt,sizeof attempt);
        p->reply.body.sms_result.has_rp_cause=1; p->reply.body.sms_result.rp_cause=(unsigned)cause;
        if (result==GSM_LINK_WIRE_SMS_HANDSET_ACKED) r->counters.sms_acked++;
        else if (result==GSM_LINK_WIRE_SMS_FAILED) r->counters.sms_failed++;
        return 1;
    }
    if (p->request==GSM_LINK_WIRE_SMS_FETCH) {
        char content[432u], extension[21], deliver64[432u];
        uint8_t submit[GSM_LINK_WIRE_SMS_TPDU_MAX], deliver[GSM_LINK_WIRE_SMS_TPDU_MAX];
        uint64_t submitted, expires, sequence, remaining; unsigned length=0u; int n;
        if (result!=GSM_LINK_WIRE_SMS_DELIVERING ||
            !number(json,"submitted_utc_ms",&submitted) || !number(json,"expires_utc_ms",&expires) ||
            !number(json,"remaining_ms",&remaining) || !remaining || remaining>GSM_LINK_RELAY_SMS_TTL_DEFAULT_MS ||
            !number(json,"sequence",&sequence) || !sequence || sequence>INT64_MAX ||
            !submitted || expires<=submitted || expires-submitted>GSM_LINK_RELAY_SMS_TTL_DEFAULT_MS) return 0;
        if (!strcmp(kind,"submit")) {
            if (!field(json,"tpdu_base64",content,sizeof content,GSM_LINK_STORAGE_STRING) ||
                !field(json,"sender_extension",extension,sizeof extension,GSM_LINK_STORAGE_STRING)) return 0;
            n=gsm_link_wire_base64_decode(content,submit,sizeof submit);
            if (n<=0 || !gsm_link_relay_sms_deliver(submit,(unsigned)n,extension,submitted,
                deliver,sizeof deliver,&length)) return 0;
        } else {
            uint64_t reference, status, accepted, discharged;
            if (!number(json,"report_ref",&reference) || reference>255u ||
                !number(json,"report_status",&status) || status>127u ||
                !number(json,"report_submitted_ms",&accepted) ||
                !number(json,"report_discharge_ms",&discharged) ||
                !field(json,"report_address_base64",content,sizeof content,GSM_LINK_STORAGE_STRING)) return 0;
            n=gsm_link_wire_base64_decode(content,submit,sizeof submit);
            if (n<=0 || !gsm_link_relay_sms_status_report((unsigned)reference,submit,(unsigned)n,
                accepted,discharged,(unsigned)status,deliver,sizeof deliver,&length)) return 0;
        }
        if (gsm_link_wire_base64_encode(deliver,length,deliver64,sizeof deliver64)<=0) return 0;
        base(p,GSM_LINK_WIRE_SMS_RESULT); memcpy(p->reply.op_id,message,sizeof message);
        p->reply.body.sms_result.outcome=result;
        p->reply.body.sms_result.has_tpdu=p->reply.body.sms_result.has_cursor=1;
        memcpy(p->reply.body.sms_result.tpdu_b64,deliver64,strlen(deliver64)+1u);
        p->reply.body.sms_result.cursor=sequence;
        p->reply.body.sms_result.has_attempt=p->reply.body.sms_result.has_expires=1;
        memcpy(p->reply.body.sms_result.attempt_id,attempt,sizeof attempt);
        p->reply.body.sms_result.expires_utc_ms=expires;
        p->reply.body.sms_result.has_remaining=1; p->reply.body.sms_result.remaining_ms=remaining;
        p->reply.body.sms_result.has_fetch=1;
        memcpy(p->reply.body.sms_result.fetch_id,p->op_id,sizeof p->op_id);
        r->counters.sms_fetched++; return 1;
    }
    return 0;
}

void gsm_link_relay_sms_durable_reply(GsmLinkRelay *r, GsmLinkRelaySmsPending *p,
                                      const GsmLinkStorageReply *reply)
{
    char ok[8], result[GSM_LINK_STORAGE_RECORD_MAX+1u]; unsigned type;
    if (field(reply->json,"ok",ok,sizeof ok,GSM_LINK_STORAGE_PRIMITIVE)) {
        if (!strcmp(ok,"false") && storage_error(p,reply->json)) return;
        if (!strcmp(ok,"true") && gsm_link_storage_json_get(reply->json,reply->len,"result",
                result,sizeof result,&type)==1) {
            if (type==GSM_LINK_STORAGE_PRIMITIVE && !strcmp(result,"null")) {
                if (p->request==GSM_LINK_WIRE_SMS_FETCH) {
                    base(p,GSM_LINK_WIRE_SMS_RESULT);
                    p->reply.body.sms_result.outcome=GSM_LINK_WIRE_SMS_WAITING; return;
                }
                if (p->request==GSM_LINK_WIRE_SMS_QUERY) {
                    gsm_link_relay_sms_durable_error(p,GSM_LINK_WIRE_UNAVAILABLE,0); return;
                }
            }
            if (type==GSM_LINK_STORAGE_OBJECT && record_reply(r,p,result)) return;
        }
    }
    gsm_link_relay_sms_durable_error(p,GSM_LINK_WIRE_TEMPORARY_FAILURE,1);
}
