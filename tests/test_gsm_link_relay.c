/* Internet handset-link relay + scripted scenarios (server side).
 *
 * Drives the relay core directly (no sockets): two provisioned devices,
 * deterministic PRNG entropy, virtual time.  Covers the relay contract:
 * authentication (good/bad credential/proof), registration, presence
 * lease, fencing, MO/MT call setup/teardown both directions, error
 * paths, speech forwarding both directions, disconnect clears, offer
 * timeout, lease lapse, and malformed input.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "net/gsm_link_crypto.h"
#include "net/gsm_link_wire.h"
#include "gsm/l3/gsm_sms.h"
#include "relay/gsm_link_relay.h"

#include "test_gsm_link_relay_fixture.h"

/* 0. Crypto known answers (shared helpers the AUTH proof relies on). */
static void test_crypto_known(void)
{
    /* RFC 4231 case 1: key = 20 x 0x0b, data = "Hi There". */
    static const uint8_t key[20] = {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
    };
    static const uint8_t expect[32] = {
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8,
        0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00,
        0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32,
        0xcf, 0xf7
    };
    uint8_t out[32];
    uint8_t zero[32];
    char b64[45];

    memset(zero, 0, sizeof zero);
    assert(gsm_link_crypto_hmac_sha256(
        key, sizeof key, (const uint8_t *)"Hi There", 8u, out));
    assert(!memcmp(out, expect, sizeof expect));
    assert(!gsm_link_crypto_hmac_sha256(NULL, 0, out, 1u, out));
    gsm_link_crypto_b64_44(zero, b64);
    assert(!strcmp(b64,
                   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    printf("link_relay: crypto known answers ok\n");
}

/* ---- SMS store scenarios (scripted SMS-capable peer) -------------- */
/* The client builder never emits SUBMIT/FETCH, so the scripted peer
 * hand-rolls them; RESULT builds through the codec (relay answer). */

static void rx_b64enc(const uint8_t *in, unsigned len, char *out)
{
    static const char alpha[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    unsigned i, o = 0u;

    for (i = 0u; i < len; i += 3u) {
        uint32_t v = (uint32_t)in[i] << 16;
        unsigned chunk = (len - i >= 3u) ? 3u : len - i;
        if (chunk > 1u)
            v |= (uint32_t)in[i + 1u] << 8;
        if (chunk > 2u)
            v |= in[i + 2u];
        out[o++] = alpha[(v >> 18) & 63u];
        out[o++] = alpha[(v >> 12) & 63u];
        out[o++] = (chunk > 1u) ? alpha[(v >> 6) & 63u] : '=';
        out[o++] = (chunk > 2u) ? alpha[v & 63u] : '=';
    }
    out[o] = 0;
}

/* Pack ASCII digits to semi-octet form (low nibble first, F fill). */
static unsigned rx_pack_digits(const char *digits, uint8_t *out)
{
    unsigned n = 0u;
    while (digits[n])
        n++;
    for (unsigned i = 0u; i < (n + 1u) / 2u; i++) {
        unsigned lo = (unsigned)(digits[2u * i] - '0');
        unsigned hi = (2u * i + 1u < n) ?
                      (unsigned)(digits[2u * i + 1u] - '0') : 0xFu;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (n + 1u) / 2u;
}

/* Encode a genuine single-part SUBMIT TPDU through the GSM codec. */
static unsigned rx_make_tpdu(const char *da_digits, uint8_t first_octet,
                             uint8_t vp, const uint8_t *ud, unsigned ud_len,
                             uint8_t *out)
{
    GsmSmsSubmit sms;
    size_t out_len = 0u;

    memset(&sms, 0, sizeof sms);
    sms.first_octet = first_octet;
    sms.message_ref = 7u;
    sms.da_digits = 0u;
    while (da_digits[sms.da_digits])
        sms.da_digits++;
    sms.da_toa = 0x91u;
    sms.da_len = (uint8_t)rx_pack_digits(da_digits, sms.da);
    sms.pid = 0u;
    sms.dcs = 0u;
    sms.validity_period = vp;
    sms.ud_len = (uint8_t)ud_len;
    memcpy(sms.ud, ud, ud_len);
    assert(gsm_sms_submit_encode(&sms, out, 320u, &out_len) ==
           GSM_SMS_OK);
    return (unsigned)out_len;
}

/* Full SUBMIT builder: DCS plus optional user-data header. */
static unsigned rx_make_pdu(const char *da_digits, uint8_t first_octet,
                            uint8_t vp, uint8_t dcs,
                            const uint8_t *udh, unsigned udh_len,
                            const uint8_t *ud, unsigned ud_len,
                            uint8_t *out)
{
    GsmSmsSubmit sms;
    size_t out_len = 0u;

    memset(&sms, 0, sizeof sms);
    sms.first_octet = first_octet;
    sms.message_ref = 7u;
    sms.da_digits = 0u;
    while (da_digits[sms.da_digits])
        sms.da_digits++;
    sms.da_toa = 0x91u;
    sms.da_len = (uint8_t)rx_pack_digits(da_digits, sms.da);
    sms.pid = 0u;
    sms.dcs = dcs;
    sms.validity_period = vp;
    sms.ud_len = (uint8_t)ud_len;
    memcpy(sms.ud, ud, ud_len);
    sms.udh_len = (uint8_t)udh_len;
    if (udh_len)
        memcpy(sms.udh, udh, udh_len);
    assert(gsm_sms_submit_encode(&sms, out, 320u, &out_len) ==
           GSM_SMS_OK);
    return (unsigned)out_len;
}

/* Hand-rolled SUBMIT record (valid envelope, TPDU payload). */
static void rx_submit(Rx *fx, int h, const char *op_hex, uint64_t session,
                      const char *tpdu_b64)
{
    uint8_t frame[GSM_LINK_WIRE_MAX_RECORD + 4u];
    /* Room for the envelope plus the longest valid TPDU payload. */
    char json[GSM_LINK_WIRE_MAX_RECORD];
    int jlen = snprintf(json, sizeof json,
        "{\"v\":1,\"type\":\"SMS_SUBMIT\",\"op_id\":\"%s\","
        "\"session_generation\":\"%llu\",\"machine_epoch\":\"5\","
        "\"body\":{\"tpdu_base64\":\"%s\"}}",
        op_hex, (unsigned long long)session, tpdu_b64);
    uint32_t reclen;

    assert(jlen > 0 && (unsigned)jlen < sizeof json);
    reclen = (uint32_t)jlen;
    frame[0] = (uint8_t)((reclen >> 24) & 0xFFu);
    frame[1] = (uint8_t)((reclen >> 16) & 0xFFu);
    frame[2] = (uint8_t)((reclen >> 8) & 0xFFu);
    frame[3] = (uint8_t)(reclen & 0xFFu);
    memcpy(frame + 4u, json, (unsigned)jlen);
    rx_send_raw(fx, h, frame, 4u + (unsigned)jlen);
}

/* Hand-rolled FETCH record (cursor poll). */
static void rx_fetch(Rx *fx, int h, const char *op_hex, uint64_t session,
                     uint64_t cursor)
{
    uint8_t frame[512];
    char json[480];
    int jlen = snprintf(json, sizeof json,
        "{\"v\":1,\"type\":\"SMS_FETCH\",\"op_id\":\"%s\","
        "\"session_generation\":\"%llu\",\"machine_epoch\":\"5\","
        "\"body\":{\"cursor\":\"%llu\"}}",
        op_hex, (unsigned long long)session,
        (unsigned long long)cursor);
    uint32_t reclen;

    assert(jlen > 0 && (unsigned)jlen < sizeof json);
    reclen = (uint32_t)jlen;
    frame[0] = (uint8_t)((reclen >> 24) & 0xFFu);
    frame[1] = (uint8_t)((reclen >> 16) & 0xFFu);
    frame[2] = (uint8_t)((reclen >> 8) & 0xFFu);
    frame[3] = (uint8_t)(reclen & 0xFFu);
    memcpy(frame + 4u, json, (unsigned)jlen);
    rx_send_raw(fx, h, frame, 4u + (unsigned)jlen);
}

/* Basic submit/accept/fetch/status + dedup + routing + TPDU rejects. */
static void test_sms_basic(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg r;
    char op_hex[33], op2_hex[33], fetch_hex[33];
    uint8_t op_bin[16], tpdu[320], raw[32];
    unsigned tpdu_len;
    char b64[512];

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    assert(ha >= 0 && hb >= 0);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);

    /* Genuine TPDU dev-a -> 700002 through the GSM encoder. */
    tpdu_len = rx_make_tpdu("700002", 0x01u, 0u,
                            (const uint8_t *)"Hi", 2u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    assert(!strcmp(r.op_id, op_hex));
    assert(fx.r.counters.sms_accepted == 1u);

    /* Recipient polls cursor 1: waiting. */
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 1u);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_RESULT);
    assert(r.body.sms_result.outcome == GSM_LINK_WIRE_SMS_WAITING);
    assert(fx.r.counters.sms_fetched == 1u);

    /* Same op + same content replays the acceptance (no double store). */
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    assert(fx.r.counters.sms_accepted == 1u);

    /* Same op + different content is a protocol error. */
    tpdu_len = rx_make_tpdu("700002", 0x01u, 0u,
                            (const uint8_t *)"Bye", 3u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_PROTOCOL_ERROR);
    assert(fx.r.counters.sms_rejected == 1u);

    /* Unknown destination is unavailable (mirrors the call path). */
    tpdu_len = rx_make_tpdu("799999", 0x01u, 0u,
                            (const uint8_t *)"Hi", 2u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op2_hex, op_bin);
    rx_submit(&fx, ha, op2_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_UNAVAILABLE);

    /* UDHI set but the UD bytes are not a header: the UDH walk fails,
     * a protocol error (the S2 codec accepts UDHI structurally). */
    tpdu_len = rx_make_tpdu("700002", 0x01u, 0u,
                            (const uint8_t *)"Hi", 2u, tpdu);
    tpdu[0] |= 0x40u;
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op2_hex, op_bin);
    rx_submit(&fx, ha, op2_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_PROTOCOL_ERROR);
    assert(fx.r.counters.sms_rejected == 3u);

    /* Bad MTI is a protocol error; truncated TPDU likewise. */
    raw[0] = 0x00u; raw[1] = 0x07u; raw[2] = 0x06u; raw[3] = 0x91u;
    raw[4] = 0x07u; raw[5] = 0x00u; raw[6] = 0x20u; raw[7] = 0x00u;
    raw[8] = 0x00u; raw[9] = 0x02u; raw[10] = 0x48u; raw[11] = 0x69u;
    rx_b64enc(raw, 12u, b64);
    rx_fresh_op(&fx, op2_hex, op_bin);
    rx_submit(&fx, ha, op2_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_PROTOCOL_ERROR);
    rx_b64enc(raw, 3u, b64);
    rx_fresh_op(&fx, op2_hex, op_bin);
    rx_submit(&fx, ha, op2_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_PROTOCOL_ERROR);

    /* Unknown cursor is an empty poll, not a protocol error: waiting
     * with no content, fetch op echoed. */
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 99u);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_RESULT);
    assert(r.body.sms_result.outcome == GSM_LINK_WIRE_SMS_WAITING);
    assert(!r.body.sms_result.has_tpdu);
    assert(!strcmp(r.op_id, fetch_hex));

    /* Unregistered submit is unavailable: fresh conn, AUTH only. */
    {
        int hc = gsm_link_relay_connect(&fx.r);
        GsmLinkWireMsg hm;
        assert(hc >= 0);
        rx_fresh_op(&fx, op2_hex, op_bin);
        rx_msg_base(&hm, GSM_LINK_WIRE_HELLO, op2_hex, 0u);
        hm.body.hello.versions[0] = 1u;
        hm.body.hello.version_count = 1u;
        hm.body.hello.capabilities = GSM_LINK_WIRE_CLIENT_CAPABILITIES;
        rx_send(&fx, hc, &hm);
        /* No HELLO reply on success; the server answers AUTH. */
        rx_fresh_op(&fx, op2_hex, op_bin);
        rx_msg_base(&hm, GSM_LINK_WIRE_AUTH, op2_hex, 0u);
        memcpy(hm.body.auth.credential_id,
               fx.cfg.creds[0].credential_id, 128u);
        rx_auth_proof(&fx, 0, op2_hex, hm.body.auth.proof_b64);
        rx_send(&fx, hc, &hm);
        assert(rx_take(&fx, hc, &r));
        assert(r.type == GSM_LINK_WIRE_WELCOME);
        tpdu_len = rx_make_tpdu("700002", 0x01u, 0u,
                                (const uint8_t *)"Hi", 2u, tpdu);
        rx_b64enc(tpdu, tpdu_len, b64);
        rx_fresh_op(&fx, op2_hex, op_bin);
        rx_submit(&fx, hc, op2_hex,
                  r.body.welcome.session_generation, b64);
        assert(rx_take(&fx, hc, &r));
        assert(r.type == GSM_LINK_WIRE_ERROR);
        assert(r.body.error.code == GSM_LINK_WIRE_UNAVAILABLE);
        gsm_link_relay_close(&fx.r, hc);
        /* hc's AUTH fenced dev-a, which retired ha's handle in the
         * park: reconnect before continuing as dev-a. */
        ha = gsm_link_relay_connect(&fx.r);
        assert(ha >= 0);
        rx_auth_ok(&fx, ha, 0);
    }
    printf("link_relay: sms basic ok\n");
}

/* Recipient ack report -> handset-acked status, shell consumed by FETCH. */
static void test_sms_ack(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg m, r;
    char op_hex[33], fetch_hex[33];
    uint8_t op_bin[16], tpdu[320];
    unsigned tpdu_len;
    char b64[512];

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);

    tpdu_len = rx_make_tpdu("700002", 0x01u, 0u,
                            (const uint8_t *)"Hi", 2u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);

    /* Unknown op ack drops silently (same pattern as unknown calls).
     * The ack names its message in the envelope op_id. */
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_SMS_RESULT, fetch_hex,
                fx.session[1]);
    m.body.sms_result.outcome = GSM_LINK_WIRE_SMS_HANDSET_ACKED;
    rx_send(&fx, hb, &m);
    assert(!rx_take(&fx, hb, &r));
    assert(fx.r.counters.sms_dropped == 1u);

    /* Recipient acks the stored op: no reply, content purged. */
    memcpy(m.op_id, op_hex, 32u);
    m.op_id[32] = 0;
    rx_send(&fx, hb, &m);
    assert(!rx_take(&fx, hb, &r));
    assert(fx.r.counters.sms_acked == 1u);

    /* FETCH skips the contentless acked shell: waiting, and again
     * waiting (never an error, never a resurrection). */
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 1u);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_RESULT);
    assert(r.body.sms_result.outcome == GSM_LINK_WIRE_SMS_WAITING);
    assert(!r.body.sms_result.has_tpdu);
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 1u);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_RESULT);
    assert(r.body.sms_result.outcome == GSM_LINK_WIRE_SMS_WAITING);
    assert(!r.body.sms_result.has_tpdu);

    /* A non-terminal report is ignored, not stored. */
    tpdu_len = rx_make_tpdu("700002", 0x01u, 0u,
                            (const uint8_t *)"Yo", 2u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    rx_msg_base(&m, GSM_LINK_WIRE_SMS_RESULT, op_hex, fx.session[1]);
    m.body.sms_result.outcome = GSM_LINK_WIRE_SMS_WAITING;
    rx_send(&fx, hb, &m);
    assert(!rx_take(&fx, hb, &r));
    assert(fx.r.counters.sms_dropped == 2u);
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 2u);
    assert(rx_take(&fx, hb, &r));
    assert(r.body.sms_result.outcome == GSM_LINK_WIRE_SMS_WAITING);

    /* Failed report marks the record failed (recipient-side failure);
     * the failed shell is skipped exactly like the acked one. */
    rx_msg_base(&m, GSM_LINK_WIRE_SMS_RESULT, op_hex, fx.session[1]);
    m.body.sms_result.outcome = GSM_LINK_WIRE_SMS_FAILED;
    rx_send(&fx, hb, &m);
    assert(!rx_take(&fx, hb, &r));
    assert(fx.r.counters.sms_failed == 1u);
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 2u);
    assert(rx_take(&fx, hb, &r));
    assert(r.body.sms_result.outcome == GSM_LINK_WIRE_SMS_WAITING);
    assert(!r.body.sms_result.has_tpdu);
    printf("link_relay: sms ack ok\n");
}

/* Minute rate: 20 segments pass, the 21st is rate-limited. */
static void test_sms_rate(void)
{
    Rx fx;
    int ha, hb, i;
    GsmLinkWireMsg r;
    char op_hex[33];
    uint8_t op_bin[16], tpdu[320];
    unsigned tpdu_len;
    char b64[512];

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);

    tpdu_len = rx_make_tpdu("700002", 0x01u, 0u,
                            (const uint8_t *)"Hi", 2u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    for (i = 0; i < 20; i++) {
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_submit(&fx, ha, op_hex, fx.session[0], b64);
        assert(rx_take(&fx, ha, &r));
        assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    }
    assert(fx.r.counters.sms_accepted == 20u);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_RATE_LIMITED);
    assert(r.body.error.retry == 1);

    /* A minute later the window rolls and submission works again. */
    fx.now_ms += GSM_LINK_RELAY_SMS_RATE_WINDOW_MS + 1000u;
    gsm_link_relay_poll(&fx.r, fx.now_ms);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    assert(fx.r.counters.sms_accepted == 21u);
    printf("link_relay: sms rate ok\n");
}

/* Daily cap is configurable; the default is 1000 (untouched here). */
static void test_sms_daily(void)
{
    Rx fx;
    int ha, hb, i;
    GsmLinkWireMsg r;
    char op_hex[33];
    uint8_t op_bin[16], tpdu[320];
    unsigned tpdu_len;
    char b64[512];

    rx_init(&fx);
    fx.r.config.sms_daily_max = 3u;
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);

    tpdu_len = rx_make_tpdu("700002", 0x01u, 0u,
                            (const uint8_t *)"Hi", 2u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    for (i = 0; i < 3; i++) {
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_submit(&fx, ha, op_hex, fx.session[0], b64);
        assert(rx_take(&fx, ha, &r));
        assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    }
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_RATE_LIMITED);

    /* A day later the quota rolls; the lease lapsed too, so
     * re-register before the final submit. */
    fx.now_ms += GSM_LINK_RELAY_SMS_DAY_MS + 1000u;
    gsm_link_relay_poll(&fx.r, fx.now_ms);
    {
        GsmLinkWireMsg m;
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_msg_base(&m, GSM_LINK_WIRE_REGISTER, op_hex,
                    fx.session[0]);
        m.body.reg.machine_epoch = 5u;
        m.body.reg.services = GSM_LINK_WIRE_CAP_VOICE | GSM_LINK_WIRE_CAP_SMS;
        rx_send(&fx, ha, &m);
        assert(rx_take(&fx, ha, &r));
        assert(r.type == GSM_LINK_WIRE_REGISTERED);
    }
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    printf("link_relay: sms daily ok\n");
}

/* TTL from the TPDU validity period: 5-minute message expires. */
static void test_sms_ttl(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg m, r;
    char op_hex[33], fetch_hex[33];
    uint8_t op_bin[16], tpdu[320];
    unsigned tpdu_len;
    char b64[512];

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);

    /* VPF relative, vp byte 0 -> (0+1)*5 minutes. */
    tpdu_len = rx_make_tpdu("700002", 0x11u, 0u,
                            (const uint8_t *)"Hi", 2u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);

    /* Six minutes later the record expired; the lease lapsed too, so
     * re-register before polling status. */
    fx.now_ms += 360000u + 1000u;
    gsm_link_relay_poll(&fx.r, fx.now_ms);
    assert(fx.r.counters.sms_expired == 1u);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_REGISTER, op_hex, fx.session[1]);
    m.body.reg.machine_epoch = 5u;
    m.body.reg.services = GSM_LINK_WIRE_CAP_VOICE | GSM_LINK_WIRE_CAP_SMS;
    rx_send(&fx, hb, &m);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_REGISTERED);
    /* The expired shell is skipped, never observed: waiting twice,
     * never an error, never a resurrection. */
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 1u);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_RESULT);
    assert(r.body.sms_result.outcome == GSM_LINK_WIRE_SMS_WAITING);
    assert(!r.body.sms_result.has_tpdu);
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 1u);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_RESULT);
    assert(r.body.sms_result.outcome == GSM_LINK_WIRE_SMS_WAITING);

    /* No validity period means the 72 h default: still waiting.
     * Re-register ha first: its lease lapsed with hb's. */
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_REGISTER, op_hex, fx.session[0]);
    m.body.reg.machine_epoch = 5u;
    m.body.reg.services = GSM_LINK_WIRE_CAP_VOICE | GSM_LINK_WIRE_CAP_SMS;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_REGISTERED);
    tpdu_len = rx_make_tpdu("700002", 0x01u, 0u,
                            (const uint8_t *)"Hi", 2u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    fx.now_ms += 3600000u;
    gsm_link_relay_poll(&fx.r, fx.now_ms);
    assert(fx.r.counters.sms_expired == 1u);
    printf("link_relay: sms ttl ok\n");
}

static void test_sms_three_day_retention(void)
{
    static const uint64_t limits[] = {0u, 7u * 86400000u, 3600000u};
    for (unsigned attempt = 0u; attempt < 3u; ++attempt) {
        Rx fx;
        int ha;
        GsmLinkWireMsg r;
        char op[33], b64[512];
        uint8_t op_bin[16], tpdu[320];
        unsigned n;
        uint64_t expires;
        rx_init(&fx);
        fx.r.config.sms_ttl_max_ms = limits[attempt];
        ha = gsm_link_relay_connect(&fx.r);
        rx_auth_ok(&fx, ha, 0);
        /* The destination is provisioned but has never been online. */
        n = rx_make_tpdu("700002", 0x01u, 0u,
                         (const uint8_t *)"offline", 7u, tpdu);
        rx_b64enc(tpdu, n, b64);
        rx_fresh_op(&fx, op, op_bin);
        rx_submit(&fx, ha, op, fx.session[0], b64);
        assert(rx_take(&fx, ha, &r) && r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
        assert(fx.r.sms[0].used && fx.r.sms[0].state == GSM_LINK_RELAY_SMS_WAITING);
        expires = fx.r.sms[0].expires_ms;
        assert(expires - fx.r.sms[0].submitted_ms ==
               (attempt == 2u ? 3600000u : 259200000u));
        fx.now_ms = expires - 1000u;
        gsm_link_relay_poll(&fx.r, fx.now_ms);
        assert(fx.r.counters.sms_expired == 0u);
        if (attempt == 0u) {
            int hb = gsm_link_relay_connect(&fx.r);
            rx_auth_ok(&fx, hb, 1);
            rx_fresh_op(&fx, op, op_bin);
            rx_fetch(&fx, hb, op, fx.session[1], 0u);
            assert(rx_take(&fx, hb, &r) && r.type == GSM_LINK_WIRE_SMS_RESULT);
            assert(r.body.sms_result.has_tpdu);
            assert(fx.r.sms[0].state == GSM_LINK_RELAY_SMS_DELIVERING);
        }
        fx.now_ms = expires;
        gsm_link_relay_poll(&fx.r, fx.now_ms);
        assert(fx.r.counters.sms_expired == 1u);
        assert(fx.r.sms[0].state == GSM_LINK_RELAY_SMS_EXPIRED);
    }
    puts("link_relay: offline retention, 72-hour ceiling and shorter policy ok");
}

/* Decode a content RESULT's TPDU for field assertions. */
static void rx_decode_deliver(GsmLinkWireMsg *r, GsmSmsDeliver *del)
{
    uint8_t raw[GSM_LINK_WIRE_SMS_TPDU_MAX];
    int n;

    assert(r->type == GSM_LINK_WIRE_SMS_RESULT);
    assert(r->body.sms_result.has_tpdu);
    assert(r->body.sms_result.has_cursor);
    n = gsm_link_wire_base64_decode(r->body.sms_result.tpdu_b64,
                                    raw, sizeof raw);
    assert(n > 0);
    memset(del, 0, sizeof *del);
    assert(gsm_sms_deliver_decode(raw, (unsigned)n, del) == GSM_SMS_OK);
}

/* FETCH hands out the SUBMIT as a recipient-side DELIVER: sender OA,
 * relay SCTS, verbatim user data; redelivery, cursor ordering, ack. */
static void test_sms_deliver(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg m, r;
    GsmSmsDeliver del;
    char op1_hex[33], op2_hex[33], op3_hex[33], fetch_hex[33];
    uint8_t op_bin[16], tpdu[320];
    unsigned tpdu_len;
    char b64[512];
    static const uint8_t scts_000101[7] =
        { 0x07, 0x10, 0x10, 0x00, 0x10, 0x10, 0x00 };
    static const uint8_t oa_700001[3] = { 0x07, 0x00, 0x10 };

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);

    tpdu_len = rx_make_tpdu("700002", 0x01u, 0u,
                            (const uint8_t *)"Hi", 2u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op1_hex, op_bin);
    rx_submit(&fx, ha, op1_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    tpdu_len = rx_make_tpdu("700002", 0x01u, 0u,
                            (const uint8_t *)"Yo", 2u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op2_hex, op_bin);
    rx_submit(&fx, ha, op2_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    tpdu_len = rx_make_tpdu("700002", 0x01u, 0u,
                            (const uint8_t *)"By", 2u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op3_hex, op_bin);
    rx_submit(&fx, ha, op3_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);

    /* FETCH(0) hands out seq 1 as a DELIVER naming the sender OA;
     * the clock is pinned inside the 90 s registration lease so SCTS
     * is exact (00:01:01Z).  Inject dispatches inline on the last
     * poll's clock, so sync it first with a bare poll. */
    fx.now_ms = 61000u;
    gsm_link_relay_poll(&fx.r, fx.now_ms);
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 0u);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_RESULT);
    assert(r.body.sms_result.outcome == GSM_LINK_WIRE_SMS_WAITING);
    assert(!strcmp(r.op_id, op1_hex));
    assert(r.body.sms_result.cursor == 1u);
    rx_decode_deliver(&r, &del);
    assert(del.first_octet == 0x00u);
    assert(del.oa_digits == 6u && del.oa_toa == 0x81u && del.oa_len == 3u &&
           !memcmp(del.oa, oa_700001, 3u));
    assert(del.pid == 0u && del.dcs == 0x00u);
    assert(!memcmp(del.scts, scts_000101, 7u));
    assert(del.ud_len == 2u && del.ud[0] == 0x48u && del.ud[1] == 0x69u);
    assert(del.udh_len == 0u);

    /* Same cursor redelivers (DELIVERING outcome, same op/cursor). */
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 0u);
    assert(rx_take(&fx, hb, &r));
    assert(r.body.sms_result.outcome == GSM_LINK_WIRE_SMS_DELIVERING);
    assert(!strcmp(r.op_id, op1_hex));
    assert(r.body.sms_result.cursor == 1u);
    rx_decode_deliver(&r, &del);
    assert(del.oa_digits == 6u && !memcmp(del.oa, oa_700001, 3u) &&
           del.ud_len == 2u && del.ud[0] == 0x48u);

    /* Acking the record op purges it; FETCH(1) moves to seq 2. */
    rx_msg_base(&m, GSM_LINK_WIRE_SMS_RESULT, op1_hex, fx.session[1]);
    m.body.sms_result.outcome = GSM_LINK_WIRE_SMS_HANDSET_ACKED;
    rx_send(&fx, hb, &m);
    assert(!rx_take(&fx, hb, &r));
    assert(fx.r.counters.sms_acked == 1u);
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 1u);
    assert(rx_take(&fx, hb, &r));
    assert(r.body.sms_result.has_tpdu);
    assert(!strcmp(r.op_id, op2_hex));
    assert(r.body.sms_result.cursor == 2u);
    rx_decode_deliver(&r, &del);
    assert(del.ud_len == 2u && del.ud[0] == 0x59u && del.ud[1] == 0x6fu);

    /* Out-of-order ack: acking seq 3 while holding seq 2 hands out
     * nothing new, then seq 2 still redelivers on its cursor. */
    rx_msg_base(&m, GSM_LINK_WIRE_SMS_RESULT, op3_hex, fx.session[1]);
    m.body.sms_result.outcome = GSM_LINK_WIRE_SMS_HANDSET_ACKED;
    rx_send(&fx, hb, &m);
    assert(!rx_take(&fx, hb, &r));
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 2u);
    assert(rx_take(&fx, hb, &r));
    assert(r.body.sms_result.outcome == GSM_LINK_WIRE_SMS_WAITING);
    assert(!r.body.sms_result.has_tpdu);
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 1u);
    assert(rx_take(&fx, hb, &r));
    assert(r.body.sms_result.has_tpdu);
    assert(!strcmp(r.op_id, op2_hex));
    assert(r.body.sms_result.cursor == 2u);
    rx_msg_base(&m, GSM_LINK_WIRE_SMS_RESULT, op2_hex, fx.session[1]);
    m.body.sms_result.outcome = GSM_LINK_WIRE_SMS_HANDSET_ACKED;
    rx_send(&fx, hb, &m);
    assert(fx.r.counters.sms_acked == 3u);
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 2u);
    assert(rx_take(&fx, hb, &r));
    assert(r.body.sms_result.outcome == GSM_LINK_WIRE_SMS_WAITING);
    assert(!r.body.sms_result.has_tpdu);
    printf("link_relay: sms deliver ok\n");
}

/* Concatenated, UCS2 and 8-bit payloads ride through verbatim;
 * expiry before fetch stays silent. */
static void test_sms_pdu_shapes(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg m, r;
    GsmSmsDeliver del;
    char op_hex[33], fetch_hex[33];
    uint8_t op_bin[16], tpdu[320], ud[160];
    unsigned tpdu_len, i;
    char b64[512];
    static const uint8_t concat_udh[] = { 0x05, 0x00, 0x03, 0x7b, 0x02, 0x01 };

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);

    /* Concatenated part 1 of 2: UDH + 153 septets, UDL=160. */
    for (i = 0u; i < 153u; i++)
        ud[i] = (uint8_t)((i * 37u + 11u) & 0x7fu);
    tpdu_len = rx_make_pdu("700002", 0x41u, 0u, 0x00u,
                           concat_udh, sizeof concat_udh, ud, 153u, tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 0u);
    assert(rx_take(&fx, hb, &r));
    assert(r.body.sms_result.has_tpdu);
    assert(r.body.sms_result.cursor == 1u);
    rx_decode_deliver(&r, &del);
    assert(del.first_octet == 0x40u);
    assert(del.dcs == 0x00u && del.ud_len == 153u);
    assert(del.udh_len == sizeof concat_udh &&
           !memcmp(del.udh, concat_udh, sizeof concat_udh));
    for (i = 0u; i < 153u; i++)
        assert(del.ud[i] == (uint8_t)((i * 37u + 11u) & 0x7fu));
    rx_msg_base(&m, GSM_LINK_WIRE_SMS_RESULT, op_hex, fx.session[1]);
    m.body.sms_result.outcome = GSM_LINK_WIRE_SMS_HANDSET_ACKED;
    rx_send(&fx, hb, &m);
    assert(fx.r.counters.sms_acked == 1u);

    /* UCS2 text rides through as raw octets. */
    for (i = 0u; i < 8u; i++) {
        ud[2u * i] = 0x00u;
        ud[2u * i + 1u] = (uint8_t)(0x30u + i);
    }
    tpdu_len = rx_make_pdu("700002", 0x01u, 0u, 0x08u, NULL, 0u, ud, 8u,
                           tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 1u);
    assert(rx_take(&fx, hb, &r));
    assert(r.body.sms_result.has_tpdu);
    assert(r.body.sms_result.cursor == 2u);
    rx_decode_deliver(&r, &del);
    assert(del.first_octet == 0x00u && del.dcs == 0x08u);
    assert(del.ud_len == 8u && !memcmp(del.ud, ud, 8u));
    assert(del.udh_len == 0u);
    rx_msg_base(&m, GSM_LINK_WIRE_SMS_RESULT, op_hex, fx.session[1]);
    m.body.sms_result.outcome = GSM_LINK_WIRE_SMS_HANDSET_ACKED;
    rx_send(&fx, hb, &m);
    assert(fx.r.counters.sms_acked == 2u);

    /* 8-bit data with high-bit octets. */
    ud[0] = 0x00u; ud[1] = 0x7fu; ud[2] = 0x80u; ud[3] = 0xffu;
    tpdu_len = rx_make_pdu("700002", 0x01u, 0u, 0x04u, NULL, 0u, ud, 4u,
                           tpdu);
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_SMS_ACCEPTED);
    rx_fresh_op(&fx, fetch_hex, op_bin);
    rx_fetch(&fx, hb, fetch_hex, fx.session[1], 2u);
    assert(rx_take(&fx, hb, &r));
    assert(r.body.sms_result.has_tpdu);
    assert(r.body.sms_result.cursor == 3u);
    rx_decode_deliver(&r, &del);
    assert(del.dcs == 0x04u && del.ud_len == 4u &&
           del.ud[0] == 0x00u && del.ud[3] == 0xffu);

    /* Unsupported DCS rejects at submit (codec refuses to encode). */
    tpdu_len = rx_make_pdu("700002", 0x01u, 0u, 0x00u, NULL, 0u,
                           (const uint8_t *)"Hi", 2u, tpdu);
    tpdu[8] = 0xf0u; /* DCS position for this DA length. */
    rx_b64enc(tpdu, tpdu_len, b64);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_submit(&fx, ha, op_hex, fx.session[0], b64);
    assert(rx_take(&fx, hb, &r) == 0);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_UNSUPPORTED);
    printf("link_relay: sms pdu shapes ok\n");
}

/* 1. Handshake and registration, including every rejection. */
static void test_handshake(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg m, r;
    char op_hex[33];
    uint8_t op_bin[16];

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    assert(ha >= 0 && hb >= 0);

    /* Bad version and missing voice capability are refused. */
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_HELLO, op_hex, 0u);
    m.body.hello.versions[0] = 2u;
    m.body.hello.version_count = 1u;
    m.body.hello.capabilities = GSM_LINK_WIRE_CAP_VOICE;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_UNSUPPORTED);

    /* Unknown credential and bad proof are unauthorized. */
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_AUTH, op_hex, 0u);
    memcpy(m.body.auth.credential_id, "cred-zzz", 9u);
    memcpy(m.body.auth.proof_b64,
           "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 44u);
    m.body.auth.proof_b64[44] = 0;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_UNAUTHORIZED);

    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_AUTH, op_hex, 0u);
    memcpy(m.body.auth.credential_id, "cred-a", 7u);
    memcpy(m.body.auth.proof_b64,
           "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 44u);
    m.body.auth.proof_b64[44] = 0;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_UNAUTHORIZED);

    /* Good AUTH, REGISTER, PRESENCE. */
    rx_auth_ok(&fx, ha, 0);
    assert(fx.r.counters.auth_ok == 1u);
    rx_auth_ok(&fx, hb, 1);
    assert(fx.r.counters.auth_ok == 2u);
    assert(fx.session[0] == 7u);
    assert(fx.session[1] == 8u);

    /* Register without voice is refused. */
    {
        int hc = gsm_link_relay_connect(&fx.r);
        assert(hc >= 0);
        rx_auth_ok(&fx, hc, 0);
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_msg_base(&m, GSM_LINK_WIRE_REGISTER, op_hex,
                    fx.session[0]);
        m.body.reg.machine_epoch = 5u;
        m.body.reg.services = GSM_LINK_WIRE_CAP_VOICE | GSM_LINK_WIRE_CAP_SMS;
        {
            /* The builder only emits voice registration, so voice is
             * patched to media-fr by hand: the relay must still
             * refuse it with unsupported. */
            uint8_t frame[GSM_LINK_WIRE_MAX_RECORD + 8u];
            unsigned n = gsm_link_wire_build(&m, frame,
                                             sizeof frame - 4u);
            char *at;
            /* Built records carry a 4-byte length prefix; the JSON
             * starts after it (rx_take strips it the same way). */
            assert(n > 4u);
            frame[n] = 0;
            at = strstr((char *)frame + 4, "\"voice\"");
            assert(at != NULL);
            memmove(at + 10, at + 7, (size_t)(frame + n) -
                    (size_t)(uint8_t *)at - 7u);
            memcpy(at + 1, "media-fr", 8u);
            at[9] = '"';
            /* Repair the 4-byte length prefix: the JSON grew by 3. */
            n += 3u;
            frame[0] = (uint8_t)(((n - 4u) >> 24) & 0xFFu);
            frame[1] = (uint8_t)(((n - 4u) >> 16) & 0xFFu);
            frame[2] = (uint8_t)(((n - 4u) >> 8) & 0xFFu);
            frame[3] = (uint8_t)((n - 4u) & 0xFFu);
            rx_send_raw(&fx, hc, frame, n);
        }
        assert(rx_take(&fx, hc, &r));
        assert(r.type == GSM_LINK_WIRE_ERROR);
        assert(r.body.error.code == GSM_LINK_WIRE_UNSUPPORTED);
    }
    printf("link_relay: handshake ok\n");
}

/* 2. Full MO leg A -> B: page, ringing, connected, media, clear. */
static void test_call_mo(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg m, r;
    char op_hex[33];
    uint8_t op_bin[16];
    char page_call[33];

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);

    /* A originates to B's extension. */
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                fx.session[0]);
    memcpy(m.body.originate.destination, "700002", 7u);
    m.body.originate.destination[7] = 0;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_PAGE);
    assert(r.body.page.for_session == fx.session[1]);
    memcpy(page_call, r.body.page.call_id, 32u);
    page_call[32] = 0;
    assert(strlen(r.body.page.request_id) == 32u);

    /* B rings; A hears ringing. */
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_STATUS, op_hex, fx.session[1]);
    memcpy(m.body.status.call_id, page_call, 32u);
    m.body.status.progress = GSM_LINK_WIRE_PROGRESS_RINGING;
    rx_send(&fx, hb, &m);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_CALL_STATUS);
    assert(!memcmp(r.body.status.call_id, page_call, 32u));
    assert(r.body.status.progress == GSM_LINK_WIRE_PROGRESS_RINGING);

    /* B answers; A hears connected. */
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_STATUS, op_hex, fx.session[1]);
    memcpy(m.body.status.call_id, page_call, 32u);
    m.body.status.progress = GSM_LINK_WIRE_PROGRESS_CONNECTED;
    rx_send(&fx, hb, &m);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_CALL_STATUS);
    assert(r.body.status.progress == GSM_LINK_WIRE_PROGRESS_CONNECTED);

    /* Speech both directions. */
    {
        GsmLinkWireDatagram dg;
        uint8_t packed[GSM_LINK_WIRE_DATAGRAM_MAX];
        uint8_t codec[33];
        unsigned n;
        GsmLinkWireDatagram back;
        memset(codec, 0x31, sizeof codec);
        memset(&dg, 0, sizeof dg);
        dg.kind = GSM_LINK_WIRE_FRAME_SPEECH;
        dg.direction = GSM_LINK_WIRE_DIR_UPLINK;
        dg.media_epoch = 0xABCDEF01u;
        assert(gsm_link_crypto_unhex32(page_call, dg.call_id));
        dg.sender_session = fx.session[0];
        dg.sequence = 100u;
        dg.timestamp = 1600u;
        dg.payload = codec;
        dg.payload_len = 33u;
        n = gsm_link_wire_pack_datagram(&dg, packed, sizeof packed);
        assert(n == 73u);
        gsm_link_relay_inject_datagram(&fx.r, ha, packed, n);
        assert(gsm_link_relay_take_datagram(&fx.r, hb, packed,
                                            sizeof packed) == 73u);
        assert(gsm_link_wire_unpack_datagram(packed, 73u, &back));
        assert(back.direction == GSM_LINK_WIRE_DIR_DOWNLINK);
        assert(back.sender_session == fx.session[0]);
        assert(back.media_epoch == 0xABCDEF01u);
        assert(back.sequence == 100u);
        assert(!memcmp(back.payload, codec, 33u));

        /* One transport poll may deliver a burst before it flushes egress.
         * The recorded live call delivered five in one millisecond; the
         * old three-slot core queue silently lost its first two frames. */
        for (unsigned i = 0u; i < 7u; ++i) {
            dg.sequence = 101u + i;
            dg.timestamp = 1760u + 160u * i;
            codec[32] = (uint8_t)i;
            n = gsm_link_wire_pack_datagram(&dg, packed, sizeof packed);
            assert(n == 73u);
            gsm_link_relay_inject_datagram(&fx.r, ha, packed, n);
        }
        for (unsigned i = 0u; i < 7u; ++i) {
            assert(gsm_link_relay_take_datagram(&fx.r, hb, packed,
                                                sizeof packed) == 73u);
            assert(gsm_link_wire_unpack_datagram(packed, 73u, &back));
            assert(back.sequence == 101u + i);
            assert(back.timestamp == 1760u + 160u * i);
            assert(back.payload[32] == i);
        }
        assert(gsm_link_relay_take_datagram(&fx.r, hb, packed,
                                            sizeof packed) == 0u);
        assert(fx.r.counters.rx_datagram_dropped == 0u);

        /* Oversized history is still bounded and keeps the newest media. */
        for (unsigned i = 0u; i < GSM_LINK_RELAY_DG_RING + 1u; ++i) {
            dg.sequence = 200u + i;
            dg.timestamp = 3200u + 160u * i;
            n = gsm_link_wire_pack_datagram(&dg, packed, sizeof packed);
            gsm_link_relay_inject_datagram(&fx.r, ha, packed, n);
        }
        for (unsigned i = 2u; i < GSM_LINK_RELAY_DG_RING + 1u; ++i) {
            assert(gsm_link_relay_take_datagram(&fx.r, hb, packed,
                                                sizeof packed) == 73u);
            assert(gsm_link_wire_unpack_datagram(packed, 73u, &back));
            assert(back.sequence == 200u + i);
        }
        assert(gsm_link_relay_take_datagram(&fx.r, hb, packed,
                                            sizeof packed) == 0u);
        assert(fx.r.counters.rx_datagram_dropped == 2u);
    }

    /* A hangs up; B hears handset/16. */
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_CLEAR, op_hex, fx.session[0]);
    memcpy(m.body.clear.call_id, page_call, 32u);
    m.body.clear.origin = GSM_LINK_WIRE_ORIGIN_HANDSET;
    m.body.clear.gsm_cause = 16u;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_CALL_CLEAR);
    assert(r.body.clear.origin == GSM_LINK_WIRE_ORIGIN_HANDSET);
    assert(r.body.clear.gsm_cause == 16u);
    assert(fx.r.counters.calls_cleared == 1u);
    printf("link_relay: mo call ok\n");
}

/* 3. Error paths: unknown callee, busy callee, unknown call ids. */
static void test_call_errors(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg m, r;
    char op_hex[33];
    uint8_t op_bin[16];

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);

    /* Unknown extension -> unavailable. */
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                fx.session[0]);
    memcpy(m.body.originate.destination, "700009", 7u);
    m.body.originate.destination[7] = 0;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_UNAVAILABLE);

    /* Unregistered B -> unavailable (not busy). */
    {
        int hc = gsm_link_relay_connect(&fx.r);
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_msg_base(&m, GSM_LINK_WIRE_HELLO, op_hex, 0u);
        m.body.hello.versions[0] = 1u;
        m.body.hello.version_count = 1u;
        m.body.hello.capabilities = GSM_LINK_WIRE_CLIENT_CAPABILITIES;
        rx_send(&fx, hc, &m);
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_msg_base(&m, GSM_LINK_WIRE_AUTH, op_hex, 0u);
        memcpy(m.body.auth.credential_id, "cred-b", 7u);
        rx_auth_proof(&fx, 1, op_hex, m.body.auth.proof_b64);
        rx_send(&fx, hc, &m);
        assert(rx_take(&fx, hc, &r));
        assert(r.type == GSM_LINK_WIRE_WELCOME);
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                    fx.session[0]);
        memcpy(m.body.originate.destination, "700002", 7u);
        m.body.originate.destination[7] = 0;
        rx_send(&fx, ha, &m);
        assert(rx_take(&fx, ha, &r));
        assert(r.type == GSM_LINK_WIRE_ERROR);
        assert(r.body.error.code == GSM_LINK_WIRE_UNAVAILABLE);
    }

    /* Busy B -> busy. */
    rx_auth_ok(&fx, hb, 1);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                fx.session[0]);
    memcpy(m.body.originate.destination, "700002", 7u);
    m.body.originate.destination[7] = 0;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_PAGE);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                fx.session[0]);
    memcpy(m.body.originate.destination, "700002", 7u);
    m.body.originate.destination[7] = 0;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_ERROR);
    assert(r.body.error.code == GSM_LINK_WIRE_BUSY);

    /* STATUS/CLEAR for unknown calls die quietly. */
    {
        unsigned before = (unsigned)fx.r.counters.rx_unknown_dropped;
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_msg_base(&m, GSM_LINK_WIRE_CALL_STATUS, op_hex,
                    fx.session[0]);
        memcpy(m.body.status.call_id,
               "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 32u);
        m.body.status.progress = GSM_LINK_WIRE_PROGRESS_CONNECTED;
        rx_send(&fx, ha, &m);
        assert(!rx_take(&fx, ha, &r));
        assert(!rx_take(&fx, hb, &r));
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_msg_base(&m, GSM_LINK_WIRE_CALL_CLEAR, op_hex,
                    fx.session[0]);
        memcpy(m.body.clear.call_id,
               "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 32u);
        m.body.clear.origin = GSM_LINK_WIRE_ORIGIN_HANDSET;
        m.body.clear.gsm_cause = 16u;
        rx_send(&fx, ha, &m);
        assert(fx.r.counters.rx_unknown_dropped == before + 2u);
    }
    printf("link_relay: call errors ok\n");
}

/* 4. Re-fencing: a second AUTH for the same device wins; the old
 * connection parks and its call is cleared on the peer. */
#include "test_gsm_link_relay_directory.h"

/* 5. Callee rejects: CLEAR with the callee's origin/cause passes
 * through to the caller. */
static void test_callee_reject(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg m, r;
    char op_hex[33];
    uint8_t op_bin[16];
    char page_call[33];

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                fx.session[0]);
    memcpy(m.body.originate.destination, "700002", 7u);
    m.body.originate.destination[7] = 0;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_PAGE);
    memcpy(page_call, r.body.page.call_id, 32u);
    {
        /* The pre-answer MO leg has no call_id yet: the reject
         * arrives as ERROR echoing the ORIGINATE op, user-busy. */
        char mo_op[33];
        memcpy(mo_op, op_hex, sizeof mo_op);
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_msg_base(&m, GSM_LINK_WIRE_CALL_CLEAR, op_hex,
                    fx.session[1]);
        memcpy(m.body.clear.call_id, page_call, 32u);
        m.body.clear.origin = GSM_LINK_WIRE_ORIGIN_HANDSET;
        m.body.clear.gsm_cause = 17u;
        rx_send(&fx, hb, &m);
        assert(rx_take(&fx, ha, &r));
        assert(r.type == GSM_LINK_WIRE_ERROR);
        assert(r.body.error.code == GSM_LINK_WIRE_BUSY);
        assert(!strcmp(r.op_id, mo_op));
    }
    {
        /* Any other pre-answer cause reads as unavailable. */
        char mo_op[33];
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                    fx.session[0]);
        memcpy(m.body.originate.destination, "700002", 7u);
        m.body.originate.destination[7] = 0;
        rx_send(&fx, ha, &m);
        assert(rx_take(&fx, hb, &r));
        assert(r.type == GSM_LINK_WIRE_PAGE);
        memcpy(mo_op, op_hex, sizeof mo_op);
        memcpy(page_call, r.body.page.call_id, 32u);
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_msg_base(&m, GSM_LINK_WIRE_CALL_CLEAR, op_hex,
                    fx.session[1]);
        memcpy(m.body.clear.call_id, page_call, 32u);
        m.body.clear.origin = GSM_LINK_WIRE_ORIGIN_HANDSET;
        m.body.clear.gsm_cause = 16u;
        rx_send(&fx, hb, &m);
        assert(rx_take(&fx, ha, &r));
        assert(r.type == GSM_LINK_WIRE_ERROR);
        assert(r.body.error.code == GSM_LINK_WIRE_UNAVAILABLE);
        assert(!strcmp(r.op_id, mo_op));
    }
    printf("link_relay: callee reject ok\n");
}

/* 6. Datagram rejects: wrong direction, unknown call, stale session,
 * bad length. */
static void test_datagram_rejects(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg m, r;
    char op_hex[33];
    uint8_t op_bin[16];
    GsmLinkWireDatagram dg;
    uint8_t packed[GSM_LINK_WIRE_DATAGRAM_MAX];
    uint8_t codec[33];
    unsigned n;
    unsigned before;

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                fx.session[0]);
    memcpy(m.body.originate.destination, "700002", 7u);
    m.body.originate.destination[7] = 0;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_PAGE);

    memset(codec, 0x31, sizeof codec);
    before = (unsigned)fx.r.counters.rx_datagrams;
    /* Wrong direction (DOWNLINK inbound). */
    memset(&dg, 0, sizeof dg);
    dg.kind = GSM_LINK_WIRE_FRAME_SPEECH;
    dg.direction = GSM_LINK_WIRE_DIR_DOWNLINK;
    dg.media_epoch = 1u;
    memset(dg.call_id, 0xAA, sizeof dg.call_id);
    dg.sender_session = fx.session[0];
    dg.payload = codec;
    dg.payload_len = 33u;
    n = gsm_link_wire_pack_datagram(&dg, packed, sizeof packed);
    assert(n == 73u);
    gsm_link_relay_inject_datagram(&fx.r, ha, packed, n);
    /* Unknown call. */
    memset(dg.call_id, 0xBB, sizeof dg.call_id);
    dg.direction = GSM_LINK_WIRE_DIR_UPLINK;
    n = gsm_link_wire_pack_datagram(&dg, packed, sizeof packed);
    gsm_link_relay_inject_datagram(&fx.r, ha, packed, n);
    /* Stale session. */
    dg.sender_session = 6u;
    n = gsm_link_wire_pack_datagram(&dg, packed, sizeof packed);
    gsm_link_relay_inject_datagram(&fx.r, ha, packed, n);
    /* Truncated frame. */
    gsm_link_relay_inject_datagram(&fx.r, ha, packed, 40u);
    assert(fx.r.counters.rx_datagrams == before);
    assert(fx.r.counters.rx_datagram_dropped == 4u);
    assert(gsm_link_relay_take_datagram(&fx.r, hb, packed,
                                        sizeof packed) == 0u);
    printf("link_relay: datagram rejects ok\n");
}

/* 7. Disconnect mid-call clears the peer once with handset/16. */
static void test_disconnect(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg m, r;
    char op_hex[33];
    uint8_t op_bin[16];

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                fx.session[0]);
    memcpy(m.body.originate.destination, "700002", 7u);
    m.body.originate.destination[7] = 0;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_PAGE);
    gsm_link_relay_close(&fx.r, ha);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_CALL_CLEAR);
    assert(r.body.clear.origin == GSM_LINK_WIRE_ORIGIN_HANDSET);
    assert(r.body.clear.gsm_cause == 16u);
    assert(!rx_take(&fx, hb, &r));
    printf("link_relay: disconnect ok\n");
}

/* 8. Unanswered offers time out (CLEAR/timeout to MO, PAGE_CANCEL to
 * MT); silent registrations lapse after the lease. */
static void test_timeout_lease(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg m, r;
    char op_hex[33];
    uint8_t op_bin[16];

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                fx.session[0]);
    memcpy(m.body.originate.destination, "700002", 7u);
    m.body.originate.destination[7] = 0;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_PAGE);
    fx.now_ms += GSM_LINK_RELAY_OFFER_MS + 1000u;
    gsm_link_relay_poll(&fx.r, fx.now_ms);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_CALL_CLEAR);
    assert(r.body.clear.origin == GSM_LINK_WIRE_ORIGIN_TIMEOUT);
    assert(r.body.clear.gsm_cause == 19u);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_PAGE_CANCEL);
    assert(r.body.page_cancel.reason == GSM_LINK_WIRE_NO_ANSWER);
    assert(fx.r.counters.calls_timed_out == 1u);

    /* Lease lapse: no more originating until re-registered. */
    fx.now_ms += GSM_LINK_RELAY_LEASE_MS + 1000u;
    gsm_link_relay_poll(&fx.r, fx.now_ms);
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                fx.session[0]);
    memcpy(m.body.originate.destination, "700002", 7u);
    m.body.originate.destination[7] = 0;
    rx_send(&fx, ha, &m);
    assert(!rx_take(&fx, ha, &r));
    assert(!rx_take(&fx, hb, &r));
    /* Re-register and the device works again. */
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_REGISTER, op_hex, fx.session[0]);
    m.body.reg.machine_epoch = 5u;
    m.body.reg.services = GSM_LINK_WIRE_CAP_VOICE | GSM_LINK_WIRE_CAP_SMS;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, ha, &r));
    assert(r.type == GSM_LINK_WIRE_REGISTERED);
    printf("link_relay: timeout + lease ok\n");
}

/* 9. Malformed input dies in framing/parsing without touching
 * sessions or calls. */
static void test_malformed(void)
{
    Rx fx;
    int ha, hb;
    GsmLinkWireMsg m, r;
    char op_hex[33];
    uint8_t op_bin[16];
    unsigned before;

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);
    before = (unsigned)fx.r.counters.rx_malformed_dropped;
    {
        uint8_t bad[4] = {0xFFu, 0xFFu, 0xFFu, 0xFFu};
        gsm_link_relay_inject(&fx.r, ha, bad, sizeof bad);
        gsm_link_relay_poll(&fx.r, fx.now_ms);
    }
    {
        static const char unk[] =
            "{\"v\": 1, \"type\": \"NOPE\", \"op_id\": "
            "\"0123456789abcdef0123456789abcdef\", "
            "\"session_generation\": \"7\", \"machine_epoch\": \"1\", "
            "\"body\": {}}";
        uint8_t frame[4u + sizeof unk];
        frame[0] = 0u;
        frame[1] = 0u;
        frame[2] = (uint8_t)((sizeof unk - 1u) >> 8);
        frame[3] = (uint8_t)((sizeof unk - 1u) & 0xFFu);
        memcpy(frame + 4u, unk, sizeof unk - 1u);
        gsm_link_relay_inject(&fx.r, ha, frame, 4u + sizeof unk - 1u);
        gsm_link_relay_poll(&fx.r, fx.now_ms);
    }
    assert(fx.r.counters.rx_malformed_dropped >= before + 2u);
    /* A good call still works afterwards. */
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                fx.session[0]);
    memcpy(m.body.originate.destination, "700002", 7u);
    m.body.originate.destination[7] = 0;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_PAGE);
    printf("link_relay: malformed ok\n");
}

int main(void)
{
    test_crypto_known();
    test_handshake();
    test_call_mo();
    test_call_errors();
    test_refence();
    test_directory_lifecycle();
    test_callee_reject();
    test_datagram_rejects();
    test_disconnect();
    test_timeout_lease();
    test_malformed();
    test_sms_basic();
    test_sms_ack();
    test_sms_rate();
    test_sms_daily();
    test_sms_ttl();
    test_sms_three_day_retention();
    test_sms_deliver();
    test_sms_pdu_shapes();
    printf("gsm_link_relay: ALL RELAY CHECKS PASSED\n");
    return 0;
}
