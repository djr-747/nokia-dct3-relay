/* Explicit in-memory SMS reference for deterministic core fixtures.
 * Production SMS uses the durable service binding. */
#include "relay/gsm_link_relay_internal.h"
#include <string.h>

/* ---- SMS store-and-forward -----------------------------------------
 * The relay is the SMSC between local GSM adapters.  SUBMIT carries a
 * base64 TPDU; the relay validates its internal lengths and supported
 * forms with the GSM TPDU codec, routes on the destination digits,
 * stores, and answers ACCEPTED.  The recipient polls status with
 * FETCH by cursor; handset ack/failure reports arrive as RESULT from
 * the recipient side (the MT path will drive DELIVERING later).
 * Retrying an op_id with identical content replays the acceptance;
 * the same op_id with different content is a protocol error.  Quotas
 * (20 segments per minute, a daily cap per device, 100 pending per
 * recipient, a global cap) and TTL expiry (TPDU validity bounded by
 * policy, default 72 h) bound the store. */

static uint32_t sms_fnv1a(const uint8_t *data, unsigned len)
{
    uint32_t h = 2166136261u;
    unsigned i;

    for (i = 0u; i < len; i++) {
        h ^= data[i];
        h *= 16777619u;
    }
    return h;
}

static int sms_find_device(const GsmLinkRelay *relay, const char *digits)
{
    unsigned i;

    for (i = 0u; i < relay->config.cred_count &&
                    i < GSM_LINK_RELAY_MAX_DEVICES; i++) {
        const char *ext = relay->config.creds[i].extension;
        unsigned k;

        /* Extensions are NUL-terminated ASCII digits. */
        for (k = 0u; k < 32u; k++) {
            if (ext[k] == 0 || digits[k] == 0)
                break;
            if (ext[k] != digits[k])
                break;
        }
        if (ext[k] == 0 && digits[k] == 0)
            return (int)i;
    }
    return -1;
}

static int sms_live_record(GsmLinkRelay *relay, int device,
                           const char *op_id)
{
    unsigned k;

    for (k = 0u; k < GSM_LINK_RELAY_SMS_MAX; k++) {
        if (relay->sms[k].used && relay->sms[k].to_device == device &&
            !memcmp(relay->sms[k].op_id, op_id, 32u))
            return (int)k;
    }
    return -1;
}

/* Lowest-seq content-bearing record above the cursor: the next
 * TPDU the recipient has not observed.  WAITING and DELIVERING
 * records always carry content (submission stores it; ack and expiry
 * purge it while moving the record terminal), so the scan doubles as
 * the content check.  Terminal shells are never returned; they age
 * out by their shell window. */
static int sms_next_content(GsmLinkRelay *relay, int device, uint64_t cursor)
{
    unsigned k;
    int best = -1;

    for (k = 0u; k < GSM_LINK_RELAY_SMS_MAX; k++) {
        const GsmLinkRelaySms *r = &relay->sms[k];

        if (!r->used || r->to_device != device || r->seq <= cursor)
            continue;
        if (r->state != GSM_LINK_RELAY_SMS_WAITING &&
            r->state != GSM_LINK_RELAY_SMS_DELIVERING)
            continue;
        if (best < 0 || r->seq < relay->sms[(unsigned)best].seq)
            best = (int)k;
    }
    return best;
}

static unsigned sms_pending_for(GsmLinkRelay *relay, int device)
{
    unsigned k, n = 0u;

    for (k = 0u; k < GSM_LINK_RELAY_SMS_MAX; k++) {
        if (relay->sms[k].used && relay->sms[k].to_device == device &&
            (relay->sms[k].state == GSM_LINK_RELAY_SMS_WAITING ||
             relay->sms[k].state == GSM_LINK_RELAY_SMS_DELIVERING))
            n++;
    }
    return n;
}

/* 3GPP TS 23.040 section 9.2.3.12 relative validity octet to ms. */
static GsmLinkWireSmsOutcome sms_wire_outcome(GsmLinkRelaySmsState state)
{
    switch (state) {
    case GSM_LINK_RELAY_SMS_WAITING:
        return GSM_LINK_WIRE_SMS_WAITING;
    case GSM_LINK_RELAY_SMS_DELIVERING:
        return GSM_LINK_WIRE_SMS_DELIVERING;
    case GSM_LINK_RELAY_SMS_HANDSET_ACKED:
        return GSM_LINK_WIRE_SMS_HANDSET_ACKED;
    case GSM_LINK_RELAY_SMS_FAILED:
        return GSM_LINK_WIRE_SMS_FAILED;
    default:
        break;
    }
    return GSM_LINK_WIRE_SMS_EXPIRED;
}

static int sms_answer_accepted(GsmLinkRelay *relay, int ci,
                               const char *op_hex)
{
    GsmLinkWireMsg r;

    gsm_link_relay_i_base_msg(relay, &r, GSM_LINK_WIRE_SMS_ACCEPTED, op_hex,
             relay->conns[ci].session_generation);
    return gsm_link_relay_i_stage_record(relay, ci, &r);
}

static int sms_answer_result(GsmLinkRelay *relay, int ci, const char *op_hex,
                             GsmLinkWireSmsOutcome outcome)
{
    GsmLinkWireMsg r;

    gsm_link_relay_i_base_msg(relay, &r, GSM_LINK_WIRE_SMS_RESULT, op_hex,
             relay->conns[ci].session_generation);
    r.body.sms_result.outcome = outcome;
    return gsm_link_relay_i_stage_record(relay, ci, &r);
}

/* Days since the Unix epoch to Gregorian y/m/d (civil_from_days):
 * deterministic and TZ-env independent, unlike gmtime.  now_ms is
 * always non-negative here, so the era math stays unsigned. */
/* Content-carrying RESULT: record op, DELIVER TPDU, and record seq so
 * the recipient advances its cursor past this record. */
static int sms_answer_deliver(GsmLinkRelay *relay, int ci,
                              const GsmLinkRelaySms *r,
                              GsmLinkWireSmsOutcome outcome,
                              const char *tpdu_b64)
{
    GsmLinkWireMsg m;
    size_t b64_len = strlen(tpdu_b64);

    gsm_link_relay_i_base_msg(relay, &m, GSM_LINK_WIRE_SMS_RESULT, r->op_id,
             relay->conns[ci].session_generation);
    m.body.sms_result.outcome = outcome;
    if (b64_len + 1u > sizeof m.body.sms_result.tpdu_b64)
        return 0;
    memcpy(m.body.sms_result.tpdu_b64, tpdu_b64, b64_len + 1u);
    m.body.sms_result.has_tpdu = 1;
    m.body.sms_result.has_cursor = 1;
    m.body.sms_result.cursor = r->seq;
    return gsm_link_relay_i_stage_record(relay, ci, &m);
}

/* True with *same set when op_id is already known: identical content
 * replays the acceptance, different content is an error. */
static int sms_dedup_known(GsmLinkRelay *relay, const char *op_id,
                           const uint8_t *tpdu, unsigned tpdu_len,
                           uint64_t now_ms, int *same)
{
    uint32_t h = sms_fnv1a(tpdu, tpdu_len);
    unsigned k;

    for (k = 0u; k < GSM_LINK_RELAY_SMS_DEDUP_MAX; k++) {
        GsmLinkRelaySmsDedup *d = &relay->sms_dedup[k];

        if (!d->used || memcmp(d->op_id, op_id, 32u) != 0)
            continue;
        if (now_ms - d->recorded_ms > GSM_LINK_RELAY_SMS_DEDUP_WINDOW_MS)
            continue;
        *same = (d->tpdu_len == tpdu_len && d->tpdu_hash == h) ? 1 : 0;
        return 1;
    }
    return 0;
}

static void sms_dedup_note(GsmLinkRelay *relay, const char *op_id,
                           const uint8_t *tpdu, unsigned tpdu_len,
                           uint64_t now_ms)
{
    GsmLinkRelaySmsDedup *d = &relay->sms_dedup[relay->sms_dedup_head];

    relay->sms_dedup_head =
        (relay->sms_dedup_head + 1u) % GSM_LINK_RELAY_SMS_DEDUP_MAX;
    memset(d, 0, sizeof *d);
    d->used = 1;
    memcpy(d->op_id, op_id, 32u);
    d->op_id[32] = 0;
    d->tpdu_len = tpdu_len;
    d->tpdu_hash = sms_fnv1a(tpdu, tpdu_len);
    d->recorded_ms = now_ms;
}

/* Quota gate for an accepted store: per-minute and daily windows per
 * device.  Returns 1 when clear (windows advanced), 0 on minute
 * rate, -1 on daily cap.  Rejects and dedup replays never consume
 * quota. */
static int sms_quota_allow(GsmLinkRelay *relay, int device, uint64_t now_ms)
{
    unsigned daily = relay->config.sms_daily_max;

    if (!daily)
        daily = GSM_LINK_RELAY_SMS_DAILY_DEFAULT;
    if (now_ms - relay->sms_pace[device].window_start_ms >=
        GSM_LINK_RELAY_SMS_RATE_WINDOW_MS) {
        relay->sms_pace[device].window_start_ms = now_ms;
        relay->sms_pace[device].window_count = 0u;
    }
    if (now_ms - relay->sms_pace[device].day_start_ms >=
        GSM_LINK_RELAY_SMS_DAY_MS) {
        relay->sms_pace[device].day_start_ms = now_ms;
        relay->sms_pace[device].day_count = 0u;
    }
    if (relay->sms_pace[device].window_count >=
        GSM_LINK_RELAY_SMS_RATE_PER_MINUTE)
        return 0;
    if (relay->sms_pace[device].day_count >= daily)
        return -1;
    relay->sms_pace[device].window_count++;
    relay->sms_pace[device].day_count++;
    return 1;
}

static void handle_sms_submit(GsmLinkRelay *relay, int ci,
                              const GsmLinkWireMsg *m, uint64_t now_ms)
{
    int device = relay->conns[ci].device;
    uint8_t tpdu[GSM_LINK_WIRE_SMS_TPDU_MAX];
    int tpdu_len;
    GsmSmsSubmit sms;
    int rc, same, peer, q;
    char digits[33];
    uint64_t ttl;
    unsigned k;

    if (device < 0)
        return;
    if (!relay->conns[ci].registered) {
        gsm_link_relay_i_send_error(relay, ci, m->op_id, m->has_op_id,
                   GSM_LINK_WIRE_UNAVAILABLE);
        return;
    }
    tpdu_len = gsm_link_wire_base64_decode(m->body.sms_submit.tpdu_b64,
                                           tpdu, sizeof tpdu);
    if (tpdu_len < 1 || tpdu_len > (int)GSM_LINK_WIRE_SMS_TPDU_MAX) {
        /* The parser shape-checks base64 already; this drop covers
         * decoder disagreement only and is unreachable in practice. */
        relay->counters.rx_malformed_dropped++;
        return;
    }
    if (sms_dedup_known(relay, m->op_id, tpdu, (unsigned)tpdu_len,
                        now_ms, &same)) {
        if (same) {
            sms_answer_accepted(relay, ci, m->op_id);
        } else {
            relay->counters.sms_rejected++;
            gsm_link_relay_i_send_error(relay, ci, m->op_id, m->has_op_id,
                       GSM_LINK_WIRE_PROTOCOL_ERROR);
        }
        return;
    }
    memset(&sms, 0, sizeof sms);
    rc = gsm_sms_submit_decode(tpdu, (unsigned)tpdu_len, &sms);
    if (rc == GSM_SMS_UNSUPPORTED) {
        relay->counters.sms_rejected++;
        gsm_link_relay_i_send_error(relay, ci, m->op_id, m->has_op_id,
                   GSM_LINK_WIRE_UNSUPPORTED);
        return;
    }
    if (rc != GSM_SMS_OK || !gsm_link_relay_sms_digits(&sms, digits, sizeof digits)) {
        relay->counters.sms_rejected++;
        gsm_link_relay_i_send_error(relay, ci, m->op_id, m->has_op_id,
                   GSM_LINK_WIRE_PROTOCOL_ERROR);
        return;
    }
    peer = sms_find_device(relay, digits);
    if (peer < 0) {
        relay->counters.sms_rejected++;
        gsm_link_relay_i_send_error(relay, ci, m->op_id, m->has_op_id,
                   GSM_LINK_WIRE_UNAVAILABLE);
        return;
    }
    q = sms_quota_allow(relay, device, now_ms);
    if (q <= 0) {
        relay->counters.sms_rejected++;
        gsm_link_relay_i_send_error_retry(relay, ci, m->op_id, m->has_op_id,
                         GSM_LINK_WIRE_RATE_LIMITED, 1);
        return;
    }
    if (sms_pending_for(relay, peer) >= GSM_LINK_RELAY_SMS_PER_RECIPIENT) {
        relay->counters.sms_rejected++;
        gsm_link_relay_i_send_error_retry(relay, ci, m->op_id, m->has_op_id,
                         GSM_LINK_WIRE_TEMPORARY_FAILURE, 1);
        return;
    }
    for (k = 0u; k < GSM_LINK_RELAY_SMS_MAX; k++) {
        if (!relay->sms[k].used)
            break;
    }
    if (k >= GSM_LINK_RELAY_SMS_MAX) {
        relay->counters.sms_rejected++;
        gsm_link_relay_i_send_error_retry(relay, ci, m->op_id, m->has_op_id,
                         GSM_LINK_WIRE_TEMPORARY_FAILURE, 1);
        return;
    }
    ttl = relay->config.sms_ttl_max_ms;
    if (!ttl || ttl > GSM_LINK_RELAY_SMS_TTL_DEFAULT_MS)
        ttl = GSM_LINK_RELAY_SMS_TTL_DEFAULT_MS;
    if ((sms.first_octet & 0x18u) == 0x10u) {
        uint64_t vp = gsm_link_relay_sms_validity(sms.validity_period);
        if (vp < ttl)
            ttl = vp;
    }
    {
        GsmLinkRelaySms *r = &relay->sms[k];

        memset(r, 0, sizeof *r);
        r->used = 1;
        memcpy(r->op_id, m->op_id, 32u);
        r->op_id[32] = 0;
        r->from_device = device;
        r->to_device = peer;
        r->seq = ++relay->sms_pace[peer].next_seq;
        r->state = GSM_LINK_RELAY_SMS_WAITING;
        memcpy(r->tpdu, tpdu, (unsigned)tpdu_len);
        r->tpdu_len = (unsigned)tpdu_len;
        r->submitted_ms = now_ms;
        r->expires_ms = now_ms + ttl;
    }
    sms_dedup_note(relay, m->op_id, tpdu, (unsigned)tpdu_len, now_ms);
    relay->counters.sms_accepted++;
    sms_answer_accepted(relay, ci, m->op_id);
}

/* FETCH returns the lowest-seq content-bearing record above the
 * cursor (never an error when there is nothing newer).  WAITING moves
 * to DELIVERING on handoff so a lost reply redelivers; the agent
 * advances its cursor past every delivered record and FETCHes only
 * while it holds no unacked outbound SMS. */
static void handle_sms_fetch(GsmLinkRelay *relay, int ci,
                             const GsmLinkWireMsg *m, uint64_t now_ms)
{
    int device = relay->conns[ci].device;
    int k;

    if (device < 0)
        return;
    if (!relay->conns[ci].registered) {
        gsm_link_relay_i_send_error(relay, ci, m->op_id, m->has_op_id,
                   GSM_LINK_WIRE_UNAVAILABLE);
        return;
    }
    k = sms_next_content(relay, device, m->body.sms_fetch.cursor);
    if (k < 0) {
        relay->counters.sms_fetched++;
        sms_answer_result(relay, ci, m->op_id,
                          GSM_LINK_WIRE_SMS_WAITING);
        return;
    }
    {
        GsmLinkRelaySms *r = &relay->sms[k];
        GsmLinkWireSmsOutcome outcome = sms_wire_outcome(r->state);
        uint8_t deliver[GSM_LINK_WIRE_SMS_TPDU_MAX];
        unsigned deliver_len = 0u;
        char tpdu_b64[432];

        /* Convert the stored SUBMIT to its recipient-side DELIVER
         * (sender OA, relay SCTS, verbatim PID/DCS/UDH/UD).  A record
         * that cannot convert is poison: fail it, purge the content,
         * and answer the record op with failed outcome and no
         * content, so the recipient can attribute the failure.  The
         * next FETCH skips the contentless shell by next-greater. */
        if (!gsm_link_relay_sms_deliver(
                r->tpdu, r->tpdu_len, relay->config.creds[r->from_device].extension, now_ms,
                deliver, sizeof deliver, &deliver_len) ||
            gsm_link_wire_base64_encode(deliver, deliver_len, tpdu_b64,
                                        sizeof tpdu_b64) < 0) {
            r->state = GSM_LINK_RELAY_SMS_FAILED;
            memset(r->tpdu, 0, r->tpdu_len);
            r->tpdu_len = 0;
            r->expires_ms = now_ms + GSM_LINK_RELAY_SMS_SHELL_MS;
            relay->counters.sms_failed++;
            relay->counters.sms_fetched++;
            sms_answer_result(relay, ci, r->op_id,
                              GSM_LINK_WIRE_SMS_FAILED);
            return;
        }
        if (r->state == GSM_LINK_RELAY_SMS_WAITING)
            r->state = GSM_LINK_RELAY_SMS_DELIVERING;
        relay->counters.sms_fetched++;
        sms_answer_deliver(relay, ci, r, outcome, tpdu_b64);
    }
}

/* Recipient ack/failure reports for the MT path.  Unknown op_ids and
 * non-terminal reports drop silently (same pattern as unknown call
 * ids); only a live WAITING/DELIVERING record moves. */
static void handle_sms_result(GsmLinkRelay *relay, int ci,
                              const GsmLinkWireMsg *m, uint64_t now_ms)
{
    int device = relay->conns[ci].device;
    int k;

    if (device < 0)
        return;
    k = sms_live_record(relay, device, m->op_id);
    if (k < 0) {
        relay->counters.sms_dropped++;
        return;
    }
    {
        GsmLinkRelaySms *r = &relay->sms[k];

        if (r->state != GSM_LINK_RELAY_SMS_WAITING &&
            r->state != GSM_LINK_RELAY_SMS_DELIVERING) {
            relay->counters.sms_dropped++;
            return;
        }
        if (m->body.sms_result.outcome != GSM_LINK_WIRE_SMS_HANDSET_ACKED &&
            m->body.sms_result.outcome != GSM_LINK_WIRE_SMS_FAILED) {
            relay->counters.sms_dropped++;
            return;
        }
        /* Delivered content purges promptly; the cursor shell stays
         * answerable for one shell window so a later FETCH observes
         * the terminal outcome instead of a protocol error. */
        r->state = (m->body.sms_result.outcome ==
                    GSM_LINK_WIRE_SMS_HANDSET_ACKED) ?
                   GSM_LINK_RELAY_SMS_HANDSET_ACKED :
                   GSM_LINK_RELAY_SMS_FAILED;
        memset(r->tpdu, 0, r->tpdu_len);
        r->tpdu_len = 0;
        r->expires_ms = now_ms + GSM_LINK_RELAY_SMS_SHELL_MS;
        if (r->state == GSM_LINK_RELAY_SMS_HANDSET_ACKED)
            relay->counters.sms_acked++;
        else
            relay->counters.sms_failed++;
    }
}

/* TTL expiry and tombstone aging.  Live records past their deadline
 * become EXPIRED shells (content purged); terminal shells free after
 * the shell window so a trailing FETCH still observes the outcome. */
void gsm_link_relay_sms_volatile_poll(GsmLinkRelay *relay, uint64_t now_ms)
{
    unsigned k;

    for (k = 0u; k < GSM_LINK_RELAY_SMS_MAX; k++) {
        GsmLinkRelaySms *r = &relay->sms[k];

        if (!r->used || now_ms < r->expires_ms)
            continue;
        if (r->state == GSM_LINK_RELAY_SMS_WAITING ||
            r->state == GSM_LINK_RELAY_SMS_DELIVERING) {
            r->state = GSM_LINK_RELAY_SMS_EXPIRED;
            memset(r->tpdu, 0, r->tpdu_len);
            r->tpdu_len = 0;
            r->expires_ms = now_ms + GSM_LINK_RELAY_SMS_SHELL_MS;
            relay->counters.sms_expired++;
        } else {
            memset(r, 0, sizeof *r);
        }
    }
    for (k = 0u; k < GSM_LINK_RELAY_SMS_DEDUP_MAX; k++) {
        GsmLinkRelaySmsDedup *d = &relay->sms_dedup[k];

        if (d->used &&
            now_ms - d->recorded_ms > GSM_LINK_RELAY_SMS_DEDUP_WINDOW_MS)
            d->used = 0;
    }
}


void gsm_link_relay_sms_volatile_dispatch(GsmLinkRelay *relay, int ci,
    const GsmLinkWireMsg *message, uint64_t now_ms)
{
    switch (message->type) {
    case GSM_LINK_WIRE_SMS_SUBMIT: handle_sms_submit(relay,ci,message,now_ms); break;
    case GSM_LINK_WIRE_SMS_FETCH: handle_sms_fetch(relay,ci,message,now_ms); break;
    case GSM_LINK_WIRE_SMS_RESULT: handle_sms_result(relay,ci,message,now_ms); break;
    default: gsm_link_relay_i_send_error(relay,ci,message->op_id,message->has_op_id,GSM_LINK_WIRE_UNSUPPORTED); break;
    }
}
