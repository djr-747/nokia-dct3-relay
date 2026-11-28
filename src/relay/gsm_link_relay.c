/* Internet handset-link relay core.  See gsm_link_relay.h. */
#include "relay/gsm_link_relay.h"

#include <string.h>
#include "relay/gsm_link_relay_directory.h"
#include "relay/gsm_link_relay_internal.h"

#include "net/gsm_link_crypto.h"

#include "gsm/l3/gsm_sms.h"

static int op_random(GsmLinkRelay *relay, char out_hex[33],
                     uint8_t out_bin[16])
{
    if (!relay->config.random_bytes)
        return 0;
    relay->config.random_bytes(relay->config.random_ctx, out_bin, 16u);
    gsm_link_crypto_hex32(out_bin, out_hex);
    return 1;
}

void gsm_link_relay_i_base_msg(GsmLinkRelay *relay, GsmLinkWireMsg *msg,
                     GsmLinkWireType type, const char *op_hex,
                     uint64_t session)
{
    (void)relay;
    memset(msg, 0, sizeof *msg);
    msg->type = type;
    if (op_hex) {
        memcpy(msg->op_id, op_hex, 32u);
        msg->op_id[32] = 0;
        msg->has_op_id = 1;
    }
    msg->session_generation = session;
}

int gsm_link_relay_i_send_error_retry(GsmLinkRelay *relay, int ci,
                              const char *op_hex, int has_op,
                              GsmLinkWireCode code, int retry)
{
    GsmLinkWireMsg msg;

    /* Echo the connection's session when there is one: a sessionless
     * ERROR would fence-drop on an adopted client. */
    gsm_link_relay_i_base_msg(relay, &msg, GSM_LINK_WIRE_ERROR, has_op ? op_hex : NULL,
             relay->conns[ci].session_generation);
    msg.body.error.has_op_id = has_op ? 1 : 0;
    msg.body.error.code = code;
    msg.body.error.retry = retry ? 1 : 0;
    return gsm_link_relay_i_stage_record(relay, ci, &msg);
}

int gsm_link_relay_i_send_error(GsmLinkRelay *relay, int ci, const char *op_hex,
                      int has_op, GsmLinkWireCode code)
{
    return gsm_link_relay_i_send_error_retry(relay, ci, op_hex, has_op, code, 0);
}

static int find_cred(const GsmLinkRelay *relay, const char *credential_id)
{
    unsigned i;

    for (i = 0u; i < relay->config.cred_count &&
                    i < GSM_LINK_RELAY_MAX_DEVICES;
         i++) {
        if ((relay->credential_active & (1u << i)) &&
            !memcmp(relay->config.creds[i].credential_id, credential_id,
                    128u))
            return (int)i;
    }
    return -1;
}

static int find_device_by_ext(const GsmLinkRelay *relay, const char *ext,
                              unsigned ext_len)
{
    unsigned i;

    for (i = 0u; i < relay->config.cred_count &&
                    i < GSM_LINK_RELAY_MAX_DEVICES;
         i++) {
        size_t n = 0u;
        while (n < sizeof relay->config.creds[i].extension - 1u &&
               relay->config.creds[i].extension[n])
            n++;
        if ((relay->credential_active & (1u << i)) && n == ext_len &&
            !memcmp(relay->config.creds[i].extension, ext, ext_len))
            return (int)i;
    }
    return -1;
}

static int find_conn_for_device(const GsmLinkRelay *relay, int device)
{
    unsigned i;

    for (i = 0u; i < GSM_LINK_RELAY_MAX_CONNS; i++) {
        if (relay->conns[i].used && relay->conns[i].device == device)
            return (int)i;
    }
    return -1;
}

static int find_call(const GsmLinkRelay *relay, const uint8_t call_bin[16])
{
    unsigned i;

    for (i = 0u; i < GSM_LINK_RELAY_MAX_CALLS; i++) {
        if (relay->calls[i].active &&
            !memcmp(relay->calls[i].call_id, call_bin, 16u))
            return (int)i;
    }
    return -1;
}

static void drop_call(GsmLinkRelay *relay, unsigned k)
{
    memset(&relay->calls[k], 0, sizeof relay->calls[k]);
}

void gsm_link_relay_init(GsmLinkRelay *relay,
                         const GsmLinkRelayConfig *config)
{
    if (!relay)
        return;
    memset(relay, 0, sizeof *relay);
    if (config)
        relay->config = *config;
    if (relay->config.cred_count > GSM_LINK_RELAY_MAX_DEVICES)
        relay->config.cred_count = 0;
    relay->credential_active = (1u << relay->config.cred_count) - 1u;
    relay->next_generation = config ? config->first_generation : 1u;
    if (!relay->next_generation)
        relay->next_generation = 1u;
}

void gsm_link_relay_shutdown(GsmLinkRelay *relay)
{
    if (!relay)
        return;
    memset(relay, 0, sizeof *relay);
}

int gsm_link_relay_connect(GsmLinkRelay *relay)
{
    unsigned i;

    if (!relay)
        return -1;
    for (i = 0u; i < GSM_LINK_RELAY_MAX_CONNS; i++) {
        if (!relay->conns[i].used) {
            memset(&relay->conns[i], 0, sizeof relay->conns[i]);
            relay->conns[i].used = 1;
            relay->conns[i].transport_generation = ++relay->next_transport_generation;
            relay->conns[i].device = -1;
            return (int)i;
        }
    }
    return -1;
}

static int valid_handle(const GsmLinkRelay *relay, int handle)
{
    return relay && handle >= 0 &&
           (unsigned)handle < GSM_LINK_RELAY_MAX_CONNS &&
           relay->conns[handle].used;
}

/* Park an old connection of the same device (re-fenced): its traffic
 * drops silently from here on. */
static void park_device_conns(GsmLinkRelay *relay, int device, int keep)
{
    unsigned i;

    for (i = 0u; i < GSM_LINK_RELAY_MAX_CONNS; i++) {
        if ((int)i != keep && relay->conns[i].used &&
            relay->conns[i].device == device) {
            relay->conns[i].used = 0;
            relay->conns[i].in_len = 0u;
            relay->conns[i].out_len = 0u;
            relay->conns[i].sms_in_len = relay->conns[i].sms_out_len = 0u;
            relay->conns[i].dg_head = relay->conns[i].dg_tail = 0u;
        }
    }
}

/* End every call involving a device, notifying the peer once. */
static void drop_device_calls(GsmLinkRelay *relay, int device, int notify,
                              GsmLinkWireOrigin origin)
{
    unsigned k;

    for (k = 0u; k < GSM_LINK_RELAY_MAX_CALLS; k++) {
        int peer;
        int peer_conn;
        GsmLinkWireMsg m;
        char op_hex[33];
        uint8_t op_bin[16];

        if (!relay->calls[k].active)
            continue;
        if (relay->calls[k].mo_device != device &&
            relay->calls[k].mt_device != device)
            continue;
        peer = relay->calls[k].mo_device == device
                   ? relay->calls[k].mt_device
                   : relay->calls[k].mo_device;
        peer_conn = find_conn_for_device(relay, peer);
        {
            char call_hex[33];
            memcpy(call_hex, relay->calls[k].call_hex, 32u);
            call_hex[32] = 0;
            drop_call(relay, k);
            relay->counters.calls_cleared++;
            if (!notify || peer_conn < 0)
                continue;
            if (!op_random(relay, op_hex, op_bin))
                continue;
            memset(&m, 0, sizeof m);
            m.type = GSM_LINK_WIRE_CALL_CLEAR;
            memcpy(m.op_id, op_hex, 32u);
            m.op_id[32] = 0;
            m.has_op_id = 1;
            m.session_generation =
                relay->conns[peer_conn].session_generation;
            memcpy(m.body.clear.call_id, call_hex, 32u);
            m.body.clear.call_id[32] = 0;
            m.body.clear.origin = origin;
            m.body.clear.gsm_cause = 16u;
            (void)gsm_link_relay_i_stage_record(relay, peer_conn, &m);
        }
    }
}

void gsm_link_relay_refence_device(GsmLinkRelay *relay, int device, int keep)
{
    drop_device_calls(relay, device, 1, GSM_LINK_WIRE_ORIGIN_NETWORK);
    park_device_conns(relay, device, keep);
}

static void handle_hello(GsmLinkRelay *relay, int ci,
                         const GsmLinkWireMsg *m)
{
    unsigned ok_versions = m->body.hello.version_count == 1u &&
                           m->body.hello.versions[0] == 1u;
    unsigned ok_caps = (m->body.hello.capabilities &
                        GSM_LINK_WIRE_CAP_VOICE) != 0u;
    if (relay->conns[ci].device >= 0) {
        gsm_link_relay_i_send_error(relay,ci,m->op_id,m->has_op_id,GSM_LINK_WIRE_PROTOCOL_ERROR);
        return;
    }
    relay->conns[ci].hello_seen = 0;
    if (!ok_versions || !ok_caps) {
        /* HELLO carries an op the client chose; answer on it. */
        gsm_link_relay_i_send_error(relay, ci, m->has_op_id ? m->op_id : NULL,
                   m->has_op_id, GSM_LINK_WIRE_UNSUPPORTED);
    }
    else {
        relay->conns[ci].hello_seen = 1;
        relay->conns[ci].capabilities_offered = m->body.hello.capabilities;
    }
    /* A good HELLO needs no reply: AUTH (or ENROLL) follows. */
}

static void handle_auth(GsmLinkRelay *relay, int ci,
                       const GsmLinkWireMsg *m, uint64_t now_ms)
{
    int device;
    GsmLinkWireMsg r;
    char op_hex[33];
    uint8_t op_bin[16];

    if (!m->has_op_id) {
        gsm_link_relay_i_send_error(relay, ci, NULL, 0, GSM_LINK_WIRE_PROTOCOL_ERROR);
        return;
    }
    device = find_cred(relay, m->body.auth.credential_id);
    if (device < 0 ||
        !gsm_link_relay_verify_auth(relay, device, m->op_id,
                     m->body.auth.proof_b64)) {
        relay->counters.auth_failed++;
        gsm_link_relay_i_send_error(relay, ci, m->op_id, 1, GSM_LINK_WIRE_UNAUTHORIZED);
        return;
    }
    if (!relay->conns[ci].hello_seen) {
        gsm_link_relay_i_send_error(relay,ci,m->op_id,1,GSM_LINK_WIRE_PROTOCOL_ERROR);
        return;
    }
    /* Re-fence: newer AUTH wins; old connections park, live calls end
     * with a single clear to the peer. */
    gsm_link_relay_refence_device(relay, device, ci);
    relay->conns[ci].device = device;
    relay->conns[ci].session_generation = relay->next_generation++;
    if (!relay->conns[ci].session_generation)
        relay->conns[ci].session_generation = relay->next_generation++;
    relay->conns[ci].registered = 0;
    relay->conns[ci].last_seen_ms = now_ms;
    relay->counters.auth_ok++;
    if (!op_random(relay, op_hex, op_bin))
        return;
    gsm_link_relay_i_base_msg(relay, &r, GSM_LINK_WIRE_WELCOME, op_hex,
             relay->conns[ci].session_generation);
    memcpy(r.body.welcome.device_id,
           relay->config.creds[device].device_id, 128u);
    r.body.welcome.device_id[128] = 0;
    memcpy(r.body.welcome.extension,
           relay->config.creds[device].extension, 32u);
    r.body.welcome.extension[32] = 0;
    r.body.welcome.session_generation =
        relay->conns[ci].session_generation;
    r.body.welcome.lease_seconds = GSM_LINK_RELAY_LEASE_MS / 1000u;
    relay->conns[ci].capabilities_granted = relay->conns[ci].capabilities_offered &
        (GSM_LINK_WIRE_CAP_VOICE | GSM_LINK_WIRE_CAP_MEDIA_FR);
    if (!relay->config.voice_only &&
        (relay->config.volatile_sms_fixture ||
         (relay->config.sms_service.request && relay->config.sms_service.available &&
          relay->config.sms_service.available(relay->config.sms_service.ctx))))
        relay->conns[ci].capabilities_granted |=
            relay->conns[ci].capabilities_offered & GSM_LINK_WIRE_CAP_SMS;
    r.body.welcome.capabilities_granted = relay->conns[ci].capabilities_granted;
    gsm_link_relay_i_stage_record(relay, ci, &r);
}

static void handle_register(GsmLinkRelay *relay, int ci,
                            const GsmLinkWireMsg *m, uint64_t now_ms)
{
    GsmLinkWireMsg r;
    char op_hex[33];
    uint8_t op_bin[16];

    if (relay->conns[ci].device < 0)
        return;
    if (!(m->body.reg.services & GSM_LINK_WIRE_CAP_VOICE)) {
        gsm_link_relay_i_send_error(relay, ci, m->has_op_id ? m->op_id : NULL,
                   m->has_op_id, GSM_LINK_WIRE_UNSUPPORTED);
        return;
    }
    relay->conns[ci].machine_epoch = m->body.reg.machine_epoch;
    relay->conns[ci].registered = 1;
    relay->conns[ci].last_seen_ms = now_ms;
    relay->counters.registers++;
    if (!op_random(relay, op_hex, op_bin))
        return;
    gsm_link_relay_i_base_msg(relay, &r, GSM_LINK_WIRE_REGISTERED, op_hex,
             relay->conns[ci].session_generation);
    r.body.registered.session_generation =
        relay->conns[ci].session_generation;
    relay->conns[ci].services_granted = m->body.reg.services &
        relay->conns[ci].capabilities_granted & (GSM_LINK_WIRE_CAP_VOICE | GSM_LINK_WIRE_CAP_SMS);
    r.body.registered.services_granted = relay->conns[ci].services_granted;
    r.body.registered.lease_seconds = GSM_LINK_RELAY_LEASE_MS / 1000u;
    gsm_link_relay_i_stage_record(relay, ci, &r);
}

static void handle_presence(GsmLinkRelay *relay, int ci,
                            const GsmLinkWireMsg *m, uint64_t now_ms)
{
    if (relay->conns[ci].device < 0 ||
        !relay->conns[ci].registered)
        return;
    if (m->body.presence.status != GSM_LINK_WIRE_PRESENCE_REGISTERED &&
        m->body.presence.status != GSM_LINK_WIRE_PRESENCE_CONNECTED &&
        m->body.presence.status != GSM_LINK_WIRE_PRESENCE_UNAVAILABLE)
        return;
    relay->conns[ci].machine_epoch = m->body.presence.machine_epoch;
    relay->conns[ci].last_seen_ms = now_ms;
}

static int device_in_call(const GsmLinkRelay *relay, int device)
{
    unsigned k;

    for (k = 0u; k < GSM_LINK_RELAY_MAX_CALLS; k++) {
        if (relay->calls[k].active &&
            (relay->calls[k].mo_device == device ||
             relay->calls[k].mt_device == device))
            return 1;
    }
    return 0;
}

static void handle_originate(GsmLinkRelay *relay, int ci,
                             const GsmLinkWireMsg *m, uint64_t now_ms)
{
    int mo = relay->conns[ci].device;
    int mt;
    int mt_conn;
    unsigned k = 0u;
    GsmLinkWireMsg r;
    char op_hex[33];
    uint8_t op_bin[16];
    char call_hex[33];
    char req_hex[33];
    uint8_t req_bin[16];
    size_t dlen = 0u;

    if (mo < 0 || !relay->conns[ci].registered)
        return;
    while (dlen < sizeof m->body.originate.destination - 1u &&
           m->body.originate.destination[dlen])
        dlen++;
    mt = find_device_by_ext(relay, m->body.originate.destination, dlen);
    if (mt < 0 || mt == mo) {
        gsm_link_relay_i_send_error(relay, ci, m->has_op_id ? m->op_id : NULL,
                   m->has_op_id, GSM_LINK_WIRE_UNAVAILABLE);
        return;
    }
    mt_conn = find_conn_for_device(relay, mt);
    if (mt_conn < 0 || !relay->conns[mt_conn].registered) {
        gsm_link_relay_i_send_error(relay, ci, m->has_op_id ? m->op_id : NULL,
                   m->has_op_id, GSM_LINK_WIRE_UNAVAILABLE);
        return;
    }
    if (device_in_call(relay, mt) || device_in_call(relay, mo)) {
        gsm_link_relay_i_send_error(relay, ci, m->has_op_id ? m->op_id : NULL,
                   m->has_op_id, GSM_LINK_WIRE_BUSY);
        return;
    }
    while (k < GSM_LINK_RELAY_MAX_CALLS && relay->calls[k].active)
        k++;
    if (k >= GSM_LINK_RELAY_MAX_CALLS ||
        !op_random(relay, call_hex, relay->calls[k].call_id) ||
        !op_random(relay, req_hex, req_bin)) {
        gsm_link_relay_i_send_error(relay, ci, m->has_op_id ? m->op_id : NULL,
                   m->has_op_id, GSM_LINK_WIRE_TEMPORARY_FAILURE);
        return;
    }
    memcpy(relay->calls[k].call_hex, call_hex, 32u);
    relay->calls[k].call_hex[32] = 0;
    memcpy(relay->calls[k].page_request, req_hex, 32u);
    relay->calls[k].page_request[32] = 0;
    relay->calls[k].active = 1;
    relay->calls[k].state = GSM_LINK_RELAY_CALL_OFFERED;
    relay->calls[k].mo_device = mo;
    relay->calls[k].mt_device = mt;
    relay->calls[k].mo_session = relay->conns[ci].session_generation;
    relay->calls[k].mt_session =
        relay->conns[mt_conn].session_generation;
    relay->calls[k].mo_media_epoch = 0u;
    relay->calls[k].mt_media_epoch = 0u;
    if (m->has_op_id)
        memcpy(relay->calls[k].mo_op, m->op_id, 32u);
    else
        memset(relay->calls[k].mo_op, 0, sizeof relay->calls[k].mo_op);
    relay->calls[k].mo_op[32] = 0;
    relay->calls[k].updated_ms = now_ms;
    relay->counters.calls_offered++;
    if (!op_random(relay, op_hex, op_bin))
        return;
    memset(&r, 0, sizeof r);
    r.type = GSM_LINK_WIRE_PAGE;
    memcpy(r.op_id, op_hex, 32u);
    r.op_id[32] = 0;
    r.has_op_id = 1;
    r.session_generation = relay->conns[mt_conn].session_generation;
    memcpy(r.body.page.call_id, call_hex, 32u);
    r.body.page.call_id[32] = 0;
    memcpy(r.body.page.request_id, req_hex, 32u);
    r.body.page.request_id[32] = 0;
    r.body.page.for_session = relay->conns[mt_conn].session_generation;
    r.body.page.expiry = now_ms + GSM_LINK_RELAY_OFFER_MS;
    r.body.page.min_machine_generation = 0u;
    if (gsm_link_relay_i_stage_record(relay, mt_conn, &r))
        relay->counters.pages_sent++;
}

static int leg_of(const GsmLinkRelay *relay, unsigned k, int device)
{
    if (relay->calls[k].mo_device == device)
        return 0;
    if (relay->calls[k].mt_device == device)
        return 1;
    return -1;
}

static void handle_status(GsmLinkRelay *relay, int ci,
                         const GsmLinkWireMsg *m)
{
    uint8_t call_bin[16];
    int k;
    int peer;
    int peer_conn;
    GsmLinkWireMsg r;
    char op_hex[33];
    uint8_t op_bin[16];
    int device = relay->conns[ci].device;

    if (device < 0 || !relay->conns[ci].registered)
        return;
    if (m->body.status.progress != GSM_LINK_WIRE_PROGRESS_RINGING &&
        m->body.status.progress != GSM_LINK_WIRE_PROGRESS_CONNECTED)
        return;
    if (!gsm_link_crypto_unhex32(m->body.status.call_id, call_bin)) {
        relay->counters.rx_malformed_dropped++;
        return;
    }
    k = find_call(relay, call_bin);
    if (k < 0 || leg_of(relay, (unsigned)k, device) < 0) {
        relay->counters.rx_unknown_dropped++;
        return;
    }
    peer = relay->calls[k].mo_device == device
               ? relay->calls[k].mt_device
               : relay->calls[k].mo_device;
    peer_conn = find_conn_for_device(relay, peer);
    if (peer_conn < 0)
        return;
    if (m->body.status.progress == GSM_LINK_WIRE_PROGRESS_CONNECTED)
        relay->calls[k].state = GSM_LINK_RELAY_CALL_ACTIVE;
    relay->calls[k].updated_ms = relay->now_ms;
    relay->counters.calls_connected +=
        m->body.status.progress == GSM_LINK_WIRE_PROGRESS_CONNECTED
            ? 1u
            : 0u;
    if (!op_random(relay, op_hex, op_bin))
        return;
    memset(&r, 0, sizeof r);
    r.type = GSM_LINK_WIRE_CALL_STATUS;
    memcpy(r.op_id, op_hex, 32u);
    r.op_id[32] = 0;
    r.has_op_id = 1;
    r.session_generation = relay->conns[peer_conn].session_generation;
    memcpy(r.body.status.call_id, m->body.status.call_id, 32u);
    r.body.status.call_id[32] = 0;
    r.body.status.progress = m->body.status.progress;
    gsm_link_relay_i_stage_record(relay, peer_conn, &r);
}

static void handle_clear(GsmLinkRelay *relay, int ci,
                         const GsmLinkWireMsg *m)
{
    uint8_t call_bin[16];
    int k;
    int peer;
    int peer_conn;
    GsmLinkWireMsg r;
    char op_hex[33];
    uint8_t op_bin[16];
    int device = relay->conns[ci].device;

    if (device < 0)
        return;
    if (m->body.clear.origin != GSM_LINK_WIRE_ORIGIN_UNKNOWN &&
        m->body.clear.origin != GSM_LINK_WIRE_ORIGIN_HANDSET &&
        m->body.clear.origin != GSM_LINK_WIRE_ORIGIN_NETWORK &&
        m->body.clear.origin != GSM_LINK_WIRE_ORIGIN_TIMEOUT)
        return;
    if (!gsm_link_crypto_unhex32(m->body.clear.call_id, call_bin))
        return;
    k = find_call(relay, call_bin);
    if (k < 0 || leg_of(relay, (unsigned)k, device) < 0) {
        relay->counters.rx_unknown_dropped++;
        return;
    }
    peer = relay->calls[k].mo_device == device
               ? relay->calls[k].mt_device
               : relay->calls[k].mo_device;
    peer_conn = find_conn_for_device(relay, peer);
    if (relay->calls[k].state == GSM_LINK_RELAY_CALL_OFFERED &&
        relay->calls[k].mo_device != device) {
        /* Callee reject before answer: the MO leg has no call_id yet,
         * so correlate with the ORIGINATE op instead.  Cause 17 reads
         * as user-busy; anything else is plain unavailable. */
        GsmLinkWireCode code = (m->body.clear.gsm_cause == 17u) ?
                               GSM_LINK_WIRE_BUSY :
                               GSM_LINK_WIRE_UNAVAILABLE;
        char mo_op[33];
        memcpy(mo_op, relay->calls[k].mo_op, sizeof mo_op);
        drop_call(relay, (unsigned)k);
        relay->counters.calls_cleared++;
        if (peer_conn >= 0 && mo_op[0] != 0)
            gsm_link_relay_i_send_error(relay, peer_conn, mo_op, 1, code);
        return;
    }
    drop_call(relay, (unsigned)k);
    relay->counters.calls_cleared++;
    if (peer_conn < 0)
        return;
    if (!op_random(relay, op_hex, op_bin))
        return;
    memset(&r, 0, sizeof r);
    r.type = GSM_LINK_WIRE_CALL_CLEAR;
    memcpy(r.op_id, op_hex, 32u);
    r.op_id[32] = 0;
    r.has_op_id = 1;
    r.session_generation = relay->conns[peer_conn].session_generation;
    memcpy(r.body.clear.call_id, m->body.clear.call_id, 32u);
    r.body.clear.call_id[32] = 0;
    r.body.clear.origin = m->body.clear.origin;
    r.body.clear.gsm_cause = m->body.clear.gsm_cause;
    gsm_link_relay_i_stage_record(relay, peer_conn, &r);
}

/* Returns 1 if the envelope belongs to this connection's session.
 * AUTH always passes (it establishes the session); anything older
 * than adopted is stale, anything newer re-fences through a fresh
 * AUTH, never through a mid-session jump. */
static int fence_check(GsmLinkRelay *relay, int ci,
                       const GsmLinkWireMsg *m)
{
    if (m->type == GSM_LINK_WIRE_AUTH)
        return 1;
    if (relay->conns[ci].device < 0)
        return 1;
    if (m->session_generation == relay->conns[ci].session_generation)
        return 1;
    relay->counters.rx_stale_dropped++;
    return 0;
}

int gsm_link_relay_i_dispatch_record(GsmLinkRelay *relay, int ci,
                            const GsmLinkWireMsg *m, unsigned stream, uint64_t now_ms)
{
    if (!fence_check(relay, ci, m))
        return 1;
    if ((stream == 4u && !gsm_link_relay_i_sms_type(m->type)) ||
        (stream == 0u && gsm_link_relay_i_sms_type(m->type) &&
         !relay->config.volatile_sms_fixture)) {
        int sent=gsm_link_relay_i_error_stream(relay, ci, stream, m,GSM_LINK_WIRE_PROTOCOL_ERROR);
        if (sent && gsm_link_relay_i_sms_type(m->type)) relay->counters.sms_rejected++;
        return sent;
    }
    if (m->type == GSM_LINK_WIRE_SMS_SUBMIT || m->type == GSM_LINK_WIRE_SMS_FETCH ||
        m->type == GSM_LINK_WIRE_SMS_RESULT || m->type == GSM_LINK_WIRE_SMS_QUERY ||
        m->type == GSM_LINK_WIRE_SMS_MEMORY_AVAILABLE) {
        if (relay->conns[ci].device < 0 || !relay->conns[ci].registered ||
            m->machine_epoch != relay->conns[ci].machine_epoch) {
            relay->counters.sms_rejected++;
            return gsm_link_relay_i_error_stream(relay,ci,stream,m,GSM_LINK_WIRE_UNAVAILABLE);
        }
        if (relay->config.voice_only || !(relay->conns[ci].services_granted & GSM_LINK_WIRE_CAP_SMS)) {
            relay->counters.sms_rejected++;
            return gsm_link_relay_i_error_stream(relay,ci,stream,m,GSM_LINK_WIRE_UNSUPPORTED);
        }
        if (relay->config.sms_service.request)
            return relay->config.sms_service.request(relay->config.sms_service.ctx,relay,ci,m);
        if (relay->config.volatile_sms_fixture) {
            gsm_link_relay_sms_volatile_dispatch(relay,ci,m,now_ms);
            return 1;
        }
        relay->counters.sms_rejected++;
        return gsm_link_relay_i_error_stream(relay,ci,stream,m,GSM_LINK_WIRE_UNSUPPORTED);
    }
    switch (m->type) {
    case GSM_LINK_WIRE_HELLO:
        handle_hello(relay, ci, m);
        break;
    case GSM_LINK_WIRE_AUTH:
        handle_auth(relay, ci, m, now_ms);
        break;
    case GSM_LINK_WIRE_ENROLL:
        gsm_link_relay_i_send_error(relay, ci, m->has_op_id ? m->op_id : NULL,
                   m->has_op_id, GSM_LINK_WIRE_UNSUPPORTED);
        break;
    case GSM_LINK_WIRE_REGISTER:
        handle_register(relay, ci, m, now_ms);
        break;
    case GSM_LINK_WIRE_PRESENCE:
        handle_presence(relay, ci, m, now_ms);
        break;
    case GSM_LINK_WIRE_CALL_ORIGINATE:
        handle_originate(relay, ci, m, now_ms);
        break;
    case GSM_LINK_WIRE_CALL_STATUS:
        handle_status(relay, ci, m);
        break;
    case GSM_LINK_WIRE_CALL_CLEAR:
        handle_clear(relay, ci, m);
        break;
    case GSM_LINK_WIRE_SMS_ACCEPTED:
        /* Nothing the relay sends should come back; a client echoing
         * an acceptance is meaningless, not an error. */
        relay->counters.rx_unknown_dropped++;
        break;
    default:
        relay->counters.rx_malformed_dropped++;
        break;
    }
    return 1;
}

void gsm_link_relay_inject_datagram(GsmLinkRelay *relay, int handle,
                                    const uint8_t *bytes, unsigned len)
{
    GsmLinkWireDatagram dg;
    int k;
    int device;
    int peer;
    int peer_conn;
    GsmLinkWireDatagram out;
    uint8_t packed[GSM_LINK_WIRE_DATAGRAM_MAX];
    unsigned packed_len;
    unsigned tail;

    if (!valid_handle(relay, handle) || !bytes || !len)
        return;
    if (!gsm_link_wire_unpack_datagram(bytes, len, &dg)) {
        relay->counters.rx_datagram_dropped++;
        return;
    }
    device = relay->conns[handle].device;
    if (device < 0 || dg.direction != GSM_LINK_WIRE_DIR_UPLINK ||
        dg.sender_session != relay->conns[handle].session_generation) {
        relay->counters.rx_datagram_dropped++;
        return;
    }
    /* dg.call_id arrives as 16 binary bytes from unpack_datagram. */
    k = -1;
    {
        unsigned i;
        for (i = 0u; i < GSM_LINK_RELAY_MAX_CALLS; i++) {
            if (relay->calls[i].active &&
                !memcmp(relay->calls[i].call_id, dg.call_id, 16u) &&
                (relay->calls[i].mo_device == device ||
                 relay->calls[i].mt_device == device)) {
                k = (int)i;
                break;
            }
        }
    }
    if (k < 0) {
        relay->counters.rx_datagram_dropped++;
        return;
    }
    {
        int mo_leg = relay->calls[k].mo_device == (unsigned)device;
        uint32_t *pinned = mo_leg ? &relay->calls[k].mo_media_epoch :
                                     &relay->calls[k].mt_media_epoch;
        if (!*pinned) {
            *pinned = dg.media_epoch;
        } else if (*pinned != dg.media_epoch) {
            relay->counters.rx_datagram_dropped++;
            return;
        }
    }
    peer = relay->calls[k].mo_device == (unsigned)device
               ? relay->calls[k].mt_device
               : relay->calls[k].mo_device;
    peer_conn = find_conn_for_device(relay, peer);
    if (peer_conn < 0) {
        relay->counters.rx_datagram_dropped++;
        return;
    }
    memset(&out, 0, sizeof out);
    out.kind = dg.kind;
    out.direction = GSM_LINK_WIRE_DIR_DOWNLINK;
    out.media_epoch = dg.media_epoch;
    memcpy(out.call_id, dg.call_id, sizeof out.call_id);
    out.sender_session =
        (unsigned)relay->calls[k].mo_device == (unsigned)device
            ? relay->calls[k].mo_session
            : relay->calls[k].mt_session;
    out.sequence = dg.sequence;
    out.timestamp = dg.timestamp;
    out.payload = dg.payload;
    out.payload_len = dg.payload_len;
    packed_len =
        gsm_link_wire_pack_datagram(&out, packed, sizeof packed);
    if (!packed_len) {
        relay->counters.rx_datagram_dropped++;
        return;
    }
    tail = (relay->conns[peer_conn].dg_tail + 1u) % GSM_LINK_RELAY_DG_RING;
    if (tail == relay->conns[peer_conn].dg_head) {
        relay->conns[peer_conn].dg_head =
            (relay->conns[peer_conn].dg_head + 1u) % GSM_LINK_RELAY_DG_RING;
        relay->counters.rx_datagram_dropped++;
    }
    memcpy(relay->conns[peer_conn].dg_buf[relay->conns[peer_conn].dg_tail],
           packed, packed_len);
    relay->conns[peer_conn].dg_len[relay->conns[peer_conn].dg_tail] =
        packed_len;
    relay->conns[peer_conn].dg_tail = tail;
    relay->counters.rx_datagrams++;
    relay->counters.tx_datagrams++;
}

unsigned gsm_link_relay_take_datagram(GsmLinkRelay *relay, int handle,
                                      uint8_t *out, unsigned cap)
{
    unsigned idx;
    unsigned n;

    if (!valid_handle(relay, handle) || !out || !cap)
        return 0;
    if (relay->conns[handle].dg_head == relay->conns[handle].dg_tail)
        return 0;
    idx = relay->conns[handle].dg_head;
    n = relay->conns[handle].dg_len[idx];
    if (n > cap)
        return 0;
    memcpy(out, relay->conns[handle].dg_buf[idx], n);
    relay->conns[handle].dg_head =
        (relay->conns[handle].dg_head + 1u) % GSM_LINK_RELAY_DG_RING;
    return n;
}

void gsm_link_relay_close(GsmLinkRelay *relay, int handle)
{
    int device;

    if (!valid_handle(relay, handle))
        return;
    device = relay->conns[handle].device;
    relay->conns[handle].used = 0;
    relay->conns[handle].in_len = 0u;
    relay->conns[handle].out_len = 0u;
    relay->conns[handle].sms_in_len = relay->conns[handle].sms_out_len = 0u;
    relay->conns[handle].dg_head = relay->conns[handle].dg_tail = 0u;
    if (device < 0)
        return;
    drop_device_calls(relay, device, 1, GSM_LINK_WIRE_ORIGIN_HANDSET);
}

void gsm_link_relay_poll(GsmLinkRelay *relay, uint64_t now_ms)
{
    unsigned k;
    unsigned i;

    if (!relay)
        return;
    relay->now_ms = now_ms;
    for (k = 0u; k < GSM_LINK_RELAY_MAX_CALLS; k++) {
        int mo_conn;
        int mt_conn;
        GsmLinkWireMsg m;
        char op_hex[33];
        uint8_t op_bin[16];

        if (!relay->calls[k].active ||
            relay->calls[k].state != GSM_LINK_RELAY_CALL_OFFERED)
            continue;
        if (now_ms - relay->calls[k].updated_ms <
            GSM_LINK_RELAY_OFFER_MS)
            continue;
        mo_conn = find_conn_for_device(relay, relay->calls[k].mo_device);
        mt_conn = find_conn_for_device(relay, relay->calls[k].mt_device);
        {
            char call_hex[33];
            char req_hex[33];
            memcpy(call_hex, relay->calls[k].call_hex, 32u);
            call_hex[32] = 0;
            memcpy(req_hex, relay->calls[k].page_request, 32u);
            req_hex[32] = 0;
            drop_call(relay, k);
            relay->counters.calls_timed_out++;
            if (mo_conn >= 0 && op_random(relay, op_hex, op_bin)) {
                memset(&m, 0, sizeof m);
                m.type = GSM_LINK_WIRE_CALL_CLEAR;
                memcpy(m.op_id, op_hex, 32u);
                m.op_id[32] = 0;
                m.has_op_id = 1;
                m.session_generation =
                    relay->conns[mo_conn].session_generation;
                memcpy(m.body.clear.call_id, call_hex, 32u);
                m.body.clear.call_id[32] = 0;
                m.body.clear.origin = GSM_LINK_WIRE_ORIGIN_TIMEOUT;
                m.body.clear.gsm_cause = 19u;
                gsm_link_relay_i_stage_record(relay, mo_conn, &m);
            }
            if (mt_conn >= 0 && op_random(relay, op_hex, op_bin)) {
                memset(&m, 0, sizeof m);
                m.type = GSM_LINK_WIRE_PAGE_CANCEL;
                memcpy(m.op_id, op_hex, 32u);
                m.op_id[32] = 0;
                m.has_op_id = 1;
                m.session_generation =
                    relay->conns[mt_conn].session_generation;
                memcpy(m.body.page_cancel.request_id, req_hex, 32u);
                m.body.page_cancel.request_id[32] = 0;
                m.body.page_cancel.reason = GSM_LINK_WIRE_NO_ANSWER;
                gsm_link_relay_i_stage_record(relay, mt_conn, &m);
            }
        }
    }
    for (i = 0u; i < GSM_LINK_RELAY_MAX_CONNS; i++) {
        if (relay->conns[i].used) {
            gsm_link_relay_i_drain(relay,(int)i,0u);
            gsm_link_relay_i_drain(relay,(int)i,4u);
        }
        if (!relay->conns[i].used || relay->conns[i].device < 0 ||
            !relay->conns[i].registered)
            continue;
        if (now_ms - relay->conns[i].last_seen_ms >
            GSM_LINK_RELAY_LEASE_MS)
            relay->conns[i].registered = 0;
    }
    if (relay->config.volatile_sms_fixture)
        gsm_link_relay_sms_volatile_poll(relay, now_ms);
}

const GsmLinkRelayCounters *gsm_link_relay_counters(
    const GsmLinkRelay *relay)
{
    return relay ? &relay->counters : NULL;
}
