static void test_refence(void)
{
    Rx fx;
    int ha, hb, hc;
    GsmLinkWireMsg m, r;
    char op_hex[33];
    uint8_t op_bin[16];
    char page_call[33];

    rx_init(&fx);
    ha = gsm_link_relay_connect(&fx.r);
    hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0);
    rx_auth_ok(&fx, hb, 1);
    assert(fx.session[0] == 7u);

    /* Open a call so fencing has something to tear down. */
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                fx.session[0]);
    memcpy(m.body.originate.destination, "700002", 7u);
    m.body.originate.destination[7] = 0;
    rx_send(&fx, ha, &m);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_PAGE);
    memcpy(page_call, r.body.page.call_id, 32u);

    /* Device A re-authenticates on a fresh connection. */
    hc = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, hc, 0);
    assert(fx.session[0] == 9u);
    /* B hears a single network clear for the old call. */
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_CALL_CLEAR);
    assert(r.body.clear.origin == GSM_LINK_WIRE_ORIGIN_NETWORK);
    /* The old handle is parked: its traffic dies silently. */
    {
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_msg_base(&m, GSM_LINK_WIRE_CALL_STATUS, op_hex, 7u);
        memcpy(m.body.status.call_id, page_call, 32u);
        m.body.status.progress = GSM_LINK_WIRE_PROGRESS_CONNECTED;
        rx_send(&fx, ha, &m);
        assert(!rx_take(&fx, ha, &r));
        assert(!rx_take(&fx, hb, &r));
        assert(!rx_take(&fx, hc, &r));
    }
    /* A stale session on the live handle is counted and dropped. */
    {
        unsigned before = (unsigned)fx.r.counters.rx_stale_dropped;
        rx_fresh_op(&fx, op_hex, op_bin);
        rx_msg_base(&m, GSM_LINK_WIRE_CALL_STATUS, op_hex, 7u);
        memcpy(m.body.status.call_id, page_call, 32u);
        m.body.status.progress = GSM_LINK_WIRE_PROGRESS_CONNECTED;
        rx_send(&fx, hc, &m);
        assert(!rx_take(&fx, ha, &r));
        assert(!rx_take(&fx, hb, &r));
        assert(!rx_take(&fx, hc, &r));
        assert(fx.r.counters.rx_stale_dropped == before + 1u);
    }
    /* The new handle works. */
    rx_fresh_op(&fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op_hex,
                fx.session[0]);
    memcpy(m.body.originate.destination, "700002", 7u);
    m.body.originate.destination[7] = 0;
    rx_send(&fx, hc, &m);
    assert(rx_take(&fx, hb, &r));
    assert(r.type == GSM_LINK_WIRE_PAGE);
    printf("link_relay: refence ok\n");
}

#include "relay/gsm_link_relay_directory.h"

static void test_directory_lifecycle(void)
{
    Rx fx; GsmLinkRelayCredential desired[3]; int ha, hb, hc; uint64_t serial;
    GsmLinkWireMsg m, r; char op[33]; uint8_t bin[16];
    rx_init(&fx); ha = gsm_link_relay_connect(&fx.r); hb = gsm_link_relay_connect(&fx.r);
    rx_auth_ok(&fx, ha, 0); rx_auth_ok(&fx, hb, 1);
    rx_fresh_op(&fx, op, bin); rx_msg_base(&m, GSM_LINK_WIRE_CALL_ORIGINATE, op, fx.session[0]);
    strcpy(m.body.originate.destination, "700002"); rx_send(&fx, ha, &m);
    assert(rx_take(&fx, hb, &r) && r.type == GSM_LINK_WIRE_PAGE);
    /* Incoming reorder + unrelated admission leaves A/B's call and slots intact. */
    desired[0] = fx.cfg.creds[1]; desired[1] = fx.cfg.creds[0]; desired[2] = fx.cfg.creds[0];
    strcpy(desired[2].device_id, "dev-c"); strcpy(desired[2].credential_id, "cred-c");
    strcpy(desired[2].extension, "700003");
    assert(gsm_link_relay_replace_credentials(&fx.r, desired, 3));
    assert(fx.r.calls[0].active && fx.r.conns[ha].used && fx.r.conns[hb].used);
    assert(fx.r.conns[ha].device == 0 && fx.r.conns[hb].device == 1);
    /* Invalid whole snapshot has no partial effects. */
    desired[2] = desired[0];
    assert(!gsm_link_relay_replace_credentials(&fx.r, desired, 3));
    assert(fx.r.calls[0].active && fx.r.credential_active == 7);
    /* Rotate A: B receives one network clear; an unrelated connection survives. */
    hc = gsm_link_relay_connect(&fx.r); fx.r.conns[hc].device = 2;
    desired[0] = fx.r.config.creds[0]; desired[1] = fx.r.config.creds[1]; desired[2] = fx.r.config.creds[2];
    strcpy(desired[0].credential_id, "cred-a-new"); memset(desired[0].device_secret, 0x33, 32);
    serial = fx.r.conns[ha].transport_generation;
    fx.r.conns[hb].out_len = GSM_LINK_RELAY_OUT_MAX;
    assert(!gsm_link_relay_replace_credentials(&fx.r, desired, 3));
    assert(fx.r.conns[ha].used && fx.r.calls[0].active);
    fx.r.conns[hb].out_len = 0;
    assert(gsm_link_relay_replace_credentials(&fx.r, desired, 3));
    assert(!fx.r.conns[ha].used && fx.r.conns[hb].used && fx.r.conns[hc].used);
    assert(rx_take(&fx, hb, &r) && r.type == GSM_LINK_WIRE_CALL_CLEAR && r.body.clear.origin == GSM_LINK_WIRE_ORIGIN_NETWORK);
    assert(!rx_take(&fx, hb, &r));
    assert(gsm_link_relay_connect(&fx.r) == ha && fx.r.conns[ha].transport_generation != serial);
    /* Old proof is rejected, then the new key authenticates on the same slot. */
    rx_fresh_op(&fx, op, bin); rx_msg_base(&m, GSM_LINK_WIRE_AUTH, op, 0);
    strcpy(m.body.auth.credential_id, "cred-a"); rx_auth_proof(&fx, 0, op, m.body.auth.proof_b64);
    rx_send(&fx, ha, &m); assert(rx_take(&fx, ha, &r) && r.type == GSM_LINK_WIRE_ERROR);
    fx.cfg.creds[0] = desired[0]; memset(fx.secrets[0], 0x33, 32); rx_auth_ok(&fx, ha, 0);
    assert(fx.r.conns[ha].device == 0);
    /* Revocation retains SMS identity; a replacement cannot steal that slot. */
    fx.r.sms[0].used = 1; fx.r.sms[0].from_device = 0; fx.r.sms[0].to_device = 1;
    desired[0] = desired[1]; desired[1] = desired[2];
    assert(gsm_link_relay_replace_credentials(&fx.r, desired, 2));
    assert(!(fx.r.credential_active & 1) && !fx.r.conns[ha].used);
    desired[2] = desired[1]; strcpy(desired[2].device_id, "dev-d");
    strcpy(desired[2].credential_id, "cred-d"); strcpy(desired[2].extension, "700004");
    assert(gsm_link_relay_replace_credentials(&fx.r, desired, 3));
    assert(!strcmp(fx.r.config.creds[0].device_id, "dev-a"));
    assert(!strcmp(fx.r.config.creds[0].extension, "700001"));
    assert(!strcmp(fx.r.config.creds[3].device_id, "dev-d"));
    assert(gsm_link_relay_replace_credentials(&fx.r, desired, 3));
    assert(!rx_take(&fx, hb, &r));
    fx.r.config.voice_only = 1;
    rx_fresh_op(&fx, op, bin); rx_msg_base(&m, GSM_LINK_WIRE_SMS_FETCH, op, fx.session[1]);
    rx_send(&fx, hb, &m);
    assert(rx_take(&fx, hb, &r) && r.type == GSM_LINK_WIRE_ERROR && r.body.error.code == GSM_LINK_WIRE_UNSUPPORTED);
    puts("link_relay: directory stable-slot rotation/revocation ok");
}
