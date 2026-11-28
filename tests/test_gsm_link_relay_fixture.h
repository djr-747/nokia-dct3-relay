/* Shared authenticated protocol fixture; no private handset observation. */
#ifndef TEST_GSM_LINK_RELAY_FIXTURE_H
#define TEST_GSM_LINK_RELAY_FIXTURE_H
static uint64_t rx_rand(uint64_t *s)
{
    uint64_t x = *s ? *s : 0x9E3779B97F4A7C15ull;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *s = x;
    return x * 0x2545F4914F6CDD1Dull;
}

typedef struct Rx {
    GsmLinkRelay r;
    GsmLinkRelayConfig cfg;
    uint64_t now_ms;
    uint64_t rng;
    uint64_t session[2];
    uint8_t secrets[2][32];
} Rx;

static void rx_random(void *ctx, uint8_t *out, unsigned len)
{
    Rx *fx = (Rx *)ctx;
    unsigned i;

    for (i = 0u; i < len; i++) {
        if ((i % 8u) == 0u)
            fx->rng = rx_rand(&fx->rng);
        out[i] = (uint8_t)(fx->rng >> ((i % 8u) * 8u));
    }
}

static void rx_init(Rx *fx)
{
    memset(fx, 0, sizeof *fx);
    fx->now_ms = 1000u;
    fx->rng = 0x12345678u;
    memcpy(fx->cfg.creds[0].device_id, "dev-a", 6u);
    memcpy(fx->cfg.creds[0].credential_id, "cred-a", 7u);
    memset(fx->cfg.creds[0].device_secret, 0x11u, 32u);
    memcpy(fx->cfg.creds[0].extension, "700001", 7u);
    memcpy(fx->cfg.creds[1].device_id, "dev-b", 6u);
    memcpy(fx->cfg.creds[1].credential_id, "cred-b", 7u);
    memset(fx->cfg.creds[1].device_secret, 0x22u, 32u);
    memcpy(fx->cfg.creds[1].extension, "700002", 7u);
    fx->cfg.cred_count = 2u;
    fx->cfg.first_generation = 7u;
    fx->cfg.random_bytes = rx_random;
    fx->cfg.random_ctx = fx;
    fx->cfg.volatile_sms_fixture = 1;
    memcpy(fx->secrets[0], fx->cfg.creds[0].device_secret, 32u);
    memcpy(fx->secrets[1], fx->cfg.creds[1].device_secret, 32u);
    gsm_link_relay_init(&fx->r, &fx->cfg);
}

static void rx_msg_base(GsmLinkWireMsg *m, GsmLinkWireType type,
                        const char *op_hex, uint64_t session)
{
    memset(m, 0, sizeof *m);
    m->type = type;
    if (op_hex) {
        memcpy(m->op_id, op_hex, 32u);
        m->op_id[32] = 0;
        m->has_op_id = 1;
    }
    m->session_generation = session;
    m->machine_epoch = 5u;
}

static void rx_fresh_op(Rx *fx, char op_hex[33], uint8_t op_bin[16])
{
    rx_random(fx, op_bin, 16u);
    gsm_link_crypto_hex32(op_bin, op_hex);
}

/* Build the exact AUTH proof the wire contract requires. */
static void rx_auth_proof(Rx *fx, int dev, const char *op_hex,
                          char proof_b64[45])
{
    uint8_t op_bin[16];
    uint8_t proof[32];
    uint8_t transcript[13u + 1u + 16u + 128u];
    unsigned id_len = 0u;

    assert(gsm_link_crypto_unhex32(op_hex, op_bin));
    while (id_len < 128u && fx->cfg.creds[dev].device_id[id_len])
        id_len++;
    memcpy(transcript, GSM_LINK_CRYPTO_AUTH_DOMAIN, 12u);
    transcript[12] = 0u;
    memcpy(transcript + 13u, op_bin, 16u);
    memcpy(transcript + 29u, fx->cfg.creds[dev].device_id, id_len);
    assert(gsm_link_crypto_hmac_sha256(fx->secrets[dev], 32u, transcript,
                                       29u + id_len, proof));
    gsm_link_crypto_b64_44(proof, proof_b64);
}

static void rx_send(Rx *fx, int h, const GsmLinkWireMsg *m)
{
    uint8_t frame[GSM_LINK_WIRE_MAX_RECORD + 4u];
    unsigned n = gsm_link_wire_build(m, frame, sizeof frame);

    assert(n > 0u);
    gsm_link_relay_inject(&fx->r, h, frame, n);
    fx->now_ms += 1u;
    gsm_link_relay_poll(&fx->r, fx->now_ms);
}

/* Inject bytes the wire builder would never emit (a hostile or
 * foreign client can still send them): the relay must reject them
 * on its own, not rely on the builder. */
static void rx_send_raw(Rx *fx, int h, const uint8_t *frame, unsigned n)
{
    assert(n > 0u);
    gsm_link_relay_inject(&fx->r, h, frame, n);
    fx->now_ms += 1u;
    gsm_link_relay_poll(&fx->r, fx->now_ms);
}

static int rx_take_stream(Rx *fx, int h, unsigned stream, GsmLinkWireMsg *m)
{
    const uint8_t *bytes; unsigned n=gsm_link_relay_peek_stream(&fx->r,h,stream,&bytes);
    uint32_t size;
    if (!n) return 0;
    assert(n>=4u);
    size=((uint32_t)bytes[0]<<24)|((uint32_t)bytes[1]<<16)|((uint32_t)bytes[2]<<8)|bytes[3];
    assert(size+4u<=n && gsm_link_wire_parse(bytes,size+4u,m));
    assert(gsm_link_relay_consume_stream(&fx->r,h,stream,size+4u));
    return 1;
}

static int rx_take(Rx *fx, int h, GsmLinkWireMsg *m)
{
    return rx_take_stream(fx,h,0u,m);
}

static void rx_auth_ok(Rx *fx, int h, int dev)
{
    GsmLinkWireMsg m, r;
    char op_hex[33];
    uint8_t op_bin[16];

    rx_fresh_op(fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_HELLO, op_hex, 0u);
    m.body.hello.versions[0] = 1u;
    m.body.hello.version_count = 1u;
    m.body.hello.capabilities = GSM_LINK_WIRE_CLIENT_CAPABILITIES | GSM_LINK_WIRE_CAP_SMS;
    rx_send(fx, h, &m);

    rx_fresh_op(fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_AUTH, op_hex, 0u);
    memcpy(m.body.auth.credential_id, fx->cfg.creds[dev].credential_id,
           128u);
    rx_auth_proof(fx, dev, op_hex, m.body.auth.proof_b64);
    rx_send(fx, h, &m);
    assert(rx_take(fx, h, &r));
    assert(r.type == GSM_LINK_WIRE_WELCOME);
    assert(!strcmp(r.body.welcome.extension, fx->cfg.creds[dev].extension));
    assert(r.body.welcome.session_generation != 0u);
    fx->session[dev] = r.body.welcome.session_generation;

    rx_fresh_op(fx, op_hex, op_bin);
    rx_msg_base(&m, GSM_LINK_WIRE_REGISTER, op_hex,
                fx->session[dev]);
    m.body.reg.machine_epoch = 5u;
    m.body.reg.services = GSM_LINK_WIRE_CAP_VOICE | GSM_LINK_WIRE_CAP_SMS;
    rx_send(fx, h, &m);
    assert(rx_take(fx, h, &r));
    assert(r.type == GSM_LINK_WIRE_REGISTERED);
}

#endif
