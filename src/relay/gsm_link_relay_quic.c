/* Internet handset-link QUIC server binding.  See
 * gsm_link_relay_quic.h. */
#include "relay/gsm_link_relay_quic.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/pem.h>

#include "quicly/defaults.h"
#include "relay/gsm_link_relay.h"

static void relay_quic_now_cb(quicly_now_t *self, double *now)
{
    GsmLinkQuicNow *qn = (GsmLinkQuicNow *)self;
    GsmLinkRelayQuic *srv = (GsmLinkRelayQuic *)qn->q;

    *now = (double)srv->now_ms;
}

static void relay_quic_on_destroy(quicly_stream_t *stream,
                                  quicly_error_t err)
{
    GsmLinkRelayQuicConn *sc =
        *(GsmLinkRelayQuicConn **)quicly_get_data(stream->conn);

    (void)err;
    if (sc && sc->stream0 == stream)
        sc->stream0 = NULL;
    if (sc && sc->stream4 == stream)
        sc->stream4 = NULL;
    quicly_streambuf_destroy(stream, err);
}

static void relay_quic_on_shift(quicly_stream_t *stream, size_t delta)
{
    GsmLinkRelayQuicConn *sc =
        *(GsmLinkRelayQuicConn **)quicly_get_data(stream->conn);

    if (sc) {
        size_t *pending = stream->stream_id == 4 ? &sc->sms_pending : &sc->stream_pending;
        if (delta > *pending)
            *pending = 0u;
        else
            *pending -= delta;
    }
    quicly_streambuf_egress_shift(stream, delta);
}

static void relay_quic_on_receive(quicly_stream_t *stream, size_t off,
                                  const void *src, size_t len)
{
    /* ingress_receive closes the connection itself on failure. */
    (void)quicly_streambuf_ingress_receive(stream, off, src, len);
}

static const quicly_stream_callbacks_t relay_quic_stream_cbs = {
    relay_quic_on_destroy,
    relay_quic_on_shift,
    quicly_streambuf_egress_emit,
    NULL,
    relay_quic_on_receive,
    NULL,
};

static quicly_error_t relay_quic_on_stream_open(quicly_stream_open_t *self,
                                                quicly_stream_t *stream)
{
    GsmLinkRelayQuicConn *sc =
        *(GsmLinkRelayQuicConn **)quicly_get_data(stream->conn);

    (void)self;
    if (!sc || !quicly_stream_is_client_initiated(stream->stream_id))
        return 0;
    /* Separate client-initiated reliable control and SMS streams. */
    if (stream->stream_id != 0 && stream->stream_id != 4) {
        quicly_reset_stream(stream,
                            QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(
                                0x100u));
        return 0;
    }
    if (quicly_streambuf_create(stream, sizeof(quicly_streambuf_t)) != 0)
        return PTLS_ERROR_NO_MEMORY;
    stream->callbacks = &relay_quic_stream_cbs;
    if (stream->stream_id == 4) sc->stream4 = stream;
    else sc->stream0 = stream;
    return 0;
}

static quicly_stream_open_t relay_quic_stream_open_cb = {
    relay_quic_on_stream_open
};

static void relay_quic_on_datagram(quicly_receive_datagram_frame_t *self,
                                   quicly_conn_t *conn,
                                   ptls_iovec_t payload)
{
    GsmLinkRelayQuicConn *sc =
        *(GsmLinkRelayQuicConn **)quicly_get_data(conn);
    unsigned tail;
    (void)self;

    if (!sc || payload.len == 0u ||
        payload.len > GSM_LINK_WIRE_DATAGRAM_MAX)
        return;
    tail = (sc->dg_tail + 1u) % GSM_LINK_RELAY_QUIC_DG_RING;
    if (tail == sc->dg_head) {
        sc->dg_head = (sc->dg_head + 1u) % GSM_LINK_RELAY_QUIC_DG_RING;
    }
    memcpy(sc->dg_buf[sc->dg_tail], payload.base, payload.len);
    sc->dg_len[sc->dg_tail] = (unsigned)payload.len;
    sc->dg_tail = tail;
}

static quicly_receive_datagram_frame_t relay_quic_dg_cb = {
    relay_quic_on_datagram
};

static int relay_quic_on_hello(ptls_on_client_hello_t *self, ptls_t *tls,
                                ptls_on_client_hello_parameters_t *params)
{
    size_t i;
    static const char want[] = GSM_LINK_QUIC_ALPN;

    (void)self;
    for (i = 0u; i < params->negotiated_protocols.count; i++) {
        ptls_iovec_t p = params->negotiated_protocols.list[i];
        if (p.len == sizeof want - 1u &&
            memcmp(p.base, want, sizeof want - 1u) == 0)
            return ptls_set_negotiated_protocol(tls, want,
                                                sizeof want - 1u);
    }
    return 0;
}

static ptls_on_client_hello_t relay_quic_hello_cb = {
    relay_quic_on_hello
};

static uint64_t relay_quic_rand(GsmLinkRelayQuic *srv)
{
    uint64_t x = srv->rng ? srv->rng : 0x9E3779B97F4A7C15ull;

    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    srv->rng = x;
    return x * 0x2545F4914F6CD1Dull;
}

static int relay_quic_handle_live(const GsmLinkRelay *relay,
                                  const GsmLinkRelayQuicConn *sc)
{
    int h = sc->relay_handle;
    return relay && h >= 0 && (unsigned)h < GSM_LINK_RELAY_MAX_CONNS &&
        relay->conns[h].used && relay->conns[h].transport_generation ==
        sc->relay_transport_generation;
}

static void relay_quic_free_conn(GsmLinkRelayQuic *srv,
                                 struct GsmLinkRelay *relay,
                                 GsmLinkRelayQuicConn *sc)
{
    if (sc->conn) {
        quicly_free(sc->conn);
        sc->conn = NULL;
    }
    sc->stream0 = sc->stream4 = NULL;
    sc->stream_pending = sc->sms_pending = 0u;
    sc->dg_head = sc->dg_tail = 0u;
    if (relay_quic_handle_live(relay, sc)) {
        gsm_link_relay_close(relay, sc->relay_handle);
    }
    sc->relay_handle = -1;
    sc->used = 0;
}

/* Route by peer address (see header: no migration in this piece). */
static GsmLinkRelayQuicConn *relay_quic_find(GsmLinkRelayQuic *srv,
                                             const struct sockaddr *peer,
                                             socklen_t peerlen)
{
    unsigned i;

    for (i = 0u; i < GSM_LINK_RELAY_QUIC_MAX_CONNS; i++) {
        GsmLinkRelayQuicConn *sc = &srv->conns[i];
        if (!sc->used || !sc->conn || sc->peerlen != (uint32_t)peerlen)
            continue;
        if (!memcmp(&sc->peer, peer, peerlen))
            return sc;
    }
    return NULL;
}

static GsmLinkRelayQuicConn *relay_quic_accept_one(
    GsmLinkRelayQuic *srv, struct GsmLinkRelay *relay,
    const struct sockaddr *peer, socklen_t peerlen,
    quicly_decoded_packet_t *decoded)
{
    GsmLinkRelayQuicConn *sc = NULL;
    quicly_cid_plaintext_t cid;
    uint64_t r0 = relay_quic_rand(srv);
    unsigned i;
    quicly_error_t err;

    for (i = 0u; i < GSM_LINK_RELAY_QUIC_MAX_CONNS; i++) {
        if (!srv->conns[i].used) {
            sc = &srv->conns[i];
            break;
        }
    }
    if (!sc) {
        srv->accept_refused++;
        return NULL;
    }
    memset(&cid, 0, sizeof cid);
    memcpy(&cid.master_id, &r0, sizeof cid.master_id);
    err = quicly_accept(&sc->conn, &srv->quic_ctx,
                        (struct sockaddr *)&srv->addr,
                        (struct sockaddr *)peer, decoded, NULL, &cid,
                        NULL, sc);
    if (err != 0 || !sc->conn) {
        sc->conn = NULL;
        srv->accept_failures++;
        return NULL;
    }
    memset(&sc->peer, 0, sizeof sc->peer);
    memcpy(&sc->peer, peer, peerlen);
    sc->peerlen = (uint32_t)peerlen;
    sc->relay_handle = relay ? gsm_link_relay_connect(relay) : -1;
    sc->relay_transport_generation = sc->relay_handle >= 0 ?
        relay->conns[sc->relay_handle].transport_generation : 0;
    sc->stream0 = sc->stream4 = NULL;
    sc->stream_pending = sc->sms_pending = 0u;
    sc->dg_head = sc->dg_tail = 0u;
    sc->used = 1;
    srv->accepts++;
    return sc;
}

/* Receive pending UDP and feed quicly (bounded per poll). */
static void relay_quic_recv_udp(GsmLinkRelayQuic *srv,
                                struct GsmLinkRelay *relay)
{
    unsigned n;

    if (srv->sock < 0)
        return;
    for (n = 0u; n < GSM_LINK_RELAY_QUIC_UDP_BATCH; n++) {
        uint8_t buf[GSM_LINK_RELAY_QUIC_UDP_MAX];
        struct sockaddr_storage src;
        socklen_t srclen = sizeof src;
        ssize_t got = recvfrom(srv->sock, buf, sizeof buf, 0,
                               (struct sockaddr *)&src, &srclen);
        quicly_decoded_packet_t decoded;
        size_t off = 0u;
        GsmLinkRelayQuicConn *sc;
        quicly_error_t err;

        if (got <= 0)
            break;
        srv->udp_rx++;
        if (quicly_decode_packet(&srv->quic_ctx, &decoded, buf,
                                (size_t)got, &off) == SIZE_MAX)
            continue;
        sc = relay_quic_find(srv, (struct sockaddr *)&src, srclen);
        if (!sc) {
            if ((decoded.octets.base[0] & QUICLY_PACKET_TYPE_BITMASK) !=
                QUICLY_PACKET_TYPE_INITIAL)
                continue;
            sc = relay_quic_accept_one(srv, relay,
                                       (struct sockaddr *)&src, srclen,
                                       &decoded);
            continue;
        }
        err = quicly_receive(sc->conn, (struct sockaddr *)&srv->addr,
                             (struct sockaddr *)&sc->peer, &decoded);
        if (err == QUICLY_ERROR_FREE_CONNECTION)
            relay_quic_free_conn(srv, relay, sc);
    }
}

/* Drain each stream only as far as its owner's bounded admission permits. */
static void drain_reliable(GsmLinkRelay *relay, GsmLinkRelayQuicConn *sc,
                            quicly_stream_t *stream, unsigned id)
{
    unsigned drained=0u;
    if (!stream) return;
    while (drained<GSM_LINK_RELAY_QUIC_INGRESS_MAX) {
        ptls_iovec_t got=quicly_streambuf_ingress_get(stream);
        unsigned n=gsm_link_relay_stream_capacity(relay,sc->relay_handle,id);
        if (!got.len || !n) break;
        if (n>got.len) n=(unsigned)got.len;
        if (n>GSM_LINK_RELAY_QUIC_INGRESS_MAX-drained) n=GSM_LINK_RELAY_QUIC_INGRESS_MAX-drained;
        if (!gsm_link_relay_inject_stream(relay,sc->relay_handle,id,got.base,n)) break;
        quicly_streambuf_ingress_shift(stream,n); drained+=n;
    }
}

static void relay_quic_drain_stream(GsmLinkRelayQuic *srv,
                                    struct GsmLinkRelay *relay,
                                    GsmLinkRelayQuicConn *sc)
{
    if (!sc->conn || sc->relay_handle<0) return;
    drain_reliable(relay,sc,sc->stream0,0u);
    drain_reliable(relay,sc,sc->stream4,4u);
    while (sc->dg_head != sc->dg_tail) {
        unsigned idx = sc->dg_head;

        uint64_t accepted = relay->counters.rx_datagrams;
        gsm_link_relay_inject_datagram(relay, sc->relay_handle,
                                       sc->dg_buf[idx], sc->dg_len[idx]);
        if (srv->config.observe_media && relay->counters.rx_datagrams != accepted)
            srv->config.observe_media(srv->config.media_ctx, relay,
                sc->relay_handle, GSM_LINK_RELAY_MEDIA_RX,
                sc->dg_buf[idx], sc->dg_len[idx], srv->now_ms);
        sc->dg_head = (sc->dg_head + 1u) % GSM_LINK_RELAY_QUIC_DG_RING;
    }
}

/* Reliable bytes leave the core only after the transport accepts them. */
static void stage_reliable(GsmLinkRelayQuic *srv, GsmLinkRelay *relay,
                            GsmLinkRelayQuicConn *sc, quicly_stream_t *stream,
                            unsigned id, size_t *pending)
{
    const uint8_t *bytes; unsigned n;
    if (!stream || !quicly_sendstate_is_open(&stream->sendstate) ||
        *pending>=GSM_LINK_RELAY_QUIC_EGRESS_MAX) return;
    n=gsm_link_relay_peek_stream(relay,sc->relay_handle,id,&bytes);
    if (!n) return;
    if (n>GSM_LINK_RELAY_QUIC_EGRESS_MAX-*pending)
        n=(unsigned)(GSM_LINK_RELAY_QUIC_EGRESS_MAX-*pending);
    if (quicly_streambuf_egress_write(stream,bytes,n)!=0) {
        srv->egress_dropped++; return; /* Core still owns the reliable bytes. */
    }
    *pending+=n;
    (void)gsm_link_relay_consume_stream(relay,sc->relay_handle,id,n);
    quicly_stream_sync_sendbuf(stream,1);
}

static void relay_quic_stage_egress(GsmLinkRelayQuic *srv,
                                    struct GsmLinkRelay *relay,
                                    GsmLinkRelayQuicConn *sc)
{
    if (!sc->conn || sc->relay_handle<0) return;
    stage_reliable(srv,relay,sc,sc->stream0,0u,&sc->stream_pending);
    stage_reliable(srv,relay,sc,sc->stream4,4u,&sc->sms_pending);
    for (;;) {
        uint8_t dg[GSM_LINK_WIRE_DATAGRAM_MAX];
        unsigned dn =
            gsm_link_relay_take_datagram(relay, sc->relay_handle, dg,
                                         sizeof dg);
        ptls_iovec_t vec;

        if (!dn)
            break;
        if (!quicly_connection_is_ready(sc->conn)) {
            srv->dg_rx_dropped++;
            if (srv->config.observe_media)
                srv->config.observe_media(srv->config.media_ctx, relay,
                    sc->relay_handle, GSM_LINK_RELAY_MEDIA_DROP, dg, dn, srv->now_ms);
            break;
        }
        vec.base = dg;
        vec.len = dn;
        quicly_send_datagram_frames(sc->conn, &vec, 1u);
        if (srv->config.observe_media)
            srv->config.observe_media(srv->config.media_ctx, relay,
                sc->relay_handle, GSM_LINK_RELAY_MEDIA_TX, dg, dn, srv->now_ms);
    }
}

/* Flush one conn's pending QUIC bytes to UDP (bounded). */
static void relay_quic_flush_conn(GsmLinkRelayQuic *srv,
                                  struct GsmLinkRelay *relay,
                                  GsmLinkRelayQuicConn *sc)
{
    unsigned rounds;

    if (!sc->conn)
        return;
    for (rounds = 0u; rounds < 4u; rounds++) {
        struct iovec datagrams[GSM_LINK_RELAY_QUIC_UDP_BATCH];
        uint8_t buf[GSM_LINK_RELAY_QUIC_UDP_BATCH *
                    GSM_LINK_RELAY_QUIC_UDP_MAX];
        size_t num = GSM_LINK_RELAY_QUIC_UDP_BATCH;
        quicly_address_t dest, src;
        quicly_error_t err;
        size_t i;

        memcpy(&dest, &sc->peer, sizeof dest);
        memcpy(&src, &srv->addr, sizeof src);
        err = quicly_send(sc->conn, &dest, &src, datagrams, &num, buf,
                          sizeof buf);
        if (err == QUICLY_ERROR_FREE_CONNECTION) {
            relay_quic_free_conn(srv, relay, sc);
            return;
        }
        if (err != 0)
            return;
        for (i = 0u; i < num; i++) {
            ssize_t sent =
                sendto(srv->sock, datagrams[i].iov_base,
                       datagrams[i].iov_len, 0,
                       (struct sockaddr *)&sc->peer, sc->peerlen);
            if (sent > 0)
                srv->udp_tx++;
            else if (sent < 0 &&
                     (errno == EAGAIN || errno == EWOULDBLOCK))
                return;
        }
        if (num < GSM_LINK_RELAY_QUIC_UDP_BATCH)
            return;
    }
}

static void relay_quic_free_certificates(GsmLinkRelayQuic *srv)
{
    size_t i;

    for (i = 0u; i < srv->tls_ctx.certificates.count; i++)
        free(srv->tls_ctx.certificates.list[i].base);
    free(srv->tls_ctx.certificates.list);
    srv->tls_ctx.certificates.list = NULL;
    srv->tls_ctx.certificates.count = 0u;
}

int gsm_link_relay_quic_open(GsmLinkRelayQuic *srv,
                             const GsmLinkRelayQuicConfig *config)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    int sock = -1;
    int flags;
    BIO *bio;

    if (!srv || !config || !config->cert_path[0] ||
        !config->key_path[0])
        return -1;
    memset(srv, 0, sizeof *srv);
    srv->sock = -1;
    memcpy(&srv->config, config, sizeof srv->config);
    srv->rng = 0xabcdefu;

    bio = BIO_new_file(config->key_path, "r");
    if (!bio)
        return -1;
    srv->pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!srv->pkey)
        return -1;

    memset(&srv->tls_ctx, 0, sizeof srv->tls_ctx);
    /* A public leaf is insufficient: send the PEM's complete ordered chain so
     * a client trusting only the root can verify the issuing intermediate. */
    if (ptls_load_certificates(&srv->tls_ctx, config->cert_path) != 0 ||
        srv->tls_ctx.certificates.count == 0u)
        goto fail_cert;
    quicly_amend_ptls_context(&srv->tls_ctx);
    srv->tls_ctx.random_bytes = ptls_openssl_random_bytes;
    srv->tls_ctx.get_time = &ptls_get_time;
    srv->tls_ctx.key_exchanges = ptls_openssl_key_exchanges_all;
    srv->tls_ctx.cipher_suites = ptls_openssl_cipher_suites;
    if (ptls_openssl_init_sign_certificate(&srv->signer, srv->pkey) !=
        0)
        goto fail_cert;
    srv->tls_ctx.sign_certificate = &srv->signer.super;
    srv->tls_ctx.on_client_hello = &relay_quic_hello_cb;

    srv->quic_ctx = quicly_spec_context;
    srv->quic_ctx.tls = &srv->tls_ctx;
    srv->quic_ctx.transport_params.max_datagram_frame_size = 256u;
    srv->quic_ctx.stream_open = &relay_quic_stream_open_cb;
    srv->quic_ctx.receive_datagram_frame = &relay_quic_dg_cb;
    srv->now_cb.cb = relay_quic_now_cb;
    srv->now_cb.q = srv;
    srv->quic_ctx.now = (quicly_now_t *)&srv->now_cb;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    {
        char port[8];
        char host[256];

        snprintf(port, sizeof port, "%u", config->port);
        if (config->bind_host[0])
            memcpy(host, config->bind_host, sizeof host);
        else
            memcpy(host, "0.0.0.0", sizeof "0.0.0.0");
        if (getaddrinfo(host, port, &hints, &res) != 0 || !res)
            goto fail_cert;
    }
#ifdef __APPLE__
    sock = socket(res->ai_family, SOCK_DGRAM, 0);
#else
    sock = socket(res->ai_family, SOCK_DGRAM | SOCK_NONBLOCK, 0);
#endif
    if (sock < 0) {
        freeaddrinfo(res);
        goto fail_cert;
    }
    if (bind(sock, res->ai_addr, res->ai_addrlen) != 0) {
        close(sock);
        freeaddrinfo(res);
        goto fail_cert;
    }
    {
        socklen_t addrlen = sizeof srv->addr;
        if (getsockname(sock, (struct sockaddr *)&srv->addr,
                        &addrlen) != 0) {
            close(sock);
            freeaddrinfo(res);
            goto fail_cert;
        }
        srv->addrlen = (uint32_t)addrlen;
    }
    freeaddrinfo(res);
    flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(sock);
        goto fail_cert;
    }
    srv->sock = sock;
    return 0;

fail_cert:
    relay_quic_free_certificates(srv);
    if (srv->tls_ctx.sign_certificate)
        ptls_openssl_dispose_sign_certificate(&srv->signer);
    EVP_PKEY_free(srv->pkey);
    srv->pkey = NULL;
    memset(srv, 0, sizeof *srv);
    srv->sock = -1;
    return -1;
}

void gsm_link_relay_quic_close(GsmLinkRelayQuic *srv,
                               struct GsmLinkRelay *relay)
{
    unsigned i;

    if (!srv)
        return;
    for (i = 0u; i < GSM_LINK_RELAY_QUIC_MAX_CONNS; i++) {
        GsmLinkRelayQuicConn *sc = &srv->conns[i];
        if (!sc->used)
            continue;
        if (sc->conn) {
            quicly_close(sc->conn, 0, "");
            quicly_free(sc->conn);
            sc->conn = NULL;
        }
        sc->stream0 = sc->stream4 = NULL;
        if (relay_quic_handle_live(relay, sc))
            gsm_link_relay_close(relay, sc->relay_handle);
        sc->relay_handle = -1;
        sc->used = 0;
    }
    if (srv->sock >= 0) {
        close(srv->sock);
        srv->sock = -1;
    }
    relay_quic_free_certificates(srv);
    if (srv->tls_ctx.sign_certificate)
        ptls_openssl_dispose_sign_certificate(&srv->signer);
    EVP_PKEY_free(srv->pkey);
    srv->pkey = NULL;
    memset(&srv->tls_ctx, 0, sizeof srv->tls_ctx);
}

uint16_t gsm_link_relay_quic_port(const GsmLinkRelayQuic *srv)
{
    if (!srv || srv->sock < 0)
        return 0u;
    if (srv->addr.ss_family == AF_INET) {
        const struct sockaddr_in *a4 =
            (const struct sockaddr_in *)&srv->addr;
        return ntohs(a4->sin_port);
    }
    if (srv->addr.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a6 =
            (const struct sockaddr_in6 *)&srv->addr;
        return ntohs(a6->sin6_port);
    }
    return 0u;
}

void gsm_link_relay_quic_poll(GsmLinkRelayQuic *srv,
                              struct GsmLinkRelay *relay, uint64_t now_ms)
{
    unsigned i;

    if (!srv || srv->sock < 0)
        return;
    srv->now_ms = now_ms;
    for (i = 0; relay && i < GSM_LINK_RELAY_QUIC_MAX_CONNS; i++)
        if (srv->conns[i].used && !relay_quic_handle_live(relay, &srv->conns[i]))
            relay_quic_free_conn(srv, relay, &srv->conns[i]);
    relay_quic_recv_udp(srv, relay);
    if (!relay)
        return;
    for (i = 0u; i < GSM_LINK_RELAY_QUIC_MAX_CONNS; i++) {
        if (srv->conns[i].used && !relay_quic_handle_live(relay, &srv->conns[i]))
            relay_quic_free_conn(srv, relay, &srv->conns[i]);
        if (srv->conns[i].used)
            relay_quic_drain_stream(srv, relay, &srv->conns[i]);
    }
    for (i = 0u; i < GSM_LINK_RELAY_QUIC_MAX_CONNS; i++) {
        if (srv->conns[i].used && !relay_quic_handle_live(relay, &srv->conns[i]))
            relay_quic_free_conn(srv, relay, &srv->conns[i]);
        if (srv->conns[i].used)
            relay_quic_stage_egress(srv, relay, &srv->conns[i]);
    }
    for (i = 0u; i < GSM_LINK_RELAY_QUIC_MAX_CONNS; i++) {
        if (srv->conns[i].used)
            relay_quic_flush_conn(srv, relay, &srv->conns[i]);
    }
}

uint64_t gsm_link_relay_quic_next_wake_ms(GsmLinkRelayQuic *srv,
                                          uint64_t now_ms)
{
    uint64_t wake = now_ms;
    unsigned i;
    int any = 0;

    if (!srv || srv->sock < 0)
        return now_ms;
    for (i = 0u; i < GSM_LINK_RELAY_QUIC_MAX_CONNS; i++) {
        if (srv->conns[i].used && srv->conns[i].conn) {
            int64_t t = quicly_get_first_timeout(srv->conns[i].conn);
            if (t >= 0 && (!any || (uint64_t)t < wake)) {
                wake = (uint64_t)t;
                any = 1;
            }
        }
    }
    return any ? wake : now_ms;
}
