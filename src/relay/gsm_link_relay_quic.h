/* Internet handset-link QUIC server binding (relay side).
 *
 * Terminates QUIC+TLS for the relay core: owns the UDP socket, the
 * server TLS context (certificate + key loaded once from files), and
 * one quicly connection per handset. Streams 0/4 carry independent reliable
 * control/SMS records into the core's admission queues; QUIC DATAGRAM frames
 * carry speech through inject/take_datagram().  Relay timers are NOT
 * driven here: the owner (or test) calls gsm_link_relay_poll()
 * separately, so virtual time stays the owner's choice.
 *
 * Server posture mirrors the client driver contract: ALPN is exactly
 * "dct3-link/1" (selected on the TLS hello only on match; the client
 * closes on mismatch), 0-RTT is never offered
 * (no resumption state is configured), only client-initiated stream
 * 0 and 4 are served (other streams are reset), and datagrams larger than
 * the wire maximum drop before reaching the relay.
 *
 * Packet routing is by peer address (linear scan over at most 16
 * connections): connection migration is not implemented in this
 * piece, and a migrated handset re-handshakes and re-fences through
 * ordinary AUTH, which the relay already handles.  No Retry is sent
 * (address validation is out of scope for loopback/LAN use).
 *
 * Config names file paths, never key material: the certificate chain
 * and private key are read once at open() from cert_path/key_path.
 * Threading: single-threaded use only.  Transport callbacks never
 * allocate on the data path; TLS/QUIC allocate at their discretion
 * during setup and handshake.
 */
#ifndef GSM_LINK_RELAY_QUIC_H
#define GSM_LINK_RELAY_QUIC_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "net/gsm_link_quic.h"
#include "relay/gsm_link_relay.h"
#include "relay/gsm_link_relay_media.h"
#include "picotls/openssl.h"
#include "quicly.h"
#include "quicly/streambuf.h"

#include <openssl/evp.h>
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Concurrent handset connections (relay core allows 32; the binding
 * caps lower to keep the per-poll scan bounded). */
#define GSM_LINK_RELAY_QUIC_MAX_CONNS 16u
/* Ingress drain caps per conn per poll. */
#define GSM_LINK_RELAY_QUIC_INGRESS_MAX (GSM_LINK_WIRE_MAX_RECORD + 4u)
#define GSM_LINK_RELAY_QUIC_EGRESS_MAX (4u * (GSM_LINK_WIRE_MAX_RECORD + 4u))
/* Datagram staging ring per conn. */
#define GSM_LINK_RELAY_QUIC_DG_RING GSM_LINK_RELAY_DG_RING
/* UDP scratch. */
#define GSM_LINK_RELAY_QUIC_UDP_MAX 1280u
#define GSM_LINK_RELAY_QUIC_UDP_BATCH 32u

typedef struct GsmLinkRelayQuicConfig {
    /* Empty bind_host binds INADDR_ANY.  Port 0 selects an ephemeral
     * port (tests discover it via gsm_link_relay_quic_port()). */
    char bind_host[256];
    uint16_t port;
    /* PEM files, read once at open(). */
    char cert_path[512];
    char key_path[512];
    /* Disabled by default. Runs only on this server's network owner;
     * return values cannot affect protocol state or forwarding. */
    GsmLinkRelayMediaObserver observe_media;
    void *media_ctx;
} GsmLinkRelayQuicConfig;

/* Fixed-size server state; the owner allocates it (static or
 * composition storage).  Relay handles inside are binding-owned and
 * closed by gsm_link_relay_quic_close(). */
typedef struct GsmLinkRelayQuicConn {
    int used;
    quicly_conn_t *conn;
    int relay_handle;
    uint64_t relay_transport_generation;
    struct sockaddr_storage peer;
    uint32_t peerlen;
    quicly_stream_t *stream0;
    size_t stream_pending;
    quicly_stream_t *stream4;
    size_t sms_pending;
    uint8_t dg_buf[GSM_LINK_RELAY_QUIC_DG_RING]
                   [GSM_LINK_WIRE_DATAGRAM_MAX];
    unsigned dg_len[GSM_LINK_RELAY_QUIC_DG_RING];
    unsigned dg_head;
    unsigned dg_tail;
} GsmLinkRelayQuicConn;

typedef struct GsmLinkRelayQuic {
    GsmLinkRelayQuicConfig config;
    int sock;
    struct sockaddr_storage addr;
    uint32_t addrlen;
    quicly_context_t quic_ctx;
    ptls_context_t tls_ctx;
    ptls_openssl_sign_certificate_t signer;
    EVP_PKEY *pkey;
    GsmLinkQuicNow now_cb;
    GsmLinkRelayQuicConn conns[GSM_LINK_RELAY_QUIC_MAX_CONNS];
    uint64_t now_ms;
    uint64_t rng;
    /* Observability (no payloads, no secrets). */
    uint64_t udp_rx;
    uint64_t udp_tx;
    uint64_t accepts;
    uint64_t accept_failures;
    uint64_t accept_refused;
    uint64_t egress_dropped;
    uint64_t dg_rx_dropped;
} GsmLinkRelayQuic;

int gsm_link_relay_quic_open(GsmLinkRelayQuic *srv,
                             const GsmLinkRelayQuicConfig *config);
/* relay may be NULL (handles then go stale with the relay); pass the
 * relay to close its binding-owned handles cleanly. */
void gsm_link_relay_quic_close(GsmLinkRelayQuic *srv,
                               struct GsmLinkRelay *relay);
/* Bound port in host order (0 when closed). */
uint16_t gsm_link_relay_quic_port(const GsmLinkRelayQuic *srv);
/* One bounded pump: UDP in, accept/receive, stream/datagram dispatch
 * into the relay, relay output staged back to QUIC.  relay_poll()
 * (timers, expiry) stays the caller's job. */
void gsm_link_relay_quic_poll(GsmLinkRelayQuic *srv,
                              struct GsmLinkRelay *relay, uint64_t now_ms);
/* Earliest QUIC timer (for owner wake scheduling). */
uint64_t gsm_link_relay_quic_next_wake_ms(GsmLinkRelayQuic *srv,
                                          uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* GSM_LINK_RELAY_QUIC_H */
