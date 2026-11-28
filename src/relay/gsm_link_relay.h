/* Internet handset-link relay core (server side).
 *
 * Transport-agnostic session/call state machine for the relay.  It owns
 * no sockets: the QUIC binding (later) moves bytes between the wire
 * and inject()/take(), while virtual time enters through poll().
 * SMS is admitted through an explicit durable service binding. Without a
 * ready binding, no SMS capability is granted. The old in-memory reference
 * is available only when a deterministic fixture explicitly selects it.
 * This core owns session/call state and speech forwarding; the storage
 * subprocess owns SQLite and UTC expiry, with no emulator pointers.
 *
 * Bounds: provisioned devices (16), connections (32), concurrent
 * calls (8); independent bounded control/SMS queues; every
 * pump does bounded work.  No allocation, no syscalls, no logging on
 * any path — observability is a fixed counter block.
 *
 * Policy (mirrors the client contract):
 * - AUTH verifies the HMAC-SHA256 proof against the provisioned
 *   secret; failures answer ERROR/unauthorized and the connection
 *   stays unauthenticated.  ENROLL is refused (unsupported) — devices
 *   are provisioned out of band in this piece.
 * - HELLO versions other than [1] (or missing voice capability) are
 *   refused with ERROR/unsupported.
 * - A new AUTH for an already-registered device re-fences: the device
 *   adopts the new session generation on the new connection, the old
 *   connection is parked (its traffic drops silently), and live calls
 *   end with a single CLEAR to the peer.
 * - ORIGINATE to an unknown extension answers ERROR/unavailable; to a
 *   busy device ERROR/busy.  Otherwise the callee gets PAGE (voice
 *   only) and the caller hears nothing until the callee answers with
 *   STATUS (ringing/connected) or rejects with CLEAR.
 * - SMS_SUBMIT is TPDU-validated, routed on destination digits and
 *   stored (ERROR on bad TPDU, unknown destination, quota or full
 *   store); FETCH polls status by cursor, recipient RESULT reports
 *   ack/failure.  Same-op retries replay; reused op_ids with new
 *   content are protocol errors.
 * - Either leg's CLEAR ends the call; a disconnect (close) clears the
 *   peer with origin handset / cause normal.  A pre-answer MT clear
 *   (callee reject) reaches the MO leg as ERROR echoing the ORIGINATE
 *   op — the MO leg has no call_id yet, so a CLEAR could not
 *   correlate; a pre-answer MO clear still goes out as CLEAR, which
 *   the MT agent reports as an offer withdraw.
 * - A ringing offer unanswered for 60 s is cleared both ways
 *   (no-answer).  Presence older than the 90 s lease lapses the
 *   registration (no explicit unregister in this piece).
 * - Speech datagrams are validated (version/kind/direction, call
 *   membership, media epoch, exact length, active session) and
 *   forwarded with the direction flipped and the sender session set
 *   to the originator's session.  Anything else drops with a counter
 *   before it can reach another leg.
 */
#ifndef GSM_LINK_RELAY_H
#define GSM_LINK_RELAY_H

#include <stddef.h>
#include <stdint.h>

#include "net/gsm_link_wire.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GSM_LINK_RELAY_MAX_DEVICES 16u
#define GSM_LINK_RELAY_MAX_CONNS 32u
#define GSM_LINK_RELAY_MAX_CALLS 8u
/* Seven pending frames: retain one complete bounded transport ingress batch
 * until the same poll stages egress. One slot distinguishes full/empty. */
#define GSM_LINK_RELAY_DG_RING 8u
#define GSM_LINK_RELAY_IN_MAX (2u * (GSM_LINK_WIRE_MAX_RECORD + 4u))
#define GSM_LINK_RELAY_OUT_MAX (2u * (GSM_LINK_WIRE_MAX_RECORD + 4u))
/* Ringing offer lifetime and presence lease in milliseconds. */
#define GSM_LINK_RELAY_OFFER_MS 60000u
#define GSM_LINK_RELAY_LEASE_MS 90000u

typedef struct GsmLinkRelayCredential {
    char device_id[129];
    char credential_id[129];
    uint8_t device_secret[32];
    char extension[33];
} GsmLinkRelayCredential;

struct GsmLinkRelay;
typedef struct GsmLinkRelaySmsService {
    void *ctx;
    int (*available)(void *ctx);
    /* One owner, bounded admission. Zero retains the reliable request for
     * retry without consuming it; no disk I/O is performed by this call. */
    int (*request)(void *ctx, struct GsmLinkRelay *relay, int connection,
                   const GsmLinkWireMsg *message);
} GsmLinkRelaySmsService;

typedef struct GsmLinkRelayConfig {
    GsmLinkRelayCredential creds[GSM_LINK_RELAY_MAX_DEVICES];
    unsigned cred_count;
    uint64_t first_generation;
    void (*random_bytes)(void *ctx, uint8_t *out, unsigned len);
    void *random_ctx;
    int voice_only; /* Public voice deployment refuses parked SMS operations. */
    GsmLinkRelaySmsService sms_service;
    int volatile_sms_fixture; /* Explicit deterministic test reference only. */
    /* SMS policy (0 selects the compiled default): per-device daily
     * submission cap (default 1000) and queue TTL ceiling in
     * milliseconds (default and ceiling 72 h). The validity period inside a
     * SUBMIT TPDU can only shorten the TTL, never extend it past
     * this ceiling. */
    unsigned sms_daily_max;
    uint64_t sms_ttl_max_ms;
} GsmLinkRelayConfig;

typedef enum GsmLinkRelayCallState {
    GSM_LINK_RELAY_CALL_OFFERED = 0,
    GSM_LINK_RELAY_CALL_ACTIVE
} GsmLinkRelayCallState;

/* SMS store bounds (wire schema section on SMS routing: 20 segments
 * per minute, 100 pending per recipient, 72 h default TTL, 7-day
 * deduplication horizon). */
#define GSM_LINK_RELAY_SMS_MAX 256u
#define GSM_LINK_RELAY_SMS_PER_RECIPIENT 100u
#define GSM_LINK_RELAY_SMS_RATE_PER_MINUTE 20u
#define GSM_LINK_RELAY_SMS_RATE_WINDOW_MS 60000u
#define GSM_LINK_RELAY_SMS_DAY_MS 86400000u
#define GSM_LINK_RELAY_SMS_TTL_DEFAULT_MS 259200000u
#define GSM_LINK_RELAY_SMS_DEDUP_MAX 64u
#define GSM_LINK_RELAY_SMS_DEDUP_WINDOW_MS 604800000u
#define GSM_LINK_RELAY_SMS_DAILY_DEFAULT 1000u
/* Terminal-record shell retention: an acked/failed/expired record keeps
 * its cursor answerable this long after its content is purged. */
#define GSM_LINK_RELAY_SMS_SHELL_MS 3600000u

typedef enum GsmLinkRelaySmsState {
    GSM_LINK_RELAY_SMS_WAITING = 0,
    GSM_LINK_RELAY_SMS_DELIVERING,
    GSM_LINK_RELAY_SMS_HANDSET_ACKED,
    GSM_LINK_RELAY_SMS_FAILED,
    GSM_LINK_RELAY_SMS_EXPIRED
} GsmLinkRelaySmsState;

/* One stored SMS segment.  seq is the per-recipient cursor the
 * recipient's SMS_FETCH names; seq values never repeat for a device,
 * even after the record is purged. */
typedef struct GsmLinkRelaySms {
    int used;
    char op_id[33];
    int from_device;
    int to_device;
    uint64_t seq;
    GsmLinkRelaySmsState state;
    uint8_t tpdu[GSM_LINK_WIRE_SMS_TPDU_MAX];
    unsigned tpdu_len;
    uint64_t submitted_ms;
    uint64_t expires_ms;
} GsmLinkRelaySms;

/* Deduplication tombstone: retrying the same op_id with identical
 * content replays the acceptance; the same op_id with different
 * content is a protocol error. */
typedef struct GsmLinkRelaySmsDedup {
    int used;
    char op_id[33];
    unsigned tpdu_len;
    uint32_t tpdu_hash;
    uint64_t recorded_ms;
} GsmLinkRelaySmsDedup;

typedef struct GsmLinkRelayCounters {
    uint64_t rx_records;
    uint64_t rx_malformed_dropped;
    uint64_t rx_stale_dropped;
    uint64_t rx_unknown_dropped;
    uint64_t auth_ok;
    uint64_t auth_failed;
    uint64_t registers;
    uint64_t pages_sent;
    uint64_t pages_cancelled;
    uint64_t calls_offered;
    uint64_t calls_connected;
    uint64_t calls_cleared;
    uint64_t calls_timed_out;
    uint64_t tx_records;
    uint64_t tx_datagrams;
    uint64_t rx_datagrams;
    uint64_t rx_datagram_dropped;
    uint64_t backpressure;
    uint64_t sms_accepted;
    uint64_t sms_rejected;
    uint64_t sms_failed;
    uint64_t sms_expired;
    uint64_t sms_acked;
    uint64_t sms_fetched;
    uint64_t sms_dropped;
} GsmLinkRelayCounters;

/* Fixed-size relay; the owner allocates it (static or composition
 * storage).  No machine/DSP/firmware pointers anywhere. */
typedef struct GsmLinkRelay {
    GsmLinkRelayConfig config;
    unsigned credential_active;
    uint64_t now_ms;
    uint64_t next_generation;
    uint64_t next_transport_generation;
    struct {
        int used;
        uint64_t transport_generation; /* protects transport-handle reuse */
        int device; /* cred index, -1 = unauthenticated */
        uint64_t session_generation;
        uint64_t machine_epoch;
        int registered;
        int hello_seen;
        unsigned capabilities_offered, capabilities_granted, services_granted;
        uint64_t last_seen_ms;
        uint8_t in_buf[GSM_LINK_RELAY_IN_MAX];
        unsigned in_len;
        uint8_t out_buf[GSM_LINK_RELAY_OUT_MAX];
        unsigned out_len;
        /* SMS reliable stream is independent of call control. A blocked
         * storage worker applies stream-4 backpressure only. */
        uint8_t sms_in_buf[GSM_LINK_WIRE_MAX_RECORD + 4u];
        unsigned sms_in_len;
        uint8_t sms_out_buf[GSM_LINK_WIRE_MAX_RECORD + 4u];
        unsigned sms_out_len;
        uint8_t dg_buf[GSM_LINK_RELAY_DG_RING][GSM_LINK_WIRE_DATAGRAM_MAX];
        unsigned dg_len[GSM_LINK_RELAY_DG_RING];
        unsigned dg_head;
        unsigned dg_tail;
    } conns[GSM_LINK_RELAY_MAX_CONNS];
    struct {
        int active;
        GsmLinkRelayCallState state;
        uint8_t call_id[16];
        char call_hex[33];
        char page_request[33];
        int mo_device;
        int mt_device;
        uint64_t mo_session;
        uint64_t mt_session;
        /* The MO ORIGINATE op echoed back if the offer dies before
         * answer: the MO leg has no call_id yet, so only the op
         * correlates the failure (agent match_orig path). */
        char mo_op[33];
        /* Per-leg media epochs, pinned from each leg's first
         * datagram: the legs mint their own epochs, so one shared
         * slot would drop the second leg's media. */
        uint32_t mo_media_epoch;
        uint32_t mt_media_epoch;
        uint64_t updated_ms;
    } calls[GSM_LINK_RELAY_MAX_CALLS];
    GsmLinkRelaySms sms[GSM_LINK_RELAY_SMS_MAX];
    GsmLinkRelaySmsDedup sms_dedup[GSM_LINK_RELAY_SMS_DEDUP_MAX];
    unsigned sms_dedup_head;
    struct {
        uint64_t next_seq;
        uint64_t window_start_ms;
        unsigned window_count;
        uint64_t day_start_ms;
        unsigned day_count;
    } sms_pace[GSM_LINK_RELAY_MAX_DEVICES];
    GsmLinkRelayCounters counters;
} GsmLinkRelay;

void gsm_link_relay_init(GsmLinkRelay *relay,
                         const GsmLinkRelayConfig *config);
void gsm_link_relay_shutdown(GsmLinkRelay *relay);
/* Returns a connection handle (>= 0) or -1 when full. */
int gsm_link_relay_connect(GsmLinkRelay *relay);
/* Inbound bytes/datagrams from one connection's transport. */
void gsm_link_relay_inject(GsmLinkRelay *relay, int handle,
                           const uint8_t *bytes, unsigned len);
/* All-or-none admission on stream 0 (control) or 4 (SMS). A zero result
 * retains transport ownership; never shift unadmitted reliable bytes. */
int gsm_link_relay_inject_stream(GsmLinkRelay *, int handle, unsigned stream,
                                 const uint8_t *bytes, unsigned len);
unsigned gsm_link_relay_stream_capacity(const GsmLinkRelay *, int handle, unsigned stream);
/* Borrowed bytes remain owned by the relay until consume, after successful
 * transport staging. No queue mutation is allowed while using the pointer. */
unsigned gsm_link_relay_peek_stream(const GsmLinkRelay *, int handle,
                                   unsigned stream, const uint8_t **bytes);
int gsm_link_relay_consume_stream(GsmLinkRelay *, int handle, unsigned stream, unsigned len);
void gsm_link_relay_inject_datagram(GsmLinkRelay *relay, int handle,
                                    const uint8_t *bytes, unsigned len);
/* Outbound bytes/datagrams staged for one connection's transport:
 * returns bytes staged into out (0 = none). */
unsigned gsm_link_relay_take(GsmLinkRelay *relay, int handle,
                             uint8_t *out, unsigned cap);
unsigned gsm_link_relay_take_datagram(GsmLinkRelay *relay, int handle,
                                      uint8_t *out, unsigned cap);
/* Client disconnect: ends its calls with a single clear to the peer. */
void gsm_link_relay_close(GsmLinkRelay *relay, int handle);
/* Timers: offer timeouts, lease lapses. */
void gsm_link_relay_poll(GsmLinkRelay *relay, uint64_t now_ms);

const GsmLinkRelayCounters *gsm_link_relay_counters(
    const GsmLinkRelay *relay);

#ifdef __cplusplus
}
#endif

#endif /* GSM_LINK_RELAY_H */
