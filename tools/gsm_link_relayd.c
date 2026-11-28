/* Internet handset-link relay server (diagnostic daemon).
 *
 * Serves the QUIC server binding + relay core on one UDP port:
 * authenticated directory call relay with SMS store.  Configuration
 * is flags + files, never code changes:
 *
 *   build/gsm_link_relayd --bind 0.0.0.0 --port 4433 \
 *       --cert /etc/link/relay.crt --key /etc/link/relay.key \
 *       --creds /etc/link/creds.txt
 *
 * The credentials file holds one device per line:
 *   extension credential-id device-id secret-hex-64
 * blank lines and '#' comments are skipped; anything else (bad field
 * counts, overlong fields, non-digit extensions, malformed hex) aborts
 * startup with the offending line number.  At most 16 devices.
 *
 * Calls are ephemeral. SMS is available only with --sms-database FILE:
 * its exclusive worker commits before acceptance and survives restarts.
 * Without that binding, only voice/media is granted. Public deployment keeps
 * --voice-only until the handset integration is qualified.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef __APPLE__
#include <sys/random.h>
#endif
#include <time.h>
#include <unistd.h>

#include "relay/gsm_link_relay.h"
#include "relay/gsm_link_relay_directory.h"
#include "gsm_link_relay_files.h"
#include "relay/gsm_link_relay_quic.h"
#include "relay/gsm_link_relay_sms_durable.h"
#include "gsm_link_relay_capture.h"

static volatile sig_atomic_t stopping;
static volatile sig_atomic_t stop_capture;
static void stop_signal(int signo) { (void)signo; stopping=1; }
static void capture_signal(int signo) { (void)signo; stop_capture=1; }

static void usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s --bind HOST --port PORT --cert FILE --key FILE --creds FILE [--managed-status FILE --first-generation N --voice-only] [--sms-database FILE --sms-worker FILE] [--media-capture FILE --capture-pair EXT,EXT --capture-seconds N --capture-max-mib N]\n",
            argv0);
}

static unsigned capture_limit(const char *text, unsigned maximum)
{
    char *end; unsigned long n;
    errno=0; n=strtoul(text,&end,10);
    return !errno && *text && *end=='\0' && text[0]!='-' && n && n<=maximum ? (unsigned)n : 0u;
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

static void relayd_random(void *ctx, uint8_t *out, unsigned len)
{
    (void)ctx;
    if (!out)
        return;
#ifdef __APPLE__
    arc4random_buf(out, len);
#else
    unsigned at = 0u;
    while (at < len) {
        ssize_t n = getrandom(out + at, len - at, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { fprintf(stderr, "relayd: system entropy unavailable\n"); abort(); }
        at += (unsigned)n;
    }
#endif
}


int main(int argc, char **argv)
{
    const char *bind_host = NULL;
    const char *port_text = NULL;
    const char *cert_path = NULL;
    const char *key_path = NULL;
    const char *creds_path = NULL;
    const char *status_path = NULL;
    const char *first_generation_text = NULL;
    const char *sms_database = NULL, *sms_worker = NULL;
    const char *capture_path=getenv("GSM_LINK_RELAY_CAPTURE_FILE");
    const char *capture_pair=getenv("GSM_LINK_RELAY_CAPTURE_PAIR");
    const char *capture_seconds=getenv("GSM_LINK_RELAY_CAPTURE_SECONDS");
    const char *capture_mib=getenv("GSM_LINK_RELAY_CAPTURE_MIB");
    GsmLinkRelayCapture capture={0};
    uint64_t credential_generation = 0, last_management_ms = 0;
    GsmLinkRelay relay;
    GsmLinkRelayQuic srv;
    GsmLinkRelayConfig rcfg;
    GsmLinkRelayQuicConfig scfg;
    GsmLinkRelaySmsDurable sms = {0};
    uint64_t last_report_ms;
    int i;
    int voice_only = 0;

    if (capture_path && !*capture_path) capture_path=NULL;
    if (capture_pair && !*capture_pair) capture_pair=NULL;
    if (!capture_seconds || !*capture_seconds) capture_seconds="600";
    if (!capture_mib || !*capture_mib) capture_mib="32";

    for (i = 1; i < argc; i++) {
        const char **slot = NULL;
        if (!strcmp(argv[i], "--voice-only")) { voice_only = 1; continue; }
        if (!strcmp(argv[i], "--bind") && i + 1 < argc)
            slot = &bind_host;
        else if (!strcmp(argv[i], "--port") && i + 1 < argc)
            slot = &port_text;
        else if (!strcmp(argv[i], "--cert") && i + 1 < argc)
            slot = &cert_path;
        else if (!strcmp(argv[i], "--key") && i + 1 < argc)
            slot = &key_path;
        else if (!strcmp(argv[i], "--managed-status") && i + 1 < argc)
            slot = &status_path;
        else if (!strcmp(argv[i], "--first-generation") && i + 1 < argc)
            slot = &first_generation_text;
        else if (!strcmp(argv[i], "--creds") && i + 1 < argc)
            slot = &creds_path;
        else if (!strcmp(argv[i], "--sms-database") && i + 1 < argc)
            slot = &sms_database;
        else if (!strcmp(argv[i], "--sms-worker") && i + 1 < argc)
            slot = &sms_worker;
        else if (!strcmp(argv[i], "--media-capture") && i+1<argc)
            slot = &capture_path;
        else if (!strcmp(argv[i], "--capture-pair") && i+1<argc)
            slot = &capture_pair;
        else if (!strcmp(argv[i], "--capture-seconds") && i+1<argc)
            slot = &capture_seconds;
        else if (!strcmp(argv[i], "--capture-max-mib") && i+1<argc)
            slot = &capture_mib;
        else {
            usage(argv[0]);
            return 2;
        }
        *slot = argv[++i];
    }
    if (!bind_host || !port_text || !cert_path || !key_path ||
        !creds_path || (sms_worker && !sms_database) || (voice_only && sms_database)) {
        usage(argv[0]);
        return 2;
    }

    memset(&rcfg, 0, sizeof rcfg);
    if (gsm_link_relay_file_load(creds_path, &rcfg, &credential_generation) != 0)
        return 2;
    { uint64_t epoch; relayd_random(NULL, (uint8_t *)&epoch, sizeof epoch);
      rcfg.first_generation = (epoch & 0x7FFFFFFFFFFFFFFFull) | 1u; }
    if (first_generation_text) {
        char *end = NULL; unsigned long long value;
        errno = 0; value = strtoull(first_generation_text, &end, 10);
        if (errno || !end || *end || !value || first_generation_text[0] == '-') return 2;
        rcfg.first_generation = (uint64_t)value;
    }
    rcfg.random_bytes = relayd_random;
    rcfg.voice_only = voice_only;
    rcfg.random_ctx = NULL;
    memset(&scfg, 0, sizeof scfg);
    if (strlen(bind_host) >= sizeof scfg.bind_host) {
        fprintf(stderr, "relayd: bind host too long\n");
        return 2;
    }
    memcpy(scfg.bind_host, bind_host, strlen(bind_host) + 1u);
    scfg.port = (uint16_t)atoi(port_text);
    if (strlen(cert_path) >= sizeof scfg.cert_path ||
        strlen(key_path) >= sizeof scfg.key_path) {
        fprintf(stderr, "relayd: cert/key path too long\n");
        return 2;
    }
    memcpy(scfg.cert_path, cert_path, strlen(cert_path) + 1u);
    memcpy(scfg.key_path, key_path, strlen(key_path) + 1u);
    if (sms_database) {
        GsmLinkStorageConfig storage = {0}; uint64_t until = now_ms()+5000u;
        storage.worker_path = sms_worker ? sms_worker : "tools/gsm_link_storage_worker.py";
        storage.database_path = sms_database;
        if (gsm_link_relay_sms_durable_start(&sms,&storage)) return 2;
        while (!sms.storage.ready && !sms.storage.failed && now_ms()<until) {
            struct timespec nap={0,1000000L};
            gsm_link_storage_poll(&sms.storage); nanosleep(&nap,NULL);
        }
        if (!sms.storage.ready || sms.storage.failed) {
            fprintf(stderr,"relayd: durable SMS storage unavailable\n");
            gsm_link_relay_sms_durable_stop(&sms); return 2;
        }
        rcfg.sms_service = gsm_link_relay_sms_durable_service(&sms);
    }
    gsm_link_relay_init(&relay, &rcfg);
    if (!gsm_link_relay_replace_credentials(&relay, rcfg.creds, rcfg.cred_count)) {
        gsm_link_relay_sms_durable_stop(&sms); return 2;
    }

    if (capture_path || capture_pair) {
        unsigned seconds=capture_limit(capture_seconds,3600u);
        unsigned mib=capture_limit(capture_mib,64u);
        if (seconds && mib && gsm_link_relay_capture_open(&capture,capture_path,capture_pair,
                (uint64_t)mib*1024u*1024u,(uint64_t)seconds*1000u)) {
            scfg.observe_media=gsm_link_relay_capture_observe; scfg.media_ctx=&capture;
            fprintf(stderr,"relayd: media capture armed for %s (%us, %u MiB); SIGUSR1 stops capture\n",
                    capture_pair,seconds,mib);
        } else {
            capture.failed=1u;
            fprintf(stderr,"relayd: media capture DISABLED: invalid options or output exists/unwritable; relay continues\n");
        }
    }
    if (gsm_link_relay_quic_open(&srv, &scfg) != 0) {
        fprintf(stderr, "relayd: cannot bind %s:%s (cert/key?)\n",
                bind_host, port_text);
        gsm_link_relay_capture_close(&capture);
        gsm_link_relay_sms_durable_stop(&sms); return 2;
    }
    fprintf(stderr, "relayd: listening on %s:%u with %u credential(s)\n",
            bind_host, gsm_link_relay_quic_port(&srv),
            rcfg.cred_count);
    last_report_ms = now_ms();
    signal(SIGTERM,stop_signal); signal(SIGINT,stop_signal);
    signal(SIGUSR1,capture_signal);
    while (!stopping) {
        const GsmLinkRelayCounters *c;
        uint64_t udp_before;
        uint64_t now = now_ms();
        int management = 0;

        if (status_path && now - last_management_ms >= 250) {
            GsmLinkRelayConfig next = {0}; uint64_t generation;
            last_management_ms = now;
            management = 1;
            if (gsm_link_relay_file_load(creds_path, &next, &generation) == 0 &&
                generation > credential_generation &&
                gsm_link_relay_replace_credentials(&relay, next.creds, next.cred_count))
                credential_generation = generation;
            memset(&next, 0, sizeof next);
        }
        udp_before = srv.udp_rx;
        gsm_link_relay_quic_poll(&srv, &relay, now);
        if (stop_capture) { gsm_link_relay_capture_close(&capture); stop_capture=0; }
        gsm_link_relay_poll(&relay, now);
        if (sms_database) gsm_link_relay_sms_durable_poll(&sms,&relay);
        if (management)
            gsm_link_relay_file_status(status_path, &relay, credential_generation);
        if (srv.udp_rx == udp_before) {
            struct timespec nap = { 0, 1000000L };
            nanosleep(&nap, NULL);
        }
        if (now - last_report_ms >= 30000u) {
            last_report_ms = now;
            c = gsm_link_relay_counters(&relay);
            fprintf(stderr,
                    "relayd: udp_rx=%llu udp_tx=%llu acc=%llu accfail=%llu rx=%llu malformed=%llu auth_ok=%llu auth_fail=%llu calls=%llu/%llu/%llu sms_acc=%llu sms_exp=%llu\n",
                    (unsigned long long)srv.udp_rx,
                    (unsigned long long)srv.udp_tx,
                    (unsigned long long)srv.accepts,
                    (unsigned long long)srv.accept_failures,
                    (unsigned long long)c->rx_records,
                    (unsigned long long)c->rx_malformed_dropped,
                    (unsigned long long)c->auth_ok,
                    (unsigned long long)c->auth_failed,
                    (unsigned long long)c->calls_offered,
                    (unsigned long long)c->calls_connected,
                    (unsigned long long)c->calls_cleared,
                    (unsigned long long)c->sms_accepted,
                    (unsigned long long)c->sms_expired);
        }
    }
    gsm_link_relay_quic_close(&srv,&relay);
    gsm_link_relay_shutdown(&relay);
    gsm_link_relay_sms_durable_stop(&sms);
    gsm_link_relay_capture_close(&capture);
    if (capture_path) fprintf(stderr,"relayd: media capture records=%llu limited=%u failed=%u\n",
        (unsigned long long)capture.records,capture.limited,capture.failed);
    return 0;
}
