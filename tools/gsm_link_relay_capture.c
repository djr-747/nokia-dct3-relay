/* Bounded, explicit audio capture on the server network thread only.
 * File schema is shared with tools/check_link_capture.py, not a native struct. */
#include "gsm_link_relay_capture.h"
#include "relay/gsm_link_relay.h"
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static void put64(uint8_t *p, uint64_t v)
{
    for (unsigned i=0; i<8u; ++i) p[i]=(uint8_t)(v>>(8u*i));
}

static int extension(const char *p, size_t n)
{
    if (!n || n>32u) return 0;
    for (size_t i=0; i<n; ++i) if (p[i]<'0' || p[i]>'9') return 0;
    return 1;
}

int gsm_link_relay_capture_open(GsmLinkRelayCapture *c, const char *path,
    const char *pair, uint64_t max_bytes, uint64_t duration_ms)
{
    static const uint8_t header[16]={'D','C','T','3','L','C','A','P',1,0,0,0,160,0,0,0};
    const char *comma;
    int fd;
    if (!c) return 0;
    memset(c,0,sizeof *c);
    if (!path || !*path || !pair || !(comma=strchr(pair,',')) ||
        !extension(pair,(size_t)(comma-pair)) || !extension(comma+1,strlen(comma+1)) ||
        max_bytes<16u+2u*GSM_LINK_CAPTURE_RECORD_BYTES || !duration_ms) return 0;
    memcpy(c->first,pair,(size_t)(comma-pair));
    memcpy(c->second,comma+1,strlen(comma+1));
    if (!strcmp(c->first,c->second)) return 0;
    fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if (fd<0) return 0;
    c->file=fdopen(fd,"wb");
    if (!c->file) { close(fd); return 0; }
    c->max_bytes=max_bytes; c->duration_ms=duration_ms;
    if (fwrite(header,1,sizeof header,c->file)!=sizeof header) {
        c->failed=1u; fclose(c->file); c->file=NULL; return 0;
    }
    c->bytes=sizeof header;
    return 1;
}

static int route(const GsmLinkRelay *r, int handle, unsigned stage,
    const GsmLinkWireDatagram *dg, const char **from, const char **to)
{
    if (!r || handle<0 || handle>=(int)GSM_LINK_RELAY_MAX_CONNS ||
        !r->conns[handle].used || r->conns[handle].device<0) return 0;
    int device=r->conns[handle].device;
    for (unsigned i=0; i<GSM_LINK_RELAY_MAX_CALLS; ++i) {
        if (!r->calls[i].active || memcmp(r->calls[i].call_id,dg->call_id,16u)) continue;
        int mo=r->calls[i].mo_device, mt=r->calls[i].mt_device;
        if (mo<0 || mt<0 || mo>=(int)GSM_LINK_RELAY_MAX_DEVICES || mt>=(int)GSM_LINK_RELAY_MAX_DEVICES ||
            mo>=(int)r->config.cred_count || mt>=(int)r->config.cred_count ||
            (device!=mo && device!=mt)) return 0;
        int source=stage==GSM_LINK_RELAY_MEDIA_RX ? device : device==mo ? mt : mo;
        int destination=source==mo ? mt : mo;
        *from=r->config.creds[source].extension;
        *to=r->config.creds[destination].extension;
        return 1;
    }
    return 0;
}

void gsm_link_relay_capture_observe(void *ctx, const GsmLinkRelay *relay,
    int handle, unsigned stage, const uint8_t *bytes, unsigned len, uint64_t now_ms)
{
    GsmLinkRelayCapture *c=ctx;
    GsmLinkWireDatagram dg;
    const char *from, *to;
    uint8_t record[GSM_LINK_CAPTURE_RECORD_BYTES]={0};
    if (!c || !c->file || c->failed || c->limited ||
        stage<GSM_LINK_RELAY_MEDIA_RX || stage>GSM_LINK_RELAY_MEDIA_DROP ||
        !gsm_link_wire_unpack_datagram(bytes,len,&dg) ||
        !route(relay,handle,stage,&dg,&from,&to)) return;
    if (!((!strcmp(from,c->first) && !strcmp(to,c->second)) ||
          (!strcmp(from,c->second) && !strcmp(to,c->first)))) { ++c->filtered; return; }
    if (!c->started) { c->started=1u; c->started_ms=now_ms; }
    /* Reserve a complete footer. Limit/error is diagnostic state only. */
    if ((now_ms>=c->started_ms && now_ms-c->started_ms>=c->duration_ms) ||
        c->bytes+2u*sizeof record>c->max_bytes) {
        c->limited=1u; gsm_link_relay_capture_close(c); return;
    }
    put64(record,now_ms); record[8]=(uint8_t)stage; record[9]=(uint8_t)len;
    memcpy(record+16,from,strlen(from)); memcpy(record+49,to,strlen(to));
    memcpy(record+82,bytes,len);
    if (fwrite(record,1,sizeof record,c->file)!=sizeof record) { c->failed=1u; return; }
    c->bytes+=sizeof record; ++c->records;
    /* Keep crash loss bounded without fsync or per-frame flushes. */
    if (!(c->records&255u) && fflush(c->file)) c->failed=1u;
}

void gsm_link_relay_capture_close(GsmLinkRelayCapture *c)
{
    uint8_t footer[GSM_LINK_CAPTURE_RECORD_BYTES]={0};
    if (!c || !c->file) return;
    footer[8]=255u;
    put64(footer+16,c->records); put64(footer+24,c->filtered);
    put64(footer+32,c->limited); put64(footer+40,c->failed);
    if (fwrite(footer,1,sizeof footer,c->file)!=sizeof footer || fflush(c->file)) c->failed=1u;
    if (fclose(c->file)) c->failed=1u;
    c->file=NULL;
}
