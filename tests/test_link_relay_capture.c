/* Host capture boundary, not a handset/protocol success oracle. */
#include "gsm_link_relay_capture.h"
#include "relay/gsm_link_relay.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static GsmLinkRelay relay;

static void setup(void)
{
    memset(&relay,0,sizeof relay);
    relay.config.cred_count=3u;
    strcpy(relay.config.creds[0].extension,"700005");
    strcpy(relay.config.creds[1].extension,"700001");
    strcpy(relay.config.creds[2].extension,"700009");
    relay.conns[0].used=relay.conns[1].used=1;
    relay.conns[0].device=0; relay.conns[1].device=1;
    relay.calls[0].active=1; relay.calls[0].mo_device=0; relay.calls[0].mt_device=1;
    memset(relay.calls[0].call_id,0x41u,16u);
}

static void emit(GsmLinkRelayCapture *c, unsigned stage, unsigned kind, uint64_t now)
{
    GsmLinkWireDatagram dg={0}; uint8_t packed[73],codec[33]={0xD0u};
    dg.kind=(GsmLinkWireFrameKind)kind;
    dg.direction=stage==1u ? GSM_LINK_WIRE_DIR_UPLINK : GSM_LINK_WIRE_DIR_DOWNLINK;
    dg.media_epoch=7u; memcpy(dg.call_id,relay.calls[0].call_id,16u);
    dg.sender_session=5u; dg.sequence=100u+kind; dg.timestamp=160u*kind;
    if (kind==1u) { dg.payload=codec; dg.payload_len=33u; }
    unsigned n=gsm_link_wire_pack_datagram(&dg,packed,sizeof packed);
    assert(n==(kind==1u ? 73u : 40u));
    gsm_link_relay_capture_observe(c,&relay,stage==1u ? 0 : 1,stage,packed,n,now);
}

int main(int argc, char **argv)
{
    char directory[]="/tmp/dct3-link-capture-XXXXXX",path[256];
    GsmLinkRelayCapture c,other;
    struct stat st;
    setup();
    assert(mkdtemp(directory));
    snprintf(path,sizeof path,"%s/frames.lcap",directory);
    assert(!gsm_link_relay_capture_open(&c,path,"700005,700005",4096u,1000u));
    assert(!gsm_link_relay_capture_open(&c,path,"700005,../x",4096u,1000u));
    assert(gsm_link_relay_capture_open(&c,path,"700005,700001",4096u,1000u));
    assert(!stat(path,&st) && (st.st_mode&0777)==0600);
    assert(!gsm_link_relay_capture_open(&other,path,"700005,700001",4096u,1000u));
    emit(&c,1u,1u,1000u);emit(&c,2u,1u,1001u);
    emit(&c,1u,2u,1020u);emit(&c,2u,2u,1021u);
    relay.calls[0].mt_device=2;relay.conns[1].device=2;
    emit(&c,1u,1u,1030u);assert(c.filtered==1u && c.records==4u);
    relay.calls[0].mt_device=1;relay.conns[1].device=1;
    gsm_link_relay_capture_close(&c);
    assert(!c.failed && !c.limited && !stat(path,&st) && st.st_size==16+5*160);
    if (argc==2) {
        FILE *in=fopen(path,"rb"),*out=fopen(argv[1],"wb");
        assert(in && out);int ch;
        while ((ch=fgetc(in))!=EOF) assert(fputc(ch,out)!=EOF);
        assert(!fclose(in) && !fclose(out));
    }
    unlink(path);
    /* Bound includes the footer; a timed/size-limited trace cannot claim
     * complete evidence, and observer failure never changes relay state. */
    assert(gsm_link_relay_capture_open(&c,path,"700005,700001",336u,1000u));
    emit(&c,1u,1u,1000u);emit(&c,2u,1u,1001u);
    assert(c.limited && !c.file && !stat(path,&st) && st.st_size==336);
    unlink(path);
    assert(gsm_link_relay_capture_open(&c,path,"700005,700001",4096u,10u));
    emit(&c,1u,1u,1000u);emit(&c,2u,1u,1010u);
    assert(c.limited && !c.file && c.records==1u);
    assert(relay.calls[0].active && relay.calls[0].mo_device==0 && relay.calls[0].mt_device==1);
    unlink(path);rmdir(directory);
    puts("relay media capture: raw speech/SID, route filter, private no-clobber output, time/size bounds PASS");
    return 0;
}
