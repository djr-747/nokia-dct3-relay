/* SMSC TPDU transformations: scalar protocol inputs, no host I/O. */
#include "relay/gsm_link_relay_internal.h"
#include <string.h>

/* Unpack the semi-octet destination address to ASCII digits.  The
 * TPDU codec already validated lengths and the F filler. */
int gsm_link_relay_sms_digits(const GsmSmsSubmit *sms, char *out, unsigned cap)
{
    unsigned i;

    if (!sms || !out || cap < (unsigned)sms->da_digits + 1u)
        return 0;
    for (i = 0u; i < sms->da_digits; i++) {
        uint8_t b = sms->da[i / 2u];
        unsigned d = (i % 2u == 0u) ? (unsigned)(b & 0x0Fu) :
                                      (unsigned)((b >> 4) & 0x0Fu);
        if (d > 9u)
            return 0;
        out[i] = (char)('0' + d);
    }
    out[sms->da_digits] = 0;
    return 1;
}

uint64_t gsm_link_relay_sms_validity(uint8_t vp)
{
    if (vp <= 143u)
        return ((uint64_t)vp + 1u) * 300000u;
    if (vp <= 167u)
        return 43200000u + ((uint64_t)vp - 143u) * 1800000u;
    if (vp <= 196u)
        return ((uint64_t)vp - 166u) * 86400000u;
    return ((uint64_t)vp - 192u) * 604800000u;
}

static void sms_civil_date(uint64_t days, unsigned *y, unsigned *mo,
                           unsigned *d)
{
    uint64_t z = days + 719468u;
    uint64_t era = z / 146097u;
    uint64_t doe = z - era * 146097u;
    uint64_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) /
                   365u;
    uint64_t yy = yoe + era * 400u;
    uint64_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    uint64_t mp = (5u * doy + 2u) / 153u;

    *d = (unsigned)(doy - (153u * mp + 2u) / 5u + 1u);
    *mo = (unsigned)(mp < 10u ? mp + 3u : mp - 9u);
    *y = (unsigned)(yy + (*mo <= 2u ? 1u : 0u));
}

/* Relay wall time to 23.040 SCTS semi-octets (UTC, nibble-swapped,
 * zero tz). */
static void sms_scts_ms(uint64_t now_ms, uint8_t out[7])
{
    uint64_t secs = now_ms / 1000u;
    uint64_t days = secs / 86400u;
    uint64_t tod = secs - days * 86400u;
    unsigned y, mo, d, hh, mm, ss;

    sms_civil_date(days, &y, &mo, &d);
    hh = (unsigned)(tod / 3600u);
    mm = (unsigned)((tod - (uint64_t)hh * 3600u) / 60u);
    ss = (unsigned)(tod - (uint64_t)hh * 3600u - (uint64_t)mm * 60u);
    y %= 100u;
    out[0] = (uint8_t)(((y % 10u) << 4) | (y / 10u));
    out[1] = (uint8_t)(((mo % 10u) << 4) | (mo / 10u));
    out[2] = (uint8_t)(((d % 10u) << 4) | (d / 10u));
    out[3] = (uint8_t)(((hh % 10u) << 4) | (hh / 10u));
    out[4] = (uint8_t)(((mm % 10u) << 4) | (mm / 10u));
    out[5] = (uint8_t)(((ss % 10u) << 4) | (ss / 10u));
    out[6] = 0x00u;
}

/* Extension digits to semi-octet OA with unknown numbering (0x81).
 * Returns the digit count, or 0 when the extension is not dialable. */
static unsigned sms_oa_pack(const char *extension, uint8_t *oa,
                            unsigned oa_cap)
{
    unsigned n = 0u;
    unsigned i;

    while (extension[n] && n < 32u) {
        if (extension[n] < '0' || extension[n] > '9')
            return 0u;
        n++;
    }
    if (n == 0u || n > 20u || (n + 1u) / 2u > oa_cap)
        return 0u;
    for (i = 0u; i < (n + 1u) / 2u; i++) {
        unsigned lo = (unsigned)(extension[2u * i] - '0');
        unsigned hi = (2u * i + 1u < n) ?
                      (unsigned)(extension[2u * i + 1u] - '0') : 0xFu;
        oa[i] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

/* SMSC-style SUBMIT->DELIVER rewrite: OA names the authenticated
 * sender extension, SCTS uses stored submission UTC, PID/DCS/UDH/UD ride
 * through verbatim.  Returns 1 with the DELIVER bytes in out. */
int gsm_link_relay_sms_deliver(const uint8_t *tpdu, unsigned tpdu_len,
                                 const char *sender_ext, uint64_t now_ms,
                                 uint8_t *out, unsigned out_cap,
                                 unsigned *out_len)
{
    GsmSmsSubmit sub;
    GsmSmsDeliver del;
    unsigned oa_digits;
    size_t n = 0u;

    memset(&del, 0, sizeof del);
    if (gsm_sms_submit_decode(tpdu, tpdu_len, &sub) != GSM_SMS_OK)
        return 0;
    del.first_octet = (uint8_t)(sub.first_octet & 0xE0u); /* RP, UDHI and requested SRI. */
    oa_digits = sms_oa_pack(sender_ext, del.oa, sizeof del.oa);
    if (!oa_digits)
        return 0;
    del.oa_digits = (uint8_t)oa_digits;
    del.oa_toa = 0x81u;
    del.oa_len = (uint8_t)((oa_digits + 1u) / 2u);
    del.pid = sub.pid;
    del.dcs = sub.dcs;
    sms_scts_ms(now_ms, del.scts);
    del.ud_len = sub.ud_len;
    memcpy(del.ud, sub.ud, sub.ud_len);
    del.udh_len = sub.udh_len;
    memcpy(del.udh, sub.udh, sub.udh_len);
    if (gsm_sms_deliver_encode(&del, out, out_cap, &n) != GSM_SMS_OK ||
        n == 0u || n > out_cap)
        return 0;
    *out_len = (unsigned)n;
    return 1;
}

int gsm_link_relay_sms_status_report(unsigned reference,const uint8_t *address,unsigned address_len,
    uint64_t submitted,uint64_t discharged,unsigned status,uint8_t *out,unsigned cap,unsigned *length)
{
    GsmSmsStatusReport report={0}; size_t n;
    if (!address || address_len<3u || address_len>12u || reference>255u || status>127u ||
        !submitted || discharged<submitted || !out || !length) return 0;
    report.first_octet=6u; report.message_ref=(uint8_t)reference;
    report.ra_digits=address[0]; report.ra_toa=address[1]; report.ra_len=(uint8_t)(address_len-2u);
    memcpy(report.ra,address+2u,report.ra_len);
    report.status=(uint8_t)status;
    sms_scts_ms(submitted,report.scts); sms_scts_ms(discharged,report.discharge);
    if (gsm_sms_status_report_encode(&report,out,cap,&n)!=GSM_SMS_OK) return 0;
    *length=(unsigned)n; return 1;
}
