#include "relay/gsm_link_relay_directory.h"
#include <string.h>
#include "net/gsm_link_crypto.h"

static int valid_credential(const GsmLinkRelayCredential *c)
{
    unsigned i;
    size_t d = strnlen(c->device_id, sizeof c->device_id);
    size_t k = strnlen(c->credential_id, sizeof c->credential_id);
    size_t e = strnlen(c->extension, sizeof c->extension);
    if (!d || d >= sizeof c->device_id || !k || k >= sizeof c->credential_id ||
        !e || e >= sizeof c->extension)
        return 0;
    for (i = 0; i < e; i++)
        if (c->extension[i] < '0' || c->extension[i] > '9') return 0;
    for (i = 0; i < d; i++)
        if ((unsigned char)c->device_id[i] <= 32u || (unsigned char)c->device_id[i] > 126u || c->device_id[i] == '"' || c->device_id[i] == '\\') return 0;
    for (i = 0; i < k; i++)
        if ((unsigned char)c->credential_id[i] <= 32u) return 0;
    return 1;
}

static int sms_references(const GsmLinkRelay *r, unsigned slot)
{
    unsigned i;
    for (i = 0; i < GSM_LINK_RELAY_SMS_MAX; i++)
        if (r->sms[i].used && (r->sms[i].from_device == (int)slot ||
                              r->sms[i].to_device == (int)slot)) return 1;
    return 0;
}

/* Reserve reliable staging for clears to retained peers before committing the
 * snapshot. A full queue retries next owner poll; it cannot swallow a clear. */
static int can_notify_peers(const GsmLinkRelay *r, unsigned changed)
{
    unsigned need[GSM_LINK_RELAY_MAX_CONNS] = {0}, k, j;
    for (k = 0; k < GSM_LINK_RELAY_MAX_CALLS; k++) {
        int mo = r->calls[k].mo_device, mt = r->calls[k].mt_device, peer;
        if (!r->calls[k].active) continue;
        if ((changed & (1u << mo)) && !(changed & (1u << mt))) peer = mt;
        else if ((changed & (1u << mt)) && !(changed & (1u << mo))) peer = mo;
        else continue;
        for (j = 0; j < GSM_LINK_RELAY_MAX_CONNS; j++)
            if (r->conns[j].used && r->conns[j].device == peer) {
                need[j] += GSM_LINK_WIRE_MAX_RECORD + 4u;
                if (need[j] > GSM_LINK_RELAY_OUT_MAX - r->conns[j].out_len) return 0;
                break;
            }
    }
    return 1;
}

int gsm_link_relay_replace_credentials(GsmLinkRelay *r,
    const GsmLinkRelayCredential *creds, unsigned count)
{
    unsigned i, j, slots[GSM_LINK_RELAY_MAX_DEVICES], selected = 0, changed = 0;
    if (!r || count > GSM_LINK_RELAY_MAX_DEVICES || (count && !creds)) return 0;
    /* First reserve all matching identities, regardless of incoming order. */
    for (i = 0; i < count; i++) {
        if (!valid_credential(&creds[i])) return 0;
        for (j = 0; j < i; j++)
            if (!strcmp(creds[i].device_id, creds[j].device_id) ||
                !strcmp(creds[i].credential_id, creds[j].credential_id) ||
                !strcmp(creds[i].extension, creds[j].extension)) return 0;
        slots[i] = GSM_LINK_RELAY_MAX_DEVICES;
        for (j = 0; j < r->config.cred_count; j++) {
            if (strcmp(creds[i].device_id, r->config.creds[j].device_id)) continue;
            /* A device's assigned number is stable, including retained SMS. */
            if (strcmp(creds[i].extension, r->config.creds[j].extension)) return 0;
            slots[i] = j; selected |= 1u << j; break;
        }
    }
    for (i = 0; i < count; i++) {
        if (slots[i] != GSM_LINK_RELAY_MAX_DEVICES) continue;
        for (j = 0; j < GSM_LINK_RELAY_MAX_DEVICES; j++) {
            if ((selected & (1u << j)) || sms_references(r, j)) continue;
            slots[i] = j; selected |= 1u << j; break;
        }
        if (slots[i] == GSM_LINK_RELAY_MAX_DEVICES) return 0;
    }
    /* All failure checks precede fencing. No unrelated session is touched. */
    for (j = 0; j < r->config.cred_count; j++) {
        int unchanged = 0;
        if (!(r->credential_active & (1u << j))) continue;
        for (i = 0; i < count; i++)
            if (slots[i] == j && !strcmp(creds[i].device_id, r->config.creds[j].device_id) &&
                !strcmp(creds[i].credential_id, r->config.creds[j].credential_id) &&
                !memcmp(creds[i].device_secret, r->config.creds[j].device_secret, 32)) unchanged = 1;
        if (!unchanged) changed |= 1u << j;
    }
    if (!can_notify_peers(r, changed)) return 0;
    for (j = 0; j < r->config.cred_count; j++)
        if (changed & (1u << j)) gsm_link_relay_refence_device(r, (int)j, -1);
    r->credential_active = selected;
    for (i = 0; i < count; i++) {
        r->config.creds[slots[i]] = creds[i];
        if (r->config.cred_count <= slots[i]) r->config.cred_count = slots[i] + 1;
    }
    /* Drop revoked secrets, retaining only identity/number for existing records. */
    for (j = 0; j < r->config.cred_count; j++)
        if (!(selected & (1u << j))) {
            memset(r->config.creds[j].device_secret, 0, 32);
            memset(r->config.creds[j].credential_id, 0, sizeof r->config.creds[j].credential_id);
        }
    return 1;
}

/* Verify the AUTH proof against the provisioned secret. */
int gsm_link_relay_verify_auth(GsmLinkRelay *relay, int device,
                       const char *op_hex, const char *proof_b64)
{
    uint8_t op_bin[16];
    uint8_t proof[32];
    uint8_t transcript[13u + 1u + 16u + 128u];
    unsigned id_len = 0u;
    unsigned tlen;
    char expect[45];

    if (!gsm_link_crypto_unhex32(op_hex, op_bin))
        return 0;
    while (id_len < sizeof relay->config.creds[device].device_id - 1u &&
           relay->config.creds[device].device_id[id_len])
        id_len++;
    if (13u + 1u + 16u + id_len > sizeof transcript)
        return 0;
    memcpy(transcript, GSM_LINK_CRYPTO_AUTH_DOMAIN, 12u);
    transcript[12] = 0u;
    memcpy(transcript + 13u, op_bin, 16u);
    memcpy(transcript + 29u, relay->config.creds[device].device_id,
           id_len);
    tlen = 29u + id_len;
    if (!gsm_link_crypto_hmac_sha256(
            relay->config.creds[device].device_secret,
            sizeof relay->config.creds[device].device_secret, transcript,
            tlen, proof))
        return 0;
    gsm_link_crypto_b64_44(proof, expect);
    if (strlen(proof_b64) != 44u)
        return 0;
    { unsigned i, difference = 0; for (i = 0; i < 44u; i++)
        difference |= (unsigned char)expect[i] ^ (unsigned char)proof_b64[i];
      return difference == 0; }
}
