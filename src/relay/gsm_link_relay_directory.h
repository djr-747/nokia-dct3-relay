/* Owner-thread credential management; no I/O or allocation. */
#ifndef GSM_LINK_RELAY_DIRECTORY_H
#define GSM_LINK_RELAY_DIRECTORY_H
#include "relay/gsm_link_relay.h"

/* Validate the whole desired active set before changing anything. Device IDs
 * retain slots; a slot referenced by a stored SMS cannot acquire a new identity.
 * A rotation/revocation fences that device's sessions and clears its calls.
 * Return 1 on success, 0 on invalid/duplicate input or exhausted stable slots. */
int gsm_link_relay_replace_credentials(GsmLinkRelay *relay,
    const GsmLinkRelayCredential *creds, unsigned count);
/* Internal lifecycle seam shared with AUTH. Owner-thread only. */
void gsm_link_relay_refence_device(GsmLinkRelay *relay, int device, int keep);
int gsm_link_relay_verify_auth(GsmLinkRelay *relay, int device,
    const char *op_hex, const char *proof_b64);
#endif
