# Self-hosted invitations

The bundled `services/link-enrollment` service provides an HTTPS enrollment API,
an invitation landing page and a local admin CLI. It uses Node 24.15 or later in
the Node 24 release line, with built-in SQLite and no npm dependencies. It does
not require AWS, Cognito, an account with another operator, or a firmware pack.
Run `make enrollment-test` with `node` on PATH to check its tests.

The service starts and supervises **its own relay child**. Do not also start a
second daemon on that port. Directory changes are published atomically and
enrollment succeeds only after the running relay acknowledges them. A lost
response can be retried by the same client without creating another device.
Another claimant cannot reuse the invitation. Invites expire, can be revoked,
and reserve one of the relay's 16 device slots.

## Initialize private state

Build the relay as described in README.md. Create an operator-owned directory
outside the checkout, mode 0700. Run the initializer as the service account,
using a new child directory:

```sh
node services/link-enrollment/init.mjs /var/lib/dct3-link/operator
```

This creates a random 32-byte directory encryption key and a random admin token,
both mode 0600. It prints neither value and refuses to overwrite an existing
directory. The key encrypts device secrets in SQLite; keep a separate protected
copy if you need to recover the directory. Never commit or share these files.

Supply operator configuration through the service environment. Example paths
and reserved domains below must be replaced with your own:

```text
LINK_SITE_ORIGIN=https://link.example.com
LINK_RELAY_HOST=relay.example.com
LINK_RELAY_PORT=4433
LINK_HTTP_PORT=8080
LINK_DATABASE=/var/lib/dct3-link/directory.sqlite3
LINK_DIRECTORY_KEY_FILE=/var/lib/dct3-link/operator/directory-key
LINK_ADMIN_TOKEN_FILE=/var/lib/dct3-link/operator/admin-token
LINK_RELAY_RUNTIME=/run/dct3-link
LINK_RELAY_BIN=/opt/dct3-link-relay/build/dct3_link_relayd
LINK_RELAY_CERT=/etc/dct3-link/relay.crt
LINK_RELAY_KEY=/etc/dct3-link/relay.key
LINK_SMS_DATABASE=/var/lib/dct3-link/messages.sqlite3
LINK_SMS_WORKER=/opt/dct3-link-relay/tools/gsm_link_storage_worker.py
```

All paths above must be absolute. The directory database parent and runtime
directory must be private and owned by the service account. Set the SMS pair
together; omitting both explicitly starts voice-only operation. Directory and
SMS databases must be separate. The relay TLS certificate must cover the relay
hostname; open its UDP port. The enrollment HTTPS certificate covers the site
hostname. Never disable certificate verification on clients.

Start with the configured environment:

```sh
node services/link-enrollment/src/server.mjs
```

For systemd, use an unprivileged service account, `UMask=0077`,
`RuntimeDirectory=dct3-link`, `RuntimeDirectoryMode=0700`, `KillMode=control-group`,
and an operator-owned `EnvironmentFile` containing the settings. Set
`WorkingDirectory=/opt/dct3-link-relay`, the full Node path in `ExecStart`, and
`Restart=on-failure`. Use this service instead of the raw-daemon unit from
DEPLOYMENT.md. SIGTERM stops its relay child. No cloud power controls or remote
administration credentials are installed.

## HTTPS reverse proxy and local administration

The Node listener binds only to `127.0.0.1`. Put an HTTPS reverse proxy in front
of it. Keep the admin routes private; for example, this Caddy configuration
exposes invitation/enrollment routes but denies Internet access to admin APIs:

```caddyfile
link.example.com {
    @admin path /link/api/admin/*
    respond @admin 404
    reverse_proxy 127.0.0.1:8080
}
```

Use your proxy's connection/request limits as well; the API has bounded request
bodies, timeouts, connection counts and a global bootstrap rate limit. Do not
log request bodies, authorization headers or API responses. Invitation tokens
are URL fragments and are not sent when the page loads. The page never redeems
an invitation; the client's terminal join does that.

Run the admin CLI on the server, as the service account. It reads the private
token file; credentials are never command-line arguments:

```sh
export LINK_ADMIN_TOKEN_FILE=/var/lib/dct3-link/operator/admin-token
node services/link-enrollment/admin.mjs invite 700001 'First handset'
node services/link-enrollment/admin.mjs list
node services/link-enrollment/admin.mjs revoke-device DEVICE_ID
node services/link-enrollment/admin.mjs revoke-invite INVITATION_ID
```

Invite creation prints the invitation URL for private sharing. Other commands
do not reveal device secrets. Default invite lifetime is 24 hours; an optional
final argument sets 300–604800 seconds. Keep terminal captures containing invite
URLs private. Admin CLI defaults to local HTTP; a remote `LINK_ADMIN_ORIGIN`
must use HTTPS and have trusted TLS. The bundled administrator authentication
is a random bearer token, not a web login or passkey provider. Keep it local,
or add your own authenticated access layer before exposing administration.

## Joining a handset

Share the printed `https://YOUR_SITE/link/#invite=...` link. Its page explains
how to build the emulator and paste the invitation into:

```sh
python3 tools/gsm_link.py join
python3 tools/gsm_link.py run 3310 gui
```

The helper calls the API on that invitation's origin and saves the relay
address returned by your service. No other operator is contacted. This service
returns `firmware: null`; users supply their own handset/DSP images. The updated
emulator helper permits enrollment without downloading a firmware pack and
reports that images are still needed before launch. No firmware, pinned
private download URL or storage-account integration is included here.

## Recovery

Back up directory SQLite state using SQLite's backup API, not by copying only
the live main file while WAL is active. Keep its encryption key separate from
the database backup. Preserve the SMS database independently; see DEPLOYMENT.md.
Restoring an old directory can roll back revocations and session fences. After
restoring, create an empty private file named `directory.sqlite3.restore-reenroll`
beside that database before starting the service. Startup invalidates previous
devices/invitations and requires fresh enrollment. Do not silently resume old
credentials after rollback. Losing the directory key also requires enrollment
into a new directory; there is no recovery backdoor.
