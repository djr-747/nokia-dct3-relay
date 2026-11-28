# Standalone relay deployment

This guide runs the relay you build from this repository. It does not install
cloud admin/invite services, firmware downloads or an emulator. Start with
`make all test` and the dependencies in README.md.

## Device directory and private files

Use a dedicated unprivileged service account. Keep TLS keys, device credentials
and databases outside the checkout. The credentials file must be a regular
file owned by the relay's effective user with mode `0600`; symlinks are rejected.

Each row is `extension credential-id device-id secret-hex`. Extensions contain
digits. Each secret is 32 random bytes represented by 64 hexadecimal characters.
Give each simultaneously running client its own identity. An extension is a
relay route, independent of the handset firmware's stored phone number.

For a local lab, this creates two fresh identities without printing secrets.
Run as the eventual relay user, from a directory outside the repository:

```sh
umask 077
mkdir -p "$HOME/.config/dct3-link-lab"
python3 - "$HOME/.config/dct3-link-lab" <<'PY'
import os, pathlib, secrets, sys
root = pathlib.Path(sys.argv[1])
rows = []
for extension, device in [('700001', 'example-a'), ('700002', 'example-b')]:
    secret = secrets.token_hex(32)
    path = root / (device + '.secret')
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write(secret + '\n')
    rows.append(f'{extension} cred-{device} {device} {secret}\n')
fd = os.open(root / 'creds.txt', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
with os.fdopen(fd, 'w') as stream:
    stream.writelines(rows)
PY
```

The command refuses to overwrite existing files. Transfer each client's secret
through a private channel; do not send the whole directory to every client.
The raw daemon has no HTTP enrollment listener. To use shareable invitations,
run the bundled service described in [ENROLLMENT.md](ENROLLMENT.md) instead of
this direct-provisioning setup.

## TLS and network access

Use a certificate valid for the hostname clients will verify. Clients must
trust its CA and use that hostname as SNI. For a loopback-only test, generate a
temporary certificate with `openssl req -x509`, including `localhost` and
`127.0.0.1` in its subject alternative names, then configure that certificate
as the client's explicit test CA. Do not disable verification to make it connect.

Transport is QUIC over UDP. Open the chosen UDP port, not just TCP. Binding
`127.0.0.1` permits local tests only; use an appropriate external interface for
remote clients. Port 4433 avoids requiring a privileged bind.

## Linux service example

Install the built executable and tools under `/opt/dct3-link-relay`, and provide
operator-owned files under `/etc/dct3-link`. Adjust the paths and bind address.
The example assumes an existing `dct3-link` service account and system Python 3.

```ini
[Unit]
Description=DCT3 Internet handset relay
After=network-online.target
Wants=network-online.target

[Service]
User=dct3-link
Group=dct3-link
WorkingDirectory=/opt/dct3-link-relay
ExecStart=/opt/dct3-link-relay/build/dct3_link_relayd --bind 0.0.0.0 --port 4433 --cert /etc/dct3-link/relay.crt --key /etc/dct3-link/relay.key --creds /etc/dct3-link/creds.txt --sms-database /var/lib/dct3-link/messages.sqlite3 --sms-worker /opt/dct3-link-relay/tools/gsm_link_storage_worker.py
StateDirectory=dct3-link
UMask=0077
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/dct3-link

[Install]
WantedBy=multi-user.target
```

This is a configuration example, not a benchmark or automatic deployment. Size
the host and service limits from your own load measurements. No production
account, domain or cloud resource is configured by the repository.

## Client connection

For the emulator client's direct environment-based launch, use its own checkout:

```sh
GSM_LINK=1 GSM_LINK_HOST=relay.example.org GSM_LINK_PORT=4433 \
GSM_LINK_SNI=relay.example.org GSM_LINK_CA=/secure/operator-ca.pem \
GSM_LINK_DEVICE_ID=example-a GSM_LINK_CRED_ID=cred-example-a \
GSM_LINK_SECRET_FILE=/secure/example-a.secret \
GSM_LINK_SMS_DB=/secure/example-a-sms.sqlite3 \
DSP54_COSIM=1 ./run 3310 gui
```

Use a private SMS journal path per device. The emulator's `gsm_link.py run`
helper sets one automatically for enrolled profiles.

Use real operator paths and user-supplied handset/DSP images. The Internet Link
panel reaching ONLINE and the handset completing local BTS registration are
separate conditions. Wait for both. The handset performs normal dial/answer/
hangup actions; the relay does not auto-answer a real handset.

## Operations and durability

- The relay has room for 16 provisioned devices, 32 connections and eight
  concurrent calls. Unanswered offers expire after 60 seconds and presence
  leases after 90 seconds.
- With no SMS database binding, the daemon offers voice/media only. With the
  storage worker and database, offline SMS is retained for up to 72 hours.
  Expiry and accepted-delivery processing are server operations; an online
  transport session alone is not proof a handset received a message.
- SMS limits include 20 segments per minute and 100 pending messages per
  recipient. The default daily allowance is 1,000 segments.
- Keep the database, WAL/SHM files and backups private. Use SQLite's backup API
  or stop the service for a consistent backup; do not copy only a live main DB
  and assume its WAL was included. A restart ends calls; stored SMS survives.
- SIGTERM/SIGINT stop the daemon. SIGHUP is not a credential reload signal.
  For a basic deployment, replace credentials and restart in a maintenance slot.
  The optional `--managed-status FILE` mode polls credential generations: use a
  leading `# generation N` line and atomically replace the file with a strictly
  larger generation. Preserve ownership/mode and stable device identifiers.
- Media capture is opt-in. Keep it disabled for normal service. If used, supply
  an explicit pair, duration and size bound, protect the output, and obtain
  participant consent. SIGUSR1 stops an active capture; it does not reload TLS.
- TLS setup failures, unreadable/incorrectly owned credentials and an occupied
  bind port can prevent the listening message. Check those before client setup.
  For remote failures, check UDP reachability, SNI/CA trust and the device's
  credential identifiers. Do not paste private keys or secrets into issues.

## Compatibility tests with the separate emulator source

The emulator repository contains a labelled scripted BTS/client fixture using
the production worker. Build `build/dct3_link_sms_peer` there, then run:

```sh
python3 tests/test_link_sms_peer.py \
  --peer build/dct3_link_sms_peer \
  --relay /path/to/relay/build/dct3_link_relayd \
  --relay-worker /path/to/relay/tools/gsm_link_storage_worker.py
```

The test creates ephemeral credentials/TLS keys and bounded temporary evidence.
It checks protocol/storage behavior with a scripted counterpart and explicitly
does not claim real handset receipt. Firmware-driven call/media/SMS acceptance
is a separate test tier requiring user-owned images.
