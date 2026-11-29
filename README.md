# DCT3 Internet Link Relay

The relay connects participating
[Nokia DCT3 emulator](https://github.com/djr-747/nokia-dct3-emulator) clients for Internet
voice calls and SMS. Each emulator runs its own handset and local BTS; the
relay authenticates devices, routes call signalling and encoded speech, and
stores SMS for offline recipients for up to three days.

The relay does not execute handset firmware or emulate the MCU, DSP or radio.
It requires no Nokia firmware, DSP image or firmware download service. An
optional bundled enrollment service provides self-hosted invitations and a
local admin CLI; see [self-hosted enrollment](ENROLLMENT.md).

## Changelog

### 2026-11-29

- Verified a call between two stock 3310 v5.79 emulator clients with
  independent A5/1 radio legs, reciprocal speech and normal release.
- Documented compatibility with clear and A5/1-ciphered emulator radio
  legs over the existing Link protocol.

## Build and test

Requires a C11 compiler, Make, Python 3, pkg-config and OpenSSL development
headers/libraries. The QUIC/TLS source dependencies are included with their
upstream notices. The relay runs without handset firmware.
The enrollment service and its tests additionally require Node 24.15+ in the
Node 24 release line. They use only built-in modules; no npm install is needed.

On Debian/Ubuntu:

```sh
sudo apt-get install build-essential python3 pkg-config libssl-dev
make all test
```

On macOS, with Xcode command-line tools and Homebrew:

```sh
brew install python pkg-config openssl@3
PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig" make all test
```

Wire, relay, enrollment and storage tests passed on Linux.
Local TLS integration with the separately built emulator clients verified bad
credential rejection, reconnect and bidirectional media after relay restart,
and SMS preservation and deferred delivery. The process suite uses client
fixtures. macOS has a CI workflow and remains unverified in the local results.

The standalone suite also covers durable SMS acceptance/result replay across
worker failures and directory changes, plus media-capture access and size/time
bounds. Those checks do not establish deployment capacity or clear binary
redistribution terms by themselves.

## Configuration belongs to the operator

No usable device credentials, TLS private keys, live device directory, SMS
database, call recordings or deployment secrets are distributed in this repo.
Generate a new secret for each device when provisioning your own service.
Clients must trust your TLS certificate and receive their credentials through
a separate private channel.

The credentials file has one device per line:

```text
<extension> <credential-id> <device-id> <64-hex-character-device-secret>
```

The placeholders above are deliberately not a usable configuration. Keep the
real file outside the checkout, restrict access to the relay service account,
and never commit it. The relay requires explicit certificate, key and
credential file paths; there is no bundled default identity.

## Running the daemon

Once built, the daemon accepts explicit operator-owned paths:

```sh
build/dct3_link_relayd \
  --bind 127.0.0.1 --port 4433 \
  --cert /etc/dct3-link/relay.crt \
  --key /etc/dct3-link/relay.key \
  --creds /etc/dct3-link/creds.txt \
  --sms-database /var/lib/dct3-link/messages.sqlite3 \
  --sms-worker tools/gsm_link_storage_worker.py
```

Transport uses QUIC over UDP. For external clients, configure the bind address,
UDP firewall rules, DNS and a certificate suitable for your hostname. Calls
are transient; durable SMS requires the database/worker binding shown above.
Without it, the relay provides voice/media only. Back up persistent SMS state
and protect it as user data.

Media capture is an explicit diagnostic option. Keep it disabled for normal
operation; recordings belong outside the checkout and need the participants'
consent. Review capacity limits and operational tests before exposing an
instance to the Internet; this project does not promise unlimited scale.

See [deployment and operations](DEPLOYMENT.md) for fresh lab credentials,
service configuration, direct client setup, durable storage and compatibility
tests against the separate emulator checkout.

## Emulator compatibility

The emulator's Internet client uses protocol version 1 and ALPN `dct3-link/1`.
The relay supports that version. Capability negotiation
determines whether SMS is available; configuring durable SMS storage is required
for the relay to offer it. Background sleep is not part of this release.

A5/0 and A5/1 are selected in each emulator and run between its handset
and local BTS. The relay carries encoded speech over the same authenticated
QUIC/TLS transport in either mode. The emulator can also serve WAP over
local circuit-switched data on supported handsets. Its WAP gateway runs
on the emulator's network side, outside Link.

The relay includes a self-hosted invitation and enrollment service. See the
[enrollment guide](ENROLLMENT.md) for setup and device provisioning.

## Licence

Original project code is GPLv2 with the owner-granted
[OpenSSL linking exception](OPENSSL-EXCEPTION.txt). Upstream libraries retain
their own terms; see [dependency notices](THIRD-PARTY-NOTICES.md).
