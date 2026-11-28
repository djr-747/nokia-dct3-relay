# Reporting a security issue

Do not put device secrets, enrollment codes, private keys, SMS contents, media
captures or complete deployment databases in public issues. Share a minimal
reproducer with generated test identities and redacted configuration. Use the
repository's private vulnerability reporting facility if it is enabled; if it
is unavailable, first request a private contact channel without disclosing the
vulnerability or credentials in an issue.

## Operator responsibilities

- Keep credential files and TLS private keys outside the checkout, owned by the
  relay service account and inaccessible to other users. The daemon validates
  credential-file ownership and permissions; use mode `0600`.
- Use a certificate appropriate for the relay hostname and distribute device
  credentials privately. Each device needs a separate identity/secret.
- Run the relay with an unprivileged account. Restrict UDP exposure to the
  intended port and keep OpenSSL and the host OS updated.
- Protect durable SMS storage, WAL/SHM companions, backups and reports as user
  data. Expiry from the active store is not a promise of secure erasure from
  filesystem snapshots or backups.
- Leave media capture disabled during ordinary service. When explicitly used,
  obtain participant consent, bound duration/size and protect the output.

The source tree contains no operator identity or deployment state. CI checks
the Git index and archive contents for recognized sensitive material; it does
not replace reviewing the actual changes or prove arbitrary secrets absent.
