# Dependency notices

Original relay, wire, storage and test code is released under GPL version 2,
with the additional owner permission in [OPENSSL-EXCEPTION.txt](OPENSSL-EXCEPTION.txt).
This does not replace any upstream licence or grant another author's rights.

| Dependency | Upstream terms | Included notice |
| --- | --- | --- |
| quicly | MIT | `third_party/quicly/LICENSE`; source headers and pinned revision metadata |
| picotls | MIT | Licence text in source headers; `third_party/picotls/README.md` and pinned revision metadata |
| klib | MIT | `third_party/klib/LICENSE` |
| jsmn | MIT | `third_party/jsmn/LICENSE` |
| OpenSSL 3 | Apache-2.0 | Installed by the operator; no library binary or SDK is bundled |

The export retains upstream copyright/licence text. Python uses its standard
library, including SQLite bindings; this repository does not redistribute
Python or SQLite binaries. The emulator CPU/DSP cores and handset images are
not dependencies of this relay source release.
