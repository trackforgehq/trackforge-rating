# Status keys

Public keys that sign the live check's status answers, one file per key named
`<fingerprint>.json`, and retirement records under `retired/`. Each is endorsed by a
rating signing key published in [`../keys/`](../keys/). Format:
[`../spec/status.md`](../spec/status.md).

Two status keys are published (fingerprints in the file names):

- `fb94fd6b…`, in service from 13 November 2026 and endorsed by rating signing key
  `c38f1426…`. It signs the format 1 answer, `attestation`.
- `561ea3e6…` (format 2: that Ed25519 key with an ML-DSA-87 key), valid from
  7 December 2026 and endorsed by the composite rating key `9edc6462…`. It signs the
  format 2 answer, `attestation_pq`.
