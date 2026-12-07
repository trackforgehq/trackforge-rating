# Keys

TrackForge's published public signing keys (Ed25519, or Ed25519 with ML-DSA-87), one
file per key named `<fingerprint>.json`, and rotation records under `rotations/`.
Format: [`../spec/keys.md`](../spec/keys.md).

Two keys are published (fingerprints in the file names):

- `c38f1426…` (Ed25519), with its OpenTimestamps proof confirmed in Bitcoin blocks 974596 and
  974600 before the first statement it signed. It signs statements dated up to 6 December 2026.
- `9edc6462…` (Ed25519 and ML-DSA-87), the composite key made from it, which signs from
  7 December 2026. The scheduled rotation `rotations/000001.json` brings it in. The key file
  and the rotation each have their OpenTimestamps proof beside them (`.ots`), confirmed in
  Bitcoin blocks 979049 and 979050 on 6 December 2026, before the first statement the key signs.
