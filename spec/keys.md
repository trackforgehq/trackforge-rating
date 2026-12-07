# Signing keys, formats 1 and 2

Rating statements are signed by James, TrackForge's rating signatory, with a personal
Ed25519 key (format 1) or, from format 2, with that key and an ML-DSA-87 key together.
This directory publishes the public halves only. The private keys never enter this
repository or any TrackForge server.

Schemas: [`key.schema.json`](key.schema.json),
[`key-rotation.schema.json`](key-rotation.schema.json).

## Key files, format 1

`keys/<fingerprint>.json`, canonical JSON:

| Field | Meaning |
|---|---|
| `format` | `"trackforge-signing-key/1"` |
| `algorithm` | `"ed25519"` |
| `public_key` | the raw 32-byte public key, standard padded base64 |
| `fingerprint` | SHA-256 of those 32 raw bytes, lowercase hex (64 characters) |
| `holder` | the signatory's name |
| `valid_from` | first day (UTC) the key may sign |

The **fingerprint** is the key's name everywhere: the file name, the statement's
`signing_key`, and the line printed on the Rating Report's summary page. On paper it may
be printed in groups of four (`3f2a 9c01 …`); the full 64 characters are always shown.

A key file is never edited or deleted once published.

### Key files, format 2: Ed25519 and ML-DSA-87

A key may instead be a **composite key**: an Ed25519 key and an ML-DSA-87 key (FIPS 204)
that sign together. It is published as `keys/<fingerprint>.json`, canonical JSON, and a
statement under it counts only when both signatures verify
([statement.md](statement.md)):

| Field | Meaning |
|---|---|
| `format` | `"trackforge-signing-key/2"` |
| `algorithm` | `"ed25519+ml-dsa-87"` |
| `public_key` | the raw 32-byte Ed25519 public key, standard padded base64 |
| `pq_public_key` | the raw 2,592-byte ML-DSA-87 public key, standard padded base64 |
| `fingerprint` | SHA-256 of the 32 Ed25519 bytes followed by the 2,592 ML-DSA-87 bytes, lowercase hex |
| `holder` | the signatory's name |
| `valid_from` | first day (UTC) the key may sign |

No other member may appear. The composite fingerprint is the key's name everywhere,
including a statement's `signing_key`. The Ed25519 half of a composite key is the same
key as a format 1 key file's, which stays published and keeps its own fingerprint (the
SHA-256 of the 32 Ed25519 bytes alone). A composite key is trusted only through a
rotation record, below.

## Rotation and revocation

A key leaves service only by a rotation record, `keys/rotations/<seq, six digits>.json`,
numbered from `000001.json` without gaps, canonical JSON. Format 1:

| Field | Meaning |
|---|---|
| `format` | `"trackforge-key-rotation/1"` |
| `seq` | matches the file name |
| `date` | the day (UTC) the change takes effect |
| `old_key` | fingerprint of the key leaving service |
| `new_key` | fingerprint of its successor (already published in `keys/`), or `null` |
| `reason` | `scheduled` or `compromise` |
| `signatures` | `{fingerprint: base64 Ed25519 signature}` over the canonical bytes of the record without `signatures` |

Who signs:

- `scheduled`: both the old and the new key. The old key may sign statements dated
  before `date`; from `date` the new key signs.
- `compromise`: the new key (the old key's signature is optional, since it can no longer
  be trusted). A statement signed by the old key and dated on or after `date` is
  refused. One dated earlier cannot be fully checked (exit 3), because whoever holds the
  old key can write any `issue_date`: rely on it only if its OpenTimestamps proof is
  confirmed in a Bitcoin block dated before `date`.
- A rotation with `new_key: null` (revocation with no successor) is signed by the old key.

The first key is trusted because it is published here, on the check page and on every
Rating Report. Each later key is trusted only through the rotation record that names it
as `new_key`, and signs from that record's `date` (or its own `valid_from`, if later).
So exactly one key file in `keys/` is not named as a `new_key` by a rotation record: the
first key. A checker refuses a `keys/` directory in which any other key file is not
introduced by a rotation, in which a rotation's `old_key` is not yet trusted at that
point in the sequence, in which a key is introduced twice, or in which a key leaves
service twice by `scheduled` rotation or is revoked twice. A key retired by a
`scheduled` rotation may later be revoked by a `compromise` rotation. Rotation records
are timestamped with OpenTimestamps like the log heads (`<file>.ots` beside each).

A `compromise` rotation needs only the new key's signature, so its authority comes from
being published in this repository, not from the old key. Compare the first key's
fingerprint with the one printed on your Rating Report, and read any compromise record
against the repository's own history.

### Rotation to a composite key, format 2

`keys/rotations/<seq>.json` with `format` `"trackforge-key-rotation/2"` brings a composite
key in (or takes one out). It has the members of format 1 and one more:

| Field | Meaning |
|---|---|
| `signatures` | as in format 1: `{fingerprint: base64 Ed25519 signature}`. A composite key signs here with its Ed25519 key, under its composite fingerprint |
| `pq_signatures` | `{composite fingerprint: base64 ML-DSA-87 signature}`, one for each composite key in `signatures`, and no others |

Every signature, Ed25519 and ML-DSA-87, is over the canonical bytes of the record
without `signatures` and without `pq_signatures`. The ML-DSA-87 context string is
`TrackForge rating key rotation`. The same rules decide who must sign as for format 1, and a composite key
that signs must sign with both halves. A format 2 record needs at least one composite
signer; a format 1 record cannot have one, so a composite key can enter service only
through a format 2 record. The usual first step is a `scheduled` format 2 rotation from
the Ed25519 key to the composite key made from it: the old key's signature, the composite
key's Ed25519 signature and its ML-DSA-87 signature.

A separate, online **status key** signs the live check's status answers. It is endorsed
by a key published here but is never itself a signing key in this directory: see
[status.md](status.md).

## Creating the key (step 4, James)

The key pair is created by James on his own machine. Only the public half and its
fingerprint come into `keys/`; the private key never enters this repository. The key
file is timestamped with OpenTimestamps before the first statement it signs.
