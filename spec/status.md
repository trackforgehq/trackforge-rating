# Signed status answers, formats 1 and 2

A rating can be replaced, withdrawn or left past its review date at any time. The live
check answers "is this rating still current?" in plain JSON. That answer proves nothing
afterwards. A counterparty who relied on it needs proof that TrackForge said "current"
at a given moment. A **status attestation** is that proof: a small signed answer, tied
to the caller's own nonce.

The signed answer is given by a status key published in
[`../status-keys/`](../status-keys/).

Schemas: [`status-attestation.schema.json`](status-attestation.schema.json),
[`status-key.schema.json`](status-key.schema.json),
[`status-key-retirement.schema.json`](status-key-retirement.schema.json).

## The status key

The rating key stays offline; it signs statements and nothing else. A separate **status
key** lives on the server and signs status attestations. The rating key vouches for it
in a published record, so a relying party trusts a status key only through a rating key
already published in [`keys/`](../keys/) (see [keys.md](keys.md)).

A status key can sign status attestations only. It is not a `trackforge-signing-key/1`
record, it is not in `keys/`, and no statement may name it as its signing key.

### Status key record

`status-keys/<fingerprint>.json`, canonical JSON:

| Field | Meaning |
|---|---|
| `format` | `"trackforge-status-key/1"` |
| `algorithm` | `"ed25519"` |
| `public_key` | the raw 32-byte public key, standard padded base64 |
| `fingerprint` | SHA-256 of those 32 raw bytes, lowercase hex (64 characters) |
| `holder` | who holds the key (printable ASCII) |
| `valid_from` | first day (UTC) the key may sign |
| `endorsed_by` | fingerprint of a rating signing key published in `keys/` |
| `endorsement` | base64 Ed25519 signature by that rating key over the canonical bytes of this record without `endorsement` |

The rating key must have been in service on `valid_from`. A record is never edited or
deleted once published.

### Retirement record

A status key leaves service by a record at `status-keys/retired/<fingerprint>.json`,
canonical JSON:

| Field | Meaning |
|---|---|
| `format` | `"trackforge-status-key-retirement/1"` |
| `fingerprint` | the status key leaving service |
| `date` | the day (UTC) the retirement takes effect |
| `reason` | `scheduled` or `compromise` |
| `endorsed_by` | fingerprint of a rating signing key published in `keys/` |
| `endorsement` | base64 Ed25519 signature by that rating key over the canonical bytes of this record without `endorsement` |

An attestation whose `checked_at` date is on or after `date` is refused.

## Status attestation

The envelope is

```json
{"attestation": {...}, "signature": "<base64 Ed25519 signature>"}
```

The signature is over the canonical JSON bytes of `attestation`, in the same canonical
form as statements (see [statement.md](statement.md)). The `attestation` holds exactly
these fields:

| Field | Meaning |
|---|---|
| `format` | `"trackforge-status-attestation/1"` |
| `statement_sha256` | hash of the rating statement the answer is about |
| `status` | `current`, `replaced`, `past_review_date` or `withdrawn` |
| `replaced_by` | `{"issue_number", "issue_date"}` of the replacement when `status` is `replaced` and the replacement is known; otherwise `null` |
| `checked_at` | server time in UTC, `YYYY-MM-DDTHH:MM:SSZ` |
| `nonce` | the caller's nonce, returned unchanged |
| `status_key` | fingerprint of the status key that signed |

### Asking for one

Add a `nonce` to the live check: `GET /api/v1/rating/check/<code>?nonce=<nonce>`. The
response is the usual answer with one extra member, `attestation`, holding the envelope.
Without a `nonce` the response is unchanged. A nonce is 16 to 128 characters from
`A-Z a-z 0-9 _ -`.

Choose a fresh random nonce for every check. An attestation proves the status at
`checked_at` only. A relying party should refuse an attestation that does not carry its
own nonce, or that is older than it is willing to accept.

## Checking one

Save the `attestation` member of the response and run

```
python checker/check_rating.py status attestation.json --keys keys --nonce <your nonce> \
    --statement rating-<id>.signed.json [--max-age SECONDS] [--status-keys status-keys]
```

The checker confirms that:

1. the status key is published in `status-keys/` and endorsed by a rating key published
   in `keys/` that was in service when the status key began;
2. the status key was in service and not retired at `checked_at`;
3. the signature verifies;
4. the nonce is the one you gave (with `--nonce`);
5. the answer is no older than `--max-age` seconds (with `--max-age`);
6. `statement_sha256` is the hash of the statement in your file (with `--statement`).

Without `--statement` the checker cannot tell which rating the answer is about: anyone
holding a current rating can get an answer for it with your nonce. So the statement is
part of a full check. The saved file may be laid out in any JSON form (the signature is
over the canonical bytes of `attestation`), but a member name may not appear twice. An
answer whose `checked_at` is more than 60 seconds in the future is refused.

Exit status: 0 every check passed and the status is `current` or `past_review_date`; 1 a
check failed; 3 nothing failed but something could not be checked (no `--nonce` or no
`--statement` given); 4 genuine, but the status is `replaced` or `withdrawn`.

## Format 2: a post-quantum signature beside Ed25519

Format 2 adds an ML-DSA-87 signature (FIPS 204, pure mode) beside Ed25519, under a
**composite status key**. Format 1 is unchanged: the live answer's `attestation`
member stays a format 1 envelope signed by the Ed25519 status key, and a checker
pinned to format 1 keeps working. Format 2 is additive, in a sibling member, and is
given only when TrackForge has made the composite key.

### Composite status key record

`status-keys/<composite fingerprint>.json`, canonical JSON, beside the format 1
record of the same Ed25519 key:

| Field | Meaning |
|---|---|
| `format` | `"trackforge-status-key/2"` |
| `algorithm` | `"ed25519+ml-dsa-87"` |
| `public_key` | the raw 32-byte Ed25519 public key (the same key as in the format 1 record), standard padded base64 |
| `pq_public_key` | the raw 2,592-byte ML-DSA-87 public key, standard padded base64 |
| `fingerprint` | SHA-256 of the 32 raw Ed25519 bytes followed by the 2,592 raw ML-DSA-87 bytes, lowercase hex |
| `holder` | who holds the key (printable ASCII) |
| `valid_from` | first day (UTC) the key may sign |
| `endorsed_by` | fingerprint of a **composite** rating signing key (`trackforge-signing-key/2`) published in `keys/` |
| `endorsement` | base64 Ed25519 signature by that rating key's Ed25519 half |
| `pq_endorsement` | base64 ML-DSA-87 signature by that rating key's ML-DSA-87 half, context `TrackForge status key endorsement` |

Both endorsements cover the same bytes: the canonical bytes of this record **without
`endorsement` and without `pq_endorsement`**. Both must verify. The member set is closed.

A composite record is endorsed by a composite rating key only: a rating key with no
ML-DSA-87 half is refused, because an Ed25519-only endorsement under a composite
fingerprint would let anyone who could break Ed25519 swap the post-quantum half. In the
same way a format 1 status key record endorsed by a composite rating key is refused.

### Composite retirement record

`status-keys/retired/<composite fingerprint>.json`: the format 1 fields with `format`
`"trackforge-status-key-retirement/2"` and one more, `pq_endorsement` (context
`TrackForge status key retirement`). `endorsed_by` is a composite rating key, and both
endorsements cover the canonical bytes of the record without `endorsement` and
`pq_endorsement`. A composite status key is retired by a format 2 record only; a format
1 record does not retire it. The date rule is the one of format 1.

### Format 2 attestation

The live answer, when a nonce is given and TrackForge holds the composite key, has a
second member beside `attestation`:

```json
{"attestation": {...}, "attestation_pq": {"attestation": {...}, "signature": "...", "pq_signature": "..."}}
```

The `attestation_pq` body is the format 1 body with `format`
`"trackforge-status-attestation/2"` and `status_key` the composite fingerprint; it has
the same `checked_at`, `nonce` and answer as `attestation`. `signature` is Ed25519 by
the key's Ed25519 half, and `pq_signature` ML-DSA-87 (context
`TrackForge status attestation`), both over the canonical bytes of the body. The envelope
and the body are closed sets, and both signatures must verify. Without the seed on the
server the answer has no `attestation_pq`, and nothing else changes.

### Checking format 2

```
python checker/check_rating.py status attestation.json --attestation-pq attestation_pq.json \
    --keys keys --nonce <your nonce> --statement rating-<id>.signed.json
```

`attestation_pq.json` holds the response's `attestation_pq` member. The checker runs the
same steps on it: the composite key from `status-keys/`, both endorsements by a
composite rating key in service, retirement, both signatures, the nonce, the age and the
statement; it prints those lines separately, marked `[post-quantum]`, and fails if the two
answers do not say the same thing. `attestation_pq.json` may also be given alone as the
first argument. The checker fails closed on a missing or extra member, a wrong length or
any signature that does not verify. An answer without `attestation_pq` is checked exactly
as in format 1.

ML-DSA-87 contexts (ASCII): `TrackForge status key endorsement`,
`TrackForge status key retirement` and `TrackForge status attestation`.
