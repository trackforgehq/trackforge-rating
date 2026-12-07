#!/usr/bin/env python3
"""Check a TrackForge rating statement: signature, log entry, timestamp.

Lookups only. This program does not recompute a rating, does not read the rule
book and does not judge whether the rated rows are true. It answers three
questions about a signed rating statement:

1. Was it signed by a published TrackForge signing key that was valid on the
   issue date?
2. Is its hash in the public log, is the log's chain of hashes intact, and is
   the statement still current (not replaced or withdrawn)?
3. Does the OpenTimestamps proof belong to this exact file, and does Bitcoin
   confirm it? The checker follows the proof itself and asks two public block
   explorers (blockstream.info and mempool.space) for the block it reaches;
   only the block's height is sent. No OpenTimestamps client or Bitcoin node
   is needed.

Usage::

    python check_rating.py statement SIGNED.json --keys keys/ --log log/entries.jsonl
    python check_rating.py log log/entries.jsonl --head log/heads/000003.json
    python check_rating.py rule-book rule-book/v2.8.json
    python check_rating.py status ATTESTATION.json --keys keys/ --nonce YOUR_NONCE \
        --statement SIGNED.json [--max-age SECONDS] [--status-keys status-keys/]

Exit codes: 0 genuine, current and fully checked; 1 a check failed;
3 nothing failed but something could not be checked (no log given, no block
explorer reachable, timestamp still pending, a key revoked for compromise with
no confirmed timestamp, no nonce or no statement given to ``status``); 4 genuine but
replaced or withdrawn.

``status`` checks a saved signed answer from the live check (the
``attestation`` member of its response): see ``../spec/status.md``.

The formats are specified in ``../spec/``. Requires Python 3.11+ and the
``cryptography`` package pinned in ``requirements.txt``. To ask
only your own node, pass ``--bitcoin-explorer`` with its Esplora address.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import datetime as dt
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

STATEMENT_FORMAT = "trackforge-rating-statement/1"
SIGNED_FORMAT = "trackforge-signed-rating-statement/1"
LOG_FORMAT = "trackforge-rating-log/1"
HEAD_FORMAT = "trackforge-rating-log-head/1"
KEY_FORMAT = "trackforge-signing-key/1"
ROTATION_FORMAT = "trackforge-key-rotation/1"
# Format 2 adds an ML-DSA-87 signature beside Ed25519 (spec/keys.md, statement.md).
SIGNED_FORMAT_2 = "trackforge-signed-rating-statement/2"
KEY_FORMAT_2 = "trackforge-signing-key/2"
ROTATION_FORMAT_2 = "trackforge-key-rotation/2"
COMPOSITE = "ed25519+ml-dsa-87"
ML_DSA_KEY_LENGTH, ML_DSA_SIGNATURE_LENGTH = 2592, 4627
STATEMENT_CONTEXT = b"TrackForge rating statement"
ROTATION_CONTEXT = b"TrackForge rating key rotation"
ATTESTATION_FORMAT = "trackforge-status-attestation/1"
STATUS_KEY_FORMAT = "trackforge-status-key/1"
RETIREMENT_FORMAT = "trackforge-status-key-retirement/1"
# Format 2 of the status records adds an ML-DSA-87 half (spec/status.md, "Format 2").
ATTESTATION_FORMAT_2 = "trackforge-status-attestation/2"
STATUS_KEY_FORMAT_2 = "trackforge-status-key/2"
RETIREMENT_FORMAT_2 = "trackforge-status-key-retirement/2"
STATUS_KEY_CONTEXT = b"TrackForge status key endorsement"
RETIREMENT_CONTEXT = b"TrackForge status key retirement"
ATTESTATION_CONTEXT = b"TrackForge status attestation"
ATTESTATION_STATUSES = ("current", "replaced", "past_review_date", "withdrawn")

LETTERS = ("AAA", "AA", "A", "BBB", "BB", "B", "CCC", "CC", "C", "D")
LOG_KINDS = ("issue", "replace", "withdraw")
ROTATION_REASONS = ("scheduled", "compromise")

HEX64 = re.compile(r"^[0-9a-f]{64}$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
CATALOGUE_REF = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
RULE_BOOK_VERSION = re.compile(r"^v[0-9]+\.[0-9]+$")
DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
PRINTABLE_ASCII = re.compile(r"^[\x20-\x7e]*$")
NONCE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
CHECKED_AT = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")

# OpenTimestamps detached proof: magic, major version 1, then the file-hash
# operation tag (0x08 = SHA-256) and the 32-byte digest of the stamped file.
OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_VERSION = b"\x01"
OTS_SHA256 = b"\x08"


class FormatError(ValueError):
    """A document does not follow its specification."""


# ---------------------------------------------------------------------------
# Canonical JSON and hashing
# ---------------------------------------------------------------------------


def canonical_json(value: Any) -> str:
    """The canonical form every TrackForge document is hashed and signed in.

    Byte for byte the rule-book engine's own ``canonical_json``: keys sorted,
    no whitespace, non-ASCII escaped. Documents in these formats hold only
    printable-ASCII strings, integers and null, so the bytes also equal
    RFC 8785 (JSON Canonicalization Scheme) output.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def canonical_bytes(value: Any) -> bytes:
    return canonical_json(value).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def statement_sha256(statement: dict[str, Any]) -> str:
    """The statement's identity: SHA-256 of its canonical JSON bytes."""
    return sha256_hex(canonical_bytes(statement))


def entry_sha256(entry: dict[str, Any]) -> str:
    return sha256_hex(canonical_bytes(entry))


def key_fingerprint(raw_public_key: bytes) -> str:
    """SHA-256 of the raw 32-byte Ed25519 public key, lowercase hex."""
    return sha256_hex(raw_public_key)


MAX_INT = 2**53 - 1  # the largest integer every JSON reader holds exactly


def _int(text: str) -> int:
    if len(text.lstrip("-")) > 16 or abs(int(text)) > MAX_INT:
        raise FormatError(f"number {text[:20]} is outside -(2^53-1) to 2^53-1")
    return int(text)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise FormatError("a member name appears twice in one object")
    return doc


def parse_json(data: bytes, what: str) -> dict[str, Any]:
    """Parse one JSON object: UTF-8, no repeated member names, no number beyond
    2^53-1, nesting shallow enough to read (a deeper file is refused, not a crash)."""
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_int=_int)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        detail = "nested too deeply" if isinstance(exc, RecursionError) else exc
        raise FormatError(f"{what}: not valid JSON ({detail})") from exc
    except FormatError as exc:
        raise FormatError(f"{what}: {exc}") from exc
    if not isinstance(value, dict):
        raise FormatError(f"{what}: not a JSON object")
    return value


def load_canonical(data: bytes, what: str) -> dict[str, Any]:
    """Parse a document and insist it is stored in canonical form."""
    value = parse_json(data, what)
    canonical = canonical_bytes(value)
    if data not in (canonical, canonical + b"\n"):
        raise FormatError(f"{what}: not stored in canonical JSON form")
    return value


# ---------------------------------------------------------------------------
# Field checks
# ---------------------------------------------------------------------------


def _date(value: Any, name: str) -> dt.date:
    if not isinstance(value, str) or not DATE.fullmatch(value):
        raise FormatError(f"{name} must be a YYYY-MM-DD date")
    try:
        return dt.date.fromisoformat(value)
    except ValueError as exc:
        raise FormatError(f"{name} is not a real date") from exc


def _hex64(value: Any, name: str, *, nullable: bool = False) -> None:
    if value is None and nullable:
        return
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise FormatError(f"{name} must be 64 lowercase hex characters")


def _exact_keys(doc: dict[str, Any], required: set[str], what: str) -> None:
    missing = required - doc.keys()
    extra = doc.keys() - required
    if missing or extra:
        raise FormatError(f"{what}: missing {sorted(missing)}, unexpected {sorted(extra)}")


def _ascii_strings(value: Any, what: str) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            _ascii_strings(key, what)
            _ascii_strings(item, what)
    elif isinstance(value, list):
        for item in value:
            _ascii_strings(item, what)
    elif isinstance(value, str):
        if not PRINTABLE_ASCII.fullmatch(value):
            raise FormatError(f"{what}: strings must be printable ASCII")
    elif isinstance(value, float):
        raise FormatError(f"{what}: numbers must be integers")


def _positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise FormatError(f"{name} must be a positive integer")
    return value


STATEMENT_KEYS = {
    "format",
    "rating_id",
    "catalogue_ref",
    "issue_number",
    "issue_date",
    "review_date",
    "letter",
    "tuple_hash",
    "rule_book",
    "proof_pack_sha256",
    "previous_statement_sha256",
    "signing_key",
}


def validate_statement(st: Any) -> dict[str, Any]:
    if not isinstance(st, dict):
        raise FormatError("statement: not a JSON object")
    _exact_keys(st, STATEMENT_KEYS, "statement")
    _ascii_strings(st, "statement")
    if st["format"] != STATEMENT_FORMAT:
        raise FormatError(f"statement: format must be {STATEMENT_FORMAT!r}")
    if not isinstance(st["rating_id"], str) or not UUID.fullmatch(st["rating_id"]):
        raise FormatError("rating_id must be a lowercase UUID")
    if not isinstance(st["catalogue_ref"], str) or not CATALOGUE_REF.fullmatch(st["catalogue_ref"]):
        raise FormatError("catalogue_ref must be an opaque lowercase identifier")
    issue_number = _positive_int(st["issue_number"], "issue_number")
    issued = _date(st["issue_date"], "issue_date")
    review = _date(st["review_date"], "review_date")
    if review <= issued:
        raise FormatError("review_date must fall after issue_date")
    if st["letter"] not in LETTERS:
        raise FormatError(f"letter must be one of {', '.join(LETTERS)}")
    _hex64(st["tuple_hash"], "tuple_hash")
    rule_book = st["rule_book"]
    if not isinstance(rule_book, dict):
        raise FormatError("rule_book must be an object")
    _exact_keys(rule_book, {"version", "sha256"}, "rule_book")
    if not isinstance(rule_book["version"], str) or not RULE_BOOK_VERSION.fullmatch(
        rule_book["version"]
    ):
        raise FormatError("rule_book.version must look like v2.4")
    _hex64(rule_book["sha256"], "rule_book.sha256")
    _hex64(st["proof_pack_sha256"], "proof_pack_sha256")
    _hex64(st["previous_statement_sha256"], "previous_statement_sha256", nullable=True)
    if (issue_number == 1) != (st["previous_statement_sha256"] is None):
        raise FormatError("previous_statement_sha256 is null exactly when issue_number is 1")
    _hex64(st["signing_key"], "signing_key")
    return st


def validate_signed(doc: dict[str, Any]) -> tuple[dict[str, Any], bytes, bytes | None]:
    """The statement, its Ed25519 signature and, in a format-2 file, its ML-DSA-87
    signature (which a format-1 file must not have and a format-2 file must)."""
    pq = doc.get("format") == SIGNED_FORMAT_2
    _exact_keys(
        doc,
        {"format", "statement", "signature"} | ({"pq_signature"} if pq else set()),
        "signed statement",
    )
    if doc["format"] != SIGNED_FORMAT and not pq:
        raise FormatError(
            f"signed statement: format must be {SIGNED_FORMAT!r} or {SIGNED_FORMAT_2!r}"
        )
    statement = validate_statement(doc["statement"])
    signature = _b64(doc["signature"], "signature", 64)
    pq_signature = (
        _b64(doc["pq_signature"], "pq_signature", ML_DSA_SIGNATURE_LENGTH) if pq else None
    )
    return statement, signature, pq_signature


def _b64(value: Any, name: str, length: int) -> bytes:
    if not isinstance(value, str):
        raise FormatError(f"{name} must be base64 text")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise FormatError(f"{name} is not valid base64") from exc
    if len(raw) != length or base64.b64encode(raw).decode("ascii") != value:
        raise FormatError(f"{name} must be {length} bytes in standard padded base64")
    return raw


def validate_entry(entry: dict[str, Any]) -> None:
    kind = entry.get("kind")
    required = {"format", "seq", "date", "kind", "statement_sha256", "prev_entry_sha256"}
    if kind == "replace":
        required |= {"replaces_statement_sha256"}
    _exact_keys(entry, required, f"log entry {entry.get('seq')!r}")
    if entry["format"] != LOG_FORMAT:
        raise FormatError(f"log entry: format must be {LOG_FORMAT!r}")
    if kind not in LOG_KINDS:
        raise FormatError(f"log entry kind must be one of {', '.join(LOG_KINDS)}")
    _positive_int(entry["seq"], "seq")
    _date(entry["date"], "date")
    _hex64(entry["statement_sha256"], "statement_sha256")
    _hex64(entry["prev_entry_sha256"], "prev_entry_sha256", nullable=True)
    if kind == "replace":
        _hex64(entry["replaces_statement_sha256"], "replaces_statement_sha256")


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------


@dataclass
class SigningKey:
    fingerprint: str
    public_key: Ed25519PublicKey
    holder: str
    valid_from: dt.date
    valid_until: dt.date | None = None  # set by a scheduled rotation
    revoked_from: dt.date | None = None  # set by a compromise rotation
    pq_public_key: bytes | None = None  # the ML-DSA-87 half of a format-2 (composite) key


KEY_FIELDS = {"format", "algorithm", "public_key", "fingerprint", "holder", "valid_from"}


def _key_record(
    data: bytes,
    filename: str,
    key_format: str,
    extra: set[str] = frozenset(),
    composite: bool = False,
) -> tuple[dict[str, Any], Ed25519PublicKey, dt.date]:
    """The checks a signing key and a status key share: fields, format, the
    fingerprint against the key and the file name, a named holder. A composite
    (format 2) key also holds an ML-DSA-87 key, and its fingerprint covers both."""
    doc = load_canonical(data, filename)
    _exact_keys(doc, KEY_FIELDS | extra | ({"pq_public_key"} if composite else set()), filename)
    _ascii_strings(doc, filename)
    algorithm = COMPOSITE if composite else "ed25519"
    if doc["format"] != key_format or doc["algorithm"] != algorithm:
        raise FormatError(f"{filename}: not a {key_format} {algorithm} key")
    raw = _b64(doc["public_key"], "public_key", 32)
    pq = _b64(doc["pq_public_key"], "pq_public_key", ML_DSA_KEY_LENGTH) if composite else b""
    if key_fingerprint(raw + pq) != doc["fingerprint"]:
        raise FormatError(f"{filename}: fingerprint does not match the public key")
    if filename != f"{doc['fingerprint']}.json":
        raise FormatError(f"{filename}: key files are named <fingerprint>.json")
    if not isinstance(doc["holder"], str) or not doc["holder"]:
        raise FormatError(f"{filename}: holder must be named")
    return doc, Ed25519PublicKey.from_public_bytes(raw), _date(doc["valid_from"], "valid_from")


def load_key(data: bytes, filename: str) -> SigningKey:
    composite = load_canonical(data, filename).get("format") == KEY_FORMAT_2
    key_format = KEY_FORMAT_2 if composite else KEY_FORMAT
    doc, public_key, valid_from = _key_record(data, filename, key_format, composite=composite)
    pq = base64.b64decode(doc["pq_public_key"]) if composite else None
    return SigningKey(doc["fingerprint"], public_key, doc["holder"], valid_from, pq_public_key=pq)


def _verify(key: SigningKey | StatusKey, signature: bytes, message: bytes) -> bool:
    """The Ed25519 signature of ``key`` (of a composite key, its Ed25519 half)."""
    try:
        key.public_key.verify(signature, message)
    except InvalidSignature:
        return False
    return True


def _verify_pq(
    key: SigningKey | StatusKey, signature: bytes | None, message: bytes, context: bytes
) -> bool:
    """The ML-DSA-87 signature of a composite key. A key with no ML-DSA-87 half
    needs no such signature, and has none; a composite key cannot do without."""
    if key.pq_public_key is None or signature is None:
        return key.pq_public_key is None and signature is None
    try:
        mldsa.MLDSA87PublicKey.from_public_bytes(key.pq_public_key).verify(
            signature, message, context
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def load_keyring(keys_dir: Path) -> dict[str, SigningKey]:
    """The trusted signing keys: ``keys/<fingerprint>.json`` with
    ``keys/rotations/*.json`` applied in order.

    Exactly one published key is not introduced by a rotation record: the first
    key, trusted because it is published. Every other key is trusted only
    through the rotation that names it as ``new_key``, from that rotation's
    date. A key file that no rotation introduces is refused (spec/keys.md).
    """
    published: dict[str, SigningKey] = {}
    for path in sorted(keys_dir.glob("*.json")):
        key = load_key(path.read_bytes(), path.name)
        published[key.fingerprint] = key
    rotations = [
        _rotation(path, seq)
        for seq, path in enumerate(sorted((keys_dir / "rotations").glob("*.json")), start=1)
    ]
    introduced = {doc["new_key"] for doc, _ in rotations if doc["new_key"] is not None}
    first = [fp for fp in published if fp not in introduced]
    if len(first) != 1:
        raise FormatError(
            f"keys: {len(first)} published keys are not introduced by a rotation record; "
            "exactly one (the first key) may be"
        )
    keys = {first[0]: published[first[0]]}
    for doc, path in rotations:
        _apply_rotation(doc, path.name, keys, published)
    return keys


def _rotation(path: Path, expected_seq: int) -> tuple[dict[str, Any], Path]:
    doc = load_canonical(path.read_bytes(), path.name)
    members = {"format", "seq", "date", "old_key", "new_key", "reason", "signatures"}
    _exact_keys(
        doc,
        members | ({"pq_signatures"} if doc.get("format") == ROTATION_FORMAT_2 else set()),
        path.name,
    )
    if (
        doc["format"] not in (ROTATION_FORMAT, ROTATION_FORMAT_2)
        or doc["reason"] not in ROTATION_REASONS
    ):
        raise FormatError(
            f"{path.name}: not a valid {ROTATION_FORMAT} or {ROTATION_FORMAT_2} record"
        )
    if _positive_int(doc["seq"], "seq") != expected_seq or path.name != f"{expected_seq:06d}.json":
        raise FormatError(f"{path.name}: rotations are numbered 000001.json upwards")
    _date(doc["date"], "date")
    _hex64(doc["old_key"], "old_key")
    _hex64(doc["new_key"], "new_key", nullable=True)
    return doc, path


def _check_rotation_signatures(
    name: str,
    doc: dict[str, Any],
    old: SigningKey,
    new: SigningKey | None,
    published: dict[str, SigningKey],
) -> None:
    """Who signed a rotation, and that every signature verifies. A composite key
    signs with both halves: Ed25519 in ``signatures``, ML-DSA-87 in
    ``pq_signatures`` (format 2). Format 2 needs a composite signer; format 1
    cannot have one."""
    signatures = doc["signatures"]
    if not isinstance(signatures, dict):
        raise FormatError(f"{name}: signatures must be an object")
    body = canonical_bytes(
        {k: v for k, v in doc.items() if k not in ("signatures", "pq_signatures")}
    )
    # The new key always signs; the old key signs a scheduled rotation (and a
    # revocation with no successor). A compromised old key's signature is optional.
    allowed = {old.fingerprint} | ({new.fingerprint} if new else set())
    required = {new.fingerprint} if new else set()
    if doc["reason"] == "scheduled" or new is None:
        required.add(old.fingerprint)
    if not required <= signatures.keys() <= allowed:
        raise FormatError(f"{name}: needs signatures from {sorted(required)}")
    for fingerprint, sig in signatures.items():
        if not _verify(published[fingerprint], _b64(sig, "signature", 64), body):
            raise FormatError(f"{name}: bad signature by {fingerprint[:16]}")
    pq_signatures = doc.get("pq_signatures", {})
    composite = {fp for fp in signatures if published[fp].pq_public_key is not None}
    if (
        not isinstance(pq_signatures, dict)
        or pq_signatures.keys() != composite
        or (doc["format"] == ROTATION_FORMAT_2 and not composite)
    ):
        raise FormatError(
            f"{name}: pq_signatures must be the composite signers', and only format 2 has them"
        )
    for fingerprint, sig in pq_signatures.items():
        pq_sig = _b64(sig, "pq signature", ML_DSA_SIGNATURE_LENGTH)
        if not _verify_pq(published[fingerprint], pq_sig, body, ROTATION_CONTEXT):
            raise FormatError(f"{name}: bad ML-DSA-87 signature by {fingerprint[:16]}")


def _apply_rotation(
    doc: dict[str, Any],
    name: str,
    keys: dict[str, SigningKey],
    published: dict[str, SigningKey],
) -> None:
    """Check one rotation against the keys trusted so far, then apply it."""
    when = _date(doc["date"], "date")
    if doc["old_key"] == doc["new_key"]:
        raise FormatError(f"{name}: a key cannot succeed itself")
    if doc["old_key"] not in published or (
        doc["new_key"] is not None and doc["new_key"] not in published
    ):
        raise FormatError(f"{name}: names a key that is not published")
    old = keys.get(doc["old_key"])
    if old is None:
        raise FormatError(f"{name}: old_key is not trusted at this point in the rotations")
    if doc["new_key"] in keys:
        raise FormatError(f"{name}: new_key was already introduced")
    new = published[doc["new_key"]] if doc["new_key"] is not None else None
    if doc["reason"] == "scheduled" and (old.valid_until or old.revoked_from):
        raise FormatError(f"{name}: the old key has already left service")
    if doc["reason"] == "compromise" and old.revoked_from:
        raise FormatError(f"{name}: the old key is already revoked")
    if when < old.valid_from:
        raise FormatError(f"{name}: dated before the old key entered service")
    _check_rotation_signatures(name, doc, old, new, published)
    if doc["reason"] == "scheduled":
        old.valid_until = when
    else:
        old.revoked_from = when
    if new is not None:
        # A key brought in by a rotation signs from the rotation's date, not before.
        new.valid_from = max(new.valid_from, when)
        keys[new.fingerprint] = new


# ---------------------------------------------------------------------------
# Log
# ---------------------------------------------------------------------------


@dataclass
class LogState:
    entries: list[dict[str, Any]] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    # statement hash -> ("current" | "replaced" | "withdrawn", seq of the change)
    status: dict[str, tuple[str, int]] = field(default_factory=dict)
    replaced_by: dict[str, str] = field(default_factory=dict)
    issued_at: dict[str, int] = field(default_factory=dict)


def read_log(data: bytes) -> LogState:
    """Check every entry and the chain, and work out each statement's status."""
    state = LogState()
    previous_hash: str | None = None
    previous_date: dt.date | None = None
    if not data:
        raise FormatError("the log is empty")
    if not data.endswith(b"\n"):
        raise FormatError("every log line ends with a newline, the last one too")
    lines = data[:-1].split(b"\n")
    for number, line in enumerate(lines, start=1):
        entry = load_canonical(line, f"log line {number}")
        validate_entry(entry)
        if entry["seq"] != number:
            raise FormatError(f"log line {number}: seq is {entry['seq']}, expected {number}")
        if entry["prev_entry_sha256"] != previous_hash:
            raise FormatError(f"log entry {number}: chain broken (prev_entry_sha256 mismatch)")
        when = _date(entry["date"], "date")
        if previous_date is not None and when < previous_date:
            raise FormatError(f"log entry {number}: date goes backwards")
        subject = entry["statement_sha256"]
        kind = entry["kind"]
        if kind in ("issue", "replace"):
            if subject in state.status:
                raise FormatError(f"log entry {number}: statement already logged")
            if kind == "replace":
                old = entry["replaces_statement_sha256"]
                if state.status.get(old, ("",))[0] != "current":
                    raise FormatError(
                        f"log entry {number}: replaces a statement that is not current"
                    )
                state.status[old] = ("replaced", number)
                state.replaced_by[old] = subject
            state.status[subject] = ("current", number)
            state.issued_at[subject] = number
        else:  # withdraw
            if state.status.get(subject, ("",))[0] != "current":
                raise FormatError(f"log entry {number}: withdraws a statement that is not current")
            state.status[subject] = ("withdrawn", number)
        previous_hash = entry_sha256(entry)
        previous_date = when
        state.entries.append(entry)
        state.hashes.append(previous_hash)
    return state


def check_head(head_data: bytes, filename: str, state: LogState) -> dict[str, Any]:
    head = load_canonical(head_data, filename)
    _exact_keys(head, {"format", "seq", "entry_sha256"}, filename)
    if head["format"] != HEAD_FORMAT:
        raise FormatError(f"{filename}: format must be {HEAD_FORMAT!r}")
    seq = _positive_int(head["seq"], "seq")
    if filename != f"{seq:06d}.json":
        raise FormatError(f"{filename}: head files are named <seq, six digits>.json")
    if seq > len(state.hashes) or state.hashes[seq - 1] != head["entry_sha256"]:
        raise FormatError(f"{filename}: does not match log entry {seq}")
    return head


# ---------------------------------------------------------------------------
# OpenTimestamps
# ---------------------------------------------------------------------------
#
# The checker follows the proof itself, from the file's SHA-256 to the merkle
# root of the Bitcoin block it reaches, then asks public block explorers what
# that block's merkle root is. No OpenTimestamps client and no Bitcoin node.

OTS_BITCOIN = bytes.fromhex("0588960d73d71901")
OTS_PENDING = bytes.fromhex("83dfe30d2ef90c8e")
_OTS_HASHES = {0x08: "sha256", 0x02: "sha1", 0x03: "ripemd160"}
_OTS_OPS = (0xF0, 0xF1, 0xF2, 0xF3, 0x67, *_OTS_HASHES)
_OTS_LIMIT = 4096  # the longest operand, message or attestation accepted
_OTS_DEPTH = 256
#: The most Bitcoin blocks asked about for one proof; a genuine proof reaches one or two.
_OTS_BLOCKS = 10

#: Block explorers run by unconnected operators, both serving the Esplora API.
#: Each is sent only a block height, and every one that answers must agree.
EXPLORERS = ("https://blockstream.info/api", "https://mempool.space/api")
#: No Bitcoin block is older than 3 January 2009.
_FIRST_BLOCK = 1230940800
_THIS_COMPUTER = ("localhost", "127.0.0.1", "::1")


def ots_stamped_digest(proof: bytes) -> str:
    """The SHA-256 digest an OpenTimestamps proof was made for."""
    header = OTS_MAGIC + OTS_VERSION + OTS_SHA256
    if not proof.startswith(header) or len(proof) < len(header) + 32:
        raise FormatError("not an OpenTimestamps SHA-256 file proof")
    return proof[len(header) : len(header) + 32].hex()


@dataclass(frozen=True)
class BitcoinAttestation:
    height: int
    merkle_root: str  # as block explorers print it


@dataclass
class OtsProof:
    bitcoin: list[BitcoinAttestation] = field(default_factory=list)
    pending: list[str] = field(default_factory=list)


class _ProofReader:
    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.data, self.pos = data, pos

    def take(self, count: int) -> bytes:
        if self.pos + count > len(self.data):
            raise FormatError("the timestamp proof is cut short")
        chunk = self.data[self.pos : self.pos + count]
        self.pos += count
        return chunk

    def varuint(self) -> int:
        value = 0
        for shift in range(0, 63, 7):
            b = self.take(1)[0]
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                return value
        raise FormatError("a number in the timestamp proof is too long")

    def varbytes(self) -> bytes:
        length = self.varuint()
        if length > _OTS_LIMIT:
            raise FormatError("a field in the timestamp proof is too long")
        return self.take(length)

    def peek(self) -> int | None:
        return self.data[self.pos] if self.pos < len(self.data) else None


def _ots_apply(tag: int, msg: bytes | None, operand: bytes) -> bytes | None:
    """The message after one operation; None once the path cannot be followed
    (keccak256 is not in hashlib, and some builds lack ripemd160)."""
    if msg is None or tag == 0x67:
        return None
    if tag == 0xF0:
        result = msg + operand
    elif tag == 0xF1:
        result = operand + msg
    elif tag == 0xF2:
        result = msg[::-1]
    elif tag == 0xF3:
        result = msg.hex().encode("ascii")
    else:
        try:
            result = hashlib.new(_OTS_HASHES[tag], msg).digest()
        except ValueError:
            return None
    if len(result) > _OTS_LIMIT:
        raise FormatError("the timestamp proof builds a message that is too long")
    return result


def _ots_attestation(reader: _ProofReader, msg: bytes | None, out: OtsProof) -> None:
    tag = reader.take(8)
    payload = _ProofReader(reader.varbytes())
    if tag == OTS_PENDING:
        try:
            out.pending.append(payload.varbytes().decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise FormatError("a calendar address in the timestamp proof is not text") from exc
    elif tag == OTS_BITCOIN:
        height = payload.varuint()
        if msg is not None and len(msg) == 32:
            out.bitcoin.append(BitcoinAttestation(height, msg[::-1].hex()))
    else:
        return  # another chain's attestation: not read
    if payload.peek() is not None:
        raise FormatError("an attestation in the timestamp proof has extra bytes")


def _ots_step(reader: _ProofReader, msg: bytes | None, depth: int, out: OtsProof) -> None:
    tag = reader.take(1)[0]
    if tag == 0x00:
        _ots_attestation(reader, msg, out)
        return
    if tag not in _OTS_OPS:
        raise FormatError(f"the timestamp proof has an unknown operation {tag:#04x}")
    operand = reader.varbytes() if tag in (0xF0, 0xF1) else b""
    _ots_tree(reader, _ots_apply(tag, msg, operand), depth + 1, out)


def _ots_tree(reader: _ProofReader, msg: bytes | None, depth: int, out: OtsProof) -> None:
    if depth > _OTS_DEPTH:
        raise FormatError("the timestamp proof is nested too deeply")
    while reader.peek() == 0xFF:  # a fork: this branch, then the rest
        reader.take(1)
        _ots_step(reader, msg, depth, out)
    _ots_step(reader, msg, depth, out)


def read_ots_proof(proof: bytes) -> OtsProof:
    """The Bitcoin blocks a proof reaches, with the merkle root each must have,
    and the calendars it still waits on. Raises ``FormatError`` when malformed."""
    digest = bytes.fromhex(ots_stamped_digest(proof))
    reader = _ProofReader(proof, len(OTS_MAGIC + OTS_VERSION + OTS_SHA256) + 32)
    out = OtsProof()
    _ots_tree(reader, digest, 0, out)
    if reader.peek() is not None:
        raise FormatError("the timestamp proof has bytes after its end")
    return out


class ExplorerError(Exception):
    """A block explorer could not be asked, or its answer could not be used."""


def explorer_url(url: str) -> str:
    """``https`` anywhere; plain ``http`` only to this computer (your own node)."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in _THIS_COMPUTER):
        return url.rstrip("/")
    raise argparse.ArgumentTypeError(
        "a block explorer address must start with https (plain http only for this computer)"
    )


class _ExplorerRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, *rest: Any) -> Any:
        newurl = str(rest[-1])  # (fp, code, msg, headers, newurl)
        try:
            explorer_url(newurl)
        except argparse.ArgumentTypeError as exc:
            raise ExplorerError("it redirected to a plain http address") from exc
        if urllib.parse.urlsplit(newurl).scheme != req.type:
            raise ExplorerError("it redirected to another kind of address")
        return super().redirect_request(req, *rest)


def _explorer_get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "trackforge-check-rating"})  # noqa: S310 - https or this computer, see explorer_url
    with urllib.request.build_opener(_ExplorerRedirect).open(request, timeout=20) as reply:
        body: bytes = reply.read(1_000_000)
    return body


def fetch_block(explorer: str, height: int) -> tuple[str, int]:
    """The merkle root (as explorers print it) and Unix time of Bitcoin block
    ``height``, from an Esplora API. Raises ``ExplorerError`` saying why not."""
    try:
        block_hash = _explorer_get(f"{explorer}/block-height/{height}").decode("ascii").strip()
        if not HEX64.fullmatch(block_hash):
            raise ExplorerError("it did not answer with a block hash")
        info = json.loads(_explorer_get(f"{explorer}/block/{block_hash}"))
        root, when = info["merkle_root"], info["timestamp"]
    except ExplorerError:
        raise
    except (urllib.error.URLError, OSError) as exc:
        raise ExplorerError(f"it could not be reached ({exc})") from exc
    except (ValueError, KeyError, TypeError) as exc:  # includes bad JSON and non-ASCII
        raise ExplorerError("its answer was not what was expected") from exc
    if not isinstance(root, str) or not HEX64.fullmatch(root.lower()) or type(when) is not int:
        raise ExplorerError("its answer was not what was expected")
    if not _FIRST_BLOCK <= when <= time.time() + 7200:
        raise ExplorerError("it gave a block time no Bitcoin block can have")
    return root.lower(), when


def moment(unix: int) -> str:
    return dt.datetime.fromtimestamp(unix, dt.UTC).strftime("%Y-%m-%d %H:%M UTC")


def _ask_explorers(
    att: BitcoinAttestation, explorers: Sequence[str]
) -> tuple[str, list[str], int | None]:
    """(confirmed | refuted | disagree | unreached, hosts that answered or why not, time)."""
    answers: dict[str, tuple[str, int]] = {}
    trouble: list[str] = []
    for url in explorers:
        host = urllib.parse.urlsplit(url).hostname or url
        try:
            answers[host] = fetch_block(url, att.height)
        except ExplorerError as exc:
            trouble.append(f"{host}: {exc}")
        except Exception as exc:  # noqa: BLE001 - no answer of any shape is our crash
            trouble.append(f"{host}: its answer could not be read ({type(exc).__name__})")
    roots = {root for root, _ in answers.values()}
    if not roots:
        return "unreached", trouble, None
    if len(roots) > 1:
        return "disagree", [f"the block explorers disagree about block {att.height}"], None
    if roots != {att.merkle_root}:
        return "refuted", sorted(answers), None
    return "confirmed", sorted(answers), min(when for _, when in answers.values())


def bitcoin_confirm(
    proof: OtsProof, explorers: Sequence[str], what: str = "file"
) -> tuple[str, str, int | None]:
    """(confirmed | failed | pending | not checked, detail, Unix time of the block).

    One Bitcoin path that every answering explorer confirms is enough, as for
    the OpenTimestamps client. A path they all refute fails the proof only
    when no other path confirms it.
    """
    if not proof.bitcoin:
        if proof.pending:
            where = ", ".join(dict.fromkeys(proof.pending))
            return (
                "pending",
                f"waiting for Bitcoin at {where}; a proof is complete a few hours after "
                "stamping (ots upgrade, or get the proof again)",
                None,
            )
        return "not checked", "the proof reaches no Bitcoin block this checker can follow", None
    refuted: list[BitcoinAttestation] = []
    unsettled: list[str] = []
    blocks = list(dict.fromkeys(proof.bitcoin))
    if len(blocks) > _OTS_BLOCKS:
        return (
            "failed",
            f"the proof reaches {len(blocks)} Bitcoin blocks; no genuine proof does",
            None,
        )
    for att in blocks:
        outcome, notes, when = _ask_explorers(att, explorers)
        if outcome == "confirmed" and when is not None:
            return (
                "confirmed",
                f"Bitcoin block {att.height}, dated {moment(when)}, commits to this {what} "
                f"(block data from {' and '.join(notes)})",
                when,
            )
        if outcome == "refuted":
            refuted.append(att)
        else:
            unsettled.extend(notes)
    if refuted and not unsettled:
        return "failed", f"Bitcoin block {refuted[0].height} does not commit to this {what}", None
    manual = " or ".join(f"block {a.height} has merkle root {a.merkle_root}" for a in blocks)
    return (
        "not checked",
        f"{'; '.join(dict.fromkeys(unsettled))}. To check by hand, confirm on any block "
        f"explorer that Bitcoin {manual}",
        None,
    )


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


class Report:
    def __init__(self) -> None:
        self.failed = False
        self.unchecked = False
        self.not_current = False

    def line(self, verdict: str, text: str) -> None:
        print(f"{verdict:<12} {text}")
        if verdict == "FAIL":
            self.failed = True
        elif verdict == "NOT CHECKED":
            self.unchecked = True

    def exit_code(self) -> int:
        if self.failed:
            return 1
        if self.not_current:
            return 4
        return 3 if self.unchecked else 0


def check_timestamp(
    report: Report,
    stamped: bytes,
    proof_path: Path,
    label: str,
    explorers: Sequence[str],
    what: str = "file",
) -> int | None:
    """Report on the timestamp proof of ``stamped`` (a file's bytes); returns the
    Unix time of the Bitcoin block that confirms it, or None."""
    if not proof_path.exists():
        report.line("NOT CHECKED", f"{label}: no timestamp proof at {proof_path}")
        return None
    proof_bytes = proof_path.read_bytes()
    try:
        if ots_stamped_digest(proof_bytes) != sha256_hex(stamped):
            report.line("FAIL", f"{label}: the timestamp proof is for a different {what}")
            return None
        proof = read_ots_proof(proof_bytes)
    except FormatError as exc:
        report.line("FAIL", f"{label}: {exc}")
        return None
    report.line("PASS", f"{label}: timestamp proof is for this {what}")
    verdict, detail, when = bitcoin_confirm(proof, explorers, what)
    if verdict == "confirmed":
        report.line("PASS", f"{label}: {detail}")
    elif verdict == "failed":
        report.line("FAIL", f"{label}: {detail}")
    else:
        report.line("NOT CHECKED", f"{label}: Bitcoin confirmation {verdict}: {detail}")
    return when


def _check_statement_signature(
    report: Report,
    statement: dict[str, Any],
    signature: bytes,
    pq_signature: bytes | None,
    keys_dir: Path,
) -> tuple[bool, dt.date | None]:
    """The signature and the key's service dates: (verified, the date the key
    was revoked for compromise, which the timestamp must come before). Not
    verified (or the keys cannot be read) means nothing the statement claims is shown."""
    try:
        keys = load_keyring(keys_dir)
    except FormatError as exc:
        report.line("FAIL", f"keys: {exc}")
        return False, None
    key = keys.get(statement["signing_key"])
    if key is None:
        report.line("FAIL", "signature: signing key is not among the published keys")
        return False, None
    message = canonical_bytes(statement)
    if not (
        _verify(key, signature, message)
        and _verify_pq(key, pq_signature, message, STATEMENT_CONTEXT)
    ):
        report.line("FAIL", f"signature: does not verify against key {key.fingerprint}")
        return False, None
    both = " (Ed25519 and ML-DSA-87)" if pq_signature else ""
    report.line("PASS", f"signature: valid{both}, key {key.fingerprint} ({key.holder})")
    issued = dt.date.fromisoformat(statement["issue_date"])
    if issued < key.valid_from or (key.valid_until and issued >= key.valid_until):
        report.line("FAIL", "signature: key was not in service on the issue date")
    elif key.revoked_from and issued >= key.revoked_from:
        report.line("FAIL", f"signature: key revoked from {key.revoked_from}")
    elif key.revoked_from:
        # Whoever holds a compromised key can backdate issue_date. Only the Bitcoin
        # block date of the timestamp shows the statement existed before revocation.
        return True, key.revoked_from
    return True, None


def _check_signed_before_revocation(report: Report, revoked: dt.date, when: int | None) -> None:
    """A key revoked for compromise: the statement counts only if a Bitcoin block
    dated before the revocation date confirms its timestamp (spec/keys.md)."""
    if when is None:
        report.line(
            "NOT CHECKED",
            f"signature: key revoked (compromise) from {revoked}; with no Bitcoin "
            "confirmation of the timestamp, nothing shows it was signed before then",
        )
    elif dt.datetime.fromtimestamp(when, dt.UTC).date() < revoked:
        report.line(
            "PASS",
            f"signature: made before the key was revoked on {revoked} "
            f"(Bitcoin block dated {moment(when)})",
        )
    else:
        report.line(
            "FAIL",
            f"signature: key revoked (compromise) from {revoked}, and the Bitcoin block "
            f"is dated {moment(when)}, not before",
        )


def cmd_statement(args: argparse.Namespace) -> int:
    report = Report()
    signed_path = Path(args.signed)
    signed_bytes = signed_path.read_bytes()
    try:
        doc = load_canonical(signed_bytes, signed_path.name)
        statement, signature, pq_signature = validate_signed(doc)
    except FormatError as exc:
        report.line("FAIL", str(exc))
        return report.exit_code()
    digest = statement_sha256(statement)
    print(f"statement    {digest}")

    # 1. Signature against a published key valid on the issue date.
    verified, revoked = _check_statement_signature(
        report, statement, signature, pq_signature, Path(args.keys)
    )
    if not verified:
        return report.exit_code()
    # Printed only once the signature is checked, and as the statement's own claim.
    print(
        f"it states    rating {statement['rating_id']} issue {statement['issue_number']}, "
        f"letter {statement['letter']}, issued {statement['issue_date']}, "
        f"review {statement['review_date']}, rule book {statement['rule_book']['version']}"
    )

    # 2. The log.
    if args.log is None:
        report.line("NOT CHECKED", "log: no log given (--log)")
    else:
        try:
            state = read_log(Path(args.log).read_bytes())
        except FormatError as exc:
            report.line("FAIL", f"log: {exc}")
        else:
            report.line("PASS", f"log: {len(state.entries)} entries, chain intact")
            _statement_in_log(report, statement, digest, state)

    # 3. The timestamp on the signed file.
    proof = Path(args.ots) if args.ots else signed_path.with_name(signed_path.name + ".ots")
    when = check_timestamp(report, signed_bytes, proof, "timestamp", args.bitcoin_explorer)
    if revoked:
        _check_signed_before_revocation(report, revoked, when)

    today = _date(args.today, "--today") if args.today else dt.datetime.now(dt.UTC).date()
    if today > dt.date.fromisoformat(statement["review_date"]):
        report.line("NOTE", f"past review date ({statement['review_date']})")
    return report.exit_code()


def _statement_in_log(
    report: Report, statement: dict[str, Any], digest: str, state: LogState
) -> None:
    if digest not in state.issued_at:
        report.line("FAIL", "log: statement is not in the log")
        return
    entry = state.entries[state.issued_at[digest] - 1]
    previous = statement["previous_statement_sha256"]
    if entry["kind"] == "replace" and entry["replaces_statement_sha256"] != previous:
        report.line("FAIL", "log: entry replaces a different statement from the one it names")
        return
    if entry["kind"] == "issue" and previous is not None:
        prior = state.status.get(previous)
        if prior is None or prior[0] != "withdrawn" or prior[1] > entry["seq"]:
            report.line(
                "FAIL", "log: a later issue must replace its predecessor or follow a withdrawal"
            )
            return
    report.line("PASS", f"log: logged at entry {entry['seq']} ({entry['kind']}, {entry['date']})")
    status, seq = state.status[digest]
    if status == "current":
        report.line("STATUS", "current")
    elif status == "replaced":
        report.line(
            "STATUS", f"replaced at log entry {seq} by statement {state.replaced_by[digest]}"
        )
        report.not_current = True
    else:
        report.line("STATUS", f"withdrawn at log entry {seq}")
        report.not_current = True


def cmd_log(args: argparse.Namespace) -> int:
    report = Report()
    try:
        state = read_log(Path(args.log).read_bytes())
    except FormatError as exc:
        report.line("FAIL", f"log: {exc}")
        return report.exit_code()
    report.line("PASS", f"log: {len(state.entries)} entries, chain intact")
    if state.hashes:
        print(f"head         entry {len(state.hashes)} {state.hashes[-1]}")
    for head in args.head or ():
        head_path = Path(head)
        try:
            parsed = check_head(head_path.read_bytes(), head_path.name, state)
        except FormatError as exc:
            report.line("FAIL", str(exc))
            continue
        report.line("PASS", f"head {parsed['seq']}: matches the log")
        proof = head_path.with_name(head_path.name + ".ots")
        label = f"head {parsed['seq']}"
        check_timestamp(report, head_path.read_bytes(), proof, label, args.bitcoin_explorer)
    return report.exit_code()


def cmd_rule_book(args: argparse.Namespace) -> int:
    """A published rule book's hash, and the Bitcoin timestamp of that hash.

    The hash is the SHA-256 of the file's canonical JSON. Its proof commits to
    the hash's 32 bytes, so that is what is checked against Bitcoin."""
    report = Report()
    path = Path(args.rule_book)
    try:
        digest = sha256_hex(canonical_bytes(json.loads(path.read_bytes())))
    except ValueError as exc:
        report.line("FAIL", f"{path.name}: not JSON ({exc})")
        return report.exit_code()
    print(f"rule book    {digest}")
    name = f"rule-book-{path.stem}.ots"  # beside the book, or in the repository's proofs/
    beside, published = path.with_name(name), path.resolve().parent.parent / "proofs" / name
    proof = Path(args.ots) if args.ots else beside if beside.exists() else published
    explorers = args.bitcoin_explorer
    check_timestamp(report, bytes.fromhex(digest), proof, "timestamp", explorers, "hash")
    return report.exit_code()


# ---------------------------------------------------------------------------
# Status attestations (spec/status.md)
# ---------------------------------------------------------------------------

ATTESTATION_KEYS = {
    "format",
    "statement_sha256",
    "status",
    "replaced_by",
    "checked_at",
    "nonce",
    "status_key",
}


@dataclass
class StatusKey:
    fingerprint: str
    public_key: Ed25519PublicKey
    valid_from: dt.date
    pq_public_key: bytes | None = None  # the ML-DSA-87 half of a format-2 status key


def validate_attestation(doc: Any) -> tuple[dict[str, Any], bytes]:
    if not isinstance(doc, dict):
        raise FormatError("attestation: not a JSON object")
    _exact_keys(doc, {"attestation", "signature"}, "attestation envelope")
    body = _attestation_body(doc["attestation"], ATTESTATION_FORMAT)
    return body, _b64(doc["signature"], "signature", 64)


def validate_attestation_2(doc: Any) -> tuple[dict[str, Any], bytes, bytes]:
    """A format-2 answer: the body, its Ed25519 signature and its ML-DSA-87 signature."""
    if not isinstance(doc, dict):
        raise FormatError("attestation: not a JSON object")
    _exact_keys(doc, {"attestation", "signature", "pq_signature"}, "attestation envelope")
    body = _attestation_body(doc["attestation"], ATTESTATION_FORMAT_2)
    return (
        body,
        _b64(doc["signature"], "signature", 64),
        _b64(doc["pq_signature"], "pq_signature", ML_DSA_SIGNATURE_LENGTH),
    )


def _attestation_body(body: Any, format_name: str) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise FormatError("attestation: not a JSON object")
    _exact_keys(body, ATTESTATION_KEYS, "attestation")
    _ascii_strings(body, "attestation")
    if body["format"] != format_name:
        raise FormatError(f"attestation: format must be {format_name!r}")
    _hex64(body["statement_sha256"], "statement_sha256")
    _hex64(body["status_key"], "status_key")
    if body["status"] not in ATTESTATION_STATUSES:
        raise FormatError(f"status must be one of {', '.join(ATTESTATION_STATUSES)}")
    replaced = body["replaced_by"]
    if replaced is not None:
        if body["status"] != "replaced":
            raise FormatError("replaced_by must be null unless status is replaced")
        if not isinstance(replaced, dict):
            raise FormatError("replaced_by must be null or an object")
        _exact_keys(replaced, {"issue_number", "issue_date"}, "replaced_by")
        _positive_int(replaced["issue_number"], "replaced_by.issue_number")
        _date(replaced["issue_date"], "replaced_by.issue_date")
    if not isinstance(body["checked_at"], str) or not CHECKED_AT.fullmatch(body["checked_at"]):
        raise FormatError("checked_at must be YYYY-MM-DDTHH:MM:SSZ")
    _checked_at(body["checked_at"])
    if not isinstance(body["nonce"], str) or not NONCE.fullmatch(body["nonce"]):
        raise FormatError("nonce must be 16 to 128 characters of A-Z a-z 0-9 _ -")
    return body


def _checked_at(text: str) -> dt.datetime:
    try:
        return dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC)
    except ValueError as exc:
        raise FormatError("checked_at is not a real UTC time") from exc


def _endorsing_key(keyring: dict[str, SigningKey], record: dict[str, Any], what: str) -> SigningKey:
    """The published rating key that endorsed ``record``, after its signature check."""
    _hex64(record["endorsed_by"], "endorsed_by")
    key = keyring.get(record["endorsed_by"])
    if key is None:
        raise FormatError(f"{what}: endorsed by a key that is not published in keys/")
    if key.pq_public_key is not None:
        raise FormatError(f"{what}: endorsed by a composite key (not supported until status/2)")
    body = canonical_bytes({k: v for k, v in record.items() if k != "endorsement"})
    if not _verify(key, _b64(record["endorsement"], "endorsement", 64), body):
        raise FormatError(f"{what}: the endorsement does not verify")
    return key


def _endorsing_key_2(
    keyring: dict[str, SigningKey], record: dict[str, Any], what: str, context: bytes
) -> SigningKey:
    """The published composite rating key that endorsed a format-2 ``record``: both
    its Ed25519 ``endorsement`` and its ML-DSA-87 ``pq_endorsement`` (under
    ``context``) must verify. An Ed25519-only rating key cannot endorse one."""
    _hex64(record["endorsed_by"], "endorsed_by")
    key = keyring.get(record["endorsed_by"])
    if key is None:
        raise FormatError(f"{what}: endorsed by a key that is not published in keys/")
    if key.pq_public_key is None:
        raise FormatError(f"{what}: a format 2 record must be endorsed by a composite key")
    body = canonical_bytes(
        {k: v for k, v in record.items() if k not in ("endorsement", "pq_endorsement")}
    )
    if not _verify(key, _b64(record["endorsement"], "endorsement", 64), body):
        raise FormatError(f"{what}: the endorsement does not verify")
    pq_endorsement = _b64(record["pq_endorsement"], "pq_endorsement", ML_DSA_SIGNATURE_LENGTH)
    if not _verify_pq(key, pq_endorsement, body, context):
        raise FormatError(f"{what}: the pq_endorsement does not verify")
    return key


def _in_service(valid_from: dt.date, endorser: SigningKey, filename: str) -> None:
    if valid_from < endorser.valid_from or (
        endorser.valid_until and valid_from >= endorser.valid_until
    ):
        raise FormatError(f"{filename}: endorsed by a key that was not in service on valid_from")


def load_status_key(
    data: bytes, filename: str, keyring: dict[str, SigningKey]
) -> tuple[StatusKey, SigningKey]:
    doc, public_key, valid_from = _key_record(
        data, filename, STATUS_KEY_FORMAT, {"endorsed_by", "endorsement"}
    )
    endorser = _endorsing_key(keyring, doc, filename)
    _in_service(valid_from, endorser, filename)
    return StatusKey(doc["fingerprint"], public_key, valid_from), endorser


def load_status_key_2(
    data: bytes, filename: str, keyring: dict[str, SigningKey]
) -> tuple[StatusKey, SigningKey]:
    """A format-2 (composite) status key and the composite rating key that endorsed it."""
    doc, public_key, valid_from = _key_record(
        data,
        filename,
        STATUS_KEY_FORMAT_2,
        {"endorsed_by", "endorsement", "pq_endorsement"},
        composite=True,
    )
    endorser = _endorsing_key_2(keyring, doc, filename, STATUS_KEY_CONTEXT)
    _in_service(valid_from, endorser, filename)
    pq = base64.b64decode(doc["pq_public_key"])
    return StatusKey(doc["fingerprint"], public_key, valid_from, pq), endorser


def retirement_date(
    status_keys_dir: Path,
    fingerprint: str,
    keyring: dict[str, SigningKey],
    composite: bool = False,
) -> dt.date | None:
    """The day the status key was retired, or None when no retirement is published.
    A format-2 (composite) status key is retired by a format-2 record only."""
    path = status_keys_dir / "retired" / f"{fingerprint}.json"
    if not path.exists():
        return None
    doc = load_canonical(path.read_bytes(), path.name)
    members = {"format", "fingerprint", "date", "reason", "endorsed_by", "endorsement"}
    _exact_keys(doc, members | ({"pq_endorsement"} if composite else set()), path.name)
    expected = RETIREMENT_FORMAT_2 if composite else RETIREMENT_FORMAT
    if doc["format"] != expected or doc["fingerprint"] != fingerprint:
        raise FormatError(f"{path.name}: not a retirement record for this key")
    if doc["reason"] not in ROTATION_REASONS:
        raise FormatError(f"{path.name}: reason must be scheduled or compromise")
    when = _date(doc["date"], "date")
    if composite:
        _endorsing_key_2(keyring, doc, path.name, RETIREMENT_CONTEXT)
    else:
        _endorsing_key(keyring, doc, path.name)
    return when


def _check_status_signature(
    report: Report,
    body: dict[str, Any],
    signature: bytes,
    args: argparse.Namespace,
    pq_signature: bytes | None = None,
    label: str = "",
) -> None:
    """Steps 1 to 3: the key, its endorsement and retirement, the signature. With
    a ``pq_signature`` the answer is format 2: the composite key, and both signatures."""
    composite = pq_signature is not None
    try:
        keyring = load_keyring(Path(args.keys))
    except FormatError as exc:
        report.line("FAIL", f"{label}keys: {exc}")
        return
    status_dir = (
        Path(args.status_keys) if args.status_keys else Path(args.keys).parent / "status-keys"
    )
    key_path = status_dir / f"{body['status_key']}.json"
    if not key_path.exists():
        report.line(
            "FAIL", f"{label}status key {body['status_key']} is not published in {status_dir}"
        )
        return
    try:
        load = load_status_key_2 if composite else load_status_key
        key, endorser = load(key_path.read_bytes(), key_path.name, keyring)
        retired = retirement_date(status_dir, key.fingerprint, keyring, composite)
    except FormatError as exc:
        report.line("FAIL", f"{label}status key: {exc}")
        return
    checked = _checked_at(body["checked_at"])
    report.line(
        "PASS",
        f"{label}status key {key.fingerprint} endorsed by rating key {endorser.fingerprint}",
    )
    if endorser.revoked_from and checked.date() >= endorser.revoked_from:
        report.line(
            "FAIL",
            f"{label}status key: endorsing rating key revoked from {endorser.revoked_from}",
        )
    if checked.date() < key.valid_from:
        report.line("FAIL", f"{label}status key: not yet valid when the answer was given")
    if retired is not None and checked.date() >= retired:
        report.line("FAIL", f"{label}status key: retired from {retired}")
    _check_answer_signatures(report, key, body, signature, pq_signature, label)


def _check_answer_signatures(
    report: Report,
    key: StatusKey,
    body: dict[str, Any],
    signature: bytes,
    pq_signature: bytes | None,
    label: str,
) -> None:
    """The Ed25519 signature and, in a format-2 answer, the ML-DSA-87 signature."""
    message = canonical_bytes(body)
    if _verify(key, signature, message):
        report.line("PASS", f"{label}signature: valid")
    else:
        report.line("FAIL", f"{label}signature: does not verify against the status key")
    if pq_signature is not None:
        if _verify_pq(key, pq_signature, message, ATTESTATION_CONTEXT):
            report.line("PASS", f"{label}pq_signature: valid")
        else:
            report.line("FAIL", f"{label}pq_signature: does not verify against the status key")


def _check_status_claims(
    report: Report, body: dict[str, Any], args: argparse.Namespace, label: str = ""
) -> None:
    """Steps 4 to 6: nonce, age, and the statement the answer is about."""
    if args.nonce is None:
        report.line(
            "NOT CHECKED", f"{label}nonce: none given (--nonce); anyone could have replayed this"
        )
    elif body["nonce"] != args.nonce:
        report.line("FAIL", f"{label}nonce: is not the one you sent")
    else:
        report.line("PASS", f"{label}nonce: matches")
    checked = _checked_at(body["checked_at"])
    now = _checked_at(args.now) if args.now else dt.datetime.now(dt.UTC)
    age = int((now - checked).total_seconds())
    if age < -60:
        report.line("FAIL", f"{label}age: checked_at is in the future")
    elif args.max_age is not None and age > args.max_age:
        report.line("FAIL", f"{label}age: {age} seconds, more than the {args.max_age} allowed")
    else:
        report.line("PASS" if args.max_age is not None else "NOTE", f"{label}age: {age} seconds")
    if not args.statement:
        report.line(
            "NOT CHECKED",
            f"{label}statement: none given (--statement); this answer could be about any rating",
        )
    else:
        try:
            signed = load_canonical(Path(args.statement).read_bytes(), Path(args.statement).name)
            statement = validate_signed(signed)[0]
        except FormatError as exc:
            report.line("FAIL", f"{label}statement: {exc}")
            return
        if statement_sha256(statement) != body["statement_sha256"]:
            report.line("FAIL", f"{label}statement: the answer is about a different statement")
        else:
            report.line("PASS", f"{label}statement: the answer is about this statement")


PQ_LABEL = "[post-quantum] "
# What a format-2 answer does not share with the format-1 answer beside it.
_PQ_OWN = ("format", "status_key")


def _load_answer(path: Path) -> tuple[dict[str, Any], bytes, bytes | None]:
    """A saved answer: format 1 (``attestation``) or format 2 (``attestation_pq``).
    Saved from a web response, so any JSON layout is accepted; the signatures
    are over the canonical bytes of the parsed answer."""
    doc = parse_json(path.read_bytes(), path.name)
    if "pq_signature" in doc:
        return validate_attestation_2(doc)
    body, signature = validate_attestation(doc)
    return body, signature, None


def _same_answer(one: dict[str, Any], two: dict[str, Any]) -> bool:
    return {k: v for k, v in one.items() if k not in _PQ_OWN} == {
        k: v for k, v in two.items() if k not in _PQ_OWN
    }


def cmd_status(args: argparse.Namespace) -> int:
    report = Report()
    names = [args.attestation] + ([args.attestation_pq] if args.attestation_pq else [])
    try:
        answers = [_load_answer(Path(name)) for name in names]
    except FormatError as exc:
        report.line("FAIL", str(exc))
        return report.exit_code()
    if args.attestation_pq and (answers[0][2] is not None or answers[1][2] is None):
        report.line(
            "FAIL",
            "--attestation-pq must be the format 2 answer (attestation_pq), "
            "and the first file the format 1 answer",
        )
        return report.exit_code()
    body = answers[0][0]
    print(f"statement    {body['statement_sha256']}")
    for answer_body, signature, pq_signature in answers:
        label = "" if pq_signature is None else PQ_LABEL
        name = "answer" if pq_signature is None else "pq answer"
        print(f"{name:<12} {answer_body['status']} at {answer_body['checked_at']}")
        _check_status_signature(report, answer_body, signature, args, pq_signature, label)
        _check_status_claims(report, answer_body, args, label)
    if len(answers) == 2 and not _same_answer(answers[0][0], answers[1][0]):
        report.line("FAIL", f"{PQ_LABEL}the two answers do not say the same thing")
    if not report.failed and body["status"] in ("replaced", "withdrawn"):
        report.line("STATUS", body["status"])
        report.not_current = True
    elif body["status"] == "past_review_date":
        report.line("NOTE", "past its review date: older, not replaced or withdrawn")
    return report.exit_code()


def _explorer_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--bitcoin-explorer",
        action="append",
        type=explorer_url,
        help="an Esplora API to ask for Bitcoin blocks instead of the defaults, such as "
        "one on your own node (repeatable; default: " + " and ".join(EXPLORERS) + ")",
    )
    parser.set_defaults(bitcoin_explorer=None)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    st = sub.add_parser("statement", help="check a signed rating statement")
    st.add_argument("signed", help="the signed statement file (*.signed.json)")
    st.add_argument("--keys", required=True, help="the published keys/ directory")
    st.add_argument("--log", help="the published log/entries.jsonl")
    st.add_argument("--ots", help="timestamp proof (default: <signed>.ots)")
    st.add_argument("--today", help="date to judge the review date against (YYYY-MM-DD)")
    _explorer_option(st)
    st.set_defaults(func=cmd_statement)
    lg = sub.add_parser("log", help="check the log's chain and any timestamped heads")
    lg.add_argument("log", help="log/entries.jsonl")
    lg.add_argument("--head", action="append", help="a log/heads/<seq>.json file (repeatable)")
    _explorer_option(lg)
    lg.set_defaults(func=cmd_log)
    rb = sub.add_parser("rule-book", help="a rule book's hash and its Bitcoin timestamp")
    rb.add_argument("rule_book", help="a published rule book, such as rule-book/v2.8.json")
    rb.add_argument(
        "--ots", help="its proof (default: rule-book-<version>.ots beside it, or in ../proofs/)"
    )
    _explorer_option(rb)
    rb.set_defaults(func=cmd_rule_book)
    sa = sub.add_parser("status", help="check a saved signed answer from the live check")
    sa.add_argument("attestation", help="the attestation file (the response's attestation member)")
    sa.add_argument(
        "--attestation-pq",
        help="the format 2 answer (the response's attestation_pq member), checked as well",
    )
    sa.add_argument("--keys", required=True, help="the published keys/ directory")
    sa.add_argument(
        "--status-keys", help="the published status-keys/ directory (default: beside keys/)"
    )
    sa.add_argument("--nonce", help="the nonce you sent with the check")
    sa.add_argument("--max-age", type=int, help="refuse an answer older than this many seconds")
    sa.add_argument("--statement", help="the signed statement the answer should be about")
    sa.add_argument("--now", help="time to judge age against (YYYY-MM-DDTHH:MM:SSZ)")
    sa.set_defaults(func=cmd_status)
    args = parser.parse_args(argv)
    if hasattr(args, "bitcoin_explorer") and not args.bitcoin_explorer:
        args.bitcoin_explorer = list(EXPLORERS)
    try:
        return args.func(args)
    except (OSError, FormatError) as exc:
        # A file that cannot be read, or a bad --today or --now: a failed check.
        Report().line("FAIL", str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
