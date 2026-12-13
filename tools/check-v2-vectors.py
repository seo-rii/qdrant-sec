#!/usr/bin/env python3
"""Independent check of pinned v2 canonical vectors (stdlib only; Ed25519 optional).

The vector files crates/sec-protocol/testdata/v2-vectors.json and
crates/sec-crypto/testdata/v2-crypto-vectors.json are written by the Rust code they test, so on
their own they only detect drift. This script recomputes the long-lived signed and hashed
messages from the layout documented in docs/CRYPTO_PROFILES.md and the design doc (§2.1), with
an implementation that shares no code with the Rust crates, and compares them byte for byte:

- record_signature (owner record signature message, v1 and v2 with the owner record
  version), write/delete request body digests (v1 and v2),
- the domain-separated signature wrappers of manifest, state head and private commit,
- the managed AEAD nonce layout and the tenant-bound managed KDF info,
- the owner record signature message of the crypto vectors and, when the `cryptography`
  package is importable, its Ed25519 signature (deterministic, RFC 8032).

    python3 -I tools/check-v2-vectors.py      # exit 0: every recomputed value matches

Canonical encoding v2: message := str(domain) field*; u8; u32be/u64be; bool := 0|1;
bytes/str := u32be(len) || raw; option := 0 | 1 || T; list := u32be(count) || T*;
uuid := 16 raw bytes; digest32 := 32 raw bytes; f32 := IEEE-754 big-endian bits.
"""
import base64
import hashlib
import json
import os
import struct
import sys
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROTOCOL = os.path.join(ROOT, "crates/sec-protocol/testdata/v2-vectors.json")
CRYPTO = os.path.join(ROOT, "crates/sec-crypto/testdata/v2-crypto-vectors.json")


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def u8(v):
    return struct.pack(">B", v)


def u32(v):
    return struct.pack(">I", v)


def u64(v):
    return struct.pack(">Q", v & 0xFFFFFFFFFFFFFFFF)


def f32(v):
    return struct.pack(">f", v)


def f64(v):
    return struct.pack(">d", v)


def bstr(raw):
    return u32(len(raw)) + raw


def s(text):
    return bstr(text.encode())


def opt(value, enc):
    return u8(0) if value is None else u8(1) + enc(value)


def lst(items, enc):
    return u32(len(items)) + b"".join(enc(i) for i in items)


def dom(name):
    return s("qdrant-sec/v2/" + name)


def sha(raw):
    return hashlib.sha256(raw).digest()


def uid(text):
    return uuid.UUID(text).bytes


def public_value(v):
    kind, x = v
    if kind == "bool":
        return u8(1) + u8(1 if x else 0)
    if kind == "int":
        return u8(2) + u64(x)
    if kind == "float":
        return u8(3) + f64(x)
    return u8(4) + s(x)


def public_fields(fields):
    # BTreeMap order of the field paths (byte order).
    return lst(sorted(fields.items(), key=lambda kv: kv[0].encode()), lambda kv: s(kv[0]) + public_value(kv[1]))


# Fixture shared with crates/sec-protocol/tests/vectors.rs (`manifest()`, `signed_record()`).
TENANT = "tenant-a"
COLLECTION = uid("32345678-90ab-cdef-1234-567890abcdef")
INCARNATION = uid("00000000-0000-4000-8000-000000000001")
RECORD = {
    "logical_id": "doc-1",
    "vector": [0.25, -1.5],
    "protected": {"body": "hello"},
    "public": {
        "category": ("keyword", "x"),
        "year": ("int", -7),
        "score": ("float", 0.5),
        "flag": ("bool", True),
    },
    "ckks": (bytes([15] * 32), bytes([1, 2, 3, 4])),
    "client_payload": (2, "tenant-a/payload", 3, 0, bytes([7] * 12), bytes([8] * 20)),
    "signature": ("tenant-a/owner-v1", 1, bytes([9] * 64)),
}


def record_signing_message(tenant, collection, incarnation, r):
    # v2 (owner record version present): its own domain, u64 version after the logical id.
    version = r.get("owner_version")
    return (
        (dom("record-signature") if version is None else dom("record-signature/2"))
        + s(tenant)
        + collection
        + incarnation
        + s(r["logical_id"])
        + (b"" if version is None else u64(version))
        + opt(r["ckks"], lambda c: c[0] + sha(c[1]))
        + opt(
            r["client_payload"],
            lambda e: u32(e[0]) + s(e[1]) + u64(e[2]) + u32(e[3]) + bstr(e[4]) + sha(e[5]),
        )
        + public_fields(r["public"])
    )


def write_body(records):
    versioned = any(r.get("owner_version") is not None for r in records)

    def one(r):
        return (
            s(r["logical_id"])
            + (opt(r.get("owner_version"), u64) if versioned else b"")
            + opt(r["vector"], lambda v: lst(v, f32))
            + opt(r["protected"], lambda m: lst(sorted(m.items()), lambda kv: s(kv[0]) + s(kv[1])))
            + public_fields(r["public"])
            + opt(r["ckks"], lambda c: c[0] + bstr(c[1]))
            + opt(
                r["client_payload"],
                lambda e: u32(e[0]) + s(e[1]) + u64(e[2]) + u32(e[3]) + bstr(e[4]) + bstr(e[5]),
            )
            + opt(r["signature"], lambda g: s(g[0]) + u8(g[1]) + bstr(g[2]))
        )

    return sha((dom("record-write/2") if versioned else dom("record-write")) + lst(records, one))


def delete_body(ids):
    return sha(dom("record-write") + u8(0xD0) + lst(ids, s))


def wrapper(name, digest):
    return dom(name) + digest


def main():
    with open(PROTOCOL, encoding="utf-8") as f:
        pv = json.load(f)
    with open(CRYPTO, encoding="utf-8") as f:
        cv = json.load(f)
    checks = []

    msg = record_signing_message(TENANT, COLLECTION, INCARNATION, RECORD)
    checks.append(("record_signature.bytes", pv, b64(msg)))
    checks.append(("record_signature.sha256", pv, b64(sha(msg))))
    checks.append(("write_body_digest", pv, b64(write_body([RECORD]))))
    versioned = dict(RECORD, owner_version=0x0102030405060708)
    msg2 = record_signing_message(TENANT, COLLECTION, INCARNATION, versioned)
    checks.append(("record_signature_v2.bytes", pv, b64(msg2)))
    checks.append(("record_signature_v2.sha256", pv, b64(sha(msg2))))
    checks.append(("write_body_digest_v2", pv, b64(write_body([versioned, RECORD]))))
    checks.append(("delete_body_digest", pv, b64(delete_body(["doc-1", "doc-2"]))))
    for name, of in (
        ("manifest_signature", "manifest"),
        ("state_head_signature", "state_head"),
        ("private_commit_signature", "private_commit"),
    ):
        # The digest each wrapper signs is SHA-256 of the pinned canonical bytes.
        digest = sha(unb64(pv[of + ".bytes"]))
        checks.append((of + ".sha256", pv, b64(digest)))
        body = wrapper(name.replace("_", "-"), digest)
        checks.append((name + ".bytes", pv, b64(body)))
        checks.append((name + ".sha256", pv, b64(sha(body))))

    # Managed AEAD nonce: u32be(writer_epoch) || u64be(counter).
    checks.append(("nonce.managed", cv, b64(u32(0x01020304) + u64(0x05060708090A0B0C))))
    # Tenant-bound managed AEAD KDF info (envelope v3).
    info = (
        dom("kdf")
        + s("managed-aead/tenant")
        + s("tenant-a")
        + COLLECTION
        + INCARNATION
        + s("tenant-a/master")
        + u64(7)
        + bstr(u32(3))
    )
    checks.append(("kdf.managed-aead-tenant.info", cv, b64(info)))
    # Owner record signature of the crypto vectors (minimal record).
    small = {
        "logical_id": "doc-1",
        "public": {"category": ("keyword", "x")},
        "ckks": (bytes([15] * 32), bytes([1, 2, 3, 4])),
        "client_payload": None,
    }
    small_msg = record_signing_message(TENANT, COLLECTION, INCARNATION, small)
    checks.append(("sign.record.message", cv, b64(small_msg)))

    # Migration certificate message (sec-migrate certificate::signing_message), pinned in its
    # unit test `signing_message_is_pinned`.
    d = lambda b: bytes([b] * 32)  # noqa: E731
    cert = (
        dom("migration-certificate")
        + s("qdrant-sec-migrate/certificate/v2")
        + u32(2)
        + s("legacy-a")
        + s("docs")
        + s("c-1")
        + u8(4)  # private rebuild
        + lst(["local"], s)
        + lst(["local/k/rk/1"], s)
        + u64(3)
        + d(1)
        + opt((4, "root", 5, None), lambda c: u64(c[0]) + s(c[1]) + opt(c[2], u64) + opt(c[3], s))
        + u8(1)
        + u64(2)
        + u64(1)
        + u8(2)  # trust basis: owner_attested_plaintext
        + opt(d(10), lambda x: x)  # plaintext digest
        + u8(1)  # source rechecked
        + s("tenant-a")
        + COLLECTION
        + INCARNATION
        + u8(5)  # private_ann_ids_hidden
        + opt(None, None)
        + d(2)
        + d(3)
        + u64(1)
        + u64(6)
        + lst([("hnsw", d(4))], lambda r: s(r[0]) + r[1])
        + opt(d(5), lambda x: x)
        + u64(3)
        + d(6)
        + d(7)
        + d(8)
        + u64(1_700_000_000_000)
        + s("tenant-a/owner-v1")
        + bstr(bytes([9] * 32))
    )
    pinned = {"migration_certificate.sha256": "GFtJCL7YZeBnDKPUr6kffqqnFSLJJw0MbWCrD1lP8u4"}
    checks.append(("migration_certificate.sha256", pinned, b64(sha(cert))))

    failed = 0
    for key, table, want in checks:
        got = table.get(key)
        if got != want:
            failed += 1
            print(f"MISMATCH {key}: file={got} independent={want}")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        print("note: `cryptography` not importable; Ed25519 signature vectors not re-derived")
    else:
        sk = Ed25519PrivateKey.from_private_bytes(bytes([0x31] * 32))
        pub = sk.public_key().public_bytes_raw()
        for key, want in (
            ("sign.record.public_key", b64(pub)),
            ("sign.record.signature", b64(sk.sign(small_msg))),
        ):
            if cv.get(key) != want:
                failed += 1
                print(f"MISMATCH {key}: file={cv.get(key)} independent={want}")
        checks.append(("ed25519", None, None))
    print(f"{len(checks)} checks, {failed} mismatches")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
