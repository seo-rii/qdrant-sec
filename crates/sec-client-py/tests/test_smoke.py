"""Smoke test of the qdrant_sec Python binding (spec §8).

Offline part: owner keys (generate, save, load), private parameters and advice, an
owner-signed private manifest, error mapping (no input values in messages). Live part (when SEC_PY_SERVICE_URL is set, as
tools/dev/python-smoke.sh does): a private collection is created, bulk built, searched,
reopened from its checkpoint and searched again through a running qdrant-sec service.

    python3 -I crates/sec-client-py/tests/test_smoke.py
"""
import json
import math
import os
import random
import sys
import tempfile
import uuid

import qdrant_sec as qs


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def offline(tmp):
    path = os.path.join(tmp, "owner.key")
    owner = qs.OwnerKeys.generate("owner-sign-1", "owner-data-1", 1, path)
    check(os.stat(path).st_mode & 0o077 == 0, "key file must be 0600")
    again = qs.OwnerKeys.load(path)
    check(owner.signing_key_ref() == again.signing_key_ref(), "load returns the same key")
    check(again.data_key_id == "owner-data-1" and again.data_key_epoch == 1, "key metadata")
    try:
        qs.OwnerKeys.generate("owner-sign-1", "owner-data-1", 1, path)
        raise AssertionError("overwriting a key file must fail")
    except qs.SecError as e:
        check(len(e.args) == 2 and e.args[0].isupper(), f"error carries a code: {e.args}")

    params = qs.private_params(200, 8, max_payload_bytes=32)
    check(params["capacity"] == 200, "params capacity")
    limits = qs.default_limits()
    check(isinstance(qs.private_index_advice(limits, params), list), "advice is a list")
    risky = dict(limits, max_stash_blocks=8)
    check(any("max_stash_blocks" in a for a in qs.private_index_advice(risky, params)), "advice")

    signed = qs.private_manifest(owner, "tenant-a", "py-private", 8, "cosine", params,
                                 client_payloads=True)
    check(signed["manifest"]["profile"] == "private_ann_ids_hidden", "private profile")
    check(signed["signature"]["key_id"] == "owner-sign-1", "owner signature")
    # Re-signing the same manifest gives the same (deterministic Ed25519) signature.
    check(owner.sign_manifest(signed["manifest"]) == signed, "deterministic signature")
    # Conversion errors never echo input values (serde would quote this one).
    try:
        owner.sign_manifest(dict(signed["manifest"], schema_version="TOPSECRET-VALUE"))
        raise AssertionError("a malformed manifest must raise")
    except qs.SecError as e:
        check(e.args[0] == "INVALID_ARGUMENT", f"conversion error code {e.args}")
        check("TOPSECRET" not in str(e), f"error message leaks the input: {e.args}")
    rid = qs.new_request_id("py")
    check(rid.startswith("py"), "request id prefix")
    try:
        qs.Client("http://127.0.0.1:9", token="t", trust_on_first_use=True, no_proxy=True) \
          .capabilities()
        raise AssertionError("an unreachable service must raise")
    except qs.SecError as e:
        check(e.args[0] in ("UNAVAILABLE", "OUTCOME_PENDING"), f"transport error code {e.args}")
    return owner, params


def live(tmp, owner, params):
    url = os.environ.get("SEC_PY_SERVICE_URL")
    if not url:
        if os.environ.get("SEC_REQUIRE_SERVICE") == "1":
            raise AssertionError("SEC_REQUIRE_SERVICE=1 but SEC_PY_SERVICE_URL is not set")
        print("live part skipped: SEC_PY_SERVICE_URL is not set")
        return
    authority = json.loads(os.environ["SEC_PY_AUTHORITY"])
    client = qs.Client(url, token=os.environ["SEC_PY_TOKEN"], authority_key=authority,
                       no_proxy=True)
    caps = client.capabilities()
    check("capabilities" in caps, "capabilities view")
    tenant = os.environ.get("SEC_PY_TENANT", "tenant-a")
    signed = qs.private_manifest(owner, tenant, "py-private-" + uuid.uuid4().hex[:8], 8,
                                 "cosine", params, client_payloads=True)
    state = os.path.join(tmp, "private-state")
    pc = qs.PrivateCollection.create(client, owner, signed, state)
    rnd = random.Random(7)
    data = [[rnd.uniform(-1, 1) for _ in range(8)] for _ in range(60)]
    items = [(f"doc-{i}", v, f"payload-{i}".encode() if i % 2 == 0 else None)
             for i, v in enumerate(data)]
    receipt = pc.bulk_build(items)
    check("signature" in receipt, "bulk build receipt")
    op = client.get_operation(receipt["receipt"]["request_id"], pc.collection_id)
    check(op["request_id"] == receipt["receipt"]["request_id"], f"operation view {op}")
    meta = client.meta(pc.collection_id, expect_current_revision=True)
    check(meta["collection_id"] == pc.collection_id and meta["expected_revision"] is not None,
          f"request meta {meta}")

    def cos(a, b):
        return sum(x * y for x, y in zip(a, b)) / math.sqrt(sum(x * x for x in a) * sum(y * y for y in b))

    hits = pc.search(data[5], 3)
    check(len(hits) == 3, f"three hits: {hits}")
    check(hits[0]["logical_id"] == "doc-5", f"self is the best hit: {hits}")
    check(abs(hits[0]["score"] - 1.0) < 1e-4, "cosine score of itself")
    check(hits[0]["payload"] is None, "doc-5 has no payload")
    hit = pc.search(data[4], 1)[0]
    check(hit["payload"] == b"payload-4", "client payload decrypted")
    rev = pc.access_revision
    cid = pc.collection_id
    pc.close()
    pc = qs.PrivateCollection.open(client, owner, cid, state)
    check(pc.access_revision == rev and not pc.recovery_pending, "reopened from the checkpoint")
    taken = pc.take_recovered()
    check(taken is None or taken["outcome"] == "clean", f"recovery on open: {taken}")
    rec = pc.recover()
    check(rec["outcome"] == "clean" and rec["hits"] == [], f"recover() is a dict: {rec}")
    best = max(range(len(data)), key=lambda i: cos(data[i], data[9]))
    check(pc.search(data[9], 1)[0]["logical_id"] == f"doc-{best}", "search after reopen")
    view = client.get_collection(cid)
    check(view["head"]["head"]["access_revision"] == pc.access_revision, "service head agrees")
    print("live part passed:", cid)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        owner, params = offline(tmp)
        live(tmp, owner, params)
    print("qdrant_sec smoke test passed")


if __name__ == "__main__":
    sys.exit(main())
