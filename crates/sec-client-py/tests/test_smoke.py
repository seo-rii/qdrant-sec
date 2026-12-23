"""Smoke test of the qdrant_sec Python binding (spec §8).

Offline part: owner keys (generate, save, load), private parameters and advice, an
owner-signed private manifest, error mapping (no input values in messages). Live part (when
SEC_PY_SERVICE_URL is set, as tools/dev/python-smoke.sh does), against a running qdrant-sec
service: a private collection is created, bulk built, searched, reopened from its checkpoint
and searched again; a managed collection is written, read, exported whole and in pages,
imported, key-rotated and deleted under a freshness anchor; with an OpenFHE worker
(SEC_OPENFHE_WORKER) also both CKKS profiles with local encryption.

    python3 -I crates/sec-client-py/tests/test_smoke.py
"""
import json
import math
import os
import random
import subprocess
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
        check((e.code, e.message) == e.args, "code and message attributes")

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
    pc.check_head()
    check(pc.manifest() == signed, "pinned manifest")
    check(pc.abandon_unresolved()["abandoned"] == 0, "nothing to abandon")
    pages = client.paged_export(cid)
    check(sum(len(p) for p in pages) == pages.manifest()["manifest"]["item_count"], "ORAM buckets")
    pages.finish()
    check(len(pc.search(data[9], 1)) == 1, "the collection thaws after its export")
    print("private part passed:", cid)


PUBLIC_FIELDS = [{"path": "lang", "kind": "keyword"}, {"path": "year", "kind": "integer"}]


def connect(**kw):
    return qs.Client(os.environ["SEC_PY_SERVICE_URL"], token=os.environ["SEC_PY_TOKEN"],
                     authority_key=json.loads(os.environ["SEC_PY_AUTHORITY"]), no_proxy=True, **kw)


def expect(code, call, *args, **kw):
    try:
        call(*args, **kw)
    except qs.SecError as e:
        check(e.args[0] == code, f"expected {code}, got {e.args}")
        return
    raise AssertionError(f"expected {code}")


def write(client, cid, records):
    return client.write_records({"meta": client.meta(cid), "records": records})


def managed(tmp, tenant):
    anchor = qs.HeadFreshness(os.path.join(tmp, "heads"))
    client = connect(head_freshness=anchor, timeout_ms=60_000, max_attempts=2)
    caps = client.capabilities()

    def manifest(name, limits=None):
        return qs.managed_manifest(caps["authority_key"], "managed-1", 1, tenant, name, 4, "cosine",
                                   public_fields=PUBLIC_FIELDS, limits=limits)

    limits = dict(qs.default_limits(), max_response_bytes=16 << 10)
    m = manifest("py-managed", limits)
    view = client.create_collection({"request_id": qs.new_request_id("create"), "manifest": m,
                                     "owner_signature": None})
    cid = m["collection_id"]
    check(view["manifest"]["manifest"] == m, "created as requested")
    records = [qs.managed_record(f"r{i:03}", [1.0, i / 100, 0.0, 0.0], {"body": f"secret {i}"},
                                 {"lang": "ko" if i % 2 else "en", "year": 2000 + i})
               for i in range(90)]
    write(client, cid, records)
    got = client.get_records(cid, {"tenant_id": tenant, "ids": ["r007", "nope"], "revision": None,
                                   "decrypt": True})
    check(got["records"][0]["protected"] == {"body": "secret 7"}, f"decrypted read {got}")
    check(got["missing"] == ["nope"], "missing ids")

    whole = {"tenant_id": tenant, "request_id": qs.new_request_id("whole"), "revision": None}
    expect("LIMIT_EXCEEDED", client.create_export, cid, whole)
    everything = client.export_all(cid)
    check(len(everything["items"]) == 90, "every record exported")
    pages = client.paged_export(cid, request_id="py-pages")
    n = [len(p) for p in pages]
    check(len(n) > 1 and sum(n) == 90 and pages.next_page() is None, f"pages {n}")
    status = client.get_export(cid, pages.export_id)
    check(status["status"] == "producing", f"export status {status}")
    signed = pages.finish()
    check(signed["manifest"]["item_count"] == 90, "signed item count")
    expect("INVALID_ARGUMENT", pages.finish)
    client.paged_export(cid).abort()

    target = manifest("py-imported")
    imported = client.import_collection({
        "request_id": qs.new_request_id("import"), "manifest": target, "owner_signature": None,
        "records": records[:20], "source": signed})
    check(imported["imported_records"] == 20, f"import view {imported}")

    rotated = client.rotate_key(cid)
    check(rotated["key_epoch"] == 2 and rotated["rotated_records"] == 90, f"rotation {rotated}")
    view = client.get_collection(cid)
    check(view["manifest"]["manifest"]["key_epoch"] == 2, "rotated manifest passes the anchor")
    receipt = client.delete_records({"meta": client.meta(cid), "ids": ["r000"]})
    check(receipt["receipt"]["operation"] == "delete_records", "delete receipt")
    check(client.delete_collection(cid)["status"] == "deleted", "deleted")
    expect("NOT_FOUND", client.search, cid, {
        "tenant_id": tenant, "request_id": "gone", "query": {"vector": [1.0, 0.0, 0.0, 0.0]},
        "filter": None, "limit": 1, "with_public": False, "revision": None})
    anchor.forget(cid)
    expect("NOT_FOUND", client.get_collection, cid)
    print("managed part passed:", cid)


def ckks(tmp, owner, tenant):
    worker = os.environ.get("SEC_OPENFHE_WORKER")
    if not worker:
        print("CKKS part skipped: SEC_OPENFHE_WORKER is not set")
        return
    sha = qs.sha256_file(worker)
    client = connect(owner_keys=[owner.signing_key_ref()],
                     record_freshness=qs.RecordFreshness.next_to(owner))
    caps = client.capabilities()
    info = caps["ckks_profiles"][0]

    # trusted_ckks: plaintext and client ciphertext ingest, single and batch searches.
    m = qs.trusted_ckks_manifest(caps["authority_key"], "managed-1", 1, info, tenant, "py-trusted",
                                 8, "cosine", owner=owner, public_fields=PUBLIC_FIELDS)
    client.create_collection({"request_id": qs.new_request_id("create"), "manifest": m,
                              "owner_signature": None})
    cid = m["collection_id"]
    unit = [[1.0 if i == j else 0.1 for j in range(8)] for i in range(8)]
    write(client, cid, [qs.trusted_record(f"t{i}", unit[i], {"lang": "ko", "year": i})
                        for i in range(7)])
    public = client.ckks_public(info["context_digest"])
    enc = qs.LocalCkksEncryptor.from_public_material(
        worker, sha, os.path.join(tmp, "ckks-public"), info["profile_name"], public,
        m["context_digest"])
    ct, query_ct = enc.encrypt_for(m, [unit[7], unit[3]])
    write(client, cid, [qs.ckks_record(owner, m, "t7", ct, public={"lang": "en", "year": 7})])

    def plain(rid, v, **kw):
        return dict({"tenant_id": tenant, "request_id": rid, "query": {"vector": v},
                     "filter": None, "limit": 1, "with_public": True, "revision": None}, **kw)

    signed = owner.ckks_search_request(m, query_ct, 1, request_id="py-signed", with_public=True)
    korean = {"match": {"path": "lang", "value": "ko"}}
    results = client.search_batch(cid, {"tenant_id": tenant, "searches": [
        plain("py-b1", unit[7]), signed, plain("py-b3", unit[7], filter=korean)]})["results"]
    best = [r["hits"][0]["logical_id"] for r in results]
    check(best[:2] == ["t7", "t3"] and best[2] != "t7", f"batch hits {best}")
    check(client.search(cid, plain("py-s1", unit[7]))["hits"] == results[0]["hits"],
          "a batch answers like single searches")
    expect("REPLAY_CONFLICT", client.search, cid, signed)

    # client_ckks_storage: the owner's own context, sealed payloads, owner-signed records.
    key_dir = os.path.join(tmp, "owner-ckks")
    subprocess.run([worker, "keygen", "--profile", info["profile_name"], "--key-dir", key_dir],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ctx = qs.ClientCkksContext.load(key_dir)
    signed_m = qs.client_ckks_manifest(owner, ctx, tenant, "py-storage", 8, "cosine",
                                       public_fields=PUBLIC_FIELDS)
    m = signed_m["manifest"]
    client.create_collection({"request_id": qs.new_request_id("create"), "manifest": m,
                              "owner_signature": signed_m["signature"]})
    cid = m["collection_id"]
    again = qs.ClientCkksContext.from_view(ctx.profile_name, ctx.public_view(), m["context_digest"])
    enc = qs.LocalCkksEncryptor.from_client_context(worker, sha, os.path.join(tmp, "own-public"), again)
    sealer = qs.PayloadSealer(owner, m)
    record = qs.ckks_record(owner, m, "c1", enc.encrypt_for(m, [unit[0]])[0],
                            sealer.seal("c1", b"client secret"), {"lang": "ko", "year": 1})
    meta = client.meta(cid, expect_current_revision=True)
    client.write_records({"meta": meta, "records": [record]})
    got = client.get_records(cid, {"tenant_id": tenant, "ids": ["c1"], "revision": None,
                                   "decrypt": False})["records"][0]
    check(sealer.open("c1", got["client_payload"]) == b"client secret", "payload opens")
    expect("INTEGRITY_VIOLATION", sealer.open, "c2", got["client_payload"])
    anchor = qs.RecordFreshness.next_to(owner)
    check(anchor.next_version(m, "c1") > got["owner_version"], "versions increase")
    print("CKKS part passed")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        owner, params = offline(tmp)
        live(tmp, owner, params)
        if os.environ.get("SEC_PY_SERVICE_URL"):
            tenant = os.environ.get("SEC_PY_TENANT", "tenant-a")
            managed(tmp, tenant)
            ckks(tmp, owner, tenant)
    print("qdrant_sec smoke test passed")


if __name__ == "__main__":
    sys.exit(main())
