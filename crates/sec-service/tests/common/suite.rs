//! Happy path of every route plus the core error mappings, run on MemStore and PgStore with
//! the fake CKKS backend (explicitly test-configured).

use std::sync::Arc;

use sec_ckks::CkksBackend;
use sec_ckks::fake::{FakeBackend, encode_fake_ciphertext};
use sec_crypto::sign::{
    CkksQueryAuthorization, sign_ckks_query, verify_export_manifest, verify_receipt,
};
use sec_protocol::ErrorCode;
use sec_protocol::profile::Profile;
use sec_protocol::request::SignedReceipt;
use sec_protocol::sha256;
use sec_protocol::wire::{
    CollectionView, CreateExportRequest, ExportResponse, GetRecordsRequest, PublicFilter,
    RecordWrite, SearchQuery, SearchRequest, WriteRecordsRequest,
};
use serde_json::{Value, json};

use super::*;

pub fn fake_backend() -> Arc<FakeBackend> {
    Arc::new(FakeBackend::new(64))
}

pub fn expect_err(status: u16, v: &Value, code_name: &str) {
    assert_eq!(code(v), code_name, "unexpected body: {v}");
    let c = ErrorCode::parse(code_name).expect("known code");
    assert_eq!(status, c.http_status(), "status for {code_name}");
    assert!(v["error"]["message"].is_string());
}

pub fn receipt(v: &Value) -> SignedReceipt {
    serde_json::from_value(v["receipt"].clone()).expect("receipt")
}

pub fn write_req(
    meta: sec_protocol::request::RequestMeta,
    records: Vec<RecordWrite>,
) -> WriteRecordsRequest {
    WriteRecordsRequest { meta, records }
}

pub fn search(tenant_id: &str, request: &str, query: SearchQuery, limit: u32) -> SearchRequest {
    SearchRequest {
        tenant_id: tenant(tenant_id),
        request_id: rid(request),
        query,
        filter: None,
        limit,
        with_public: true,
        revision: None,
    }
}

pub async fn view(h: &Harness, v: &CollectionView) -> CollectionView {
    let (s, body) = h.get(&coll_path(v, "/manifest"), TOK_ADMIN).await;
    assert_eq!(s, 200, "{body}");
    serde_json::from_value(body).expect("view")
}

pub async fn run(h: &Harness, fake: &FakeBackend) {
    health_and_auth(h).await;
    capabilities(h, fake).await;
    managed(h).await;
    trusted(h, fake).await;
    client(h, fake).await;
}

async fn health_and_auth(h: &Harness) {
    let (s, _) = h.call(reqwest::Method::GET, "/healthz", None, None).await;
    assert_eq!(s, 200);
    let (s, v) = h.call(reqwest::Method::GET, "/readyz", None, None).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["ready"], true);
    assert_eq!(v["database"], true);
    // Managed keys are configured and no restore was detected.
    assert_eq!(v["managed_writes"], true, "{v}");
    let (s, v) = h
        .call(reqwest::Method::GET, "/sec/v1/capabilities", None, None)
        .await;
    expect_err(s, &v, "UNAUTHENTICATED");
    let (s, v) = h.get("/sec/v1/capabilities", "wrong-token").await;
    expect_err(s, &v, "UNAUTHENTICATED");
    let (s, v) = h.get("/sec/v1/nope", TOK_ADMIN).await;
    expect_err(s, &v, "NOT_FOUND");
}

async fn capabilities(h: &Harness, fake: &FakeBackend) {
    let (s, v) = h.get("/sec/v1/capabilities", TOK_ADMIN).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["api_version"], "v1");
    assert_eq!(
        v["authority_key"],
        serde_json::to_value(h.authority_ref()).expect("json")
    );
    let rows = v["capabilities"].as_array().expect("rows");
    assert_eq!(rows.len(), sec_protocol::capability::all_rows().len());
    let digest = fake.info().context_digest;
    assert!(
        v["ckks_profiles"]
            .as_array()
            .expect("profiles")
            .iter()
            .any(|p| p["context_digest"] == json!(digest)),
        "{v}"
    );
    assert_eq!(v["managed_keys"][0]["key_id"], MANAGED_KEY);
    let (s, p) = h
        .get(
            &format!("/sec/v1/ckks/{}/public", digest.to_b64()),
            TOK_READER,
        )
        .await;
    assert_eq!(s, 200, "{p}");
    assert!(p["public_key"].is_string());
}

async fn managed(h: &Harness) {
    let m = managed_manifest(h, TENANT_A, 4);
    let created = h.create(TOK_ADMIN, &m, None).await;
    assert_eq!(created.manifest.manifest, m);
    // The service signed the manifest and the genesis head.
    sec_crypto::sign::verify_signed_manifest(&created.manifest).expect("manifest signature");
    sec_crypto::sign::verify_signed_head(&h.authority_ref(), &created.head)
        .expect("head signature");
    // Same create again: idempotent.
    let again = h.create(TOK_ADMIN, &m, None).await;
    assert_eq!(again.manifest_digest, created.manifest_digest);
    // An owner signature on a managed manifest is refused.
    let owner = Owner::new();
    let (s, v) = h
        .post(
            "/sec/v1/collections",
            TOK_ADMIN,
            &json!({"request_id": "c2", "manifest": managed_manifest(h, TENANT_A, 4), "owner_signature": owner.sign_manifest(&m)}),
        )
        .await;
    expect_err(s, &v, "INVALID_ARGUMENT");
    // Manifest naming an unconfigured managed key epoch.
    let mut bad = managed_manifest(h, TENANT_A, 4);
    bad.key_epoch = sec_protocol::ids::KeyEpoch(9);
    let (s, v) = h
        .post(
            "/sec/v1/collections",
            TOK_ADMIN,
            &json!({"request_id": "c3", "manifest": bad, "owner_signature": null}),
        )
        .await;
    expect_err(s, &v, "POLICY_MISMATCH");

    let v0 = view(h, &created).await;
    let records = vec![
        managed_record("r1", vec![1.0, 0.0, 0.0, 0.0], "secret one", "en", 2020),
        managed_record("r2", vec![0.0, 1.0, 0.0, 0.0], "secret two", "de", 2021),
        managed_record("r3", vec![0.0, 0.0, 1.0, 0.0], "secret three", "en", 2022),
    ];
    let body = write_req(meta(h, &v0, "w1", None), records.clone());
    let w = coll_path(&created, "/records:write");
    let first = h.ok(&w, TOK_ADMIN, &body).await;
    let r1 = receipt(&first);
    verify_receipt(&h.authority_ref(), &r1).expect("receipt signature");
    assert_eq!(r1.receipt.data_generation, 1);
    // Exact retry: the stored receipt, byte for byte.
    let retry = h.ok(&w, TOK_ADMIN, &body).await;
    assert_eq!(retry, first);
    // Same request id, different body.
    let mut other = body.clone();
    other.records.truncate(1);
    let (s, v) = h.post(&w, TOK_ADMIN, &other).await;
    expect_err(s, &v, "REPLAY_CONFLICT");
    // Stale expected revision.
    let stale = write_req(meta(h, &v0, "w-stale", Some(0)), records[..1].to_vec());
    let (s, v) = h.post(&w, TOK_ADMIN, &stale).await;
    expect_err(s, &v, "STALE_REVISION");
    // Unknown JSON field.
    let mut raw = serde_json::to_value(write_req(
        meta(h, &v0, "w-unknown", None),
        records[..1].to_vec(),
    ))
    .expect("json");
    raw["surprise"] = json!(1);
    let (s, v) = h.post(&w, TOK_ADMIN, &raw).await;
    expect_err(s, &v, "INVALID_ARGUMENT");
    let mut raw = serde_json::to_value(write_req(
        meta(h, &v0, "w-unknown2", None),
        records[..1].to_vec(),
    ))
    .expect("json");
    raw["records"][0]["extra"] = json!("x");
    let (s, v) = h.post(&w, TOK_ADMIN, &raw).await;
    expect_err(s, &v, "INVALID_ARGUMENT");
    // Missing permission.
    let (s, v) = h
        .post(
            &w,
            TOK_READER,
            &write_req(meta(h, &v0, "w-reader", None), records[..1].to_vec()),
        )
        .await;
    expect_err(s, &v, "PERMISSION_DENIED");
    // Cross tenant: absent, not forbidden.
    let (s, v) = h.get(&coll_path(&created, "/manifest"), TOK_B).await;
    expect_err(s, &v, "NOT_FOUND");
    let mut foreign = meta(h, &v0, "w-b", None);
    foreign.tenant_id = tenant(TENANT_B);
    let (s, v) = h
        .post(&w, TOK_B, &write_req(foreign, records[..1].to_vec()))
        .await;
    expect_err(s, &v, "NOT_FOUND");
    // Body naming another tenant than the caller's.
    let mut foreign = meta(h, &v0, "w-tenant", None);
    foreign.tenant_id = tenant(TENANT_B);
    let (s, v) = h
        .post(&w, TOK_ADMIN, &write_req(foreign, records[..1].to_vec()))
        .await;
    expect_err(s, &v, "PERMISSION_DENIED");
    // Oversized bodies are refused before decoding (invalid JSON would otherwise be
    // INVALID_ARGUMENT).
    let max = h.state.config.limits.max_request_bytes;
    let small = h.state.config.limits.small_request_bytes;
    let (s, v) = h.raw(&w, TOK_ADMIN, Some(max + 1), b"").await;
    expect_err(s, &v, "LIMIT_EXCEEDED");
    let get_path = coll_path(&created, "/records:get");
    let (s, v) = h.raw(&get_path, TOK_ADMIN, Some(small + 1), b"").await;
    expect_err(s, &v, "LIMIT_EXCEEDED");
    // Without a Content-Length the body is cut off at the limit while it is read.
    let (s, v) = h
        .raw(&get_path, TOK_ADMIN, None, &vec![b'x'; small + 1])
        .await;
    expect_err(s, &v, "LIMIT_EXCEEDED");
    // Under the limit the same garbage reaches the decoder.
    let (s, v) = h.raw(&get_path, TOK_ADMIN, None, b"xx").await;
    expect_err(s, &v, "INVALID_ARGUMENT");

    // Reads: sealed by default; decrypt needs managed_decrypt.
    let get = coll_path(&created, "/records:get");
    let req = GetRecordsRequest {
        tenant_id: tenant(TENANT_A),
        ids: vec![lid("r1"), lid("r2"), lid("missing")],
        revision: None,
        decrypt: false,
    };
    let g = h.ok(&get, TOK_ADMIN, &req).await;
    assert_eq!(g["missing"], json!(["missing"]));
    let text = g.to_string();
    assert!(!text.contains("secret one"));
    assert!(
        g["records"][0]["sealed"]["body"]["ciphertext"].is_string(),
        "{g}"
    );
    assert!(g["records"][0].get("protected").is_none_or(Value::is_null));
    let reader = GetRecordsRequest {
        decrypt: false,
        ..req.clone()
    };
    let (s, v) = h.post(&get, TOK_READER, &reader).await;
    assert_eq!(s, 200, "{v}");
    let dec = GetRecordsRequest {
        decrypt: true,
        ..req.clone()
    };
    let (s, v) = h.post(&get, TOK_READER, &dec).await;
    expect_err(s, &v, "PERMISSION_DENIED");
    let d = h.ok(&get, TOK_ADMIN, &dec).await;
    assert_eq!(d["records"][0]["protected"]["body"], "secret one");
    assert_eq!(d["records"][1]["protected"]["body"], "secret two");
    // Historic read at generation 1 still works.
    let at1 = GetRecordsRequest {
        revision: Some(1),
        ..req.clone()
    };
    let g1 = h.ok(&get, TOK_ADMIN, &at1).await;
    assert_eq!(g1["data_generation"], 1);

    // Managed search: eventual; nothing projected in this harness unless Qdrant is configured.
    let s_path = coll_path(&created, "/search");
    let sr = h
        .ok(
            &s_path,
            TOK_READER,
            &search(
                TENANT_A,
                "s1",
                SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]),
                2,
            ),
        )
        .await;
    assert_eq!(sr["consistency"], "eventual");
    if h.state.qdrant.is_none() {
        assert_eq!(sr["applied_revision"], 0);
        assert_eq!(sr["hits"], json!([]));
    }
    let mut pinned = search(
        TENANT_A,
        "s2",
        SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]),
        2,
    );
    pinned.revision = Some(1);
    let (s, v) = h.post(&s_path, TOK_READER, &pinned).await;
    expect_err(s, &v, "UNSUPPORTED_CAPABILITY");

    // Delete one record.
    let v1 = view(h, &created).await;
    let del = h
        .ok(
            &coll_path(&created, "/records:delete"),
            TOK_ADMIN,
            &sec_protocol::wire::DeleteRecordsRequest {
                meta: meta(h, &v1, "d1", Some(v1.head.head.access_revision)),
                ids: vec![lid("r3")],
            },
        )
        .await;
    let dr = receipt(&del);
    assert_eq!(dr.receipt.data_generation, 2);
    let g = h
        .ok(
            &get,
            TOK_ADMIN,
            &GetRecordsRequest {
                ids: vec![lid("r3")],
                ..req.clone()
            },
        )
        .await;
    assert_eq!(g["missing"], json!(["r3"]));

    // Operations.
    let cid = created.manifest.manifest.collection_id;
    let (s, op) = h
        .get(
            &format!("/sec/v1/operations/d1?collection_id={cid}"),
            TOK_ADMIN,
        )
        .await;
    assert_eq!(s, 200, "{op}");
    assert_eq!(op["status"], "committed");
    assert_eq!(op["acked"], false);
    let ack = h
        .ok(
            "/sec/v1/operations/d1/ack",
            TOK_ADMIN,
            &json!({"tenant_id": TENANT_A, "collection_id": cid, "request_digest": dr.receipt.request_digest, "checkpoint_commitment": null}),
        )
        .await;
    assert_eq!(ack["acked"], true);
    let (s, v) = h
        .post(
            "/sec/v1/operations/w1/ack",
            TOK_ADMIN,
            &json!({"tenant_id": TENANT_A, "collection_id": cid, "request_digest": dr.receipt.request_digest, "checkpoint_commitment": null}),
        )
        .await;
    expect_err(s, &v, "INVALID_ARGUMENT");
    let (s, v) = h
        .get(
            &format!("/sec/v1/operations/nope?collection_id={cid}"),
            TOK_ADMIN,
        )
        .await;
    expect_err(s, &v, "NOT_FOUND");
    let (s, v) = h
        .get(&format!("/sec/v1/operations/d1?collection_id={cid}"), TOK_B)
        .await;
    expect_err(s, &v, "NOT_FOUND");

    // Export: signed by the authority, sealed records only.
    let ex = h
        .ok(
            &coll_path(&created, "/exports"),
            TOK_ADMIN,
            &CreateExportRequest {
                paged: false,
                tenant_id: tenant(TENANT_A),
                request_id: rid("e1"),
                revision: None,
            },
        )
        .await;
    let export: ExportResponse = serde_json::from_value(ex.clone()).expect("export");
    verify_export_manifest(&h.authority_ref(), &export.manifest).expect("export signature");
    assert_eq!(export.manifest.manifest.item_count, 2);
    assert_eq!(export.manifest.manifest.data_generation, 2);
    assert!(!ex.to_string().contains("secret"));
    let digests: Vec<_> = export
        .items
        .iter()
        .map(|i| sec_service::commands::export_item_digest(i).expect("digest"))
        .collect();
    assert_eq!(
        sec_service::commands::export_content_digest(&digests),
        export.manifest.manifest.content_digest
    );
    let (s, st) = h
        .get(
            &format!(
                "/sec/v1/exports/{}?collection_id={cid}",
                export.manifest.manifest.export_id
            ),
            TOK_ADMIN,
        )
        .await;
    assert_eq!(s, 200, "{st}");
    assert_eq!(st["status"], "completed");
    let (s, v) = h
        .get(
            &format!(
                "/sec/v1/exports/{}?collection_id={cid}",
                export.manifest.manifest.export_id
            ),
            TOK_B,
        )
        .await;
    expect_err(s, &v, "NOT_FOUND");

    // Import: the trusted migration path re-seals plaintext under the new identity.
    let new_m = managed_manifest(h, TENANT_A, 4);
    let imp = h
        .ok(
            "/sec/v1/imports",
            TOK_ADMIN,
            &json!({
                "request_id": "imp1",
                "manifest": new_m,
                "owner_signature": null,
                "records": [records[0].clone(), records[1].clone()],
                "source": export.manifest,
            }),
        )
        .await;
    assert_eq!(imp["imported_records"], 2);
    assert_eq!(
        imp["source_export_id"],
        json!(export.manifest.manifest.export_id)
    );
    let new_view: CollectionView = serde_json::from_value(imp["collection"].clone()).expect("view");
    let d = h
        .ok(
            &coll_path(&new_view, "/records:get"),
            TOK_ADMIN,
            &GetRecordsRequest {
                ids: vec![lid("r1")],
                ..dec.clone()
            },
        )
        .await;
    assert_eq!(d["records"][0]["protected"]["body"], "secret one");
    // Only the request that created the import's collection may resume it: another request
    // id (or another caller replaying the manifest) cannot write into it.
    let (s, v) = h
        .post(
            "/sec/v1/imports",
            TOK_ADMIN,
            &json!({
                "request_id": "imp-other",
                "manifest": new_m,
                "owner_signature": null,
                "records": [records[2].clone()],
                "source": export.manifest,
            }),
        )
        .await;
    expect_err(s, &v, "ALREADY_EXISTS");
    let d = h
        .ok(
            &coll_path(&new_view, "/records:get"),
            TOK_ADMIN,
            &GetRecordsRequest {
                ids: vec![lid("r3")],
                ..dec.clone()
            },
        )
        .await;
    assert!(
        d["records"].as_array().is_none_or(|a| a.is_empty()),
        "nothing was written by the other request: {d}"
    );
    // Import into the same identity is refused.
    let (s, v) = h
        .post(
            "/sec/v1/imports",
            TOK_ADMIN,
            &json!({"request_id": "imp2", "manifest": m, "owner_signature": null, "records": [], "source": export.manifest}),
        )
        .await;
    assert!(s >= 400, "{v}");

    // Delete the collections.
    let (s, v) = h
        .delete(
            &format!("{}?request_id=del1", coll_path(&created, "")),
            TOK_READER,
        )
        .await;
    expect_err(s, &v, "PERMISSION_DENIED");
    let (s, v) = h
        .delete(
            &format!("{}?request_id=del1", coll_path(&created, "")),
            TOK_ADMIN,
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["status"], "deleted");
    let (s, v) = h.get(&coll_path(&created, "/manifest"), TOK_ADMIN).await;
    expect_err(s, &v, "NOT_FOUND");
    let (s, _) = h.delete(&coll_path(&new_view, ""), TOK_ADMIN).await;
    assert_eq!(s, 200);
}

async fn trusted(h: &Harness, fake: &FakeBackend) {
    let info = fake.info().clone();
    let owner = Owner::new();
    let m = trusted_manifest(
        h,
        TENANT_A,
        4,
        &info.profile_name,
        info.context_digest,
        &owner,
    );
    let created = h.create(TOK_ADMIN, &m, None).await;
    let v0 = view(h, &created).await;
    let w = coll_path(&created, "/records:write");
    let corpus = [
        ("t1", [1.0f32, 0.0, 0.0, 0.0], "en", 2020),
        ("t2", [0.9, 0.1, 0.0, 0.0], "de", 2021),
        ("t3", [0.0, 1.0, 0.0, 0.0], "en", 2022),
    ];
    let recs: Vec<RecordWrite> = corpus
        .iter()
        .map(|(id, v, l, y)| plain_ckks_record(id, v.to_vec(), l, *y))
        .collect();
    h.ok(&w, TOK_ADMIN, &write_req(meta(h, &v0, "tw1", None), recs))
        .await;
    // Client-ciphertext ingest signed by the owner.
    let ct = encode_fake_ciphertext(&normalize(&[0.0, 0.0, 1.0, 0.0]));
    let rec = signed_ckks_record(&m, &owner, "t4", ct.clone(), "en", 2023);
    let wr = h
        .ok(
            &w,
            TOK_ADMIN,
            &write_req(meta(h, &v0, "tw2", None), vec![rec]),
        )
        .await;
    let gen2 = receipt(&wr).receipt.data_generation;
    let mut forged = signed_ckks_record(&m, &Owner::new(), "t5", ct, "en", 2023);
    forged.signature.as_mut().expect("sig").key_id = owner.key_id.clone();
    let (s, v) = h
        .post(
            &w,
            TOK_ADMIN,
            &write_req(meta(h, &v0, "tw3", None), vec![forged]),
        )
        .await;
    expect_err(s, &v, "SIGNATURE_INVALID");

    let sp = coll_path(&created, "/search");
    let r = h
        .ok(
            &sp,
            TOK_READER,
            &search(
                TENANT_A,
                "ts1",
                SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]),
                2,
            ),
        )
        .await;
    assert_eq!(r["consistency"], "authoritative");
    assert_eq!(r["applied_revision"], gen2);
    assert_eq!(r["scanned"], 4);
    assert_eq!(r["hits"][0]["logical_id"], "t1");
    assert_eq!(r["hits"][1]["logical_id"], "t2");
    assert_eq!(r["hits"][0]["public"]["lang"], "en");
    // Filter on public fields before scoring.
    let mut f = search(
        TENANT_A,
        "ts2",
        SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]),
        2,
    );
    f.filter = Some(PublicFilter::Match {
        path: path("lang"),
        value: kw("en"),
    });
    let r = h.ok(&sp, TOK_READER, &f).await;
    assert_eq!(r["scanned"], 3);
    assert_eq!(r["hits"][0]["logical_id"], "t1");
    assert_ne!(r["hits"][1]["logical_id"], "t2");
    // Revision pinning: generation 1 does not contain t4.
    let mut p = search(
        TENANT_A,
        "ts3",
        SearchQuery::Vector(vec![0.0, 0.0, 1.0, 0.0]),
        1,
    );
    p.revision = Some(1);
    let r = h.ok(&sp, TOK_READER, &p).await;
    assert_eq!(r["applied_revision"], 1);
    assert_ne!(r["hits"][0]["logical_id"], "t4");
    // Client ciphertext query with a valid and a forged owner signature.
    let qct = encode_fake_ciphertext(&normalize(&[0.0, 0.0, 1.0, 0.0]));
    let qd = sha256(&qct);
    let request_id = rid("ts4");
    let expires = h.state.clock.now_ms() + 30_000;
    let no_filter = sec_protocol::wire::public_filter_digest(None);
    let auth = CkksQueryAuthorization {
        tenant: &m.tenant_id,
        collection: &m.collection_id,
        incarnation: &m.incarnation_id,
        request_id: &request_id,
        context_digest: &info.context_digest,
        ciphertext_digest: &qd,
        revision: None,
        limit: 1,
        filter_digest: &no_filter,
        with_public: true,
        expires_at_unix_ms: expires,
    };
    let sig = sign_ckks_query(&owner.key, &owner.key_id, &auth);
    let q = SearchQuery::Ckks {
        ciphertext: sec_protocol::wire::CkksCiphertextWire {
            context_digest: info.context_digest,
            ciphertext: qct.clone(),
        },
        signature: sig.clone(),
        expires_at_unix_ms: expires,
    };
    let r = h
        .ok(&sp, TOK_READER, &search(TENANT_A, "ts4", q.clone(), 1))
        .await;
    assert_eq!(r["hits"][0]["logical_id"], "t4");
    // The signed query is single-use until it expires (a reader cannot replay it).
    let (s, v) = h
        .post(&sp, TOK_READER, &search(TENANT_A, "ts4", q.clone(), 1))
        .await;
    expect_err(s, &v, "REPLAY_CONFLICT");
    // Filter and with_public are bound: changing what is returned is refused.
    let mut changed = search(TENANT_A, "ts4", q.clone(), 1);
    changed.with_public = false;
    let (s, v) = h.post(&sp, TOK_READER, &changed).await;
    expect_err(s, &v, "SIGNATURE_INVALID");
    let mut filtered = search(TENANT_A, "ts4", q, 1);
    filtered.filter = Some(PublicFilter::Match {
        path: path("lang"),
        value: kw("en"),
    });
    let (s, v) = h.post(&sp, TOK_READER, &filtered).await;
    expect_err(s, &v, "SIGNATURE_INVALID");
    let mut bad = sig;
    bad.bytes[0] ^= 1;
    let q = SearchQuery::Ckks {
        ciphertext: sec_protocol::wire::CkksCiphertextWire {
            context_digest: info.context_digest,
            ciphertext: qct,
        },
        signature: bad,
        expires_at_unix_ms: expires,
    };
    let (s, v) = h
        .post(&sp, TOK_READER, &search(TENANT_A, "ts4", q, 1))
        .await;
    expect_err(s, &v, "SIGNATURE_INVALID");
    // Reads return ciphertext.
    let g = h
        .ok(
            &coll_path(&created, "/records:get"),
            TOK_READER,
            &GetRecordsRequest {
                tenant_id: tenant(TENANT_A),
                ids: vec![lid("t1")],
                revision: None,
                decrypt: false,
            },
        )
        .await;
    assert!(g["records"][0]["ckks"]["ciphertext"].is_string());
    // Rotation is unsupported for this profile (capability table).
    let (s, v) = h
        .post(
            &coll_path(&created, "/keys:rotate"),
            TOK_ADMIN,
            &json!({"request_id": "rot"}),
        )
        .await;
    expect_err(s, &v, "UNSUPPORTED_CAPABILITY");
    let (s, _) = h.delete(&coll_path(&created, ""), TOK_ADMIN).await;
    assert_eq!(s, 200);
}

async fn client(h: &Harness, fake: &FakeBackend) {
    let info = fake.info().clone();
    let owner = Owner::new();
    // A context whose secret key the service holds is never client-side storage.
    let (cname, cdigest) = client_context();
    for (name, digest) in [
        (info.profile_name.as_str(), info.context_digest),
        (cname, info.context_digest),
    ] {
        let svc = client_manifest(TENANT_A, 4, name, digest, &owner);
        let (s, v) = h
            .post(
                "/sec/v1/collections",
                TOK_ADMIN,
                &json!({"request_id": "cc-svc", "manifest": svc, "owner_signature": owner.sign_manifest(&svc)}),
            )
            .await;
        expect_err(s, &v, "CONTEXT_MISMATCH");
    }
    // The owner's own context: the service has no worker and no secret key for it.
    let m = client_manifest(TENANT_A, 4, cname, cdigest, &owner);
    let (s, v) = h
        .post(
            "/sec/v1/collections",
            TOK_ADMIN,
            &json!({"request_id": "cc0", "manifest": m, "owner_signature": null}),
        )
        .await;
    expect_err(s, &v, "SIGNATURE_INVALID");
    let created = h.create(TOK_ADMIN, &m, Some(owner.sign_manifest(&m))).await;
    assert_eq!(
        created.manifest.manifest.profile,
        Profile::ClientCkksStorage
    );
    let v0 = view(h, &created).await;
    let w = coll_path(&created, "/records:write");
    let ct = |x: f32| encode_fake_ciphertext(&normalize(&[x, 1.0, 0.0, 0.0]));
    let recs = vec![
        signed_ckks_record(&m, &owner, "c1", ct(1.0), "en", 2020),
        signed_ckks_record(&m, &owner, "c2", ct(2.0), "de", 2021),
    ];
    // client_ckks writes need expected_revision.
    let (s, v) = h
        .post(
            &w,
            TOK_ADMIN,
            &write_req(meta(h, &v0, "cw0", None), recs.clone()),
        )
        .await;
    assert!(s >= 400, "{v}");
    let wr = h
        .ok(
            &w,
            TOK_ADMIN,
            &write_req(meta(h, &v0, "cw1", Some(0)), recs.clone()),
        )
        .await;
    assert_eq!(receipt(&wr).receipt.access_revision, 1);
    let (s, v) = h
        .post(
            &w,
            TOK_ADMIN,
            &write_req(meta(h, &v0, "cw2", Some(0)), recs.clone()),
        )
        .await;
    expect_err(s, &v, "STALE_REVISION");
    // A replayed (validly signed) older version, or the same version again, is refused at
    // the current revision; a newer version is accepted.
    let c1_old = signed_ckks_record_at(
        &m,
        &owner,
        "c1",
        ct(1.0),
        "en",
        2020,
        recs[0].owner_version.map(|v| v - 1),
    );
    for (rid, rec) in [("cw3", c1_old), ("cw4", recs[0].clone())] {
        let (s, v) = h
            .post(
                &w,
                TOK_ADMIN,
                &write_req(meta(h, &v0, rid, Some(1)), vec![rec]),
            )
            .await;
        expect_err(s, &v, "STALE_REVISION");
    }
    let newer = signed_ckks_record(&m, &owner, "c1", ct(1.0), "en", 2020);
    h.ok(
        &w,
        TOK_ADMIN,
        &write_req(meta(h, &v0, "cw5", Some(1)), vec![newer.clone()]),
    )
    .await;
    let unversioned = signed_ckks_record_at(&m, &owner, "c3", ct(3.0), "en", 2020, None);
    let (s, v) = h
        .post(
            &w,
            TOK_ADMIN,
            &write_req(meta(h, &v0, "cw6", Some(2)), vec![unversioned]),
        )
        .await;
    expect_err(s, &v, "INVALID_ARGUMENT");
    // A deleted record cannot be written back with its old owner-signed version: the store
    // keeps the highest version per id through the delete (before the fix the deleted id had
    // no stored version, so any version was accepted).
    let c3 = signed_ckks_record(&m, &owner, "c3", ct(3.0), "en", 2020);
    h.ok(
        &w,
        TOK_ADMIN,
        &write_req(meta(h, &v0, "cw7", Some(2)), vec![c3.clone()]),
    )
    .await;
    h.ok(
        &coll_path(&created, "/records:delete"),
        TOK_ADMIN,
        &sec_protocol::wire::DeleteRecordsRequest {
            meta: meta(h, &v0, "cd1", Some(3)),
            ids: vec![lid("c3")],
        },
    )
    .await;
    let (s, v) = h
        .post(
            &w,
            TOK_ADMIN,
            &write_req(meta(h, &v0, "cw8", Some(4)), vec![c3]),
        )
        .await;
    expect_err(s, &v, "STALE_REVISION");
    let recs = vec![newer, recs[1].clone()];
    let g = h
        .ok(
            &coll_path(&created, "/records:get"),
            TOK_READER,
            &GetRecordsRequest {
                tenant_id: tenant(TENANT_A),
                ids: vec![lid("c1")],
                revision: None,
                decrypt: false,
            },
        )
        .await;
    assert!(g["records"][0]["signature"].is_object(), "{g}");
    assert_eq!(
        g["records"][0]["owner_version"].as_u64(),
        recs[0].owner_version,
        "{g}"
    );
    let (s, v) = h
        .post(
            &coll_path(&created, "/search"),
            TOK_READER,
            &search(
                TENANT_A,
                "cs",
                SearchQuery::Vector(vec![1.0, 0.0, 0.0, 0.0]),
                1,
            ),
        )
        .await;
    expect_err(s, &v, "UNSUPPORTED_CAPABILITY");
    // Export, then import into a new identity with records re-bound by the owner.
    let ex = h
        .ok(
            &coll_path(&created, "/exports"),
            TOK_ADMIN,
            &CreateExportRequest {
                paged: false,
                tenant_id: tenant(TENANT_A),
                request_id: rid("ce1"),
                revision: None,
            },
        )
        .await;
    let export: ExportResponse = serde_json::from_value(ex).expect("export");
    assert_eq!(export.manifest.manifest.item_count, 2);
    let mut new_m = m.clone();
    new_m.collection_id = sec_protocol::ids::CollectionId::new_random();
    new_m.incarnation_id = sec_protocol::ids::IncarnationId::new_random();
    // Records signed for the OLD identity are refused.
    let (s, v) = h
        .post(
            "/sec/v1/imports",
            TOK_ADMIN,
            &json!({"request_id": "ci0", "manifest": new_m, "owner_signature": owner.sign_manifest(&new_m), "records": recs, "source": export.manifest}),
        )
        .await;
    expect_err(s, &v, "SIGNATURE_INVALID");
    let rebound = vec![
        signed_ckks_record(&new_m, &owner, "c1", ct(1.0), "en", 2020),
        signed_ckks_record(&new_m, &owner, "c2", ct(2.0), "de", 2021),
    ];
    let imp = h
        .ok(
            "/sec/v1/imports",
            TOK_ADMIN,
            &json!({"request_id": "ci1", "manifest": new_m, "owner_signature": owner.sign_manifest(&new_m), "records": rebound, "source": export.manifest}),
        )
        .await;
    assert_eq!(imp["imported_records"], 2);
    // The reader lacks `restore`.
    let (s, v) = h
        .post(
            "/sec/v1/imports",
            TOK_READER,
            &json!({"request_id": "ci2", "manifest": new_m, "owner_signature": owner.sign_manifest(&new_m), "records": [], "source": null}),
        )
        .await;
    assert!(s >= 400, "{v}");
    let nv: CollectionView = serde_json::from_value(imp["collection"].clone()).expect("view");
    for v in [&created, &nv] {
        let (s, _) = h.delete(&coll_path(v, ""), TOK_ADMIN).await;
        assert_eq!(s, 200);
    }
}

/// Backend that lets a test act at the first scoring call (lease expiry, concurrent writes).
pub struct HookedBackend {
    pub inner: Arc<dyn CkksBackend>,
    pub hook: tokio::sync::Mutex<Option<futures::future::BoxFuture<'static, ()>>>,
}

#[async_trait::async_trait]
impl CkksBackend for HookedBackend {
    async fn context_info(&self) -> Result<sec_ckks::ContextInfo, sec_protocol::SecError> {
        self.inner.context_info().await
    }
    async fn export_public(&self) -> Result<sec_ckks::PublicMaterial, sec_protocol::SecError> {
        self.inner.export_public().await
    }
    async fn encrypt(&self, v: &[Vec<f64>]) -> Result<Vec<Vec<u8>>, sec_protocol::SecError> {
        self.inner.encrypt(v).await
    }
    async fn score_batch(
        &self,
        plan: &sec_ckks::EvalPlan,
        q: &[u8],
        r: &[&[u8]],
    ) -> Result<Vec<f64>, sec_protocol::SecError> {
        let hook = self.hook.lock().await.take();
        if let Some(h) = hook {
            h.await;
        }
        self.inner.score_batch(plan, q, r).await
    }
}
