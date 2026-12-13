-- qdrant-sec v2 state store, initial schema (spec §14.1, design §5).
--
-- Rules:
--  * Every collection-scoped row key starts with (tenant_id, collection_id).
--  * Digests and ciphertext are bytea; jsonb only holds already-validated DTOs
--    (signed manifest, signatures, receipts, root sets, prepared commit bindings).
--  * No private keys, position maps, stashes or checkpoint bodies are ever stored:
--    only checkpoint commitments.
--  * Text keys that define scan order use COLLATE "C" (byte order = Rust `str` order).
--  * u64 counters are stored in bigint and checked to stay below 2^63 by the application.

CREATE TABLE collections (
    tenant_id        text   NOT NULL,
    collection_id    uuid   NOT NULL,
    incarnation_id   uuid   NOT NULL,
    profile          text   NOT NULL,
    manifest         jsonb  NOT NULL,           -- SignedManifest
    manifest_digest  bytea  NOT NULL CHECK (octet_length(manifest_digest) = 32),
    policy_digest    bytea  NOT NULL CHECK (octet_length(policy_digest) = 32),
    status           text   NOT NULL CHECK (status IN ('active', 'recovery_required', 'frozen', 'deleted')),
    created_at_ms    bigint NOT NULL,
    PRIMARY KEY (tenant_id, collection_id)
);

-- The serialization point of every head transition (SELECT ... FOR UPDATE).
CREATE TABLE collection_heads (
    tenant_id                     text   NOT NULL,
    collection_id                 uuid   NOT NULL,
    incarnation_id                uuid   NOT NULL,
    manifest_digest               bytea  NOT NULL CHECK (octet_length(manifest_digest) = 32),
    data_generation               bigint NOT NULL CHECK (data_generation >= 0),
    access_revision               bigint NOT NULL CHECK (access_revision >= 0),
    root_set                      jsonb  NOT NULL,   -- Vec<RootEntry>, sorted by index name
    checkpoint_commitment         bytea  NULL CHECK (octet_length(checkpoint_commitment) = 32),
    last_request_digest           bytea  NULL CHECK (octet_length(last_request_digest) = 32),
    head_signature                jsonb  NOT NULL,   -- Signature over the head
    lease_generation              bigint NOT NULL DEFAULT 0,
    fence                         bigint NOT NULL DEFAULT 0,
    frozen_by_export              uuid   NULL,
    active_projection_generation  bigint NULL,
    record_gc_floor               bigint NOT NULL DEFAULT 0,
    bucket_gc_floor               bigint NOT NULL DEFAULT 0,
    acked_access_revision         bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, collection_id),
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id)
);

-- Immutable record versions; a tombstone is a version without content.
CREATE TABLE records (
    tenant_id        text   NOT NULL,
    collection_id    uuid   NOT NULL,
    logical_id       text   COLLATE "C" NOT NULL,
    data_generation  bigint NOT NULL,
    tombstone        boolean NOT NULL,
    public_fields    jsonb  NULL,
    vector           bytea  NULL,                -- public vector, f32 little endian
    sealed           bytea  NULL,                -- ciphertext-bearing part (envelopes, CKKS, signature)
    PRIMARY KEY (tenant_id, collection_id, logical_id, data_generation),
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id),
    CHECK (tombstone = (sealed IS NULL))
);

CREATE TABLE bucket_versions (
    tenant_id       text   NOT NULL,
    collection_id   uuid   NOT NULL,
    index_name      text   COLLATE "C" NOT NULL,
    bucket_id       bigint NOT NULL CHECK (bucket_id >= 0),
    write_revision  bigint NOT NULL CHECK (write_revision >= 1),
    ciphertext      bytea  NOT NULL,
    node_hash       bytea  NOT NULL CHECK (octet_length(node_hash) = 32),
    PRIMARY KEY (tenant_id, collection_id, index_name, bucket_id, write_revision),
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id)
);

CREATE TABLE sessions (
    tenant_id                  text   NOT NULL,
    collection_id              uuid   NOT NULL,
    session_id                 uuid   NOT NULL,
    kind                       text   NOT NULL CHECK (kind IN ('genesis', 'search', 'recovery')),
    original_session_id        uuid   NULL,
    owner_key_id               text   NOT NULL,
    lease_generation           bigint NOT NULL,
    fence                      bigint NOT NULL,
    baseline_data_generation   bigint NOT NULL,
    baseline_access_revision   bigint NOT NULL,
    baseline_roots             jsonb  NOT NULL,
    opened_at_ms               bigint NOT NULL,
    expires_at_ms              bigint NOT NULL,
    status                     text   NOT NULL CHECK (status IN ('open', 'committed', 'aborted', 'expired', 'recovered')),
    prepared_request_id        text   NULL,
    prepared_request_digest    bytea  NULL CHECK (octet_length(prepared_request_digest) = 32),
    PRIMARY KEY (tenant_id, collection_id, session_id),
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id),
    CHECK ((kind = 'recovery') = (original_session_id IS NOT NULL))
);
-- One active private session per collection (spec §13.2).
CREATE UNIQUE INDEX sessions_one_open ON sessions (tenant_id, collection_id) WHERE status = 'open';
CREATE UNIQUE INDEX sessions_fence ON sessions (tenant_id, collection_id, fence);
CREATE INDEX sessions_original ON sessions (tenant_id, collection_id, original_session_id)
    WHERE original_session_id IS NOT NULL;
CREATE INDEX sessions_due ON sessions (expires_at_ms) WHERE status = 'open';

-- Written before the server answers a window (spec §14.1). Leaves are ordered, duplicates kept.
CREATE TABLE read_windows (
    tenant_id       text   NOT NULL,
    collection_id   uuid   NOT NULL,
    session_id      uuid   NOT NULL,
    seq             integer NOT NULL CHECK (seq >= 0),
    index_name      text   COLLATE "C" NOT NULL,
    leaves          bytea  NOT NULL,              -- u64 big endian each
    window_digest   bytea  NOT NULL CHECK (octet_length(window_digest) = 32),
    fence           bigint NOT NULL,
    baseline_access_revision bigint NOT NULL,
    replay          boolean NOT NULL,
    recorded_at_ms  bigint NOT NULL,
    PRIMARY KEY (tenant_id, collection_id, session_id, seq),
    FOREIGN KEY (tenant_id, collection_id, session_id) REFERENCES sessions (tenant_id, collection_id, session_id)
);

-- Prepared writeback, invisible to serving until commit.
CREATE TABLE staged_buckets (
    tenant_id       text   NOT NULL,
    collection_id   uuid   NOT NULL,
    session_id      uuid   NOT NULL,
    index_name      text   COLLATE "C" NOT NULL,
    bucket_id       bigint NOT NULL,
    chunk_seq       integer NOT NULL,
    write_revision  bigint NOT NULL,
    ciphertext      bytea  NOT NULL,
    PRIMARY KEY (tenant_id, collection_id, session_id, index_name, bucket_id),
    FOREIGN KEY (tenant_id, collection_id, session_id) REFERENCES sessions (tenant_id, collection_id, session_id)
);

CREATE TABLE staged_chunks (
    tenant_id       text   NOT NULL,
    collection_id   uuid   NOT NULL,
    session_id      uuid   NOT NULL,
    index_name      text   COLLATE "C" NOT NULL,
    chunk_seq       integer NOT NULL,
    chunk_digest    bytea  NOT NULL CHECK (octet_length(chunk_digest) = 32),
    PRIMARY KEY (tenant_id, collection_id, session_id, index_name, chunk_seq),
    FOREIGN KEY (tenant_id, collection_id, session_id) REFERENCES sessions (tenant_id, collection_id, session_id)
);

-- Request idempotency and outcomes (spec §15). Receipts are kept for the incarnation lifetime.
CREATE TABLE operations (
    tenant_id         text   NOT NULL,
    collection_id     uuid   NOT NULL,
    request_id        text   NOT NULL,
    request_digest    bytea  NOT NULL CHECK (octet_length(request_digest) = 32),
    operation         text   NOT NULL,
    status            text   NOT NULL CHECK (status IN ('prepared', 'committed', 'aborted')),
    session_id        uuid   NULL,
    receipt           jsonb  NULL,               -- SignedReceipt
    prepared_binding  jsonb  NULL,               -- PrivateCommitBinding
    acked             boolean NOT NULL DEFAULT false,
    ack_checkpoint    bytea  NULL CHECK (octet_length(ack_checkpoint) = 32),
    created_at_ms     bigint NOT NULL,
    PRIMARY KEY (tenant_id, collection_id, request_id),
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id)
);
CREATE UNIQUE INDEX operations_digest ON operations (tenant_id, collection_id, request_digest);
CREATE INDEX operations_session ON operations (tenant_id, collection_id, session_id)
    WHERE session_id IS NOT NULL;

-- Managed AEAD nonce lineage per (key_id, key_epoch) (design §14). Not collection scoped.
CREATE TABLE nonce_writers (
    key_id          text   NOT NULL,
    key_epoch       bigint NOT NULL,
    writer_epoch    bigint NOT NULL CHECK (writer_epoch BETWEEN 1 AND 4294967295),
    next_counter    bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (key_id, key_epoch, writer_epoch)
);

CREATE TABLE nonce_ranges (
    key_id          text   NOT NULL,
    key_epoch       bigint NOT NULL,
    writer_epoch    bigint NOT NULL,
    range_start     bigint NOT NULL,
    range_end       bigint NOT NULL CHECK (range_end > range_start),
    PRIMARY KEY (key_id, key_epoch, writer_epoch, range_start),
    FOREIGN KEY (key_id, key_epoch, writer_epoch) REFERENCES nonce_writers (key_id, key_epoch, writer_epoch)
);

CREATE TABLE nonce_usage (
    key_id            text   NOT NULL,
    key_epoch         bigint NOT NULL,
    used              bigint NOT NULL DEFAULT 0 CHECK (used >= 0),
    max_writer_epoch  bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (key_id, key_epoch)
);

CREATE TABLE outbox (
    id                bigserial PRIMARY KEY,
    tenant_id         text   NOT NULL,
    collection_id     uuid   NOT NULL,
    kind              jsonb  NOT NULL,           -- OutboxKind
    status            text   NOT NULL CHECK (status IN ('pending', 'done')),
    claim_token       uuid   NULL,
    claimed_until_ms  bigint NULL,
    attempts          integer NOT NULL DEFAULT 0,
    created_at_ms     bigint NOT NULL,
    completed_at_ms   bigint NULL,
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id)
);
CREATE INDEX outbox_pending ON outbox (id) WHERE status = 'pending';

CREATE TABLE projection_generations (
    tenant_id        text   NOT NULL,
    collection_id    uuid   NOT NULL,
    generation       bigint NOT NULL CHECK (generation >= 1),
    source_revision  bigint NOT NULL,
    status           text   NOT NULL CHECK (status IN ('building', 'ready', 'active', 'retired', 'dropped')),
    point_count      bigint NULL,
    created_at_ms    bigint NOT NULL,
    activated_at_ms  bigint NULL,
    retired_at_ms    bigint NULL,
    PRIMARY KEY (tenant_id, collection_id, generation),
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id)
);

CREATE TABLE read_leases (
    tenant_id              text   NOT NULL,
    collection_id          uuid   NOT NULL,
    lease_id               uuid   NOT NULL,
    purpose                text   NOT NULL CHECK (purpose IN ('scan', 'export', 'projection')),
    export_id              uuid   NULL,
    projection_generation  bigint NULL,
    data_generation        bigint NOT NULL,
    access_revision        bigint NOT NULL,
    expires_at_ms          bigint NOT NULL,
    released               boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, collection_id, lease_id),
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id)
);

CREATE TABLE exports (
    tenant_id              text   NOT NULL,
    collection_id          uuid   NOT NULL,
    export_id              uuid   NOT NULL,
    status                 text   NOT NULL CHECK (status IN ('producing', 'completed', 'aborted')),
    data_generation        bigint NOT NULL,
    access_revision        bigint NOT NULL,
    root_set               jsonb  NOT NULL,
    checkpoint_commitment  bytea  NULL CHECK (octet_length(checkpoint_commitment) = 32),
    lease_id               uuid   NOT NULL,
    freezes_sessions       boolean NOT NULL,
    created_at_ms          bigint NOT NULL,
    finished_at_ms         bigint NULL,
    PRIMARY KEY (tenant_id, collection_id, export_id),
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id)
);
