-- 0006: idempotent and paged exports, durable single-use keys, CKKS query budgets, tenant
-- quotas, answerable abandon retries.
-- Shipped migration files are immutable (their checksum is verified at every start).

-- The request that created an export (NULL for exports made before this migration). An exact
-- retry continues the same export; another request under the same id is refused.
-- `manifest_digest` is the collection manifest the export was produced under.
ALTER TABLE exports ADD COLUMN request_id text NULL;
ALTER TABLE exports ADD COLUMN request_digest bytea NULL CHECK (octet_length(request_digest) = 32);
ALTER TABLE exports ADD COLUMN manifest_digest bytea NULL CHECK (octet_length(manifest_digest) = 32);
ALTER TABLE exports ADD CONSTRAINT exports_request_key
    CHECK ((request_id IS NULL) = (request_digest IS NULL));
CREATE UNIQUE INDEX exports_request_id ON exports (tenant_id, collection_id, request_id)
    WHERE request_id IS NOT NULL;

-- Read windows revealed by the sessions a signed abandon gave up: an exact retry whose first
-- answer was lost returns them again, so the owner can refresh those positions. NULL for opens
-- and for abandons consumed before this migration.
ALTER TABLE owner_requests ADD COLUMN revealed_windows jsonb NULL;

-- Keys accepted once until `valid_until_ms`, across instances and restarts: request nonces of
-- record writes (reserved in the write's own transaction) and request ids of owner-signed CKKS
-- queries.
CREATE TABLE single_use_keys (
    tenant_id       text   NOT NULL,
    collection_id   uuid   NOT NULL,
    kind            text   NOT NULL CHECK (kind IN ('request_nonce', 'ckks_query')),
    key             bytea  NOT NULL CHECK (octet_length(key) BETWEEN 1 AND 256),
    request_digest  bytea  NOT NULL CHECK (octet_length(request_digest) = 32),
    valid_until_ms  bigint NOT NULL,
    PRIMARY KEY (tenant_id, collection_id, kind, key),
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id)
);
CREATE INDEX single_use_keys_valid_until
    ON single_use_keys (tenant_id, collection_id, valid_until_ms);

-- Scored CKKS queries of a collection in its current fixed window (query budget).
CREATE TABLE ckks_query_usage (
    tenant_id        text   NOT NULL,
    collection_id    uuid   NOT NULL,
    window_start_ms  bigint NOT NULL,
    used             bigint NOT NULL CHECK (used >= 0),
    PRIMARY KEY (tenant_id, collection_id),
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id)
);

-- Number of `operations` rows of a collection, maintained by statement triggers (every
-- statement that inserts or deletes operations runs under the collection's head lock). A
-- tenant's retained operations are the sum over its collections.
ALTER TABLE collection_heads
    ADD COLUMN retained_operations bigint NOT NULL DEFAULT 0 CHECK (retained_operations >= 0);
UPDATE collection_heads h SET retained_operations = n.total
    FROM (SELECT tenant_id, collection_id, count(*) AS total
          FROM operations GROUP BY tenant_id, collection_id) n
    WHERE n.tenant_id = h.tenant_id AND n.collection_id = h.collection_id;

CREATE FUNCTION operations_count_inserted() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE collection_heads h SET retained_operations = h.retained_operations + n.total
        FROM (SELECT tenant_id, collection_id, count(*) AS total
              FROM inserted GROUP BY tenant_id, collection_id) n
        WHERE n.tenant_id = h.tenant_id AND n.collection_id = h.collection_id;
    RETURN NULL;
END $$;
CREATE FUNCTION operations_count_deleted() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE collection_heads h SET retained_operations = h.retained_operations - n.total
        FROM (SELECT tenant_id, collection_id, count(*) AS total
              FROM deleted GROUP BY tenant_id, collection_id) n
        WHERE n.tenant_id = h.tenant_id AND n.collection_id = h.collection_id;
    RETURN NULL;
END $$;
CREATE TRIGGER operations_inserted AFTER INSERT ON operations
    REFERENCING NEW TABLE AS inserted
    FOR EACH STATEMENT EXECUTE FUNCTION operations_count_inserted();
CREATE TRIGGER operations_deleted AFTER DELETE ON operations
    REFERENCING OLD TABLE AS deleted
    FOR EACH STATEMENT EXECUTE FUNCTION operations_count_deleted();
