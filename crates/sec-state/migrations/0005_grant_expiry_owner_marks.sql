-- 0005: stable session grants and client_ckks_storage owner version marks.
-- Shipped migration files are immutable (their checksum is verified at every start).

-- Lease end the service signed into a session's grant. Renewal by progress moves
-- `expires_at_ms`; the grant (and the grant digest the service records) keeps this value, so an
-- idempotent re-open re-signs the identical grant. NULL for sessions opened before this
-- migration: their grant falls back to `expires_at_ms`.
ALTER TABLE sessions ADD COLUMN grant_expires_at_ms bigint NULL;

-- Highest owner record version ever written per logical id of a client_ckks_storage
-- collection (SECURITY_MODEL §2.3). Kept through deletes and record version GC, so an old
-- owner-signed record cannot be written back after its id was deleted. `owner_version` holds
-- the u64 version with its top bit flipped (order-preserving in bigint). Purged with the
-- collection.
CREATE TABLE record_owner_marks (
    tenant_id      text   NOT NULL,
    collection_id  uuid   NOT NULL,
    logical_id     text   NOT NULL,
    owner_version  bigint NOT NULL,
    PRIMARY KEY (tenant_id, collection_id, logical_id),
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id)
);
