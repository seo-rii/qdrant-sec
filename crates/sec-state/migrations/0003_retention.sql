-- 0003: bounded history (retention contract, RECOVERY.md §11.2) and owner request replay keys.

-- Released leases are deleted on release and expired ones by gc_history, so lease reads only
-- see live leases (plus expired ones not yet collected).
DELETE FROM read_leases WHERE released;
CREATE INDEX read_leases_expiry ON read_leases (tenant_id, collection_id, expires_at_ms);

-- gc_history scans.
-- Collectable operations only: committed private operations (their compact receipt and request
-- digest) are kept for the collection incarnation's lifetime (spec §15), prepared ones until
-- they finish.
CREATE INDEX operations_collectable ON operations (tenant_id, collection_id, created_at_ms)
    WHERE status = 'aborted' OR (status = 'committed' AND session_id IS NULL
        AND operation NOT IN ('private_bulk_load', 'private_commit', 'private_recover'));
CREATE INDEX sessions_finished ON sessions (tenant_id, collection_id, expires_at_ms)
    WHERE status <> 'open';
CREATE INDEX exports_finished ON exports (tenant_id, collection_id, created_at_ms)
    WHERE status <> 'producing';
CREATE INDEX outbox_done ON outbox (completed_at_ms) WHERE status = 'done';

-- Consumed owner-signed private open/abandon messages, by digest of the signed message, kept
-- for the history retention past the end of their acceptance window (expires_at + clock skew;
-- the margin covers service instances whose clocks lag the collecting one). A captured
-- signature is refused once used (except the idempotent re-open of the still open session it
-- opened) and after the window by the expiry check.
CREATE TABLE owner_requests (
    tenant_id        text   NOT NULL,
    collection_id    uuid   NOT NULL,
    request_digest   bytea  NOT NULL CHECK (octet_length(request_digest) = 32),
    purpose          text   NOT NULL CHECK (purpose IN ('open', 'abandon')),
    request_id       text   NOT NULL,
    session_id       uuid   NULL,
    valid_until_ms   bigint NOT NULL,
    created_at_ms    bigint NOT NULL,
    PRIMARY KEY (tenant_id, collection_id, request_digest),
    FOREIGN KEY (tenant_id, collection_id) REFERENCES collections (tenant_id, collection_id),
    CHECK ((purpose = 'open') = (session_id IS NOT NULL))
);
-- One signed abandon per request id.
CREATE UNIQUE INDEX owner_requests_abandon_id ON owner_requests (tenant_id, collection_id, request_id)
    WHERE purpose = 'abandon';
CREATE INDEX owner_requests_valid_until ON owner_requests (tenant_id, collection_id, valid_until_ms);
