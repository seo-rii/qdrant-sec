-- 0002: review hardening.

-- Collection ids are global: Qdrant projection names and point ids derive from them, and a
-- second tenant must never be able to claim an id that is already in use (any status, deleted
-- included: projection generations of a deleted collection may still exist in Qdrant).
CREATE UNIQUE INDEX collections_global_id ON collections (collection_id);

-- Import that created the collection: only the same request id may resume it.
ALTER TABLE collections ADD COLUMN origin_request_id text NULL;

-- Request that opened a private session and the digest of the grant the service signed for it.
ALTER TABLE sessions ADD COLUMN request_id text NULL;
ALTER TABLE sessions ADD COLUMN grant_digest bytea NULL CHECK (octet_length(grant_digest) = 32);

-- A retired generation claimed for deletion refuses new projection leases.
ALTER TABLE projection_generations DROP CONSTRAINT projection_generations_status_check;
ALTER TABLE projection_generations ADD CONSTRAINT projection_generations_status_check
    CHECK (status IN ('building', 'ready', 'active', 'retired', 'dropping', 'dropped'));
