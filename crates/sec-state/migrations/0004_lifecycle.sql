-- 0004: bounded hot paths, paged version GC and the collection deletion lifecycle.
-- Shipped migration files are immutable (their checksum is verified at every start).

-- Deletion lifecycle (RECOVERY.md §11.3): `deleted` is set together with `deleted_at_ms` and the
-- request id that deleted the collection (an exact retry of that request is answered again).
-- The collection's projection generations are claimed for deletion (`dropping`) in the same
-- transaction; the service drops them from Qdrant and the GC pass purges every other row of
-- the collection once they are all dropped and the history retention has passed. The
-- `collections` and `collection_heads` rows stay as a tombstone: collection ids are global and
-- are never reused.
ALTER TABLE collections ADD COLUMN deleted_at_ms bigint NULL;
ALTER TABLE collections ADD COLUMN delete_request_id text NULL;
ALTER TABLE collections ADD COLUMN purged_at_ms bigint NULL;
CREATE INDEX collections_pending_purge ON collections (tenant_id, collection_id)
    WHERE status = 'deleted' AND purged_at_ms IS NULL;

-- Collections deleted before this migration: start their retention now and hand their
-- generations to the cleanup.
UPDATE collections SET deleted_at_ms = (extract(epoch FROM now()) * 1000)::bigint
    WHERE status = 'deleted';
UPDATE projection_generations p SET status = 'dropping'
    FROM collections c
    WHERE c.tenant_id = p.tenant_id AND c.collection_id = p.collection_id
      AND c.status = 'deleted' AND p.status <> 'dropped';
UPDATE collection_heads h SET active_projection_generation = NULL
    FROM collections c
    WHERE c.tenant_id = h.tenant_id AND c.collection_id = h.collection_id
      AND c.status = 'deleted';
-- The purge deletes a collection's outbox rows by collection.
CREATE INDEX outbox_collection ON outbox (tenant_id, collection_id);

-- Paged version GC: versions newer than the last completed pass are found through these
-- indexes, so a pass with nothing new reads nothing and a pass with new versions reads only
-- them (and the older versions of the same keys).
ALTER TABLE collection_heads ADD COLUMN record_gc_done bigint NOT NULL DEFAULT 0;
ALTER TABLE collection_heads ADD COLUMN bucket_gc_done bigint NOT NULL DEFAULT 0;
CREATE INDEX records_generation ON records (tenant_id, collection_id, data_generation, logical_id);
CREATE INDEX bucket_versions_revision
    ON bucket_versions (tenant_id, collection_id, write_revision, index_name, bucket_id);

-- Unresolved private sessions are expired non-recovery sessions: opening a session, expiring
-- one and status changes read only these, not the whole retained session history.
CREATE INDEX sessions_expired_roots ON sessions (tenant_id, collection_id)
    WHERE status = 'expired' AND kind <> 'recovery';

-- Hot projection paths read live generations only; dropped rows are history.
CREATE INDEX projection_generations_live ON projection_generations (tenant_id, collection_id, generation)
    WHERE status <> 'dropped';
