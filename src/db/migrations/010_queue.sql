-- Schema v10: free-tier queue position (ADR 0054). `queued_at` starts as `created_at` and moves to
-- the restore time when an item leaves the Trash, so the first items by queue are the active ones.

ALTER TABLE items ADD COLUMN queued_at INTEGER NOT NULL DEFAULT 0;
UPDATE items SET queued_at = created_at;
