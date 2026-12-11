-- Schema v9: Premium expiry record (ADR 0048), at most one row per store. `expires_at` is NULL
-- exactly for a Lifetime entry.

CREATE TABLE premium_records (
    store       TEXT PRIMARY KEY CHECK (store IN ('apple', 'google')),
    lifetime    INTEGER NOT NULL CHECK (lifetime IN (0, 1)),
    expires_at  INTEGER,
    updated_at  INTEGER NOT NULL,
    updated_by  TEXT NOT NULL DEFAULT '',
    CHECK ((lifetime = 1) = (expires_at IS NULL))
) STRICT;
