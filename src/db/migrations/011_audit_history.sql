-- Schema v11: security score history and opt-in breach check results (ADR 0056).
-- `score_history` holds one row per UTC day; `breach_records` one row per item. A breach row is
-- only valid while the item's password field still has `password_updated_at`; `checked_at` is
-- NULL once the user cleared the results.

CREATE TABLE score_history (
    day         INTEGER PRIMARY KEY,
    score       INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    updated_at  INTEGER NOT NULL,
    updated_by  TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE breach_records (
    item_id             TEXT PRIMARY KEY,
    count               INTEGER NOT NULL CHECK (count >= 0),
    password_updated_at INTEGER NOT NULL,
    checked_at          INTEGER,
    updated_at          INTEGER NOT NULL,
    updated_by          TEXT NOT NULL DEFAULT ''
) STRICT;
