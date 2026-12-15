-- v0.6.3: persist per-user late-billing escrow across StandaloneLedger restarts.

ALTER TABLE user_quotas ADD COLUMN escrowed_micros INTEGER NOT NULL DEFAULT 0;
