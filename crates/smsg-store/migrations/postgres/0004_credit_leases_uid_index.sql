-- Index credit_leases(uid) so per-uid aggregations and peer-lease revocations
-- (fetch_cluster_quotas_tx, apply_quota_change) avoid sequential scans.
CREATE INDEX IF NOT EXISTS idx_credit_leases_uid ON credit_leases (uid);
