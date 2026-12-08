-- Separate transaction for submit_log status normalization so DDL in 0002 does not hold
-- ACCESS EXCLUSIVE locks on groups/users/submit_log during the full-table UPDATE.
UPDATE submit_log SET status = UPPER(status) WHERE status != UPPER(status);
