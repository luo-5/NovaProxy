-- Preserve imported groups. Only explicitly created policies are user-owned.
ALTER TABLE groups ADD COLUMN filter_regex TEXT;
ALTER TABLE groups ADD COLUMN exclude_regex TEXT;
ALTER TABLE groups ADD COLUMN subscription_id TEXT;
ALTER TABLE groups ADD COLUMN tolerance_ms INTEGER;
ALTER TABLE groups ADD COLUMN is_user_defined INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_nodes_sub_order ON nodes(subscription_id, sort_order, created_at);
-- idx_latency_history_node_time(node_id, tested_at DESC) already exists in 001.
