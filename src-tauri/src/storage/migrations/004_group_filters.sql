-- The migration runner adds the group filter columns idempotently before this index.
CREATE INDEX IF NOT EXISTS idx_nodes_sub_order ON nodes(subscription_id, sort_order, created_at);
-- idx_latency_history_node_time(node_id, tested_at DESC) already exists in 001.
