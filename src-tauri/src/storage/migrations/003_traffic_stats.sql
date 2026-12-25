-- 003_traffic_stats.sql: Daily local traffic usage aggregation table

CREATE TABLE IF NOT EXISTS traffic_daily_stats (
    date TEXT PRIMARY KEY NOT NULL,
    proxy_up INTEGER NOT NULL DEFAULT 0,
    proxy_down INTEGER NOT NULL DEFAULT 0,
    direct_up INTEGER NOT NULL DEFAULT 0,
    direct_down INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_traffic_daily_stats_updated ON traffic_daily_stats(updated_at DESC);
