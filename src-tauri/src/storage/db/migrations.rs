use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};

use super::StorageResult;

const MIGRATION_001: &str = include_str!("../migrations/001_initial.sql");
const MIGRATION_002: &str = include_str!("../migrations/002_routing.sql");
const MIGRATION_003: &str = include_str!("../migrations/003_traffic_stats.sql");

struct Migration {
    version: i32,
    name: &'static str,
    sql: &'static str,
}

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "001_initial",
        sql: MIGRATION_001,
    },
    Migration {
        version: 2,
        name: "002_routing",
        sql: MIGRATION_002,
    },
    Migration {
        version: 3,
        name: "003_traffic_stats",
        sql: MIGRATION_003,
    },
    Migration {
        version: 4,
        name: "004_group_filters",
        sql: include_str!("../migrations/004_group_filters.sql"),
    },
];

pub(super) fn run_migrations(conn: &mut Connection) -> StorageResult<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY NOT NULL,
            name TEXT NOT NULL,
            applied_at INTEGER NOT NULL
        )",
        [],
    )?;

    for migration in MIGRATIONS {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let applied: Option<i32> = tx
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = ?1",
                params![migration.version],
                |row| row.get(0),
            )
            .optional()?;

        if applied.is_none() {
            tx.execute_batch(migration.sql)?;
            tx.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![migration.version, migration.name, Utc::now().timestamp()],
            )?;
        }
        tx.commit()?;
    }

    // Composite covering index accelerates ordered node listing on large subscriptions
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_nodes_sort_created ON nodes(sort_order ASC, created_at ASC);",
    )?;

    // WP-08: Idempotent column addition so existing DBs gain explicit HTTP opt-in tracking
    // without consuming migration version 3 (reserved for WP-05 encryption).
    ensure_column(
        conn,
        "subscriptions",
        "allow_insecure_http",
        "INTEGER NOT NULL DEFAULT 0",
    )?;

    Ok(())
}

fn ensure_column(
    conn: &Connection,
    table: &str,
    column: &str,
    definition: &str,
) -> StorageResult<()> {
    let has_column = {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let mut rows = stmt.query([])?;
        let mut found = false;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            if name.eq_ignore_ascii_case(column) {
                found = true;
                break;
            }
        }
        found
    };
    if !has_column {
        conn.execute_batch(&format!(
            "ALTER TABLE {table} ADD COLUMN {column} {definition};"
        ))?;
    }
    Ok(())
}
