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
    // Hold the same write lock for column discovery, ALTER, index creation
    // and migration bookkeeping, including concurrent GUI/daemon startup.
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY NOT NULL,
            name TEXT NOT NULL,
            applied_at INTEGER NOT NULL
        )",
        [],
    )?;

    for migration in MIGRATIONS {
        let applied: Option<i32> = tx
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = ?1",
                params![migration.version],
                |row| row.get(0),
            )
            .optional()?;

        if applied.is_none() {
            if migration.version == 4 {
                ensure_column(
                    &tx,
                    "nodes",
                    "group_id",
                    "TEXT REFERENCES groups(id) ON DELETE SET NULL",
                )?;
                // Profiles created with foreign key checks disabled can still
                // point to removed groups. Apply the existing ON DELETE SET NULL
                // policy before the first refresh tries to save these nodes.
                tx.execute(
                    "UPDATE nodes SET group_id = NULL WHERE group_id IS NOT NULL
                    AND NOT EXISTS (SELECT 1 FROM groups WHERE groups.id = nodes.group_id)",
                    [],
                )?;
                for (column, definition) in [
                    ("filter_regex", "TEXT"),
                    ("exclude_regex", "TEXT"),
                    ("subscription_id", "TEXT"),
                    ("tolerance_ms", "INTEGER"),
                    ("is_user_defined", "INTEGER NOT NULL DEFAULT 0"),
                ] {
                    ensure_column(&tx, "groups", column, definition)?;
                }
            }
            tx.execute_batch(migration.sql)?;
            tx.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![migration.version, migration.name, Utc::now().timestamp()],
            )?;
        }
    }

    // Composite covering index accelerates ordered node listing on large subscriptions,
    // and tested_at index accelerates periodic latency_history age pruning.
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_nodes_sort_created ON nodes(sort_order ASC, created_at ASC);",
    )?;
    let has_latency_history = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'latency_history')",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    if has_latency_history {
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_latency_history_tested_at ON latency_history(tested_at);",
        )?;
    }

    // WP-08: Idempotent column addition so existing DBs gain explicit HTTP opt-in tracking
    // without consuming migration version 3 (reserved for WP-05 encryption).
    ensure_column(
        &tx,
        "subscriptions",
        "allow_insecure_http",
        "INTEGER NOT NULL DEFAULT 0",
    )?;

    tx.commit()?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_index_failure_rolls_back_the_entire_upgrade_and_allows_retry() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(MIGRATION_001).unwrap();
        conn.execute_batch("CREATE TABLE idx_nodes_sort_created (id TEXT)")
            .unwrap();
        assert!(run_migrations(&mut conn).is_err());
        assert!(conn.prepare("SELECT filter_regex FROM groups").is_err());
        assert!(conn
            .prepare("SELECT version FROM schema_migrations")
            .is_err());
        conn.execute_batch("DROP TABLE idx_nodes_sort_created")
            .unwrap();
        run_migrations(&mut conn).unwrap();
        conn.prepare("SELECT filter_regex FROM groups").unwrap();
    }

    #[test]
    fn partial_group_upgrade_preserves_existing_values_and_repairs_missing_columns() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(MIGRATION_001).unwrap();
        conn.execute_batch(
            "ALTER TABLE groups ADD COLUMN filter_regex TEXT;
             ALTER TABLE groups ADD COLUMN tolerance_ms INTEGER;
             INSERT INTO groups (id, name, filter_regex, tolerance_ms)
             VALUES ('old', 'legacy', 'kept', 25);",
        )
        .unwrap();
        for _ in 0..2 {
            run_migrations(&mut conn).unwrap();
            let row = conn
                .query_row(
                    "SELECT filter_regex, tolerance_ms, is_user_defined FROM groups
                 WHERE id = 'old' AND exclude_regex IS NULL AND subscription_id IS NULL",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i32>(1)?,
                            r.get::<_, i32>(2)?,
                        ))
                    },
                )
                .unwrap();
            assert_eq!(row, ("kept".to_owned(), 25, 0));
        }
    }
}
