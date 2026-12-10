use std::{path::Path, str::FromStr, time::Duration};

use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};

use crate::errors::StoreError;

pub async fn open_sqlite_pool(db_path: &Path) -> Result<SqlitePool, StoreError> {
    reject_if_nfs(db_path)?;

    let opts = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        // WAL supports multiple concurrent readers alongside 1 serialized writer.
        .max_connections(8)
        .connect_with(opts)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// Opens an in-memory SQLite database with all migrations applied (for unit/integration tests).
pub async fn open_in_memory_pool() -> Result<SqlitePool, StoreError> {
    let opts = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);

    // Keep max_connections = 1 for `:memory:` so every query shares the same DB instance.
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

#[cfg(target_os = "linux")]
fn reject_if_nfs(db_path: &Path) -> Result<(), StoreError> {
    const NFS_SUPER_MAGIC: i64 = 0x6969;
    let check_dir = match db_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    if let Ok(stat) = rustix::fs::statfs(check_dir) {
        if (stat.f_type as i64) == NFS_SUPER_MAGIC {
            return Err(StoreError::NfsDatabaseUnsupported(db_path.to_path_buf()));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn reject_if_nfs(_db_path: &Path) -> Result<(), StoreError> {
    Ok(())
}
