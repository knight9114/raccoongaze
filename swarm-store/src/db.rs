use std::{path::Path, str::FromStr, time::Duration};

use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};

use crate::errors::StoreError;

pub async fn open_sqlite_pool(db_path: &Path) -> Result<SqlitePool, StoreError> {
    if db_path.as_os_str().is_empty() || db_path.is_dir() {
        return Err(StoreError::InvalidDbPath(db_path.to_path_buf()));
    }
    reject_if_nfs(db_path)?;

    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|_| StoreError::InvalidDbPath(db_path.to_path_buf()))?;
    }

    // Restrict database file permissions to owner-only on Unix before SQLite opens it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if !db_path.exists() {
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(db_path);
        } else {
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }
    }

    let opts = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(15))
        .pragma("temp_store", "MEMORY")
        .pragma("cache_size", "-16000");

    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

pub async fn open_sqlite_in_memory_pool() -> Result<SqlitePool, StoreError> {
    let opts = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);

    // Keep max_connections = 1 and disable idle reaping so `:memory:` stays alive.
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect_with(opts)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

#[cfg(target_os = "linux")]
fn reject_if_nfs(db_path: &Path) -> Result<(), StoreError> {
    const NFS_SUPER_MAGIC: i64 = 0x6969;

    // Walk up ancestors so non-existent leaf directories still check the real mount point.
    let start = match db_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let check_dir = start
        .ancestors()
        .find(|p| !p.as_os_str().is_empty() && p.exists())
        .unwrap_or(Path::new("."));

    if let Ok(stat) = rustix::fs::statfs(check_dir)
        && stat.f_type == NFS_SUPER_MAGIC
    {
        return Err(StoreError::NfsDatabaseUnsupported(db_path.to_path_buf()));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn reject_if_nfs(_db_path: &Path) -> Result<(), StoreError> {
    Ok(())
}
