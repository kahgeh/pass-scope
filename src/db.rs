use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use directories::ProjectDirs;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use turso::Builder;

#[derive(Debug, Clone)]
pub struct TrackedFile {
    pub id: i64,
    pub env_file_path: String,
    #[allow(dead_code)]
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

pub struct Database {
    conn: turso::Connection,
}

impl Database {
    pub async fn new() -> Result<Self> {
        let db_path = Self::get_db_path()?;

        // Ensure parent directory exists with restrictive permissions
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).context("Failed to create data directory")?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .context("Failed to set directory permissions")?;
        }

        let db = Builder::new_local(&db_path.to_string_lossy())
            .build()
            .await
            .context("Failed to open database")?;

        let conn = db.connect().context("Failed to connect to database")?;

        // Set file permissions to 600 (owner read/write only)
        if db_path.exists() {
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))
                .context("Failed to set database permissions")?;
        }

        let db = Self { conn };
        db.init_schema().await?;

        Ok(db)
    }

    fn get_db_path() -> Result<PathBuf> {
        let proj_dirs = ProjectDirs::from("com", "pass-scope", "pass-scope")
            .context("Failed to determine project directories")?;

        let data_dir = proj_dirs.data_local_dir();
        Ok(data_dir.join("tracked.db"))
    }

    async fn init_schema(&self) -> Result<()> {
        self.conn
            .execute(
                r"
                CREATE TABLE IF NOT EXISTS tracked_files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    env_file_path TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )
                ",
                (),
            )
            .await
            .context("Failed to create tracked_files table")?;

        self.conn
            .execute(
                "CREATE INDEX IF NOT EXISTS idx_tracked_expires ON tracked_files(expires_at)",
                (),
            )
            .await
            .context("Failed to create expires index")?;

        Ok(())
    }

    /// Track an env file for cleanup, extending expiry only if new expiry is later.
    /// This ensures "latest expiry wins" policy - adding a key with shorter TTL
    /// won't cause the file to be deleted earlier than previously scheduled.
    pub async fn track_env_file_extend_expiry(
        &self,
        env_file_path: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<i64> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let expires_str = expires_at.to_rfc3339();

        // Insert new record, or update expiry only if new expiry is later (MAX)
        self.conn
            .execute(
                r"
                INSERT INTO tracked_files (env_file_path, created_at, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(env_file_path) DO UPDATE SET
                    expires_at = MAX(tracked_files.expires_at, excluded.expires_at)
                ",
                (env_file_path, now_str.as_str(), expires_str.as_str()),
            )
            .await
            .context("Failed to track env file")?;

        // Query the actual ID by path (last_insert_rowid is unreliable after ON CONFLICT UPDATE)
        let mut rows = self
            .conn
            .query(
                "SELECT id FROM tracked_files WHERE env_file_path = ?",
                (env_file_path,),
            )
            .await
            .context("Failed to get file id")?;

        let row = rows.next().await?.context("No row returned")?;
        let id: i64 = row.get(0)?;

        Ok(id)
    }

    /// Get all tracked files
    pub async fn get_all_tracked_files(&self) -> Result<Vec<TrackedFile>> {
        let mut rows = self
            .conn
            .query(
                r"
                SELECT id, env_file_path, created_at, expires_at
                FROM tracked_files
                ORDER BY expires_at ASC
                ",
                (),
            )
            .await
            .context("Failed to query tracked files")?;

        let mut files = Vec::new();
        while let Some(row) = rows.next().await? {
            files.push(Self::row_to_tracked_file(&row)?);
        }

        Ok(files)
    }

    /// Get expired file paths before cleanup
    pub async fn get_expired_env_files(&self) -> Result<Vec<String>> {
        let now = Utc::now().to_rfc3339();

        let mut rows = self
            .conn
            .query(
                "SELECT env_file_path FROM tracked_files WHERE expires_at <= ?",
                (now.as_str(),),
            )
            .await
            .context("Failed to query expired env files")?;

        let mut paths = Vec::new();
        while let Some(row) = rows.next().await? {
            let path: String = row.get(0)?;
            paths.push(path);
        }

        Ok(paths)
    }

    /// Get all env file paths (for force cleanup)
    pub async fn get_all_env_file_paths(&self) -> Result<Vec<String>> {
        let mut rows = self
            .conn
            .query("SELECT env_file_path FROM tracked_files", ())
            .await
            .context("Failed to query all env files")?;

        let mut paths = Vec::new();
        while let Some(row) = rows.next().await? {
            let path: String = row.get(0)?;
            paths.push(path);
        }

        Ok(paths)
    }

    /// Delete records for .ps.env files that have passed their latest expiry.
    /// Uses "latest expiry wins" policy - file is only cleaned up after
    /// all keys added to it have expired.
    pub async fn cleanup_psenv_past_latest_expiry(&self) -> Result<u64> {
        let now = Utc::now().to_rfc3339();

        let result = self
            .conn
            .execute(
                "DELETE FROM tracked_files WHERE expires_at <= ?",
                (now.as_str(),),
            )
            .await
            .context("Failed to cleanup expired records")?;

        Ok(result)
    }

    /// Delete all records from DB (force cleanup all .ps.env files)
    pub async fn cleanup_all_psenv(&self) -> Result<u64> {
        let result = self
            .conn
            .execute("DELETE FROM tracked_files", ())
            .await
            .context("Failed to cleanup all records")?;

        Ok(result)
    }

    fn row_to_tracked_file(row: &turso::Row) -> Result<TrackedFile> {
        let id: i64 = row.get(0)?;
        let env_file_path: String = row.get(1)?;
        let created_at_str: String = row.get(2)?;
        let expires_at_str: String = row.get(3)?;

        let created_at = DateTime::parse_from_rfc3339(&created_at_str)
            .context("Invalid created_at timestamp")?
            .with_timezone(&Utc);

        let expires_at = DateTime::parse_from_rfc3339(&expires_at_str)
            .context("Invalid expires_at timestamp")?
            .with_timezone(&Utc);

        Ok(TrackedFile {
            id,
            env_file_path,
            created_at,
            expires_at,
        })
    }
}
