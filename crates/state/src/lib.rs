use chrono::{DateTime, Utc};
use rusqlite::{Connection, params, types::Type};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use thiserror::Error;

mod native;

pub use native::*;

const MIGRATION_1: &str = r#"
CREATE TABLE IF NOT EXISTS projects (
    project_id TEXT PRIMARY KEY,
    recipe_hash TEXT NOT NULL,
    recipe_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    branch_id TEXT,
    operation TEXT NOT NULL,
    status TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    request_json TEXT NOT NULL,
    response_json TEXT,
    error_code TEXT,
    retryable INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS artifacts (
    project_id TEXT NOT NULL,
    branch_id TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    source_branch_uuid TEXT NOT NULL,
    recipe_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (project_id, branch_id, relative_path)
);

CREATE TABLE IF NOT EXISTS resource_locks (
    resource_key TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    acquired_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

PRAGMA user_version = 1;
"#;

#[derive(Debug, Error)]
pub enum StateError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Invariant(String),
}

pub struct StateStore {
    pub(crate) connection: Connection,
}

#[derive(Debug, Clone)]
pub struct NewArtifact<'a> {
    pub project_id: &'a str,
    pub branch_id: &'a str,
    pub relative_path: &'a str,
    pub sha256: &'a str,
    pub size_bytes: u64,
    pub source_branch_uuid: &'a str,
    pub recipe_hash: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactRecord {
    pub project_id: String,
    pub branch_id: String,
    pub relative_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub source_branch_uuid: String,
    pub recipe_hash: String,
    pub created_at: DateTime<Utc>,
}

impl StateStore {
    pub fn open(path: &Path) -> Result<Self, StateError> {
        let parent = path.parent().ok_or_else(|| {
            StateError::Io(std::io::Error::other("state database path has no parent"))
        })?;
        std::fs::create_dir_all(parent)?;
        let store = Self {
            connection: Connection::open(path)?,
        };
        store.initialize()?;
        Ok(store)
    }

    pub fn open_memory() -> Result<Self, StateError> {
        let store = Self {
            connection: Connection::open_in_memory()?,
        };
        store.initialize()?;
        Ok(store)
    }

    fn initialize(&self) -> Result<(), StateError> {
        self.connection.execute_batch("PRAGMA foreign_keys=ON;")?;
        let mut version: i64 = self
            .connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version < 1 {
            self.connection.execute_batch(MIGRATION_1)?;
            version = 1;
        }
        if version < 2 {
            self.migrate_native()?;
            version = 2;
        }
        if version < 3 {
            self.migrate_native_v3()?;
            version = 3;
        }
        if version < 4 {
            self.migrate_native_v4()?;
            version = 4;
        }
        if version < 5 {
            self.migrate_native_v5()?;
            version = 5;
        }
        if version < 6 {
            self.migrate_native_v6()?;
            version = 6;
        }
        if version < 7 {
            self.migrate_native_v7()?;
            version = 7;
        }
        if version < 8 {
            self.migrate_native_v8()?;
            version = 8;
        }
        if version < 9 {
            self.migrate_native_v9()?;
            version = 9;
        }
        if version < 10 {
            self.migrate_native_v10()?;
        }
        Ok(())
    }

    pub fn save_project(
        &self,
        project_id: &str,
        recipe_hash: &str,
        recipe: &Value,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "INSERT INTO projects(project_id,recipe_hash,recipe_json,updated_at) VALUES(?1,?2,?3,?4) ON CONFLICT(project_id) DO UPDATE SET recipe_hash=excluded.recipe_hash,recipe_json=excluded.recipe_json,updated_at=excluded.updated_at",
            params![project_id, recipe_hash, serde_json::to_string(recipe)?, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn upsert_artifact(&self, artifact: NewArtifact<'_>) -> Result<(), StateError> {
        self.connection.execute(
            "INSERT INTO artifacts(project_id,branch_id,relative_path,sha256,size_bytes,source_branch_uuid,recipe_hash,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(project_id,branch_id,relative_path) DO UPDATE SET sha256=excluded.sha256,size_bytes=excluded.size_bytes,source_branch_uuid=excluded.source_branch_uuid,recipe_hash=excluded.recipe_hash,created_at=excluded.created_at",
            params![artifact.project_id, artifact.branch_id, artifact.relative_path, artifact.sha256, artifact.size_bytes, artifact.source_branch_uuid, artifact.recipe_hash, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn artifacts(
        &self,
        project_id: &str,
        branch_id: &str,
    ) -> Result<Vec<ArtifactRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT project_id,branch_id,relative_path,sha256,size_bytes,source_branch_uuid,recipe_hash,created_at FROM artifacts WHERE project_id=?1 AND branch_id=?2 ORDER BY relative_path",
        )?;
        let rows = statement.query_map(params![project_id, branch_id], |row| {
            Ok(ArtifactRecord {
                project_id: row.get(0)?,
                branch_id: row.get(1)?,
                relative_path: row.get(2)?,
                sha256: row.get(3)?,
                size_bytes: row.get(4)?,
                source_branch_uuid: row.get(5)?,
                recipe_hash: row.get(6)?,
                created_at: parse_date(row.get(7)?)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }
}

pub(crate) fn parse_date(value: String) -> Result<DateTime<Utc>, rusqlite::Error> {
    DateTime::parse_from_rfc3339(&value)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|error| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(error)))
}

pub(crate) fn json_sql_error(error: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(error))
}
