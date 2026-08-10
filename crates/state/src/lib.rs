use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params, types::Type};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
use thiserror::Error;

mod native;
mod snapshot;

pub use native::*;
pub use snapshot::*;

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
    #[error("{0}")]
    Busy(Box<ResourceBusy>),
}

#[derive(Debug, Error)]
#[error(
    "BUSY: resource {resource_key:?} is owned by operation {operation_id} ({operation}, pid={owner_pid}, started={started_at}, heartbeat={heartbeat_at})"
)]
pub struct ResourceBusy {
    pub resource_key: String,
    pub operation_id: String,
    pub operation: String,
    pub owner_pid: u32,
    pub started_at: String,
    pub heartbeat_at: String,
}

pub struct StateStore {
    pub(crate) connection: Connection,
}

#[derive(Debug, Clone)]
pub(crate) struct MigrationBackup {
    pub source_version: u32,
    pub target_version: u32,
    pub path: PathBuf,
    pub sha256: String,
    pub created_at: DateTime<Utc>,
}

/// Legacy artifact rows remain readable through schema v15, but all new writes
/// use immutable branch-instance/materialization namespaces. A future migration
/// may remove the branch/path-only compatibility reader at this version.
pub const LEGACY_ARTIFACT_READ_COMPATIBILITY_REMOVAL_VERSION: u32 = 16;

#[derive(Debug, Clone)]
pub struct NewArtifact<'a> {
    pub project_id: &'a str,
    pub branch_id: &'a str,
    pub branch_instance_id: &'a str,
    pub snapshot_uuid: Option<&'a str>,
    pub materialization_id: &'a str,
    pub provenance_namespace: &'a str,
    pub relative_path: &'a str,
    pub sha256: &'a str,
    pub size_bytes: u64,
    pub source_branch_uuid: &'a str,
    pub recipe_hash: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactRecord {
    pub artifact_id: String,
    pub project_id: String,
    pub branch_id: String,
    pub branch_instance_id: Option<String>,
    pub snapshot_uuid: Option<String>,
    pub materialization_id: Option<String>,
    pub provenance_namespace: Option<String>,
    pub legacy_unscoped: bool,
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
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > 21 {
            return Err(StateError::Invariant(format!(
                "state database schema v{version} is newer than this build supports (v21)"
            )));
        }
        let migration_backup = if (1..15).contains(&version) {
            let integrity: String =
                connection.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
            if integrity != "ok" {
                return Err(StateError::Invariant(format!(
                    "refusing migration of a database that failed integrity_check: {integrity}"
                )));
            }
            let created_at = Utc::now();
            let stamp = created_at.format("%Y%m%dT%H%M%S%.3fZ");
            let backup_path = path.with_extension(format!("pre-v15-{stamp}.sqlite3"));
            connection.backup("main", &backup_path, None)?;
            let backup = Connection::open(&backup_path)?;
            let backup_integrity: String =
                backup.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
            if backup_integrity != "ok" {
                return Err(StateError::Invariant(format!(
                    "migration backup {} failed integrity_check: {backup_integrity}",
                    backup_path.display()
                )));
            }
            Some(MigrationBackup {
                source_version: version as u32,
                target_version: 15,
                sha256: sha256_file(&backup_path)?,
                path: backup_path,
                created_at,
            })
        } else {
            None
        };
        let store = Self { connection };
        store.initialize(migration_backup.as_ref())?;
        Ok(store)
    }

    pub fn open_memory() -> Result<Self, StateError> {
        let connection = Connection::open_in_memory()?;
        connection.busy_timeout(Duration::from_secs(5))?;
        let store = Self { connection };
        store.initialize(None)?;
        Ok(store)
    }

    fn initialize(&self, migration_backup: Option<&MigrationBackup>) -> Result<(), StateError> {
        self.connection.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;",
        )?;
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
            version = 10;
        }
        if version < 11 {
            self.migrate_native_v11()?;
            version = 11;
        }
        if version < 12 {
            self.migrate_native_v12()?;
            version = 12;
        }
        if version < 13 {
            self.migrate_native_v13()?;
            version = 13;
        }
        if version < 14 {
            self.migrate_snapshot_v14()?;
            version = 14;
        }
        if version < 15 {
            self.migrate_snapshot_v15(migration_backup)?;
            version = 15;
        }
        if version < 16 {
            self.migrate_native_v16()?;
            version = 16;
        }
        if version < 17 {
            self.migrate_snapshot_v17()?;
            version = 17;
        }
        if version < 18 {
            self.migrate_native_v18()?;
            version = 18;
        }
        if version < 19 {
            self.migrate_native_v19()?;
            version = 19;
        }
        if version < 20 {
            self.migrate_native_v20()?;
            version = 20;
        }
        if version < 21 {
            self.migrate_native_v21()?;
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

    /// Returns every project known to the native state model. The union keeps
    /// convenience CLI selection compatible with databases created by older
    /// builds where one of the project, base, or branch rows may predate the
    /// others.
    pub fn project_ids(&self) -> Result<Vec<String>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT project_id FROM projects
             UNION SELECT project_id FROM base_resources_v2
             UNION SELECT project_id FROM branch_resources_v2
             UNION SELECT project_id FROM project_cursors
             UNION SELECT project_id FROM tasks WHERE project_id NOT LIKE '__%'
             ORDER BY project_id",
        )?;
        let rows = statement.query_map([], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn record_artifact(&self, artifact: NewArtifact<'_>) -> Result<ArtifactRecord, StateError> {
        if artifact.provenance_namespace.trim().is_empty()
            || artifact.relative_path.trim().is_empty()
            || artifact.materialization_id.trim().is_empty()
        {
            return Err(StateError::Invariant(
                "artifact materialization, provenance namespace and relative path are required"
                    .to_owned(),
            ));
        }
        if let Some(existing) = self.artifact_in_namespace(
            artifact.branch_instance_id,
            artifact.provenance_namespace,
            artifact.relative_path,
        )? {
            let identical = existing.project_id == artifact.project_id
                && existing.branch_id == artifact.branch_id
                && existing.branch_instance_id.as_deref() == Some(artifact.branch_instance_id)
                && existing.snapshot_uuid.as_deref() == artifact.snapshot_uuid
                && existing.materialization_id.as_deref() == Some(artifact.materialization_id)
                && existing.sha256 == artifact.sha256
                && existing.size_bytes == artifact.size_bytes
                && existing.source_branch_uuid == artifact.source_branch_uuid
                && existing.recipe_hash == artifact.recipe_hash
                && !existing.legacy_unscoped;
            if identical {
                return Ok(existing);
            }
            return Err(StateError::Invariant(format!(
                "IMMUTABLE_ARTIFACT_CONFLICT: namespace {:?} path {:?} already exists with different provenance or content",
                artifact.provenance_namespace, artifact.relative_path
            )));
        }

        let artifact_id = format!("artifact-{}", uuid::Uuid::new_v4());
        self.connection.execute(
            "INSERT INTO artifacts(artifact_id,project_id,branch_id,relative_path,sha256,size_bytes,source_branch_uuid,recipe_hash,created_at,branch_instance_id,snapshot_uuid,materialization_id,provenance_namespace,legacy_unscoped) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,0)",
            params![artifact_id,artifact.project_id,artifact.branch_id,artifact.relative_path,artifact.sha256,artifact.size_bytes,artifact.source_branch_uuid,artifact.recipe_hash,Utc::now().to_rfc3339(),artifact.branch_instance_id,artifact.snapshot_uuid,artifact.materialization_id,artifact.provenance_namespace],
        )?;
        self.artifact(&artifact_id)?.ok_or_else(|| {
            StateError::Invariant("artifact disappeared after immutable insert".to_owned())
        })
    }

    pub fn artifacts(
        &self,
        project_id: &str,
        branch_id: &str,
    ) -> Result<Vec<ArtifactRecord>, StateError> {
        let mut statement = self.connection.prepare(&format!(
            "{} WHERE project_id=?1 AND branch_id=?2 ORDER BY legacy_unscoped DESC,provenance_namespace,relative_path,created_at,artifact_id",
            ARTIFACT_SELECT
        ))?;
        let rows = statement.query_map(params![project_id, branch_id], map_artifact)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn artifacts_in_namespace(
        &self,
        branch_instance_id: &str,
        provenance_namespace: &str,
    ) -> Result<Vec<ArtifactRecord>, StateError> {
        let mut statement = self.connection.prepare(&format!(
            "{} WHERE branch_instance_id=?1 AND provenance_namespace=?2 AND legacy_unscoped=0 ORDER BY relative_path,artifact_id",
            ARTIFACT_SELECT
        ))?;
        statement
            .query_map(
                params![branch_instance_id, provenance_namespace],
                map_artifact,
            )?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn artifact(&self, artifact_id: &str) -> Result<Option<ArtifactRecord>, StateError> {
        self.connection
            .query_row(
                &format!("{} WHERE artifact_id=?1", ARTIFACT_SELECT),
                [artifact_id],
                map_artifact,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn artifacts_for_instance(
        &self,
        branch_instance_id: &str,
    ) -> Result<Vec<ArtifactRecord>, StateError> {
        let mut statement = self.connection.prepare(&format!(
            "{} WHERE branch_instance_id=?1 ORDER BY legacy_unscoped DESC,provenance_namespace,relative_path,created_at,artifact_id",
            ARTIFACT_SELECT
        ))?;
        statement
            .query_map([branch_instance_id], map_artifact)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    fn artifact_in_namespace(
        &self,
        branch_instance_id: &str,
        provenance_namespace: &str,
        relative_path: &str,
    ) -> Result<Option<ArtifactRecord>, StateError> {
        self.connection
            .query_row(
                &format!(
                    "{} WHERE branch_instance_id=?1 AND provenance_namespace=?2 AND relative_path=?3 AND legacy_unscoped=0",
                    ARTIFACT_SELECT
                ),
                params![branch_instance_id, provenance_namespace, relative_path],
                map_artifact,
            )
            .optional()
            .map_err(StateError::from)
    }
}

const ARTIFACT_SELECT: &str = "SELECT artifact_id,project_id,branch_id,branch_instance_id,snapshot_uuid,materialization_id,provenance_namespace,legacy_unscoped,relative_path,sha256,size_bytes,source_branch_uuid,recipe_hash,created_at FROM artifacts";

fn map_artifact(row: &rusqlite::Row<'_>) -> rusqlite::Result<ArtifactRecord> {
    Ok(ArtifactRecord {
        artifact_id: row.get(0)?,
        project_id: row.get(1)?,
        branch_id: row.get(2)?,
        branch_instance_id: row.get(3)?,
        snapshot_uuid: row.get(4)?,
        materialization_id: row.get(5)?,
        provenance_namespace: row.get(6)?,
        legacy_unscoped: row.get::<_, i64>(7)? != 0,
        relative_path: row.get(8)?,
        sha256: row.get(9)?,
        size_bytes: row.get(10)?,
        source_branch_uuid: row.get(11)?,
        recipe_hash: row.get(12)?,
        created_at: parse_date(row.get(13)?)?,
    })
}

fn sha256_file(path: &Path) -> Result<String, StateError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub(crate) fn parse_date(value: String) -> Result<DateTime<Utc>, rusqlite::Error> {
    DateTime::parse_from_rfc3339(&value)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|error| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(error)))
}

pub(crate) fn json_sql_error(error: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(error))
}
