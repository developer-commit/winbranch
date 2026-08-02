use super::{StateError, StateStore, parse_date};
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::str::FromStr;
use uuid::Uuid;
use winbranch_domain::{BaseState, NativeBranchState};

pub(crate) const MIGRATION_2: &str = r#"
CREATE TABLE IF NOT EXISTS iso_resources (
    iso_id TEXT PRIMARY KEY,
    canonical_path TEXT NOT NULL UNIQUE,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    os_type_id TEXT,
    os_version TEXT,
    os_flavor TEXT,
    languages TEXT,
    hints TEXT,
    unattended_supported INTEGER,
    images_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS credential_refs (
    credential_id TEXT PRIMARY KEY,
    store_target TEXT NOT NULL UNIQUE,
    username TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS base_resources_v2 (
    project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    base_id TEXT NOT NULL,
    spec_hash TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    state TEXT NOT NULL,
    vm_name TEXT NOT NULL,
    vm_uuid TEXT,
    medium_uuid TEXT,
    medium_path TEXT,
    snapshot_name TEXT NOT NULL,
    snapshot_uuid TEXT,
    iso_id TEXT NOT NULL REFERENCES iso_resources(iso_id) ON DELETE RESTRICT,
    iso_sha256 TEXT NOT NULL,
    ownership_marker TEXT NOT NULL,
    sealed INTEGER NOT NULL DEFAULT 0,
    os_identity_json TEXT,
    guest_additions_version TEXT,
    agent_version TEXT,
    last_verified_step TEXT,
    last_error TEXT,
    retryable INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(project_id, base_id),
    UNIQUE(vm_uuid),
    UNIQUE(snapshot_uuid)
);

CREATE TABLE IF NOT EXISTS branch_resources_v2 (
    project_id TEXT NOT NULL REFERENCES projects(project_id) ON DELETE RESTRICT,
    branch_id TEXT NOT NULL,
    base_id TEXT NOT NULL,
    clone_name TEXT NOT NULL,
    recipe_hash TEXT NOT NULL,
    kb_number TEXT,
    state TEXT NOT NULL,
    vm_uuid TEXT,
    base_vm_uuid TEXT,
    snapshot_uuid TEXT,
    root_medium_uuid TEXT,
    differencing_medium_uuid TEXT,
    mac_address TEXT,
    guest_debug_enabled INTEGER NOT NULL DEFAULT 0,
    host_debugger_state TEXT NOT NULL DEFAULT 'STOPPED',
    debug_pipe TEXT,
    windbg_pid INTEGER,
    agent_identity_json TEXT,
    kb_state_json TEXT,
    last_verified_step TEXT,
    last_error TEXT,
    retryable INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(project_id, branch_id),
    UNIQUE(project_id, clone_name),
    UNIQUE(vm_uuid),
    FOREIGN KEY(project_id, base_id) REFERENCES base_resources_v2(project_id, base_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS project_cursors (
    project_id TEXT PRIMARY KEY REFERENCES projects(project_id) ON DELETE CASCADE,
    branch_id TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS integration_runs (
    run_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    status TEXT NOT NULL,
    environment_json TEXT NOT NULL,
    result_json TEXT,
    report_path TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT
);

PRAGMA user_version = 2;
"#;

pub(crate) const MIGRATION_3: &str = r#"
ALTER TABLE base_resources_v2 ADD COLUMN spec_source_path TEXT;
PRAGMA user_version = 3;
"#;

pub(crate) const MIGRATION_4: &str = r#"
CREATE TABLE IF NOT EXISTS base_classic_debug_tools (
    project_id TEXT NOT NULL,
    base_id TEXT NOT NULL,
    assets_json TEXT NOT NULL,
    install_json TEXT,
    verified INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(project_id, base_id),
    FOREIGN KEY(project_id, base_id) REFERENCES base_resources_v2(project_id, base_id) ON DELETE CASCADE
);

PRAGMA user_version = 4;
"#;

pub(crate) const MIGRATION_5: &str = r#"
CREATE TABLE IF NOT EXISTS branch_agent_transports (
    project_id TEXT NOT NULL,
    branch_id TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    host_ip TEXT NOT NULL,
    host_port INTEGER NOT NULL,
    guest_port INTEGER NOT NULL,
    nat_rule_name TEXT NOT NULL,
    firewall_rule_name TEXT NOT NULL,
    token_credential_id TEXT NOT NULL,
    encrypted INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(project_id, branch_id),
    UNIQUE(host_ip, host_port),
    FOREIGN KEY(project_id, branch_id) REFERENCES branch_resources_v2(project_id, branch_id) ON DELETE CASCADE
);

PRAGMA user_version = 5;
"#;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IsoResource {
    pub iso_id: String,
    pub canonical_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub os_type_id: Option<String>,
    pub os_version: Option<String>,
    pub os_flavor: Option<String>,
    pub languages: Option<String>,
    pub hints: Option<String>,
    pub unattended_supported: Option<bool>,
    pub images: Value,
    pub status: String,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct IsoFingerprint<'a> {
    pub canonical_path: &'a str,
    pub size_bytes: u64,
    pub sha256: &'a str,
    pub os_type_id: Option<&'a str>,
    pub os_version: Option<&'a str>,
    pub os_flavor: Option<&'a str>,
    pub languages: Option<&'a str>,
    pub hints: Option<&'a str>,
    pub unattended_supported: Option<bool>,
    pub images: &'a Value,
    pub status: &'a str,
    pub last_error: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NativeBaseRecord {
    pub project_id: String,
    pub base_id: String,
    pub spec_hash: String,
    pub spec: Value,
    pub spec_source_path: Option<String>,
    pub state: BaseState,
    pub vm_name: String,
    pub vm_uuid: Option<String>,
    pub medium_uuid: Option<String>,
    pub medium_path: Option<String>,
    pub snapshot_name: String,
    pub snapshot_uuid: Option<String>,
    pub iso_id: String,
    pub iso_sha256: String,
    pub ownership_marker: String,
    pub sealed: bool,
    pub os_identity: Option<Value>,
    pub guest_additions_version: Option<String>,
    pub agent_version: Option<String>,
    pub last_verified_step: Option<String>,
    pub last_error: Option<String>,
    pub retryable: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewNativeBase<'a> {
    pub project_id: &'a str,
    pub base_id: &'a str,
    pub spec_hash: &'a str,
    pub spec: &'a Value,
    pub spec_source_path: &'a str,
    pub vm_name: &'a str,
    pub snapshot_name: &'a str,
    pub iso_id: &'a str,
    pub iso_sha256: &'a str,
    pub ownership_marker: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NativeBranchRecord {
    pub project_id: String,
    pub branch_id: String,
    pub base_id: String,
    pub clone_name: String,
    pub recipe_hash: String,
    pub kb_number: Option<String>,
    pub state: NativeBranchState,
    pub vm_uuid: Option<String>,
    pub base_vm_uuid: Option<String>,
    pub snapshot_uuid: Option<String>,
    pub root_medium_uuid: Option<String>,
    pub differencing_medium_uuid: Option<String>,
    pub mac_address: Option<String>,
    pub guest_debug_enabled: bool,
    pub host_debugger_state: String,
    pub debug_pipe: Option<String>,
    pub windbg_pid: Option<u32>,
    pub agent_identity: Option<Value>,
    pub kb_state: Option<Value>,
    pub last_verified_step: Option<String>,
    pub last_error: Option<String>,
    pub retryable: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewNativeBranch<'a> {
    pub project_id: &'a str,
    pub branch_id: &'a str,
    pub base_id: &'a str,
    pub clone_name: &'a str,
    pub recipe_hash: &'a str,
    pub kb_number: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BaseClassicDebugToolsRecord {
    pub project_id: String,
    pub base_id: String,
    pub assets: Value,
    pub install: Option<Value>,
    pub verified: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchAgentTransportRecord {
    pub project_id: String,
    pub branch_id: String,
    pub enabled: bool,
    pub host_ip: String,
    pub host_port: u16,
    pub guest_port: u16,
    pub nat_rule_name: String,
    pub firewall_rule_name: String,
    pub token_credential_id: String,
    pub encrypted: bool,
    pub updated_at: DateTime<Utc>,
}

impl StateStore {
    pub(crate) fn migrate_native(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_2)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v3(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_3)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v4(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_4)?;
        Ok(())
    }

    pub(crate) fn migrate_native_v5(&self) -> Result<(), StateError> {
        self.connection.execute_batch(MIGRATION_5)?;
        Ok(())
    }

    pub fn save_iso_fingerprint(
        &self,
        fingerprint: IsoFingerprint<'_>,
    ) -> Result<IsoResource, StateError> {
        let existing = self.iso_by_path(fingerprint.canonical_path)?;
        let now = Utc::now().to_rfc3339();
        if let Some(existing) = existing.as_ref()
            && existing.sha256 != fingerprint.sha256
        {
            let error = format!(
                "ISO content changed at the same canonical path: {} -> {}",
                existing.sha256, fingerprint.sha256
            );
            self.connection.execute(
                "UPDATE iso_resources SET status='DRIFTED',last_error=?2,updated_at=?3 WHERE canonical_path=?1",
                params![fingerprint.canonical_path, error, now],
            )?;
            return self
                .iso_by_path(fingerprint.canonical_path)?
                .ok_or_else(|| {
                    StateError::Io(std::io::Error::other("ISO drift update returned no row"))
                });
        }
        let (iso_id, created_at, status, last_error) = match existing {
            Some(existing) => (
                existing.iso_id,
                existing.created_at.to_rfc3339(),
                fingerprint.status,
                fingerprint.last_error.map(str::to_owned),
            ),
            None => (
                format!("iso-{}", Uuid::new_v4()),
                now.clone(),
                fingerprint.status,
                fingerprint.last_error.map(str::to_owned),
            ),
        };
        self.connection.execute(
            r#"INSERT INTO iso_resources(
                 iso_id, canonical_path, size_bytes, sha256, os_type_id, os_version,
                 os_flavor, languages, hints, unattended_supported, images_json,
                 status, last_error, created_at, updated_at
               ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
               ON CONFLICT(canonical_path) DO UPDATE SET
                 size_bytes=excluded.size_bytes, sha256=excluded.sha256,
                 os_type_id=excluded.os_type_id, os_version=excluded.os_version,
                 os_flavor=excluded.os_flavor, languages=excluded.languages,
                 hints=excluded.hints, unattended_supported=excluded.unattended_supported,
                 images_json=excluded.images_json, status=excluded.status,
                 last_error=excluded.last_error, updated_at=excluded.updated_at"#,
            params![
                iso_id,
                fingerprint.canonical_path,
                fingerprint.size_bytes,
                fingerprint.sha256,
                fingerprint.os_type_id,
                fingerprint.os_version,
                fingerprint.os_flavor,
                fingerprint.languages,
                fingerprint.hints,
                fingerprint.unattended_supported,
                serde_json::to_string(fingerprint.images)?,
                status,
                last_error,
                created_at,
                now,
            ],
        )?;
        self.iso_by_path(fingerprint.canonical_path)?
            .ok_or_else(|| StateError::Io(std::io::Error::other("ISO upsert returned no row")))
    }

    pub fn iso_by_path(&self, canonical_path: &str) -> Result<Option<IsoResource>, StateError> {
        self.connection
            .query_row(
                "SELECT iso_id,canonical_path,size_bytes,sha256,os_type_id,os_version,os_flavor,languages,hints,unattended_supported,images_json,status,last_error,created_at,updated_at FROM iso_resources WHERE canonical_path=?1",
                [canonical_path],
                map_iso,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn iso_resource(&self, iso_id: &str) -> Result<Option<IsoResource>, StateError> {
        self.connection
            .query_row(
                "SELECT iso_id,canonical_path,size_bytes,sha256,os_type_id,os_version,os_flavor,languages,hints,unattended_supported,images_json,status,last_error,created_at,updated_at FROM iso_resources WHERE iso_id=?1",
                [iso_id],
                map_iso,
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn iso_resources(&self) -> Result<Vec<IsoResource>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT iso_id,canonical_path,size_bytes,sha256,os_type_id,os_version,os_flavor,languages,hints,unattended_supported,images_json,status,last_error,created_at,updated_at FROM iso_resources ORDER BY canonical_path",
        )?;
        statement
            .query_map([], map_iso)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn save_credential_ref(
        &self,
        credential_id: &str,
        store_target: &str,
        username: Option<&str>,
    ) -> Result<(), StateError> {
        self.connection.execute(
            r#"INSERT INTO credential_refs(credential_id,store_target,username,updated_at)
               VALUES(?1,?2,?3,?4) ON CONFLICT(credential_id) DO UPDATE SET
               store_target=excluded.store_target,username=excluded.username,updated_at=excluded.updated_at"#,
            params![credential_id, store_target, username, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn credential_ref(
        &self,
        credential_id: &str,
    ) -> Result<Option<(String, Option<String>)>, StateError> {
        self.connection
            .query_row(
                "SELECT store_target,username FROM credential_refs WHERE credential_id=?1",
                [credential_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn ensure_native_base(
        &self,
        base: NewNativeBase<'_>,
    ) -> Result<NativeBaseRecord, StateError> {
        let now = Utc::now().to_rfc3339();
        self.connection.execute(
            r#"INSERT INTO base_resources_v2(
                 project_id,base_id,spec_hash,spec_json,state,vm_name,snapshot_name,
                 iso_id,iso_sha256,ownership_marker,created_at,updated_at,spec_source_path)
               VALUES(?1,?2,?3,?4,'PLANNED',?5,?6,?7,?8,?9,?10,?10,?11)
               ON CONFLICT(project_id,base_id) DO UPDATE SET
                 spec_source_path=COALESCE(base_resources_v2.spec_source_path,excluded.spec_source_path)"#,
            params![
                base.project_id,
                base.base_id,
                base.spec_hash,
                serde_json::to_string(base.spec)?,
                base.vm_name,
                base.snapshot_name,
                base.iso_id,
                base.iso_sha256,
                base.ownership_marker,
                now,
                base.spec_source_path,
            ],
        )?;
        self.native_base(base.project_id, base.base_id)?
            .ok_or_else(|| StateError::Io(std::io::Error::other("base upsert returned no row")))
    }

    pub fn native_base(
        &self,
        project: &str,
        base_id: &str,
    ) -> Result<Option<NativeBaseRecord>, StateError> {
        self.connection.query_row(
            "SELECT project_id,base_id,spec_hash,spec_json,spec_source_path,state,vm_name,vm_uuid,medium_uuid,medium_path,snapshot_name,snapshot_uuid,iso_id,iso_sha256,ownership_marker,sealed,os_identity_json,guest_additions_version,agent_version,last_verified_step,last_error,retryable,created_at,updated_at FROM base_resources_v2 WHERE project_id=?1 AND base_id=?2",
            params![project, base_id],
            map_native_base,
        ).optional().map_err(StateError::from)
    }

    pub fn native_bases(&self, project: &str) -> Result<Vec<NativeBaseRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT project_id,base_id,spec_hash,spec_json,spec_source_path,state,vm_name,vm_uuid,medium_uuid,medium_path,snapshot_name,snapshot_uuid,iso_id,iso_sha256,ownership_marker,sealed,os_identity_json,guest_additions_version,agent_version,last_verified_step,last_error,retryable,created_at,updated_at FROM base_resources_v2 WHERE project_id=?1 ORDER BY base_id",
        )?;
        let rows = statement.query_map([project], map_native_base)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn update_native_base_state(
        &self,
        project: &str,
        base_id: &str,
        state: BaseState,
        verified_step: Option<&str>,
        error: Option<&str>,
        retryable: bool,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE base_resources_v2 SET state=?3,last_verified_step=COALESCE(?4,last_verified_step),last_error=?5,retryable=?6,updated_at=?7 WHERE project_id=?1 AND base_id=?2",
            params![project,base_id,state.to_string(),verified_step,error,retryable,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn set_native_base_spec_source_path(
        &self,
        project: &str,
        base_id: &str,
        source_path: &str,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE base_resources_v2 SET spec_source_path=?3,updated_at=?4 WHERE project_id=?1 AND base_id=?2",
            params![project, base_id, source_path, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_native_base_resources(
        &self,
        project: &str,
        base_id: &str,
        vm_uuid: &str,
        medium_uuid: &str,
        medium_path: &str,
        snapshot_uuid: Option<&str>,
        sealed: bool,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE base_resources_v2 SET vm_uuid=?3,medium_uuid=?4,medium_path=?5,snapshot_uuid=COALESCE(?6,snapshot_uuid),sealed=?7,updated_at=?8 WHERE project_id=?1 AND base_id=?2",
            params![project,base_id,vm_uuid,medium_uuid,medium_path,snapshot_uuid,sealed,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn set_native_base_guest_metadata(
        &self,
        project: &str,
        base_id: &str,
        os_identity: &Value,
        guest_additions_version: &str,
        agent_version: &str,
    ) -> Result<(), StateError> {
        let identity = serde_json::to_string(os_identity)?;
        self.connection.execute(
            "UPDATE base_resources_v2 SET os_identity_json=?3,guest_additions_version=?4,agent_version=?5,updated_at=?6 WHERE project_id=?1 AND base_id=?2",
            params![
                project,
                base_id,
                identity,
                guest_additions_version,
                agent_version,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn ensure_native_branch(
        &self,
        branch: NewNativeBranch<'_>,
    ) -> Result<NativeBranchRecord, StateError> {
        let now = Utc::now().to_rfc3339();
        self.connection.execute(
            r#"INSERT INTO branch_resources_v2(
                 project_id,branch_id,base_id,clone_name,recipe_hash,kb_number,state,
                 last_verified_step,created_at,updated_at)
               VALUES(?1,?2,?3,?4,?5,?6,'PLANNED','branch_recipe_registered',?7,?7)
               ON CONFLICT(project_id,branch_id) DO NOTHING"#,
            params![
                branch.project_id,
                branch.branch_id,
                branch.base_id,
                branch.clone_name,
                branch.recipe_hash,
                branch.kb_number,
                now,
            ],
        )?;
        self.native_branch(branch.project_id, branch.branch_id)?
            .ok_or_else(|| StateError::Io(std::io::Error::other("branch upsert returned no row")))
    }

    pub fn native_branch(
        &self,
        project: &str,
        branch_id: &str,
    ) -> Result<Option<NativeBranchRecord>, StateError> {
        self.connection.query_row(
            "SELECT project_id,branch_id,base_id,clone_name,recipe_hash,kb_number,state,vm_uuid,base_vm_uuid,snapshot_uuid,root_medium_uuid,differencing_medium_uuid,mac_address,guest_debug_enabled,host_debugger_state,debug_pipe,windbg_pid,agent_identity_json,kb_state_json,last_verified_step,last_error,retryable,created_at,updated_at FROM branch_resources_v2 WHERE project_id=?1 AND branch_id=?2",
            params![project, branch_id],
            map_native_branch,
        ).optional().map_err(StateError::from)
    }

    pub fn native_branches(&self, project: &str) -> Result<Vec<NativeBranchRecord>, StateError> {
        let mut statement = self.connection.prepare(
            "SELECT project_id,branch_id,base_id,clone_name,recipe_hash,kb_number,state,vm_uuid,base_vm_uuid,snapshot_uuid,root_medium_uuid,differencing_medium_uuid,mac_address,guest_debug_enabled,host_debugger_state,debug_pipe,windbg_pid,agent_identity_json,kb_state_json,last_verified_step,last_error,retryable,created_at,updated_at FROM branch_resources_v2 WHERE project_id=?1 ORDER BY branch_id",
        )?;
        let rows = statement.query_map([project], map_native_branch)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn delete_native_branch_record(
        &self,
        project: &str,
        branch_id: &str,
    ) -> Result<(), StateError> {
        let transaction = self.connection.unchecked_transaction()?;
        transaction.execute(
            "DELETE FROM artifacts WHERE project_id=?1 AND branch_id=?2",
            params![project, branch_id],
        )?;
        transaction.execute(
            "DELETE FROM project_cursors WHERE project_id=?1 AND branch_id=?2",
            params![project, branch_id],
        )?;
        let deleted = transaction.execute(
            "DELETE FROM branch_resources_v2 WHERE project_id=?1 AND branch_id=?2",
            params![project, branch_id],
        )?;
        if deleted != 1 {
            return Err(StateError::Io(std::io::Error::other(format!(
                "branch record delete expected one row, deleted {deleted}"
            ))));
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn delete_native_base_record(
        &self,
        project: &str,
        base_id: &str,
    ) -> Result<(), StateError> {
        let branch_count: u64 = self.connection.query_row(
            "SELECT COUNT(*) FROM branch_resources_v2 WHERE project_id=?1 AND base_id=?2",
            params![project, base_id],
            |row| row.get(0),
        )?;
        if branch_count != 0 {
            return Err(StateError::Io(std::io::Error::other(format!(
                "base still owns {branch_count} branch records"
            ))));
        }
        let deleted = self.connection.execute(
            "DELETE FROM base_resources_v2 WHERE project_id=?1 AND base_id=?2",
            params![project, base_id],
        )?;
        if deleted != 1 {
            return Err(StateError::Io(std::io::Error::other(format!(
                "base record delete expected one row, deleted {deleted}"
            ))));
        }
        Ok(())
    }

    pub fn update_native_branch_state(
        &self,
        project: &str,
        branch_id: &str,
        state: NativeBranchState,
        verified_step: Option<&str>,
        error: Option<&str>,
        retryable: bool,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE branch_resources_v2 SET state=?3,last_verified_step=COALESCE(?4,last_verified_step),last_error=?5,retryable=?6,updated_at=?7 WHERE project_id=?1 AND branch_id=?2",
            params![project,branch_id,state.to_string(),verified_step,error,retryable,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_native_branch_resources(
        &self,
        project: &str,
        branch_id: &str,
        vm_uuid: &str,
        base_vm_uuid: &str,
        snapshot_uuid: &str,
        root_medium_uuid: &str,
        differencing_medium_uuid: &str,
        mac_address: &str,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE branch_resources_v2 SET vm_uuid=?3,base_vm_uuid=?4,snapshot_uuid=?5,root_medium_uuid=?6,differencing_medium_uuid=?7,mac_address=?8,updated_at=?9 WHERE project_id=?1 AND branch_id=?2",
            params![project,branch_id,vm_uuid,base_vm_uuid,snapshot_uuid,root_medium_uuid,differencing_medium_uuid,mac_address,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn set_native_branch_agent_identity(
        &self,
        project: &str,
        branch_id: &str,
        identity: &Value,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE branch_resources_v2 SET agent_identity_json=?3,updated_at=?4 WHERE project_id=?1 AND branch_id=?2",
            params![project,branch_id,serde_json::to_string(identity)?,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn set_native_branch_kb_state(
        &self,
        project: &str,
        branch_id: &str,
        kb_state: &Value,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE branch_resources_v2 SET kb_state_json=?3,updated_at=?4 WHERE project_id=?1 AND branch_id=?2",
            params![project,branch_id,serde_json::to_string(kb_state)?,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn set_native_branch_debug_state(
        &self,
        project: &str,
        branch_id: &str,
        guest_enabled: bool,
        pipe: Option<&str>,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE branch_resources_v2 SET guest_debug_enabled=?3,debug_pipe=?4,updated_at=?5 WHERE project_id=?1 AND branch_id=?2",
            params![project,branch_id,guest_enabled,pipe,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn set_native_branch_host_debugger(
        &self,
        project: &str,
        branch_id: &str,
        state: &str,
        pid: Option<u32>,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE branch_resources_v2 SET host_debugger_state=?3,windbg_pid=?4,updated_at=?5 WHERE project_id=?1 AND branch_id=?2",
            params![project,branch_id,state,pid,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_branch_agent_transport(
        &self,
        project: &str,
        branch_id: &str,
        enabled: bool,
        host_ip: &str,
        host_port: u16,
        guest_port: u16,
        nat_rule_name: &str,
        firewall_rule_name: &str,
        token_credential_id: &str,
        encrypted: bool,
    ) -> Result<(), StateError> {
        self.connection.execute(
            r#"INSERT INTO branch_agent_transports(project_id,branch_id,enabled,host_ip,host_port,guest_port,nat_rule_name,firewall_rule_name,token_credential_id,encrypted,updated_at)
               VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
               ON CONFLICT(project_id,branch_id) DO UPDATE SET
                 enabled=excluded.enabled,host_ip=excluded.host_ip,host_port=excluded.host_port,
                 guest_port=excluded.guest_port,nat_rule_name=excluded.nat_rule_name,
                 firewall_rule_name=excluded.firewall_rule_name,
                 token_credential_id=excluded.token_credential_id,encrypted=excluded.encrypted,
                 updated_at=excluded.updated_at"#,
            params![project,branch_id,enabled,host_ip,host_port,guest_port,nat_rule_name,firewall_rule_name,token_credential_id,encrypted,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn branch_agent_transport(
        &self,
        project: &str,
        branch_id: &str,
    ) -> Result<Option<BranchAgentTransportRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT project_id,branch_id,enabled,host_ip,host_port,guest_port,nat_rule_name,firewall_rule_name,token_credential_id,encrypted,updated_at FROM branch_agent_transports WHERE project_id=?1 AND branch_id=?2",
                params![project, branch_id],
                |row| {
                    Ok(BranchAgentTransportRecord {
                        project_id: row.get(0)?,
                        branch_id: row.get(1)?,
                        enabled: row.get::<_, i64>(2)? != 0,
                        host_ip: row.get(3)?,
                        host_port: row.get(4)?,
                        guest_port: row.get(5)?,
                        nat_rule_name: row.get(6)?,
                        firewall_rule_name: row.get(7)?,
                        token_credential_id: row.get(8)?,
                        encrypted: row.get::<_, i64>(9)? != 0,
                        updated_at: parse_date(row.get(10)?)?,
                    })
                },
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn branch_agent_transport_by_vm_uuid(
        &self,
        vm_uuid: &str,
    ) -> Result<Option<BranchAgentTransportRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT t.project_id,t.branch_id,t.enabled,t.host_ip,t.host_port,t.guest_port,t.nat_rule_name,t.firewall_rule_name,t.token_credential_id,t.encrypted,t.updated_at FROM branch_agent_transports t JOIN branch_resources_v2 b ON b.project_id=t.project_id AND b.branch_id=t.branch_id WHERE b.vm_uuid=?1",
                [vm_uuid],
                |row| {
                    Ok(BranchAgentTransportRecord {
                        project_id: row.get(0)?,
                        branch_id: row.get(1)?,
                        enabled: row.get::<_, i64>(2)? != 0,
                        host_ip: row.get(3)?,
                        host_port: row.get(4)?,
                        guest_port: row.get(5)?,
                        nat_rule_name: row.get(6)?,
                        firewall_rule_name: row.get(7)?,
                        token_credential_id: row.get(8)?,
                        encrypted: row.get::<_, i64>(9)? != 0,
                        updated_at: parse_date(row.get(10)?)?,
                    })
                },
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn set_base_classic_debug_assets(
        &self,
        project: &str,
        base_id: &str,
        assets: &Value,
    ) -> Result<(), StateError> {
        self.connection.execute(
            r#"INSERT INTO base_classic_debug_tools(project_id,base_id,assets_json,verified,updated_at)
               VALUES(?1,?2,?3,0,?4)
               ON CONFLICT(project_id,base_id) DO UPDATE SET
                 assets_json=excluded.assets_json,
                 verified=0,
                 updated_at=excluded.updated_at"#,
            params![
                project,
                base_id,
                serde_json::to_string(assets)?,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn set_base_classic_debug_install(
        &self,
        project: &str,
        base_id: &str,
        install: &Value,
    ) -> Result<(), StateError> {
        self.connection.execute(
            "UPDATE base_classic_debug_tools SET install_json=?3,verified=1,updated_at=?4 WHERE project_id=?1 AND base_id=?2",
            params![project,base_id,serde_json::to_string(install)?,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn base_classic_debug_tools(
        &self,
        project: &str,
        base_id: &str,
    ) -> Result<Option<BaseClassicDebugToolsRecord>, StateError> {
        self.connection
            .query_row(
                "SELECT project_id,base_id,assets_json,install_json,verified,updated_at FROM base_classic_debug_tools WHERE project_id=?1 AND base_id=?2",
                params![project, base_id],
                |row| {
                    let assets: String = row.get(2)?;
                    let install: Option<String> = row.get(3)?;
                    Ok(BaseClassicDebugToolsRecord {
                        project_id: row.get(0)?,
                        base_id: row.get(1)?,
                        assets: serde_json::from_str(&assets).map_err(super::json_sql_error)?,
                        install: install
                            .map(|value| serde_json::from_str(&value).map_err(super::json_sql_error))
                            .transpose()?,
                        verified: row.get::<_, i64>(4)? != 0,
                        updated_at: parse_date(row.get(5)?)?,
                    })
                },
            )
            .optional()
            .map_err(StateError::from)
    }

    pub fn set_cursor(&self, project: &str, branch: &str) -> Result<(), StateError> {
        self.connection.execute(
            "INSERT INTO project_cursors(project_id,branch_id,updated_at) VALUES(?1,?2,?3) ON CONFLICT(project_id) DO UPDATE SET branch_id=excluded.branch_id,updated_at=excluded.updated_at",
            params![project,branch,Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn cursor(&self, project: &str) -> Result<Option<String>, StateError> {
        self.connection
            .query_row(
                "SELECT branch_id FROM project_cursors WHERE project_id=?1",
                [project],
                |row| row.get(0),
            )
            .optional()
            .map_err(StateError::from)
    }
}

fn map_iso(row: &rusqlite::Row<'_>) -> Result<IsoResource, rusqlite::Error> {
    let images: String = row.get(10)?;
    Ok(IsoResource {
        iso_id: row.get(0)?,
        canonical_path: row.get(1)?,
        size_bytes: row.get(2)?,
        sha256: row.get(3)?,
        os_type_id: row.get(4)?,
        os_version: row.get(5)?,
        os_flavor: row.get(6)?,
        languages: row.get(7)?,
        hints: row.get(8)?,
        unattended_supported: row.get::<_, Option<i64>>(9)?.map(|value| value != 0),
        images: serde_json::from_str(&images).map_err(super::json_sql_error)?,
        status: row.get(11)?,
        last_error: row.get(12)?,
        created_at: parse_date(row.get(13)?)?,
        updated_at: parse_date(row.get(14)?)?,
    })
}

fn map_native_base(row: &rusqlite::Row<'_>) -> Result<NativeBaseRecord, rusqlite::Error> {
    let spec: String = row.get(3)?;
    let state: String = row.get(5)?;
    let identity: Option<String> = row.get(16)?;
    Ok(NativeBaseRecord {
        project_id: row.get(0)?,
        base_id: row.get(1)?,
        spec_hash: row.get(2)?,
        spec: serde_json::from_str(&spec).map_err(super::json_sql_error)?,
        spec_source_path: row.get(4)?,
        state: BaseState::from_str(&state).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
            )
        })?,
        vm_name: row.get(6)?,
        vm_uuid: row.get(7)?,
        medium_uuid: row.get(8)?,
        medium_path: row.get(9)?,
        snapshot_name: row.get(10)?,
        snapshot_uuid: row.get(11)?,
        iso_id: row.get(12)?,
        iso_sha256: row.get(13)?,
        ownership_marker: row.get(14)?,
        sealed: row.get::<_, i64>(15)? != 0,
        os_identity: identity
            .map(|value| serde_json::from_str(&value).map_err(super::json_sql_error))
            .transpose()?,
        guest_additions_version: row.get(17)?,
        agent_version: row.get(18)?,
        last_verified_step: row.get(19)?,
        last_error: row.get(20)?,
        retryable: row.get::<_, i64>(21)? != 0,
        created_at: parse_date(row.get(22)?)?,
        updated_at: parse_date(row.get(23)?)?,
    })
}

fn map_native_branch(row: &rusqlite::Row<'_>) -> Result<NativeBranchRecord, rusqlite::Error> {
    let state: String = row.get(6)?;
    let identity: Option<String> = row.get(17)?;
    let kb_state: Option<String> = row.get(18)?;
    Ok(NativeBranchRecord {
        project_id: row.get(0)?,
        branch_id: row.get(1)?,
        base_id: row.get(2)?,
        clone_name: row.get(3)?,
        recipe_hash: row.get(4)?,
        kb_number: row.get(5)?,
        state: NativeBranchState::from_str(&state).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                6,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
            )
        })?,
        vm_uuid: row.get(7)?,
        base_vm_uuid: row.get(8)?,
        snapshot_uuid: row.get(9)?,
        root_medium_uuid: row.get(10)?,
        differencing_medium_uuid: row.get(11)?,
        mac_address: row.get(12)?,
        guest_debug_enabled: row.get::<_, i64>(13)? != 0,
        host_debugger_state: row.get(14)?,
        debug_pipe: row.get(15)?,
        windbg_pid: row.get::<_, Option<i64>>(16)?.map(|value| value as u32),
        agent_identity: identity
            .map(|value| serde_json::from_str(&value).map_err(super::json_sql_error))
            .transpose()?,
        kb_state: kb_state
            .map(|value| serde_json::from_str(&value).map_err(super::json_sql_error))
            .transpose()?,
        last_verified_step: row.get(19)?,
        last_error: row.get(20)?,
        retryable: row.get::<_, i64>(21)? != 0,
        created_at: parse_date(row.get(22)?)?,
        updated_at: parse_date(row.get(23)?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_iso_path_with_new_hash_is_drifted() {
        let store = StateStore::open_memory().unwrap();
        let images = serde_json::json!([]);
        let first = store
            .save_iso_fingerprint(IsoFingerprint {
                canonical_path: "C:\\windows.iso",
                size_bytes: 1,
                sha256: "aa",
                os_type_id: Some("Windows10_64"),
                os_version: None,
                os_flavor: None,
                languages: None,
                hints: None,
                unattended_supported: Some(true),
                images: &images,
                status: "READY",
                last_error: None,
            })
            .unwrap();
        let second = store
            .save_iso_fingerprint(IsoFingerprint {
                canonical_path: "C:\\windows.iso",
                size_bytes: 2,
                sha256: "bb",
                os_type_id: Some("Windows10_64"),
                os_version: None,
                os_flavor: None,
                languages: None,
                hints: None,
                unattended_supported: Some(true),
                images: &images,
                status: "READY",
                last_error: None,
            })
            .unwrap();
        assert_eq!(first.iso_id, second.iso_id);
        assert_eq!(second.status, "DRIFTED");
        assert_eq!(second.sha256, "aa");
        let repeated = store
            .save_iso_fingerprint(IsoFingerprint {
                canonical_path: "C:\\windows.iso",
                size_bytes: 2,
                sha256: "bb",
                os_type_id: Some("Windows10_64"),
                os_version: None,
                os_flavor: None,
                languages: None,
                hints: None,
                unattended_supported: Some(true),
                images: &images,
                status: "READY",
                last_error: None,
            })
            .unwrap();
        assert_eq!(repeated.status, "DRIFTED");
        assert_eq!(repeated.sha256, "aa");
    }

    #[test]
    fn migration_v5_preserves_prior_base_metadata() {
        let store = StateStore::open_memory().unwrap();
        let version: u32 = store
            .connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 5);
        store
            .save_project("lab", "spec", &serde_json::json!({"base": "base"}))
            .unwrap();
        let images = serde_json::json!([]);
        let iso = store
            .save_iso_fingerprint(IsoFingerprint {
                canonical_path: "C:\\windows.iso",
                size_bytes: 1,
                sha256: "aa",
                os_type_id: Some("Windows10_64"),
                os_version: None,
                os_flavor: None,
                languages: None,
                hints: None,
                unattended_supported: Some(true),
                images: &images,
                status: "READY",
                last_error: None,
            })
            .unwrap();
        let spec = serde_json::json!({"project":"lab","base_id":"base"});
        let base = store
            .ensure_native_base(NewNativeBase {
                project_id: "lab",
                base_id: "base",
                spec_hash: "spec",
                spec: &spec,
                spec_source_path: "C:\\recipes\\base.yaml",
                vm_name: "[SEALED] base",
                snapshot_name: "frozen-base",
                iso_id: &iso.iso_id,
                iso_sha256: &iso.sha256,
                ownership_marker: "winbranch/lab/base/spec",
            })
            .unwrap();
        assert_eq!(
            base.spec_source_path.as_deref(),
            Some("C:\\recipes\\base.yaml")
        );
        store
            .set_base_classic_debug_assets(
                "lab",
                "base",
                &serde_json::json!({"source":"guest_download"}),
            )
            .unwrap();
        store
            .set_base_classic_debug_install(
                "lab",
                "base",
                &serde_json::json!({"windbg_version":"1"}),
            )
            .unwrap();
        assert!(
            store
                .base_classic_debug_tools("lab", "base")
                .unwrap()
                .unwrap()
                .verified
        );
    }
}
