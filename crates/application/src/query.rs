use crate::{Application, ApplicationError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use winbranch_state::StateStore;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "resource", rename_all = "snake_case")]
pub enum StateQueryRequest {
    Projects,
    Project {
        project_id: String,
    },
    Bases {
        project_id: String,
    },
    Branches {
        project_id: String,
    },
    SnapshotBackup {
        backup_id: String,
    },
    Operations {
        project_id: String,
        branch_id: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QueryOutcome {
    pub payload: Value,
}

impl Application {
    pub fn state_query(
        &self,
        request: StateQueryRequest,
    ) -> Result<QueryOutcome, Box<ApplicationError>> {
        self.state_query_inner(request)
            .map_err(|error| Box::new(ApplicationError::from_anyhow(error, None, None)))
    }

    fn state_query_inner(&self, request: StateQueryRequest) -> anyhow::Result<QueryOutcome> {
        let store = StateStore::open(&self.runtime().state_path)?;
        let payload = match request {
            StateQueryRequest::Projects => {
                let projects = store
                    .project_ids()?
                    .into_iter()
                    .map(|project_id| {
                        Ok(json!({
                            "project_id": project_id,
                            "base_count": store.native_bases(&project_id)?.len(),
                            "branch_count": store.native_branches(&project_id)?.len(),
                        }))
                    })
                    .collect::<Result<Vec<_>, winbranch_state::StateError>>()?;
                json!({"projects": projects})
            }
            StateQueryRequest::Project { project_id } => {
                if !store
                    .project_ids()?
                    .iter()
                    .any(|value| value == &project_id)
                {
                    anyhow::bail!("RESOURCE_NOT_FOUND: project {project_id:?} does not exist");
                }
                json!({
                    "project_id": project_id,
                    "bases": store.native_bases(&project_id)?,
                    "branches": store.native_branches(&project_id)?,
                })
            }
            StateQueryRequest::Bases { project_id } => {
                require_project(&store, &project_id)?;
                json!({"project_id": project_id, "bases": store.native_bases(&project_id)?})
            }
            StateQueryRequest::Branches { project_id } => {
                require_project(&store, &project_id)?;
                json!({"project_id": project_id, "branches": store.native_branches(&project_id)?})
            }
            StateQueryRequest::SnapshotBackup { backup_id } => {
                let backup = store.snapshot_backup(&backup_id)?.ok_or_else(|| {
                    anyhow::anyhow!(
                        "RESOURCE_NOT_FOUND: snapshot backup {backup_id:?} does not exist"
                    )
                })?;
                json!({"backup": backup})
            }
            StateQueryRequest::Operations {
                project_id,
                branch_id,
            } => {
                require_project(&store, &project_id)?;
                json!({
                    "project_id": project_id,
                    "branch_id": branch_id,
                    "operations": store.operations(&project_id, branch_id.as_deref())?,
                })
            }
        };
        Ok(QueryOutcome { payload })
    }
}

fn require_project(store: &StateStore, project_id: &str) -> anyhow::Result<()> {
    if !store.project_ids()?.iter().any(|value| value == project_id) {
        anyhow::bail!("RESOURCE_NOT_FOUND: project {project_id:?} does not exist");
    }
    Ok(())
}
