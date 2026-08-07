use serde::Serialize;
use serde_json::Value;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReadSemantics {
    PureStateRead,
    LiveProbeNoPersist,
    RefreshAndPersist,
    Mutation,
}

impl ReadSemantics {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PureStateRead => "pure-state-read",
            Self::LiveProbeNoPersist => "live-probe-no-persist",
            Self::RefreshAndPersist => "refresh-and-persist",
            Self::Mutation => "mutation",
        }
    }

    pub fn from_policy(value: &str) -> Self {
        match value {
            "pure-state-read" => Self::PureStateRead,
            "live-probe-no-persist" => Self::LiveProbeNoPersist,
            "refresh-and-persist" => Self::RefreshAndPersist,
            "mutation" => Self::Mutation,
            _ => panic!("unknown read semantics policy {value:?}"),
        }
    }
}

impl fmt::Display for ReadSemantics {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TargetSelection {
    pub project_id: Option<String>,
    pub project_source: &'static str,
    pub branch_id: Option<String>,
    pub branch_source: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommandOutcome {
    pub payload: Value,
    pub target: Option<TargetSelection>,
    pub read_semantics: ReadSemantics,
    pub operation_id: Option<String>,
    pub presentation: crate::PresentationHint,
}
