use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaintState {
    Clean,
    TaintedExternal {
        source_tool: String,
        since_ms: u64,
    },
}

impl TaintState {
    pub fn is_tainted(&self) -> bool {
        matches!(self, TaintState::TaintedExternal { .. })
    }

    pub fn source_tool(&self) -> Option<&str> {
        match self {
            TaintState::Clean => None,
            TaintState::TaintedExternal { source_tool, .. } => Some(source_tool.as_str()),
        }
    }
}
