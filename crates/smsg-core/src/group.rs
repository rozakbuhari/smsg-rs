use crate::ids::Gid;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub gid: Gid,
    pub enabled: bool,
}

impl Group {
    pub fn new(gid: Gid) -> Self {
        Self { gid, enabled: true }
    }
}
