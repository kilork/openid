use std::{collections::HashMap, fmt};

use serde::{Deserialize, Serialize};

use crate::redact::Redacted;

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct Uma2PermissionTicketRequest {
    pub resource_id: String,
    pub resource_scopes: Option<Vec<String>>,
    pub claims: Option<HashMap<String, String>>,
}

#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct Uma2PermissionTicketResponse {
    pub ticket: String,
}

/// A permission ticket is a security token, so it is redacted in debug output.
impl fmt::Debug for Uma2PermissionTicketResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Uma2PermissionTicketResponse")
            .field("ticket", &Redacted(&self.ticket))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_the_ticket() {
        let response = Uma2PermissionTicketResponse {
            ticket: String::from("ticket_secret"),
        };
        let rendered = format!("{response:?}");
        assert!(!rendered.contains("ticket_secret"), "{rendered}");
        assert!(rendered.contains("ticket: ****"), "{rendered}");
    }
}
