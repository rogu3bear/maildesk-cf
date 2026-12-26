use leptos::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreadSummary {
    pub id: String,
    pub subject: String,
    pub external_sender: String,
    pub status: String,
    pub updated_at: String,
    pub message_count: usize,
    pub route_address: String,
    pub route_kind: String,
    pub reply_identity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeskSnapshot {
    pub operator: String,
    pub preview: bool,
    pub threads: Vec<ThreadSummary>,
    pub open_count: usize,
    pub outbound_mode: String,
    pub operator_delivery_mode: String,
    pub routes: Vec<RouteHealthSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteHealthSummary {
    pub route_address: String,
    pub decision_kind: String,
    pub enabled: bool,
    pub desired_provider: String,
    pub observed_provider: Option<String>,
    pub operator_count: usize,
    pub reply_identity: String,
    pub policy_sha256: Option<String>,
    pub inbound_status: String,
    pub reply_status: String,
    pub last_inbound_at: Option<String>,
    pub last_reply_at: Option<String>,
    pub last_inbound_provider_accepted_at: Option<String>,
    pub last_inbound_provider_message_ids: Vec<String>,
    pub last_inbox_verified_at: Option<String>,
    pub last_reply_provider_accepted_at: Option<String>,
    pub last_reply_provider_message_id: Option<String>,
    pub last_reply_verified_at: Option<String>,
    pub last_error_code: Option<String>,
    pub projection_state: String,
    pub operational_status: Option<RouteOperationalStatus>,
}

/// The Worker-owned projection classifies operational state. Presentation never
/// infers readiness by combining legacy inbound/reply status strings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteOperationalStatus {
    pub schema_version: u32,
    pub projection_revision: String,
    pub observed_at: String,
    pub classification: String,
    pub reason_codes: Vec<String>,
    pub next_action: String,
    pub inbound_processing: String,
    pub ordinary_authority_active: bool,
    pub ordinary_reply_enabled: bool,
    pub inbound_outcome: String,
    pub reply_outcome: String,
    pub inbox_proof: String,
    pub reply_proof: String,
    pub pending_dispatch: usize,
    pub pending_queue: usize,
    pub unknown_provider_attempts: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageSummary {
    pub id: String,
    pub direction: String,
    pub envelope_from: String,
    pub envelope_to: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSummary {
    pub id: String,
    pub actor: String,
    pub action: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreadDetail {
    pub thread: ThreadSummary,
    pub messages: Vec<MessageSummary>,
    pub audit: Vec<AuditSummary>,
    pub allowed_reply_identities: Vec<String>,
    pub outbound_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplyReceipt {
    pub queued: bool,
    pub message_id: String,
    pub from_identity: String,
}

// Keep the full snapshot endpoint registered for existing API consumers.
#[cfg(feature = "ssr")]
#[server(prefix = "/desk/api")]
#[allow(dead_code)]
pub async fn load_desk() -> Result<DeskSnapshot, ServerFnError> {
    send_wrapper::SendWrapper::new(async move {
        crate::server::desk::load_desk(crate::server::desk::DeskSnapshotScope::Full)
            .await
            .map_err(crate::server::server_error)
    })
    .await
}

#[server(prefix = "/desk/api")]
pub async fn load_desk_for_page() -> Result<DeskSnapshot, ServerFnError> {
    #[cfg(feature = "ssr")]
    {
        send_wrapper::SendWrapper::new(async move {
            crate::server::desk::load_desk(crate::server::desk::DeskSnapshotScope::Page)
                .await
                .map_err(crate::server::server_error)
        })
        .await
    }

    #[cfg(not(feature = "ssr"))]
    {
        unreachable!("server functions only execute on the server")
    }
}

#[server(prefix = "/desk/api")]
pub async fn load_thread(thread_id: String) -> Result<ThreadDetail, ServerFnError> {
    #[cfg(feature = "ssr")]
    {
        send_wrapper::SendWrapper::new(async move {
            crate::server::desk::load_thread(thread_id)
                .await
                .map_err(crate::server::server_error)
        })
        .await
    }

    #[cfg(not(feature = "ssr"))]
    {
        unreachable!("server functions only execute on the server")
    }
}

#[server(prefix = "/desk/api")]
pub async fn queue_reply(
    thread_id: String,
    from_identity: String,
    subject: String,
    body: String,
) -> Result<ReplyReceipt, ServerFnError> {
    #[cfg(feature = "ssr")]
    {
        send_wrapper::SendWrapper::new(async move {
            crate::server::desk::queue_reply(thread_id, from_identity, subject, body)
                .await
                .map_err(crate::server::server_error)
        })
        .await
    }

    #[cfg(not(feature = "ssr"))]
    {
        unreachable!("server functions only execute on the server")
    }
}
