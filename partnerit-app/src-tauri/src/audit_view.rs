//! The page's commands of this module: each forwards to the function of the same name in
//! [`partnerit_services::audit_view`], where the logic and its documentation are. Everything else of the module is
//! re-exported from there.

pub use partnerit_services::audit_view::*;
use crate::error::ApiError;
use crate::services::Services;
use std::sync::Arc;
use tauri::State;

#[tauri::command]
pub async fn audit_page( services: State<'_, Arc<Services>>, filter: Option<AuditFilter>, before: Option<u64>, limit: Option<usize>, after: Option<u64>, ) -> Result<Page, ApiError> {
    partnerit_services::audit_view::audit_page(services.inner(), filter, before, limit, after).await
}

#[tauri::command]
pub async fn audit_facets(services: State<'_, Arc<Services>>, cache: State<'_, Arc<FacetCache>>) -> Result<Facets, ApiError> {
    partnerit_services::audit_view::audit_facets(services.inner(), cache.inner()).await
}

#[tauri::command]
pub async fn audit_verify(services: State<'_, Arc<Services>>) -> Result<VerifyView, ApiError> {
    partnerit_services::audit_view::audit_verify(services.inner()).await
}
