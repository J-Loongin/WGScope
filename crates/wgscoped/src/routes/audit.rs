use axum::{
    Json,
    extract::{Query, State},
};
use serde::{Deserialize, Serialize};

use crate::{auth::AuthUser, db, error::AppError, state::AppState};

#[derive(Deserialize)]
pub struct AuditLogsQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Serialize)]
pub struct AuditLogsResponse {
    pub items: Vec<db::AuditLogRow>,
    pub total: i64,
}

pub async fn list_audit_logs(
    State(state): State<AppState>,
    _auth: AuthUser,
    Query(query): Query<AuditLogsQuery>,
) -> Result<Json<AuditLogsResponse>, AppError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&state.db)
        .await?;

    let items = sqlx::query_as::<_, db::AuditLogRow>(
        "SELECT id, actor, action, target, details, created_at FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(AuditLogsResponse { items, total }))
}
