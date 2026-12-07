use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;

use crate::{auth::AuthUser, db, error::AppError, firewall, state::AppState};

#[derive(Serialize)]
pub struct PeerGroupMemberSummary {
    pub peer_id: String,
    pub alias: String,
    pub tunnel_ip: String,
    pub enabled: bool,
}

#[derive(Serialize)]
pub struct PeerGroupView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub member_count: usize,
    pub members: Vec<PeerGroupMemberSummary>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Serialize)]
pub struct ListGroupsResponse {
    pub items: Vec<PeerGroupView>,
}

async fn validate_member_peer_ids(
    pool: &sqlx::SqlitePool,
    peer_ids: &[String],
) -> Result<Vec<String>, AppError> {
    let unique: Vec<String> = peer_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    if unique.is_empty() {
        return Ok(Vec::new());
    }

    let existing_peers: BTreeSet<String> = db::list_peers(pool)
        .await?
        .into_iter()
        .map(|p| p.id)
        .collect();

    for id in &unique {
        if !existing_peers.contains(id) {
            return Err(AppError::validation(format!("Unknown member peer_id: {id}")));
        }
    }

    Ok(unique)
}

fn assemble_group_views(
    groups: Vec<db::PeerGroupRow>,
    memberships: Vec<db::PeerGroupMembershipRow>,
) -> Vec<PeerGroupView> {
    let mut member_map: HashMap<String, Vec<PeerGroupMemberSummary>> = HashMap::new();
    for m in memberships {
        member_map
            .entry(m.group_id)
            .or_default()
            .push(PeerGroupMemberSummary {
                peer_id: m.peer_id,
                alias: m.peer_alias,
                tunnel_ip: m.peer_tunnel_ip,
                enabled: m.peer_enabled,
            });
    }

    groups
        .into_iter()
        .map(|g| {
            let members = member_map.remove(&g.id).unwrap_or_default();
            let member_count = members.len();
            PeerGroupView {
                id: g.id,
                name: g.name,
                description: g.description,
                member_count,
                members,
                created_at: g.created_at,
                updated_at: g.updated_at,
            }
        })
        .collect()
}

pub async fn list_groups(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> Result<Json<ListGroupsResponse>, AppError> {
    let groups = db::list_peer_groups(&state.db).await?;
    let memberships = db::list_peer_group_memberships(&state.db).await?;
    Ok(Json(ListGroupsResponse {
        items: assemble_group_views(groups, memberships),
    }))
}

#[derive(Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub member_peer_ids: Vec<String>,
}

pub async fn create_group(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<PeerGroupView>), AppError> {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 48 {
        return Err(AppError::validation(
            "Group name must be between 1 and 48 characters",
        ));
    }
    let description = req.description.trim().to_string();
    let member_peer_ids = validate_member_peer_ids(&state.db, &req.member_peer_ids).await?;

    let dup: Option<(String,)> =
        sqlx::query_as("SELECT id FROM peer_groups WHERE LOWER(name) = LOWER(?)")
            .bind(&name)
            .fetch_optional(&state.db)
            .await?;
    if dup.is_some() {
        return Err(AppError::conflict(format!(
            "A peer group named '{name}' already exists"
        )));
    }

    let id = Uuid::new_v4().to_string();
    let now = db::now_utc_iso();

    let insert_res = sqlx::query(
        "INSERT INTO peer_groups (id, name, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&name)
    .bind(&description)
    .bind(&now)
    .bind(&now)
    .execute(&state.db)
    .await;

    if let Err(err) = insert_res {
        if let sqlx::Error::Database(ref db_err) = err {
            if db_err.is_unique_violation() {
                return Err(AppError::conflict(format!(
                    "A peer group named '{name}' already exists"
                )));
            }
        }
        return Err(err.into());
    }

    db::set_group_members(&state.db, &id, &member_peer_ids).await?;
    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "group.create",
        &name,
        serde_json::json!({
            "id": id,
            "member_count": member_peer_ids.len(),
        }),
    )
    .await?;

    let group = db::get_peer_group_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::internal("Created peer group not found"))?;
    let memberships = db::list_peer_group_memberships(&state.db).await?;
    let view = assemble_group_views(vec![group], memberships)
        .into_iter()
        .next()
        .ok_or_else(|| AppError::internal("Created peer group not found"))?;

    Ok((StatusCode::CREATED, Json(view)))
}

#[derive(Deserialize)]
pub struct UpdateGroupRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub member_peer_ids: Option<Vec<String>>,
}

pub async fn update_group(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<UpdateGroupRequest>,
) -> Result<Json<PeerGroupView>, AppError> {
    let existing = db::get_peer_group_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer group not found"))?;

    let name = match req.name {
        Some(n) => {
            let trimmed = n.trim().to_string();
            if trimmed.is_empty() || trimmed.chars().count() > 48 {
                return Err(AppError::validation(
                    "Group name must be between 1 and 48 characters",
                ));
            }
            trimmed
        }
        None => existing.name.clone(),
    };

    let dup: Option<(String,)> =
        sqlx::query_as("SELECT id FROM peer_groups WHERE id != ? AND LOWER(name) = LOWER(?)")
            .bind(&id)
            .bind(&name)
            .fetch_optional(&state.db)
            .await?;
    if dup.is_some() {
        return Err(AppError::conflict(format!(
            "A peer group named '{name}' already exists"
        )));
    }

    let description = match req.description {
        Some(d) => d.trim().to_string(),
        None => existing.description.clone(),
    };

    let member_ids_opt = match req.member_peer_ids {
        Some(ids) => Some(validate_member_peer_ids(&state.db, &ids).await?),
        None => None,
    };

    let now = db::now_utc_iso();
    sqlx::query("UPDATE peer_groups SET name = ?, description = ?, updated_at = ? WHERE id = ?")
        .bind(&name)
        .bind(&description)
        .bind(&now)
        .bind(&id)
        .execute(&state.db)
        .await?;

    if let Some(ref member_ids) = member_ids_opt {
        db::set_group_members(&state.db, &id, member_ids).await?;
    }

    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "group.update",
        &name,
        serde_json::json!({
            "id": id,
            "members_updated": member_ids_opt.is_some(),
        }),
    )
    .await?;

    let updated = db::get_peer_group_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer group not found"))?;
    let memberships = db::list_peer_group_memberships(&state.db).await?;
    let view = assemble_group_views(vec![updated], memberships)
        .into_iter()
        .next()
        .ok_or_else(|| AppError::not_found("Peer group not found"))?;

    Ok(Json(view))
}

pub async fn delete_group(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    let existing = db::get_peer_group_by_id(&state.db, &id)
        .await?
        .ok_or_else(|| AppError::not_found("Peer group not found"))?;

    sqlx::query("DELETE FROM peer_groups WHERE id = ?")
        .bind(&id)
        .execute(&state.db)
        .await?;

    firewall::sync_firewall_from_db(&state.db, state.firewall.as_ref()).await?;

    db::insert_audit_log(
        &state.db,
        &auth.username,
        "group.delete",
        &existing.name,
        serde_json::json!({ "id": id }),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}
