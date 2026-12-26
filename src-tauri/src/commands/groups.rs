use super::{run_blocking, AppState};
use crate::{model::NodeGroup, service::groups};
use tauri::State;

#[tauri::command]
pub async fn upsert_node_group(
    state: State<'_, AppState>,
    group: NodeGroup,
) -> Result<NodeGroup, String> {
    let state = state.inner().clone();
    run_blocking(move || groups::save(&state, group)).await
}

#[tauri::command]
pub async fn delete_node_group(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let state = state.inner().clone();
    run_blocking(move || groups::remove(&state, &id)).await
}

#[tauri::command]
pub async fn preview_node_group_members(
    state: State<'_, AppState>,
    mut group: NodeGroup,
) -> Result<Vec<String>, String> {
    let db = state.db.clone();
    run_blocking(move || {
        group.is_user_defined = true;
        groups::validate_group(&group)?;
        let nodes = db.list_nodes().map_err(|_| "Could not load nodes")?;
        Ok(groups::resolve_group_member_node_ids(&group, &nodes))
    })
    .await
}

#[tauri::command]
pub async fn get_group_runtime_selection(
    state: State<'_, AppState>,
) -> Result<std::collections::HashMap<String, groups::Selection>, String> {
    let db = state.db.clone();
    let (all, nodes) = run_blocking(move || {
        Ok((
            db.list_groups().map_err(|_| "Could not load groups")?,
            db.list_nodes().map_err(|_| "Could not load nodes")?,
        ))
    })
    .await?;
    Ok(groups::selections(&state, &all, &nodes).await)
}
