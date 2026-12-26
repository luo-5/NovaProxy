//! The webview transfers ciphertext only. A browser file picker avoids exposing
//! native filesystem capabilities and works with Android content URIs.
use super::{run_blocking, AppState};
use crate::service::backup::*;
use tauri::State;
use zeroize::Zeroizing;

#[tauri::command]
pub async fn export_encrypted_backup_file(
    state: State<'_, AppState>,
    passphrase: String,
) -> Result<String, String> {
    let pass = Zeroizing::new(passphrase);
    let db = state.db.clone();
    run_blocking(move || {
        let bytes = export_backup(&db, &pass)?;
        String::from_utf8(bytes).map_err(|_| INVALID.into())
    })
    .await
}

#[tauri::command]
pub async fn preview_encrypted_backup_file(
    content: String,
    passphrase: String,
) -> Result<BackupPreview, String> {
    let pass = Zeroizing::new(passphrase);
    run_blocking(move || inspect_backup(content.as_bytes(), &pass)).await
}

#[tauri::command]
pub async fn import_encrypted_backup_file(
    state: State<'_, AppState>,
    content: String,
    passphrase: String,
    mode: BackupRestoreMode,
) -> Result<BackupRestoreSummary, String> {
    let pass = Zeroizing::new(passphrase);
    let state = state.inner().clone();
    run_blocking(move || {
        restore_backup(
            &state.db,
            &state.core_manager,
            content.as_bytes(),
            &pass,
            mode,
        )
    })
    .await
}
