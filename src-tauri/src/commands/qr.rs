use crate::model::ProxyNode;
use crate::parser::base64::decode_base64_permissive;
use crate::parser::qrcode::{
    decode_qr_from_image_bytes, decode_qr_from_screen, encode_node_qr_svg,
};
use tauri::AppHandle;
use tauri_plugin_android_vpn::{AndroidQrScanResult, AndroidVpnExt};
#[cfg(target_os = "ios")]
use tauri_plugin_ios_vpn::IosVpnExt;

use super::run_blocking;

#[tauri::command]
pub async fn encode_node_qr(node: ProxyNode) -> Result<String, String> {
    run_blocking(move || encode_node_qr_svg(&node).map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn decode_qr_image_base64(image_base64: String) -> Result<Vec<String>, String> {
    run_blocking(move || {
        const MAX_QR_BASE64_BYTES: usize = 12 * 1024 * 1024;
        if image_base64.len() > MAX_QR_BASE64_BYTES {
            return Err("QR image payload exceeds maximum allowed size".to_string());
        }
        let payload = image_base64
            .split_once(',')
            .map(|(_, b64)| b64)
            .unwrap_or(&image_base64);
        let bytes = decode_base64_permissive(payload).map_err(|e| e.to_string())?;
        decode_qr_from_image_bytes(&bytes).map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub async fn scan_screen_qr() -> Result<Vec<String>, String> {
    run_blocking(|| decode_qr_from_screen().map_err(|e| e.to_string())).await
}

#[tauri::command]
pub async fn read_clipboard_text(app: AppHandle) -> Result<String, String> {
    run_blocking(move || {
        #[cfg(target_os = "ios")]
        {
            return app.ios_vpn().read_clipboard_text();
        }
        #[cfg(not(target_os = "ios"))]
        app.android_vpn().read_clipboard_text()
    })
    .await
}

#[tauri::command]
pub async fn write_clipboard_text(app: AppHandle, text: String) -> Result<(), String> {
    run_blocking(move || {
        #[cfg(target_os = "ios")]
        {
            return app.ios_vpn().write_clipboard_text(&text);
        }
        #[cfg(not(target_os = "ios"))]
        app.android_vpn().write_clipboard_text(&text)
    })
    .await
}

#[tauri::command]
pub async fn scan_mobile_qr(app: AppHandle) -> Result<AndroidQrScanResult, String> {
    run_blocking(move || app.android_vpn().scan_qr_code()).await
}

#[tauri::command]
pub async fn pick_mobile_qr_image(app: AppHandle) -> Result<AndroidQrScanResult, String> {
    run_blocking(move || app.android_vpn().pick_and_decode_qr_image()).await
}
