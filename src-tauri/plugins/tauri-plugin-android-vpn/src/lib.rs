use serde::{Deserialize, Serialize};
#[cfg(target_os = "android")]
use tauri::plugin::PluginHandle;
use tauri::{
    plugin::{Builder, TauriPlugin},
    AppHandle, Manager, Runtime,
};

#[cfg(target_os = "android")]
const PLUGIN_IDENTIFIER: &str = "com.novaproxy.androidvpn";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartVpnOptions {
    pub mixed_port: u16,
    pub ipv6: bool,
    pub mtu: u16,
    pub dns_server: Option<String>,
    pub log_file: Option<String>,
    #[serde(default)]
    pub log_level: Option<String>,
    #[serde(default)]
    pub root_mode: bool,
    #[serde(default)]
    pub per_app_mode: Option<String>,
    #[serde(default)]
    pub per_app_packages: Vec<String>,
    #[serde(default)]
    pub active_node_name: Option<String>,
}

impl StartVpnOptions {
    // Reject invalid arguments before the mobile plugin stops the previous tunnel.
    fn validate(&self) -> Result<(), &'static str> {
        if self.mixed_port == 0 {
            return Err("本地代理端口须为 1 至 65535");
        }
        if self.mtu == 0 || (self.ipv6 && self.mtu < 1280) {
            return Err("MTU 必须大于 0，启用 IPv6 时不得低于 1280");
        }
        if !self.root_mode {
            if let Some(dns) = &self.dns_server {
                let ip = dns
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| "DNS 服务器必须是 IP 地址")?;
                if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
                    return Err("请选择有效的单播 DNS 服务器地址");
                }
                if !self.ipv6 && ip.is_ipv6() {
                    return Err("仅使用 IPv4 时请选择 IPv4 DNS 服务器");
                }
            }
        }
        let mode = self.per_app_mode.as_deref().unwrap_or("all").trim();
        if mode.eq_ignore_ascii_case("only") {
            if self.per_app_packages.iter().all(|p| p.trim().is_empty()) {
                return Err("请至少选择一个要代理的应用");
            }
        } else if !mode.eq_ignore_ascii_case("all") && !mode.eq_ignore_ascii_case("bypass") {
            return Err("分应用代理模式无效");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidInstalledApp {
    pub package_name: String,
    pub label: String,
    pub is_system: bool,
    pub uid: i32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct InstalledAppsResponse {
    #[serde(default)]
    apps: Vec<AndroidInstalledApp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficNotificationUpdate {
    #[serde(default)]
    pub active_node_name: Option<String>,
    #[serde(default, serialize_with = "serialize_rate")]
    pub up_bps: u64,
    #[serde(default, serialize_with = "serialize_rate")]
    pub down_bps: u64,
    #[serde(default = "default_true")]
    pub supports_speed: bool,
    /// When true, keep the last sampled up/down rates and only refresh the node title.
    #[serde(default)]
    pub preserve_rates: bool,
}

// Jackson binds these two fields to Kotlin Long, even when preserveRates is set.
fn serialize_rate<S: serde::Serializer>(bps: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_i64(i64::try_from(*bps).unwrap_or(i64::MAX))
}

impl Default for TrafficNotificationUpdate {
    fn default() -> Self {
        Self {
            active_node_name: None,
            up_bps: 0,
            down_bps: 0,
            supports_speed: default_true(),
            preserve_rates: false,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct TrafficNotificationResponse {
    #[serde(default)]
    updated: bool,
    #[serde(default = "default_true")]
    tunnel_running: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct PendingTileActionResponse {
    action: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidVpnStatus {
    pub running: bool,
    #[serde(default)]
    pub root_mode_active: bool,
    pub prepared: bool,
    pub native_lib_dir: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct PrepareVpnResponse {
    granted: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct NativeLibDirResponse {
    path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidInstallApkResult {
    pub status: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidQrScanResult {
    pub content: String,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct ClipboardTextResponse {
    #[serde(default)]
    text: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct CanInstallPackagesResponse {
    allowed: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct CheckRootAvailableResponse {
    available: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct CleanupRootRulesResponse {
    cleaned: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct PendingDeepLinksResponse {
    #[serde(default)]
    urls: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct MasterKeyResponse {
    key_base64: String,
}

pub struct AndroidVpn<R: Runtime> {
    #[allow(dead_code)]
    app: AppHandle<R>,
    #[cfg(target_os = "android")]
    handle: PluginHandle<R>,
}

impl<R: Runtime> AndroidVpn<R> {
    pub fn prepare_vpn(&self) -> Result<bool, String> {
        #[cfg(target_os = "android")]
        {
            let res: PrepareVpnResponse = self
                .handle
                .run_mobile_plugin("prepareVpn", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.granted)
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(false)
        }
    }

    pub fn start_vpn(&self, opts: StartVpnOptions) -> Result<(), String> {
        opts.validate()?;
        #[cfg(target_os = "android")]
        {
            let _: serde_json::Value = self
                .handle
                .run_mobile_plugin("startVpn", opts)
                .map_err(|e| e.to_string())?;
            Ok(())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = opts;
            Err("当前平台不支持 Android VPN 服务".to_string())
        }
    }

    pub fn stop_vpn(&self) -> Result<(), String> {
        #[cfg(target_os = "android")]
        {
            let _: serde_json::Value = self
                .handle
                .run_mobile_plugin("stopVpn", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(())
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(())
        }
    }

    pub fn get_vpn_status(&self) -> Result<AndroidVpnStatus, String> {
        #[cfg(target_os = "android")]
        {
            self.handle
                .run_mobile_plugin("getVpnStatus", serde_json::json!({}))
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(AndroidVpnStatus::default())
        }
    }

    pub fn check_root_available(&self, force_refresh: bool) -> Result<bool, String> {
        #[cfg(target_os = "android")]
        {
            let res: CheckRootAvailableResponse = self
                .handle
                .run_mobile_plugin(
                    "checkRootAvailable",
                    serde_json::json!({ "forceRefresh": force_refresh }),
                )
                .map_err(|e| e.to_string())?;
            Ok(res.available)
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = force_refresh;
            Ok(false)
        }
    }

    pub fn cleanup_root_rules(&self) -> Result<bool, String> {
        #[cfg(target_os = "android")]
        {
            let res: CleanupRootRulesResponse = self
                .handle
                .run_mobile_plugin("cleanupRootRules", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.cleaned)
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(true)
        }
    }

    pub fn get_native_lib_dir(&self) -> Result<Option<String>, String> {
        #[cfg(target_os = "android")]
        {
            let res: NativeLibDirResponse = self
                .handle
                .run_mobile_plugin("getNativeLibDir", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.path)
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(None)
        }
    }

    #[cfg(target_os = "android")]
    pub fn distribution_channel(&self) -> Result<String, String> {
        #[derive(Deserialize)]
        struct Distribution {
            channel: String,
        }
        let response: Distribution = self
            .handle
            .run_mobile_plugin("getDistributionChannel", serde_json::json!({}))
            .map_err(|e| e.to_string())?;
        Ok(response.channel)
    }

    pub fn get_or_create_master_key(&self) -> Result<String, String> {
        #[cfg(target_os = "android")]
        {
            let res: MasterKeyResponse = self
                .handle
                .run_mobile_plugin("getOrCreateMasterKey", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.key_base64)
        }
        #[cfg(not(target_os = "android"))]
        {
            Err("AndroidKeyStore master key is only available on Android".to_string())
        }
    }

    pub fn take_pending_deep_links(&self) -> Result<Vec<String>, String> {
        #[cfg(target_os = "android")]
        {
            let res: PendingDeepLinksResponse = self
                .handle
                .run_mobile_plugin("takePendingDeepLinks", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.urls)
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(Vec::new())
        }
    }

    pub fn can_request_package_installs(&self) -> Result<bool, String> {
        #[cfg(target_os = "android")]
        {
            let res: CanInstallPackagesResponse = self
                .handle
                .run_mobile_plugin("canRequestPackageInstalls", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.allowed)
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(false)
        }
    }

    pub fn install_apk(&self, path: &str) -> Result<AndroidInstallApkResult, String> {
        #[cfg(target_os = "android")]
        {
            self.handle
                .run_mobile_plugin("installApk", serde_json::json!({ "path": path }))
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = path;
            Err("APK installation is only available on Android".to_string())
        }
    }

    pub fn read_clipboard_text(&self) -> Result<String, String> {
        #[cfg(target_os = "android")]
        {
            let res: ClipboardTextResponse = self
                .handle
                .run_mobile_plugin("readClipboardText", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.text)
        }
        #[cfg(not(target_os = "android"))]
        {
            Err("native_clipboard_unsupported".to_string())
        }
    }

    pub fn write_clipboard_text(&self, text: &str) -> Result<(), String> {
        #[cfg(target_os = "android")]
        {
            let _: serde_json::Value = self
                .handle
                .run_mobile_plugin("writeClipboardText", serde_json::json!({ "text": text }))
                .map_err(|e| e.to_string())?;
            Ok(())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = text;
            Err("native_clipboard_unsupported".to_string())
        }
    }

    pub fn scan_qr_code(&self) -> Result<AndroidQrScanResult, String> {
        #[cfg(target_os = "android")]
        {
            self.handle
                .run_mobile_plugin("scanQrCode", serde_json::json!({}))
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Err("Mobile QR scanner is only available on Android".to_string())
        }
    }

    pub fn pick_and_decode_qr_image(&self) -> Result<AndroidQrScanResult, String> {
        #[cfg(target_os = "android")]
        {
            self.handle
                .run_mobile_plugin("pickAndDecodeQrImage", serde_json::json!({}))
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Err("Mobile QR image picker is only available on Android".to_string())
        }
    }

    pub fn list_installed_apps(&self) -> Result<Vec<AndroidInstalledApp>, String> {
        #[cfg(target_os = "android")]
        {
            let res: InstalledAppsResponse = self
                .handle
                .run_mobile_plugin("listInstalledApps", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.apps)
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(Vec::new())
        }
    }

    pub fn take_pending_tile_action(&self) -> Result<Option<String>, String> {
        #[cfg(target_os = "android")]
        {
            let res: PendingTileActionResponse = self
                .handle
                .run_mobile_plugin("takePendingTileAction", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.action)
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(None)
        }
    }

    pub fn update_tile_state(&self, active_node_name: Option<&str>) -> Result<(), String> {
        #[cfg(target_os = "android")]
        {
            let _: serde_json::Value = self
                .handle
                .run_mobile_plugin(
                    "updateTileState",
                    serde_json::json!({ "activeNodeName": active_node_name }),
                )
                .map_err(|e| e.to_string())?;
            Ok(())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = active_node_name;
            Ok(())
        }
    }

    /// Pushes live traffic/node metadata to the Android foreground notification & widget.
    /// Returns `Ok(true)` if the Android VPN/Root tunnel is still active, or `Ok(false)` when
    /// the native tunnel was torn down (e.g. via notification/tile/widget stop while WebView slept).
    pub fn update_traffic_notification(
        &self,
        update: TrafficNotificationUpdate,
    ) -> Result<bool, String> {
        #[cfg(target_os = "android")]
        {
            let res: TrafficNotificationResponse = self
                .handle
                .run_mobile_plugin("updateTrafficNotification", update)
                .map_err(|e| e.to_string())?;
            let _ = res.updated;
            Ok(res.tunnel_running)
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = update;
            Ok(true)
        }
    }
}

pub trait AndroidVpnExt<R: Runtime> {
    fn android_vpn(&self) -> &AndroidVpn<R>;
}

impl<R: Runtime, T: Manager<R>> AndroidVpnExt<R> for T {
    fn android_vpn(&self) -> &AndroidVpn<R> {
        self.state::<AndroidVpn<R>>().inner()
    }
}

#[tauri::command]
fn prepare_vpn<R: Runtime>(app: AppHandle<R>) -> Result<bool, String> {
    app.android_vpn().prepare_vpn()
}

#[tauri::command]
fn start_vpn<R: Runtime>(app: AppHandle<R>, options: StartVpnOptions) -> Result<(), String> {
    app.android_vpn().start_vpn(options)
}

#[tauri::command]
fn stop_vpn<R: Runtime>(app: AppHandle<R>) -> Result<(), String> {
    app.android_vpn().stop_vpn()
}

#[tauri::command]
fn get_vpn_status<R: Runtime>(app: AppHandle<R>) -> Result<AndroidVpnStatus, String> {
    app.android_vpn().get_vpn_status()
}

#[tauri::command]
fn check_root_available<R: Runtime>(
    app: AppHandle<R>,
    force_refresh: Option<bool>,
) -> Result<bool, String> {
    app.android_vpn()
        .check_root_available(force_refresh.unwrap_or(false))
}

#[tauri::command]
fn cleanup_root_rules<R: Runtime>(app: AppHandle<R>) -> Result<bool, String> {
    app.android_vpn().cleanup_root_rules()
}

#[tauri::command]
fn get_native_lib_dir<R: Runtime>(app: AppHandle<R>) -> Result<Option<String>, String> {
    app.android_vpn().get_native_lib_dir()
}

#[tauri::command]
fn can_request_package_installs<R: Runtime>(app: AppHandle<R>) -> Result<bool, String> {
    app.android_vpn().can_request_package_installs()
}

#[tauri::command]
fn install_apk<R: Runtime>(
    app: AppHandle<R>,
    path: String,
) -> Result<AndroidInstallApkResult, String> {
    app.android_vpn().install_apk(&path)
}

#[tauri::command]
fn read_clipboard_text<R: Runtime>(app: AppHandle<R>) -> Result<String, String> {
    app.android_vpn().read_clipboard_text()
}

#[tauri::command]
fn write_clipboard_text<R: Runtime>(app: AppHandle<R>, text: String) -> Result<(), String> {
    app.android_vpn().write_clipboard_text(&text)
}

#[tauri::command]
fn scan_qr_code<R: Runtime>(app: AppHandle<R>) -> Result<AndroidQrScanResult, String> {
    app.android_vpn().scan_qr_code()
}

#[tauri::command]
fn pick_and_decode_qr_image<R: Runtime>(app: AppHandle<R>) -> Result<AndroidQrScanResult, String> {
    app.android_vpn().pick_and_decode_qr_image()
}

#[tauri::command]
fn list_installed_apps<R: Runtime>(app: AppHandle<R>) -> Result<Vec<AndroidInstalledApp>, String> {
    app.android_vpn().list_installed_apps()
}

#[tauri::command]
fn take_pending_tile_action<R: Runtime>(app: AppHandle<R>) -> Result<Option<String>, String> {
    app.android_vpn().take_pending_tile_action()
}

#[tauri::command]
fn update_tile_state<R: Runtime>(
    app: AppHandle<R>,
    active_node_name: Option<String>,
) -> Result<(), String> {
    app.android_vpn()
        .update_tile_state(active_node_name.as_deref())
}

#[tauri::command]
fn update_traffic_notification<R: Runtime>(
    app: AppHandle<R>,
    update: TrafficNotificationUpdate,
) -> Result<(), String> {
    app.android_vpn().update_traffic_notification(update)?;
    Ok(())
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("android-vpn")
        .invoke_handler(tauri::generate_handler![
            prepare_vpn,
            start_vpn,
            stop_vpn,
            get_vpn_status,
            check_root_available,
            cleanup_root_rules,
            get_native_lib_dir,
            can_request_package_installs,
            install_apk,
            read_clipboard_text,
            write_clipboard_text,
            scan_qr_code,
            pick_and_decode_qr_image,
            list_installed_apps,
            take_pending_tile_action,
            update_tile_state,
            update_traffic_notification,
        ])
        .setup(|app, api| {
            #[cfg(target_os = "android")]
            let handle = api.register_android_plugin(PLUGIN_IDENTIFIER, "AndroidVpnPlugin")?;
            #[cfg(not(target_os = "android"))]
            let _ = api;

            app.manage(AndroidVpn {
                app: app.clone(),
                #[cfg(target_os = "android")]
                handle,
            });
            Ok(())
        })
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_value};

    #[test]
    fn notification_defaults_and_rates_fit_kotlin_long_fields() {
        let implicit: TrafficNotificationUpdate = serde_json::from_value(json!({})).unwrap();
        assert!(implicit.supports_speed);
        assert_eq!(
            to_value(TrafficNotificationUpdate::default()).unwrap(),
            to_value(implicit).unwrap()
        );
        let update = TrafficNotificationUpdate {
            up_bps: u64::MAX,
            down_bps: i64::MAX as u64 + 1,
            ..Default::default()
        };
        let wire = to_value(update).unwrap();
        assert_eq!(wire["upBps"].as_i64(), Some(i64::MAX));
        assert_eq!(wire["downBps"].as_i64(), Some(i64::MAX));
    }

    fn valid_options() -> StartVpnOptions {
        serde_json::from_value(json!({
            "mixedPort": 7890, "mtu": 8500, "ipv6": false, "dnsServer": "172.19.0.2"
        }))
        .unwrap()
    }

    #[test]
    fn invalid_vpn_arguments_cannot_replace_an_active_tunnel() {
        let valid = valid_options();
        assert!(valid.validate().is_ok());
        for invalid in [
            json!({"mixedPort": 0}),
            json!({"mtu":0}),
            json!({"ipv6":true,"mtu":1279}),
            json!({"perAppMode":"unknown"}),
            json!({"perAppMode":"only","perAppPackages":[" "]}),
            json!({"dnsServer":"dns.example"}),
            json!({"dnsServer":"::1"}),
            json!({"dnsServer":"0.0.0.0"}),
            json!({"dnsServer":"2001:db8::1"}),
        ] {
            let mut options = to_value(&valid).unwrap();
            for (field, value) in invalid.as_object().unwrap() {
                options[field] = value.clone();
            }
            let parsed: StartVpnOptions = serde_json::from_value(options).unwrap();
            assert!(parsed.validate().is_err(), "{invalid}");
        }
    }

    #[test]
    fn vpn_arguments_keep_dual_stack_and_per_app_wire_compatibility() {
        let options = StartVpnOptions {
            mixed_port: u16::MAX,
            mtu: 1280,
            ipv6: true,
            dns_server: Some("fdfe:dcba:9876::2".into()),
            per_app_mode: Some(" Only ".into()),
            per_app_packages: vec!["com.example".into()],
            ..valid_options()
        };
        assert!(options.validate().is_ok());
        let wire = to_value(options).unwrap();
        assert_eq!(wire["perAppPackages"], json!(["com.example"]));
        assert_eq!(wire["mixedPort"], 65535);
    }
}
