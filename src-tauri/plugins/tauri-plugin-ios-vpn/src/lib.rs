use serde::{Deserialize, Serialize};
#[cfg(target_os = "ios")]
use tauri::plugin::PluginHandle;
use tauri::{
    plugin::{Builder, TauriPlugin},
    AppHandle, Manager, Runtime,
};

#[cfg(target_os = "ios")]
tauri::ios_plugin_binding!(init_plugin_ios_vpn);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartIosVpnOptions {
    pub config_json: String,
    #[serde(default)]
    pub clash_api_port: u16,
    #[serde(default)]
    pub clash_api_secret: Option<String>,
    #[serde(default)]
    pub active_node_name: Option<String>,
    #[serde(default = "default_ios_mtu")]
    pub tun_mtu: u16,
}

fn default_ios_mtu() -> u16 {
    1400
}

impl StartIosVpnOptions {
    pub fn validate(&self) -> Result<(), &'static str> {
        let trimmed = self.config_json.trim();
        if trimmed.is_empty() {
            return Err("iOS 隧道配置不能为空");
        }
        let parsed: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|_| "iOS 隧道配置不是有效的 JSON")?;
        if !parsed.is_object() {
            return Err("iOS 隧道配置根节点必须是 JSON 对象");
        }
        if self.tun_mtu < 1280 || self.tun_mtu > 1500 {
            return Err("iOS TUN MTU 须在 1280 至 1500 之间");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IosVpnStatus {
    pub running: bool,
    #[serde(default)]
    pub state: String,
    pub prepared: bool,
    #[serde(default)]
    pub app_group_dir: Option<String>,
    #[serde(default)]
    pub active_node_name: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "ios"), allow(dead_code))]
struct PrepareVpnResponse {
    granted: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "ios"), allow(dead_code))]
struct AppGroupDirResponse {
    path: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "ios"), allow(dead_code))]
struct MasterKeyResponse {
    key_base64: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "ios"), allow(dead_code))]
struct ClipboardTextResponse {
    #[serde(default)]
    text: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "ios"), allow(dead_code))]
struct PendingDeepLinksResponse {
    #[serde(default)]
    urls: Vec<String>,
}

pub struct IosVpn<R: Runtime> {
    #[allow(dead_code)]
    app: AppHandle<R>,
    #[cfg(target_os = "ios")]
    handle: PluginHandle<R>,
}

impl<R: Runtime> IosVpn<R> {
    pub fn prepare_vpn(&self) -> Result<bool, String> {
        #[cfg(target_os = "ios")]
        {
            let res: PrepareVpnResponse = self
                .handle
                .run_mobile_plugin("prepareVpn", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.granted)
        }
        #[cfg(not(target_os = "ios"))]
        {
            Ok(false)
        }
    }

    pub fn start_vpn(&self, opts: StartIosVpnOptions) -> Result<(), String> {
        opts.validate()?;
        #[cfg(target_os = "ios")]
        {
            let _: serde_json::Value = self
                .handle
                .run_mobile_plugin("startVpn", opts)
                .map_err(|e| e.to_string())?;
            Ok(())
        }
        #[cfg(not(target_os = "ios"))]
        {
            let _ = opts;
            Err("iOS NetworkExtension VPN 仅在 iOS 平台可用".to_string())
        }
    }

    pub fn reload_vpn(&self, opts: StartIosVpnOptions) -> Result<(), String> {
        opts.validate()?;
        #[cfg(target_os = "ios")]
        {
            let _: serde_json::Value = self
                .handle
                .run_mobile_plugin("reloadVpn", opts)
                .map_err(|e| e.to_string())?;
            Ok(())
        }
        #[cfg(not(target_os = "ios"))]
        {
            let _ = opts;
            Err("iOS NetworkExtension VPN 仅在 iOS 平台可用".to_string())
        }
    }

    pub fn stop_vpn(&self) -> Result<(), String> {
        #[cfg(target_os = "ios")]
        {
            let _: serde_json::Value = self
                .handle
                .run_mobile_plugin("stopVpn", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(())
        }
        #[cfg(not(target_os = "ios"))]
        {
            Ok(())
        }
    }

    pub fn get_vpn_status(&self) -> Result<IosVpnStatus, String> {
        #[cfg(target_os = "ios")]
        {
            self.handle
                .run_mobile_plugin("getVpnStatus", serde_json::json!({}))
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "ios"))]
        {
            Ok(IosVpnStatus::default())
        }
    }

    pub fn get_app_group_dir(&self) -> Result<Option<String>, String> {
        #[cfg(target_os = "ios")]
        {
            let res: AppGroupDirResponse = self
                .handle
                .run_mobile_plugin("getAppGroupDir", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.path)
        }
        #[cfg(not(target_os = "ios"))]
        {
            Ok(None)
        }
    }

    pub fn get_or_create_master_key(&self) -> Result<String, String> {
        #[cfg(target_os = "ios")]
        {
            let res: MasterKeyResponse = self
                .handle
                .run_mobile_plugin("getOrCreateMasterKey", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            if res.key_base64.trim().is_empty() {
                return Err("iOS Keychain 返回了空的主密钥".to_string());
            }
            Ok(res.key_base64)
        }
        #[cfg(not(target_os = "ios"))]
        {
            Err("iOS Keychain 仅在 iOS 平台可用".to_string())
        }
    }

    pub fn read_clipboard_text(&self) -> Result<String, String> {
        #[cfg(target_os = "ios")]
        {
            let res: ClipboardTextResponse = self
                .handle
                .run_mobile_plugin("readClipboardText", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.text)
        }
        #[cfg(not(target_os = "ios"))]
        {
            Err("iOS 原生剪贴板桥接仅在 iOS 平台可用".to_string())
        }
    }

    pub fn write_clipboard_text(&self, text: &str) -> Result<(), String> {
        #[cfg(target_os = "ios")]
        {
            let _: serde_json::Value = self
                .handle
                .run_mobile_plugin("writeClipboardText", serde_json::json!({ "text": text }))
                .map_err(|e| e.to_string())?;
            Ok(())
        }
        #[cfg(not(target_os = "ios"))]
        {
            let _ = text;
            Err("iOS 原生剪贴板桥接仅在 iOS 平台可用".to_string())
        }
    }

    pub fn take_pending_deep_links(&self) -> Result<Vec<String>, String> {
        #[cfg(target_os = "ios")]
        {
            let res: PendingDeepLinksResponse = self
                .handle
                .run_mobile_plugin("takePendingDeepLinks", serde_json::json!({}))
                .map_err(|e| e.to_string())?;
            Ok(res.urls)
        }
        #[cfg(not(target_os = "ios"))]
        {
            Ok(Vec::new())
        }
    }
}

pub trait IosVpnExt<R: Runtime> {
    fn ios_vpn(&self) -> &IosVpn<R>;
}

impl<R: Runtime, T: Manager<R>> IosVpnExt<R> for T {
    fn ios_vpn(&self) -> &IosVpn<R> {
        self.state::<IosVpn<R>>().inner()
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("ios-vpn")
        .setup(|app, api| {
            #[cfg(target_os = "ios")]
            let handle = api.register_ios_plugin(init_plugin_ios_vpn)?;
            #[cfg(not(target_os = "ios"))]
            let _ = api;

            app.manage(IosVpn {
                app: app.clone(),
                #[cfg(target_os = "ios")]
                handle,
            });
            Ok(())
        })
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ios_vpn_options() {
        let valid = StartIosVpnOptions {
            config_json: r#"{"inbounds":[],"outbounds":[]}"#.to_string(),
            clash_api_port: 9090,
            clash_api_secret: Some("secret".to_string()),
            active_node_name: Some("Node A".to_string()),
            tun_mtu: 1400,
        };
        assert!(valid.validate().is_ok());

        let mut empty = valid.clone();
        empty.config_json = "   ".to_string();
        assert!(empty.validate().is_err());

        let mut bad_json = valid.clone();
        bad_json.config_json = "[1,2,3]".to_string();
        assert!(bad_json.validate().is_err());

        let mut bad_mtu_low = valid.clone();
        bad_mtu_low.tun_mtu = 1200;
        assert!(bad_mtu_low.validate().is_err());

        let mut bad_mtu_high = valid;
        bad_mtu_high.tun_mtu = 9000;
        assert!(bad_mtu_high.validate().is_err());
    }
}
