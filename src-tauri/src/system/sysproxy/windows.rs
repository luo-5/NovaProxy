//! HKCU proxy settings and WinINet change notifications.
use super::{win32::*, SysProxySnapshot, SystemError, SystemProxyInner};
use std::ptr::null_mut;

pub(super) fn refresh() -> Result<(), SystemError> {
    unsafe {
        let ok1 = InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
        let ok2 = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
        if ok1 == 0 || ok2 == 0 {
            return Err(SystemError::WinINet(GetLastError()));
        }
    }

    Ok(())
}

pub(super) fn query() -> Result<SysProxySnapshot, SystemError> {
    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey: Hkey = null_mut();

    unsafe {
        let status = RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey);
        if status != 0 {
            return Err(SystemError::Registry("RegOpenKeyExW".into(), status as u32));
        }

        let read_dword = |name: &str| -> Option<u32> {
            let wname = to_wide(name);
            let mut val_type: Dword = 0;
            let mut data: u32 = 0;
            let mut data_len: Dword = std::mem::size_of::<u32>() as Dword;
            let ret = RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                null_mut(),
                &mut val_type,
                &mut data as *mut _ as *mut u8,
                &mut data_len,
            );
            if ret == 0 && val_type == REG_DWORD {
                Some(data)
            } else {
                None
            }
        };

        let read_string = |name: &str| -> Option<String> {
            let wname = to_wide(name);
            let mut val_type: Dword = 0;
            let mut data_len: Dword = 0;
            let ret = RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                null_mut(),
                &mut val_type,
                null_mut(),
                &mut data_len,
            );
            if ret != 0 || data_len == 0 {
                return None;
            }

            let mut buf: Vec<u16> = vec![0u16; (data_len as usize).div_ceil(2)];
            let ret = RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                null_mut(),
                &mut val_type,
                buf.as_mut_ptr() as *mut u8,
                &mut data_len,
            );
            if ret == 0 && val_type == REG_SZ {
                let u16_len = ((data_len as usize) / 2).min(buf.len());
                let s = String::from_utf16_lossy(&buf[..u16_len]);
                Some(s.trim_matches('\0').to_string())
            } else {
                None
            }
        };

        let enabled = read_dword("ProxyEnable").unwrap_or(0) != 0;
        let server = read_string("ProxyServer");
        let bypass = read_string("ProxyOverride");
        let auto_config_url = read_string("AutoConfigURL");

        RegCloseKey(hkey);

        Ok(SysProxySnapshot {
            enabled,
            server,
            bypass,
            auto_config_url,
        })
    }
}

pub(super) fn set(
    inner: &SystemProxyInner,
    server: &str,
    bypass_str: &str,
) -> Result<(), SystemError> {
    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey: Hkey = null_mut();

    unsafe {
        let status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_READ,
            &mut hkey,
        );
        if status != 0 {
            return Err(SystemError::Registry(
                "RegOpenKeyExW write".into(),
                status as u32,
            ));
        }

        let enable_val: u32 = 1;
        let w_enable = to_wide("ProxyEnable");
        let st_en = RegSetValueExW(
            hkey,
            w_enable.as_ptr(),
            0,
            REG_DWORD,
            &enable_val as *const _ as *const u8,
            std::mem::size_of::<u32>() as Dword,
        );

        let w_server_key = to_wide("ProxyServer");
        let w_server_val = to_wide(server);
        let st_srv = RegSetValueExW(
            hkey,
            w_server_key.as_ptr(),
            0,
            REG_SZ,
            w_server_val.as_ptr() as *const u8,
            (w_server_val.len() * 2) as Dword,
        );

        let w_bypass_key = to_wide("ProxyOverride");
        let w_bypass_val = to_wide(bypass_str);
        let st_byp = RegSetValueExW(
            hkey,
            w_bypass_key.as_ptr(),
            0,
            REG_SZ,
            w_bypass_val.as_ptr() as *const u8,
            (w_bypass_val.len() * 2) as Dword,
        );

        if st_en != 0 || st_srv != 0 || st_byp != 0 {
            RegCloseKey(hkey);
            let _ = inner.restore_original();
            let failed = if st_en != 0 {
                st_en
            } else if st_srv != 0 {
                st_srv
            } else {
                st_byp
            };
            return Err(SystemError::Registry(
                "RegSetValueExW write".into(),
                failed as u32,
            ));
        }

        // Clear AutoConfigURL (PAC) which takes precedence over ProxyServer in WinINet;
        // original AutoConfigURL is preserved in `baseline` and restored on clear/exit.
        let w_pac_key = to_wide("AutoConfigURL");
        let _ = RegDeleteValueW(hkey, w_pac_key.as_ptr());

        RegCloseKey(hkey);

        let ok1 = InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
        let ok2 = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
        if ok1 == 0 || ok2 == 0 {
            let err_code = GetLastError();
            let _ = inner.restore_original();
            return Err(SystemError::WinINet(err_code));
        }
    }

    Ok(())
}

pub(super) fn clear() {
    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey: Hkey = null_mut();

    unsafe {
        let status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_READ,
            &mut hkey,
        );
        if status == 0 {
            let enable_val: u32 = 0;
            let w_enable = to_wide("ProxyEnable");
            RegSetValueExW(
                hkey,
                w_enable.as_ptr(),
                0,
                REG_DWORD,
                &enable_val as *const _ as *const u8,
                std::mem::size_of::<u32>() as Dword,
            );
            RegCloseKey(hkey);
        }

        let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
        let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
    }
}

pub(super) fn restore(snap: &SysProxySnapshot) -> Result<(), SystemError> {
    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey: Hkey = null_mut();

    unsafe {
        let status = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_READ,
            &mut hkey,
        );
        if status != 0 {
            return Err(SystemError::Registry(
                "RegOpenKeyExW restore".into(),
                status as u32,
            ));
        }
        let enable_val: u32 = if snap.enabled { 1 } else { 0 };
        let w_enable = to_wide("ProxyEnable");
        let st_en = RegSetValueExW(
            hkey,
            w_enable.as_ptr(),
            0,
            REG_DWORD,
            &enable_val as *const _ as *const u8,
            std::mem::size_of::<u32>() as Dword,
        );

        if let Some(ref srv) = snap.server {
            let w_key = to_wide("ProxyServer");
            let w_val = to_wide(srv);
            RegSetValueExW(
                hkey,
                w_key.as_ptr(),
                0,
                REG_SZ,
                w_val.as_ptr() as *const u8,
                (w_val.len() * 2) as Dword,
            );
        } else {
            RegDeleteValueW(hkey, to_wide("ProxyServer").as_ptr());
        }

        if let Some(ref byp) = snap.bypass {
            let w_key = to_wide("ProxyOverride");
            let w_val = to_wide(byp);
            RegSetValueExW(
                hkey,
                w_key.as_ptr(),
                0,
                REG_SZ,
                w_val.as_ptr() as *const u8,
                (w_val.len() * 2) as Dword,
            );
        } else {
            RegDeleteValueW(hkey, to_wide("ProxyOverride").as_ptr());
        }

        if let Some(ref url) = snap.auto_config_url {
            let w_key = to_wide("AutoConfigURL");
            let w_val = to_wide(url);
            RegSetValueExW(
                hkey,
                w_key.as_ptr(),
                0,
                REG_SZ,
                w_val.as_ptr() as *const u8,
                (w_val.len() * 2) as Dword,
            );
        } else {
            RegDeleteValueW(hkey, to_wide("AutoConfigURL").as_ptr());
        }

        RegCloseKey(hkey);
        if st_en != 0 {
            return Err(SystemError::Registry(
                "RegSetValueExW restore".into(),
                st_en as u32,
            ));
        }

        let ok1 = InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
        let ok2 = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
        if ok1 == 0 || ok2 == 0 {
            return Err(SystemError::WinINet(GetLastError()));
        }
    }

    Ok(())
}
