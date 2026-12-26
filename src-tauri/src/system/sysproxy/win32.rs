use std::ffi::c_void;

pub type Hkey = *mut c_void;
pub type Long = i32;
pub type Dword = u32;
pub type Bool = i32;

pub const HKEY_CURRENT_USER: Hkey = 0x8000_0001_usize as Hkey;
pub const KEY_READ: Dword = 0x20019;
pub const KEY_SET_VALUE: Dword = 0x0002;
pub const REG_SZ: Dword = 1;
pub const REG_DWORD: Dword = 4;

pub const INTERNET_OPTION_REFRESH: Dword = 37;
pub const INTERNET_OPTION_SETTINGS_CHANGED: Dword = 39;

#[link(name = "advapi32")]
extern "system" {
    pub fn RegOpenKeyExW(
        h_key: Hkey,
        lp_sub_key: *const u16,
        ul_options: Dword,
        sam_desired: Dword,
        phk_result: *mut Hkey,
    ) -> Long;

    pub fn RegQueryValueExW(
        h_key: Hkey,
        lp_value_name: *const u16,
        lp_reserved: *mut Dword,
        lp_type: *mut Dword,
        lp_data: *mut u8,
        lpcb_data: *mut Dword,
    ) -> Long;

    pub fn RegSetValueExW(
        h_key: Hkey,
        lp_value_name: *const u16,
        reserved: Dword,
        dw_type: Dword,
        lp_data: *const u8,
        cb_data: Dword,
    ) -> Long;

    pub fn RegDeleteValueW(h_key: Hkey, lp_value_name: *const u16) -> Long;

    pub fn RegCloseKey(h_key: Hkey) -> Long;
}

#[link(name = "wininet")]
extern "system" {
    pub fn InternetSetOptionW(
        h_internet: *mut c_void,
        dw_option: Dword,
        lp_buffer: *mut c_void,
        dw_buffer_length: Dword,
    ) -> Bool;
}

#[link(name = "kernel32")]
extern "system" {
    pub fn GetLastError() -> Dword;
}

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
