//! Own opened registry keys and keep UTF-16 pointers local to each Win32 call.
use super::SystemError;
use std::ffi::c_void;
use std::ptr::null_mut;

pub type Hkey = *mut c_void;
pub type Long = i32;
pub type Dword = u32;
pub type Bool = i32;

pub const HKEY_CURRENT_USER: Hkey = -2_147_483_647_isize as Hkey;
pub const KEY_READ: Dword = 0x20019;
pub const KEY_SET_VALUE: Dword = 0x0002;
pub const REG_SZ: Dword = 1;
pub const REG_EXPAND_SZ: Dword = 2;
pub const REG_DWORD: Dword = 4;

pub const INTERNET_OPTION_REFRESH: Dword = 37;
pub const INTERNET_OPTION_SETTINGS_CHANGED: Dword = 39;

#[link(name = "advapi32")]
extern "system" {
    fn RegCreateKeyExW(
        h_key: Hkey,
        sub_key: *const u16,
        reserved: Dword,
        class: *mut u16,
        options: Dword,
        access: Dword,
        attributes: *mut c_void,
        key: *mut Hkey,
        disposition: *mut Dword,
    ) -> Long;
    fn RegDeleteTreeW(h_key: Hkey, sub_key: *const u16) -> Long;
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

const ERROR_FILE_NOT_FOUND: Long = 2;
const MAX_VALUE_BYTES: usize = 1024 * 1024;
fn invalid() -> SystemError {
    SystemError::General("Invalid Windows registry value".into())
}

pub(crate) fn to_wide(s: &str) -> Result<Vec<u16>, SystemError> {
    if s.contains('\0') || s.len() > MAX_VALUE_BYTES {
        return Err(invalid());
    }
    Ok(s.encode_utf16().chain(std::iter::once(0)).collect())
}

fn check_status(op: &str, status: Long) -> Result<(), SystemError> {
    match status {
        0 => Ok(()),
        code => Err(SystemError::Registry(op.into(), code as u32)),
    }
}

/// Keys from RegOpenKeyExW and RegCreateKeyExW require RegCloseKey, never CloseHandle.
pub(crate) struct RegistryKey(Hkey);

impl Drop for RegistryKey {
    fn drop(&mut self) {
        // SAFETY: Only non-null handles opened for a nonempty subkey enter this
        // non-Clone wrapper. No operation transfers ownership of the registry key.
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

impl RegistryKey {
    pub(crate) fn open(path: &str, access: Dword) -> Result<Self, SystemError> {
        Self::acquire(path, access, false)
    }

    pub(crate) fn create(path: &str) -> Result<Self, SystemError> {
        Self::acquire(path, KEY_READ | KEY_SET_VALUE, true)
    }

    fn acquire(path: &str, access: Dword, create: bool) -> Result<Self, SystemError> {
        if path.is_empty() {
            return Err(invalid());
        }
        let name = to_wide(path)?;
        let mut handle = null_mut();
        // SAFETY: HKCU is a predefined pseudo-handle. The nonempty subkey has one
        // trailing NUL, handle is writable, and omitted optional parameters are null.
        unsafe {
            if create {
                check_status(
                    "RegCreateKeyExW",
                    RegCreateKeyExW(
                        HKEY_CURRENT_USER,
                        name.as_ptr(),
                        0,
                        null_mut(),
                        0,
                        access,
                        null_mut(),
                        &mut handle,
                        null_mut(),
                    ),
                )?;
            } else {
                check_status(
                    "RegOpenKeyExW",
                    RegOpenKeyExW(HKEY_CURRENT_USER, name.as_ptr(), 0, access, &mut handle),
                )?;
            }
        }
        if handle.is_null() {
            return Err(invalid());
        }
        Ok(Self(handle))
    }

    pub(crate) fn delete_tree(&self, scheme: &str) -> Result<(), SystemError> {
        if !matches!(scheme, "clash" | "novaproxy") {
            return Err(invalid());
        }
        let name = to_wide(scheme)?;
        // SAFETY: The classes key is borrowed through the call. The allowlisted
        // child name is nonempty, NUL-terminated and contains no path separators.
        let rc = unsafe { RegDeleteTreeW(self.0, name.as_ptr()) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        check_status("RegDeleteTreeW", rc)
    }

    pub(crate) fn delete(&self, key: &str) -> Result<(), SystemError> {
        let name = to_wide(key)?;
        // SAFETY: The key and NUL-terminated value name outlive this synchronous call.
        let rc = unsafe { RegDeleteValueW(self.0, name.as_ptr()) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        check_status("RegDeleteValueW", rc)
    }

    fn read(&self, key: &str, allowed_types: &[Dword]) -> Result<Option<Vec<u8>>, SystemError> {
        let name = to_wide(key)?;
        let mut kind = 0;
        let mut size = 0;
        // SAFETY: A null data pointer requests only the byte length and type.
        // The two out parameters are separate initialized DWORDs.
        let rc = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null_mut(),
                &mut kind,
                null_mut(),
                &mut size,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check_status("RegQueryValueExW", rc)?;
        if !allowed_types.contains(&kind) || size as usize > MAX_VALUE_BYTES {
            return Err(invalid());
        }
        let mut buf = vec![0u8; (size as usize).max(1)];
        // SAFETY: The input byte count fits the initialized writable allocation.
        // RegQueryValueExW reports growth as an error. Recheck length and type
        // before decoding in case another process changed this value.
        let rc = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null_mut(),
                &mut kind,
                buf.as_mut_ptr(),
                &mut size,
            )
        };
        check_status("RegQueryValueExW", rc)?;
        if !allowed_types.contains(&kind) || size as usize > buf.len() {
            return Err(invalid());
        }
        buf.truncate(size as usize);
        Ok(Some(buf))
    }

    pub(crate) fn dword(&self, key: &str) -> Result<Option<u32>, SystemError> {
        self.read(key, &[REG_DWORD])?
            .map(|buf| Ok(u32::from_le_bytes(buf.try_into().map_err(|_| invalid())?)))
            .transpose()
    }

    pub(crate) fn string(&self, key: &str) -> Result<Option<String>, SystemError> {
        // Windows Internet Settings (e.g., ProxyServer / ProxyOverride) may be stored as
        // REG_EXPAND_SZ by enterprise GPOs or third-party proxy managers; accept both.
        self.read(key, &[REG_SZ, REG_EXPAND_SZ])?
            .map(|buf| decode_string(&buf))
            .transpose()
    }

    fn write(&self, key: &str, kind: Dword, data: &[u8]) -> Result<(), SystemError> {
        let name = to_wide(key)?;
        if data.len() > MAX_VALUE_BYTES {
            return Err(invalid());
        }
        let len = u32::try_from(data.len()).map_err(|_| invalid())?;
        // SAFETY: The name is NUL-terminated. Borrowed bytes remain live through
        // the synchronous call. Length is measured in bytes including the REG_SZ NUL.
        let rc = unsafe { RegSetValueExW(self.0, name.as_ptr(), 0, kind, data.as_ptr(), len) };
        check_status("RegSetValueExW", rc)
    }

    pub(crate) fn set_dword(&self, key: &str, value: u32) -> Result<(), SystemError> {
        self.write(key, REG_DWORD, &value.to_le_bytes())
    }

    pub(crate) fn set_string(&self, key: &str, value: &str) -> Result<(), SystemError> {
        let bytes: Vec<_> = to_wide(value)?
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect();
        self.write(key, REG_SZ, &bytes)
    }
}

fn decode_string(buf: &[u8]) -> Result<String, SystemError> {
    let (pairs, remainder) = buf.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(invalid());
    }
    let wide: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
    let value = wide.strip_suffix(&[0]).unwrap_or(&wide);
    if value.contains(&0) {
        return Err(invalid());
    }
    String::from_utf16(value).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registry_strings_preserve_non_bmp_and_reject_interior_nuls() {
        let bytes: Vec<_> = to_wide("节点🚀")
            .unwrap()
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode_string(&bytes).unwrap(), "节点🚀");
        assert!(decode_string(&[1]).is_err());
        assert!(decode_string(&[0, 0, 65, 0]).is_err());
        assert!(to_wide("abc\0def").is_err());
    }
}
