//! Private scratch space for tests that adjust directory permissions.
use std::path::PathBuf;

pub(crate) struct WorkDir(pub PathBuf);

impl WorkDir {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&path).expect("create isolated test directory");
        Self(path)
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
