//! Point integration tests at a verified release without changing bundled assets.
use novaproxy_lib::model::CoreType;
use std::path::PathBuf;

pub fn locate_core(core: CoreType) -> PathBuf {
    let override_dir = std::env::var_os("NOVAPROXY_TEST_CORES_DIR");
    let required = override_dir.is_some() || std::env::var_os("NOVAPROXY_REQUIRE_CORES").is_some();
    let path = override_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources/cores"))
        .join(core.binary_name());
    assert!(
        !required || path.is_file(),
        "missing {core} binary at {}",
        path.display()
    );
    path
}
