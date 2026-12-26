fn main() -> std::process::ExitCode {
    // SAFETY: this valid mode mask is applied before spawning threads or opening files.
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }
    let pass = std::env::var("NOVAPROXY_PASSPHRASE")
        .ok()
        .map(zeroize::Zeroizing::new);
    let backup = std::env::var("NOVAPROXY_BACKUP_PASSPHRASE")
        .ok()
        .map(zeroize::Zeroizing::new);
    std::env::remove_var("NOVAPROXY_BACKUP_PASSPHRASE");
    std::env::remove_var("NOVAPROXY_PASSPHRASE");
    std::env::remove_var("NOVAPROXY_ALLOW_INSECURE_FILE_KEY");
    std::panic::set_hook(Box::new(|_| {
        novaproxy_lib::cli::restore_terminal();
        eprintln!("NovaProxy 内部错误");
    }));
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        eprintln!("无法启动异步运行时");
        return std::process::ExitCode::FAILURE;
    };
    runtime
        .block_on(novaproxy_lib::cli::main(pass, backup))
        .into()
}
