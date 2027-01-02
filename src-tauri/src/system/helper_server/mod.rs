//! Windows named pipe and macOS domain socket servers for the privileged TUN service.

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "windows")]
pub use windows::{run_helper_pipe_server, run_helper_pipe_server_with_ready, HelperServerConfig};

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::{run_helper_pipe_server, HelperServerConfig};

#[cfg(any(test, target_os = "macos", target_os = "windows"))]
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};

#[cfg(any(test, target_os = "macos", target_os = "windows"))]
async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("IPC message exceeds maximum size of {max_bytes} bytes"),
        ));
    }
    // EOF after bytes is a truncated request, even when the JSON parses.
    if buf.last() != Some(&b'\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Incomplete helper IPC request",
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(text))
}

#[tokio::test]
async fn helper_request_requires_a_complete_bounded_line() {
    let mut stream = BufReader::with_capacity(1, &b"{}\r\n[]\n{}"[..]);
    assert_eq!(
        read_bounded_line(&mut stream, 4)
            .await
            .unwrap()
            .unwrap()
            .trim(),
        "{}"
    );
    assert_eq!(
        read_bounded_line(&mut stream, 3)
            .await
            .unwrap()
            .unwrap()
            .trim(),
        "[]"
    );
    assert_eq!(
        read_bounded_line(&mut stream, 4).await.unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    assert!(read_bounded_line(&mut stream, 4).await.unwrap().is_none());
    for bytes in [b"{}  \n".as_slice(), b"\xff\n"] {
        let mut stream = BufReader::new(bytes);
        assert_eq!(
            read_bounded_line(&mut stream, 4).await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }
}
