//! Shared framing for the desktop Helper transports.
use crate::system::helper_protocol::{
    HelperEvent, HelperPongData, HelperRequest, MAX_IPC_LINE_BYTES,
};
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};

pub(super) async fn write_request(
    writer: &mut (impl AsyncWrite + Unpin),
    request: &HelperRequest,
) -> Result<(), String> {
    let mut frame = serde_json::to_vec(request).map_err(|_| "无法编码辅助服务请求")?;
    frame.push(b'\n');
    // The server counts the escaped config, wrapper and newline together.
    if frame.len() > MAX_IPC_LINE_BYTES {
        return Err("辅助服务请求超过 8 MiB，请精简配置".into());
    }
    writer
        .write_all(&frame)
        .await
        .map_err(|_| "无法写入辅助服务请求")?;
    writer
        .flush()
        .await
        .map_err(|_| "辅助服务连接已断开".into())
}

// read_line also succeeds on a partial final line at EOF. All three commands
// require the newline sent by the server before acknowledging success.
async fn read_reply(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<HelperEvent, String> {
    let mut line = Vec::new();
    reader
        .take(MAX_IPC_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| "读取辅助服务响应失败")?;
    if line.len() > MAX_IPC_LINE_BYTES || line.last() != Some(&b'\n') {
        return Err("未收到完整的辅助服务响应".into());
    }
    match serde_json::from_slice::<HelperEvent>(&line) {
        Ok(HelperEvent::Error { message }) => Err(crate::monitor::sanitize_log_message(&message)),
        Ok(event) => Ok(event),
        Err(_) => Err("无法解析辅助服务响应".into()),
    }
}

pub(super) async fn read_ping_reply(
    reader: impl AsyncRead + Unpin,
) -> Result<HelperPongData, String> {
    match read_reply(&mut BufReader::new(reader)).await? {
        HelperEvent::Pong(data) => Ok(data),
        _ => Err("辅助服务未返回运行状态".into()),
    }
}

pub(super) async fn read_start_reply(
    reader: &mut (impl AsyncBufRead + Unpin),
) -> Result<u32, String> {
    match read_reply(reader).await? {
        HelperEvent::Started { pid } if pid > 0 => Ok(pid),
        _ => Err("辅助服务未确认启动".into()),
    }
}

pub(super) async fn read_stop_reply(reader: impl AsyncRead + Unpin) -> Result<(), String> {
    match read_reply(&mut BufReader::new(reader)).await? {
        HelperEvent::Stopped => Ok(()),
        _ => Err("辅助服务未确认停止".into()),
    }
}

pub(super) async fn finish_reader(mut reader: tokio::task::JoinHandle<()>, timeout: Duration) {
    // Dropping a JoinHandle detaches the read half, keeping the IPC endpoint alive.
    if tokio::time::timeout(timeout, &mut reader).await.is_err() {
        reader.abort();
        let _ = reader.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ping_and_start_require_complete_replies_without_echoing_unexpected_logs() {
        let pong = r#"{"event":"pong","protocol_version":1,"helper_version":"test","allowed_work_dir":"runtime"}"#;
        assert!(read_ping_reply(pong.as_bytes()).await.is_err());
        assert_eq!(
            read_ping_reply(format!("{pong}\n").as_bytes())
                .await
                .unwrap()
                .helper_version,
            "test"
        );
        for frame in [
            "{\"event\":\"started\",\"pid\":42}",
            "{\"event\":\"started\",\"pid\":0}\n",
            "{\"event\":\"log\",\"stream\":\"stdout\",\"line\":\"sample-private-log\"}\n",
            "{\"event\":\"error\",\"message\":\"password=sample-private-log\"}\n",
        ] {
            let mut bytes = frame.as_bytes();
            let start = read_start_reply(&mut bytes).await.unwrap_err();
            let ping = read_ping_reply(frame.as_bytes()).await.unwrap_err();
            assert!(!start.contains("sample-private-log") && !ping.contains("sample-private-log"));
        }
        let oversized = format!("{pong}{}\n", " ".repeat(MAX_IPC_LINE_BYTES - pong.len()));
        assert!(read_ping_reply(oversized.as_bytes()).await.is_err());
    }

    #[tokio::test]
    async fn start_preserves_buffered_followup_events() {
        let frames = b"{\"event\":\"started\",\"pid\":42}\r\n{\"event\":\"log\",\"stream\":\"stdout\",\"line\":\"ready\"}\n";
        let mut reader = BufReader::new(frames.as_slice());
        assert_eq!(read_start_reply(&mut reader).await.unwrap(), 42);
        assert!(
            matches!(read_reply(&mut reader).await.unwrap(), HelperEvent::Log { line, .. } if line == "ready")
        );
    }

    #[tokio::test]
    async fn stop_requires_a_complete_matching_acknowledgement() {
        for reply in [
            "",
            "{}",
            "{\"event\":\"stopped\"}",
            "invalid\n",
            "{\"event\":\"started\",\"pid\":42}\n",
            "{\"event\":\"exited\",\"exit_code\":0}\n",
        ] {
            assert!(read_stop_reply(reply.as_bytes()).await.is_err());
        }
        assert_eq!(
            read_stop_reply(b"{\"event\":\"error\",\"message\":\"busy\"}\n".as_slice())
                .await
                .unwrap_err(),
            "busy"
        );
        read_stop_reply(b"{\"event\":\"stopped\"}\r\n".as_slice())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn escaped_start_payload_must_fit_before_writing_any_bytes() {
        let mut bytes = Vec::new();
        let request = HelperRequest::Start {
            core: crate::model::CoreType::SingBox,
            config_content: "\n".repeat(MAX_IPC_LINE_BYTES / 2),
            work_dir: "runtime".into(),
        };
        assert!(write_request(&mut bytes, &request).await.is_err());
        assert!(bytes.is_empty());
        write_request(&mut bytes, &HelperRequest::Ping)
            .await
            .unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'));
        assert_eq!(
            serde_json::from_slice::<HelperRequest>(&bytes).unwrap(),
            HelperRequest::Ping
        );
    }

    #[tokio::test]
    async fn stalled_reader_is_closed_instead_of_detached_on_timeout() {
        let (mut peer, mut reader) = tokio::io::duplex(8);
        let task = tokio::spawn(async move {
            let _ = reader.read_u8().await;
        });
        finish_reader(task, Duration::from_millis(20)).await;
        assert!(peer.write_all(b"closed").await.is_err());
    }
}
