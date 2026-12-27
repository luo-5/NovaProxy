//! Shared framing for the desktop Helper transports.
use crate::system::helper_protocol::{HelperEvent, HelperRequest, MAX_IPC_LINE_BYTES};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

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

pub(super) async fn read_stop_reply(reader: impl AsyncRead + Unpin) -> Result<(), String> {
    let mut line = Vec::new();
    BufReader::new(reader.take(MAX_IPC_LINE_BYTES as u64 + 1))
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| "读取辅助服务停止结果失败")?;
    if line.len() > MAX_IPC_LINE_BYTES || line.last() != Some(&b'\n') {
        return Err("未收到完整的辅助服务停止确认".into());
    }
    match serde_json::from_slice::<HelperEvent>(&line) {
        Ok(HelperEvent::Stopped) => Ok(()),
        Ok(HelperEvent::Error { message }) => Err(message),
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
