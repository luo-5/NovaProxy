//! Bind Clash API snapshots and destructive actions to one running instance.

use super::{CoreLifecycleState, CoreManager};
use crate::monitor::connections::{close_clash_connection, ConnectionKey};
use serde_json::Value;
use std::sync::Arc;

const CHANGED: &str = "内核已切换，请刷新连接列表";

impl CoreManager {
    fn connection_endpoint(
        &self,
        expected: Option<u64>,
    ) -> Result<(ConnectionKey, Option<String>), String> {
        let guard = self.state.lock();
        let status = &guard.status;
        if !matches!(status.lifecycle, CoreLifecycleState::Running) {
            return Err("代理服务未启动".into());
        }
        if expected.is_some_and(|id| id != guard.active_instance_id) {
            return Err(CHANGED.into());
        }
        let port = status
            .actual_clash_api_port
            .filter(|_| status.supports_clash_api)
            .ok_or("当前内核未提供连接列表接口")?;
        let key = ConnectionKey {
            instance: guard.active_instance_id,
            pid: status.pid,
            port,
        };
        Ok((key, guard.active_clash_api_secret.clone()))
    }

    pub(crate) async fn connection_snapshot(
        &self,
        expected: Option<u64>,
    ) -> Result<Arc<Value>, String> {
        let (key, secret) = self.connection_endpoint(expected)?;
        let result = self.connection_sampler.fetch(key, secret.as_deref()).await;
        let guard = self.state.lock();
        if guard.active_instance_id != key.instance
            || guard.status.pid != key.pid
            || guard.status.actual_clash_api_port != Some(key.port)
            || guard.status.lifecycle != CoreLifecycleState::Running
        {
            return Err(CHANGED.into());
        }
        result.map_err(|message| {
            let core = guard
                .status
                .active_core
                .map_or("未知内核", |core| core.as_str());
            format!("{message}（{core}，实例 {}）", key.instance)
        })
    }

    pub(crate) async fn close_connection(
        &self,
        expected: Option<u64>,
        id: Option<&str>,
    ) -> Result<(), String> {
        // Never queue a DELETE behind a restart. A replacement core may reuse
        // the same API port and even the same connection IDs.
        let _lease = self.try_lock_lifecycle().ok_or(CHANGED)?;
        let (key, secret) = self.connection_endpoint(expected)?;
        let result = close_clash_connection(key.port, secret.as_deref(), id).await;
        self.connection_sampler.invalidate(key);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn switched_instances_cannot_publish_late_reads_or_delete_reused_ids() {
        let work = crate::test_support::WorkDir::new();
        let manager = CoreManager::new(&work.0, &work.0);
        assert_eq!(
            manager.connection_snapshot(None).await.unwrap_err(),
            "代理服务未启动"
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        {
            let mut state = manager.state.lock();
            state.active_instance_id = 1;
            state.status.lifecycle = CoreLifecycleState::Running;
            state.status.supports_clash_api = true;
            state.status.active_core = Some(crate::model::CoreType::Mihomo);
            state.status.actual_clash_api_port = Some(listener.local_addr().unwrap().port());
        }
        let (result, ()) = tokio::join!(manager.connection_snapshot(Some(1)), async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (line, _) = crate::http_request::read(&mut stream).await.unwrap();
            assert_eq!(line.trim_end(), "GET /connections HTTP/1.1");
            manager.state.lock().active_instance_id = 2;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"connections\":[]}")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });
        assert_eq!(result.unwrap_err(), CHANGED);
        assert_eq!(
            manager.connection_snapshot(Some(1)).await.unwrap_err(),
            CHANGED
        );
        for id in [Some("reused"), None] {
            assert_eq!(
                manager.close_connection(Some(1), id).await.unwrap_err(),
                CHANGED
            );
        }
        let (result, ()) = tokio::join!(manager.connection_snapshot(Some(2)), async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (line, _) = crate::http_request::read(&mut stream).await.unwrap();
            assert_eq!(line.trim_end(), "GET /connections HTTP/1.1");
            stream
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });
        let err = result.unwrap_err();
        assert!(err.contains("503") && err.contains("mihomo，实例 2"));
        let _restart = manager.try_lock_lifecycle().unwrap();
        assert_eq!(
            manager.close_connection(Some(2), None).await.unwrap_err(),
            CHANGED
        );
    }
}
