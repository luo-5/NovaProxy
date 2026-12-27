use super::*;
fn name(raw: &str) -> Result<String> {
    let v = raw.trim();
    if v.is_empty() || v.chars().any(char::is_control) || v.len() > 512 {
        return Err(invalid("名称为空、过长或含控制字符"));
    }
    Ok(v.to_string())
}
fn interval_ok(v: u32) -> bool {
    v <= 1 || v >= SUBSCRIPTION_REFRESH_MIN_PERIODIC_MINS
}

fn selected<'a>(s: &AppState, nodes: &'a [ProxyNode], key: Option<&str>) -> Result<&'a ProxyNode> {
    if let Some(q) = key {
        return selector::select(nodes, q, |v| (&v.id, &v.name));
    }
    let id = s
        .core_manager
        .status()
        .runtime_active_node_id
        .or(s.db.get_app_settings()?.active_node_id);
    nodes
        .iter()
        .find(|n| Some(&n.id) == id.as_ref())
        .or(nodes.first())
        .ok_or_else(|| invalid("节点列表为空"))
}

fn valid(n: &ProxyNode) -> Result<()> {
    if n.server.trim().is_empty()
        || n.port == 0
        || n.server.contains(['@', '/', '?', '#'])
        || n.server.chars().any(char::is_whitespace)
    {
        return Err(invalid("节点地址或端口无效"));
    }
    Ok(())
}

async fn switch(s: &AppState, id: String) -> Result<()> {
    runtime::hot_switch_or_restart_node(&(), s, id)
        .await
        .map_err(|cause| selection_failure(&cause, "切换失败，请检查节点和核心"))
}

pub async fn nodes(s: &AppState, cmd: Node) -> Result<Value> {
    let exit_watch = matches!(cmd, Node::Check { .. })
        .then(|| monitor::latency::ProbeWatch::new(&s.db, &s.core_manager));
    let nodes = s.db.list_nodes()?;
    let db = &s.db;
    match cmd {
        Node::Ls {
            sub,
            protocol,
            search,
            sort,
            limit,
        } => {
            let sid = sub.map(|k| sub_id(s, &k)).transpose()?;
            let current = s
                .core_manager
                .status()
                .runtime_active_node_id
                .or(db.get_app_settings()?.active_node_id);
            let subs = db.list_subscriptions()?;
            let mut rows: Vec<_> = nodes
                .iter()
                .enumerate()
                .filter(|(_, n)| {
                    sid.as_ref()
                        .is_none_or(|i| Some(i) == n.subscription_id.as_ref())
                        && protocol
                            .as_ref()
                            .is_none_or(|p| n.protocol.as_str().eq_ignore_ascii_case(p))
                        && search
                            .as_ref()
                            .is_none_or(|q| n.name.to_lowercase().contains(&q.to_lowercase()))
                })
                .collect();
            match sort.as_str() {
                "latency" => rows.sort_by_key(|(_, n)| n.latency.unwrap_or(i64::MAX)),
                "name" => rows.sort_by_key(|(_, n)| &n.name),
                _ => {}
            }
            Ok(json!(rows.into_iter().take(limit.unwrap_or(usize::MAX)).map(|(i,n)|json!({
                "index": i+1,
                "id": n.id,
                "current": current.as_ref()==Some(&n.id),
                "name": output::clean(&n.name),
                "protocol": n.protocol.as_str(),
                "address": if n.server.parse::<std::net::Ipv6Addr>().is_ok() {
                    format!("[{}]:{}",n.server,n.port)
                } else {
                    format!("{}:{}",n.server,n.port)
                },
                "latency": n.latency,
                "subscription": subs.iter().find(|v|Some(&v.id)==n.subscription_id.as_ref()).map(|v|output::clean(&v.name)),
            })).collect::<Vec<_>>()))
        }
        Node::Rename { node, new_name } => {
            let id = &selected(s, &nodes, Some(&node))?.id;
            let new_name = name(&new_name)?;
            crate::service::nodes::edit(db, id, |n| n.name = new_name.clone())
                .safe("修改节点失败")?;
            s.core_manager.mark_config_dirty();
            Ok(json!({"name":output::clean(&new_name),"saved":true}))
        }
        Node::Chain { node, via, clear } => {
            if via.is_some() == clear {
                return Err(invalid("请使用 --via 或 --clear"));
            }
            let id = &selected(s, &nodes, Some(&node))?.id;
            let via = via
                .map(|v| selected(s, &nodes, Some(&v)).map(|n| n.id.clone()))
                .transpose()?;
            crate::service::nodes::edit(db, id, |n| n.dialer_proxy = via)
                .map_err(|_| invalid("前置代理无效或存在循环引用"))?;
            s.core_manager.mark_config_dirty();
            Ok(json!({"saved":true,"requires_restart":running(s)}))
        }
        Node::Speed {
            node,
            url,
            bytes,
            timeout,
        } => {
            if !(1..=50_000_000).contains(&bytes) || !(1..=120).contains(&timeout) {
                return Err(invalid("字节上限 50000000，超时范围 1 至 120 秒"));
            }
            let url = parser::validate_public_http_url(&url, false)
                .map_err(|_| invalid("仅允许公网 HTTPS 测速地址"))?;
            let n = selected(s, &nodes, node.as_deref())?;
            let r = monitor::exit_check::speed(s, n, &nodes, &url, bytes, timeout)
                .await
                .safe("独立测速通道失败")?;
            if r.error.is_some() || r.bytes_downloaded == 0 {
                return Err(failed("测速下载失败或超时"));
            }
            Ok(
                json!({"name":output::clean(&n.name),"bytes":r.bytes_downloaded,"duration_ms":r.duration_ms,"mbps":r.mbps,"MB/s":r.bytes_downloaded as f64/(1000.0*r.duration_ms as f64)}),
            )
        }
        Node::Add { uri, select } => {
            let n = parser::parse_share_link(&uri).map_err(|_| invalid("节点分享链接无效"))?;
            valid(&n)?;
            let saved = db.import_manual_nodes(vec![n])?;
            let n = saved.first().ok_or_else(|| invalid("节点已存在"))?;
            s.core_manager.mark_config_dirty();
            if select {
                switch(s, n.id.clone()).await?
            }
            Ok(json!({"id":n.id,"name":output::clean(&n.name)}))
        }
        Node::Import { file, content } => {
            let (count, groups) = if let Some(content) = content {
                if content.len() > 10 * 1024 * 1024 {
                    return Err(invalid("输入超过 10 MiB"));
                }
                let report = parser::parse_subscription_content(&content)
                    .map_err(|_| invalid("无法解析输入"))?;
                if report.nodes.is_empty() {
                    return Err(invalid("输入未包含有效节点"));
                }
                for n in &report.nodes {
                    valid(n)?
                }
                let saved = db.import_manual_nodes(report.nodes.clone())?;
                let groups = db.sync_groups(None, &report.nodes, &saved, report.groups)?;
                (saved.len(), groups.len())
            } else {
                let r = subscription::import_local_config_file(s, file)
                    .await
                    .map_err(|_| invalid("导入失败，请检查文件格式、大小及符号链接"))?;
                (r.report.nodes.len(), r.report.groups.len())
            };
            s.core_manager.mark_config_dirty();
            Ok(json!({"nodes":count,"groups":groups}))
        }
        Node::Show { node, reveal } => {
            let node = selected(s, &nodes, Some(&node))?;
            let mut v = json!(node);
            if !reveal {
                v["dialer_chain"] = match crate::service::nodes::upstream_names(&nodes, node) {
                    Ok(names) => json!(names.into_iter().map(output::clean).collect::<Vec<_>>()),
                    Err(_) => Value::Null,
                };
                output::redact(&mut v)
            }
            Ok(v)
        }
        Node::Export { node, qr, reveal } => {
            if qr == reveal {
                return Err(invalid("请选择 --qr 或 --reveal，导出内容包含真实凭据"));
            }
            let link = parser::node_to_share_link(selected(s, &nodes, Some(&node))?)
                .safe("当前节点不支持导出")?;
            Ok(json!(if qr {
                parser::qrcode::encode_qr_terminal(&link).safe("二维码过大")?
            } else {
                link
            }))
        }
        Node::Rm { node, yes: true } => {
            let id = node_id(s, &node)?;
            db.delete_node(&id)?;
            runtime::clear_stale_active_node(s, Some(&id));
            s.core_manager.mark_config_dirty();
            Ok(json!("节点已删除"))
        }
        Node::Test {
            node,
            all,
            sub,
            mode,
            url,
            best,
            top,
        } => {
            let mode = if mode == "tcp" {
                monitor::LatencyTestMode::Tcp
            } else {
                monitor::LatencyTestMode::Url
            };
            if let Some(u) = &url {
                parser::validate_public_http_url(u, false).map_err(|_| invalid("测速 URL 无效"))?;
            }
            let targets = if let Some(q) = sub {
                db.list_nodes_by_subscription(&sub_id(s, &q)?)?
            } else if all {
                nodes
            } else {
                vec![selected(s, &nodes, node.as_deref())?.clone()]
            };
            if targets.is_empty() {
                return Err(invalid("没有可测速节点"));
            }
            let mut results = if targets.len() == 1 {
                let id = targets[0].id.clone();
                let lat = runtime::test_node_latency(s, id.clone(), Some(mode), url)
                    .await
                    .safe("测速失败")?;
                vec![(id, lat)]
            } else {
                monitor::test_nodes_batch_with_dns(
                    db,
                    &s.core_manager,
                    targets.clone(),
                    &db.get_app_settings()?,
                    Some(&db.get_dns_settings()?),
                    mode,
                    url.as_deref().unwrap_or(monitor::DEFAULT_LATENCY_TEST_URL),
                    Duration::from_millis(if mode == monitor::LatencyTestMode::Tcp {
                        monitor::DEFAULT_TCP_TIMEOUT_MS
                    } else {
                        monitor::DEFAULT_URL_TIMEOUT_MS
                    }),
                )
                .await
            };
            results.sort_by_key(|(_, lat)| lat.unwrap_or(i64::MAX));
            if best {
                if let Some((id, Some(_))) = results.first() {
                    switch(s, id.clone()).await?
                } else {
                    return Err(failed("所有节点均超时"));
                }
            }
            let names: std::collections::HashMap<_, _> = targets
                .iter()
                .map(|node| (node.id.as_str(), node.name.as_str()))
                .collect();
            Ok(json!(results
                .into_iter()
                .take(top.unwrap_or(usize::MAX))
                .map(|(id, latency)| json!({
                    "name": names.get(id.as_str()).copied().map(output::clean),
                    "id": id,
                    "latency": latency,
                }))
                .collect::<Vec<_>>()))
        }
        Node::Check { node, speed, force } => {
            let a = db.get_app_settings()?;
            if !force && !a.exit_check_enabled {
                return Err(invalid("出口体检未启用，可用 --force 单次执行"));
            }
            let watch = exit_watch.ok_or_else(|| invalid("无法初始化出口体检"))?;
            let target = selected(s, &nodes, node.as_deref())?;
            let dns = db.get_dns_settings()?;
            let cancel = s.exit_check_cancel.start_new();
            let probe = monitor::check_node_exit_health_impl(
                &s.core_manager,
                target,
                &nodes,
                &a,
                Some(&dns),
                speed,
                cancel.clone(),
            );
            let mut v = json!(watch
                .guard_exit(&cancel, probe)
                .await
                .safe("出口体检失败")?);
            output::redact(&mut v);
            Ok(v)
        }
        _ => Err(invalid("需要 -y 确认")),
    }
}

fn summary(i: usize, sub: &Subscription, count: usize) -> Value {
    let used = sub
        .upload
        .unwrap_or(0)
        .saturating_add(sub.download.unwrap_or(0));
    let url = url::Url::parse(&sub.url)
        .ok()
        .and_then(|u| u.host_str().map(|h| format!("{}://{h}/***", u.scheme())))
        .unwrap_or_else(|| "本地".into());
    json!({
        "index": i+1,
        "id": sub.id,
        "name": output::clean(&sub.name),
        "nodes": count,
        "enabled":sub.enabled,"interval":sub.update_interval_mins.map(subscription::effective_refresh_interval_mins),
        "proxy":sub.use_proxy,"allow_http":sub.allow_insecure_http,
        "used": used,
        "total": sub.total,
        "expire": sub.expire,
        "updated": sub.updated_at,
        "url": url,
    })
}

async fn update(s: &AppState, id: &str) -> Result<Value> {
    let db = &s.db;
    let before = db
        .subscription_node_counts()?
        .get(id)
        .copied()
        .unwrap_or_default();
    let report = subscription::refresh_subscription_by_id(db, &s.core_manager, id)
        .await
        .safe("刷新失败，请检查地址、证书及网络连接")?;
    let sub = db
        .get_subscription(id)?
        .ok_or_else(|| invalid("订阅已删除"))?;
    let mut v = summary(0, &sub, report.nodes.len());
    v["before"] = json!(before);
    v["groups"] = json!(report.groups.len());
    Ok(v)
}

pub async fn subs(s: &AppState, cmd: Sub) -> Result<Value> {
    let db = &s.db;
    let subs = db.list_subscriptions()?;
    match cmd {
        Sub::Ls => {
            let counts = db.subscription_node_counts()?;
            Ok(json!(subs
                .iter()
                .enumerate()
                .map(|(i, sub)| summary(i, sub, counts.get(&sub.id).copied().unwrap_or_default()))
                .collect::<Vec<_>>()))
        }
        Sub::Edit {
            sub,
            name: raw,
            interval,
            proxy,
            enable,
            disable,
            allow_http,
        } => {
            if interval.is_some_and(|i| !interval_ok(i))
                || enable && disable
                || (raw.is_none()
                    && interval.is_none()
                    && proxy.is_none()
                    && !enable
                    && !disable
                    && allow_http.is_none())
            {
                return Err(invalid("请提供有效修改，间隔须为 0、1 或至少 10 分钟"));
            }
            let id = sub_id(s, &sub)?;
            let new_name = raw.as_deref().map(name).transpose()?;
            let edited = db
                .edit_subscription(&id, |v| {
                    if let Some(n) = new_name {
                        v.name = n;
                    }
                    if let Some(i) = interval {
                        v.update_interval_mins = Some(i)
                    }
                    if let Some(p) = proxy {
                        v.use_proxy = p
                    }
                    if enable || disable {
                        v.enabled = enable
                    }
                    if let Some(a) = allow_http {
                        v.allow_insecure_http = a
                    }
                    subscription::normalize_subscription_for_save(v)?;
                    if !v.url.starts_with(parser::LOCAL_CONFIG_URL_PREFIX) {
                        parser::validate_subscription_url_with_options(
                            &v.url,
                            v.allow_insecure_http,
                        )?;
                    }
                    Ok(())
                })
                .map_err(|_| invalid("订阅编辑失败，请检查地址与 HTTP 许可"))?;
            s.core_manager.mark_config_dirty();
            Ok(summary(
                subs.iter().position(|v| v.id == id).unwrap_or(0),
                &edited,
                db.subscription_node_counts()?
                    .get(&id)
                    .copied()
                    .unwrap_or_default(),
            ))
        }
        Sub::Add {
            url,
            name,
            proxy,
            interval,
            allow_http,
            no_refresh,
        } => {
            if !interval_ok(interval) {
                return Err(invalid("间隔须为 0、1 或至少 10 分钟"));
            }
            let u = parser::validate_subscription_url_with_options(&url, allow_http)
                .map_err(|_| invalid("订阅地址无效，HTTP 需 --allow-http，不允许内网地址"))?;
            let mut sub: Subscription = parse(json!({
                "id": uuid::Uuid::new_v4(),
                "name": name.as_deref().map(self::name).transpose()?.unwrap_or_else(||u.host_str().unwrap_or("订阅").to_owned()),
                "url": url,
                "update_interval_mins": interval,
                "allow_insecure_http": allow_http,
                "use_proxy": proxy,
            }))?;
            subscription::normalize_subscription_for_save(&mut sub)
                .map_err(|_| invalid("订阅地址无效"))?;
            db.upsert_subscription(&sub)?;
            if no_refresh {
                Ok(summary(subs.len(), &sub, 0))
            } else {
                update(s, &sub.id).await
            }
        }
        Sub::Update { sub, all, preview } => {
            if preview {
                if all {
                    return Err(invalid("一次只能预览一个订阅"));
                }
                let id = sub_id(s, sub.as_deref().ok_or_else(|| invalid("请指定订阅"))?)?;
                let plan = subscription::preview_refresh(db, &s.core_manager, &id, false)
                    .await
                    .safe("预览失败，请检查订阅地址和网络，或重新预览")?;
                return Ok(json!(plan.preview));
            }
            if let Some(q) = sub {
                return update(s, &sub_id(s, &q)?).await;
            }
            if !all {
                return Err(invalid("请指定订阅或 --all"));
            }
            let mut rows = Vec::new();
            for v in subs
                .into_iter()
                .filter(|v| v.enabled && !v.url.starts_with(parser::LOCAL_CONFIG_URL_PREFIX))
            {
                rows.push(
                    update(s, &v.id)
                        .await
                        .unwrap_or_else(|_| json!({"name":v.name,"error":"刷新失败"})),
                )
            }
            Ok(json!(rows))
        }
        Sub::Rm { sub, yes: true } => {
            let id = sub_id(s, &sub)?;
            db.delete_subscription(&id)?;
            subscription::remove_subscription_refresh_mutex(&id);
            runtime::clear_stale_active_node(s, None);
            s.core_manager.mark_config_dirty();
            Ok(json!("订阅已删除"))
        }
        _ => Err(invalid("需要 -y 确认")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn plaintext_sharing_requires_explicit_consent_and_ipv6_is_unambiguous() {
        let root = crate::test_support::WorkDir::new();
        let rt = Runtime::for_test(&root.0);
        let uri = "trojan://sample-only@[2001:db8::1]:443#demo";
        let node = parser::parse_share_link(uri).unwrap();
        rt.state.db.upsert_node(&node).unwrap();
        let export = |reveal| Node::Export {
            node: "1".into(),
            qr: false,
            reveal,
        };
        assert!(matches!(
            nodes(&rt.state, export(false)).await,
            Err(Error(2, _))
        ));
        let link = nodes(&rt.state, export(true)).await.unwrap();
        assert_eq!(
            parser::parse_share_link(link.as_str().unwrap())
                .unwrap()
                .server,
            "2001:db8::1"
        );
        let list = nodes(
            &rt.state,
            Node::Ls {
                sub: None,
                search: None,
                protocol: None,
                sort: "order".into(),
                limit: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(list[0]["address"], "[2001:db8::1]:443");
        let details = nodes(
            &rt.state,
            Node::Show {
                node: "1".into(),
                reveal: false,
            },
        )
        .await
        .unwrap();
        assert!(!details.to_string().contains("sample-only"));
    }
}
