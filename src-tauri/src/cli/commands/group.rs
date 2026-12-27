use super::*;
use crate::service::groups;
use clap::{Args, Subcommand};

#[derive(Clone, Args, Serialize, Deserialize)]
pub struct Options {
    #[arg(long)]
    filter: Option<String>,
    #[arg(long)]
    exclude: Option<String>,
    #[arg(long)]
    nodes: Option<String>,
    #[arg(long)]
    sub: Option<String>,
    #[arg(long)]
    interval: Option<u32>,
    #[arg(long)]
    tolerance: Option<u32>,
}

#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum Group {
    Ls,
    Add {
        name: String,
        #[arg(long="type",value_parser=["urltest","fallback","selector","loadbalance"])]
        kind: String,
        #[command(flatten)]
        options: Options,
    },
    Edit {
        group: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long="type",value_parser=["urltest","fallback","selector","loadbalance"])]
        kind: Option<String>,
        #[command(flatten)]
        options: Options,
    },
    Show {
        group: String,
    },
    Rm {
        group: String,
        #[arg(short, long)]
        yes: bool,
    },
}

pub(super) fn find<'a>(all: &'a [NodeGroup], key: &str) -> Result<&'a NodeGroup> {
    selector::select(all, key, |g| (&g.id, &g.name))
}

fn write(s: &AppState, mut g: NodeGroup, opt: Options) -> Result<Value> {
    if let Some(f) = opt.filter {
        g.filter_regex = (!f.is_empty()).then_some(f);
    }
    if let Some(f) = opt.exclude {
        g.exclude_regex = (!f.is_empty()).then_some(f);
    }
    if let Some(sub) = opt.sub {
        g.subscription_id = if sub.is_empty() {
            None
        } else {
            Some(sub_id(s, &sub)?)
        };
    }
    if let Some(list) = opt.nodes {
        g.node_ids.clear();
        let all = s.db.list_nodes()?;
        let mut seen = std::collections::HashSet::new();
        if !list.is_empty() {
            for key in list.split(',') {
                let node = selector::select(&all, key, |n| (&n.id, &n.name))?;
                if seen.insert(&node.id) {
                    g.node_ids.push(node.id.clone());
                }
            }
        }
    }
    g.interval_secs = opt.interval.or(g.interval_secs);
    g.tolerance_ms = opt.tolerance.or(g.tolerance_ms);
    let g = groups::save(s, g)
        .map_err(|_| invalid("策略组无效或重名，请检查成员、正则、间隔和容差"))?;
    Ok(json!({"name":output::clean(&g.name),"id":g.id,"requires_restart":running(s)}))
}

pub async fn group(s: &AppState, c: Group) -> Result<Value> {
    let all = s.db.list_groups()?;
    match c {
        Group::Add {
            name,
            kind,
            options,
        } => write(
            s,
            NodeGroup {
                name,
                group_type: parse(json!(kind))?,
                sort_order: all
                    .iter()
                    .map(|g| g.sort_order)
                    .max()
                    .unwrap_or(-1)
                    .saturating_add(1),
                ..Default::default()
            },
            options,
        ),
        Group::Edit {
            group,
            name,
            kind,
            options,
        } => {
            let mut g = find(&all, &group)?.clone();
            if !g.is_user_defined {
                return Err(invalid("订阅策略组只读"));
            }
            if let Some(name) = name {
                g.name = name;
            }
            if let Some(kind) = kind {
                g.group_type = parse(json!(kind))?;
            }
            write(s, g, options)
        }
        Group::Rm { group, yes } => {
            if !yes {
                return Err(invalid("需要 -y 确认"));
            }
            let g = find(&all, &group)?;
            groups::remove(s, &g.id)
                .map_err(|_| invalid("订阅策略组或已被场景、规则引用的策略组无法删除"))?;
            Ok(json!({"removed":true,"requires_restart":running(s)}))
        }
        Group::Ls | Group::Show { .. } => {
            let nodes = s.db.list_nodes()?;
            let selections = groups::selections(s, &all, &nodes).await;
            let describe = |g: &NodeGroup, count: usize| {
                let selection = selections.get(&g.id);
                json!({"id":g.id,"name":output::clean(&g.name),"type":g.group_type,
                       "nodes":count,"filter":g.filter_regex.as_deref().map(output::clean),
                       "exclude":g.exclude_regex.as_deref().map(output::clean),
                       "now":selection.map(|v|output::clean(&v.now)),
                       "latency":selection.and_then(|v|v.delay),"is_user_defined":g.is_user_defined})
            };
            if let Group::Show { group } = c {
                let g = find(&all, &group)?;
                let ids = groups::resolve_group_member_node_ids(g, &nodes);
                let names: std::collections::HashMap<_, _> =
                    nodes.iter().map(|n| (&n.id, &n.name)).collect();
                let mut v = describe(g, ids.len());
                v["members"] = json!(ids
                    .iter()
                    .filter_map(|id| names.get(id))
                    .map(|name| output::clean(name))
                    .collect::<Vec<_>>());
                v["interval"] = json!(g.interval_secs.unwrap_or(300));
                v["tolerance"] = json!(g.tolerance_ms.unwrap_or(50));
                Ok(v)
            } else {
                Ok(Value::Array(
                    all.iter()
                        .enumerate()
                        .map(|(index, g)| {
                            let mut row =
                                describe(g, groups::resolve_group_member_node_ids(g, &nodes).len());
                            row["index"] = json!(index + 1);
                            row
                        })
                        .collect(),
                ))
            }
        }
    }
}
