//! The runtime IPC contract uses string rejections. Carry only bounded reason
//! codes and typed engine IDs across this boundary, never URLs or rule IDs.
use crate::core::{CapabilityError, ManagerError};
use crate::model::CoreType;

pub(super) fn missing(cores: &[CoreType]) -> String {
    if cores.is_empty() {
        return "core-selection:unsupported".into();
    }
    let list = cores
        .iter()
        .map(CoreType::as_str)
        .collect::<Vec<_>>()
        .join(",");
    format!("core-selection:missing:{list}")
}

pub(super) fn plan_error(error: ManagerError) -> String {
    match error {
        ManagerError::Capability(CapabilityError::NoAvailableCore { supported, .. }) => {
            missing(&supported)
        }
        ManagerError::Capability(CapabilityError::NoMatchingRule { .. }) => missing(&[]),
        ManagerError::Capability(CapabilityError::MissingTunRouter) => "core-selection:tun".into(),
        _ => error.to_string(),
    }
}

#[cfg(any(feature = "cli", test))]
pub(crate) fn selection_error_message(error: &str) -> Option<String> {
    use crate::core::capabilities::core_label;
    let label = |name: &str| {
        [CoreType::SingBox, CoreType::Mihomo, CoreType::Xray]
            .into_iter()
            .find(|core| core.as_str() == name)
            .map(core_label)
    };
    let issue = error.strip_prefix("core-selection:")?;
    match issue {
        "unsupported" => Some("没有内核支持此节点的协议或传输配置，请检查节点设置".into()),
        "tun" => Some("TUN 分流需要主内核，请安装 sing-box 或 Mihomo".into()),
        _ => {
            let (reason, names) = issue.split_once(':')?;
            match reason {
                "missing" => {
                    let engines = names
                        .split(',')
                        .map(label)
                        .collect::<Option<Vec<_>>>()?
                        .join(" 或 ");
                    Some(format!("此节点需要 {engines}，当前未安装兼容内核"))
                }
                "download" => Some(format!(
                    "所需内核 {} 未安装且自动下载失败，请运行 novaproxy-cli core update {names}",
                    label(names)?
                )),
                _ => None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_errors_name_only_compatible_engines() {
        let message = |supported| {
            let code = plan_error(
                CapabilityError::NoAvailableCore {
                    rule_id: "private-node-metadata".into(),
                    supported,
                }
                .into(),
            );
            assert!(!code.contains("private-node-metadata"));
            selection_error_message(&code).unwrap()
        };
        assert_eq!(
            message(vec![CoreType::Xray]),
            "此节点需要 Xray，当前未安装兼容内核"
        );
        assert!(message(vec![CoreType::Xray, CoreType::Mihomo]).contains("Xray 或 Mihomo"));
        assert!(message(vec![]).contains("没有内核支持"));
        assert!(
            selection_error_message(&plan_error(CapabilityError::MissingTunRouter.into()))
                .unwrap()
                .contains("TUN")
        );
        assert!(selection_error_message("core-selection:download:xray")
            .unwrap()
            .contains("core update xray"));
        for bad in [
            "core-selection:missing:xray,other",
            "core-selection:download:mihomo\nprivate",
            "unknown",
        ] {
            assert!(selection_error_message(bad).is_none());
        }
    }
}
