import { useState } from "react";
import { useTranslation } from "react-i18next";
import {
  diagnoseTarget,
  type DiagnosticProtocol,
  type RuleSimulationInput,
  type TargetDiagnosis,
} from "../lib/ipc";

const onlineLabels = {
  blocked: "diagnosis.blocked",
  dns_failed: "diagnosis.dnsFailed",
  dns_inconsistent: "diagnosis.dnsInconsistent",
  udp_unverified: "diagnosis.udpUnverified",
  tcp_connected: "diagnosis.tcpConnected",
  tcp_failed: "diagnosis.tcpFailed",
} as const;

export function DiagnosticReport({ report }: { report: TargetDiagnosis }) {
  const { t } = useTranslation();
  const { dns, route, engines, online } = report;
  const yesNo = (value: boolean) => value ? t("diagnosis.yes") : t("diagnosis.no");
  const list = (values: string[]) => values.join(", ") || t("common.none");
  const label = (code: string | null) =>
    t(`diagnosis.labels.${code}`, { defaultValue: t("diagnosis.unavailable") });
  const reasons = {
    ipv6_disabled: t("diagnosis.ipv6Disabled"),
    dns_ipv4_only: t("diagnosis.dnsIpv4Only"),
    node_ipv4_only: t("diagnosis.nodeIpv4Only"),
  };
  const rows: Array<[string, string]> = [
    [t("diagnosis.target"), `${label(report.kind)} · ${report.proto.toUpperCase()} · ${report.port}`],
  ];
  if (report.non_public !== null) rows.push([t("diagnosis.nonPublic"), yesNo(report.non_public)]);
  if (report.cn_ip !== null) rows.push([t("diagnosis.cnIp"), yesNo(report.cn_ip)]);
  rows.push(
    ["DNS", dns.enabled ? t("common.enabled") : t("common.disabled")],
    [t("diagnosis.domestic"), list(dns.domestic)],
    [t("diagnosis.remote"), list(dns.remote)],
    ["Fake-IP", yesNo(dns.fake_ip)],
    [t("diagnosis.adapted"), yesNo(dns.adapted)],
    [t("diagnosis.suppression"), dns.reason ? reasons[dns.reason] : yesNo(dns.aaaa_suppressed)],
    [t("diagnosis.route"), `${label(route.source)} → ${label(route.action)}`]
  );
  if (route.rule_index !== null) rows.push([t("diagnosis.rule"), `#${route.rule_index} · ${label(route.rule_type)}`]);
  if (route.scene_index !== null) rows.push([t("diagnosis.scene"), `#${route.scene_index} · ${label(route.scene_mode)}`]);
  if (route.group_index !== null) rows.push([t("diagnosis.group"), `#${route.group_index}`]);
  if (route.reason) rows.push([t("diagnosis.explanation"), t(`diagnosis.reasons.${route.reason}`)]);
  if (route.group_members !== null) rows.push([t("diagnosis.members"), String(route.group_members)]);
  rows.push(
    [t("diagnosis.runtimeRules"), yesNo(route.requires_runtime_ruleset)],
    [t("diagnosis.running"), yesNo(engines.running)],
    [t("diagnosis.primary"), engines.primary ?? t("common.none")],
    [t("diagnosis.upstream"), engines.upstream ?? t("common.none")],
    [t("diagnosis.outbound"), engines.protocol ?? t("common.none")],
    [t("diagnosis.dialers"), engines.dialers.join(" → ") || t("common.none")]
  );
  if (engines.chain_state !== "ok") {
    const reasons = {
      cycle: t("diagnosis.cycle"),
      unresolved: t("diagnosis.unresolved"),
      depth_limit: t("diagnosis.depthLimit"),
    };
    rows.push([t("diagnosis.incompleteChain"), reasons[engines.chain_state]]);
  }
  if (engines.plan_available === false) {
    rows.push([t("diagnosis.configuration"), t("diagnosis.noPlan")]);
  } else if (engines.dirty) {
    rows.push([t("diagnosis.configuration"), t("diagnosis.dirty")]);
  }
  if (online) {
    const status = onlineLabels[online.status];
    rows.push([t("diagnosis.onlineResult"), status ? t(status) : t("diagnosis.unavailable")]);
    if (online.status !== "blocked") rows.push([t("diagnosis.resolved"), yesNo(online.resolved)]);
    if (online.consistent !== null) rows.push([t("diagnosis.consistent"), yesNo(online.consistent)]);
    if (online.tcp_connected !== null) rows.push(["TCP", yesNo(online.tcp_connected)]);
  }
  return (
    <dl className="space-y-1.5 text-[11px]">
      {rows.map(([label, value]) => (
        <div key={label} className="flex flex-wrap justify-between gap-x-3 gap-y-1">
          <dt className="text-muted-foreground">{label}</dt>
          <dd className="font-mono break-all">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Mounted for a single submitted simulation, never for the unfinished text in the input. */
export function TargetDiagnostics({ input }: { input: RuleSimulationInput }) {
  const { t } = useTranslation();
  const [protocol, setProtocol] = useState<DiagnosticProtocol>("tcp");
  const [report, setReport] = useState<TargetDiagnosis | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);

  async function run(online: boolean) {
    if (busy) return;
    setBusy(true);
    setFailed(false);
    setReport(null);
    try {
      setReport(await diagnoseTarget(input, protocol, online));
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <details className="text-xs">
      <summary className="cursor-pointer text-muted-foreground">{t("diagnosis.title")}</summary>
      <div className="mt-2 space-y-2">
        <p className="text-[11px] text-muted-foreground">{t("diagnosis.notice")}</p>
        {input.port === null && (
          <p className="text-[11px] text-muted-foreground">{t("diagnosis.defaultPort")}</p>
        )}
        <div className="flex flex-wrap gap-2">
          <select
            aria-label={t("diagnosis.protocol")}
            className="sketch-input px-2 py-1.5 text-xs"
            value={protocol}
            disabled={busy}
            onChange={(event) => {
              setProtocol(event.target.value === "udp" ? "udp" : "tcp");
              setReport(null);
              setFailed(false);
            }}
          >
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
          <button
            type="button"
            disabled={busy}
            className="sketch-btn px-2.5 py-1.5 text-xs disabled:opacity-50"
            onClick={() => void run(false)}
          >
            {t("diagnosis.local")}
          </button>
          <button
            type="button"
            disabled={busy}
            className="sketch-btn px-2.5 py-1.5 text-xs disabled:opacity-50"
            onClick={() => void run(true)}
          >
            {t("diagnosis.online")}
          </button>
        </div>
        <div aria-live="polite" aria-busy={busy}>
          {busy && t("common.loading")}
          {failed && <p role="alert">{t("diagnosis.failed")}</p>}
          {report && <DiagnosticReport report={report} />}
        </div>
      </div>
    </details>
  );
}
