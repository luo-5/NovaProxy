import { RoutingExpectations, type RuleContext } from "./RoutingExpectations";
import { parseStrictPortInput, presentSimulation } from "../lib/rulePresentation";
import { redactSensitiveText } from "../lib/diagnosticText";
import React, { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Search, ChevronDown, ChevronUp, AlertTriangle } from "./icons/SketchIcons";
import { simulateRoutingRule, type RuleSimulationResult } from "../lib/ipc";
import { isImeComposing } from "../lib/shortcuts";
import { TargetDiagnostics } from "./TargetDiagnostics";
import { useAppStore } from "../stores/appStore";
import { toast } from "../lib/toastStore";

export function useRuleSimulation({ routing, rules }: RuleContext = {}) {
  const { t } = useTranslation();
  const [query, setQuery] = useState<string>("");
  const [processName, setProcessName] = useState<string>("");
  const [portInput, setPortInput] = useState<string>("");
  const [simulation, setSimulation] = useState<{
    result: RuleSimulationResult;
    process: string | null;
    seq: number;
  } | null>(null);
  const [running, setRunning] = useState<boolean>(false);
  const reqSeqRef = useRef<number>(0);
  const mountedRef = useRef<boolean>(true);

  const [inventoryRevision, setInventoryRevision] = useState(0);
  const activeId = useAppStore((s) => s.coreStatus?.runtime_active_node_id ?? s.appSettings?.active_node_id);
  const instanceId = useAppStore((s) => s.coreStatus?.instance_id);
  const inventory = useMemo(() => ({ inventoryRevision, activeId, instanceId }), [inventoryRevision, activeId, instanceId]);

  useEffect(() => {
    mountedRef.current = true;
    // A subscription can shrink a group without changing any rule or the active ID.
    const inventoryChanged = () => setInventoryRevision((value) => value + 1);
    window.addEventListener("novaproxy:nodes-updated", inventoryChanged);
    return () => {
      window.removeEventListener("novaproxy:nodes-updated", inventoryChanged);
      mountedRef.current = false;
      reqSeqRef.current += 1;
    };
  }, []);

  useEffect(() => {
    reqSeqRef.current += 1;
    setRunning(false);
    setSimulation(null);
  }, [routing, rules, inventory]);

  const edit = (update: (value: string) => void) => (value: string) => {
    reqSeqRef.current += 1;
    setRunning(false);
    setSimulation(null);
    update(value);
  };

  const handleSimulate = async () => {
    const trimmed = query.trim();
    const trimmedProcess = processName.trim();
    if (!trimmed && !trimmedProcess) return;
    const parsedPort = parseStrictPortInput(portInput);
    if (parsedPort === "invalid") {
      toast.error(t("ruleSimulator.invalidPort"));
      return;
    }
    const seq = ++reqSeqRef.current;
    setSimulation(null);
    setRunning(true);
    try {
      const res = await simulateRoutingRule({
        query: trimmed,
        process_name: trimmedProcess || null,
        port: parsedPort,
      });
      if (mountedRef.current && reqSeqRef.current === seq) {
        setSimulation({ result: res, process: trimmedProcess || null, seq });
      }
    } catch {
      if (mountedRef.current && reqSeqRef.current === seq) {
        toast.error(t("ruleSimulator.failed"));
      }
    } finally {
      if (mountedRef.current && reqSeqRef.current === seq) {
        setRunning(false);
      }
    }
  };

  return {
    query, setQuery: edit(setQuery), processName, setProcessName: edit(setProcessName),
    portInput, setPortInput: edit(setPortInput), simulation, running, handleSimulate, inventory,
  };
}

export const RuleSimulatorPanel: React.FC<RuleContext> = (context) => {
  const { t } = useTranslation();
  const { query, setQuery, processName, setProcessName, portInput, setPortInput,
    simulation, running, handleSimulate, inventory } = useRuleSimulation(context);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [showTrace, setShowTrace] = useState(false);
  const result = simulation?.result;
  const display = result && presentSimulation(result, t);

  const actionBadgeClass = (action: string) => {
    if (action === "direct") return "sketch-badge-green";
    if (action === "block") return "sketch-badge-red";
    if (action === "scene") return "sketch-badge-blue";
    return "sketch-badge-amber";
  };

  return (
    <div className="sketch-card p-4 md:p-5 space-y-3">
      <div className="space-y-0.5">
        <div className="flex items-center gap-2 flex-wrap">
          <Search className="w-3.5 h-3.5 text-foreground" aria-hidden="true" />
          <h3 className="text-xs font-semibold text-foreground">{t("ruleSimulator.title")}</h3>
          <span className="sketch-badge text-[10px] text-muted-foreground">
            {t("ruleSimulator.offlineBadge")}
          </span>
        </div>
        <p className="text-[11px] text-muted-foreground">{t("ruleSimulator.desc")}</p>
      </div>

      <div className="flex items-center gap-2">
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !isImeComposing(e)) {
              e.preventDefault();
              void handleSimulate();
            }
          }}
          aria-label={t("ruleSimulator.placeholder")}
          placeholder={t("ruleSimulator.placeholder")}
          className="sketch-input flex-1 min-w-0 px-3 py-2 text-xs font-mono"
        />
        <button
          type="button"
          onClick={() => setShowAdvanced((v) => !v)}
          className="sketch-btn px-2.5 py-2 text-xs shrink-0"
          aria-expanded={showAdvanced}
          aria-label={t("ruleSimulator.advancedToggle")}
          title={t("ruleSimulator.advancedToggle")}
        >
          {showAdvanced ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
        </button>
        <button
          type="button"
          disabled={running || (!query.trim() && !processName.trim())}
          onClick={() => void handleSimulate()}
          className="sketch-btn sketch-btn-primary px-3.5 py-2 text-xs shrink-0 disabled:opacity-50"
        >
          {t("ruleSimulator.checkBtn")}
        </button>
      </div>

      {showAdvanced && (
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
          <input
            type="text"
            value={processName}
            onChange={(e) => setProcessName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !isImeComposing(e)) {
                e.preventDefault();
                void handleSimulate();
              }
            }}
            aria-label={t("ruleSimulator.processPlaceholder")}
            placeholder={t("ruleSimulator.processPlaceholder")}
            className="sketch-input px-3 py-1.5 text-xs font-mono"
          />
          <input
            type="number"
            min={1}
            max={65535}
            value={portInput}
            onChange={(e) => setPortInput(e.target.value)}
            aria-label={t("ruleSimulator.portPlaceholder")}
            placeholder={t("ruleSimulator.portPlaceholder")}
            className="sketch-input px-3 py-1.5 text-xs font-mono"
          />
        </div>
      )}

      {result && display && (
        <div className="sketch-card-flat p-3 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="text-xs font-mono font-semibold text-foreground break-all">
                {redactSensitiveText(result.normalized_host)}
                {result.resolved_port ? `:${result.resolved_port}` : ""}{" "}
                <span className="text-[10px] font-normal text-muted-foreground">
                  ({t(`diagnosis.labels.${result.detected_kind}`)})
                </span>
              </div>
              <div className="text-[11px] text-muted-foreground mt-0.5 break-words">
                {display.summary}
              </div>
            </div>
            <span className={`sketch-badge max-w-full whitespace-normal break-all text-[11px] font-mono ${actionBadgeClass(result.final_action)}`}>
              {display.badge}
            </span>
          </div>

          {display.caveats.length > 0 && (
            <div className="sketch-banner-warn p-2 text-[11px] flex items-start gap-2">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
              <div className="space-y-0.5">
                {display.caveats.map((c, idx) => <div key={idx}>{c}</div>)}
              </div>
            </div>
          )}

          <div>
            <button
              type="button"
              aria-expanded={showTrace}
              onClick={() => setShowTrace((v) => !v)}
              className="text-[11px] text-muted-foreground hover:text-foreground underline underline-offset-2"
            >
              {showTrace ? t("ruleSimulator.hideTrace") : t("ruleSimulator.showTrace")}
            </button>
            {showTrace && (
              <ul className="mt-1.5 space-y-1 text-[11px] font-mono text-muted-foreground break-words">
                {result.trace.map((step, idx) => (
                  <li key={idx}>
                    [{step.matched ? t("ruleSimulator.traceHit") : t("ruleSimulator.traceInfo")}] {display.trace[idx]}
                  </li>
                ))}
              </ul>
            )}
          </div>
          {simulation && !running && result.detected_kind !== "process" && (
            <TargetDiagnostics
              key={simulation.seq}
              input={{
                query: result.normalized_host,
                process_name: simulation.process,
                port: result.resolved_port,
              }}
            />
          )}
        </div>
      )}

      <RoutingExpectations {...context} inventory={inventory} />
    </div>
  );
};
