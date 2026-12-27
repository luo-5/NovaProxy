import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  addRoutingExpectation, checkRoutingExpectations, listRoutingExpectations, removeRoutingExpectation,
  type RoutingExpectation, type RoutingExpectationResult, type RoutingSettings, type RuleItem,
} from "../lib/ipc";
import { redactSensitiveText } from "../lib/diagnosticText";
import { parseStrictPortInput } from "../lib/rulePresentation";
import { ChevronDown, ChevronUp, Plus, Trash2 } from "./icons/SketchIcons";

export interface RuleContext {
  routing?: RoutingSettings | null;
  rules?: RuleItem[];
  inventory?: { inventoryRevision: number; activeId?: string | null; instanceId?: number | null };
}

const key = "ruleSimulator.expectations";
const errors: Record<string, string> = {
  "expect:invalid": "invalid",
  "expect:missing": "missing",
  "expect:full": "full",
  "expect:disabled": "disabled",
};

// Only the disclosure button loads the saved list. Checks are always explicit.
export function useRoutingExpectations({ routing, rules, inventory }: RuleContext) {
  const [open, setOpen] = useState(false);
  const [adding, setAdding] = useState(false);
  const [items, setItems] = useState<RoutingExpectation[] | null>(null);
  const [run, setRun] = useState<(RuleContext & { results: RoutingExpectationResult[] }) | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  async function request<T>(invoke: () => Promise<T>, accept: (data: T) => void) {
    if (pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    setRun(null);
    try {
      const data = await invoke();
      if (mounted.current) accept(data);
    } catch (err) {
      if (mounted.current) {
        const message = typeof err === "string" && Object.prototype.hasOwnProperty.call(errors, err) ? errors[err] : "failed";
        setError(`${key}.${message}`);
      }
    } finally {
      pending.current = false;
      if (mounted.current) setBusy(false);
    }
  }

  const load = () => request(listRoutingExpectations, setItems);
  const toggle = () => {
    setOpen(!open);
    setAdding(false);
    if (!open) {
      setItems(null);
      void load();
    }
  };
  const add = (form: FormData) => {
    const field = (name: string) => String(form.get(name) ?? "").trim();
    const port = parseStrictPortInput(field("port"));
    if (port === "invalid") return setError("ruleSimulator.invalidPort");
    const proto = field("proto");
    const action = field("action");
    if (!field("target")) return setError(`${key}.invalid`);
    return request(() => addRoutingExpectation({
      id: "", target: field("target"), port, proto: proto === "tcp" || proto === "udp" ? proto : null,
      expected_action: action === "direct" || action === "block" ? action : "proxy",
      expected_target_group: field("group") || null, note: field("note") || null,
    }), (next) => {
      setItems(next);
      setAdding(false);
    });
  };
  const remove = (id: string) => request(() => removeRoutingExpectation(id), setItems);
  const check = () => request(checkRoutingExpectations, (results) => {
    // A CLI edit may have changed the list. Always use the inputs from this check.
    setItems(results.map((result) => result.expectation));
    setRun({ routing, rules, inventory, results });
  });
  // Edits made during or after a check invalidate that result without scheduling another.
  const results = run && routing === run.routing && rules === run.rules && inventory === run.inventory
    ? run.results : null;
  const toggleForm = () => { setAdding(!adding); setError(""); };

  return { open, toggle, adding, toggleForm, items, results, error, busy, load, add, remove, check };
}

const verdictStyle = {
  matched: "sketch-badge-green",
  changed: "sketch-badge-amber",
  indeterminate: "sketch-badge-blue",
};

export function RoutingExpectations(context: RuleContext) {
  const { t } = useTranslation();
  const { open, toggle, adding, toggleForm, items, results, error, busy, load, add, remove, check } =
    useRoutingExpectations(context);
  const label = (code: string) => t(`diagnosis.labels.${code}`, { defaultValue: t("diagnosis.unavailable") });
  const route = (action: string, group: string | null) =>
    group ? `${label(action)} · ${redactSensitiveText(group)}` : label(action);
  const Chevron = open ? ChevronUp : ChevronDown;
  return (
    <section className="space-y-2 border-t border-border pt-2 text-xs text-foreground">
      <button type="button" className="flex w-full items-center justify-between gap-2 py-2 font-semibold"
        aria-expanded={open} disabled={busy} onClick={toggle}>
        {t(`${key}.title`)}
        <Chevron className="h-4 w-4" aria-hidden="true" />
      </button>
      {open && <>
        <p className="leading-relaxed text-muted-foreground">{t(`${key}.notice`)}</p>
        {items && <div className="flex flex-wrap gap-2">
          <button type="button" className="sketch-btn text-xs" disabled={busy || items.length >= 64}
            aria-expanded={adding} onClick={toggleForm}>
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />{t(`${key}.add`)}
          </button>
          <button type="button" className="sketch-btn sketch-btn-primary text-xs"
            disabled={busy || !items.length} onClick={() => void check()}>
            {t(`${key}.check`)}
          </button>
        </div>}
        {adding && <form autoComplete="off" onSubmit={(event) => {
          event.preventDefault();
          void add(new FormData(event.currentTarget));
        }}>
          <fieldset disabled={busy} className="grid min-w-0 gap-3 rounded-sketch-control border border-border bg-card p-3 sm:grid-cols-2 md:grid-cols-3">
            <label className="min-w-0">{t(`${key}.target`)}
              <input name="target" autoFocus required spellCheck={false} autoCapitalize="none" placeholder="corp.example"
                className="sketch-input mt-1 font-mono text-xs" />
            </label>
            <label className="min-w-0">{t(`${key}.action`)}
              <select name="action" className="sketch-input mt-1 text-xs">
                {["proxy", "direct", "block"].map((action) => <option key={action} value={action}>{label(action)}</option>)}
              </select>
            </label>
            <label className="min-w-0">{t(`${key}.group`)}
              <input name="group" maxLength={128} className="sketch-input mt-1 text-xs" />
            </label>
            <label className="min-w-0">{t(`${key}.port`)}
              <input name="port" inputMode="numeric" className="sketch-input mt-1 text-xs" />
            </label>
            <label className="min-w-0">{t("diagnosis.protocol")}
              <select name="proto" className="sketch-input mt-1 text-xs">
                <option value="">{t(`${key}.unspecified`)}</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </label>
            <label className="min-w-0">{t(`${key}.note`)}
              <input name="note" maxLength={256} className="sketch-input mt-1 text-xs" />
            </label>
            <div className="col-span-full flex flex-wrap justify-end gap-2">
              <button type="button" className="sketch-btn text-xs" onClick={toggleForm}>{t("common.cancel")}</button>
              <button type="submit" className="sketch-btn sketch-btn-primary text-xs">{t("common.save")}</button>
            </div>
          </fieldset>
        </form>}
        {error && <div role="alert" className="flex flex-wrap items-center gap-2">
          {t(error)}
          {!items && <button type="button" className="sketch-btn" disabled={busy} onClick={() => void load()}>{t("common.retry")}</button>}
        </div>}
        {items?.length === 0 && <p className="text-muted-foreground">{t(`${key}.empty`)}</p>}
        {items && items.length >= 64 && <p className="text-muted-foreground">{t(`${key}.full`)}</p>}
        <ul aria-live="polite" aria-busy={busy} className="divide-y divide-border">
          {items?.map((item, index) => {
            const result = results?.[index];
            const target = item.port ? `${item.target.includes(":") ? `[${item.target}]` : item.target}:${item.port}` : item.target;
            return <li key={item.id} className="flex items-start gap-2 py-2 leading-relaxed">
              <div className="min-w-0 flex-1 space-y-1 [overflow-wrap:anywhere]">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="min-w-0 font-mono font-semibold">{target}{item.proto && ` · ${item.proto.toUpperCase()}`}</span>
                  {result && <span className={`sketch-badge ${verdictStyle[result.verdict]}`}>{t(`${key}.${result.verdict}`)}</span>}
                </div>
                {item.note && <p className="text-muted-foreground">{redactSensitiveText(item.note)}</p>}
                <p>{t(`${key}.expected`, { route: route(item.expected_action, item.expected_target_group) })}</p>
                {result && <>
                  {result.actual_action && <p>{t(`${key}.simulated`, { route: route(result.actual_action, result.actual_group) })}</p>}
                  <p className="text-muted-foreground">
                    {label(result.actual_source)}
                    {result.verdict !== "matched" && ` · ${t(`${key}.${result.reason}`, { defaultValue: t(`${key}.unsupported`) })}`}
                  </p>
                </>}
              </div>
              <button type="button" className="sketch-btn shrink-0 px-2" disabled={busy}
                aria-label={t(`${key}.delete`, { target })} onClick={() => void remove(item.id)}>
                <Trash2 className="h-4 w-4" aria-hidden="true" />
              </button>
            </li>;
          })}
        </ul>
      </>}
    </section>
  );
}
