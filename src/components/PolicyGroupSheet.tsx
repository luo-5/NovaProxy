import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  getPolicySelections,
  listGroups,
  previewPolicyMembers,
  removePolicyGroup,
  savePolicyGroup,
  type NodeGroup,
  type PolicySelections,
  type ProxyNode,
  type Subscription,
} from "../lib/ipc";
import { toast } from "../lib/toastStore";
import { MobileSheet } from "./MobileSheet";

const PAGE_SIZE = 60;
const initial = (): NodeGroup => ({
  id: "", name: "", group_type: "urltest", is_user_defined: true,
  node_ids: [], filter_regex: null, exclude_regex: null, subscription_id: null,
  interval_secs: 300, tolerance_ms: 50, sort_order: 0, test_url: null,
});

interface Props {
  nodes: ProxyNode[];
  subscriptions: Subscription[];
  onClose: () => void;
  onChange: () => void;
}

export default function PolicyGroupSheet({ nodes, subscriptions, onClose, onChange }: Props) {
  const { t } = useTranslation();
  const [groups, setGroups] = useState<NodeGroup[]>([]);
  const [status, setStatus] = useState<PolicySelections>({});
  const [draft, setDraft] = useState(initial);
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);
  const [busy, setBusy] = useState(true);
  const [preview, setPreview] = useState<string[] | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [error, setError] = useState(false);

  useEffect(() => {
    let active = true;
    listGroups().then((items) => {
      if (active) setGroups(items.filter((g) => g.is_user_defined));
    }).catch(() => { if (active) setError(true); })
      .finally(() => { if (active) setBusy(false); });
    getPolicySelections().then((results) => { if (active) setStatus(results); }).catch(() => {});
    return () => { active = false; };
  }, []);

  const names = useMemo(() => new Map(nodes.map((n) => [n.id, n.name])), [nodes]);
  const selected = useMemo(() => new Set(draft.node_ids), [draft.node_ids]);
  const candidates = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? nodes.filter((n) => n.name.toLowerCase().includes(q)) : nodes;
  }, [nodes, query]);
  const pages = Math.max(1, Math.ceil(candidates.length / PAGE_SIZE));
  const current = Math.min(page, pages - 1);
  const missingSource = draft.subscription_id && !subscriptions.some((s) => s.id === draft.subscription_id);
  const selection = status[draft.id];

  function change(fields: Partial<NodeGroup>) {
    setDraft((prev) => ({ ...prev, ...fields }));
    setPreview(null);
    setError(false);
    setConfirm(false);
  }

  async function act(action: "preview" | "save" | "delete") {
    if (busy) return;
    setError(false);
    setBusy(true);
    try {
      if (action === "preview") {
        setPreview(await previewPolicyMembers(draft));
        return;
      }
      if (action === "delete") {
        await removePolicyGroup(draft.id);
      } else {
        await savePolicyGroup(draft);
      }
      toast.success(t("policy.saved"));
      onChange();
      onClose();
    } catch {
      setError(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <MobileSheet isOpen onClose={() => busy ? false : onClose()} title={t("policy.title")}
      subtitle={t("policy.subtitle")} size="lg">
      <form onSubmit={(event) => { event.preventDefault(); void act("save"); }}>
        <fieldset disabled={busy} className="space-y-3 text-xs min-w-0">
          <select className="sketch-input w-full" value={draft.id} aria-label={t("policy.title")}
            onChange={(e) => { change(groups.find((g) => g.id === e.target.value) ?? initial()); setQuery(""); setPage(0); }}>
            <option value="">{t("policy.create")}</option>
            {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
          {selection && <p>{t("policy.selected", { name: selection.now })} {selection.delay != null && `· ${selection.delay} ms`}</p>}
          <div className="grid grid-cols-2 gap-2">
            <label>{t("policy.name")}
              <input className="sketch-input w-full" required maxLength={128} value={draft.name}
                onChange={(e) => change({ name: e.target.value })} />
            </label>
            <label>{t("policy.type")}
              <select className="sketch-input w-full" value={draft.group_type}
                onChange={(e) => change({ group_type: e.target.value as NodeGroup["group_type"] })}>
                <option value="urltest">{t("policy.urltest")}</option>
                <option value="selector">{t("policy.selector")}</option>
                <option value="fallback">{t("policy.fallback")}</option>
                <option value="loadbalance">{t("policy.loadbalance")}</option>
              </select>
            </label>
            <label>{t("policy.include")}
              <input className="sketch-input w-full" maxLength={256} value={draft.filter_regex ?? ""}
                onChange={(e) => change({ filter_regex: e.target.value || null })} />
            </label>
            <label>{t("policy.exclude")}
              <input className="sketch-input w-full" maxLength={256} value={draft.exclude_regex ?? ""}
                onChange={(e) => change({ exclude_regex: e.target.value || null })} />
            </label>
            {draft.group_type !== "selector" && <label>{t("policy.interval")}
              <input type="number" min={10} max={4294967295} className="sketch-input w-full"
                value={draft.interval_secs ?? ""} placeholder="300"
                onChange={(e) => change({ interval_secs: e.target.value ? Number(e.target.value) : null })} />
            </label>}
            {draft.group_type === "urltest" && <label>{t("policy.tolerance")}
              <input type="number" min={0} max={65535} className="sketch-input w-full"
                value={draft.tolerance_ms ?? ""} placeholder="50"
                onChange={(e) => change({ tolerance_ms: e.target.value ? Number(e.target.value) : null })} />
            </label>}
          </div>
          {["fallback", "loadbalance"].includes(draft.group_type) && (
            <p className="text-muted-foreground">{t("policy.compatibility")}</p>
          )}
          <select className="sketch-input w-full" value={draft.subscription_id ?? ""}
            aria-label={t("policy.anySource")}
            onChange={(e) => change({ subscription_id: e.target.value || null })}>
            <option value="">{t("policy.anySource")}</option>
            {missingSource && <option value={draft.subscription_id ?? ""} disabled>{t("policy.missingSource")}</option>}
            {subscriptions.map((sub) => <option key={sub.id} value={sub.id}>{sub.name}</option>)}
          </select>
          <details>
            <summary className="cursor-pointer">{t("policy.manual", { count: selected.size })}</summary>
            <p className="my-2 text-muted-foreground">{t("policy.priority")}</p>
            <div className="flex gap-2">
              <input type="search" value={query} onChange={(e) => { setQuery(e.target.value); setPage(0); }}
                placeholder={t("policy.search")} className="sketch-input w-full" />
              <button type="button" className="sketch-btn shrink-0" onClick={() => change({ node_ids: [] })}>
                {t("policy.clear")}
              </button>
            </div>
            {pages > 1 && (
              <div className="flex justify-between items-center mt-2">
                <button type="button" className="sketch-btn" disabled={current === 0}
                  onClick={() => setPage(current - 1)}>{t("policy.previous")}</button>
                <span>{current + 1} / {pages}</span>
                <button type="button" className="sketch-btn" disabled={current + 1 >= pages}
                  onClick={() => setPage(current + 1)}>{t("policy.next")}</button>
              </div>
            )}
            <div key={current} className="max-h-32 overflow-auto mt-1">
              {candidates.slice(current * PAGE_SIZE, (current + 1) * PAGE_SIZE).map((n, index) => (
                <label key={n.id} className="flex items-center gap-2 py-1">
                  <input type="checkbox" checked={selected.has(n.id)}
                    onChange={(e) => change({ node_ids: e.target.checked
                      ? [...draft.node_ids, n.id] : draft.node_ids.filter((id) => id !== n.id) })} />
                  <span className="truncate">{current * PAGE_SIZE + index + 1}. {n.name}</span>
                </label>
              ))}
            </div>
          </details>
          {preview && <p role="status" className="break-words">
            {t("policy.count", { count: preview.length })} {preview.slice(0, 10).map((id) => names.get(id)).join(" · ")}
            {preview.length > 10 && "…"}
          </p>}
          {error && <p role="alert" className="sketch-banner-danger p-2">{t("policy.failed")}</p>}
          <div className="flex flex-wrap justify-end gap-2">
            {draft.id && <button type="button" className="sketch-btn sketch-btn-danger mr-auto"
              onClick={() => confirm ? void act("delete") : setConfirm(true)}>
              {confirm ? t("policy.confirm") : t("common.delete")}
            </button>}
            <button type="button" className="sketch-btn" onClick={() => void act("preview")}>{t("policy.preview")}</button>
            <button type="submit" className="sketch-btn sketch-btn-primary">{t("common.save")}</button>
          </div>
        </fieldset>
      </form>
    </MobileSheet>
  );
}
