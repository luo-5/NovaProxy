import { isImeComposing } from "../lib/shortcuts";
import React, { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Sparkles, Plus, AlertCircle, Pencil, Clipboard } from "./icons/SketchIcons";
import { readClipboardText } from "../lib/clipboard";
import { toast } from "../lib/toastStore";
import { MobileSheet } from "./MobileSheet";
import {
  parseLink,
  upsertNode,
  type MultiplexConfig,
  type ProtocolType,
  type ProxyNode,
} from "../lib/ipc";
import { ALL_PROTOCOLS } from "../lib/protocols";
import {
  DEFAULT_PORTS,
  PROTOCOLS_WITH_DEFAULT_TLS,
  TLS_FORCED_PROTOCOLS,
  TLS_UNSUPPORTED_PROTOCOLS,
} from "./node-modal/constants";
import {
  buildProtocolSettingsFromForm,
  buildTlsFromForm,
  buildTransportFromForm,
  createDefaultFormState,
  hydrateFormFromNode,
  mergeEditedMultiplex,
  mergeEditedProtocolSettings,
  mergeEditedTls,
  mergeEditedTransport,
} from "./node-modal/helpers";
import { ProtocolFields } from "./node-modal/ProtocolFields";
import { TransportTlsSection } from "./node-modal/TransportTlsSection";
import type {
  AddNodeModalProps,
  NodeFormFieldSetter,
  NodeFormState,
} from "./node-modal/types";

export {
  ALL_PROTOCOLS,
  mergeEditedMultiplex,
  mergeEditedProtocolSettings,
  mergeEditedTls,
  mergeEditedTransport,
};

export const AddNodeModal: React.FC<AddNodeModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
  editNode,
  existingNodes = [],
}) => {
  const { t } = useTranslation();
  const isEditing = Boolean(editNode);

  const [tab, setTab] = useState<"quick" | "manual">("quick");
  const [shareUri, setShareUri] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [showAdvanced, setShowAdvanced] = useState<boolean>(false);
  const [form, setForm] = useState<NodeFormState>(() => createDefaultFormState());

  const setField: NodeFormFieldSetter = useCallback((key, value) => {
    setForm((prev) => ({ ...prev, [key]: value }));
  }, []);

  useEffect(() => {
    if (!isOpen) return;
    setErrorMsg(null);
    setShareUri("");

    if (!editNode) {
      setForm(createDefaultFormState());
      setShowAdvanced(false);
      setTab("quick");
      return;
    }

    setTab("manual");
    setForm(hydrateFormFromNode(editNode));
    setShowAdvanced(
      Boolean(
        editNode.transport ||
          editNode.multiplex ||
          editNode.dialer_proxy ||
          editNode.tls?.reality
      )
    );
  }, [isOpen, editNode]);

  if (!isOpen) return null;

  const handleProtocolChange = (nextProto: ProtocolType) => {
    const TRANSPORT_CAPABLE = new Set<ProtocolType>(["vmess", "vless", "trojan"]);
    setForm((prev) => {
      const prevDefaultPort = String(DEFAULT_PORTS[prev.protocol] ?? 443);
      const keepPort = isEditing || (prev.port.trim() !== "" && prev.port !== prevDefaultPort);

      let nextEnableTls = prev.enableTls;
      if (TLS_UNSUPPORTED_PROTOCOLS.has(nextProto)) {
        nextEnableTls = false;
      } else if (TLS_FORCED_PROTOCOLS.has(nextProto)) {
        nextEnableTls = true;
      } else if (!isEditing && TLS_UNSUPPORTED_PROTOCOLS.has(prev.protocol)) {
        nextEnableTls = PROTOCOLS_WITH_DEFAULT_TLS.has(nextProto);
      }

      const nextWgMtu =
        nextProto === "masque" && (prev.wgMtu === "1420" || prev.wgMtu === "")
          ? "1280"
          : (nextProto === "wireguard" || nextProto === "amneziawg") &&
              (prev.wgMtu === "1280" || prev.wgMtu === "")
            ? "1420"
            : prev.wgMtu;

      return {
        ...prev,
        protocol: nextProto,
        port: keepPort ? prev.port : String(DEFAULT_PORTS[nextProto] ?? 443),
        server:
          !isEditing && nextProto === "tor" && !prev.server
            ? "127.0.0.1"
            : !isEditing && nextProto === "tailscale" && !prev.server
              ? "controlplane.tailscale.com"
              : prev.server,
        enableTls: nextEnableTls,
        transportType: TRANSPORT_CAPABLE.has(nextProto) ? prev.transportType : "none",
        wgMtu: nextWgMtu,
      };
    });
    setErrorMsg(null);
  };

  const handleQuickImport = async () => {
    const trimmed = shareUri.trim();
    if (loading || !trimmed) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      const parsed = await parseLink(trimmed);
      const saved = await upsertNode(parsed);
      onSuccess(saved);
      onClose();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleManualSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (loading) return;
    const cleanServer = form.server.trim();
    const parsedPort = Number(form.port);
    if (
      !cleanServer ||
      !Number.isInteger(parsedPort) ||
      parsedPort < 1 ||
      parsedPort > 65535
    ) {
      setErrorMsg(t("proxies.invalidServerPort"));
      return;
    }

    const built = buildProtocolSettingsFromForm(form, editNode);
    if (!built.ok) {
      setErrorMsg(t(built.errorKey));
      return;
    }

    const settings = mergeEditedProtocolSettings(editNode?.settings, built.settings);
    const resolvedTls = mergeEditedTls(
      editNode?.tls,
      buildTlsFromForm(form, cleanServer, editNode)
    );
    const resolvedTransport = mergeEditedTransport(
      editNode?.transport,
      buildTransportFromForm(form)
    );
    const resolvedMux: MultiplexConfig | null = mergeEditedMultiplex(
      editNode?.multiplex,
      form.muxEnabled
        ? {
            enabled: true,
            protocol: form.muxProtocol || "h2mux",
            max_connections: null,
            min_streams: null,
            padding: form.muxPadding,
            brutal_up_mbps: null,
            brutal_down_mbps: null,
          }
        : null
    );

    // M-43: Resolve latest metadata (latency/sort_order/subscription_id/group_id) from existingNodes
    // at submit time without resetting the user's in-progress form edits on background refreshes.
    const latestEditBase = editNode
      ? existingNodes.find((n) => n.id === editNode.id) ?? editNode
      : null;

    setLoading(true);
    setErrorMsg(null);
    try {
      const node: ProxyNode = {
        id: latestEditBase?.id ?? `node-${Date.now()}`,
        name: form.name.trim() || `${form.protocol.toUpperCase()}-${cleanServer}`,
        server: cleanServer,
        port: parsedPort,
        protocol: form.protocol,
        settings,
        tls: resolvedTls,
        transport: resolvedTransport,
        multiplex: resolvedMux,
        subscription_id: latestEditBase?.subscription_id ?? null,
        group_id: latestEditBase?.group_id ?? null,
        latency: latestEditBase?.latency ?? null,
        dialer_proxy: form.dialerProxy.trim() || null,
        preferred_core: latestEditBase?.preferred_core ?? null,
        sort_order: latestEditBase?.sort_order ?? 0,
        ipv4_only_egress: form.ipv4OnlyEgress ? true : null,
      };
      const saved = await upsertNode(node);
      onSuccess(saved);
      onClose();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setLoading(false);
    }
  };

  const chainCandidates = existingNodes.filter((n) => n.id !== editNode?.id);
  const isQuickMode = !isEditing && tab === "quick";

  return (
    <MobileSheet
      isOpen={isOpen}
      dismissDisabled={loading}
      onClose={onClose}
      title={isEditing ? t("proxies.editNode") : t("proxies.addNode")}
      icon={
        isEditing ? (
          <Pencil className="w-4 h-4 text-primary" aria-hidden="true" />
        ) : undefined
      }
      size="lg"
      fullHeightOnMobile
      bodyClassName="p-0"
      footer={
        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            disabled={loading}
            onClick={onClose}
            className="sketch-btn min-h-[44px] md:min-h-[36px] text-xs text-muted-foreground"
          >
            {t("common.cancel")}
          </button>
          {isQuickMode ? (
            <button
              type="button"
              disabled={loading || !shareUri.trim()}
              onClick={handleQuickImport}
              className="sketch-btn sketch-btn-primary min-h-[44px] md:min-h-[36px] text-xs"
            >
              {loading ? t("common.loading") : t("common.add")}
            </button>
          ) : (
            <button
              type="submit"
              form="add-node-manual-form"
              disabled={loading}
              className="sketch-btn sketch-btn-primary min-h-[44px] md:min-h-[36px] text-xs"
            >
              {loading
                ? t("common.loading")
                : isEditing
                  ? t("common.save")
                  : t("common.add")}
            </button>
          )}
        </div>
      }
    >
      {/* Sticky Tab Switcher (hidden when editing existing node) */}
      {!isEditing && (
        <div className="sticky top-0 z-10 flex border-b border-ink/35 bg-card px-4 md:px-6 pt-1.5">
          <button
            type="button"
            disabled={loading}
            onClick={() => {
              setTab("quick");
              setErrorMsg(null);
            }}
            className={`min-h-[40px] pb-2 pt-1.5 px-3 text-xs font-medium border-b-2 transition-all flex items-center gap-1.5 ${
              tab === "quick"
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <Sparkles className="w-3.5 h-3.5 text-primary" />
            <span>{t("proxies.quickUriTab")}</span>
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => {
              setTab("manual");
              setErrorMsg(null);
            }}
            className={`min-h-[40px] pb-2 pt-1.5 px-3 text-xs font-medium border-b-2 transition-all flex items-center gap-1.5 ${
              tab === "manual"
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground"
            }`}
          >
            <Plus className="w-3.5 h-3.5" />
            <span>{t("proxies.manualEntryTab")}</span>
          </button>
        </div>
      )}

      <div className="p-4 md:p-6">
        {errorMsg && (
          <div className="sketch-banner-danger mb-4 p-3 text-xs">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span className="break-all">{errorMsg}</span>
          </div>
        )}

        {isQuickMode ? (
          <div className="space-y-4">
            <div>
              <div className="flex items-center justify-between gap-2 mb-1.5">
                <label className="block text-xs font-medium text-muted-foreground">
                  {t("proxies.manualImportTitle")}
                </label>
                <button
                  type="button"
                  onClick={() => {
                    void readClipboardText()
                      .then((text) => {
                        const trimmed = text.trim();
                        if (!trimmed) {
                          toast.warn(t("common.clipboardEmpty"));
                          return;
                        }
                        setShareUri(trimmed);
                        setErrorMsg(null);
                      })
                      .catch(() => {
                        toast.warn(t("common.clipboardUnavailable"));
                      });
                  }}
                  className="sketch-btn min-h-[30px] px-2 py-1 text-[11px]"
                >
                  <Clipboard className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{t("proxies.pasteFromClipboard")}</span>
                </button>
              </div>
              <textarea
                rows={5}
                value={shareUri}
                onChange={(e) => setShareUri(e.target.value)}
                onKeyDown={(e) => {
                  if ((e.ctrlKey || e.metaKey) && e.key === "Enter" && !isImeComposing(e) && shareUri.trim() && !loading) {
                    e.preventDefault();
                    void handleQuickImport();
                  }
                }}
                placeholder="vless://... or vmess://... or ss://..."
                className="sketch-input w-full p-3 text-xs font-mono"
              />
              <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                <span>{t("proxies.manualImportHint")}</span>
                <span className="hidden md:inline font-mono text-[10px]">
                  {t("proxies.quickImportHotkeyHint")}
                </span>
              </div>
            </div>
          </div>
        ) : (
          <form
            id="add-node-manual-form"
            onSubmit={handleManualSubmit}
            className="space-y-3.5"
          >
            <div>
              <label className="block text-xs font-medium text-muted-foreground mb-1">
                {t("proxies.nodeNameLabel")}
              </label>
              <input
                type="text"
                value={form.name}
                onChange={(e) => setField("name", e.target.value)}
                placeholder="e.g. Hong Kong 01"
                className="sketch-input w-full px-3 py-2 text-xs"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-muted-foreground mb-1">
                  {t("proxies.protocol")}
                </label>
                <select
                  value={form.protocol}
                  onChange={(e) => handleProtocolChange(e.target.value as ProtocolType)}
                  className="sketch-input w-full px-3 py-2 text-xs"
                >
                  {ALL_PROTOCOLS.map((p) => (
                    <option key={p.value} value={p.value}>
                      {p.label}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-muted-foreground mb-1">
                  {t("proxies.port")}
                </label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={form.port}
                  onChange={(e) => setField("port", e.target.value)}
                  className="sketch-input w-full px-3 py-2 text-xs"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-muted-foreground mb-1">
                {t("proxies.server")}
              </label>
              <input
                type="text"
                required
                value={form.server}
                onChange={(e) => setField("server", e.target.value)}
                placeholder="domain or IP address"
                className="sketch-input w-full px-3 py-2 text-xs"
              />
            </div>

            <ProtocolFields form={form} setField={setField} />

            <TransportTlsSection
              form={form}
              setField={setField}
              showAdvanced={showAdvanced}
              onToggleAdvanced={() => setShowAdvanced((v) => !v)}
              chainCandidates={chainCandidates}
            />
          </form>
        )}
      </div>
    </MobileSheet>
  );
};
