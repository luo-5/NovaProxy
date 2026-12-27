import React, { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { Plus, Trash2, Check, Layers } from "./icons/SketchIcons";
import {
  getDefaultSceneGroups,
  listNodes,
  listGroups,
  type NodeGroup,
  saveRoutingSettings,
  switchSceneGroupTarget,
  type ProxyNode,
  type RoutingSettings,
  type SceneGroup,
  type SceneTargetMode,
} from "../lib/ipc";
import { toast } from "../lib/toastStore";
import { isImeComposing } from "../lib/shortcuts";
import { ConfirmSheet } from "./MobileSheet";

/** Resolves a localized display name for built-in preset scenes, preserving custom scene names. */
export function getSceneDisplayName(
  scene: Pick<SceneGroup, "id" | "name" | "preset">,
  t: TFunction
): string {
  if (scene.preset) {
    if (scene.id === "scene-ai") return t("sceneRouting.presetAi");
    if (scene.id === "scene-streaming") return t("sceneRouting.presetStreaming");
    if (scene.id === "scene-general") return t("sceneRouting.presetGeneral");
  }
  return scene.name;
}

interface SceneRoutingPanelProps {
  routingSettings: RoutingSettings;
  onChange: (updated: RoutingSettings) => void;
  isConnected: boolean;
  supportsClashApi: boolean;
}

export const SceneRoutingPanel: React.FC<SceneRoutingPanelProps> = ({
  routingSettings,
  onChange,
  isConnected,
  supportsClashApi,
}) => {
  const { t } = useTranslation();
  const [policies, setPolicies] = useState<NodeGroup[]>([]);
  const [nodes, setNodes] = useState<ProxyNode[]>([]);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [domainDraft, setDomainDraft] = useState<string>("");
  const [newName, setNewName] = useState<string>("");
  const [adding, setAdding] = useState<boolean>(false);
  const [pendingDeleteScene, setPendingDeleteScene] = useState<SceneGroup | null>(null);
  const [pendingOps, setPendingOps] = useState<number>(0);

  const mountedRef = useRef<boolean>(true);
  const latestRoutingRef = useRef<RoutingSettings>(routingSettings);
  const latestConnectedRef = useRef<boolean>(isConnected);
  const onChangeRef = useRef(onChange);
  const mutationQueueRef = useRef<Promise<void>>(Promise.resolve());

  latestRoutingRef.current = routingSettings;
  latestConnectedRef.current = isConnected;
  onChangeRef.current = onChange;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const enabled = routingSettings.scene_routing_enabled;
  const groups = routingSettings.scene_groups ?? [];
  const busy = pendingOps > 0;

  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    listGroups()
      .then((list) => {
        if (!cancelled) setPolicies(list.filter((g) => g.is_user_defined));
      })
      .catch(() => {});
    listNodes()
      .then((list) => {
        if (!cancelled) {
          setNodes(list);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [enabled]);

  const enqueueMutation = useCallback((task: () => Promise<void>) => {
    const run = async () => {
      if (mountedRef.current) {
        setPendingOps((n) => n + 1);
      }
      try {
        await task();
      } finally {
        if (mountedRef.current) {
          setPendingOps((n) => Math.max(0, n - 1));
        }
      }
    };
    const next = mutationQueueRef.current.then(run, run);
    mutationQueueRef.current = next;
    return next;
  }, []);

  const commitRouting = useCallback((saved: RoutingSettings) => {
    latestRoutingRef.current = saved;
    if (mountedRef.current) {
      onChangeRef.current(saved);
    }
  }, []);

  // Queue unrelated routing changes, but never enqueue the same draft twice.
  const submitting = useRef(false);
  const submitDraft = async (task: () => Promise<void>) => {
    if (submitting.current) return;
    submitting.current = true;
    try {
      await enqueueMutation(task);
    } finally {
      submitting.current = false;
    }
  };

  const handleToggleMaster = () =>
    submitDraft(async () => {
      const current = latestRoutingRef.current;
      const nextEnabled = !current.scene_routing_enabled;
      try {
        let nextGroups = current.scene_groups ?? [];
        if (nextEnabled && nextGroups.length === 0) {
          nextGroups = await getDefaultSceneGroups();
        }
        const saved = await saveRoutingSettings({
          ...current,
          scene_routing_enabled: nextEnabled,
          scene_groups: nextGroups,
        });
        commitRouting(saved);
        if (mountedRef.current) {
          toast.show({
            message: latestConnectedRef.current
              ? t("settings.restartNeededHint")
              : t("sceneRouting.savedToast"),
            tone: latestConnectedRef.current ? "warn" : "success",
          });
        }
      } catch (err) {
        if (mountedRef.current) {
          toast.error(String(err));
        }
      }
    });

  const handleToggleSceneEnabled = (sceneId: string) =>
    enqueueMutation(async () => {
      const current = latestRoutingRef.current;
      const currentGroups = current.scene_groups ?? [];
      const updated: RoutingSettings = {
        ...current,
        scene_groups: currentGroups.map((g) =>
          g.id === sceneId ? { ...g, enabled: !g.enabled } : g
        ),
      };
      try {
        const saved = await saveRoutingSettings(updated);
        commitRouting(saved);
        if (mountedRef.current) {
          toast.show({
            message: latestConnectedRef.current
              ? t("settings.restartNeededHint")
              : t("sceneRouting.savedToast"),
            tone: latestConnectedRef.current ? "warn" : "success",
          });
        }
      } catch (err) {
        if (mountedRef.current) {
          toast.error(String(err));
        }
      }
    });

  const handleTargetChange = (sceneId: string, rawVal: string) =>
    enqueueMutation(async () => {
      let targetMode: SceneTargetMode = "auto";
      let targetNodeId: string | null = null;
      const targetGroupId = rawVal.startsWith("group:") ? rawVal.slice(6) : null;
      if (rawVal === "auto") {
        targetMode = "auto";
      } else if (rawVal === "direct") {
        targetMode = "direct";
      } else if (rawVal === "block") {
        targetMode = "block";
      } else if (rawVal.startsWith("node:")) {
        targetMode = "node";
        targetNodeId = rawVal.slice(5);
      }
      try {
        const res = await switchSceneGroupTarget(sceneId, targetMode, targetNodeId, targetGroupId);
        const current = latestRoutingRef.current;
        const currentGroups = current.scene_groups ?? [];
        const nextRouting: RoutingSettings = {
          ...current,
          scene_groups: currentGroups.map((g) =>
            g.id === sceneId
              ? { ...g, target_mode: targetMode, target_node_id: targetNodeId, target_group_id: targetGroupId }
              : g
          ),
        };
        commitRouting(nextRouting);
        if (mountedRef.current) {
          if (res.hot_switched) {
            toast.success(t("sceneRouting.hotSwitchedToast", { target: res.target_label }));
          } else if (res.requires_restart) {
            toast.show({ message: t("settings.restartNeededHint"), tone: "warn" });
          } else {
            toast.success(t("sceneRouting.savedToast"));
          }
        }
      } catch (err) {
        if (mountedRef.current) {
          toast.error(String(err));
        }
      }
    });

  const handleSaveDomains = (sceneId: string, draftSnapshot: string) =>
    submitDraft(async () => {
      const parsed = draftSnapshot
        .split(/[\n,;]+/)
        .map((s) => s.trim().replace(/^\.+/, "").toLowerCase())
        .filter(Boolean);
      const current = latestRoutingRef.current;
      const currentGroups = current.scene_groups ?? [];
      const updated: RoutingSettings = {
        ...current,
        scene_groups: currentGroups.map((g) =>
          g.id === sceneId ? { ...g, builtin_domains: parsed } : g
        ),
      };
      try {
        const saved = await saveRoutingSettings(updated);
        commitRouting(saved);
        if (mountedRef.current) {
          setEditingId((cur) => (cur === sceneId ? null : cur));
          toast.show({
            message: latestConnectedRef.current
              ? t("settings.restartNeededHint")
              : t("sceneRouting.savedToast"),
            tone: latestConnectedRef.current ? "warn" : "success",
          });
        }
      } catch (err) {
        if (mountedRef.current) {
          toast.error(String(err));
        }
      }
    });

  const handleAddScene = () => {
    const name = newName.trim();
    if (!name) return;
    void submitDraft(async () => {
      const current = latestRoutingRef.current;
      const currentGroups = current.scene_groups ?? [];
      const slug = `custom-${Date.now().toString(36)}`;
      const newGroup: SceneGroup = {
        id: `scene-${slug}`,
        name,
        enabled: true,
        preset: false,
        target_mode: "auto",
        target_node_id: null,
        target_group_id: null,
        builtin_domains: [],
      };
      const updated: RoutingSettings = {
        ...current,
        scene_groups: [...currentGroups, newGroup],
      };
      try {
        const saved = await saveRoutingSettings(updated);
        commitRouting(saved);
        if (mountedRef.current) {
          setNewName("");
          setAdding(false);
          toast.show({
            message: latestConnectedRef.current
              ? t("settings.restartNeededHint")
              : t("sceneRouting.savedToast"),
            tone: latestConnectedRef.current ? "warn" : "success",
          });
        }
      } catch (err) {
        if (mountedRef.current) {
          toast.error(String(err));
        }
      }
    });
  };

  const handleDeleteScene = (id: string) =>
    enqueueMutation(async () => {
      const current = latestRoutingRef.current;
      const currentGroups = current.scene_groups ?? [];
      const updated: RoutingSettings = {
        ...current,
        scene_groups: currentGroups.filter((g) => g.id !== id),
      };
      try {
        const saved = await saveRoutingSettings(updated);
        commitRouting(saved);
        if (mountedRef.current) {
          toast.show({
            message: latestConnectedRef.current
              ? t("settings.restartNeededHint")
              : t("sceneRouting.savedToast"),
            tone: latestConnectedRef.current ? "warn" : "success",
          });
        }
      } catch (err) {
        if (mountedRef.current) {
          toast.error(String(err));
        }
      }
    });

  const selectValueFor = (scene: SceneGroup): string => {
    if (scene.target_mode === "auto" && scene.target_group_id) return `group:${scene.target_group_id}`;
    if (scene.target_mode === "direct") return "direct";
    if (scene.target_mode === "block") return "block";
    if (scene.target_mode === "node" && scene.target_node_id) {
      return `node:${scene.target_node_id}`;
    }
    return "auto";
  };

  return (
    <div className="sketch-card p-4 md:p-5 space-y-3">
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-2.5 min-w-0">
          <span className="w-7 h-7 rounded-sketch-control border border-[color:var(--line)] bg-[color:var(--paper-muted)] flex items-center justify-center shrink-0 mt-0.5">
            <Layers className="w-3.5 h-3.5 text-foreground" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h3 className="text-xs font-semibold text-foreground">{t("sceneRouting.title")}</h3>
              <span
                className={`sketch-badge text-[10px] ${
                  enabled ? "sketch-badge-green" : "text-muted-foreground"
                }`}
              >
                {enabled ? t("sceneRouting.enabledBadge") : t("sceneRouting.disabledBadge")}
              </span>
            </div>
            <p className="text-[11px] text-muted-foreground leading-relaxed mt-0.5">
              {t("sceneRouting.desc")}
            </p>
          </div>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={enabled}
          aria-label={t("sceneRouting.title")}
          disabled={busy}
          onClick={() => void handleToggleMaster()}
          className="sketch-toggle shrink-0 disabled:opacity-60"
        />
      </div>

      {enabled && (
        <div className="space-y-3 pt-2 border-t border-dashed border-[color:var(--line)]">
          {isConnected && !supportsClashApi && (
            <div className="sketch-banner-warn p-2.5 text-[11px]">
              {t("sceneRouting.xrayHint")}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {groups.map((scene) => {
              const isEditing = editingId === scene.id;
              const displayName = getSceneDisplayName(scene, t);
              return (
                <div
                  key={scene.id}
                  className={`sketch-card-flat p-3 space-y-2.5 flex flex-col justify-between transition-opacity ${
                    scene.enabled ? "" : "opacity-65"
                  }`}
                >
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <button
                        type="button"
                        aria-pressed={scene.enabled}
                        onClick={() => void handleToggleSceneEnabled(scene.id)}
                        className="flex items-center gap-2 min-w-0 text-left"
                      >
                        <span
                          className={`w-4 h-4 rounded-sketch-control border flex items-center justify-center shrink-0 ${
                            scene.enabled
                              ? "border-[color:var(--accent-blue)] bg-[color:var(--accent-blue-wash)] text-[color:var(--accent-blue)]"
                              : "border-[color:var(--control-line)] text-transparent"
                          }`}
                        >
                          {scene.enabled && <Check className="w-3 h-3" />}
                        </span>
                        <span className="text-xs font-semibold text-foreground truncate">
                          {displayName}
                        </span>
                      </button>
                      {!scene.preset && (
                        <button
                          type="button"
                          onClick={() => setPendingDeleteScene(scene)}
                          className="p-1 text-muted-foreground hover:text-destructive"
                          title={t("common.delete")}
                          aria-label={t("common.delete")}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>

                    <select
                      aria-label={displayName}
                      value={selectValueFor(scene)}
                      disabled={!scene.enabled}
                      onChange={(e) => void handleTargetChange(scene.id, e.target.value)}
                      className="sketch-input w-full text-xs min-h-[34px] disabled:opacity-60 disabled:cursor-not-allowed"
                    >
                      <option value="auto">{t("sceneRouting.targetAuto")}</option>
                      <option value="direct">{t("rules.actionDirect")}</option>
                      <option value="block">{t("rules.actionBlock")}</option>
                      {policies.length > 0 && (
                        <optgroup label={t("policy.title")}>
                          {policies.map((g) => (
                            <option key={g.id} value={`group:${g.id}`}>{g.name}</option>
                          ))}
                        </optgroup>
                      )}
                      {nodes.map((n) => (
                        <option key={n.id} value={`node:${n.id}`}>
                          {n.name}
                        </option>
                      ))}
                    </select>
                  </div>

                  {isEditing ? (
                    <div className="space-y-1.5">
                      <textarea
                        aria-label={`${displayName} · ${t("sceneRouting.editDomains")}`}
                        disabled={busy}
                        value={domainDraft}
                        onChange={(e) => setDomainDraft(e.target.value)}
                        rows={3}
                        placeholder="openai.com, claude.ai"
                        className="sketch-input w-full text-[11px] font-mono p-2"
                      />
                      <div className="flex justify-end gap-1.5">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => setEditingId(null)}
                          className="sketch-btn text-[11px] px-2 py-1"
                        >
                          {t("common.cancel")}
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleSaveDomains(scene.id, domainDraft)}
                          className="sketch-btn sketch-btn-primary text-[11px] px-2 py-1"
                        >
                          {t("common.save")}
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                      <span className="truncate font-mono">
                        {t("sceneRouting.domainCount", { count: scene.builtin_domains.length })}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          setEditingId(scene.id);
                          setDomainDraft(scene.builtin_domains.join("\n"));
                        }}
                        className="underline underline-offset-2 hover:text-foreground shrink-0"
                      >
                        {t("sceneRouting.editDomains")}
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          {adding ? (
            <div className="flex items-center gap-2 pt-1">
              <input
                type="text"
                aria-label={t("sceneRouting.addCustomScene")}
                disabled={busy}
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.preventDefault();
                    void handleAddScene();
                  } else if (e.key === "Escape" && !isImeComposing(e)) {
                    e.preventDefault();
                    setNewName("");
                    setAdding(false);
                  }
                }}
                placeholder={t("sceneRouting.newScenePlaceholder")}
                className="sketch-input flex-1 text-xs px-3 py-1.5"
              />
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  setNewName("");
                  setAdding(false);
                }}
                className="sketch-btn text-xs px-2.5 py-1.5"
              >
                {t("common.cancel")}
              </button>
              <button
                type="button"
                disabled={busy || !newName.trim()}
                onClick={() => void handleAddScene()}
                className="sketch-btn sketch-btn-primary text-xs px-3 py-1.5 disabled:opacity-50"
              >
                {t("common.add")}
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setAdding(true)}
              className="sketch-btn text-xs gap-1.5 px-3 py-1.5"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>{t("sceneRouting.addCustomScene")}</span>
            </button>
          )}
        </div>
      )}

      <ConfirmSheet
        isOpen={pendingDeleteScene !== null}
        title={t("sceneRouting.deleteSceneTitle")}
        description={t("sceneRouting.deleteSceneConfirm", {
          name: pendingDeleteScene ? getSceneDisplayName(pendingDeleteScene, t) : "",
        })}
        confirmLabel={t("common.delete")}
        destructive
        onConfirm={() => {
          const target = pendingDeleteScene;
          setPendingDeleteScene(null);
          if (target) void handleDeleteScene(target.id);
        }}
        onCancel={() => setPendingDeleteScene(null)}
      />
    </div>
  );
};
