import React, { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { Plus, Trash2, Check, Layers } from "./icons/SketchIcons";
import {
  getDefaultSceneGroups,
  listNodes,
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
  const [nodes, setNodes] = useState<ProxyNode[]>([]);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [domainDraft, setDomainDraft] = useState<string>("");
  const [newName, setNewName] = useState<string>("");
  const [adding, setAdding] = useState<boolean>(false);
  const [pendingDeleteScene, setPendingDeleteScene] = useState<SceneGroup | null>(null);

  const enabled = routingSettings.scene_routing_enabled;
  const groups = routingSettings.scene_groups ?? [];

  useEffect(() => {
    if (!enabled) return;
    listNodes()
      .then(setNodes)
      .catch(() => {});
  }, [enabled]);

  const handleToggleMaster = async () => {
    const nextEnabled = !enabled;
    let nextGroups = groups;
    if (nextEnabled && nextGroups.length === 0) {
      nextGroups = await getDefaultSceneGroups().catch(() => []);
    }
    const updated: RoutingSettings = {
      ...routingSettings,
      scene_routing_enabled: nextEnabled,
      scene_groups: nextGroups,
    };
    try {
      const saved = await saveRoutingSettings(updated);
      onChange(saved);
      toast.show({
        message: isConnected ? t("settings.restartNeededHint") : t("sceneRouting.savedToast"),
        tone: isConnected ? "warn" : "success",
      });
    } catch (err) {
      toast.error(String(err));
    }
  };

  const handleToggleSceneEnabled = async (scene: SceneGroup) => {
    const updated: RoutingSettings = {
      ...routingSettings,
      scene_groups: groups.map((g) => (g.id === scene.id ? { ...g, enabled: !g.enabled } : g)),
    };
    try {
      const saved = await saveRoutingSettings(updated);
      onChange(saved);
      toast.show({
        message: isConnected ? t("settings.restartNeededHint") : t("sceneRouting.savedToast"),
        tone: isConnected ? "warn" : "success",
      });
    } catch (err) {
      toast.error(String(err));
    }
  };

  const handleTargetChange = async (scene: SceneGroup, rawVal: string) => {
    let targetMode: SceneTargetMode = "auto";
    let targetNodeId: string | null = null;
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
      const res = await switchSceneGroupTarget(scene.id, targetMode, targetNodeId);
      onChange({
        ...routingSettings,
        scene_groups: groups.map((g) =>
          g.id === scene.id
            ? { ...g, target_mode: targetMode, target_node_id: targetNodeId }
            : g
        ),
      });
      if (res.hot_switched) {
        toast.success(t("sceneRouting.hotSwitchedToast", { target: res.target_label }));
      } else if (res.requires_restart) {
        toast.show({ message: t("settings.restartNeededHint"), tone: "warn" });
      } else {
        toast.success(t("sceneRouting.savedToast"));
      }
    } catch (err) {
      toast.error(String(err));
    }
  };

  const handleSaveDomains = async (scene: SceneGroup) => {
    const parsed = domainDraft
      .split(/[\n,;]+/)
      .map((s) => s.trim().replace(/^\.+/, "").toLowerCase())
      .filter(Boolean);
    const updated: RoutingSettings = {
      ...routingSettings,
      scene_groups: groups.map((g) =>
        g.id === scene.id ? { ...g, builtin_domains: parsed } : g
      ),
    };
    try {
      const saved = await saveRoutingSettings(updated);
      onChange(saved);
      setEditingId(null);
      toast.show({
        message: isConnected ? t("settings.restartNeededHint") : t("sceneRouting.savedToast"),
        tone: isConnected ? "warn" : "success",
      });
    } catch (err) {
      toast.error(String(err));
    }
  };

  const handleAddScene = async () => {
    const name = newName.trim();
    if (!name) return;
    const slug = `custom-${Date.now().toString(36)}`;
    const newGroup: SceneGroup = {
      id: `scene-${slug}`,
      name,
      enabled: true,
      preset: false,
      target_mode: "auto",
      target_node_id: null,
      builtin_domains: [],
    };
    const updated: RoutingSettings = {
      ...routingSettings,
      scene_groups: [...groups, newGroup],
    };
    try {
      const saved = await saveRoutingSettings(updated);
      onChange(saved);
      setNewName("");
      setAdding(false);
      toast.show({
        message: isConnected ? t("settings.restartNeededHint") : t("sceneRouting.savedToast"),
        tone: isConnected ? "warn" : "success",
      });
    } catch (err) {
      toast.error(String(err));
    }
  };

  const handleDeleteScene = async (id: string) => {
    const updated: RoutingSettings = {
      ...routingSettings,
      scene_groups: groups.filter((g) => g.id !== id),
    };
    try {
      const saved = await saveRoutingSettings(updated);
      onChange(saved);
      toast.show({
        message: isConnected ? t("settings.restartNeededHint") : t("sceneRouting.savedToast"),
        tone: isConnected ? "warn" : "success",
      });
    } catch (err) {
      toast.error(String(err));
    }
  };

  const selectValueFor = (scene: SceneGroup): string => {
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
          onClick={() => void handleToggleMaster()}
          className="sketch-toggle shrink-0"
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
                        onClick={() => void handleToggleSceneEnabled(scene)}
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
                      value={selectValueFor(scene)}
                      disabled={!scene.enabled}
                      onChange={(e) => void handleTargetChange(scene, e.target.value)}
                      className="sketch-input w-full text-xs min-h-[34px] disabled:opacity-60 disabled:cursor-not-allowed"
                    >
                      <option value="auto">{t("sceneRouting.targetAuto")}</option>
                      <option value="direct">{t("rules.actionDirect")}</option>
                      <option value="block">{t("rules.actionBlock")}</option>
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
                        value={domainDraft}
                        onChange={(e) => setDomainDraft(e.target.value)}
                        rows={3}
                        placeholder="openai.com, claude.ai"
                        className="sketch-input w-full text-[11px] font-mono p-2"
                      />
                      <div className="flex justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => setEditingId(null)}
                          className="sketch-btn text-[11px] px-2 py-1"
                        >
                          {t("common.cancel")}
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleSaveDomains(scene)}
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
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isImeComposing(e)) {
                    e.preventDefault();
                    void handleAddScene();
                  } else if (e.key === "Escape") {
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
                disabled={!newName.trim()}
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
