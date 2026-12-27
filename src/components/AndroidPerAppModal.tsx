import React, { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Check, Loader2, Search, Shield } from "./icons/SketchIcons";
import { MobileSheet } from "./MobileSheet";
import {
  listAndroidInstalledApps,
  type AndroidInstalledApp,
  type AndroidProxyAppMode,
} from "../lib/ipc";

export interface AndroidPerAppModalProps {
  isOpen: boolean;
  onClose: () => void;
  initialMode: AndroidProxyAppMode;
  initialPackages: string[];
  onSave: (mode: AndroidProxyAppMode, packages: string[]) => Promise<void>;
}

export const AndroidPerAppModal: React.FC<AndroidPerAppModalProps> = ({
  isOpen,
  onClose,
  initialMode,
  initialPackages,
  onSave,
}) => {
  const { t } = useTranslation();
  const [mode, setMode] = useState<AndroidProxyAppMode>(initialMode);
  const [selected, setSelected] = useState<Set<string>>(() => new Set(initialPackages));
  const [apps, setApps] = useState<AndroidInstalledApp[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [search, setSearch] = useState<string>("");
  const [showSystem, setShowSystem] = useState<boolean>(false);
  const [saving, setSaving] = useState<boolean>(false);
  const initialSnapshotRef = useRef({ initialMode, initialPackages });
  initialSnapshotRef.current = { initialMode, initialPackages };

  useEffect(() => {
    if (!isOpen) return;
    const { initialMode: snapMode, initialPackages: snapPackages } = initialSnapshotRef.current;
    setMode(snapMode);
    setSelected(new Set(snapPackages));
    setSearch("");
    setLoadError(null);
    let active = true;
    setLoading(true);
    listAndroidInstalledApps()
      .then((list) => {
        if (active) setApps(list);
      })
      .catch((err) => {
        if (active) setLoadError(String(err));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [isOpen]);

  const filteredApps = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = apps.filter((app) => {
      if (!showSystem && app.isSystem && !selected.has(app.packageName)) {
        return false;
      }
      if (!q) return true;
      return (
        app.label.toLowerCase().includes(q) ||
        app.packageName.toLowerCase().includes(q)
      );
    });
    return [...list].sort((a, b) => {
      const aSel = selected.has(a.packageName);
      const bSel = selected.has(b.packageName);
      if (aSel !== bSel) return aSel ? -1 : 1;
      if (a.isSystem !== b.isSystem) return a.isSystem ? 1 : -1;
      return a.label.localeCompare(b.label);
    });
  }, [apps, search, showSystem, selected]);

  const togglePackage = (pkg: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(pkg)) next.delete(pkg);
      else next.add(pkg);
      return next;
    });
  };

  const handleSelectAllVisible = () => {
    setSelected((prev) => {
      const next = new Set(prev);
      for (const app of filteredApps) {
        next.add(app.packageName);
      }
      return next;
    });
  };

  const handleClearSelected = () => {
    setSelected(new Set());
  };

  const handleSave = async () => {
    if (saving) return;
    setSaving(true);
    try {
      await onSave(mode, Array.from(selected).sort());
      onClose();
    } catch {
      // The settings page reports the error. Keep the selection available for retry.
    } finally {
      setSaving(false);
    }
  };

  const modes: Array<{ key: AndroidProxyAppMode; label: string }> = [
    { key: "all", label: t("settings.perAppModeAll") },
    { key: "bypass", label: t("settings.perAppModeBypass") },
    { key: "only", label: t("settings.perAppModeOnly") },
  ];

  return (
    <MobileSheet
      isOpen={isOpen}
      dismissDisabled={saving}
      onClose={onClose}
      title={t("settings.perAppTitle")}
      subtitle={t("settings.perAppSelectedCount", { count: selected.size })}
      icon={
        <span className="w-7 h-7 rounded-sketch-control border border-primary/40 bg-primary/10 text-primary flex items-center justify-center">
          <Shield className="w-4 h-4" aria-hidden="true" />
        </span>
      }
      size="lg"
      fullHeightOnMobile
      bodyClassName="flex flex-col gap-3 min-h-0"
      footer={
        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            disabled={saving}
            onClick={onClose}
            className="sketch-btn min-h-[44px] md:min-h-[36px] text-xs disabled:opacity-50"
          >
            {t("common.cancel")}
          </button>
          <button
            type="button"
            disabled={saving}
            onClick={() => void handleSave()}
            className="sketch-btn sketch-btn-primary min-h-[44px] md:min-h-[36px] text-xs disabled:opacity-50"
          >
            {saving ? t("common.saving") : t("common.save")}
          </button>
        </div>
      }
    >
      {/* Mode selector */}
      <div className="grid grid-cols-3 gap-1.5" role="radiogroup" aria-label={t("settings.perAppTitle")}>
        {modes.map((m) => (
          <button
            key={m.key}
            type="button"
            role="radio"
            aria-checked={mode === m.key}
            onClick={() => setMode(m.key)}
            className={`sketch-btn min-h-[38px] text-[11px] font-medium px-2 ${
              mode === m.key ? "sketch-btn-primary" : "text-muted-foreground"
            }`}
          >
            {m.label}
          </button>
        ))}
      </div>

      {mode === "only" && selected.size === 0 && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-[2px] border border-[color:var(--sketch-amber)] bg-[color:var(--sketch-amber-soft)] px-2.5 py-2 text-[11px] text-[color:var(--sketch-amber-ink)]"
        >
          <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
          <span>{t("settings.perAppOnlyEmptyWarn")}</span>
        </div>
      )}

      {mode !== "all" && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative flex-1 min-w-[150px]">
              <Search
                className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("settings.perAppSearchPlaceholder")}
                className="sketch-input w-full pl-8 pr-3 py-1.5 text-xs"
              />
            </div>
            <label className="inline-flex shrink-0 whitespace-nowrap items-center gap-1.5 text-[11px] text-muted-foreground select-none cursor-pointer">
              <input
                type="checkbox"
                checked={showSystem}
                onChange={(e) => setShowSystem(e.target.checked)}
                className="accent-primary"
              />
              <span>{t("settings.perAppShowSystem")}</span>
            </label>
          </div>

          <div className="flex items-center justify-between gap-2 text-[11px]">
            <span className="text-muted-foreground font-mono tabular-nums">
              {t("settings.perAppSelectedCount", { count: selected.size })}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleSelectAllVisible}
                disabled={filteredApps.length === 0}
                className="sketch-btn sketch-btn-ghost px-2 py-1 text-[11px] disabled:opacity-40"
              >
                {t("settings.perAppSelectVisible")}
              </button>
              <button
                type="button"
                onClick={handleClearSelected}
                disabled={selected.size === 0}
                className="sketch-btn sketch-btn-ghost px-2 py-1 text-[11px] text-muted-foreground disabled:opacity-40"
              >
                {t("settings.perAppClear")}
              </button>
            </div>
          </div>

          <div className="flex-1 min-h-[220px] max-h-[52dvh] overflow-y-auto border border-ink/20 rounded-sketch-control divide-y divide-ink/10 bg-background/60">
            {loading ? (
              <div className="flex items-center justify-center gap-2 py-10 text-xs text-muted-foreground">
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                <span>{t("common.loading")}</span>
              </div>
            ) : loadError ? (
              <div className="p-4 text-xs text-destructive break-words">{loadError}</div>
            ) : filteredApps.length === 0 ? (
              <div className="py-10 text-center text-xs text-muted-foreground">
                {t("settings.perAppEmpty")}
              </div>
            ) : (
              filteredApps.map((app) => {
                const checked = selected.has(app.packageName);
                return (
                  <button
                    key={app.packageName}
                    type="button"
                    onClick={() => togglePackage(app.packageName)}
                    className={`w-full flex items-center justify-between gap-3 px-3 py-2.5 text-left transition-colors ${
                      checked ? "bg-primary/10" : "hover:bg-secondary/50"
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="truncate text-xs font-medium text-foreground">
                          {app.label}
                        </span>
                        {app.isSystem && (
                          <span className="sketch-badge text-[9px] shrink-0 text-muted-foreground">
                            {t("settings.perAppSystemBadge")}
                          </span>
                        )}
                      </div>
                      <span className="block truncate font-mono text-[10px] text-muted-foreground">
                        {app.packageName}
                      </span>
                    </div>
                    <span
                      className={`w-5 h-5 shrink-0 rounded-[2px] border flex items-center justify-center ${
                        checked
                          ? "border-primary bg-primary text-primary-foreground"
                          : "border-ink/35 bg-background"
                      }`}
                    >
                      {checked && <Check className="w-3.5 h-3.5" aria-hidden="true" />}
                    </span>
                  </button>
                );
              })
            )}
          </div>
        </>
      )}

      {mode === "all" && (
        <p className="text-xs text-muted-foreground leading-relaxed py-2">
          {t("settings.perAppAllHint")}
        </p>
      )}
    </MobileSheet>
  );
};
