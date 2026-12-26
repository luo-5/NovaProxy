import { lazy } from "react";
import {
  Plus, QrCode, Copy, Trash2, CheckSquare, Pencil, FileUp, Clipboard, Crosshair,
  Image as ImageIcon,
} from "../../components/icons/SketchIcons";
import { useAppStore } from "../../stores/appStore";
import { ConfirmSheet, MobileSheet } from "../../components/MobileSheet";
import { LazyModalBoundary } from "../../components/LazyModalBoundary";
import { SkinIcon } from "../../components/SkinDecor";
import { MOONLIT_ASSETS } from "../../lib/skinAssets";
import type { ProxiesState } from "./useProxies";

const PolicyGroupSheet = lazy(() => import("../../components/PolicyGroupSheet"));
const AddNodeModal = lazy(() =>
  import("../../components/AddNodeModal").then((m) => ({ default: m.AddNodeModal }))
);
const QrCodeModal = lazy(() =>
  import("../../components/QrCodeModal").then((m) => ({ default: m.QrCodeModal }))
);
const NodeExitCheckModal = lazy(() =>
  import("../../components/NodeExitCheckModal").then((m) => ({ default: m.NodeExitCheckModal }))
);

export function NodeSheets({ state }: { state: ProxiesState }) {
  const {
    t, setActiveNode, exitCheckEnabled, nodes, subscriptions, managingGroups,
    setManagingGroups, selectedIds, setSelectedIds, setMobileBatchMode, isAddOpen,
    setIsAddOpen, isQuickImportOpen, setIsQuickImportOpen, actionNode, setActionNode,
    pendingDeleteNode, setPendingDeleteNode, batchDeleteOpen, setBatchDeleteOpen, editNode,
    setEditNode, qrNode, setQrNode, exitCheckNode, setExitCheckNode, fileInputRef,
    fetchAll, showToast, handleImportClipboard, handleScanMobileQr,
    handlePickMobileQrImage, copyShareLink, executeDeleteNode, executeBatchDelete,
  } = state;
  return (
    <>
      {/* Mobile Quick Import Bottom Sheet */}
      <MobileSheet
        isOpen={isQuickImportOpen}
        onClose={() => setIsQuickImportOpen(false)}
        title={t("proxies.quickImportTitle")}
        size="sm"
        bodyClassName="p-2.5"
      >
        <div className="space-y-1.5">
          <button
            type="button"
            onClick={handleImportClipboard}
            className="w-full min-h-[52px] px-3.5 py-2.5 rounded-sketch-control flex items-center gap-3 text-left hover:bg-secondary/70 active:bg-secondary transition-colors"
          >
            <span className="w-9 h-9 rounded-sketch-control border border-ink/30 bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] flex items-center justify-center shrink-0">
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.clipboardImport}
                fallback={<Clipboard className="w-4 h-4" />}
                className="h-4 w-4"
              />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block text-xs font-semibold text-foreground">
                {t("proxies.importFromClipboard")}
              </span>
              <span className="block text-[11px] text-muted-foreground truncate">
                {t("proxies.importFromClipboardDesc")}
              </span>
            </span>
          </button>

          <button
            type="button"
            onClick={handleScanMobileQr}
            className="w-full min-h-[52px] px-3.5 py-2.5 rounded-sketch-control flex items-center gap-3 text-left hover:bg-secondary/70 active:bg-secondary transition-colors"
          >
            <span className="w-9 h-9 rounded-sketch-control border border-ink/30 bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] flex items-center justify-center shrink-0">
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.scanQr}
                fallback={<QrCode className="w-4 h-4" />}
                className="h-4 w-4"
              />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block text-xs font-semibold text-foreground">
                {t("proxies.scanQrImport")}
              </span>
              <span className="block text-[11px] text-muted-foreground truncate">
                {t("proxies.scanQrImportDesc")}
              </span>
            </span>
          </button>

          <button
            type="button"
            onClick={handlePickMobileQrImage}
            className="w-full min-h-[52px] px-3.5 py-2.5 rounded-sketch-control flex items-center gap-3 text-left hover:bg-secondary/70 active:bg-secondary transition-colors"
          >
            <span className="w-9 h-9 rounded-sketch-control border border-ink/30 bg-[color:var(--sketch-blue-soft)] text-[color:var(--sketch-blue-ink)] flex items-center justify-center shrink-0">
              <ImageIcon className="w-4 h-4" />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block text-xs font-semibold text-foreground">
                {t("proxies.pickQrImageImport")}
              </span>
              <span className="block text-[11px] text-muted-foreground truncate">
                {t("proxies.pickQrImageImportDesc")}
              </span>
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              setIsQuickImportOpen(false);
              setIsAddOpen(true);
            }}
            className="w-full min-h-[52px] px-3.5 py-2.5 rounded-sketch-control flex items-center gap-3 text-left hover:bg-secondary/70 active:bg-secondary transition-colors"
          >
            <span className="w-9 h-9 rounded-sketch-control border border-ink/30 bg-[color:var(--sketch-green-soft)] text-[color:var(--sketch-green-ink)] flex items-center justify-center shrink-0">
                          <SkinIcon
              asset={MOONLIT_ASSETS.actions.add}
              fallback={<Plus className="w-4 h-4" />}
              className="h-4 w-4"
            />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block text-xs font-semibold text-foreground">
                {t("proxies.manualOrLink")}
              </span>
              <span className="block text-[11px] text-muted-foreground truncate">
                {t("proxies.manualOrLinkDesc")}
              </span>
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              setIsQuickImportOpen(false);
              fileInputRef.current?.click();
            }}
            className="w-full min-h-[52px] px-3.5 py-2.5 rounded-sketch-control flex items-center gap-3 text-left hover:bg-secondary/70 active:bg-secondary transition-colors"
          >
            <span className="w-9 h-9 rounded-sketch-control border border-ink/30 bg-[color:var(--sketch-amber-soft)] text-[color:var(--sketch-amber-ink)] flex items-center justify-center shrink-0">
              <FileUp className="w-4 h-4" />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block text-xs font-semibold text-foreground">
                {t("subscriptions.importLocalFile")}
              </span>
              <span className="block text-[11px] text-muted-foreground truncate">
                {t("proxies.importLocalFileDesc")}
              </span>
            </span>
          </button>
        </div>
      </MobileSheet>

      {/* Mobile Node Action Bottom Sheet */}
      <MobileSheet
        isOpen={Boolean(actionNode)}
        onClose={() => setActionNode(null)}
        title={actionNode?.name ?? t("proxies.moreActions")}
        subtitle={actionNode ? `${actionNode.server}:${actionNode.port}` : undefined}
        size="sm"
        bodyClassName="p-2.5"
      >
        {actionNode && (
          <div className="space-y-1">
            <button
              type="button"
              onClick={() => {
                const target = actionNode;
                setActionNode(null);
                setEditNode(target);
              }}
              className="w-full min-h-[46px] px-3.5 rounded-sketch-control flex items-center gap-3 text-xs font-medium text-foreground hover:bg-secondary/70 active:bg-secondary transition-colors"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.edit}
                fallback={<Pencil className="w-4 h-4 text-muted-foreground" />}
                className="h-4 w-4"
              />
              <span>{t("proxies.editNode")}</span>
            </button>

            {exitCheckEnabled && (
              <button
                type="button"
                onClick={() => {
                  const target = actionNode;
                  setActionNode(null);
                  setExitCheckNode(target);
                }}
                className="w-full min-h-[46px] px-3.5 rounded-sketch-control flex items-center gap-3 text-xs font-medium text-foreground hover:bg-secondary/70 active:bg-secondary transition-colors"
              >
                <Crosshair className="w-4 h-4 text-muted-foreground" />
                <span>{t("exitCheck.actionBtn")}</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => {
                const target = actionNode;
                setActionNode(null);
                setQrNode(target);
              }}
              className="w-full min-h-[46px] px-3.5 rounded-sketch-control flex items-center gap-3 text-xs font-medium text-foreground hover:bg-secondary/70 active:bg-secondary transition-colors"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.showQr}
                fallback={<QrCode className="w-4 h-4 text-muted-foreground" />}
                className="h-4 w-4"
              />
              <span>{t("proxies.showQr")}</span>
            </button>

            <button
              type="button"
              onClick={() => {
                const target = actionNode;
                setActionNode(null);
                void copyShareLink(target);
              }}
              className="w-full min-h-[46px] px-3.5 rounded-sketch-control flex items-center gap-3 text-xs font-medium text-foreground hover:bg-secondary/70 active:bg-secondary transition-colors"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.copy}
                fallback={<Copy className="w-4 h-4 text-muted-foreground" />}
                className="h-4 w-4"
              />
              <span>{t("proxies.copyLink")}</span>
            </button>

            <button
              type="button"
              onClick={() => {
                const target = actionNode;
                setActionNode(null);
                setMobileBatchMode(true);
                setSelectedIds(new Set([target.id]));
              }}
              className="w-full min-h-[46px] px-3.5 rounded-sketch-control flex items-center gap-3 text-xs font-medium text-foreground hover:bg-secondary/70 active:bg-secondary transition-colors"
            >
              <CheckSquare className="w-4 h-4 text-muted-foreground" />
              <span>{t("proxies.batchManage")}</span>
            </button>

            <div className="sketch-divider my-1" />

            <button
              type="button"
              onClick={() => {
                const target = actionNode;
                setActionNode(null);
                setPendingDeleteNode(target);
              }}
              className="w-full min-h-[46px] px-3.5 rounded-sketch-control flex items-center gap-3 text-xs font-medium text-destructive hover:bg-destructive/10 active:bg-destructive/15 transition-colors"
            >
              <SkinIcon
                asset={MOONLIT_ASSETS.actions.delete}
                fallback={<Trash2 className="w-4 h-4" />}
                className="h-4 w-4"
              />
              <span>{t("proxies.deleteNode")}</span>
            </button>
          </div>
        )}
      </MobileSheet>

      {/* Single Node Delete Confirm Sheet */}
      <ConfirmSheet
        isOpen={Boolean(pendingDeleteNode)}
        title={t("proxies.deleteNodeTitle")}
        description={
          pendingDeleteNode
            ? `${t("proxies.deleteConfirm")} (${pendingDeleteNode.name})`
            : t("proxies.deleteConfirm")
        }
        confirmLabel={t("common.delete")}
        destructive
        onCancel={() => setPendingDeleteNode(null)}
        onConfirm={async () => {
          if (pendingDeleteNode) {
            await executeDeleteNode(pendingDeleteNode.id);
          }
        }}
      />

      {/* Batch Delete Confirm Sheet */}
      <ConfirmSheet
        isOpen={batchDeleteOpen}
        title={t("proxies.batchDeleteTitle")}
        description={t("proxies.batchDeleteConfirm", { count: selectedIds.size })}
        confirmLabel={t("proxies.deleteBatch")}
        destructive
        onCancel={() => setBatchDeleteOpen(false)}
        onConfirm={executeBatchDelete}
      />

      {managingGroups && (
        <LazyModalBoundary onClose={() => setManagingGroups(false)}>
          <PolicyGroupSheet
            nodes={nodes}
            subscriptions={subscriptions}
            onClose={() => setManagingGroups(false)}
            onChange={() => void fetchAll()}
          />
        </LazyModalBoundary>
      )}

      {/* Add / Edit Node Modal (lazy-loaded on first open) */}
      {(isAddOpen || Boolean(editNode)) && (
        <LazyModalBoundary
          onClose={() => {
            setIsAddOpen(false);
            setEditNode(null);
          }}
        >
          <AddNodeModal
            isOpen={isAddOpen || Boolean(editNode)}
            editNode={editNode}
            existingNodes={nodes}
            onClose={() => {
              setIsAddOpen(false);
              setEditNode(null);
            }}
            onSuccess={(savedNode) => {
              const wasEdit = Boolean(editNode);
              const latestActive = useAppStore.getState().activeNode;
              if (wasEdit && savedNode && latestActive?.id === savedNode.id) {
                setActiveNode(savedNode);
              }
              fetchAll();
              showToast(wasEdit ? t("proxies.nodeUpdated") : t("common.success"));
            }}
          />
        </LazyModalBoundary>
      )}

      {/* QR Code Modal (lazy-loaded on first open) */}
      {Boolean(qrNode) && (
        <LazyModalBoundary onClose={() => setQrNode(null)}>
          <QrCodeModal
            node={qrNode}
            isOpen={Boolean(qrNode)}
            onClose={() => setQrNode(null)}
          />
        </LazyModalBoundary>
      )}

      {/* Opt-in Node Exit Health Check Modal (lazy-loaded) */}
      {Boolean(exitCheckNode) && (
        <LazyModalBoundary onClose={() => setExitCheckNode(null)}>
          <NodeExitCheckModal
            node={exitCheckNode}
            isOpen={Boolean(exitCheckNode)}
            onClose={() => setExitCheckNode(null)}
          />
        </LazyModalBoundary>
      )}
    </>
  );
}
