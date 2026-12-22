import React, { Component, ErrorInfo, ReactNode, Suspense, useState } from "react";
import { AlertTriangle, Loader2, RefreshCw, X } from "lucide-react";
import i18n from "../i18n";
import { logFrontendEvent } from "../lib/ipc";

interface BoundaryProps {
  children: ReactNode;
  onClose?: () => void;
  onRetry?: () => void;
}

interface BoundaryState {
  hasError: boolean;
  error: Error | null;
}

class ModalErrorBoundary extends Component<BoundaryProps, BoundaryState> {
  public state: BoundaryState = { hasError: false, error: null };

  public static getDerivedStateFromError(error: Error): BoundaryState {
    return { hasError: true, error };
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error("Lazy modal failed to load or render:", error, errorInfo);
    void logFrontendEvent(
      "error",
      "LazyModalBoundary",
      `${error.name}: ${error.message}`
    );
  }

  private handleRetry = () => {
    this.setState({ hasError: false, error: null });
    this.props.onRetry?.();
  };

  public render() {
    if (this.state.hasError) {
      return (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-sm p-4">
          <div className="w-full max-w-md rounded-2xl border border-red-500/30 bg-card p-5 shadow-2xl space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5 text-red-500">
                <AlertTriangle className="w-5 h-5 shrink-0" />
                <h3 className="text-sm font-semibold text-foreground">
                  {i18n.t("errorBoundary.title")}
                </h3>
              </div>
              {this.props.onClose && (
                <button
                  type="button"
                  onClick={this.props.onClose}
                  className="p-1 rounded-lg text-muted-foreground hover:text-foreground hover:bg-secondary/60"
                  aria-label={i18n.t("common.close")}
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>
            <p className="text-xs text-muted-foreground break-words">
              {this.state.error?.message || i18n.t("errorBoundary.subtitle")}
            </p>
            <div className="flex items-center justify-end gap-2">
              {this.props.onClose && (
                <button
                  type="button"
                  onClick={this.props.onClose}
                  className="px-3 py-1.5 rounded-lg border border-border text-xs font-medium hover:bg-accent"
                >
                  {i18n.t("common.close")}
                </button>
              )}
              <button
                type="button"
                onClick={this.handleRetry}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-primary text-primary-foreground text-xs font-semibold hover:bg-primary/90"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>{i18n.t("errorBoundary.tryAgain")}</span>
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export const LazyModalBoundary: React.FC<{
  children: ReactNode;
  onClose?: () => void;
}> = ({ children, onClose }) => {
  const [attempt, setAttempt] = useState(0);
  return (
    <ModalErrorBoundary
      key={attempt}
      onClose={onClose}
      onRetry={() => setAttempt((n) => n + 1)}
    >
      <Suspense
        fallback={
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/35 backdrop-blur-[2px]">
            <div className="rounded-xl bg-card border border-border px-4 py-3 shadow-lg flex items-center gap-2 text-xs text-muted-foreground">
              <Loader2 className="w-4 h-4 animate-spin text-primary" />
              <span>{i18n.t("common.loading")}</span>
            </div>
          </div>
        }
      >
        {children}
      </Suspense>
    </ModalErrorBoundary>
  );
};
