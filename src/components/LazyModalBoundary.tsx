import React, { Component, ErrorInfo, ReactNode, Suspense, useState } from "react";
import { AlertTriangle, Loader2, RefreshCw, X } from "./icons/SketchIcons";
import i18n from "../i18n";
import { redactSensitiveText } from "../lib/diagnosticText";
import { logFrontendEvent } from "../lib/ipc";

interface BoundaryProps {
  children: ReactNode;
  onClose?: () => void;
  onRetry?: () => void;
}

interface BoundaryState {
  hasError: boolean;
  error: string | null;
}

class ModalErrorBoundary extends Component<BoundaryProps, BoundaryState> {
  public state: BoundaryState = { hasError: false, error: null };

  public static getDerivedStateFromError(error: Error): BoundaryState {
    return { hasError: true, error: redactSensitiveText(error.message) };
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    const message = redactSensitiveText(error);
    console.error("Lazy modal failed to load or render:", message, redactSensitiveText(errorInfo.componentStack ?? ""));
    void logFrontendEvent("error", "LazyModalBoundary", message);
  }

  private handleRetry = () => {
    this.setState({ hasError: false, error: null });
    this.props.onRetry?.();
  };

  public render() {
    if (this.state.hasError) {
      return (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[color:var(--sketch-backdrop)] p-4">
          <div className="sketch-card w-full max-w-md p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5 text-[color:var(--sketch-red-ink)]">
                <AlertTriangle className="w-5 h-5 shrink-0" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-foreground">
                  {i18n.t("errorBoundary.title")}
                </h3>
              </div>
              {this.props.onClose && (
                <button
                  type="button"
                  onClick={this.props.onClose}
                  className="p-1 rounded-sketch-control text-muted-foreground hover:text-foreground hover:bg-secondary/60"
                  aria-label={i18n.t("common.close")}
                >
                  <X className="w-4 h-4" aria-hidden="true" />
                </button>
              )}
            </div>
            <p className="text-xs text-muted-foreground break-words">
              {this.state.error || i18n.t("errorBoundary.subtitle")}
            </p>
            <div className="flex items-center justify-end gap-2">
              {this.props.onClose && (
                <button
                  type="button"
                  onClick={this.props.onClose}
                  className="sketch-btn text-xs"
                >
                  {i18n.t("common.close")}
                </button>
              )}
              <button
                type="button"
                onClick={this.handleRetry}
                className="sketch-btn sketch-btn-primary text-xs"
              >
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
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
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-[color:var(--sketch-backdrop)]">
            <div className="sketch-card-flat px-4 py-3 flex items-center gap-2 text-xs text-foreground">
              <Loader2 className="w-4 h-4 animate-spin text-primary" aria-hidden="true" />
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
