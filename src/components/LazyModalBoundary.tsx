import React, { Component, ErrorInfo, ReactNode, Suspense, useState } from "react";
import { AlertTriangle, Loader2, RefreshCw } from "./icons/SketchIcons";
import i18n from "../i18n";
import { MobileSheet } from "./MobileSheet";
import { redactSensitiveText } from "../lib/diagnosticText";
import { logFrontendEvent } from "../lib/ipc";

interface BoundaryProps {
  children: ReactNode;
  onClose: () => void;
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
        <MobileSheet
          isOpen
          onClose={this.props.onClose}
          title={i18n.t("errorBoundary.title")}
          icon={<AlertTriangle className="w-5 h-5 text-destructive" aria-hidden="true" />}
          footer={
            <div className="flex items-center justify-end gap-2">
              <button type="button" onClick={this.props.onClose} className="sketch-btn text-xs">
                {i18n.t("common.close")}
              </button>
              <button
                type="button"
                onClick={this.handleRetry}
                className="sketch-btn sketch-btn-primary text-xs"
              >
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{i18n.t("errorBoundary.tryAgain")}</span>
              </button>
            </div>
          }
        >
          <p role="alert" className="text-xs text-muted-foreground break-words">
            {this.state.error || i18n.t("errorBoundary.subtitle")}
          </p>
        </MobileSheet>
      );
    }
    return this.props.children;
  }
}

export const LazyModalBoundary: React.FC<{
  children: ReactNode;
  onClose: () => void;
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
          <MobileSheet
            isOpen
            onClose={onClose}
            title={i18n.t("common.loading")}
            icon={<Loader2 className="w-4 h-4 animate-spin text-primary" aria-hidden="true" />}
            size="sm"
            bodyClassName="p-0"
          >
            {null}
          </MobileSheet>
        }
      >
        {children}
      </Suspense>
    </ModalErrorBoundary>
  );
};
