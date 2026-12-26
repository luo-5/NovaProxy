import { Component, ErrorInfo, ReactNode } from "react";
import { AlertTriangle, RefreshCw, Copy, Check } from "./icons/SketchIcons";
import i18n from "../i18n";
import { redactSensitiveText } from "../lib/diagnosticText";
import { logFrontendEvent } from "../lib/ipc";
import { writeClipboardText } from "../lib/clipboard";

interface Props {
  children: ReactNode;
  fallback?: ReactNode;
}

interface State {
  hasError: boolean;
  error: { name: string; message: string; stack: string } | null;
  componentStack: string | null;
  copied: boolean;
}

export class ErrorBoundary extends Component<Props, State> {
  private copyTimer: number | null = null;

  public state: State = {
    hasError: false,
    error: null,
    componentStack: null,
    copied: false,
  };

  public static getDerivedStateFromError(error: Error): State {
    return {
      hasError: true,
      error: {
        name: redactSensitiveText(error.name),
        message: redactSensitiveText(error.message),
        stack: redactSensitiveText(error.stack ?? ""),
      },
      componentStack: null,
      copied: false,
    };
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    const componentStack = redactSensitiveText(errorInfo.componentStack ?? "");
    const message = redactSensitiveText(error);
    console.error("Uncaught runtime error in React UI:", message, componentStack);
    void logFrontendEvent("error", "ErrorBoundary", componentStack ? `${message} | ${componentStack.trim()}` : message);
    this.setState({ componentStack });
  }

  public componentWillUnmount() {
    this.clearCopyTimer();
  }

  private clearCopyTimer() {
    if (this.copyTimer !== null) {
      window.clearTimeout(this.copyTimer);
      this.copyTimer = null;
    }
  }

  private handleCopy = async () => {
    const { error, componentStack } = this.state;
    const text = `[NovaProxy Error Report]\nError: ${error?.message}\nStack: ${error?.stack}\nComponent Stack: ${componentStack}`;
    try {
      await writeClipboardText(text);
      this.setState({ copied: true });
      this.clearCopyTimer();
      this.copyTimer = window.setTimeout(() => {
        this.copyTimer = null;
        this.setState({ copied: false });
      }, 2000);
    } catch {
      // Fallback
    }
  };

  private handleReload = () => {
    window.location.reload();
  };

  private handleReset = () => {
    this.clearCopyTimer();
    this.setState({
      hasError: false,
      error: null,
      componentStack: null,
      copied: false,
    });
  };

  public render() {
    if (this.state.hasError) {
      if (this.props.fallback) {
        return this.props.fallback;
      }

      return (
        <div className="sketch-paper flex h-screen w-screen flex-col items-center justify-center p-6 text-foreground">
          <div className="sketch-card w-full max-w-xl p-6">
            <div className="flex items-center gap-3 mb-4 text-[color:var(--sketch-red-ink)]">
              <div className="p-2.5 rounded-sketch-control border border-[color:var(--sketch-red)] bg-[color:var(--sketch-red-soft)]">
                <AlertTriangle className="h-6 w-6" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-lg font-bold text-foreground">
                  {i18n.t("errorBoundary.title")}
                </h2>
                <p className="text-xs text-muted-foreground">
                  {i18n.t("errorBoundary.subtitle")}
                </p>
              </div>
            </div>

            <div className="mb-4 rounded-sketch-control sketch-hatch-soft border border-ink/40 p-3 font-mono text-xs text-[color:var(--sketch-red-ink)] overflow-x-auto max-h-48 select-text">
              <p className="font-bold">{this.state.error && `${this.state.error.name}: ${this.state.error.message}`}</p>
              {this.state.componentStack && (
                <pre className="mt-2 text-[11px] text-muted-foreground whitespace-pre-wrap">
                  {this.state.componentStack}
                </pre>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
              <button
                type="button"
                onClick={this.handleCopy}
                className="sketch-btn text-xs"
              >
                {this.state.copied ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-sketch-green" aria-hidden="true" />
                    <span>{i18n.t("errorBoundary.copied")}</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{i18n.t("errorBoundary.copyReport")}</span>
                  </>
                )}
              </button>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={this.handleReset}
                  className="sketch-btn text-xs"
                >
                  {i18n.t("errorBoundary.tryAgain")}
                </button>
                <button
                  type="button"
                  onClick={this.handleReload}
                  className="sketch-btn sketch-btn-primary text-xs"
                >
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{i18n.t("errorBoundary.reloadApp")}</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
