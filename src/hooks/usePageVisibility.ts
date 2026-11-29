import { useEffect, useState } from "react";

function readIsVisible(): boolean {
  if (typeof document === "undefined") return true;
  return document.visibilityState !== "hidden";
}

/**
 * Tracks whether the app window / WebView is currently foreground & visible.
 * Automatically pauses expensive polling timers when Android moves the app to background
 * or desktop hides the main window to the system tray.
 */
export function usePageVisibility(): boolean {
  const [isVisible, setIsVisible] = useState<boolean>(readIsVisible);

  useEffect(() => {
    if (typeof document === "undefined") return;

    const handleVisibilityChange = () => {
      setIsVisible(readIsVisible());
    };

    const handleBlur = () => {
      if (document.visibilityState === "hidden") {
        setIsVisible(false);
      }
    };

    const handleFocus = () => {
      if (document.visibilityState !== "hidden") {
        setIsVisible(true);
      }
    };

    document.addEventListener("visibilitychange", handleVisibilityChange);
    window.addEventListener("blur", handleBlur);
    window.addEventListener("focus", handleFocus);

    return () => {
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      window.removeEventListener("blur", handleBlur);
      window.removeEventListener("focus", handleFocus);
    };
  }, []);

  return isVisible;
}
