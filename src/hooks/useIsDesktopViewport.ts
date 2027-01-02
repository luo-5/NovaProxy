import { useEffect, useState } from "react";

const DESKTOP_BREAKPOINT_PX = 768;

function readIsDesktopViewport(): boolean {
  if (typeof window === "undefined") return true;
  if (typeof window.matchMedia === "function") {
    return window.matchMedia(`(min-width: ${DESKTOP_BREAKPOINT_PX}px)`).matches;
  }
  return typeof window.innerWidth === "number"
    ? window.innerWidth >= DESKTOP_BREAKPOINT_PX
    : true;
}

/**
 * Tracks Tailwind's `md:` (768px) breakpoint so responsive pages mount ONLY the
 * active desktop or mobile subtree instead of double-mounting both layouts in DOM.
 */
export function useIsDesktopViewport(): boolean {
  const [isDesktop, setIsDesktop] = useState<boolean>(readIsDesktopViewport);

  useEffect(() => {
    if (typeof window === "undefined") return;
    if (typeof window.matchMedia === "function") {
      const mql = window.matchMedia(`(min-width: ${DESKTOP_BREAKPOINT_PX}px)`);
      const sync = () => setIsDesktop(mql.matches);
      sync();
      if (typeof mql.addEventListener === "function") {
        mql.addEventListener("change", sync);
        return () => mql.removeEventListener("change", sync);
      }
      mql.addListener(sync);
      return () => mql.removeListener(sync);
    }
    const onResize = () => setIsDesktop(window.innerWidth >= DESKTOP_BREAKPOINT_PX);
    onResize();
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  return isDesktop;
}
