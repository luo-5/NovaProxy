import React, { useEffect, useState } from "react";
import { createPortal } from "react-dom";

interface MobileHeaderActionsProps {
  children: React.ReactNode;
}

/**
 * Portals page-specific contextual action buttons into the mobile Top App Bar
 * (`#mobile-header-actions`). Hidden automatically on desktop (`md:` and up).
 */
export const MobileHeaderActions: React.FC<MobileHeaderActionsProps> = ({ children }) => {
  const [slot, setSlot] = useState<HTMLElement | null>(null);

  useEffect(() => {
    setSlot(document.getElementById("mobile-header-actions"));
  }, []);

  if (!slot) return null;
  return createPortal(children, slot);
};
