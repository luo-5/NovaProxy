import { useRef, useState } from "react";

// A hardware back event or a second click can arrive before React disables
// the sheet. The close handler must return false to keep its back-stack entry.
export function useBackupOperation() {
  const pending = useRef(false);
  const [busy, setBusy] = useState(false);
  function begin() {
    if (pending.current) return false;
    pending.current = true;
    setBusy(true);
    return true;
  }
  function finish() {
    pending.current = false;
    setBusy(false);
  }
  function dismiss(close: () => void) {
    if (pending.current) return false;
    close();
    return true;
  }
  return { busy, begin, finish, dismiss };
}
