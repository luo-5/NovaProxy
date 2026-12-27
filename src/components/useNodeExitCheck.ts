import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { cancelNodeExitCheck, checkNodeExitHealth, type NodeExitCheckReport } from "../lib/ipc";

// The IPC cancels the current run, so a remount must wait for an older cancel to finish.
let pendingCancel: Promise<void> | undefined;

export function useNodeExitCheck(isOpen: boolean, nodeId?: string) {
  const { t } = useTranslation();
  const [includeSpeedTest, setIncludeSpeedTest] = useState(false);
  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<NodeExitCheckReport | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const active = useRef<{ dispatched: boolean } | null>(null);

  const cancelActiveRun = () => {
    const run = active.current;
    active.current = null;
    if (run?.dispatched) {
      pendingCancel = cancelNodeExitCheck().catch(() => {});
    }
  };

  useEffect(() => {
    setReport(null);
    setErrorMsg(null);
    setRunning(false);
    setIncludeSpeedTest(false);
    return cancelActiveRun;
  }, [isOpen, nodeId]);

  const handleRun = async () => {
    if (!isOpen || !nodeId || active.current) return;
    const run = { dispatched: false };
    active.current = run;
    setRunning(true);
    setReport(null);
    setErrorMsg(null);
    try {
      if (pendingCancel) await pendingCancel;
      if (active.current !== run) return;
      run.dispatched = true;
      const res = await checkNodeExitHealth(nodeId, includeSpeedTest);
      if (active.current === run) {
        if (res.node_id === nodeId) setReport(res);
        else setErrorMsg(t("exitCheck.failed"));
      }
    } catch {
      if (active.current === run) setErrorMsg(t("exitCheck.failed"));
    } finally {
      if (active.current === run) {
        active.current = null;
        setRunning(false);
      }
    }
  };

  const handleCancel = () => {
    cancelActiveRun();
    setRunning(false);
  };

  return {
    includeSpeedTest, setIncludeSpeedTest, running, errorMsg, handleRun, handleCancel,
    report: isOpen && report?.node_id === nodeId ? report : null,
  };
}
