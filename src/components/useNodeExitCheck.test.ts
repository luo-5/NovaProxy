import { act, useState } from "react";
import { describe, expect, it, vi } from "vitest";
import "../i18n";
import { deferred, mountHook, unmountHook } from "../test/mountHook";
import { cancelNodeExitCheck, checkNodeExitHealth, type NodeExitCheckReport } from "../lib/ipc";
import { useNodeExitCheck } from "./useNodeExitCheck";

vi.mock("../lib/ipc", () => ({ cancelNodeExitCheck: vi.fn(), checkNodeExitHealth: vi.fn() }));

const sample = (node_id: string) => ({ node_id } as NodeExitCheckReport);

function mountCheck() {
  return mountHook(() => {
    const [node, setNode] = useState("a");
    return { ...useNodeExitCheck(true, node), setNode };
  });
}

describe("node exit checks", () => {
  it("awaits previous cancellation, forgets the speed opt-in and ignores stale completions", async () => {
    const cancel = deferred<void>();
    const old = deferred<NodeExitCheckReport>();
    vi.mocked(cancelNodeExitCheck).mockReturnValueOnce(cancel.promise);
    vi.mocked(checkNodeExitHealth).mockReturnValueOnce(old.promise).mockResolvedValueOnce(sample("b"));
    const state = await mountCheck();
    await act(async () => state().setIncludeSpeedTest(true));
    await act(async () => { void state().handleRun(); void state().handleRun(); });
    expect(checkNodeExitHealth).toHaveBeenCalledWith("a", true);
    await act(async () => state().setNode("b"));
    expect(cancelNodeExitCheck).toHaveBeenCalledOnce();
    await act(async () => { void state().handleRun(); });
    expect(checkNodeExitHealth).toHaveBeenCalledOnce();
    await act(async () => cancel.resolve());
    expect(checkNodeExitHealth).toHaveBeenLastCalledWith("b", false);
    await act(async () => old.resolve(sample("a")));
    expect(state().report?.node_id).toBe("b");
    expect(state().running).toBe(false);
  });

  it("discards prior results on failed or mismatched reruns and hides raw diagnostics", async () => {
    vi.mocked(checkNodeExitHealth).mockResolvedValueOnce(sample("a"))
      .mockRejectedValueOnce(new Error("private-address")).mockResolvedValueOnce(sample("b"));
    const state = await mountCheck();
    await act(async () => state().handleRun());
    expect(state().report?.node_id).toBe("a");
    for (let i = 0; i < 2; i++) {
      await act(async () => state().handleRun());
      expect(state().report).toBeNull();
      expect(state().errorMsg).toBeTruthy();
      expect(state().errorMsg).not.toContain("private-address");
    }
  });

  it("does not dispatch another request if unmounted while awaiting cancellation", async () => {
    const cancel = deferred<void>();
    const result = deferred<NodeExitCheckReport>();
    vi.mocked(cancelNodeExitCheck).mockReturnValueOnce(cancel.promise);
    vi.mocked(checkNodeExitHealth).mockReturnValueOnce(result.promise);
    const state = await mountCheck();
    await act(async () => { void state().handleRun(); });
    await act(async () => { state().handleCancel(); void state().handleRun(); });
    await unmountHook();
    await act(async () => { cancel.resolve(); result.resolve(sample("a")); });
    expect(cancelNodeExitCheck).toHaveBeenCalledOnce();
    expect(checkNodeExitHealth).toHaveBeenCalledOnce();
  });
});
