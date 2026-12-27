import { act, Children, isValidElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import "../i18n";
import { deferred, mountHook } from "../test/mountHook";
import * as ipc from "../lib/ipc";
import { SceneRoutingPanel } from "./SceneRoutingPanel";

vi.mock("../lib/ipc", () => ({
  listNodes: vi.fn(async () => []), listGroups: vi.fn(async () => []),
  saveRoutingSettings: vi.fn(), getDefaultSceneGroups: vi.fn(),
}));

// Exercise event handlers on the panel's returned elements without a browser DOM.
function controls(node: ReactNode) {
  const result: { type: string; text: string; props: {
    disabled: boolean; onClick: () => void; onChange: (e: { target: { value: string } }) => void;
  } }[] = [];
  function visit(children: ReactNode) {
    Children.forEach(children, (item) => {
      if (!isValidElement<(typeof result)[number]["props"] & { children?: ReactNode }>(item)) return;
      if (item.type === "button" || item.type === "input") {
        result.push({ type: item.type, text: renderToStaticMarkup(item), props: item.props });
      } else visit(item.props.children);
    });
  }
  visit(node);
  return result;
}

async function mountPanel(enabled: boolean) {
  const routingSettings = { scene_routing_enabled: enabled, scene_groups: [] } as unknown as ipc.RoutingSettings;
  const panel = await mountHook(() => SceneRoutingPanel({
    routingSettings, onChange: vi.fn(), isConnected: false, supportsClashApi: true,
  }));
  return (type: string, label = "") => {
    const found = controls(panel()).find((control) => control.type === type && control.text.includes(label));
    if (!found) throw new Error(label || type);
    return found.props;
  };
}

describe("routing scene edits", () => {
  it("makes no requests while disabled and never saves an empty fallback after a preset read failure", async () => {
    vi.mocked(ipc.getDefaultSceneGroups).mockRejectedValueOnce(new Error("读取失败"));
    const control = await mountPanel(false);
    expect(ipc.listNodes).not.toHaveBeenCalled();
    expect(ipc.listGroups).not.toHaveBeenCalled();
    expect(ipc.getDefaultSceneGroups).not.toHaveBeenCalled();
    await act(async () => control("button", 'role="switch"').onClick());
    expect(ipc.getDefaultSceneGroups).toHaveBeenCalledTimes(1);
    expect(ipc.saveRoutingSettings).not.toHaveBeenCalled();
    expect(control("button", 'role="switch"').disabled).toBe(false);
  });

  it("reserves one save for a double submission and prevents editing a pending draft", async () => {
    const save = deferred<ipc.RoutingSettings>();
    vi.mocked(ipc.saveRoutingSettings).mockReturnValue(save.promise);
    const control = await mountPanel(true);
    await act(() => control("button", "添加自定义场景").onClick());
    await act(() => control("input").onChange({ target: { value: "办公" } }));
    const submit = control("button", ">添加<").onClick;
    await act(async () => { submit(); submit(); });
    const disabled = control("input").disabled;
    await act(async () => save.resolve(vi.mocked(ipc.saveRoutingSettings).mock.calls[0][0]));
    expect(ipc.saveRoutingSettings).toHaveBeenCalledTimes(1);
    expect(disabled).toBe(true);
  });
});
