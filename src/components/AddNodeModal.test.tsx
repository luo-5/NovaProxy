import { act, Children, isValidElement, type ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import "../i18n";
import { deferred, mountHook, unmountHook } from "../test/mountHook";
import { readClipboardText } from "../lib/clipboard";
import { parseLink, upsertNode, type ProxyNode } from "../lib/ipc";
import { AddNodeModal } from "./AddNodeModal";

vi.mock("../lib/ipc", () => ({ parseLink: vi.fn(), upsertNode: vi.fn() }));
vi.mock("../lib/clipboard", () => ({ readClipboardText: vi.fn() }));

function findControl(tree: ReactNode, tag: string, label?: string) {
  type Props = {
    children?: ReactNode;
    value: string;
    onClick(): void;
    onKeyDown(event: { key: string; ctrlKey: boolean; preventDefault(): void }): void;
    onChange(event: { target: { value: string } }): void;
  };
  let found: Props | undefined;
  function visit(children: ReactNode) {
    Children.forEach(children, (child) => {
      if (!isValidElement<Props>(child) || found) return;
      if (child.type === tag && (!label || child.props.children === label || Children.toArray(child.props.children).some(
        (part) => isValidElement<Props>(part) && part.props.children === label
      ))) found = child.props;
      else visit(child.props.children);
    });
  }
  visit(tree);
  if (!found) throw new Error(tag);
  return found;
}

describe("quick import clipboard", () => {
  it("keeps a typed link and honors the latest paste request even when IPC resolves in reverse", async () => {
    const first = deferred<string>();
    const second = deferred<string>();
    vi.mocked(readClipboardText).mockReturnValueOnce(first.promise)
      .mockReturnValueOnce(second.promise).mockResolvedValueOnce("latest");
    const state = await mountHook(() => AddNodeModal({ isOpen: true, onClose: vi.fn(), onSuccess: vi.fn() }));
    const paste = () => findControl(state(), "button", "从剪贴板粘贴").onClick();
    const field = () => findControl(state(), "textarea");
    await act(() => {
      paste();
      field().onChange({ target: { value: "typed" } });
    });
    await act(async () => first.resolve("stale"));
    expect(field().value).toBe("typed");
    await act(async () => { paste(); paste(); });
    await act(async () => second.resolve("older"));
    expect(field().value).toBe("latest");
  });
});

describe("quick import submission", () => {
  const submit = async (onSuccess: () => void) => {
    const modal = await mountHook(() => AddNodeModal({ isOpen: true, onClose: vi.fn(), onSuccess }));
    const input = () => findControl(modal(), "textarea");
    await act(() => input().onChange({ target: { value: "socks5://example.org:1080" } }));
    await act(() => input().onKeyDown({ key: "Enter", ctrlKey: true, preventDefault: vi.fn() }));
    return modal;
  };

  it("does not start a write from a parse result delivered after unmount", async () => {
    const pending = deferred<ProxyNode>();
    vi.mocked(parseLink).mockReturnValueOnce(pending.promise);
    const success = vi.fn();
    await submit(success);
    await unmountHook();
    await act(async () => pending.resolve({ id: "late" } as ProxyNode));
    expect(parseLink).toHaveBeenCalledOnce();
    expect(upsertNode).not.toHaveBeenCalled();
    expect(success).not.toHaveBeenCalled();
  });

  it("distinguishes a failed save from invalid clipboard content and allows retry", async () => {
    const node = { id: "valid" } as ProxyNode;
    vi.mocked(parseLink).mockResolvedValue(node);
    vi.mocked(upsertNode).mockRejectedValueOnce(new Error("write failed")).mockResolvedValueOnce(node);
    const success = vi.fn();
    const modal = await submit(success);
    expect(findControl(modal(), "span", "节点保存失败，请检查节点参数和本地存储。")).toBeDefined();
    const input = findControl(modal(), "textarea");
    expect(input.value).toBe("socks5://example.org:1080");
    await act(() => input.onKeyDown({ key: "Enter", ctrlKey: true, preventDefault: vi.fn() }));
    expect(success).toHaveBeenCalledOnce();
  });
});
