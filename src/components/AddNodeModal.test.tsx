import { act, Children, isValidElement, type ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import "../i18n";
import { deferred, mountHook } from "../test/mountHook";
import { readClipboardText } from "../lib/clipboard";
import { AddNodeModal } from "./AddNodeModal";

vi.mock("../lib/clipboard", () => ({ readClipboardText: vi.fn() }));

function findControl(tree: ReactNode, tag: string, label?: string) {
  type Props = {
    children?: ReactNode;
    value: string;
    onClick(): void;
    onChange(event: { target: { value: string } }): void;
  };
  let found: Props | undefined;
  function visit(children: ReactNode) {
    Children.forEach(children, (child) => {
      if (!isValidElement<Props>(child) || found) return;
      if (child.type === tag && (!label || Children.toArray(child.props.children).some(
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
