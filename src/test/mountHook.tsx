import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, vi } from "vitest";

// Render only hooks, never DOM elements. The container needs event registration
// and an owner document so React can mount, run real effects and unmount.
let root: Root | undefined;
export async function mountHook<T>(useValue: () => T) {
  const doc = { addEventListener: vi.fn(), removeEventListener: vi.fn() };
  vi.stubGlobal("document", doc);
  vi.stubGlobal("CustomEvent", class { constructor(public type: string) {} });
  vi.stubGlobal("window", {
    document: doc, dispatchEvent: vi.fn(), HTMLIFrameElement: class {}, addEventListener: vi.fn(), removeEventListener: vi.fn(),
    setTimeout: vi.fn(), clearTimeout: vi.fn(),
  });
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  root = createRoot({
    nodeType: 1, tagName: "DIV", ownerDocument: doc, addEventListener: vi.fn(),
  } as unknown as Element);
  let value: T;
  function Probe() {
    value = useValue();
    return null;
  }
  await act(async () => root?.render(<Probe />));
  return () => value;
}

export function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

export async function unmountHook() {
  await act(async () => root?.unmount());
  root = undefined;
}

afterEach(async () => {
  await unmountHook();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});
