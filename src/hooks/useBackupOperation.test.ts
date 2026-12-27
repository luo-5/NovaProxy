import { act } from "react";
import { expect, it, vi } from "vitest";
import { mountHook } from "../test/mountHook";
import { useBackupOperation } from "./useBackupOperation";

it("rejects duplicate submissions and retains the back action until the operation finishes", async () => {
  const action = await mountHook(useBackupOperation);
  const close = vi.fn();
  await act(() => {
    expect(action().begin()).toBe(true);
    expect(action().begin()).toBe(false);
    expect(action().dismiss(close)).toBe(false);
  });
  expect(action().busy).toBe(true);
  expect(action().dismiss(close)).toBe(false);
  await act(() => action().finish());
  expect(action().busy).toBe(false);
  expect(action().dismiss(close)).toBe(true);
  expect(close).toHaveBeenCalledTimes(1);
});
