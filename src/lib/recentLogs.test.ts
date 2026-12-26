import { describe, expect, it } from "vitest";
import { RecentLogs } from "./recentLogs";

describe("RecentLogs", () => {
  it("bounds 10,000 background entries without invalidating rendered snapshots", () => {
    const buffer = new RecentLogs(1000);
    buffer.push({ seq: 1 });
    const first = buffer.snapshot();
    for (let seq = 2; seq <= 10003; seq++) buffer.push({ seq });
    expect(first).toEqual([{ seq: 1 }]);
    expect(buffer.cursor).toBe(10003);
    expect(buffer.snapshot()).toEqual(Array.from({ length: 1000 }, (_, i) => ({ seq: i + 9004 })));
    expect(buffer.snapshot()).toBeUndefined();
  });

  it("merges snapshots with the live stream by sequence and preserves live values", () => {
    const buffer = new RecentLogs<{ seq: number; message?: string }>(3);
    buffer.push({ seq: 4, message: "live" });
    buffer.snapshot();
    buffer.merge([{ seq: 4 }, { seq: 1 }, { seq: 3 }, { seq: 2 }]);
    expect(buffer.push({ seq: 3 })).toBe(false);
    expect(buffer.snapshot()).toEqual([{ seq: 2 }, { seq: 3 }, { seq: 4, message: "live" }]);
    buffer.push({ seq: 5 });
    buffer.merge([{ seq: 1 }]);
    expect(buffer.snapshot()?.map((row) => row.seq)).toEqual([3, 4, 5]);
  });
});
