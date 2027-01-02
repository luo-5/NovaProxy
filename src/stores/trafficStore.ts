import { create } from "zustand";
import type { TrafficPoint } from "./appStore";

interface TrafficTelemetryState {
  currentSpeed: { up: number; down: number };
  trafficHistory: TrafficPoint[];
  pushSample: (up: number, down: number) => void;
  resetSpeed: () => void;
}

const INITIAL_HISTORY: TrafficPoint[] = Array.from({ length: 30 }, (_, i) => ({
  time: `${i}s`,
  up: 0,
  down: 0,
}));

/**
 * Isolated 1 Hz live traffic telemetry store.
 * Kept separate from `useAppStore` so every 1-second speed tick re-renders ONLY
 * the live speed readout & sparkline leaf rather than the entire App/Dashboard tree.
 */
export const useTrafficStore = create<TrafficTelemetryState>((set) => ({
  currentSpeed: { up: 0, down: 0 },
  trafficHistory: INITIAL_HISTORY,
  pushSample: (up, down) =>
    set((state) => {
      const now = new Date();
      const timeStr = `${now.getMinutes().toString().padStart(2, "0")}:${now
        .getSeconds()
        .toString()
        .padStart(2, "0")}`;
      return {
        currentSpeed: { up, down },
        trafficHistory: [...state.trafficHistory.slice(1), { time: timeStr, up, down }],
      };
    }),
  resetSpeed: () =>
    set((state) =>
      state.currentSpeed.up === 0 && state.currentSpeed.down === 0
        ? state
        : { currentSpeed: { up: 0, down: 0 } }
    ),
}));
