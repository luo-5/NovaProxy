import React from "react";
import { TrafficStatsCard } from "../components/TrafficStatsCard";
import { DashboardAlerts } from "./dashboard/DashboardAlerts";
import { ConnectionStage } from "./dashboard/ConnectionStage";
import { ActiveNodeCard } from "./dashboard/ActiveNodeCard";
import { TrafficControls } from "./dashboard/TrafficControls";
import { RuntimeHealth } from "./dashboard/RuntimeHealth";
import { ConnectionSheets } from "./dashboard/ConnectionSheets";
import { useDashboard } from "./dashboard/useDashboard";

export const Dashboard: React.FC = () => {
  const state = useDashboard();
  const { isConnected, activeNode, isNoClashApi } = state;

  return (
    <div className="px-3.5 pt-0 pb-5 md:p-8 max-w-5xl mx-auto space-y-3 md:space-y-6 overflow-x-clip">
      <DashboardAlerts state={state} />

      {/* Scheme 4 · Layered fixed background stage + scrolling foreground cards (all 4 themes) */}
      <div className="block lg:grid lg:grid-cols-[minmax(320px,42%)_minmax(0,1fr)] lg:gap-5 lg:items-start">
        <ConnectionStage state={state} />

        <div className="dashboard-fg-layer relative z-10 flex min-w-0 flex-col gap-3.5 lg:gap-4">
          <ActiveNodeCard state={state} />
          <TrafficControls state={state} />
          <RuntimeHealth state={state} />

          <TrafficStatsCard
            isConnected={isConnected}
            supportsClashApi={!isNoClashApi}
            activeSubscriptionId={activeNode?.subscription_id ?? null}
          />
        </div>
      </div>

      <ConnectionSheets state={state} />
    </div>
  );
};
