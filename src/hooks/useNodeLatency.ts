import { useRef, useState, type Dispatch, type RefObject, type SetStateAction } from "react";
import { testAllNodesLatency, testNodeLatency, type LatencyTestMode, type ProxyNode } from "../lib/ipc";
import { useAppStore } from "../stores/appStore";

export function useNodeLatency(
  setNodes: Dispatch<SetStateAction<ProxyNode[]>>,
  listRevision: RefObject<number>,
) {
  const singles = useRef(new Set<string>());
  const batch = useRef(false);
  const [testingIds, setTestingIds] = useState<Set<string>>(new Set());
  const [testingAll, setTestingAll] = useState(false);

  const measure = async (mode: LatencyTestMode, id?: string) => {
    // Reserve synchronously. Different individual nodes may still run in parallel.
    if (batch.current || (id === undefined ? singles.current.size > 0 : singles.current.has(id))) return;
    if (id === undefined) {
      batch.current = true;
      setTestingAll(true);
    } else {
      singles.current.add(id);
      setTestingIds(new Set(singles.current));
    }

    const revision = listRevision.current;
    try {
      const results: [string, number | null][] = id === undefined
        ? await testAllNodesLatency(mode)
        : [[id, await testNodeLatency(id, mode)]];
      // The service returns an empty batch on cancellation. Reloads, visibility
      // changes and unmounts invalidate the list a measurement belonged to.
      if (!results.length || listRevision.current !== revision) return;
      const delays = new Map(results);
      const update = (node: ProxyNode) => {
        const delay = delays.get(node.id);
        // A measured timeout is distinct from an untested node or cancelled IPC.
        return delay === undefined ? node : { ...node, latency: delay ?? -1 };
      };
      setNodes((previous) => previous.map(update));
      const { activeNode, setActiveNode } = useAppStore.getState();
      if (activeNode && delays.has(activeNode.id)) setActiveNode(update(activeNode));
      return delays;
    } catch (error) {
      if (listRevision.current === revision) throw error;
    } finally {
      if (id === undefined) {
        batch.current = false;
        setTestingAll(false);
      } else {
        singles.current.delete(id);
        setTestingIds(new Set(singles.current));
      }
    }
  };

  return { testingIds, testingAll, measure };
}
